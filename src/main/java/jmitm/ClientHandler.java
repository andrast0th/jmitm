package jmitm;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/** Serves one client connection: plain HTTP proxy requests, CONNECT tunnels, and intercepted TLS. */
final class ClientHandler implements Runnable {
    private final Socket client;
    private final ProxyContext ctx;
    private final String clientAddr;

    ClientHandler(Socket client, ProxyContext ctx) {
        this.client = client;
        this.ctx = ctx;
        this.clientAddr = client.getInetAddress().getHostAddress() + ":" + client.getPort();
    }

    @Override
    public void run() {
        try {
            client.setTcpNoDelay(true);
            client.setSoTimeout(ctx.cfg.readTimeoutMs);
            InputStream in = new BufferedInputStream(client.getInputStream(), 16 * 1024);
            OutputStream out = new BufferedOutputStream(client.getOutputStream(), 16 * 1024);
            HttpIO.RequestHead first = HttpIO.readRequest(in);
            if (first == null) return;
            if ("CONNECT".equalsIgnoreCase(first.method)) {
                handleConnect(first, in, out);
            } else {
                httpLoop(in, out, first, new PlainOrigin());
            }
        } catch (SocketTimeoutException | EOFException e) {
            Log.debug(clientAddr + " closed: " + e);
        } catch (SocketException | SSLException e) {
            Log.debug(clientAddr + " connection error: " + e);
        } catch (IOException e) {
            Log.warn(clientAddr + " " + e.getMessage());
        } catch (RuntimeException e) {
            Log.warn(clientAddr + " internal error: " + e);
            if (Log.verbose) e.printStackTrace();
        } finally {
            Upstream.closeQuietly(client);
        }
    }

    // ------------------------------------------------------------------ CONNECT

    private void handleConnect(HttpIO.RequestHead req, InputStream in, OutputStream out) throws IOException {
        HostPort target = HostPort.parse(req.target, 443);
        boolean intercept = ctx.cfg.intercept && !ctx.cfg.ignoreHosts.matches(target.host);

        if (!intercept) {
            Socket up;
            try {
                up = ctx.upstream.openTunnel(target.host, target.port);
            } catch (IOException e) {
                Log.traffic("TUNNEL " + target + " failed: " + e.getMessage());
                ctx.tunnel(clientAddr, target.host, target.port, e.getMessage(), true);
                writeError(out, statusFor(e), e.getMessage());
                return;
            }
            writeRaw(out, "HTTP/1.1 200 Connection Established\r\n\r\n");
            Log.traffic("TUNNEL " + target + " (not intercepted)");
            ctx.tunnel(clientAddr, target.host, target.port, ctx.cfg.intercept ? "ignored host (--ignore)" : "interception off", false);
            client.setSoTimeout(0);
            up.setSoTimeout(0);
            Pipe.run(client, in, out, up, up.getInputStream(), up.getOutputStream());
            return;
        }

        // Answer first, connect upstream lazily (lets us report upstream errors as a readable 502 page).
        writeRaw(out, "HTTP/1.1 200 Connection Established\r\n\r\n");

        in.mark(1);
        int firstByte = in.read();
        if (firstByte == -1) return;
        in.reset();

        if (firstByte != 0x16) { // not a TLS handshake record
            if (Character.isLetter(firstByte)) {
                httpLoop(in, out, null, new TunnelOrigin(target.host, target.port, false));
            } else {
                Log.traffic("TUNNEL " + target + " (non-HTTP protocol, passing through)");
                ctx.tunnel(clientAddr, target.host, target.port, "non-HTTP protocol", false);
                Socket up = ctx.upstream.openTunnel(target.host, target.port);
                client.setSoTimeout(0);
                up.setSoTimeout(0);
                Pipe.run(client, in, out, up, up.getInputStream(), up.getOutputStream());
            }
            return;
        }

        // Bytes of the ClientHello we may already have buffered must be handed to the TLS engine.
        byte[] buffered = in.readNBytes(in.available());
        SSLSocket tls = (SSLSocket) ctx.serverTls.createSocket(client, new ByteArrayInputStream(buffered), true);
        ctx.keyManager.registerFallback(tls, target.host);
        tls.setUseClientMode(false);
        SSLParameters p = tls.getSSLParameters();
        p.setApplicationProtocols(new String[] {"http/1.1"});
        tls.setSSLParameters(p);
        try {
            tls.startHandshake();
        } catch (IOException e) {
            Log.warn("TLS handshake with client failed for " + target + ": " + e.getMessage()
                    + "  -> does the client trust " + ctx.ca.pemPath + "? If the app pins certificates use --ignore "
                    + target.host);
            ctx.tunnel(clientAddr, target.host, target.port, "client TLS handshake failed: " + e.getMessage()
                    + " (client does not trust the jmitm CA, or pins certificates)", true);
            return;
        }
        String sni = MitmKeyManager.sniHost(tls.getSession());
        String originHost = sni != null ? sni : target.host;
        httpLoop(new BufferedInputStream(tls.getInputStream(), 16 * 1024),
                new BufferedOutputStream(tls.getOutputStream(), 16 * 1024),
                null, new TunnelOrigin(originHost, target.port, true));
    }

    // ------------------------------------------------------------------ HTTP request/response loop

    private void httpLoop(InputStream in, OutputStream out, HttpIO.RequestHead first, Origin origin)
            throws IOException {
        HttpIO.RequestHead req = first;
        try {
            while (true) {
                if (req == null) {
                    req = HttpIO.readRequest(in);
                    if (req == null) return;
                }
                if ("CONNECT".equalsIgnoreCase(req.method)) {
                    if (origin instanceof PlainOrigin) {
                        origin.close();
                        handleConnect(req, in, out);
                    } else {
                        writeError(out, 400, "CONNECT inside a tunnel is not supported");
                    }
                    return;
                }
                Exchange ex;
                try {
                    ex = origin.newExchange(req);
                } catch (HttpError e) {
                    writeError(out, e.status, e.getMessage());
                    return;
                }
                boolean keepAlive;
                if (ex == null) { // request addressed to the proxy itself
                    keepAlive = serveLocal(req, out);
                } else {
                    keepAlive = exchange(ex, in, out, origin);
                    ctx.complete(ex);
                }
                if (!keepAlive) return;
                req = null;
            }
        } finally {
            origin.close();
        }
    }

    /** Runs one request/response. Returns whether the client connection may be reused. */
    private boolean exchange(Exchange ex, InputStream in, OutputStream out, Origin origin) throws IOException {
        HttpIO.RequestHead req = ex.request;
        boolean responseStarted = false;
        try {
            HttpIO.Framing reqFraming = HttpIO.requestFraming(req);
            long reqLength = HttpIO.contentLength(req.headers);
            boolean clientKeepAlive = HttpIO.keepAlive(req.version, req.headers);
            req.headers.remove("Proxy-Connection");
            req.headers.remove("Proxy-Authorization");
            boolean expectContinue = req.headers.hasToken("Expect", "100-continue");
            if (expectContinue) req.headers.remove("Expect");

            ex.originalRequestHeaders = copyHeaders(req.headers);
            ctx.onRequest(ex);

            if (ex.syntheticResponse != null) {
                if (!expectContinue) HttpIO.drainBody(in, reqFraming, reqLength);
                ex.response = ex.syntheticResponse;
                ex.responseBody = new HttpIO.Capture(ctx.cfg.captureLimit);
                ex.responseBody.write(ex.syntheticBody, 0, ex.syntheticBody.length);
                responseStarted = true;
                out.write(ex.response.toBytes());
                if (!"HEAD".equalsIgnoreCase(req.method)) out.write(ex.syntheticBody);
                out.flush();
                return clientKeepAlive && !expectContinue;
            }
            if (expectContinue) writeRaw(out, "HTTP/1.1 100 Continue\r\n\r\n");

            ex.requestBody = new HttpIO.Capture(ctx.cfg.captureLimit);
            ex.responseBody = new HttpIO.Capture(ctx.cfg.captureLimit);

            Conn up;
            HttpIO.ResponseHead resp;
            int attempt = 0;
            while (true) {
                up = origin.get(ex);
                boolean reused = up.reused;
                try {
                    up.out.write(origin.head(ex));
                    try {
                        HttpIO.copyBody(in, up.out, reqFraming, reqLength, ex.requestBody);
                        up.out.flush();
                    } catch (IOException sendFailed) {
                        // The server may reject an upload early (413, 401...) and close: relay that answer.
                        HttpIO.ResponseHead early = null;
                        try {
                            early = HttpIO.readResponse(up.in);
                        } catch (IOException ignored) {
                            // nothing readable
                        }
                        if (early == null) throw sendFailed;
                        early.headers.set("Connection", "close"); // client body was not fully consumed
                        resp = early;
                        break;
                    }
                    resp = HttpIO.readResponse(up.in);
                    if (resp == null) throw new EOFException("server closed connection without response");
                    break;
                } catch (IOException e) {
                    origin.discard(up);
                    // A kept-alive upstream connection may have been closed by the server meanwhile: retry once
                    // on a fresh connection, but only when no request body was consumed from the client.
                    if (reused && reqFraming == HttpIO.Framing.NONE && attempt++ == 0) {
                        Log.debug("retrying " + ex.url() + " on fresh connection: " + e);
                        continue;
                    }
                    throw e;
                }
            }
            // Interim responses (103 Early Hints etc.). Our own 100 Continue was already sent.
            while (resp.status / 100 == 1 && resp.status != 101) {
                if (resp.status != 100) {
                    responseStarted = true;
                    out.write(resp.toBytes());
                    out.flush();
                }
                resp = HttpIO.readResponse(up.in);
                if (resp == null) throw new EOFException("server closed connection after interim response");
            }

            HttpIO.Framing respFraming = HttpIO.responseFraming(req.method, resp);
            long respLength = HttpIO.contentLength(resp.headers);
            ex.response = resp;
            ctx.onResponse(ex);

            responseStarted = true;
            out.write(resp.toBytes());
            HttpIO.copyBody(up.in, out, respFraming, respLength, ex.responseBody);
            out.flush();
            ex.endNanos = System.nanoTime();

            if (resp.status == 101) { // WebSocket / protocol switch: raw pipe from now on
                ctx.complete(ex);
                ex.completed = true;
                client.setSoTimeout(0);
                up.socket.setSoTimeout(0);
                Pipe.run(client, in, out, up.socket, up.in, up.out);
                return false;
            }

            boolean upstreamKeep = respFraming != HttpIO.Framing.UNTIL_CLOSE
                    && HttpIO.keepAlive(resp.version, resp.headers);
            if (upstreamKeep) up.reused = true;
            else origin.discard(up);
            return clientKeepAlive && upstreamKeep;
        } catch (IOException e) {
            ex.error = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            ex.endNanos = System.nanoTime();
            if (!responseStarted) {
                try {
                    writeError(out, statusFor(e), "Request to " + ex.url() + " failed: " + ex.error);
                } catch (IOException ignored) {
                    // client gone
                }
            }
            return false;
        }
    }

    /** Requests sent to the proxy as if it were a web server: serves the CA certificate for easy install. */
    private boolean serveLocal(HttpIO.RequestHead req, OutputStream out) throws IOException {
        String path = req.target.replaceFirst("^https?://[^/]*", "");
        byte[] body;
        String type;
        String disposition = null;
        if (path.startsWith("/ca.pem")) {
            body = Files.readAllBytes(ctx.ca.pemPath);
            type = "application/x-pem-file";
            disposition = "attachment; filename=jmitm-ca.pem";
        } else if (path.startsWith("/ca.cer") || path.startsWith("/ca.crt")) {
            body = Files.readAllBytes(ctx.ca.derPath);
            type = "application/x-x509-ca-cert";
            disposition = "attachment; filename=jmitm-ca.cer";
        } else {
            String html = "<!doctype html><meta charset=utf-8><title>jmitm</title>"
                    + "<body style='font-family:sans-serif;max-width:40em;margin:2em auto'>"
                    + "<h1>jmitm</h1><p>Install this CA certificate to let jmitm intercept HTTPS:</p><ul>"
                    + "<li><a href='/ca.pem'>jmitm-ca.pem</a> (PEM: Linux, Firefox, Java, curl, Node, Python)</li>"
                    + "<li><a href='/ca.cer'>jmitm-ca.cer</a> (DER: Windows, macOS, Android)</li></ul>"
                    + "<p>Subject: " + ctx.ca.caCert().getSubjectX500Principal().getName() + "</p>";
            body = html.getBytes(StandardCharsets.UTF_8);
            type = "text/html; charset=utf-8";
        }
        StringBuilder h = new StringBuilder("HTTP/1.1 200 OK\r\nContent-Type: ").append(type)
                .append("\r\nContent-Length: ").append(body.length).append("\r\n");
        if (disposition != null) h.append("Content-Disposition: ").append(disposition).append("\r\n");
        h.append("\r\n");
        out.write(h.toString().getBytes(StandardCharsets.ISO_8859_1));
        out.write(body);
        out.flush();
        return HttpIO.keepAlive(req.version, req.headers);
    }

    // ------------------------------------------------------------------ helpers

    private static java.util.List<String[]> copyHeaders(Headers h) {
        java.util.List<String[]> out = new java.util.ArrayList<>(h.entries().size());
        for (String[] e : h.entries()) out.add(new String[] {e[0], e[1]});
        return out;
    }

    private static int statusFor(IOException e) {
        if (e instanceof HttpError) return ((HttpError) e).status;
        if (e instanceof SocketTimeoutException) return 504;
        return 502;
    }

    private static void writeRaw(OutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.ISO_8859_1));
        out.flush();
    }

    static void writeError(OutputStream out, int status, String message) throws IOException {
        byte[] body = ("jmitm: " + message + "\n").getBytes(StandardCharsets.UTF_8);
        String head = "HTTP/1.1 " + status + " " + Exchange.Reason.of(status) + "\r\n"
                + "Content-Type: text/plain; charset=utf-8\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Connection: close\r\n"
                + "X-Jmitm-Error: 1\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.ISO_8859_1));
        out.write(body);
        out.flush();
    }

    static final class HttpError extends IOException {
        final int status;

        HttpError(int status, String msg) {
            super(msg);
            this.status = status;
        }
    }

    /** host:port with IPv6 bracket handling. */
    static final class HostPort {
        final String host;
        final int port;

        HostPort(String host, int port) {
            this.host = host;
            this.port = port;
        }

        static HostPort parse(String authority, int defaultPort) throws HttpError {
            String a = authority;
            int at = a.lastIndexOf('@');
            if (at >= 0) a = a.substring(at + 1); // drop userinfo
            try {
                if (a.startsWith("[")) {
                    int end = a.indexOf(']');
                    String host = a.substring(1, end);
                    String rest = a.substring(end + 1);
                    return new HostPort(host, rest.startsWith(":") ? Integer.parseInt(rest.substring(1)) : defaultPort);
                }
                int colon = a.lastIndexOf(':');
                if (colon >= 0) return new HostPort(a.substring(0, colon), Integer.parseInt(a.substring(colon + 1)));
                if (a.isEmpty()) throw new HttpError(400, "Missing host");
                return new HostPort(a, defaultPort);
            } catch (RuntimeException e) {
                throw new HttpError(400, "Bad authority: " + authority);
            }
        }

        @Override
        public String toString() {
            return (host.contains(":") ? "[" + host + "]" : host) + ":" + port;
        }
    }

    // ------------------------------------------------------------------ upstream connection handling

    /** A connection to a server or to the upstream proxy. */
    static final class Conn {
        final Socket socket;
        final InputStream in;
        final OutputStream out;
        final String key;
        boolean reused;

        Conn(Socket socket, String key) throws IOException {
            this.socket = socket;
            this.in = new BufferedInputStream(socket.getInputStream(), 16 * 1024);
            this.out = new BufferedOutputStream(socket.getOutputStream(), 16 * 1024);
            this.key = key;
        }
    }

    /** Where requests on a client connection go. */
    private abstract class Origin {
        Conn conn;

        /** Builds the exchange, or returns null when the request is addressed to the proxy itself. */
        abstract Exchange newExchange(HttpIO.RequestHead req) throws HttpError;

        abstract Conn get(Exchange ex) throws IOException;

        abstract byte[] head(Exchange ex);

        void discard(Conn c) {
            if (c != null) Upstream.closeQuietly(c.socket);
            if (conn == c) conn = null;
        }

        void close() {
            discard(conn);
        }
    }

    /** Fixed destination behind a CONNECT (intercepted TLS, or plain HTTP inside a tunnel). */
    private final class TunnelOrigin extends Origin {
        final String host;
        final int port;
        final boolean tls;

        TunnelOrigin(String host, int port, boolean tls) {
            this.host = host;
            this.port = port;
            this.tls = tls;
        }

        @Override
        Exchange newExchange(HttpIO.RequestHead req) {
            Exchange ex = new Exchange(tls ? "https" : "http", host, port, clientAddr, req);
            ex.tunnelled = true;
            return ex;
        }

        @Override
        Conn get(Exchange ex) throws IOException {
            ex.route = ctx.upstream.viaProxy(host) ? "upstream" : "direct";
            if (conn != null && !conn.socket.isClosed()) return conn;
            Socket raw = ctx.upstream.openTunnel(host, port);
            Socket s = raw;
            if (tls) {
                try {
                    s = ctx.upstream.startTls(raw, host, port);
                } catch (SSLException e) {
                    Upstream.closeQuietly(raw);
                    throw new HttpError(502, "TLS to server failed: " + e.getMessage()
                            + " (corporate TLS inspection? try --extra-ca <corp-root.pem>, --os-trust or --insecure)");
                }
            }
            conn = new Conn(s, host + ":" + port);
            return conn;
        }

        @Override
        byte[] head(Exchange ex) {
            return ex.request.toBytes(ex.path(), null);
        }
    }

    /** Plain HTTP proxy requests (absolute-form): via upstream proxy, or direct to the server. */
    private final class PlainOrigin extends Origin {
        @Override
        Exchange newExchange(HttpIO.RequestHead req) throws HttpError {
            String t = req.target;
            String authority;
            if (t.regionMatches(true, 0, "http://", 0, 7)) {
                int start = 7;
                int end = start;
                while (end < t.length() && "/?#".indexOf(t.charAt(end)) < 0) end++;
                authority = t.substring(start, end);
                String rest = t.substring(end);
                req.target = rest.isEmpty() ? "/" : rest.startsWith("/") ? rest : "/" + rest;
            } else if (t.regionMatches(true, 0, "https://", 0, 8)) {
                throw new HttpError(400, "https:// URLs must use CONNECT");
            } else {
                // origin-form: someone talks to us as a web server -> local CA download page
                return null;
            }
            HostPort hp = HostPort.parse(authority, 80);
            if (hp.host.equalsIgnoreCase("jmitm")) return null; // http://jmitm/ = local page
            if (!req.headers.contains("Host")) req.headers.add("Host", authority);
            return new Exchange("http", hp.host, hp.port, clientAddr, req);
        }

        @Override
        Conn get(Exchange ex) throws IOException {
            boolean viaProxy = ctx.upstream.viaProxy(ex.host);
            ex.route = viaProxy ? "upstream" : "direct";
            String key = viaProxy ? "proxy" : ex.host + ":" + ex.port;
            if (conn != null && (!conn.key.equals(key) || conn.socket.isClosed())) discard(conn);
            if (conn == null) {
                Socket s = viaProxy ? ctx.upstream.openProxyConnection() : ctx.upstream.connect(ex.host, ex.port);
                conn = new Conn(s, key);
            }
            return conn;
        }

        @Override
        byte[] head(Exchange ex) {
            if (ctx.upstream.viaProxy(ex.host)) {
                return ex.request.toBytes(ex.url(), ctx.upstream.proxyHeaders(ex.host));
            }
            return ex.request.toBytes(ex.path(), null);
        }
    }
}
