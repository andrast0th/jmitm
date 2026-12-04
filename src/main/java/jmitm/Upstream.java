package jmitm;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/** Outbound side: direct connections, tunnels through the upstream proxy, and server-side TLS. */
final class Upstream {
    private final Config cfg;
    private final SSLSocketFactory tlsFactory;

    Upstream(Config cfg) throws IOException, GeneralSecurityException {
        this.cfg = cfg;
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {cfg.insecureUpstream ? new TrustAll() : buildTrust(cfg)}, null);
        this.tlsFactory = ctx.getSocketFactory();
    }

    /** True if requests for this host go through the upstream proxy. */
    boolean viaProxy(String host) {
        return cfg.upstreamHost != null && !cfg.directHosts.matches(host);
    }

    /** A raw TCP connection to host:port, either direct or via an HTTP CONNECT tunnel. */
    Socket openTunnel(String host, int port) throws IOException {
        if (!viaProxy(host)) {
            Log.debug("connect direct " + host + ":" + port);
            return connect(host, port);
        }
        Socket s = openProxyConnection();
        try {
            String authority = (host.contains(":") ? "[" + host + "]" : host) + ":" + port;
            Headers h = new Headers();
            h.add("Host", authority);
            h.add("Proxy-Connection", "Keep-Alive");
            for (String[] o : proxyHeaders(host)) h.set(o[0], o[1]);
            StringBuilder req = new StringBuilder()
                    .append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
            h.appendTo(req);
            req.append("\r\n");
            OutputStream out = s.getOutputStream();
            out.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
            out.flush();
            // Read the answer unbuffered so no tunnel bytes are swallowed.
            InputStream in = s.getInputStream();
            HttpIO.ResponseHead resp = HttpIO.readResponse(in);
            if (resp == null) throw new IOException("Upstream proxy closed connection on CONNECT " + authority);
            if (resp.status / 100 != 2) {
                String hint = resp.status == 407
                        ? " (proxy authentication required: is cntlm running and configured with your credentials?)"
                        : "";
                throw new UpstreamException("Upstream proxy refused CONNECT " + authority + ": "
                        + resp.status + " " + resp.reason + hint, resp.status);
            }
            Log.debug("tunnel via upstream to " + authority + " established");
            return s;
        } catch (IOException e) {
            closeQuietly(s);
            throw e;
        }
    }

    /** A TCP connection to the upstream proxy itself (for plain-HTTP absolute-form requests). */
    Socket openProxyConnection() throws IOException {
        try {
            return connect(cfg.upstreamHost, cfg.upstreamPort);
        } catch (IOException e) {
            throw new IOException("Cannot reach upstream proxy " + cfg.upstreamHost + ":" + cfg.upstreamPort
                    + ": " + e.getMessage(), e);
        }
    }

    /** Headers to send to the upstream proxy for a request to {@code host}: --proxy-header and credentials. */
    List<String[]> proxyHeaders(String host) {
        List<String[]> out = new ArrayList<>();
        for (HeaderRules.Rule r : cfg.proxyHeaders) {
            if (r.appliesTo(host)) out.add(new String[] {r.name, r.value});
        }
        if (cfg.upstreamAuthHeader != null) out.add(new String[] {"Proxy-Authorization", cfg.upstreamAuthHeader});
        return out;
    }

    Socket connect(String host, int port) throws IOException {
        Socket s = new Socket();
        try {
            s.setTcpNoDelay(true);
            s.connect(new InetSocketAddress(host, port), cfg.connectTimeoutMs);
            s.setSoTimeout(cfg.readTimeoutMs);
            return s;
        } catch (IOException e) {
            closeQuietly(s);
            throw e;
        }
    }

    /** Starts TLS to the real server over an already connected socket, verifying its certificate. */
    SSLSocket startTls(Socket raw, String host, int port) throws IOException {
        SSLSocket tls = (SSLSocket) tlsFactory.createSocket(raw, host, port, true);
        SSLParameters p = tls.getSSLParameters();
        p.setApplicationProtocols(new String[] {"http/1.1"});
        if (!CertAuthority.isIpLiteral(host)) p.setServerNames(List.of(new SNIHostName(host)));
        if (!cfg.insecureUpstream) p.setEndpointIdentificationAlgorithm("HTTPS");
        tls.setSSLParameters(p);
        tls.startHandshake();
        return tls;
    }

    static void closeQuietly(java.io.Closeable c) {
        if (c == null) return;
        try {
            c.close();
        } catch (IOException ignored) {
            // ignore
        }
    }

    /** JDK default CAs + --extra-ca files + optionally the OS store, merged into one trust manager. */
    private static TrustManager buildTrust(Config cfg) throws IOException, GeneralSecurityException {
        KeyStore merged = KeyStore.getInstance(KeyStore.getDefaultType());
        merged.load(null, null);
        int n = 0;
        TrustManagerFactory def = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        def.init((KeyStore) null);
        for (TrustManager tm : def.getTrustManagers()) {
            if (tm instanceof X509TrustManager) {
                for (X509Certificate c : ((X509TrustManager) tm).getAcceptedIssuers()) {
                    merged.setCertificateEntry("jdk-" + n++, c);
                }
            }
        }
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        for (Path p : cfg.extraCas) {
            try (InputStream in = new BufferedInputStream(Files.newInputStream(p))) {
                Collection<? extends java.security.cert.Certificate> certs = cf.generateCertificates(in);
                for (java.security.cert.Certificate c : certs) merged.setCertificateEntry("extra-" + n++, c);
                Log.info("Trusting " + certs.size() + " extra CA cert(s) from " + p);
            }
        }
        if (cfg.osTrust) n = addOsStore(merged, n);
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(merged);
        return tmf.getTrustManagers()[0];
    }

    private static int addOsStore(KeyStore merged, int n) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        List<String> types = new ArrayList<>();
        if (os.contains("win")) types.add("Windows-ROOT");
        if (os.contains("mac")) {
            types.add("KeychainStore-ROOT"); // Java 23+: system + admin trusted roots
            types.add("KeychainStore");
        }
        for (String type : types) {
            try {
                KeyStore ks = KeyStore.getInstance(type);
                ks.load(null, null);
                int before = n;
                for (Enumeration<String> e = ks.aliases(); e.hasMoreElements(); ) {
                    java.security.cert.Certificate c = ks.getCertificate(e.nextElement());
                    if (c != null) merged.setCertificateEntry("os-" + n++, c);
                }
                Log.info("Trusting " + (n - before) + " cert(s) from OS store " + type);
            } catch (Exception e) {
                Log.debug("OS trust store " + type + " unavailable: " + e);
            }
        }
        return n;
    }

    static final class UpstreamException extends IOException {
        final int status;

        UpstreamException(String msg, int status) {
            super(msg);
            this.status = status;
        }
    }

    /** --insecure */
    private static final class TrustAll extends X509ExtendedTrustManager {
        public void checkClientTrusted(X509Certificate[] c, String a) {}
        public void checkServerTrusted(X509Certificate[] c, String a) {}
        public void checkClientTrusted(X509Certificate[] c, String a, Socket s) {}
        public void checkServerTrusted(X509Certificate[] c, String a, Socket s) {}
        public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) {}
        public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) {}
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
