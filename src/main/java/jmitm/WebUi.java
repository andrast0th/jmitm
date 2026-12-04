package jmitm;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Browser UI: keeps the last N flows in memory and serves them over a small JSON API, with live updates
 * pushed as Server-Sent Events. Uses only the JDK's built-in HTTP server; the page has no external assets.
 */
final class WebUi implements Interceptor {
    private final Config cfg;
    private final CertAuthority ca;
    private final AtomicLong flowIds = new AtomicLong();
    /** Insertion-ordered; guarded by itself. */
    private final LinkedHashMap<Long, Flow> flows = new LinkedHashMap<>();
    private final ConcurrentHashMap<Long, Flow> byExchange = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<BlockingQueue<String>> listeners = new CopyOnWriteArrayList<>();
    private byte[] indexHtml;
    private HttpServer server;

    WebUi(Config cfg, CertAuthority ca) {
        this.cfg = cfg;
        this.ca = ca;
    }

    /** One row in the UI: an HTTP exchange, or a tunnel that was not decrypted. */
    static final class Flow {
        final long id;
        final Exchange ex;
        final long startMs;
        // tunnel-only
        String client;
        String host;
        int port;
        String note;
        boolean failed;

        Flow(long id, Exchange ex) {
            this.id = id;
            this.ex = ex;
            this.startMs = ex != null ? ex.startMillis : System.currentTimeMillis();
        }
    }

    void start() throws IOException {
        try (InputStream in = WebUi.class.getResourceAsStream("/web/index.html")) {
            if (in == null) throw new IOException("web/index.html missing from the jar");
            indexHtml = in.readAllBytes();
        }
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName(cfg.webHost), cfg.webPort), 64);
        AtomicInteger n = new AtomicInteger();
        server.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "jmitm-web-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        }));
        server.createContext("/", this::handle);
        server.start();
        if (!isLoopback(cfg.webHost)) {
            Log.warn("Web UI is reachable from the network (" + cfg.webHost + "). It shows cookies, tokens and "
                    + "bodies of all intercepted traffic, with no authentication.");
        }
    }

    // ------------------------------------------------------------------ Interceptor callbacks

    @Override
    public void onRequest(Exchange ex) {
        Flow f = flowFor(ex);
        publish(f);
    }

    @Override
    public void onResponse(Exchange ex) {
        publish(flowFor(ex));
    }

    @Override
    public void onComplete(Exchange ex) {
        Flow f = flowFor(ex);
        byExchange.remove(ex.id);
        publish(f);
    }

    @Override
    public void onTunnel(String client, String host, int port, String note, boolean failed) {
        Flow f = new Flow(flowIds.incrementAndGet(), null);
        f.client = client;
        f.host = host;
        f.port = port;
        f.note = note;
        f.failed = failed;
        add(f);
        publish(f);
    }

    private Flow flowFor(Exchange ex) {
        return byExchange.computeIfAbsent(ex.id, k -> {
            Flow f = new Flow(flowIds.incrementAndGet(), ex);
            add(f);
            return f;
        });
    }

    private void add(Flow f) {
        synchronized (flows) {
            flows.put(f.id, f);
            Iterator<Flow> it = flows.values().iterator();
            while (flows.size() > cfg.webMaxFlows && it.hasNext()) {
                Flow old = it.next();
                if (old.ex != null) byExchange.remove(old.ex.id);
                it.remove();
            }
        }
    }

    private void publish(Flow f) {
        if (listeners.isEmpty()) return;
        String msg;
        try {
            msg = "event: flow\ndata: " + summary(f) + "\n\n";
        } catch (RuntimeException e) { // concurrent header mutation; next update will carry the state
            return;
        }
        broadcast(msg);
    }

    private void broadcast(String msg) {
        for (BlockingQueue<String> q : listeners) {
            if (!q.offer(msg)) {
                listeners.remove(q); // slow client: drop it, it reconnects and reloads
                q.clear();
                q.offer("event: reset\ndata: {}\n\n");
            }
        }
    }

    // ------------------------------------------------------------------ HTTP handling

    private void handle(HttpExchange h) throws IOException {
        try {
            if (!hostAllowed(h)) {
                send(h, 403, "text/plain", "Forbidden host".getBytes(StandardCharsets.UTF_8));
                return;
            }
            String path = h.getRequestURI().getPath();
            String method = h.getRequestMethod();
            if (path.equals("/") || path.equals("/index.html")) {
                send(h, 200, "text/html; charset=utf-8", indexHtml);
            } else if (path.equals("/api/events")) {
                events(h);
            } else if (path.equals("/api/rules") && method.equals("GET")) {
                send(h, 200, "application/json", rulesJson().getBytes(StandardCharsets.UTF_8));
            } else if (path.equals("/api/flows") && method.equals("GET")) {
                send(h, 200, "application/json", listJson().getBytes(StandardCharsets.UTF_8));
            } else if (path.equals("/api/clear") && method.equals("POST")) {
                // Custom header forces a CORS preflight, so other websites cannot trigger this.
                if (h.getRequestHeaders().getFirst("X-Jmitm") == null) {
                    send(h, 400, "text/plain", "missing X-Jmitm header".getBytes(StandardCharsets.UTF_8));
                    return;
                }
                synchronized (flows) {
                    flows.clear();
                }
                broadcast("event: clear\ndata: {}\n\n");
                send(h, 204, null, null);
            } else if (path.startsWith("/api/flows/")) {
                flowEndpoint(h, path.substring("/api/flows/".length()));
            } else if (path.equals("/ca.pem")) {
                send(h, 200, "application/x-pem-file", Files.readAllBytes(ca.pemPath));
            } else if (path.equals("/ca.cer")) {
                send(h, 200, "application/x-x509-ca-cert", Files.readAllBytes(ca.derPath));
            } else {
                send(h, 404, "text/plain", "Not found".getBytes(StandardCharsets.UTF_8));
            }
        } catch (IOException e) {
            Log.debug("web: " + e);
        } finally {
            h.close();
        }
    }

    private void flowEndpoint(HttpExchange h, String rest) throws IOException {
        String[] parts = rest.split("/");
        Flow f;
        try {
            long id = Long.parseLong(parts[0]);
            synchronized (flows) {
                f = flows.get(id);
            }
        } catch (NumberFormatException e) {
            f = null;
        }
        if (f == null) {
            send(h, 404, "application/json", "{\"error\":\"not found\"}".getBytes(StandardCharsets.UTF_8));
            return;
        }
        if (parts.length == 1) {
            send(h, 200, "application/json", detail(f).getBytes(StandardCharsets.UTF_8));
        } else if (parts.length == 3 && parts[1].equals("body") && f.ex != null) {
            rawBody(h, f.ex, parts[2].equals("request"));
        } else {
            send(h, 404, "text/plain", "Not found".getBytes(StandardCharsets.UTF_8));
        }
    }

    /** Serves a captured body. Only images are served with their real type; everything else as a download. */
    private void rawBody(HttpExchange h, Exchange ex, boolean request) throws IOException {
        Headers headers = request ? ex.requestHeaders() : ex.responseHeaders();
        HttpIO.Capture cap = request ? ex.requestBody : ex.responseBody;
        if (headers == null || cap == null) {
            send(h, 404, "text/plain", "No body".getBytes(StandardCharsets.UTF_8));
            return;
        }
        byte[] data = cap.bytes();
        String enc = headers.get("Content-Encoding");
        if (enc != null && !cap.truncated()) {
            try {
                data = Bodies.decode(enc.trim(), data);
            } catch (IOException ignored) {
                // keep raw
            }
        }
        String ct = headers.get("Content-Type");
        String lower = ct != null ? ct.toLowerCase(Locale.ROOT) : "";
        boolean image = lower.startsWith("image/") && !lower.contains("svg");
        String name = (request ? "request-" : "response-") + ex.id + ".bin";
        h.getResponseHeaders().set("Content-Security-Policy", "sandbox; default-src 'none'");
        if (!image) h.getResponseHeaders().set("Content-Disposition", "attachment; filename=" + name);
        send(h, 200, image ? ct : "application/octet-stream", data);
    }

    private void events(HttpExchange h) throws IOException {
        BlockingQueue<String> q = new LinkedBlockingQueue<>(10_000);
        h.getResponseHeaders().set("Content-Type", "text/event-stream; charset=utf-8");
        h.getResponseHeaders().set("Cache-Control", "no-cache");
        h.sendResponseHeaders(200, 0);
        listeners.add(q);
        OutputStream out = h.getResponseBody();
        try {
            out.write("event: hello\ndata: {}\n\n".getBytes(StandardCharsets.UTF_8));
            out.flush();
            while (true) {
                String msg = q.poll(15, TimeUnit.SECONDS);
                if (msg == null) msg = ": ping\n\n";
                out.write(msg.getBytes(StandardCharsets.UTF_8));
                // batch whatever else is queued
                String more;
                int batched = 0;
                while (batched++ < 500 && (more = q.poll()) != null) out.write(more.getBytes(StandardCharsets.UTF_8));
                out.flush();
                if (msg.startsWith("event: reset")) return;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            listeners.remove(q);
        }
    }

    private boolean hostAllowed(HttpExchange h) {
        // Defends against DNS rebinding: only answer requests addressed to the configured name/loopback.
        if (cfg.webHost.equals("0.0.0.0") || cfg.webHost.equals("::")) return true;
        String host = h.getRequestHeaders().getFirst("Host");
        if (host == null) return false;
        String name = host.startsWith("[") ? host.substring(0, host.indexOf(']') + 1)
                : host.contains(":") ? host.substring(0, host.lastIndexOf(':')) : host;
        name = name.toLowerCase(Locale.ROOT);
        return name.equals("localhost") || name.equals("127.0.0.1") || name.equals("[::1]")
                || name.equals(cfg.webHost.toLowerCase(Locale.ROOT));
    }

    private static boolean isLoopback(String host) {
        try {
            return InetAddress.getByName(host).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }

    private static void send(HttpExchange h, int status, String type, byte[] body) throws IOException {
        if (type != null) h.getResponseHeaders().set("Content-Type", type);
        h.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        h.getResponseHeaders().set("Cache-Control", "no-store");
        if (body == null) {
            h.sendResponseHeaders(status, -1);
            return;
        }
        h.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        if (body.length > 0) h.getResponseBody().write(body);
    }

    // ------------------------------------------------------------------ JSON

    private String listJson() {
        List<Flow> copy;
        synchronized (flows) {
            copy = new ArrayList<>(flows.values());
        }
        StringBuilder sb = new StringBuilder(copy.size() * 300 + 2).append('[');
        boolean first = true;
        for (Flow f : copy) {
            String s;
            try {
                s = summary(f);
            } catch (RuntimeException e) {
                continue;
            }
            if (!first) sb.append(',');
            sb.append(s);
            first = false;
        }
        return sb.append(']').toString();
    }

    private static String state(Flow f) {
        if (f.ex == null) return f.failed ? "error" : "tunnel";
        Exchange ex = f.ex;
        if (ex.error != null) return "error";
        if (ex.completed) return "done";
        return ex.response != null ? "receiving" : "pending";
    }

    private String summary(Flow f) {
        Json j = new Json();
        j.num("id", f.id).num("start", f.startMs).str("state", state(f));
        if (f.ex == null) {
            j.str("kind", "tunnel").str("method", "CONNECT").str("scheme", "tunnel").str("host", f.host)
                    .num("port", f.port).str("path", "").str("url", f.host + ":" + f.port)
                    .str("client", f.client).str("note", f.note);
            return j.end();
        }
        Exchange ex = f.ex;
        j.str("kind", "http").str("method", ex.method()).str("scheme", ex.scheme).str("host", ex.host)
                .num("port", ex.port).str("path", ex.path()).str("url", ex.url()).str("client", ex.client)
                .str("route", ex.route).str("error", ex.error)
                .num("reqSize", ex.requestBodySize()).num("respSize", ex.responseBodySize());
        if (ex.response != null) {
            j.num("status", ex.status()).str("reason", ex.response.reason)
                    .str("contentType", ex.response.headers.get("Content-Type"));
        }
        if (ex.completed || ex.error != null) j.num("duration", ex.durationMillis());
        if (ex.syntheticResponse != null) j.bool("synthetic", true);
        if (headersModified(ex)) j.bool("modified", true);
        return j.end();
    }

    private static boolean headersModified(Exchange ex) {
        List<String[]> orig = ex.originalRequestHeaders;
        if (orig == null) return false;
        List<String[]> now = new ArrayList<>(ex.request.headers.entries());
        if (orig.size() != now.size()) return true;
        for (int i = 0; i < orig.size(); i++) {
            if (!orig.get(i)[0].equalsIgnoreCase(now.get(i)[0]) || !orig.get(i)[1].equals(now.get(i)[1])) return true;
        }
        return false;
    }

    /** What the upstream proxy saw for this request; credentials masked. Null if it went direct. */
    private String upstreamJson(Exchange ex) {
        if (!"upstream".equals(ex.route)) return null;
        // Requests inside a CONNECT tunnel: the proxy only saw the CONNECT. Plain HTTP: it saw the whole request.
        boolean connect = ex.tunnelled;
        String authority = (ex.host.contains(":") ? "[" + ex.host + "]" : ex.host) + ":" + ex.port;
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"proxy\":").append(Json.quote(cfg.upstreamHost + ":" + cfg.upstreamPort));
        sb.append(",\"mode\":").append(Json.quote(connect ? "connect" : "forward"));
        sb.append(",\"line\":").append(Json.quote(connect
                ? "CONNECT " + authority + " HTTP/1.1"
                : ex.method() + " " + ex.url() + " " + ex.request.version));
        sb.append(",\"headers\":[");
        List<String[]> hs = new ArrayList<>();
        if (connect) {
            hs.add(new String[] {"Host", authority, "base"});
            hs.add(new String[] {"Proxy-Connection", "Keep-Alive", "base"});
        }
        for (HeaderRules.Rule r : cfg.proxyHeaders) {
            if (r.appliesTo(ex.host)) hs.add(new String[] {r.name, r.value, "rule"});
        }
        if (cfg.upstreamAuthHeader != null) {
            hs.add(new String[] {"Proxy-Authorization", "Basic \u2022\u2022\u2022\u2022\u2022\u2022", "auth"});
        }
        // later entries with the same name replace earlier ones (set semantics)
        LinkedHashMap<String, String[]> merged = new LinkedHashMap<>();
        for (String[] h : hs) merged.put(h[0].toLowerCase(Locale.ROOT), h);
        boolean first = true;
        for (String[] h : merged.values()) {
            if (!first) sb.append(',');
            sb.append('[').append(Json.quote(h[0])).append(',').append(Json.quote(h[1])).append(',')
                    .append(Json.quote(h[2])).append(']');
            first = false;
        }
        return sb.append("]}").toString();
    }

    private static void headerArray(StringBuilder sb, List<String[]> headers) {
        sb.append('[');
        boolean first = true;
        for (String[] e : headers) {
            if (!first) sb.append(',');
            sb.append('[').append(Json.quote(e[0])).append(',').append(Json.quote(e[1])).append(']');
            first = false;
        }
        sb.append(']');
    }

    private String rulesJson() {
        StringBuilder sb = new StringBuilder("{\"requestRules\":[");
        boolean first = true;
        for (HeaderRules.Rule r : cfg.headerRules) {
            if (!first) sb.append(',');
            sb.append(ruleJson(r));
            first = false;
        }
        sb.append("],\"proxyHeaders\":[");
        first = true;
        for (HeaderRules.Rule r : cfg.proxyHeaders) {
            if (!first) sb.append(',');
            sb.append(ruleJson(r));
            first = false;
        }
        sb.append("],\"upstream\":").append(cfg.upstreamHost != null
                ? Json.quote(cfg.upstreamHost + ":" + cfg.upstreamPort) : "null");
        sb.append(",\"upstreamAuth\":").append(cfg.upstreamAuthHeader != null);
        sb.append(",\"intercept\":").append(cfg.intercept);
        sb.append(",\"direct\":");
        globArray(sb, cfg.directHosts.globs);
        sb.append(",\"ignore\":");
        globArray(sb, cfg.ignoreHosts.globs);
        return sb.append('}').toString();
    }

    private static String ruleJson(HeaderRules.Rule r) {
        return new Json().str("op", r.op.name().toLowerCase(Locale.ROOT)).str("hosts", r.hostGlob)
                .str("name", r.name).str("value", r.value).end();
    }

    private static void globArray(StringBuilder sb, List<String> globs) {
        sb.append('[');
        for (int i = 0; i < globs.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(Json.quote(globs.get(i)));
        }
        sb.append(']');
    }

    private String detail(Flow f) {
        String s = summary(f);
        if (f.ex == null) return s;
        Exchange ex = f.ex;
        StringBuilder sb = new StringBuilder(s.substring(0, s.length() - 1));
        sb.append(",\"request\":");
        message(sb, ex.request.version, ex.request.headers, ex.requestBody);
        if (headersModified(ex)) {
            sb.append(",\"originalRequestHeaders\":");
            headerArray(sb, ex.originalRequestHeaders);
        }
        String up = upstreamJson(ex);
        if (up != null) sb.append(",\"upstreamProxy\":").append(up);
        if (ex.response != null) {
            sb.append(",\"response\":");
            message(sb, ex.response.version, ex.response.headers, ex.responseBody);
        }
        return sb.append('}').toString();
    }

    private void message(StringBuilder sb, String version, Headers headers, HttpIO.Capture cap) {
        sb.append("{\"version\":").append(Json.quote(version)).append(",\"headers\":[");
        boolean first = true;
        for (String[] e : new ArrayList<>(headers.entries())) {
            if (!first) sb.append(',');
            sb.append('[').append(Json.quote(e[0])).append(',').append(Json.quote(e[1])).append(']');
            first = false;
        }
        sb.append("],\"body\":");
        body(sb, headers, cap);
        sb.append('}');
    }

    private void body(StringBuilder sb, Headers headers, HttpIO.Capture cap) {
        Json j = new Json();
        long total = cap != null ? cap.total : 0;
        j.num("size", total);
        if (cap == null || total == 0) {
            sb.append(j.str("kind", "empty").end());
            return;
        }
        byte[] data = cap.bytes();
        boolean truncated = cap.truncated();
        j.num("captured", data.length).bool("truncated", truncated);
        String enc = headers.get("Content-Encoding");
        if (enc != null) {
            j.str("encoding", enc);
            if (!truncated && Bodies.canDecode(enc)) {
                try {
                    data = Bodies.decode(enc.trim(), data);
                    j.bool("decoded", true).num("decodedSize", data.length);
                } catch (IOException e) {
                    j.str("decodeError", e.toString());
                }
            } else {
                j.bool("decoded", false);
            }
        }
        boolean encodedLeft = enc != null && !Bodies.canDecode(enc);
        String ct = headers.get("Content-Type");
        if (!encodedLeft && (Bodies.isTextType(ct) || !Bodies.looksBinary(data))) {
            j.str("kind", "text").str("text", new String(data, StandardCharsets.UTF_8));
        } else {
            int n = Math.min(data.length, 4096);
            byte[] head = new byte[n];
            System.arraycopy(data, 0, head, 0, n);
            j.str("kind", "binary").str("base64Head", Base64.getEncoder().encodeToString(head));
        }
        sb.append(j.end());
    }

    /** Minimal JSON object writer. */
    static final class Json {
        private final StringBuilder sb = new StringBuilder("{");
        private boolean first = true;

        private Json key(String k) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(k).append("\":");
            return this;
        }

        Json str(String k, String v) {
            if (v == null) return this;
            key(k).sb.append(quote(v));
            return this;
        }

        Json num(String k, long v) {
            key(k).sb.append(v);
            return this;
        }

        Json bool(String k, boolean v) {
            key(k).sb.append(v);
            return this;
        }

        String end() {
            return sb.append('}').toString();
        }

        static String quote(String s) {
            if (s == null) return "null";
            StringBuilder q = new StringBuilder(s.length() + 2).append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"': q.append("\\\""); break;
                    case '\\': q.append("\\\\"); break;
                    case '\n': q.append("\\n"); break;
                    case '\r': q.append("\\r"); break;
                    case '\t': q.append("\\t"); break;
                    default:
                        if (c < 0x20 || c == 0x2028 || c == 0x2029 || (Character.isSurrogate(c) && !validSurrogate(s, i))) {
                            q.append(String.format("\\u%04x", (int) c));
                        } else {
                            q.append(c);
                        }
                }
            }
            return q.append('"').toString();
        }

        private static boolean validSurrogate(String s, int i) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) return i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1));
            return i > 0 && Character.isHighSurrogate(s.charAt(i - 1));
        }
    }
}
