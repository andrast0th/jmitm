package jmitm;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicLong;

/**
 * One request/response pair, handed to {@link Interceptor}s.
 *
 * <p>Heads (method, target, headers, status) are mutable in the callbacks. Bodies stream through the
 * proxy and are not buffered; only the first {@code --capture} bytes are kept for logging/dumps.
 */
public final class Exchange {
    private static final AtomicLong IDS = new AtomicLong();

    public final long id = IDS.incrementAndGet();
    public final String scheme;
    public final String host;
    public final int port;
    public final String client;
    public final long startMillis = System.currentTimeMillis();
    final long startNanos = System.nanoTime();
    /** "upstream" or "direct" once a server connection was chosen. */
    volatile String route;
    long endNanos;

    final HttpIO.RequestHead request;
    HttpIO.ResponseHead response;

    HttpIO.Capture requestBody;
    HttpIO.Capture responseBody;
    String error;
    boolean completed;
    /** True when the request arrived inside a CONNECT tunnel (the upstream proxy only saw the CONNECT). */
    boolean tunnelled;
    /** Request headers as received from the client, before header rules and interceptors ran. */
    java.util.List<String[]> originalRequestHeaders;

    /** Set by {@link #respond} to answer without contacting the server. */
    HttpIO.ResponseHead syntheticResponse;
    byte[] syntheticBody;

    Exchange(String scheme, String host, int port, String client, HttpIO.RequestHead request) {
        this.scheme = scheme;
        this.host = host;
        this.port = port;
        this.client = client;
        this.request = request;
    }

    // ---- request ----

    public String method() {
        return request.method;
    }

    /** Path + query (origin-form). */
    public String path() {
        String t = request.target;
        if (t.startsWith("http://") || t.startsWith("https://")) {
            int slash = t.indexOf('/', t.indexOf("://") + 3);
            return slash < 0 ? "/" : t.substring(slash);
        }
        return t;
    }

    public void setPath(String pathAndQuery) {
        request.target = pathAndQuery;
    }

    public String url() {
        boolean defaultPort = ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        String h = host.contains(":") ? "[" + host + "]" : host;
        return scheme + "://" + h + (defaultPort ? "" : ":" + port) + path();
    }

    public Headers requestHeaders() {
        return request.headers;
    }

    // ---- response (null in onRequest) ----

    public int status() {
        return response != null ? response.status : 0;
    }

    public void setStatus(int status, String reason) {
        response.status = status;
        response.reason = reason;
    }

    public Headers responseHeaders() {
        return response != null ? response.headers : null;
    }

    // ---- captured bodies (available in onComplete) ----

    public byte[] requestBodyCapture() {
        return requestBody != null ? requestBody.bytes() : new byte[0];
    }

    public byte[] responseBodyCapture() {
        return responseBody != null ? responseBody.bytes() : new byte[0];
    }

    public long requestBodySize() {
        return requestBody != null ? requestBody.total : 0;
    }

    public long responseBodySize() {
        return responseBody != null ? responseBody.total : 0;
    }

    public String route() {
        return route;
    }

    public String requestVersion() {
        return request.version;
    }

    public String reason() {
        return response != null ? response.reason : null;
    }

    public boolean isComplete() {
        return completed;
    }

    public String error() {
        return error;
    }

    public long durationMillis() {
        return ((endNanos != 0 ? endNanos : System.nanoTime()) - startNanos) / 1_000_000;
    }

    /** Short-circuit from {@code onRequest}: answer the client directly, the server is never contacted. */
    public void respond(int status, String contentType, String body) {
        respond(status, contentType, body.getBytes(StandardCharsets.UTF_8));
    }

    public void respond(int status, String contentType, byte[] body) {
        HttpIO.ResponseHead r = new HttpIO.ResponseHead();
        r.version = "HTTP/1.1";
        r.status = status;
        r.reason = Reason.of(status);
        r.headers.add("Content-Type", contentType);
        r.headers.add("Content-Length", Integer.toString(body.length));
        r.headers.add("X-Jmitm", "synthetic");
        syntheticResponse = r;
        syntheticBody = body;
    }

    static final class Reason {
        static String of(int s) {
            switch (s) {
                case 200: return "OK";
                case 204: return "No Content";
                case 301: return "Moved Permanently";
                case 302: return "Found";
                case 400: return "Bad Request";
                case 403: return "Forbidden";
                case 404: return "Not Found";
                case 500: return "Internal Server Error";
                case 502: return "Bad Gateway";
                case 503: return "Service Unavailable";
                case 504: return "Gateway Timeout";
                default: return "";
            }
        }
    }
}
