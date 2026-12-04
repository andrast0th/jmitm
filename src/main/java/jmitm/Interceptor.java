package jmitm;

/**
 * Hook into intercepted traffic (the equivalent of a mitmproxy addon).
 *
 * <p>Register implementations in {@code src/main/resources/META-INF/services/jmitm.Interceptor} (one fully
 * qualified class name per line); they are loaded with {@link java.util.ServiceLoader} at startup.
 * Callbacks run on the connection's thread; keep them fast and thread-safe.
 */
public interface Interceptor {
    /** Before the request is sent upstream. Modify headers/path, or call {@link Exchange#respond}. */
    default void onRequest(Exchange ex) {}

    /** After the response head arrived, before it is sent to the client. Modify status/headers. */
    default void onResponse(Exchange ex) {}

    /** After the exchange finished (or failed; see {@link Exchange#error()}). Captured bodies available. */
    default void onComplete(Exchange ex) {}

    /**
     * A CONNECT that is not decrypted (--ignore, --no-intercept, non-HTTP) or that failed before any
     * request could be read (e.g. the client rejected our certificate).
     */
    default void onTunnel(String client, String host, int port, String note, boolean failed) {}
}
