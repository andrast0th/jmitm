package jmitm.examples;

import jmitm.Exchange;
import jmitm.Interceptor;

/**
 * Example addon. Not active by default: to enable it, create
 * src/main/resources/META-INF/services/jmitm.Interceptor containing the line
 * {@code jmitm.examples.ExampleInterceptor} and rebuild.
 */
public class ExampleInterceptor implements Interceptor {
    @Override
    public void onRequest(Exchange ex) {
        // Add a header to every request
        ex.requestHeaders().set("X-Debug-Via", "jmitm");

        // Block a host
        if (ex.host.endsWith("doubleclick.net")) {
            ex.respond(403, "text/plain", "blocked by jmitm");
        }

        // Mock an endpoint
        if (ex.host.equals("api.example.com") && ex.path().startsWith("/v1/health")) {
            ex.respond(200, "application/json", "{\"status\":\"mocked\"}");
        }
    }

    @Override
    public void onResponse(Exchange ex) {
        // Strip HSTS so you can test plain http, tweak caching, etc.
        ex.responseHeaders().remove("Strict-Transport-Security");
    }

    @Override
    public void onComplete(Exchange ex) {
        if (ex.status() >= 500) System.out.println("Server error from " + ex.url());
    }
}
