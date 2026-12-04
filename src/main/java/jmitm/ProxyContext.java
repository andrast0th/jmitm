package jmitm;

import java.util.List;
import javax.net.ssl.SSLSocketFactory;

/** Shared, immutable state for all connections. */
final class ProxyContext {
    final Config cfg;
    final CertAuthority ca;
    final MitmKeyManager keyManager;
    final SSLSocketFactory serverTls;
    final Upstream upstream;
    final List<Interceptor> interceptors;

    ProxyContext(Config cfg, CertAuthority ca, MitmKeyManager keyManager, SSLSocketFactory serverTls,
            Upstream upstream, List<Interceptor> interceptors) {
        this.cfg = cfg;
        this.ca = ca;
        this.keyManager = keyManager;
        this.serverTls = serverTls;
        this.upstream = upstream;
        this.interceptors = interceptors;
    }

    void onRequest(Exchange ex) {
        for (Interceptor i : interceptors) {
            try {
                i.onRequest(ex);
            } catch (RuntimeException e) {
                Log.warn(i.getClass().getSimpleName() + ".onRequest failed: " + e);
            }
            if (ex.syntheticResponse != null) return;
        }
    }

    void onResponse(Exchange ex) {
        for (Interceptor i : interceptors) {
            try {
                i.onResponse(ex);
            } catch (RuntimeException e) {
                Log.warn(i.getClass().getSimpleName() + ".onResponse failed: " + e);
            }
        }
    }

    void tunnel(String client, String host, int port, String note, boolean failed) {
        for (Interceptor i : interceptors) {
            try {
                i.onTunnel(client, host, port, note, failed);
            } catch (RuntimeException e) {
                Log.warn(i.getClass().getSimpleName() + ".onTunnel failed: " + e);
            }
        }
    }

    void complete(Exchange ex) {
        if (ex.completed) return;
        ex.completed = true;
        for (Interceptor i : interceptors) {
            try {
                i.onComplete(ex);
            } catch (RuntimeException e) {
                Log.warn(i.getClass().getSimpleName() + ".onComplete failed: " + e);
            }
        }
    }
}
