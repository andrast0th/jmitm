package jmitm;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;

public final class Main {
    private Main() {}

    public static void main(String[] args) throws Exception {
        Config cfg;
        try {
            cfg = Config.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            System.exit(2);
            return;
        }

        CertAuthority ca = new CertAuthority(cfg.caDir);
        MitmKeyManager km = new MitmKeyManager(ca);
        SSLContext serverCtx = SSLContext.getInstance("TLS");
        serverCtx.init(new KeyManager[] {km}, null, null);
        Upstream upstream = new Upstream(cfg);

        List<Interceptor> interceptors = new ArrayList<>();
        if (!cfg.headerRules.isEmpty()) {
            interceptors.add(new HeaderRules(cfg.headerRules)); // first, so Java interceptors can still override
            for (HeaderRules.Rule r : cfg.headerRules) Log.info("Header rule: " + r);
        }
        for (HeaderRules.Rule r : cfg.proxyHeaders) Log.info("Proxy header: " + r);
        for (Interceptor i : ServiceLoader.load(Interceptor.class)) {
            interceptors.add(i);
            Log.info("Loaded interceptor " + i.getClass().getName());
        }
        interceptors.add(new TrafficLogger(!cfg.quiet, cfg.dumpDir)); // after user hooks: sees final state
        WebUi web = null;
        if (cfg.web) {
            web = new WebUi(cfg, ca);
            interceptors.add(web);
        }

        ProxyContext ctx = new ProxyContext(cfg, ca, km, serverCtx.getSocketFactory(), upstream, interceptors);

        AtomicInteger threadNo = new AtomicInteger();
        ExecutorService pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "jmitm-conn-" + threadNo.incrementAndGet());
            t.setDaemon(true);
            return t;
        });

        try (ServerSocket server = new ServerSocket()) {
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(InetAddress.getByName(cfg.bindHost), cfg.port), 512);
            Log.info("jmitm listening on " + cfg.bindHost + ":" + cfg.port);
            Log.info("Upstream: " + (cfg.upstreamHost != null ? cfg.upstreamHost + ":" + cfg.upstreamPort : "none (direct)"));
            Log.info("TLS interception: " + (cfg.intercept ? "on" : "off"));
            if (web != null) {
                web.start();
                Log.info("Web UI: http://" + (cfg.webHost.equals("0.0.0.0") ? "localhost" : cfg.webHost) + ":" + cfg.webPort + "/");
            }
            Log.info("CA certificate to trust: " + ca.pemPath + "  (or browse http://jmitm/ through the proxy)");
            while (true) {
                Socket s = server.accept();
                pool.execute(new ClientHandler(s, ctx));
            }
        }
    }
}
