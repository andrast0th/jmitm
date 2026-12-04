package jmitm;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Command line options. */
final class Config {
    String bindHost = "127.0.0.1";
    int port = 8080;

    String upstreamHost;
    int upstreamPort;
    /** Pre-encoded "Basic xxx" value, or null. */
    String upstreamAuthHeader;
    /** Headers for the upstream proxy itself (CONNECT and plain-HTTP requests to it). Always SET. */
    final List<HeaderRules.Rule> proxyHeaders = new ArrayList<>();
    /** Rewrites of the HTTP requests themselves. */
    final List<HeaderRules.Rule> headerRules = new ArrayList<>();

    Path caDir = Path.of(System.getProperty("user.home"), ".jmitm");
    boolean intercept = true;
    final HostMatcher ignoreHosts = new HostMatcher();
    final HostMatcher directHosts = new HostMatcher();

    boolean insecureUpstream = false;
    final List<Path> extraCas = new ArrayList<>();
    boolean osTrust = false;

    Path dumpDir;
    int captureLimit = 256 * 1024;

    /** Web UI address; null = disabled. */
    String webHost = "127.0.0.1";
    int webPort = 8081;
    boolean web = true;
    int webMaxFlows = 1000;
    boolean quiet = false;

    int connectTimeoutMs = 15_000;
    int readTimeoutMs = 300_000;

    static final String USAGE = String.join("\n",
            "jmitm - intercepting HTTP(S) proxy with upstream proxy chaining",
            "",
            "Usage: java -jar jmitm-all.jar [options]",
            "",
            "  --listen [host:]port      Address to listen on (default 127.0.0.1:8080)",
            "  --upstream host:port      Send all traffic through this HTTP proxy (e.g. cntlm at 127.0.0.1:3128)",
            "  --upstream-auth user:pass Basic auth for the upstream proxy (not needed with cntlm)",
            "  --proxy-header [HOSTGLOB=]'Name: value'",
            "                            Header for the upstream proxy itself: sent on CONNECT (HTTPS) and on",
            "                            plain-HTTP requests to the proxy, e.g. 'User-Agent: Mozilla/5.0' (repeatable)",
            "  --set-header [HOSTGLOB=]'Name: value'",
            "                            Set/replace a request header before it is forwarded (repeatable)",
            "  --add-header [HOSTGLOB=]'Name: value'",
            "                            Add a request header, keeping existing values (repeatable)",
            "  --remove-header [HOSTGLOB=]Name",
            "                            Remove a request header (repeatable)",
            "  --direct HOSTGLOB         Reach matching hosts directly, bypassing --upstream (repeatable,",
            "                            comma separated ok; e.g. 'localhost,127.*,*.corp.local')",
            "  --ignore HOSTGLOB         Do not intercept TLS for matching hosts, just tunnel (repeatable)",
            "                            Use for apps with certificate pinning.",
            "  --no-intercept            Do not intercept TLS at all (plain forwarding proxy)",
            "  --ca-dir DIR              Where the CA lives (default ~/.jmitm)",
            "  --extra-ca FILE.pem       Also trust these CAs for upstream TLS (repeatable), e.g. your corporate",
            "                            TLS-inspection root",
            "  --os-trust                Also trust the OS certificate store (Windows-ROOT on Windows,",
            "                            KeychainStore-ROOT on macOS with Java 23+)",
            "  --insecure                Do not verify upstream server certificates",
            "  --dump DIR                Write every exchange (headers + bodies) as a text file into DIR",
            "  --capture BYTES           Max body bytes kept per message for UI/dumps (default 262144)",
            "  --web [host:]port         Web UI address (default 127.0.0.1:8081)",
            "  --no-web                  Disable the web UI",
            "  --web-max-flows N         Requests kept in memory for the UI (default 1000)",
            "  --quiet                   No per-request console lines",
            "  --verbose                 Debug logging",
            "  --help");

    static Config parse(String[] args) {
        Config c = new Config();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            switch (a) {
                case "--listen": {
                    String v = need(args, ++i, a);
                    int colon = v.lastIndexOf(':');
                    if (colon >= 0) {
                        c.bindHost = v.substring(0, colon);
                        c.port = Integer.parseInt(v.substring(colon + 1));
                    } else {
                        c.port = Integer.parseInt(v);
                    }
                    break;
                }
                case "--port":
                    c.port = Integer.parseInt(need(args, ++i, a));
                    break;
                case "--upstream": {
                    String v = need(args, ++i, a).replaceFirst("^https?://", "").replaceAll("/+$", "");
                    int colon = v.lastIndexOf(':');
                    if (colon < 0) throw new IllegalArgumentException("--upstream needs host:port");
                    c.upstreamHost = v.substring(0, colon);
                    c.upstreamPort = Integer.parseInt(v.substring(colon + 1));
                    break;
                }
                case "--upstream-auth":
                    c.upstreamAuthHeader = "Basic " + Base64.getEncoder()
                            .encodeToString(need(args, ++i, a).getBytes(StandardCharsets.UTF_8));
                    break;
                case "--proxy-header":
                    c.proxyHeaders.add(HeaderRules.parse(HeaderRules.Op.SET, need(args, ++i, a), a));
                    break;
                case "--set-header":
                    c.headerRules.add(HeaderRules.parse(HeaderRules.Op.SET, need(args, ++i, a), a));
                    break;
                case "--add-header":
                    c.headerRules.add(HeaderRules.parse(HeaderRules.Op.ADD, need(args, ++i, a), a));
                    break;
                case "--remove-header":
                    c.headerRules.add(HeaderRules.parse(HeaderRules.Op.REMOVE, need(args, ++i, a), a));
                    break;
                case "--direct":
                    c.directHosts.addAll(need(args, ++i, a));
                    break;
                case "--ignore":
                    c.ignoreHosts.addAll(need(args, ++i, a));
                    break;
                case "--no-intercept":
                    c.intercept = false;
                    break;
                case "--ca-dir":
                    c.caDir = Path.of(need(args, ++i, a));
                    break;
                case "--extra-ca":
                    c.extraCas.add(Path.of(need(args, ++i, a)));
                    break;
                case "--os-trust":
                    c.osTrust = true;
                    break;
                case "--insecure":
                    c.insecureUpstream = true;
                    break;
                case "--dump":
                    c.dumpDir = Path.of(need(args, ++i, a));
                    break;
                case "--capture":
                    c.captureLimit = Integer.parseInt(need(args, ++i, a));
                    break;
                case "--web": {
                    String v = need(args, ++i, a);
                    int colon = v.lastIndexOf(':');
                    if (colon >= 0) {
                        c.webHost = v.substring(0, colon);
                        c.webPort = Integer.parseInt(v.substring(colon + 1));
                    } else {
                        c.webPort = Integer.parseInt(v);
                    }
                    c.web = true;
                    break;
                }
                case "--no-web":
                    c.web = false;
                    break;
                case "--web-max-flows":
                    c.webMaxFlows = Integer.parseInt(need(args, ++i, a));
                    break;
                case "--quiet":
                    c.quiet = true;
                    break;
                case "--verbose":
                case "-v":
                    Log.verbose = true;
                    break;
                case "--help":
                case "-h":
                    System.out.println(USAGE);
                    System.exit(0);
                    break;
                default:
                    throw new IllegalArgumentException("Unknown option: " + a + "\n\n" + USAGE);
            }
        }
        return c;
    }

    private static String need(String[] args, int i, String opt) {
        if (i >= args.length) throw new IllegalArgumentException(opt + " needs a value");
        return args[i];
    }

    /** Glob host matcher: '*' matches any characters, comparison is case-insensitive. */
    static final class HostMatcher {
        private final List<Pattern> patterns = new ArrayList<>();
        final List<String> globs = new ArrayList<>();

        void addAll(String commaSeparated) {
            for (String g : commaSeparated.split(",")) {
                g = g.trim().toLowerCase(Locale.ROOT);
                if (g.isEmpty()) continue;
                globs.add(g);
                StringBuilder re = new StringBuilder();
                for (char ch : g.toCharArray()) {
                    if (ch == '*') re.append(".*");
                    else re.append(Pattern.quote(String.valueOf(ch)));
                }
                patterns.add(Pattern.compile(re.toString()));
            }
        }

        boolean matches(String host) {
            String h = host.toLowerCase(Locale.ROOT);
            for (Pattern p : patterns) if (p.matcher(h).matches()) return true;
            return false;
        }

        boolean isEmpty() {
            return patterns.isEmpty();
        }
    }
}
