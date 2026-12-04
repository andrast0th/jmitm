package jmitm;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Header rewriting configured on the command line.
 *
 * <p>Rule syntax: {@code [HOSTGLOB=]Name: value} (or just {@code [HOSTGLOB=]Name} for remove). Without a
 * host glob the rule applies to every host. Rules run in the order given.
 */
final class HeaderRules implements Interceptor {
    enum Op { SET, ADD, REMOVE }

    /** Changing these would break message framing or the proxy's connection handling. */
    private static final Set<String> FORBIDDEN = Set.of("content-length", "transfer-encoding", "connection",
            "upgrade", "te", "trailer", "keep-alive");

    static final class Rule {
        final Op op;
        final Config.HostMatcher hosts; // null = all hosts
        final String hostGlob;
        final String name;
        final String value;

        Rule(Op op, String hostGlob, String name, String value) {
            this.op = op;
            this.hostGlob = hostGlob;
            this.name = name;
            this.value = value;
            if (hostGlob != null) {
                hosts = new Config.HostMatcher();
                hosts.addAll(hostGlob);
            } else {
                hosts = null;
            }
        }

        boolean appliesTo(String host) {
            return hosts == null || hosts.matches(host);
        }

        void apply(Headers h) {
            switch (op) {
                case SET:
                    h.set(name, value);
                    break;
                case ADD:
                    h.add(name, value);
                    break;
                case REMOVE:
                    h.remove(name);
                    break;
                default:
                    throw new IllegalStateException();
            }
        }

        @Override
        public String toString() {
            String target = hostGlob != null ? " for " + hostGlob : "";
            switch (op) {
                case SET: return "set " + name + ": " + value + target;
                case ADD: return "add " + name + ": " + value + target;
                default: return "remove " + name + target;
            }
        }
    }

    static Rule parse(Op op, String spec, String option) {
        String glob = null;
        String rest = spec;
        int eq = spec.indexOf('=');
        int colon = spec.indexOf(':');
        if (eq > 0 && (colon < 0 || eq < colon)) {
            glob = spec.substring(0, eq).trim();
            rest = spec.substring(eq + 1);
        }
        String name;
        String value = null;
        if (op == Op.REMOVE) {
            name = rest.trim();
        } else {
            int c = rest.indexOf(':');
            if (c <= 0) {
                throw new IllegalArgumentException(option + " expects '[HOSTGLOB=]Name: value', got: " + spec);
            }
            name = rest.substring(0, c).trim();
            value = rest.substring(c + 1).trim();
            if (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0) {
                throw new IllegalArgumentException(option + ": header value must not contain line breaks");
            }
        }
        if (!name.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")) {
            throw new IllegalArgumentException(option + ": invalid header name '" + name + "'");
        }
        if (FORBIDDEN.contains(name.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException(option + ": " + name
                    + " cannot be changed (the proxy manages it to keep connections and message framing intact)");
        }
        return new Rule(op, glob, name, value);
    }

    private final List<Rule> rules;

    HeaderRules(List<Rule> rules) {
        this.rules = new ArrayList<>(rules);
    }

    @Override
    public void onRequest(Exchange ex) {
        for (Rule r : rules) {
            if (r.appliesTo(ex.host)) {
                r.apply(ex.requestHeaders());
                Log.debug("#" + ex.id + " " + r);
            }
        }
    }
}
