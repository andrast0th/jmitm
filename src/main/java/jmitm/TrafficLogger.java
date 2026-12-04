package jmitm;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

/** Built-in interceptor: one console line per exchange, and optional full dumps to a directory. */
final class TrafficLogger implements Interceptor {
    private static final DateTimeFormatter FILE_TS = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private final boolean console;
    private final Path dumpDir;

    TrafficLogger(boolean console, Path dumpDir) throws IOException {
        this.console = console;
        this.dumpDir = dumpDir;
        if (dumpDir != null) Files.createDirectories(dumpDir);
    }

    @Override
    public void onComplete(Exchange ex) {
        if (console) {
            String status = ex.error() != null ? "ERR" : Integer.toString(ex.status());
            String line = String.format("#%-5d %s %-6s %s  %s %dms",
                    ex.id, status, ex.method(), ex.url(), size(ex.responseBodySize()), ex.durationMillis());
            if (ex.error() != null) line += "  (" + ex.error() + ")";
            Log.traffic(line);
        }
        if (dumpDir != null) dump(ex);
    }

    private void dump(Exchange ex) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(ex.url()).append("\n# client ").append(ex.client)
                .append(", ").append(ex.durationMillis()).append(" ms\n\n");
        sb.append(ex.method()).append(' ').append(ex.path()).append(' ').append(ex.request.version).append('\n');
        sb.append(ex.requestHeaders()).append('\n');
        appendBody(sb, ex.requestBodyCapture(), ex.requestBodySize(), ex.requestHeaders());
        sb.append("\n\n");
        if (ex.response != null) {
            sb.append(ex.response.version).append(' ').append(ex.status()).append(' ')
                    .append(ex.response.reason).append('\n');
            sb.append(ex.responseHeaders()).append('\n');
            appendBody(sb, ex.responseBodyCapture(), ex.responseBodySize(), ex.responseHeaders());
        }
        if (ex.error() != null) sb.append("\n\n# ERROR: ").append(ex.error()).append('\n');
        String name = String.format("%s-%06d-%s.txt", LocalDateTime.now().format(FILE_TS), ex.id,
                ex.host.replaceAll("[^A-Za-z0-9.-]", "_"));
        try {
            Files.writeString(dumpDir.resolve(name), sb, StandardCharsets.UTF_8);
        } catch (IOException e) {
            Log.warn("Cannot write dump " + name + ": " + e.getMessage());
        }
    }

    private static void appendBody(StringBuilder sb, byte[] captured, long total, Headers h) {
        if (total == 0) return;
        byte[] body = captured;
        boolean complete = captured.length == total;
        String enc = h.get("Content-Encoding");
        if (enc != null && complete) {
            try {
                body = Bodies.decode(enc.trim(), captured);
            } catch (IOException ignored) {
                // leave raw
            }
        }
        if (Bodies.looksBinary(body)) {
            sb.append("[binary body, ").append(total).append(" bytes]");
        } else {
            sb.append(new String(body, StandardCharsets.UTF_8));
        }
        if (!complete) sb.append("\n[... truncated, ").append(total).append(" bytes total]");
    }



    static String size(long n) {
        if (n < 1024) return n + "B";
        if (n < 1024 * 1024) return String.format("%.1fkB", n / 1024.0);
        return String.format("%.1fMB", n / (1024.0 * 1024));
    }
}
