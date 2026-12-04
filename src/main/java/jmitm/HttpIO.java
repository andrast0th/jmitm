package jmitm;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/** Minimal HTTP/1.x wire parsing and body framing. */
final class HttpIO {
    private HttpIO() {}

    static final int MAX_LINE = 64 * 1024;
    static final int MAX_HEADERS = 200;

    /** Head of an HTTP request. */
    static final class RequestHead {
        String method;
        String target;
        String version;
        final Headers headers = new Headers();

        /**
         * Serializes the head. {@code overrides} (name, value pairs; e.g. proxy credentials) replace headers of
         * the same name on the wire only: they are never stored in the exchange, so dumps and the UI do not
         * show them.
         */
        byte[] toBytes(String targetOverride, java.util.List<String[]> overrides) {
            StringBuilder sb = new StringBuilder(256);
            sb.append(method).append(' ').append(targetOverride != null ? targetOverride : target)
                    .append(' ').append(version).append("\r\n");
            if (overrides == null || overrides.isEmpty()) {
                headers.appendTo(sb);
            } else {
                Headers copy = new Headers();
                for (String[] e : headers.entries()) copy.add(e[0], e[1]);
                for (String[] o : overrides) copy.set(o[0], o[1]);
                copy.appendTo(sb);
            }
            sb.append("\r\n");
            return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        }
    }

    /** Head of an HTTP response. */
    static final class ResponseHead {
        String version;
        int status;
        String reason;
        final Headers headers = new Headers();

        byte[] toBytes() {
            StringBuilder sb = new StringBuilder(256);
            sb.append(version).append(' ').append(status);
            if (reason != null && !reason.isEmpty()) sb.append(' ').append(reason);
            sb.append("\r\n");
            headers.appendTo(sb);
            sb.append("\r\n");
            return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        }
    }

    enum Framing { NONE, LENGTH, CHUNKED, UNTIL_CLOSE }

    /** Reads a CRLF (or LF) terminated line. Returns null on clean EOF before any byte. */
    static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        int b;
        boolean any = false;
        while ((b = in.read()) != -1) {
            any = true;
            if (b == '\n') break;
            if (buf.size() >= MAX_LINE) throw new IOException("HTTP line too long");
            buf.write(b);
        }
        if (!any) return null;
        if (b == -1) throw new EOFException("Unexpected EOF in HTTP line");
        byte[] bytes = buf.toByteArray();
        int len = bytes.length;
        if (len > 0 && bytes[len - 1] == '\r') len--;
        return new String(bytes, 0, len, StandardCharsets.ISO_8859_1);
    }

    static void readHeaders(InputStream in, Headers h) throws IOException {
        int count = 0;
        String line;
        while (true) {
            line = readLine(in);
            if (line == null) throw new EOFException("Unexpected EOF in headers");
            if (line.isEmpty()) return;
            if (++count > MAX_HEADERS) throw new IOException("Too many headers");
            if ((line.charAt(0) == ' ' || line.charAt(0) == '\t') && !h.entries().isEmpty()) {
                // obsolete line folding: append to previous value
                String[] last = h.entries().get(h.entries().size() - 1);
                last[1] = last[1] + " " + line.trim();
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) throw new IOException("Malformed header line: " + line);
            h.add(line.substring(0, colon).trim(), line.substring(colon + 1).trim());
        }
    }

    /** Returns null on clean EOF (client closed keep-alive connection). */
    static RequestHead readRequest(InputStream in) throws IOException {
        String line;
        do {
            line = readLine(in);
            if (line == null) return null;
        } while (line.isEmpty()); // tolerate stray CRLFs between requests
        String[] parts = line.split(" ");
        if (parts.length != 3 || !parts[2].startsWith("HTTP/")) {
            throw new IOException("Malformed request line: " + abbreviate(line));
        }
        RequestHead r = new RequestHead();
        r.method = parts[0];
        r.target = parts[1];
        r.version = parts[2];
        readHeaders(in, r.headers);
        return r;
    }

    /** Returns null on EOF before the status line. */
    static ResponseHead readResponse(InputStream in) throws IOException {
        String line = readLine(in);
        if (line == null) return null;
        if (!line.startsWith("HTTP/")) throw new IOException("Malformed status line: " + abbreviate(line));
        ResponseHead r = new ResponseHead();
        int sp1 = line.indexOf(' ');
        if (sp1 < 0) throw new IOException("Malformed status line: " + abbreviate(line));
        int sp2 = line.indexOf(' ', sp1 + 1);
        r.version = line.substring(0, sp1);
        try {
            r.status = Integer.parseInt(sp2 < 0 ? line.substring(sp1 + 1).trim() : line.substring(sp1 + 1, sp2));
        } catch (NumberFormatException e) {
            throw new IOException("Malformed status line: " + abbreviate(line));
        }
        r.reason = sp2 < 0 ? "" : line.substring(sp2 + 1);
        readHeaders(in, r.headers);
        return r;
    }

    static long contentLength(Headers h) throws IOException {
        String v = h.get("Content-Length");
        if (v == null) return -1;
        try {
            // "Content-Length: 5, 5" is technically allowed if all values agree
            String first = v.split(",")[0].trim();
            long n = Long.parseLong(first);
            if (n < 0) throw new NumberFormatException();
            return n;
        } catch (NumberFormatException e) {
            throw new IOException("Invalid Content-Length: " + v);
        }
    }

    static Framing requestFraming(RequestHead r) throws IOException {
        if (r.headers.contains("Transfer-Encoding")) {
            if (r.headers.hasToken("Transfer-Encoding", "chunked")) return Framing.CHUNKED;
            throw new IOException("Unsupported request Transfer-Encoding: " + r.headers.get("Transfer-Encoding"));
        }
        return contentLength(r.headers) > 0 ? Framing.LENGTH : Framing.NONE;
    }

    static Framing responseFraming(String requestMethod, ResponseHead r) throws IOException {
        if ("HEAD".equalsIgnoreCase(requestMethod)) return Framing.NONE;
        if (r.status / 100 == 1 || r.status == 204 || r.status == 304) return Framing.NONE;
        if ("CONNECT".equalsIgnoreCase(requestMethod) && r.status / 100 == 2) return Framing.NONE;
        if (r.headers.contains("Transfer-Encoding")) {
            return r.headers.hasToken("Transfer-Encoding", "chunked") ? Framing.CHUNKED : Framing.UNTIL_CLOSE;
        }
        long len = contentLength(r.headers);
        if (len == 0) return Framing.NONE;
        return len > 0 ? Framing.LENGTH : Framing.UNTIL_CLOSE;
    }

    /** Copies a message body with the given framing, keeping the wire format unchanged. */
    static long copyBody(InputStream in, OutputStream out, Framing framing, long contentLength, Capture cap)
            throws IOException {
        switch (framing) {
            case NONE:
                return 0;
            case LENGTH:
                return copyFixed(in, out, contentLength, cap);
            case CHUNKED:
                return copyChunked(in, out, cap);
            case UNTIL_CLOSE:
                return copyUntilClose(in, out, cap);
            default:
                throw new IllegalStateException();
        }
    }

    /** Reads and discards a body (used when an interceptor answers a request itself). */
    static void drainBody(InputStream in, Framing framing, long contentLength) throws IOException {
        copyBody(in, OutputStream.nullOutputStream(), framing, contentLength, null);
    }

    static long copyFixed(InputStream in, OutputStream out, long n, Capture cap) throws IOException {
        byte[] buf = new byte[16 * 1024];
        long left = n;
        while (left > 0) {
            int r = in.read(buf, 0, (int) Math.min(buf.length, left));
            if (r < 0) throw new EOFException("Body truncated: " + (n - left) + " of " + n + " bytes");
            out.write(buf, 0, r);
            if (cap != null) cap.write(buf, 0, r);
            left -= r;
        }
        return n;
    }

    static long copyChunked(InputStream in, OutputStream out, Capture cap) throws IOException {
        long total = 0;
        while (true) {
            String sizeLine = readLine(in);
            if (sizeLine == null) throw new EOFException("EOF in chunked body");
            out.write((sizeLine + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            long size;
            try {
                size = Long.parseLong(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Bad chunk size: " + abbreviate(sizeLine));
            }
            if (size == 0) {
                // trailers until empty line
                while (true) {
                    String t = readLine(in);
                    if (t == null) throw new EOFException("EOF in chunked trailers");
                    out.write((t + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
                    if (t.isEmpty()) return total;
                }
            }
            copyFixed(in, out, size, cap);
            total += size;
            String end = readLine(in);
            if (end == null || !end.isEmpty()) throw new IOException("Missing CRLF after chunk");
            out.write('\r');
            out.write('\n');
        }
    }

    static long copyUntilClose(InputStream in, OutputStream out, Capture cap) throws IOException {
        byte[] buf = new byte[16 * 1024];
        long total = 0;
        int r;
        while ((r = in.read(buf)) != -1) {
            out.write(buf, 0, r);
            if (cap != null) cap.write(buf, 0, r);
            total += r;
        }
        return total;
    }

    static boolean keepAlive(String version, Headers h) {
        if (h.hasToken("Connection", "close")) return false;
        if ("HTTP/1.0".equals(version)) return h.hasToken("Connection", "keep-alive");
        return true;
    }

    static String abbreviate(String s) {
        return s.length() > 200 ? s.substring(0, 200) + "..." : s;
    }

    /** Keeps the first {@code limit} bytes of a body for logging/dumping while it streams through. */
    static final class Capture {
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        private final int limit;
        long total;

        Capture(int limit) {
            this.limit = limit;
        }

        void write(byte[] b, int off, int len) {
            total += len;
            int room = limit - buf.size();
            if (room > 0) buf.write(b, off, Math.min(room, len));
        }

        byte[] bytes() {
            return buf.toByteArray();
        }

        boolean truncated() {
            return total > buf.size();
        }
    }
}
