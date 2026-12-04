package jmitm;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/** Helpers for displaying captured bodies. */
final class Bodies {
    private Bodies() {}

    /** Undoes gzip/deflate Content-Encoding; other encodings (br, zstd) are returned unchanged. */
    static byte[] decode(String enc, byte[] data) throws IOException {
        InputStream in;
        String e = enc.toLowerCase(Locale.ROOT);
        if (e.equals("gzip") || e.equals("x-gzip")) {
            in = new GZIPInputStream(new ByteArrayInputStream(data));
        } else if (e.equals("deflate")) {
            in = new InflaterInputStream(new ByteArrayInputStream(data));
        } else {
            return data;
        }
        try (in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            in.transferTo(out);
            return out.toByteArray();
        }
    }

    static boolean canDecode(String enc) {
        if (enc == null) return true;
        String e = enc.trim().toLowerCase(Locale.ROOT);
        return e.isEmpty() || e.equals("identity") || e.equals("gzip") || e.equals("x-gzip") || e.equals("deflate");
    }

    static boolean looksBinary(byte[] b) {
        int n = Math.min(b.length, 512);
        for (int i = 0; i < n; i++) {
            int c = b[i] & 0xff;
            if (c < 0x09 || (c > 0x0d && c < 0x20 && c != 0x1b)) return true;
        }
        return false;
    }

    static boolean isTextType(String contentType) {
        if (contentType == null) return false;
        String t = contentType.toLowerCase(Locale.ROOT);
        return t.startsWith("text/") || t.contains("json") || t.contains("xml") || t.contains("javascript")
                || t.contains("x-www-form-urlencoded") || t.contains("graphql") || t.contains("yaml");
    }
}
