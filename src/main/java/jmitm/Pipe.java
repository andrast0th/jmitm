package jmitm;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import javax.net.ssl.SSLSocket;

/** Bidirectional byte relay used for non-intercepted tunnels and WebSocket upgrades. */
final class Pipe {
    private Pipe() {}

    static void run(Socket a, InputStream aIn, OutputStream aOut, Socket b, InputStream bIn, OutputStream bOut) {
        Thread back = new Thread(() -> copy(bIn, aOut, a, b), "jmitm-pipe");
        back.setDaemon(true);
        back.start();
        copy(aIn, bOut, b, a);
        try {
            back.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            close(a);
            close(b);
        }
    }

    /** Copies until EOF, then half-closes {@code dst} (or fully closes both if half-close is impossible). */
    private static void copy(InputStream in, OutputStream out, Socket dst, Socket src) {
        byte[] buf = new byte[32 * 1024];
        try {
            int r;
            while ((r = in.read(buf)) != -1) {
                out.write(buf, 0, r);
                out.flush();
            }
            out.flush();
            if (dst instanceof SSLSocket || src instanceof SSLSocket) {
                close(dst);
                close(src);
            } else {
                try {
                    dst.shutdownOutput();
                } catch (IOException e) {
                    close(dst);
                    close(src);
                }
            }
        } catch (IOException e) {
            close(dst);
            close(src);
        }
    }

    private static void close(Closeable c) {
        Upstream.closeQuietly(c);
    }
}
