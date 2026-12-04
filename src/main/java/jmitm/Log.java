package jmitm;

import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/** Tiny stdout logger (no logging framework dependency). */
final class Log {
    private Log() {}

    static volatile boolean verbose = false;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("HH:mm:ss.SSS");

    static void info(String msg) {
        print("INFO ", msg);
    }

    static void warn(String msg) {
        print("WARN ", msg);
    }

    static void debug(String msg) {
        if (verbose) print("DEBUG", msg);
    }

    static void traffic(String msg) {
        print("     ", msg);
    }

    private static void print(String level, String msg) {
        String line = LocalTime.now().format(TS) + " " + level + " " + msg;
        synchronized (System.out) {
            System.out.println(line);
        }
    }
}
