package jmitm;

import java.util.ArrayList;
import java.util.List;

/** Ordered, case-insensitive HTTP header list. Preserves original casing and order on the wire. */
public final class Headers {
    private final List<String[]> entries = new ArrayList<>();

    public String get(String name) {
        for (String[] e : entries) if (e[0].equalsIgnoreCase(name)) return e[1];
        return null;
    }

    public List<String> getAll(String name) {
        List<String> out = new ArrayList<>();
        for (String[] e : entries) if (e[0].equalsIgnoreCase(name)) out.add(e[1]);
        return out;
    }

    public void add(String name, String value) {
        entries.add(new String[] {name, value});
    }

    /** Replaces all values of {@code name} with a single value (appended if absent). */
    public void set(String name, String value) {
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i)[0].equalsIgnoreCase(name)) {
                entries.get(i)[1] = value;
                for (int j = entries.size() - 1; j > i; j--) {
                    if (entries.get(j)[0].equalsIgnoreCase(name)) entries.remove(j);
                }
                return;
            }
        }
        add(name, value);
    }

    public void remove(String name) {
        entries.removeIf(e -> e[0].equalsIgnoreCase(name));
    }

    public boolean contains(String name) {
        return get(name) != null;
    }

    /** True if any value of a comma-separated header contains {@code token} (e.g. Connection: close). */
    public boolean hasToken(String name, String token) {
        for (String v : getAll(name)) {
            for (String part : v.split(",")) {
                if (part.trim().equalsIgnoreCase(token)) return true;
            }
        }
        return false;
    }

    public List<String[]> entries() {
        return entries;
    }

    void appendTo(StringBuilder sb) {
        for (String[] e : entries) sb.append(e[0]).append(": ").append(e[1]).append("\r\n");
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        appendTo(sb);
        return sb.toString();
    }
}
