package dt059;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

/** Tiện ích chung: CSV, SHA-256, thống kê, in bảng ra console. */
public final class Util {
    private Util() {}

    // ------------------------------------------------------------------ CSV
    public static List<Map<String, String>> readCsv(Path f) throws IOException {
        String text = Files.readString(f, StandardCharsets.UTF_8);
        List<List<String>> rows = parseCsv(text);
        List<Map<String, String>> out = new ArrayList<>();
        List<String> h = null;
        for (List<String> r : rows) {
            if (r.isEmpty() || r.get(0).startsWith("#") || (r.size() == 1 && r.get(0).isEmpty())) continue;
            if (h == null) { h = r; continue; }
            Map<String, String> m = new LinkedHashMap<>();
            for (int i = 0; i < h.size(); i++) m.put(h.get(i), i < r.size() ? r.get(i) : "");
            out.add(m);
        }
        return out;
    }

    /** Đọc CSV chuẩn RFC 4180 (hỗ trợ xuống dòng trong ô có nháy kép). */
    static List<List<String>> parseCsv(String s) {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (q) {
                if (c == '"') { if (i + 1 < s.length() && s.charAt(i + 1) == '"') { cur.append('"'); i++; } else q = false; }
                else cur.append(c);
            } else if (c == '"') q = true;
            else if (c == ',') { row.add(cur.toString()); cur.setLength(0); }
            else if (c == '\n' || c == '\r') {
                if (c == '\r' && i + 1 < s.length() && s.charAt(i + 1) == '\n') i++;
                row.add(cur.toString()); cur.setLength(0); rows.add(row); row = new ArrayList<>();
            } else cur.append(c);
        }
        if (cur.length() > 0 || !row.isEmpty()) { row.add(cur.toString()); rows.add(row); }
        return rows;
    }

    public static String esc(Object v) {
        String s = v == null ? "" : String.valueOf(v);
        return (s.contains(",") || s.contains("\"") || s.contains("\n")) ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
    }

    public static void writeCsv(Path f, List<String> header, List<List<?>> rows) throws IOException {
        StringBuilder sb = new StringBuilder(String.join(",", header)).append('\n');
        for (List<?> r : rows) {
            StringJoiner j = new StringJoiner(",");
            for (Object v : r) j.add(esc(v));
            sb.append(j).append('\n');
        }
        Files.createDirectories(f.toAbsolutePath().getParent());
        Files.writeString(f, sb.toString(), StandardCharsets.UTF_8);
    }

    // ------------------------------------------------------------------ băm
    public static String sha256(byte[] b) {
        try {
            StringBuilder sb = new StringBuilder();
            for (byte x : MessageDigest.getInstance("SHA-256").digest(b)) sb.append(String.format("%02x", x));
            return sb.toString();
        } catch (Exception e) { throw new IllegalStateException(e); }
    }

    public static String sha256(Path p) throws IOException { return sha256(Files.readAllBytes(p)); }

    // ------------------------------------------------------------------ thống kê
    public static double mean(double[] x) { double s = 0; for (double v : x) s += v; return x.length == 0 ? Double.NaN : s / x.length; }

    public static double sd(double[] x) {
        if (x.length < 2) return 0;
        double m = mean(x), s = 0;
        for (double v : x) s += (v - m) * (v - m);
        return Math.sqrt(s / (x.length - 1));
    }

    public static double f1(double p, double r) { return p + r == 0 ? 0 : 2 * p * r / (p + r); }

    /** Kiểm định McNemar chính xác (hai phía) trên các cặp bất đồng b, c. */
    public static double mcnemarExact(int b, int c) {
        int n = b + c;
        if (n == 0) return 1.0;
        int k = Math.min(b, c);
        double p = 0;
        for (int i = 0; i <= k; i++) p += binom(n, i);
        p = 2 * p / Math.pow(2, n);
        return Math.min(1.0, p);
    }

    static double binom(int n, int k) {
        double r = 1;
        for (int i = 1; i <= k; i++) r = r * (n - k + i) / i;
        return r;
    }

    public static String f(double v, int d) { return Double.isNaN(v) ? "-" : String.format(Locale.US, "%." + d + "f", v); }

    // ------------------------------------------------------------------ in bảng
    public static String table(List<String> header, List<List<String>> rows) {
        int[] w = new int[header.size()];
        for (int i = 0; i < w.length; i++) w[i] = len(header.get(i));
        for (List<String> r : rows) for (int i = 0; i < w.length && i < r.size(); i++) w[i] = Math.max(w[i], len(r.get(i)));
        StringBuilder sb = new StringBuilder();
        String sep = sepLine(w);
        sb.append(sep).append(line(header, w)).append(sep);
        for (List<String> r : rows) sb.append(line(r, w));
        sb.append(sep);
        return sb.toString();
    }

    private static int len(String s) { return s == null ? 0 : s.codePointCount(0, s.length()); }

    private static String sepLine(int[] w) {
        StringBuilder sb = new StringBuilder("+");
        for (int x : w) sb.append("-".repeat(x + 2)).append('+');
        return sb.append('\n').toString();
    }

    private static String line(List<String> r, int[] w) {
        StringBuilder sb = new StringBuilder("|");
        for (int i = 0; i < w.length; i++) {
            String s = i < r.size() && r.get(i) != null ? r.get(i) : "";
            boolean num = s.matches("[-+]?[0-9.,/%±x ]+");
            String pad = " ".repeat(w[i] - len(s));
            sb.append(' ').append(num ? pad + s : s + pad).append(" |");
        }
        return sb.append('\n').toString();
    }

    public static void banner(String title) {
        String bar = "=".repeat(Math.max(60, title.length() + 4));
        System.out.println(bar + "\n  " + title + "\n" + bar);
    }

    public static Path root() {
        Path p = Path.of("").toAbsolutePath();
        while (p != null && !Files.exists(p.resolve("data/raw"))) p = p.getParent();
        if (p == null) throw new IllegalStateException("Hãy chạy từ thư mục dự án (có data/raw)");
        return p;
    }
}
