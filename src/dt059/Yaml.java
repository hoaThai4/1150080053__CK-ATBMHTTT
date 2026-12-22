package dt059;

import java.util.*;

/**
 * Bộ đọc YAML tối giản viết tay (không thư viện ngoài), đủ cho manifest Kubernetes:
 * nhiều document (---), mapping/sequence dạng khối, flow [..] {..}, chuỗi trích dẫn, block scalar | và >,
 * chú thích #. Kết quả: Map (LinkedHashMap), List, String, Long, Double, Boolean hoặc null.
 * Không hỗ trợ anchor/alias và tag (manifest trong dữ liệu không dùng).
 */
public final class Yaml {
    private record Line(int no, int indent, String text) {}

    private final List<Line> lines;
    private int pos;

    private Yaml(List<Line> lines) { this.lines = lines; }

    /** Đọc tất cả document trong một chuỗi YAML; bỏ document rỗng. */
    public static List<Object> loadAll(String src) {
        List<Object> docs = new ArrayList<>();
        List<String> raw = new ArrayList<>(Arrays.asList(src.replace("\r\n", "\n").replace('\t', ' ').split("\n", -1)));
        List<List<String>> chunks = new ArrayList<>();
        List<String> cur = new ArrayList<>();
        for (String l : raw) {
            String t = l.strip();
            if (l.startsWith("---") && (t.equals("---") || t.startsWith("--- ") || t.startsWith("---#"))) { chunks.add(cur); cur = new ArrayList<>(); continue; }
            if (t.equals("...")) continue;
            cur.add(l);
        }
        chunks.add(cur);
        int base = 0;
        for (List<String> c : chunks) {
            Object d = load(c, base);
            base += c.size() + 1;
            if (d != null) docs.add(d);
        }
        return docs;
    }

    static Object load(List<String> rawLines, int base) {
        List<Line> ls = new ArrayList<>();
        for (int i = 0; i < rawLines.size(); i++) {
            String l = rawLines.get(i);
            int ind = 0;
            while (ind < l.length() && l.charAt(ind) == ' ') ind++;
            ls.add(new Line(base + i + 1, ind, l));
        }
        Yaml y = new Yaml(ls);
        y.skipBlank();
        if (y.pos >= ls.size()) return null;
        return y.parseBlock(y.cur().indent);
    }

    private Line cur() { return lines.get(pos); }

    private static boolean isBlank(String s) {
        String t = s.strip();
        return t.isEmpty() || t.startsWith("#");
    }

    private void skipBlank() { while (pos < lines.size() && isBlank(lines.get(pos).text)) pos++; }

    /** Bỏ chú thích ở cuối dòng (dấu # đứng sau khoảng trắng, nằm ngoài dấu nháy). */
    static String stripComment(String s) {
        boolean sq = false, dq = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'' && !dq) sq = !sq;
            else if (c == '"' && !sq && (i == 0 || s.charAt(i - 1) != '\\')) dq = !dq;
            else if (c == '#' && !sq && !dq && (i == 0 || s.charAt(i - 1) == ' ')) return s.substring(0, i).stripTrailing();
        }
        return s.stripTrailing();
    }

    private Object parseBlock(int indent) {
        skipBlank();
        if (pos >= lines.size()) return null;
        Line l = cur();
        String t = stripComment(l.text).strip();
        if (t.startsWith("- ") || t.equals("-")) return parseSeq(l.indent);
        if (findKeyColon(t) >= 0) return parseMap(l.indent);
        // scalar đứng một mình (hiếm)
        pos++;
        return scalarOrFlow(t, l.no);
    }

    private List<Object> parseSeq(int indent) {
        List<Object> out = new ArrayList<>();
        while (true) {
            skipBlank();
            if (pos >= lines.size()) break;
            Line l = cur();
            String t = stripComment(l.text).strip();
            if (l.indent != indent || !(t.startsWith("- ") || t.equals("-"))) break;
            String rest = t.equals("-") ? "" : t.substring(2).strip();
            int itemIndent = l.indent + 2;
            if (rest.isEmpty()) { pos++; skipBlank(); out.add(pos < lines.size() && cur().indent > indent ? parseBlock(cur().indent) : null); continue; }
            if (rest.startsWith("- ")) {
                // sequence lồng trên cùng dòng: "- - a"
                lines.set(pos, new Line(l.no, itemIndent, " ".repeat(itemIndent) + rest));
                out.add(parseSeq(itemIndent));
                continue;
            }
            int kc = findKeyColon(rest);
            if (kc >= 0 && !rest.startsWith("{") && !rest.startsWith("[")) {
                // mapping bắt đầu ngay sau "- "
                int col = l.text.indexOf(rest);
                lines.set(pos, new Line(l.no, col, " ".repeat(col) + rest));
                out.add(parseMap(col));
                continue;
            }
            pos++;
            if (rest.startsWith("|") || rest.startsWith(">")) { out.add(blockScalar(rest, indent)); continue; }
            out.add(scalarOrFlow(rest, l.no));
        }
        return out;
    }

    private Map<String, Object> parseMap(int indent) {
        Map<String, Object> out = new LinkedHashMap<>();
        while (true) {
            skipBlank();
            if (pos >= lines.size()) break;
            Line l = cur();
            if (l.indent != indent) break;
            String t = stripComment(l.text).strip();
            if (t.startsWith("- ")) break;
            int kc = findKeyColon(t);
            if (kc < 0) throw new IllegalArgumentException("Dòng " + l.no + ": thiếu dấu ':' – " + t);
            String key = unquote(t.substring(0, kc).strip());
            String rest = t.substring(kc + 1).strip();
            pos++;
            if (rest.isEmpty()) {
                skipBlank();
                if (pos < lines.size()) {
                    Line n = cur();
                    String nt = stripComment(n.text).strip();
                    if (n.indent > indent || (n.indent == indent && (nt.startsWith("- ") || nt.equals("-")))) {
                        out.put(key, parseBlock(n.indent));
                        continue;
                    }
                }
                out.put(key, null);
            } else if (rest.startsWith("|") || rest.startsWith(">")) {
                out.put(key, blockScalar(rest, indent));
            } else if ((rest.startsWith("[") && !balanced(rest)) || (rest.startsWith("{") && !balanced(rest))) {
                // flow trải nhiều dòng
                StringBuilder sb = new StringBuilder(rest);
                while (pos < lines.size() && !balanced(sb.toString())) { sb.append(' ').append(stripComment(cur().text).strip()); pos++; }
                out.put(key, scalarOrFlow(sb.toString(), l.no));
            } else {
                out.put(key, scalarOrFlow(rest, l.no));
            }
        }
        return out;
    }

    private String blockScalar(String header, int parentIndent) {
        boolean literal = header.startsWith("|");
        boolean strip = header.contains("-"), keep = header.contains("+");
        List<String> body = new ArrayList<>();
        int bodyIndent = -1;
        while (pos < lines.size()) {
            Line l = cur();
            if (l.text.strip().isEmpty()) { body.add(""); pos++; continue; }
            if (l.indent <= parentIndent) break;
            if (bodyIndent < 0) bodyIndent = l.indent;
            if (l.indent < bodyIndent) break;
            body.add(l.text.substring(bodyIndent));
            pos++;
        }
        while (!body.isEmpty() && body.get(body.size() - 1).isEmpty() && !keep) body.remove(body.size() - 1);
        String s;
        if (literal) s = String.join("\n", body);
        else {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < body.size(); i++) {
                String b = body.get(i);
                if (i > 0) sb.append(b.isEmpty() || body.get(i - 1).isEmpty() ? "\n" : " ");
                sb.append(b);
            }
            s = sb.toString();
        }
        return strip ? s : s + "\n";
    }

    /** Vị trí dấu ':' tách khóa (theo sau bởi khoảng trắng hoặc hết dòng, ngoài nháy/ngoặc), -1 nếu không có. */
    static int findKeyColon(String t) {
        boolean sq = false, dq = false;
        int depth = 0;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c == '\'' && !dq) sq = !sq;
            else if (c == '"' && !sq && (i == 0 || t.charAt(i - 1) != '\\')) dq = !dq;
            else if (!sq && !dq) {
                if (c == '[' || c == '{') depth++;
                else if (c == ']' || c == '}') depth--;
                else if (c == ':' && depth == 0 && (i + 1 == t.length() || t.charAt(i + 1) == ' ')) return i;
            }
        }
        return -1;
    }

    static boolean balanced(String s) {
        int d = 0; boolean sq = false, dq = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'' && !dq) sq = !sq;
            else if (c == '"' && !sq) dq = !dq;
            else if (!sq && !dq) { if (c == '[' || c == '{') d++; else if (c == ']' || c == '}') d--; }
        }
        return d == 0;
    }

    // ------------------------------------------------------------------ flow & scalar
    static Object scalarOrFlow(String s, int lineNo) {
        s = s.strip();
        if (s.startsWith("[") || s.startsWith("{")) {
            int[] p = {0};
            Object v = flow(s, p);
            return v;
        }
        return scalar(s);
    }

    private static Object flow(String s, int[] p) {
        skipWs(s, p);
        char c = s.charAt(p[0]);
        if (c == '[') {
            p[0]++;
            List<Object> l = new ArrayList<>();
            while (true) {
                skipWs(s, p);
                if (s.charAt(p[0]) == ']') { p[0]++; return l; }
                l.add(flow(s, p));
                skipWs(s, p);
                if (s.charAt(p[0]) == ',') p[0]++;
            }
        }
        if (c == '{') {
            p[0]++;
            Map<String, Object> m = new LinkedHashMap<>();
            while (true) {
                skipWs(s, p);
                if (s.charAt(p[0]) == '}') { p[0]++; return m; }
                String k = String.valueOf(flowAtom(s, p, true));
                skipWs(s, p);
                if (s.charAt(p[0]) == ':') p[0]++;
                skipWs(s, p);
                Object v = (s.charAt(p[0]) == ',' || s.charAt(p[0]) == '}') ? null : flow(s, p);
                m.put(k, v);
                skipWs(s, p);
                if (s.charAt(p[0]) == ',') p[0]++;
            }
        }
        return flowAtom(s, p, false);
    }

    private static Object flowAtom(String s, int[] p, boolean key) {
        skipWs(s, p);
        char c = s.charAt(p[0]);
        if (c == '"' || c == '\'') {
            int start = p[0]++;
            while (p[0] < s.length()) {
                char d = s.charAt(p[0]);
                if (d == '\\' && c == '"') { p[0] += 2; continue; }
                if (d == c) { if (c == '\'' && p[0] + 1 < s.length() && s.charAt(p[0] + 1) == '\'') { p[0] += 2; continue; } p[0]++; break; }
                p[0]++;
            }
            return unquote(s.substring(start, p[0]));
        }
        int start = p[0];
        while (p[0] < s.length()) {
            char d = s.charAt(p[0]);
            if (d == ',' || d == ']' || d == '}' || (key && d == ':')) break;
            p[0]++;
        }
        String tok = s.substring(start, p[0]).strip();
        return key ? tok : scalar(tok);
    }

    private static void skipWs(String s, int[] p) { while (p[0] < s.length() && Character.isWhitespace(s.charAt(p[0]))) p[0]++; }

    static String unquote(String s) {
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            String b = s.substring(1, s.length() - 1);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < b.length(); i++) {
                char c = b.charAt(i);
                if (c == '\\' && i + 1 < b.length()) {
                    char n = b.charAt(++i);
                    sb.append(switch (n) { case 'n' -> '\n'; case 't' -> '\t'; case '"' -> '"'; case '\\' -> '\\'; case '/' -> '/'; default -> n; });
                } else sb.append(c);
            }
            return sb.toString();
        }
        if (s.length() >= 2 && s.startsWith("'") && s.endsWith("'")) return s.substring(1, s.length() - 1).replace("''", "'");
        return s;
    }

    static Object scalar(String s) {
        if (s.startsWith("\"") || s.startsWith("'")) return unquote(s);
        switch (s) {
            case "", "~", "null", "Null", "NULL": return null;
            case "true", "True", "TRUE": return Boolean.TRUE;
            case "false", "False", "FALSE": return Boolean.FALSE;
            default:
        }
        if (s.matches("[-+]?\\d+")) { try { return Long.parseLong(s); } catch (NumberFormatException e) { return s; } }
        if (s.matches("[-+]?(\\d+\\.\\d*|\\.\\d+)([eE][-+]?\\d+)?")) return Double.parseDouble(s);
        return s;
    }

    // ------------------------------------------------------------------ ghi YAML (dùng cho bản manifest đã sửa)
    public static String dump(Object o) {
        StringBuilder sb = new StringBuilder();
        dump(o, 0, sb, false);
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static void dump(Object o, int ind, StringBuilder sb, boolean inSeq) {
        String pad = " ".repeat(ind);
        if (o instanceof Map<?, ?> m) {
            if (m.isEmpty()) { sb.append("{}\n"); return; }
            boolean first = true;
            for (var e : ((Map<String, Object>) m).entrySet()) {
                if (!(first && inSeq)) sb.append(pad);
                first = false;
                sb.append(quoteKey(e.getKey())).append(':');
                Object v = e.getValue();
                if (v instanceof Map<?, ?> mm && !mm.isEmpty()) { sb.append('\n'); dump(v, ind + 2, sb, false); }
                else if (v instanceof List<?> l && !l.isEmpty()) { sb.append('\n'); dump(v, ind, sb, false); }
                else { sb.append(' '); dumpScalar(v, sb); sb.append('\n'); }
            }
        } else if (o instanceof List<?> l) {
            if (l.isEmpty()) { sb.append("[]\n"); return; }
            for (Object v : l) {
                sb.append(pad).append("- ");
                if (v instanceof Map<?, ?> mm && !mm.isEmpty()) dump(v, ind + 2, sb, true);
                else if (v instanceof List<?> ll && !ll.isEmpty()) { sb.append('\n'); dump(v, ind + 2, sb, false); }
                else { dumpScalar(v, sb); sb.append('\n'); }
            }
        } else { sb.append(pad); dumpScalar(o, sb); sb.append('\n'); }
    }

    private static String quoteKey(String k) { return k.matches("[A-Za-z0-9_./\\-]+") ? k : "\"" + k.replace("\"", "\\\"") + "\""; }

    private static void dumpScalar(Object v, StringBuilder sb) {
        if (v == null) sb.append("null");
        else if (v instanceof Map<?, ?>) sb.append("{}");
        else if (v instanceof List<?>) sb.append("[]");
        else if (v instanceof String s) {
            Object back = scalar(s);
            boolean plain = back instanceof String && s.equals(back) && !s.isEmpty() && s.matches("[A-Za-z0-9_./@:\\-][A-Za-z0-9_./@:\\- ]*") && !s.contains(": ") && !s.endsWith(":") && !s.endsWith(" ");
            sb.append(plain ? s : "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"");
        } else sb.append(v);
    }
}
