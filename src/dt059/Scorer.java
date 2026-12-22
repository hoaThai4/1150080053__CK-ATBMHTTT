package dt059;

import java.util.*;

/**
 * Bộ chấm Kalm Benchmark viết lại bằng Java theo đúng logic evaluation.py của tác giả
 * (dynatrace-oss/Kalm-Benchmark): ghép kết quả scanner với benchmark theo check_id + đường dẫn YAML,
 * gộp nhiều kết quả của cùng một check gốc lấy kết quả tốt nhất, bỏ cảnh báo ngoài benchmark ("extra"),
 * rồi tính F1 và coverage trên các check gốc.
 */
public final class Scorer {

    public record Result(double f1, double coverage, double precision, double recall, int tp, int fp, int fn,
                         int nChecks, int extra, Map<String, int[]> perCategory, Set<String> covered, Set<String> detected,
                         int alertsEmitted, int alertsMatched, Map<String, String> outcome) {
        public String cat(String c) { int[] v = perCategory.get(c); return v == null ? "-" : v[0] + "/" + v[1]; }
    }

    private final List<Data.Bench> bench;
    private final Map<String, List<Data.Bench>> byCheck = new HashMap<>();

    public Scorer(List<Data.Bench> bench) {
        this.bench = bench;
        for (Data.Bench b : bench) byCheck.computeIfAbsent(b.checkId(), k -> new ArrayList<>()).add(b);
    }

    public List<Data.Bench> bench() { return bench; }

    /** Hai đường dẫn khớp nếu có ít nhất một cặp phương án (tách bởi '|') trùng nhau. */
    public static boolean pathsMatch(String p1, String p2) {
        boolean n1 = p1 == null || p1.isEmpty(), n2 = p2 == null || p2.isEmpty();
        if (n1 || n2) return n1 && n2;
        if (p1.equals(p2)) return true;
        for (String a : p1.split("\\|")) for (String b : p2.split("\\|")) if (a.strip().equals(b.strip())) return true;
        return false;
    }

    /** Cảnh báo có khớp một biến thể "alert" của benchmark không (dùng làm nhãn cấp cảnh báo). */
    public boolean alertMatches(Data.Alert a) {
        if (!"alert".equals(a.got()) || a.checkId() == null) return false;
        for (Data.Bench b : byCheck.getOrDefault(a.checkId(), List.of()))
            if ("alert".equals(b.expected()) && pathsMatch(b.pathToCheck(), a.checkedPath())) return true;
        return false;
    }

    private record Row(String checkId, String bid, String expected, String got, String pathToCheck, String checkedPath, String category) {}

    public Result score(List<Data.Alert> alerts) {
        Map<String, List<Data.Alert>> sc = new HashMap<>();
        for (Data.Alert a : alerts) if (a.checkId() != null) sc.computeIfAbsent(a.checkId(), k -> new ArrayList<>()).add(a);
        Set<String> ids = new TreeSet<>(byCheck.keySet());
        ids.addAll(sc.keySet());
        List<Row> rows = new ArrayList<>();
        for (String id : ids) {
            List<Data.Bench> b = byCheck.getOrDefault(id, List.of());
            List<Data.Alert> s = sc.getOrDefault(id, List.of());
            if (b.isEmpty()) { for (Data.Alert a : s) rows.add(row(null, a)); continue; }
            if (s.isEmpty()) { for (Data.Bench x : b) rows.add(row(x, null)); continue; }
            boolean[] u1 = new boolean[b.size()], u2 = new boolean[s.size()];
            for (int i = 0; i < b.size(); i++)
                for (int j = 0; j < s.size(); j++)
                    if (pathsMatch(b.get(i).pathToCheck(), s.get(j).checkedPath())) { rows.add(row(b.get(i), s.get(j))); u1[i] = true; u2[j] = true; }
            for (int i = 0; i < b.size(); i++) if (!u1[i]) rows.add(row(b.get(i), null));
            for (int j = 0; j < s.size(); j++) if (!u2[j]) rows.add(row(null, s.get(j)));
        }
        // bỏ kết quả thừa: benchmark không kỳ vọng gì và scanner cũng không cảnh báo
        rows.removeIf(r -> r.expected == null && (r.got == null || "pass".equals(r.got)));
        int extra = 0;
        for (Row r : rows) if (r.got != null && r.expected == null) extra++;
        // gộp theo check gốc: bỏ dòng không có path_to_check, chọn kết quả "tốt nhất" (thứ tự giống pandas sort tăng dần)
        Map<String, Row> best = new TreeMap<>();
        Comparator<Row> order = Comparator.comparing((Row r) -> type(r)).thenComparing(r -> nz(r.expected)).thenComparing(r -> nz(r.got))
                .thenComparing(r -> nz(r.checkId)).thenComparing(r -> nz(r.category));
        for (Row r : rows) {
            if (r.pathToCheck == null) continue;
            Row cur = best.get(r.bid);
            if (cur == null || order.compare(r, cur) < 0) best.put(r.bid, r);
        }
        int tp = 0, fp = 0, fn = 0, n = 0, cov = 0;
        Map<String, int[]> cat = new TreeMap<>();
        Set<String> covered = new TreeSet<>(), detected = new TreeSet<>();
        Map<String, String> outcome = new TreeMap<>();
        for (Row r : best.values()) {
            if (type(r).equals("extra")) continue;
            n++;
            String got = r.got == null ? "pass" : r.got.equals("other") ? "other" : r.got;
            String exp = r.expected == null ? "pass" : r.expected;
            boolean isCov = type(r).equals("covered");
            if (isCov) { cov++; covered.add(r.bid); }
            String oc = "OTHER";
            if (exp.equals("alert") && got.equals("alert")) { tp++; detected.add(r.bid); oc = "TP"; }
            else if (exp.equals("pass") && got.equals("alert")) { fp++; oc = "FP"; }
            else if (exp.equals("alert") && got.equals("pass")) { fn++; oc = "FN"; }
            else if (exp.equals("pass") && got.equals("pass")) oc = "TN";
            outcome.put(r.bid, oc + (isCov ? "+" : ""));
            int[] c = cat.computeIfAbsent(r.category == null ? "-" : r.category, k -> new int[2]);
            if (isCov) c[0]++;
            c[1]++;
        }
        double p = tp + fp == 0 ? 0 : (double) tp / (tp + fp), rc = tp + fn == 0 ? 0 : (double) tp / (tp + fn);
        int emitted = 0, matched = 0;
        for (Data.Alert a : alerts) if ("alert".equals(a.got())) { emitted++; if (alertMatches(a)) matched++; }
        return new Result(tp == 0 ? 0 : Util.f1(p, rc), n == 0 ? 0 : (double) cov / n, p, rc, tp, fp, fn, n, extra, cat, covered, detected, emitted, matched, outcome);
    }

    private static String nz(String s) { return s == null ? "-" : s; }

    private static String type(Row r) { return r.got == null ? "missing" : r.expected == null ? "extra" : "covered"; }

    private Row row(Data.Bench b, Data.Alert a) {
        String cid = b != null ? b.checkId() : a.checkId();
        String bid = b != null ? b.benchmarkId() : Data.baseId(cid);
        return new Row(cid, bid, b == null ? null : b.expected(), a == null ? null : a.got(),
                b == null ? null : b.pathToCheck(), a == null ? null : a.checkedPath(), b == null ? null : b.category());
    }

    /** Danh sách check gốc và nhóm của chúng (dùng cho chia fold theo nhóm). */
    public List<String> baseIds() {
        return bench.stream().map(Data.Bench::benchmarkId).distinct().sorted().toList();
    }
}
