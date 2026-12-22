package dt059;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/** Phần dùng chung giữa các bước: nạp dữ liệu, đọc/ghi tập cảnh báo, các cấu hình so sánh. */
public final class Common {
    private Common() {}

    public static final long[] SEEDS = {1, 2, 3};
    public static final List<String> TOP3 = List.of("kics", "trivy", "polaris");

    public static Path root() { return Util.root(); }
    public static Path results() throws IOException { Path p = root().resolve("results"); Files.createDirectories(p); return p; }

    public static List<String> scanners(List<Data.Alert> res) { return new ArrayList<>(new TreeSet<>(res.stream().map(Data.Alert::scanner).toList())); }

    public static List<Data.Alert> only(List<Data.Alert> res, Collection<String> names) {
        return res.stream().filter(a -> names.contains(a.scanner())).toList();
    }

    public static void saveAlerts(Path f, List<Data.Alert> al) throws IOException {
        List<List<?>> rows = new ArrayList<>();
        for (Data.Alert a : al) rows.add(Arrays.asList(a.scanner(), a.checkId(), a.objName(), a.scannerCheckId(), a.scannerCheckName(), a.got(), a.checkedPath(), a.kind(), a.namespace(), a.severity()));
        Util.writeCsv(f, List.of("scanner", "check_id", "obj_name", "scanner_check_id", "scanner_check_name", "got", "checked_path", "kind", "namespace", "severity"), rows);
    }

    public static List<Data.Alert> loadAlerts(Path f) throws IOException {
        if (!Files.exists(f)) throw new IllegalStateException("Chưa có " + root().relativize(f) + " – hãy chạy các bước trước");
        List<Data.Alert> out = new ArrayList<>();
        for (Map<String, String> r : Util.readCsv(f))
            out.add(new Data.Alert(r.get("scanner"), emptyNull(r.get("check_id")), r.get("obj_name"), r.get("scanner_check_id"), r.get("scanner_check_name"),
                    r.get("got"), r.get("checked_path"), r.get("kind"), r.get("namespace"), r.get("severity")));
        return out;
    }

    static String emptyNull(String s) { return s == null || s.isEmpty() ? null : s; }

    public static double alertPrecision(Scorer.Result r) { return r.alertsEmitted() == 0 ? 0 : (double) r.alertsMatched() / r.alertsEmitted(); }

    public static final List<String> CATS = List.of("IAM", "Workload", "Segregation", "DataSecurity", "AdmissionControl", "Reliability", "Vulnerability");

    /** Bootstrap theo check gốc: KTC 95% cho chênh lệch F1 (A − B), và p một phía P(Δ ≤ 0). */
    public static double[] bootstrapF1Diff(Scorer.Result a, Scorer.Result b, int reps, long seed) {
        List<String> ids = new ArrayList<>(new TreeSet<>(a.outcome().keySet()));
        ids.retainAll(b.outcome().keySet());
        Random r = new Random(seed);
        double[] d = new double[reps];
        int le0 = 0;
        for (int k = 0; k < reps; k++) {
            int[] ca = new int[3], cb = new int[3];
            for (int i = 0; i < ids.size(); i++) {
                String id = ids.get(r.nextInt(ids.size()));
                count(a.outcome().get(id), ca);
                count(b.outcome().get(id), cb);
            }
            d[k] = f1(ca) - f1(cb);
            if (d[k] <= 0) le0++;
        }
        Arrays.sort(d);
        return new double[]{d[(int) (0.025 * reps)], d[(int) (0.975 * reps) - 1], (double) le0 / reps};
    }

    static void count(String oc, int[] c) {
        if (oc == null) return;
        if (oc.startsWith("TP")) c[0]++; else if (oc.startsWith("FP")) c[1]++; else if (oc.startsWith("FN")) c[2]++;
    }

    static double f1(int[] c) {
        if (c[0] == 0) return 0;
        double p = (double) c[0] / (c[0] + c[1]), r = (double) c[0] / (c[0] + c[2]);
        return Util.f1(p, r);
    }

    /** McNemar trên việc phủ check gốc: b = A phủ mà B không, c = B phủ mà A không. */
    public static int[] discordant(Scorer.Result a, Scorer.Result b) {
        Set<String> ids = new TreeSet<>(a.outcome().keySet());
        int x = 0, y = 0;
        for (String id : ids) {
            boolean ia = a.covered().contains(id), ib = b.covered().contains(id);
            if (ia && !ib) x++;
            if (!ia && ib) y++;
        }
        return new int[]{x, y};
    }

    public static String pct(double v) { return Util.f(100 * v, 1); }
}
