package dt059;

import java.nio.file.Path;
import java.util.*;

/** Bước 3: bộ rule KubeRules-J – chấm trên Kalm (cùng bộ chấm) và kiểm tra ngoài trên Kubernetes Goat. */
public final class Buoc3Luat {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Util.banner("BƯỚC 3 – KUBERULES-J: " + Rules.all().size() + " rule policy-as-code (CIS, PSS, NSA, MS Threat Matrix)");
        Scorer sc = new Scorer(Data.loadBench(root));
        List<Data.Obj> kalm = Data.kalmObjects(root);
        // đo thời gian quét (lặp 20 lần lấy trung vị)
        double[] ms = new double[20];
        List<Rules.Finding> fs = null;
        for (int i = 0; i < ms.length; i++) { long t0 = System.nanoTime(); fs = Rules.scan(kalm); ms[i] = (System.nanoTime() - t0) / 1e6; }
        Arrays.sort(ms);
        List<Data.Alert> al = fs.stream().map(Rules.Finding::toAlert).toList();
        Common.saveAlerts(Common.results().resolve("rules_alerts.csv"), al);
        Scorer.Result r = sc.score(al);
        List<Data.Alert> res = Data.loadScannerResults(root);
        Scorer.Result kics = sc.score(Common.only(res, List.of("kics"))), u10 = sc.score(res);
        List<List<String>> rows = new ArrayList<>();
        for (var x : List.of(Map.entry("KICS (scanner đơn tốt nhất)", kics), Map.entry("Gộp cả 10 scanner", u10), Map.entry("KubeRules-J (nhóm)", r)))
            rows.add(List.of(x.getKey(), Util.f(x.getValue().f1(), 3), Common.pct(x.getValue().coverage()), x.getValue().cat("IAM"), x.getValue().cat("Workload"),
                    x.getValue().cat("Segregation"), x.getValue().cat("DataSecurity"), x.getValue().cat("AdmissionControl"),
                    String.valueOf(x.getValue().alertsEmitted()), Common.pct(Common.alertPrecision(x.getValue()))));
        System.out.print(Util.table(List.of("Cấu hình", "F1", "Cov %", "IAM", "Workload", "Segreg.", "DataSec", "Admission", "Cảnh báo", "Đúng %"), rows));
        Set<String> onlyRules = new TreeSet<>(r.covered());
        onlyRules.removeAll(u10.covered());
        System.out.println("Check gốc chỉ KubeRules-J phủ (không scanner nào trong 10 phủ): " + onlyRules);
        System.out.printf("Thời gian quét %d đối tượng: trung vị %.1f ms (%.3f ms/đối tượng)%n", kalm.size(), ms[10], ms[10] / kalm.size());

        // ---------- Goat
        System.out.println("\nKIỂM TRA NGOÀI – Kubernetes Goat (nhãn gắn trước từ tài liệu kịch bản):");
        List<Data.Obj> goat = Data.goatObjects(root);
        List<Rules.Finding> gf = Rules.scan(goat);
        List<Data.GoatLabel> gl = Data.goatLabels(root);
        Map<String, int[]> byScen = new TreeMap<>();
        List<List<?>> csv = new ArrayList<>();
        for (Data.GoatLabel l : gl) {
            boolean hit = gf.stream().anyMatch(x -> x.obj().file().equals(l.file()) && Objects.equals(x.obj().name(), l.name()) && x.rule().issue().equals(l.issue()));
            int[] c = byScen.computeIfAbsent(l.scenario(), k -> new int[2]);
            c[1]++; if (hit) c[0]++;
            csv.add(List.of(l.file(), l.kind(), l.name(), l.issue(), l.scenario(), hit));
        }
        Util.writeCsv(Common.results().resolve("b3_goat.csv"), List.of("file", "kind", "name", "issue", "scenario", "detected"), csv);
        List<List<String>> gr = new ArrayList<>();
        for (var e : byScen.entrySet()) gr.add(List.of(e.getKey(), e.getValue()[0] + "/" + e.getValue()[1]));
        int hits = byScen.values().stream().mapToInt(x -> x[0]).sum();
        gr.add(List.of("TỔNG (recall)", hits + "/" + gl.size()));
        System.out.print(Util.table(List.of("Kịch bản Goat", "Phát hiện"), gr));
        Set<String> intendedObj = new HashSet<>();
        for (Data.GoatLabel l : gl) intendedObj.add(l.file() + "|" + l.name());
        long high = gf.stream().filter(x -> x.rule().sev() == Rules.Sev.HIGH).count();
        long highOutside = gf.stream().filter(x -> x.rule().sev() == Rules.Sev.HIGH && !intendedObj.contains(x.obj().file() + "|" + x.obj().name())).count();
        System.out.printf("Goat: %d finding trên %d đối tượng (%.1f/đối tượng); HIGH: %d, trong đó %d nằm ở đối tượng không có lỗ hổng chủ đích%n",
                gf.size(), goat.size(), (double) gf.size() / goat.size(), high, highOutside);
        Map<Rules.Sev, Long> bySev = new TreeMap<>();
        for (Rules.Finding f : gf) bySev.merge(f.rule().sev(), 1L, Long::sum);
        System.out.println("Phân bố mức: " + bySev + " – LOW/MEDIUM phần lớn là thiếu hardening (seccomp, readOnlyRootFilesystem, limits).");

        List<List<?>> sum = new ArrayList<>();
        sum.add(List.of("kalm", r.f1(), r.coverage(), r.alertsEmitted(), r.alertsMatched(), ms[10]));
        sum.add(List.of("goat", (double) hits / gl.size(), gl.size(), gf.size(), high, highOutside));
        Util.writeCsv(Common.results().resolve("b3_rules_summary.csv"), List.of("set", "f1_or_recall", "coverage_or_labels", "alerts", "matched_or_high", "ms_or_high_outside"), sum);
    }
}
