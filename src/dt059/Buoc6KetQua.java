package dt059;

import java.nio.file.Path;
import java.util.*;

/** Bước 6: tổng hợp – bảng so sánh, kiểm định (bootstrap theo check gốc, McNemar), phân tích lỗi, chi phí. */
public final class Buoc6KetQua {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Path out = Common.results();
        Util.banner("BƯỚC 6 – KẾT QUẢ TỔNG HỢP (cùng bộ chấm Kalm, cùng dữ liệu)");
        Scorer sc = new Scorer(Data.loadBench(root));
        List<Data.Alert> res = Data.loadScannerResults(root);
        List<Data.Alert> rules = Common.loadAlerts(out.resolve("rules_alerts.csv"));
        List<List<Data.Alert>> meta = new ArrayList<>();
        for (long s : Common.SEEDS) meta.add(Common.loadAlerts(out.resolve("meta_kept_seed" + s + ".csv")));

        Map<String, Scorer.Result> cfg = new LinkedHashMap<>();
        cfg.put("KICS (tốt nhất trong bài báo)", sc.score(Common.only(res, List.of("kics"))));
        cfg.put("Trivy", sc.score(Common.only(res, List.of("trivy"))));
        cfg.put("Gộp thô KICS+Trivy+Polaris", sc.score(Common.only(res, Common.TOP3)));
        cfg.put("Gộp thô cả 10 scanner", sc.score(res));
        cfg.put("KubeRules-J (rule Java)", sc.score(rules));
        List<Scorer.Result> metaR = new ArrayList<>(), hyR = new ArrayList<>();
        for (List<Data.Alert> m : meta) {
            metaR.add(sc.score(m));
            List<Data.Alert> h = new ArrayList<>(m); h.addAll(rules);
            hyR.add(sc.score(h));
        }
        cfg.put("Mô hình gộp có học (seed 1)", metaR.get(0));
        cfg.put("LAI: gộp có học + rule Java (seed 1)", hyR.get(0));
        List<Data.Alert> ur = new ArrayList<>(res); ur.addAll(rules);
        cfg.put("Gộp thô 10 scanner + rule Java", sc.score(ur));

        List<List<String>> rows = new ArrayList<>();
        List<List<?>> csv = new ArrayList<>();
        for (var e : cfg.entrySet()) {
            Scorer.Result r = e.getValue();
            rows.add(List.of(e.getKey(), Util.f(r.f1(), 3), Common.pct(r.coverage()), r.cat("IAM"), r.cat("Workload"), r.cat("Segregation"),
                    r.cat("DataSecurity"), r.cat("AdmissionControl"), String.valueOf(r.alertsEmitted()), Common.pct(Common.alertPrecision(r))));
            csv.add(List.of(e.getKey(), r.f1(), r.coverage(), r.precision(), r.recall(), r.cat("IAM"), r.cat("Workload"), r.cat("Segregation"),
                    r.cat("DataSecurity"), r.cat("AdmissionControl"), r.cat("Reliability"), r.alertsEmitted(), r.alertsMatched()));
        }
        System.out.println("Bảng 1. So sánh trên Kalm Benchmark (75 check gốc)");
        System.out.print(Util.table(List.of("Cấu hình", "F1", "Cov %", "IAM", "Workload", "Segreg.", "DataSec", "Admission", "Cảnh báo", "Đúng %"), rows));
        Util.writeCsv(out.resolve("b6_so_sanh.csv"), List.of("config", "f1", "coverage", "precision", "recall", "iam", "workload", "segregation", "datasecurity", "admission", "reliability", "alerts", "matched"), csv);

        // ---------- độ ổn định theo seed
        List<List<String>> st = new ArrayList<>();
        for (int i = 0; i < 3; i++)
            st.add(List.of("Seed " + Common.SEEDS[i], Util.f(metaR.get(i).f1(), 3), String.valueOf(metaR.get(i).alertsEmitted()), Util.f(hyR.get(i).f1(), 3),
                    Common.pct(hyR.get(i).coverage()), String.valueOf(hyR.get(i).alertsEmitted()), Common.pct(Common.alertPrecision(hyR.get(i)))));
        double[] mf = metaR.stream().mapToDouble(Scorer.Result::f1).toArray(), hf = hyR.stream().mapToDouble(Scorer.Result::f1).toArray();
        st.add(List.of("TB ± SD", Util.f(Util.mean(mf), 3) + " ± " + Util.f(Util.sd(mf), 3), "", Util.f(Util.mean(hf), 3) + " ± " + Util.f(Util.sd(hf), 3), "", "", ""));
        System.out.println("\nBảng 2. Độ ổn định theo seed (chia fold khác nhau)");
        System.out.print(Util.table(List.of("", "F1 gộp có học", "Cảnh báo", "F1 LAI", "Cov LAI %", "Cảnh báo LAI", "Đúng LAI %"), st));

        // ---------- kiểm định
        Scorer.Result kics = cfg.get("KICS (tốt nhất trong bài báo)"), u10 = cfg.get("Gộp thô cả 10 scanner");
        List<List<String>> tr = new ArrayList<>();
        List<List<?>> tcsv = new ArrayList<>();
        String[][] pairs = {{"KubeRules-J (rule Java)", "KICS (tốt nhất trong bài báo)"}, {"Mô hình gộp có học (seed 1)", "KICS (tốt nhất trong bài báo)"},
                {"LAI: gộp có học + rule Java (seed 1)", "KICS (tốt nhất trong bài báo)"}, {"LAI: gộp có học + rule Java (seed 1)", "Gộp thô cả 10 scanner"},
                {"Mô hình gộp có học (seed 1)", "Gộp thô KICS+Trivy+Polaris"}};
        for (String[] p : pairs) {
            Scorer.Result a = cfg.get(p[0]), b = cfg.get(p[1]);
            double[] bs = Common.bootstrapF1Diff(a, b, 5000, 42);
            int[] dc = Common.discordant(a, b);
            double pm = Util.mcnemarExact(dc[0], dc[1]);
            tr.add(List.of(p[0] + "  vs  " + p[1], Util.f(a.f1() - b.f1(), 3), "[" + Util.f(bs[0], 3) + ", " + Util.f(bs[1], 3) + "]",
                    dc[0] + " / " + dc[1], pm < 1e-4 ? "< 0.0001" : Util.f(pm, 4)));
            tcsv.add(List.of(p[0], p[1], a.f1() - b.f1(), bs[0], bs[1], dc[0], dc[1], pm));
        }
        System.out.println("\nBảng 3. Kiểm định (bootstrap 5000 lần theo check gốc; McNemar chính xác trên check được phủ)");
        System.out.print(Util.table(List.of("So sánh", "ΔF1", "KTC 95%", "Chỉ A phủ / chỉ B phủ", "p McNemar"), tr));
        Util.writeCsv(out.resolve("b6_kiem_dinh.csv"), List.of("a", "b", "delta_f1", "ci_lo", "ci_hi", "only_a", "only_b", "p_mcnemar"), tcsv);
        System.out.printf("LAI so với gộp thô 10 scanner: F1 %s vs %s, nhưng số cảnh báo %d vs %d (giảm %.1f lần), cảnh báo đúng %s%% vs %s%%%n",
                Util.f(hyR.get(0).f1(), 3), Util.f(u10.f1(), 3), hyR.get(0).alertsEmitted(), u10.alertsEmitted(),
                (double) u10.alertsEmitted() / hyR.get(0).alertsEmitted(), Common.pct(Common.alertPrecision(hyR.get(0))), Common.pct(Common.alertPrecision(u10)));

        // ---------- phân tích lỗi: check gốc LAI chưa phủ
        Scorer.Result hy = hyR.get(0);
        Map<String, Data.Bench> firstByBase = new TreeMap<>();
        for (Data.Bench b : sc.bench()) firstByBase.putIfAbsent(b.benchmarkId(), b);
        Set<String> objWithAnyAlert = new HashSet<>();
        for (Data.Alert a : ur) if ("alert".equals(a.got()) && a.checkId() != null) objWithAnyAlert.add(Data.baseId(a.checkId()));
        List<List<String>> er = new ArrayList<>();
        Map<String, Integer> reasonCount = new TreeMap<>();
        for (var e : firstByBase.entrySet()) {
            if (hy.covered().contains(e.getKey())) continue;
            boolean anyU = u10.covered().contains(e.getKey()) || cfg.get("Gộp thô 10 scanner + rule Java").covered().contains(e.getKey());
            String reason = anyU ? "mô hình gộp loại bỏ (có công cụ phủ)" : objWithAnyAlert.contains(e.getKey()) ? "có cảnh báo trên đối tượng nhưng sai đường dẫn" : "không công cụ nào cảnh báo";
            reasonCount.merge(reason, 1, Integer::sum);
            er.add(List.of(e.getKey(), e.getValue().category(), e.getValue().prettyName(), reason));
        }
        System.out.println("\nBảng 4. Phân tích lỗi – " + er.size() + " check gốc LAI (seed 1) chưa phủ");
        System.out.print(Util.table(List.of("Check", "Nhóm", "Tên", "Lý do"), er));
        System.out.println("Tổng hợp lý do: " + reasonCount);

        // ---------- chi phí
        Runtime rt = Runtime.getRuntime();
        System.out.printf("%nBộ nhớ JVM đang dùng: %.0f MB. Chi phí chi tiết: b3_rules_summary.csv (quét), b4_meta.csv (huấn luyện), b5_admission.csv (độ trễ webhook).%n",
                (rt.totalMemory() - rt.freeMemory()) / 1e6);
    }
}
