package dt059;

import java.nio.file.Path;
import java.util.*;

/** Bước 4: mô hình gộp có học (stacking) trên 10 scanner – CV 5 fold theo check gốc × 3 seed, ablation, quét ngưỡng. */
public final class Buoc4MoHinhGop {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Util.banner("BƯỚC 4 – MÔ HÌNH GỘP CÓ HỌC: hồi quy logistic trên cảnh báo của 10 scanner");
        Scorer sc = new Scorer(Data.loadBench(root));
        List<Data.Alert> res = Data.loadScannerResults(root);
        List<String> scanners = Common.scanners(res);
        List<MetaModel.Sample> s = MetaModel.samples(res, sc);
        int pos = s.stream().mapToInt(MetaModel.Sample::y).sum();
        long groups = s.stream().map(MetaModel.Sample::group).distinct().count();
        System.out.printf("Mẫu: %d cảnh báo, %d khớp lỗi thật (%.1f%%), %d nhóm (check gốc) – chia 5 fold theo nhóm%n%n", s.size(), pos, 100.0 * pos / s.size(), groups);
        List<Data.Alert> rules = Common.loadAlerts(Common.results().resolve("rules_alerts.csv"));

        Map<String, MetaModel.Config> cfgs = new LinkedHashMap<>();
        cfgs.put("Đầy đủ", MetaModel.Config.FULL);
        cfgs.put("Bỏ token tên rule/đường dẫn", new MetaModel.Config(false, true, true));
        cfgs.put("Bỏ mức đồng thuận", new MetaModel.Config(true, false, true));
        cfgs.put("Bỏ độ tin cậy rule/scanner", new MetaModel.Config(true, true, false));

        List<List<String>> rows = new ArrayList<>();
        List<List<?>> csv = new ArrayList<>();
        for (var c : cfgs.entrySet()) {
            double[] f1 = new double[3], cov = new double[3], em = new double[3], pr = new double[3], hf1 = new double[3], hcov = new double[3], hem = new double[3], hpr = new double[3];
            long ms = 0;
            for (int i = 0; i < 3; i++) {
                long seed = Common.SEEDS[i];
                MetaModel.CvResult cv = MetaModel.crossValidate(c.getValue(), scanners, s, 5, seed);
                ms += cv.trainMs();
                List<Data.Alert> kept = MetaModel.kept(s, cv);
                Scorer.Result r = sc.score(kept);
                List<Data.Alert> hy = new ArrayList<>(kept); hy.addAll(rules);
                Scorer.Result h = sc.score(hy);
                f1[i] = r.f1(); cov[i] = r.coverage(); em[i] = r.alertsEmitted(); pr[i] = Common.alertPrecision(r);
                hf1[i] = h.f1(); hcov[i] = h.coverage(); hem[i] = h.alertsEmitted(); hpr[i] = Common.alertPrecision(h);
                csv.add(List.of(c.getKey(), seed, Arrays.toString(cv.tauPerFold()), r.f1(), r.coverage(), r.alertsEmitted(), r.alertsMatched(), h.f1(), h.coverage(), h.alertsEmitted(), h.alertsMatched(), cv.trainMs()));
                if (c.getValue() == MetaModel.Config.FULL) {
                    Common.saveAlerts(Common.results().resolve("meta_kept_seed" + seed + ".csv"), kept);
                    if (seed == 1) {
                        // quét ngưỡng cố định (chỉ để minh họa độ nhạy; mô hình chính dùng τ chọn bằng CV lồng)
                        List<List<?>> sw = new ArrayList<>();
                        for (double t : MetaModel.TAUS) {
                            List<Data.Alert> k = new ArrayList<>();
                            for (int j = 0; j < s.size(); j++) if (cv.oof()[j] >= t) k.add(s.get(j).a());
                            Scorer.Result rr = sc.score(k);
                            sw.add(List.of(t, rr.f1(), rr.coverage(), rr.alertsEmitted(), Common.alertPrecision(rr)));
                        }
                        Util.writeCsv(Common.results().resolve("b4_tau_sweep.csv"), List.of("tau", "f1", "coverage", "alerts", "alert_precision"), sw);
                    }
                }
            }
            rows.add(List.of(c.getKey(), ms(f1), ms(cov), Util.f(Util.mean(em), 0), ms(pr), ms(hf1), Util.f(Util.mean(hem), 0), ms(hpr), String.valueOf(ms / 3)));
            System.out.printf("  xong: %s%n", c.getKey());
        }
        System.out.println();
        System.out.print(Util.table(List.of("Biến thể", "F1", "Coverage", "Cảnh báo", "Đúng", "F1 + rule", "Cảnh báo + rule", "Đúng + rule", "ms/seed"), rows));
        System.out.println("(trung bình ± độ lệch chuẩn qua 3 seed; τ của mỗi fold chọn bằng CV lồng 3 fold trong phần train)");
        Util.writeCsv(Common.results().resolve("b4_meta.csv"), List.of("variant", "seed", "taus", "f1", "coverage", "alerts", "matched", "hybrid_f1", "hybrid_coverage", "hybrid_alerts", "hybrid_matched", "train_ms"), csv);
    }

    static String ms(double[] x) { return Util.f(Util.mean(x), 3) + " ± " + Util.f(Util.sd(x), 3); }
}
