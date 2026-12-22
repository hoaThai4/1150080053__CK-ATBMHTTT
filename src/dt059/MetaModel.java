package dt059;

import java.util.*;

/**
 * Mô hình gộp có học (stacking) trên cảnh báo của 10 scanner do tác giả Kalm chạy.
 * Đơn vị dữ liệu: một cảnh báo (scanner, rule, đối tượng, đường dẫn). Nhãn: cảnh báo có khớp lỗi thật của benchmark không.
 * Mô hình: hồi quy logistic (tự cài, Adam, L2, cân bằng lớp) trên đặc trưng:
 *   - độ tin cậy của rule và của scanner, ước lượng CHỈ trên phần train (target encoding có làm mượt)
 *   - mức đồng thuận: số scanner cùng báo trên đối tượng / cùng đường dẫn (không dùng nhãn)
 *   - one-hot scanner; băm token của tên rule, đường dẫn YAML, loại tài nguyên (512 chiều)
 * Chống rò rỉ: chia fold theo CHECK GỐC (mọi biến thể của một check cùng một fold); ngưỡng τ chọn bằng
 * cross-validation lồng trong phần train, không nhìn tập kiểm tra.
 */
public final class MetaModel {
    static final int HASH = 512;

    public record Sample(Data.Alert a, int y, String group, double cObj, double cPath) {}

    public record Config(boolean useTokens, boolean useConsensus, boolean usePriors) {
        public static final Config FULL = new Config(true, true, true);
    }

    final Config cfg;
    final List<String> scanners;
    double[] w;
    Map<String, Double> rulePrior = new HashMap<>(), scannerPrior = new HashMap<>();
    double globalPrior;

    public MetaModel(Config cfg, List<String> scanners) { this.cfg = cfg; this.scanners = scanners; }

    // ------------------------------------------------------------------ dựng mẫu
    public static List<Sample> samples(List<Data.Alert> alerts, Scorer sc) {
        List<Data.Alert> al = alerts.stream().filter(a -> "alert".equals(a.got())).toList();
        Map<String, Set<String>> byObj = new HashMap<>(), byObjPath = new HashMap<>();
        for (Data.Alert a : al) {
            byObj.computeIfAbsent(a.objName(), k -> new HashSet<>()).add(a.scanner());
            byObjPath.computeIfAbsent(a.objName() + "|" + normPath(a.checkedPath()), k -> new HashSet<>()).add(a.scanner());
        }
        List<Sample> out = new ArrayList<>();
        for (Data.Alert a : al) {
            String g = Data.baseId(a.checkId());
            out.add(new Sample(a, sc.alertMatches(a) ? 1 : 0, g == null ? "NONE:" + a.objName() : g,
                    byObj.get(a.objName()).size(), byObjPath.get(a.objName() + "|" + normPath(a.checkedPath())).size()));
        }
        return out;
    }

    static String normPath(String p) { return p == null ? "" : p.replaceAll("\\[\\d*\\]", ""); }

    // ------------------------------------------------------------------ đặc trưng thưa
    record Vec(int[] idx, double[] val) {}

    int dim() { return 4 + scanners.size() + HASH + 1; }

    Vec feats(Sample s) {
        List<Integer> idx = new ArrayList<>(); List<Double> val = new ArrayList<>();
        String rk = s.a().scanner() + "|" + s.a().scannerCheckId();
        if (cfg.usePriors) {
            idx.add(0); val.add(rulePrior.getOrDefault(rk, scannerPrior.getOrDefault(s.a().scanner(), globalPrior)));
            idx.add(1); val.add(scannerPrior.getOrDefault(s.a().scanner(), globalPrior));
        }
        if (cfg.useConsensus) {
            idx.add(2); val.add(Math.log1p(s.cObj()) / 2.5);
            idx.add(3); val.add(Math.min(s.cPath(), 6) / 6.0);
        }
        int si = scanners.indexOf(s.a().scanner());
        if (si >= 0) { idx.add(4 + si); val.add(1.0); }
        if (cfg.useTokens) {
            Map<Integer, Double> h = new TreeMap<>();
            for (String t : tokens(s.a().scannerCheckName())) h.merge(bucket("r:" + t), 1.0, Double::sum);
            for (String t : tokens(s.a().checkedPath())) h.merge(bucket("p:" + t), 1.0, Double::sum);
            h.merge(bucket("k:" + s.a().kind()), 1.0, Double::sum);
            double norm = Math.sqrt(h.values().stream().mapToDouble(x -> x * x).sum());
            for (var e : h.entrySet()) { idx.add(4 + scanners.size() + e.getKey()); val.add(e.getValue() / norm); }
        }
        idx.add(dim() - 1); val.add(1.0); // hệ số chặn
        return new Vec(idx.stream().mapToInt(Integer::intValue).toArray(), val.stream().mapToDouble(Double::doubleValue).toArray());
    }

    static List<String> tokens(String s) {
        if (s == null) return List.of();
        List<String> out = new ArrayList<>();
        for (String t : s.toLowerCase(Locale.ROOT).split("[^a-z]+")) if (t.length() > 1) out.add(t);
        return out;
    }

    static int bucket(String t) { return Math.floorMod(t.hashCode() * 0x9E3779B1, HASH); }

    // ------------------------------------------------------------------ huấn luyện
    public void fit(List<Sample> train, long seed) {
        // target encoding chỉ từ phần train
        Map<String, int[]> rc = new HashMap<>(), sc = new HashMap<>();
        int pos = 0;
        for (Sample s : train) {
            int[] a = rc.computeIfAbsent(s.a().scanner() + "|" + s.a().scannerCheckId(), k -> new int[2]); a[0] += s.y(); a[1]++;
            int[] b = sc.computeIfAbsent(s.a().scanner(), k -> new int[2]); b[0] += s.y(); b[1]++;
            pos += s.y();
        }
        globalPrior = (double) pos / Math.max(1, train.size());
        rulePrior.clear(); scannerPrior.clear();
        for (var e : rc.entrySet()) rulePrior.put(e.getKey(), (e.getValue()[0] + 2 * globalPrior) / (e.getValue()[1] + 2));
        for (var e : sc.entrySet()) scannerPrior.put(e.getKey(), (e.getValue()[0] + 2 * globalPrior) / (e.getValue()[1] + 2));

        List<Vec> X = train.stream().map(this::feats).toList();
        double wPos = train.size() / (2.0 * Math.max(1, pos)), wNeg = train.size() / (2.0 * Math.max(1, train.size() - pos));
        int d = dim();
        w = new double[d];
        double[] m = new double[d], v = new double[d];
        double lr = 0.05, b1 = 0.9, b2 = 0.999, lambda = 1.0 / train.size();
        Random r = new Random(seed);
        for (int j = 0; j < d; j++) w[j] = r.nextGaussian() * 1e-3;
        for (int it = 1; it <= 400; it++) {
            double[] g = new double[d];
            for (int i = 0; i < X.size(); i++) {
                Vec x = X.get(i);
                double z = 0;
                for (int k = 0; k < x.idx().length; k++) z += w[x.idx()[k]] * x.val()[k];
                double p = 1 / (1 + Math.exp(-z));
                double coef = (train.get(i).y() == 1 ? wPos : wNeg) * (p - train.get(i).y());
                for (int k = 0; k < x.idx().length; k++) g[x.idx()[k]] += coef * x.val()[k];
            }
            for (int j = 0; j < d; j++) {
                double gj = g[j] / X.size() + (j == d - 1 ? 0 : lambda * w[j]);
                m[j] = b1 * m[j] + (1 - b1) * gj;
                v[j] = b2 * v[j] + (1 - b2) * gj * gj;
                w[j] -= lr * (m[j] / (1 - Math.pow(b1, it))) / (Math.sqrt(v[j] / (1 - Math.pow(b2, it))) + 1e-8);
            }
        }
    }

    public double predict(Sample s) {
        Vec x = feats(s);
        double z = 0;
        for (int k = 0; k < x.idx().length; k++) z += w[x.idx()[k]] * x.val()[k];
        return 1 / (1 + Math.exp(-z));
    }

    // ------------------------------------------------------------------ chia fold theo nhóm
    public static Map<String, Integer> groupFolds(List<Sample> s, int k, long seed) {
        List<String> groups = new ArrayList<>(new TreeSet<>(s.stream().map(Sample::group).toList()));
        Collections.shuffle(groups, new Random(seed));
        Map<String, Integer> f = new HashMap<>();
        for (int i = 0; i < groups.size(); i++) f.put(groups.get(i), i % k);
        return f;
    }

    static final double[] TAUS = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9};

    /** Chọn τ bằng CV lồng (3 fold theo nhóm) trong phần train, tối đa F1 cấp cảnh báo. */
    public static double chooseTau(Config cfg, List<String> scanners, List<Sample> train, long seed) {
        Map<String, Integer> f = groupFolds(train, 3, seed + 7);
        double[] p = new double[train.size()];
        for (int k = 0; k < 3; k++) {
            List<Sample> tr = new ArrayList<>();
            List<Integer> te = new ArrayList<>();
            for (int i = 0; i < train.size(); i++) if (f.get(train.get(i).group()) == k) te.add(i); else tr.add(train.get(i));
            MetaModel mm = new MetaModel(cfg, scanners);
            mm.fit(tr, seed + k);
            for (int i : te) p[i] = mm.predict(train.get(i));
        }
        int totalPos = (int) train.stream().filter(x -> x.y() == 1).count();
        double best = -1, bestTau = 0.5;
        for (double t : TAUS) {
            int tp = 0, em = 0;
            for (int i = 0; i < p.length; i++) if (p[i] >= t) { em++; tp += train.get(i).y(); }
            double f1 = Util.f1(em == 0 ? 0 : (double) tp / em, totalPos == 0 ? 0 : (double) tp / totalPos);
            if (f1 > best) { best = f1; bestTau = t; }
        }
        return bestTau;
    }

    public record CvResult(double[] oof, double[] tauPerFold, Map<String, Integer> folds, long trainMs) {}

    /** Cross-validation 5 fold theo nhóm cho một seed: trả về xác suất out-of-fold và τ của từng fold. */
    public static CvResult crossValidate(Config cfg, List<String> scanners, List<Sample> s, int k, long seed) {
        Map<String, Integer> folds = groupFolds(s, k, seed);
        double[] oof = new double[s.size()], taus = new double[k];
        long t0 = System.nanoTime();
        for (int f = 0; f < k; f++) {
            List<Sample> tr = new ArrayList<>();
            List<Integer> te = new ArrayList<>();
            for (int i = 0; i < s.size(); i++) if (folds.get(s.get(i).group()) == f) te.add(i); else tr.add(s.get(i));
            taus[f] = chooseTau(cfg, scanners, tr, seed * 31 + f);
            MetaModel mm = new MetaModel(cfg, scanners);
            mm.fit(tr, seed * 17 + f);
            for (int i : te) oof[i] = mm.predict(s.get(i));
        }
        return new CvResult(oof, taus, folds, (System.nanoTime() - t0) / 1_000_000);
    }

    /** Cảnh báo được giữ (xác suất ≥ τ của fold chứa nó). */
    public static List<Data.Alert> kept(List<Sample> s, CvResult cv) {
        List<Data.Alert> out = new ArrayList<>();
        for (int i = 0; i < s.size(); i++) if (cv.oof()[i] >= cv.tauPerFold()[cv.folds().get(s.get(i).group())]) out.add(s.get(i).a());
        return out;
    }
}
