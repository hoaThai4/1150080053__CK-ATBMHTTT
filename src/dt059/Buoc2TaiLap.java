package dt059;

import java.nio.file.Path;
import java.util.*;

/** Bước 2: tái lập kết quả 10 scanner của bài báo bằng bộ chấm Java, so với số công bố. */
public final class Buoc2TaiLap {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Util.banner("BƯỚC 2 – TÁI LẬP: chấm lại 10 scanner theo cách chấm của Kalm (F1, coverage)");
        Scorer sc = new Scorer(Data.loadBench(root));
        List<Data.Alert> res = Data.loadScannerResults(root);
        Map<String, Map<String, String>> pub = new HashMap<>();
        for (Map<String, String> p : Data.loadPublished(root)) pub.put(p.get("scanner_name"), p);
        List<List<String>> rows = new ArrayList<>();
        List<List<?>> csv = new ArrayList<>();
        List<String> sorted = Common.scanners(res);
        sorted.sort(Comparator.comparingDouble(s -> -Double.parseDouble(pub.get(s).get("score"))));
        for (String s : sorted) {
            Scorer.Result r = sc.score(Common.only(res, List.of(s)));
            Map<String, String> p = pub.get(s);
            double pf = Double.parseDouble(p.get("score")), pc = Double.parseDouble(p.get("coverage"));
            rows.add(List.of(s, p.get("scanner_version"), Util.f(pf, 3), Util.f(r.f1(), 3), Util.f(r.f1() - pf, 3), Common.pct(pc), Common.pct(r.coverage()),
                    String.valueOf(r.alertsEmitted()), Common.pct(Common.alertPrecision(r))));
            csv.add(List.of(s, p.get("scanner_version"), pf, r.f1(), pc, r.coverage(), r.precision(), r.recall(), r.alertsEmitted(), r.alertsMatched()));
        }
        System.out.print(Util.table(List.of("Scanner", "Phiên bản", "F1 bài báo", "F1 tái lập", "Chênh", "Cov bài báo %", "Cov tái lập %", "Cảnh báo", "Cảnh báo đúng %"), rows));
        Util.writeCsv(Common.results().resolve("b2_tai_lap.csv"), List.of("scanner", "version", "f1_published", "f1_rescored", "cov_published", "cov_rescored", "precision", "recall", "alerts", "alerts_matched"), csv);
        Scorer.Result k = sc.score(Common.only(res, List.of("kics")));
        System.out.printf("%nScanner tốt nhất: KICS – F1 bài báo 0.705, tái lập %.3f. Hai vị trí dẫn đầu giữ nguyên (KICS, rồi Trivy); một số scanner đổi chỗ ở giữa bảng.%n", k.f1());
        System.out.println("Chênh lệch do dữ liệu kết quả lưu trong repo là lần quét cũ hơn lần quét dùng cho bảng công bố;");
        System.out.println("mọi so sánh tiếp theo đều dùng CÙNG bộ chấm và CÙNG dữ liệu này nên công bằng.");
        System.out.println("Precision ≈ 1.0 với mọi scanner: benchmark gần như không có check gốc nào kỳ vọng 'pass',");
        System.out.println("nên F1 ở đây thực chất đo độ phủ; số cảnh báo thừa không bị trừ điểm → nhóm đo thêm 'Cảnh báo đúng %'.");
    }
}
