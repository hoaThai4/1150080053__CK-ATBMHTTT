package dt059;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Stream;

/** Bước 1: kiểm tra toàn vẹn dữ liệu (SHA-256), đọc manifest, thống kê mô tả (EDA). */
public final class Buoc1DuLieu {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Util.banner("BƯỚC 1 – DỮ LIỆU: Kalm Benchmark + kết quả 10 scanner + Kubernetes Goat");
        Path man = root.resolve("data/MANIFEST.sha256");
        List<Path> files;
        try (Stream<Path> s = Files.walk(root.resolve("data/raw"))) { files = s.filter(Files::isRegularFile).sorted().toList(); }
        if (args.length > 0 && args[0].equals("--tao-manifest")) {
            StringBuilder sb = new StringBuilder();
            for (Path p : files) sb.append(Util.sha256(p)).append("  ").append(root.relativize(p).toString().replace('\\', '/')).append('\n');
            Files.writeString(man, sb.toString(), StandardCharsets.UTF_8);
            System.out.println("Đã tạo " + root.relativize(man) + " cho " + files.size() + " file");
        }
        int ok = 0, bad = 0;
        for (String line : Files.readAllLines(man, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            String h = line.substring(0, 64), rel = line.substring(66);
            Path p = root.resolve(rel);
            if (Files.exists(p) && Util.sha256(p).equals(h)) ok++;
            else { bad++; System.out.println("  SAI/THIẾU: " + rel); }
        }
        System.out.printf("Toàn vẹn: %d file khớp SHA-256, %d lỗi (manifest: data/MANIFEST.sha256)%n%n", ok, bad);
        if (bad > 0) { System.out.println("DỪNG: dữ liệu không khớp manifest."); System.exit(1); }

        // ---------- Kalm
        List<Data.Bench> bench = Data.loadBench(root);
        List<Data.Obj> kalm = Data.kalmObjects(root);
        Map<String, int[]> byCat = new TreeMap<>();
        Set<String> bases = new TreeSet<>();
        for (Data.Bench b : bench) {
            bases.add(b.benchmarkId());
            int[] c = byCat.computeIfAbsent(b.category(), k -> new int[3]);
            if ("alert".equals(b.expected())) c[0]++; else c[1]++;
        }
        Map<String, Set<String>> baseByCat = new TreeMap<>();
        for (Data.Bench b : bench) baseByCat.computeIfAbsent(b.category(), k -> new TreeSet<>()).add(b.benchmarkId());
        List<List<String>> rows = new ArrayList<>();
        for (var e : byCat.entrySet())
            rows.add(List.of(e.getKey(), String.valueOf(baseByCat.get(e.getKey()).size()), String.valueOf(e.getValue()[0] + e.getValue()[1]),
                    String.valueOf(e.getValue()[0]), String.valueOf(e.getValue()[1])));
        rows.add(List.of("TỔNG", String.valueOf(bases.size()), String.valueOf(bench.size()),
                String.valueOf(byCat.values().stream().mapToInt(x -> x[0]).sum()), String.valueOf(byCat.values().stream().mapToInt(x -> x[1]).sum())));
        System.out.println("Kalm Benchmark (dynatrace-oss/Kalm-Benchmark, commit a35077f, Apache-2.0):");
        System.out.printf("  %d file manifest → %d đối tượng Kubernetes%n", Files.list(root.resolve("data/raw/kalm/manifests")).count(), kalm.size());
        System.out.print(Util.table(List.of("Nhóm", "Check gốc", "Biến thể", "Kỳ vọng alert", "Kỳ vọng pass"), rows));
        Map<String, Integer> sev = new TreeMap<>(), kinds = new TreeMap<>();
        for (Data.Obj o : kalm) {
            kinds.merge(o.kind(), 1, Integer::sum);
            Map<String, Object> ann = K8s.map(K8s.map(o.root(), "metadata"), "annotations");
            String s = K8s.str(ann, "ccss_severity");
            if (s != null) sev.merge(s, 1, Integer::sum);
        }
        System.out.println("  Mức nghiêm trọng chuyên gia (CCSS) trên đối tượng: " + sev);
        System.out.println("  Loại tài nguyên: " + kinds);

        // ---------- Kết quả scanner
        List<Data.Alert> res = Data.loadScannerResults(root);
        Map<String, int[]> bySc = new TreeMap<>();
        for (Data.Alert a : res) {
            int[] c = bySc.computeIfAbsent(a.scanner(), k -> new int[3]);
            if ("alert".equals(a.got())) c[0]++; else if ("pass".equals(a.got())) c[1]++; else c[2]++;
        }
        List<List<String>> r2 = new ArrayList<>();
        Map<String, String> ver = new HashMap<>();
        for (Map<String, String> p : Data.loadPublished(root)) ver.put(p.get("scanner_name"), p.get("scanner_version"));
        for (var e : bySc.entrySet()) r2.add(List.of(e.getKey(), ver.getOrDefault(e.getKey(), "?"), String.valueOf(e.getValue()[0]), String.valueOf(e.getValue()[1]), String.valueOf(e.getValue()[2])));
        System.out.println("\nKết quả 10 scanner do tác giả Kalm chạy (lưu trong data/kalm.db của repo, xuất ra CSV):");
        System.out.print(Util.table(List.of("Scanner", "Phiên bản công bố", "alert", "pass", "khác"), r2));
        System.out.printf("  Tổng %d dòng, %d cảnh báo%n", res.size(), res.stream().filter(a -> "alert".equals(a.got())).count());

        // ---------- Goat
        List<Data.Obj> goat = Data.goatObjects(root);
        List<Data.GoatLabel> gl = Data.goatLabels(root);
        Map<String, Integer> byIssue = new TreeMap<>();
        for (Data.GoatLabel l : gl) byIssue.merge(l.issue(), 1, Integer::sum);
        System.out.println("\nKubernetes Goat (madhuakula/kubernetes-goat, commit 723a0db, MIT):");
        System.out.printf("  %d file YAML thuần (bỏ Helm template), %d đối tượng; %d nhãn lỗ hổng có chủ đích ở %d kịch bản%n",
                Files.walk(root.resolve("data/raw/goat")).filter(p -> p.toString().endsWith(".yaml")).count(), goat.size(), gl.size(),
                gl.stream().map(Data.GoatLabel::scenario).distinct().count());
        System.out.println("  Nhãn theo loại: " + byIssue);
        System.out.println("\nRò rỉ: Kalm dùng làm tập so sánh; nhóm chia fold theo CHECK GỐC (mọi biến thể một check ở cùng fold).");
        System.out.println("Goat là tập kiểm tra ngoài, không dùng khi xây rule hay huấn luyện.");
    }
}
