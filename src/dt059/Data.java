package dt059;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/** Nạp dữ liệu: nhãn Kalm Benchmark, kết quả 12 scanner do tác giả Kalm chạy, manifest Kalm và Kubernetes Goat. */
public final class Data {
    private Data() {}

    /** Một biến thể check trong benchmark (dòng của benchmark_detailed.csv). */
    public record Bench(String checkId, String benchmarkId, String expected, String pathToCheck, String category, String name, String prettyName) {}

    /** Một kết quả (cảnh báo hoặc pass) của scanner cho một đối tượng. */
    public record Alert(String scanner, String checkId, String objName, String scannerCheckId, String scannerCheckName,
                        String got, String checkedPath, String kind, String namespace, String severity) {}

    /** Một đối tượng Kubernetes đọc từ manifest. */
    public record Obj(String file, int doc, String kind, String name, String namespace, Map<String, Object> root) {
        @Override public String toString() { return kind + "/" + (namespace == null ? "" : namespace + "/") + name; }
    }

    static final Pattern CHECK_FROM_NAME = Pattern.compile("^(\\w+(?:-\\d+)+)");
    static final Pattern BASE_ID = Pattern.compile("^([A-Z]+-\\d+)");

    public static String checkIdFromObjName(String obj) {
        if (obj == null) return null;
        Matcher m = CHECK_FROM_NAME.matcher(obj);
        return m.find() ? m.group(1).toUpperCase(Locale.ROOT) : null;
    }

    public static String baseId(String checkId) {
        if (checkId == null) return null;
        Matcher m = BASE_ID.matcher(checkId);
        return m.find() ? m.group(1) : null;
    }

    public static List<Bench> loadBench(Path root) throws IOException {
        List<Bench> out = new ArrayList<>();
        for (Map<String, String> r : Util.readCsv(root.resolve("data/raw/kalm/benchmark_detailed.csv"))) {
            String id = r.get("check_id").toUpperCase(Locale.ROOT);
            out.add(new Bench(id, baseId(id), r.get("expected"), r.get("path_to_check"), r.get("category"), r.get("name"), r.get("pretty_name")));
        }
        return out;
    }

    public static List<Alert> loadScannerResults(Path root) throws IOException {
        List<Alert> out = new ArrayList<>();
        for (Map<String, String> r : Util.readCsv(root.resolve("data/raw/kalm/scanner_results.csv"))) {
            String cid = r.get("check_id");
            if (cid == null || cid.isEmpty()) cid = checkIdFromObjName(r.get("obj_name"));
            else cid = cid.toUpperCase(Locale.ROOT);
            out.add(new Alert(r.get("scanner_name"), cid, r.get("obj_name"), r.get("scanner_check_id"), r.get("scanner_check_name"),
                    r.get("got"), r.get("checked_path"), r.get("kind"), r.get("namespace"), r.get("severity")));
        }
        return out;
    }

    public static List<Map<String, String>> loadPublished(Path root) throws IOException {
        return Util.readCsv(root.resolve("data/raw/kalm/evaluation_summaries.csv"));
    }

    @SuppressWarnings("unchecked")
    public static List<Obj> loadObjects(Path file, String rel) throws IOException {
        List<Obj> out = new ArrayList<>();
        List<Object> docs = Yaml.loadAll(Files.readString(file, StandardCharsets.UTF_8));
        int i = 0;
        for (Object d : docs) {
            if (!(d instanceof Map)) { i++; continue; }
            Map<String, Object> m = (Map<String, Object>) d;
            Map<String, Object> meta = K8s.map(m, "metadata");
            out.add(new Obj(rel, i++, K8s.str(m, "kind"), meta == null ? null : K8s.str(meta, "name"),
                    meta == null ? null : K8s.str(meta, "namespace"), m));
        }
        return out;
    }

    public static List<Obj> loadDir(Path dir) throws IOException {
        List<Path> files;
        try (Stream<Path> s = Files.walk(dir)) {
            files = s.filter(p -> p.toString().endsWith(".yaml") || p.toString().endsWith(".yml")).sorted().toList();
        }
        List<Obj> out = new ArrayList<>();
        for (Path p : files) out.addAll(loadObjects(p, dir.relativize(p).toString().replace('\\', '/')));
        return out;
    }

    public static List<Obj> kalmObjects(Path root) throws IOException { return loadDir(root.resolve("data/raw/kalm/manifests")); }
    public static List<Obj> goatObjects(Path root) throws IOException { return loadDir(root.resolve("data/raw/goat")); }

    public record GoatLabel(String file, String kind, String name, String issue, String scenario) {}

    public static List<GoatLabel> goatLabels(Path root) throws IOException {
        List<GoatLabel> out = new ArrayList<>();
        for (Map<String, String> r : Util.readCsv(root.resolve("data/goat_labels.csv")))
            out.add(new GoatLabel(r.get("file"), r.get("kind"), r.get("name"), r.get("issue"), r.get("scenario")));
        return out;
    }
}
