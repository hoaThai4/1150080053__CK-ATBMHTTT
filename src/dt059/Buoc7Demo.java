package dt059;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/** Bước 7: demo – quét một file YAML bất kỳ, quyết định admission, tự sửa và quét lại. */
public final class Buoc7Demo {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Path file = args.length > 0 ? Path.of(args[0]) : root.resolve("data/raw/goat/scenarios/system-monitor/deployment.yaml");
        if (!file.isAbsolute() && !Files.exists(file)) file = root.resolve(args[0]);
        Util.banner("BƯỚC 7 – DEMO: quét " + (file.startsWith(root) ? root.relativize(file) : file));
        List<Data.Obj> objs;
        try { objs = Data.loadObjects(file, file.getFileName().toString()); }
        catch (Exception e) { System.out.println("Không đọc được YAML: " + e.getMessage()); return; }
        Rules.Context ctx = new Rules.Context(objs);
        List<Rules.Finding> fs = Rules.scan(objs);
        fs = new ArrayList<>(fs);
        fs.sort(Comparator.comparing((Rules.Finding f) -> -f.rule().sev().ordinal()).thenComparing(f -> f.rule().id()));
        List<List<String>> rows = new ArrayList<>();
        for (Rules.Finding f : fs)
            rows.add(List.of(f.rule().sev().name(), f.rule().id(), f.rule().title(), cut(f.obj().kind() + "/" + f.obj().name(), 28), shortPath(f.path()), lastStd(f.rule().standard())));
        System.out.printf("%d đối tượng, %d finding%n", objs.size(), fs.size());
        System.out.print(Util.table(List.of("Mức", "Rule", "Vấn đề", "Đối tượng", "Đường dẫn YAML", "Chuẩn"), rows));

        for (Data.Obj o : objs) {
            Admission.Decision d = Admission.decide(Admission.Policy.KUBERULES_J, o, ctx);
            Admission.Decision b = Admission.decide(Admission.Policy.PSA_BASELINE, o, ctx);
            System.out.printf("Admission %-38s webhook KubeRules-J: %-9s | PSA baseline: %s%n", cut(o.kind() + "/" + o.name(), 38),
                    d.allowed() ? "CHO PHÉP" : "TỪ CHỐI", b.allowed() ? "CHO PHÉP" : "TỪ CHỐI");
        }
        StringBuilder fixedYaml = new StringBuilder();
        for (Data.Obj o : objs) {
            if (K8s.podSpec(o.root()) == null) continue;
            Remediate.Outcome oc = Remediate.fix(o, ctx);
            if (oc.fixableBefore() == 0) continue;
            System.out.printf("%nTự sửa %s/%s:%n", o.kind(), o.name());
            for (String a : oc.actions()) System.out.println("  • " + a);
            System.out.printf("  Lỗi tự sửa được: %d → %d; lỗi mới sinh: %d; còn lại cần người sửa: %s%n", oc.fixableBefore(), oc.fixableAfter(), oc.introduced(),
                    oc.after().stream().filter(f -> f.rule().sev() == Rules.Sev.HIGH).map(f -> f.rule().id() + " " + f.rule().title()).distinct().toList());
            Admission.Decision d = Admission.decide(Admission.Policy.KUBERULES_J, oc.fixed(), ctx);
            System.out.println("  Admission sau sửa: " + (d.allowed() ? "CHO PHÉP" : "TỪ CHỐI – " + d.reasons().size() + " lý do HIGH cần người sửa"));
            fixedYaml.append("---\n").append(Yaml.dump(oc.fixed().root()));
        }
        if (fixedYaml.length() > 0) {
            Path outF = Common.results().resolve("demo_fixed.yaml");
            Files.writeString(outF, fixedYaml.toString(), StandardCharsets.UTF_8);
            System.out.println("\nBản đã sửa: " + root.relativize(outF));
        }
        System.out.println("Chạy với file khác: buoc7_demo.bat duong\\dan\\file.yaml");
    }

    static String cut(String s, int n) { return s.length() <= n ? s : s.substring(0, n - 1) + "…"; }

    static String lastStd(String s) { String[] p = s.split(";"); return p[p.length - 1].strip(); }

    static String shortPath(String p) {
        String s = p.contains("|") ? p.substring(p.indexOf('|') + 1) : p;
        return s.length() > 40 ? "…" + s.substring(s.length() - 39) : s;
    }
}
