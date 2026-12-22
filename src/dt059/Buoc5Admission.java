package dt059;

import com.sun.net.httpserver.HttpServer;

import java.net.http.HttpClient;
import java.nio.file.Path;
import java.util.*;

/** Bước 5: kiểm thử admission (webhook Java vs Pod Security Admission baseline) và tự sửa lỗi + quét lại. */
public final class Buoc5Admission {
    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Util.banner("BƯỚC 5 – ADMISSION WEBHOOK & TỰ SỬA LỖI");
        List<Data.Obj> kalm = Data.kalmObjects(root), goat = Data.goatObjects(root);
        Rules.Context kctx = new Rules.Context(kalm), gctx = new Rules.Context(goat);
        HttpClient client = HttpClient.newHttpClient();
        List<List<String>> rows = new ArrayList<>();
        List<List<?>> csv = new ArrayList<>();
        for (Admission.Policy pol : Admission.Policy.values()) {
            HttpServer sk = Admission.start(0, pol, kctx);
            int port = sk.getAddress().getPort();
            // Kalm: đơn vị = một file manifest (một biến thể check); bị chặn nếu có đối tượng nào trong file bị từ chối
            int[] hi = new int[2], lo = new int[2], pass = new int[2];
            List<Long> lat = new ArrayList<>();
            int uid = 0;
            Map<String, List<Data.Obj>> byFile = new TreeMap<>();
            for (Data.Obj o : kalm) byFile.computeIfAbsent(o.file(), k -> new ArrayList<>()).add(o);
            for (var e : byFile.entrySet()) {
                String exp = null, sev = null;
                for (Data.Obj o : e.getValue()) {
                    Map<String, Object> ann = K8s.map(K8s.map(o.root(), "metadata"), "annotations");
                    if (K8s.str(ann, "expected") != null) { exp = K8s.str(ann, "expected"); sev = K8s.str(ann, "ccss_severity"); break; }
                }
                if (exp == null) continue;
                boolean denied = false;
                for (Data.Obj o : e.getValue()) {
                    Object[] r = Admission.call(client, port, o, "k" + (uid++));
                    lat.add((Long) r[1]);
                    if (!(Boolean) r[0]) denied = true;
                }
                int[] c = exp.equals("pass") ? pass : ("High".equals(sev) || "Critical".equals(sev)) ? hi : lo;
                c[1]++; if (denied) c[0]++;
            }
            sk.stop(0);
            HttpServer sg = Admission.start(0, pol, gctx);
            int gp = sg.getAddress().getPort();
            Set<String> intended = new HashSet<>();
            for (Data.GoatLabel l : Data.goatLabels(root)) intended.add(l.file() + "|" + l.name());
            int[] gi = new int[2], go = new int[2];
            for (Data.Obj o : goat) {
                Object[] r = Admission.call(client, gp, o, "g" + (uid++));
                boolean denied = !(Boolean) r[0];
                int[] c = intended.contains(o.file() + "|" + o.name()) ? gi : go;
                c[1]++; if (denied) c[0]++;
            }
            sg.stop(0);
            Collections.sort(lat);
            double p50 = lat.get(lat.size() / 2) / 1e6, p95 = lat.get((int) (lat.size() * 0.95)) / 1e6;
            String name = pol == Admission.Policy.KUBERULES_J ? "Webhook KubeRules-J (chặn HIGH)" : "PSA enforce=baseline (có sẵn của K8s)";
            rows.add(List.of(name, frac(hi), frac(lo), frac(pass), frac(gi), frac(go), Util.f(p50, 2) + " / " + Util.f(p95, 2)));
            csv.add(List.of(pol, hi[0], hi[1], lo[0], lo[1], pass[0], pass[1], gi[0], gi[1], go[0], go[1], p50, p95));
        }
        System.out.print(Util.table(List.of("Chính sách", "Chặn lỗi High/Critical", "Chặn lỗi Low/Medium", "Chặn nhầm (pass)", "Goat: chặn đối tượng có lỗ hổng", "Goat: chặn đối tượng khác", "Độ trễ p50/p95 ms"), rows));
        System.out.println("Đơn vị Kalm = một file manifest (một biến thể check). High/Critical theo nhãn CCSS của chuyên gia; 'pass' = biến thể an toàn → chặn = gây phiền (friction).");
        Util.writeCsv(Common.results().resolve("b5_admission.csv"), List.of("policy", "hi_denied", "hi_total", "lo_denied", "lo_total", "pass_denied", "pass_total", "goat_int_denied", "goat_int_total", "goat_other_denied", "goat_other_total", "p50_ms", "p95_ms"), csv);

        // ---------- tự sửa lỗi
        System.out.println("\nTỰ SỬA LỖI (PSS restricted) rồi quét lại:");
        List<List<String>> rr = new ArrayList<>();
        List<List<?>> rcsv = new ArrayList<>();
        for (var set : List.of(Map.entry("Kalm", Map.entry(kalm, kctx)), Map.entry("Goat", Map.entry(goat, gctx)))) {
            long objs = 0, before = 0, after = 0, introduced = 0, allowedAfter = 0, deniedBefore = 0;
            for (Data.Obj o : set.getValue().getKey()) {
                if (K8s.podSpec(o.root()) == null) continue;
                Remediate.Outcome oc = Remediate.fix(o, set.getValue().getValue());
                if (oc.fixableBefore() == 0) continue;
                objs++;
                before += oc.fixableBefore(); after += oc.fixableAfter(); introduced += oc.introduced();
                boolean dBefore = !Admission.decide(Admission.Policy.KUBERULES_J, o, set.getValue().getValue()).allowed();
                boolean aAfter = Admission.decide(Admission.Policy.KUBERULES_J, oc.fixed(), set.getValue().getValue()).allowed();
                if (dBefore) { deniedBefore++; if (aAfter) allowedAfter++; }
            }
            rr.add(List.of(set.getKey(), String.valueOf(objs), String.valueOf(before), String.valueOf(after),
                    Common.pct(before == 0 ? 0 : 1 - (double) after / before), String.valueOf(introduced), allowedAfter + "/" + deniedBefore));
            rcsv.add(List.of(set.getKey(), objs, before, after, introduced, allowedAfter, deniedBefore));
        }
        System.out.print(Util.table(List.of("Tập", "Workload cần sửa", "Lỗi sửa được (trước)", "Còn lại (sau)", "Sửa thành công %", "Lỗi mới sinh ra", "Bị chặn → được nhận sau sửa"), rr));
        System.out.println("Mọi bản đã sửa đều ghi ra YAML rồi đọc lại được (kiểm tra vòng). hostPath/RBAC/secret cần người sửa nên không tự sửa.");
        Util.writeCsv(Common.results().resolve("b5_remediation.csv"), List.of("set", "workloads", "fixable_before", "fixable_after", "introduced", "allowed_after", "denied_before"), rcsv);
    }

    static String frac(int[] c) { return c[0] + "/" + c[1] + " (" + Common.pct(c[1] == 0 ? 0 : (double) c[0] / c[1]) + "%)"; }
}
