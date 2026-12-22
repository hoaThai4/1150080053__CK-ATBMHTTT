package dt059;

import java.util.*;

/**
 * Tự động sửa lỗi cấu hình workload theo Pod Security Standards (restricted) rồi QUÉT LẠI để xác nhận.
 * Chỉ sửa các rule có autoFix = true; hostPath, RBAC, secret, network cần người sửa (thay đổi chức năng).
 */
public final class Remediate {
    private Remediate() {}

    public record Outcome(Data.Obj fixed, List<Rules.Finding> before, List<Rules.Finding> after, List<String> actions) {
        public long fixableBefore() { return before.stream().filter(f -> f.rule().autoFix()).count(); }
        public long fixableAfter() { return after.stream().filter(f -> f.rule().autoFix()).count(); }
        /** Finding mới xuất hiện sau khi sửa (theo rule + đường dẫn). */
        public long introduced() {
            Set<String> b = new HashSet<>();
            for (Rules.Finding f : before) b.add(f.rule().id() + "|" + f.path());
            return after.stream().filter(f -> !b.contains(f.rule().id() + "|" + f.path())).count();
        }
    }

    @SuppressWarnings("unchecked")
    public static Outcome fix(Data.Obj o, Rules.Context ctx) {
        List<Rules.Finding> before = Rules.scanObject(o, ctx);
        Map<String, Object> root = K8s.deepCopy(o.root());
        List<String> actions = new ArrayList<>();
        Data.Obj copy = new Data.Obj(o.file(), o.doc(), o.kind(), o.name(), o.namespace(), root);
        Map<String, Object> ps = K8s.podSpec(root);
        Set<String> ids = new HashSet<>();
        for (Rules.Finding f : before) if (f.rule().autoFix()) ids.add(f.rule().id());
        if (ps != null && !ids.isEmpty()) {
            for (String h : List.of("hostPID", "hostIPC", "hostNetwork"))
                if (Boolean.TRUE.equals(K8s.bool(ps, h))) { ps.remove(h); actions.add("xóa " + h); }
            Map<String, Object> psc = (Map<String, Object>) ps.computeIfAbsent("securityContext", k -> new LinkedHashMap<>());
            if (ids.contains("KR-P12")) {
                Long u = K8s.num(psc, "runAsUser");
                if (u != null && u == 0) { psc.put("runAsUser", 10001L); actions.add("runAsUser 0 → 10001"); }
                psc.put("runAsNonRoot", true);
                actions.add("runAsNonRoot: true");
            }
            if (ids.contains("KR-P14")) { psc.put("seccompProfile", new LinkedHashMap<>(Map.of("type", "RuntimeDefault"))); actions.add("seccompProfile: RuntimeDefault"); }
            if (ids.contains("KR-P16")) { ps.put("automountServiceAccountToken", false); actions.add("automountServiceAccountToken: false"); }
            for (var e : K8s.containers(ps)) {
                Map<String, Object> c = e.getValue();
                Map<String, Object> sc = (Map<String, Object>) c.computeIfAbsent("securityContext", k -> new LinkedHashMap<>());
                if (Boolean.TRUE.equals(K8s.bool(sc, "privileged"))) { sc.put("privileged", false); actions.add(e.getKey() + ": privileged false"); }
                sc.put("allowPrivilegeEscalation", false);
                if (ids.contains("KR-P12")) {
                    Long u = K8s.num(sc, "runAsUser");
                    if (u != null && u == 0) sc.put("runAsUser", 10001L);
                    if (Boolean.FALSE.equals(K8s.bool(sc, "runAsNonRoot"))) sc.put("runAsNonRoot", true);
                }
                if (ids.contains("KR-P13")) sc.put("readOnlyRootFilesystem", true);
                Map<String, Object> caps = (Map<String, Object>) sc.computeIfAbsent("capabilities", k -> new LinkedHashMap<>());
                List<String> add = K8s.strings(K8s.list(caps, "add"));
                List<Object> keep = new ArrayList<>();
                for (String a : add) if (Rules.CAP_ALLOWED.contains(a.toUpperCase(Locale.ROOT).replace("CAP_", ""))) keep.add(a);
                if (keep.isEmpty()) caps.remove("add"); else caps.put("add", keep);
                caps.put("drop", new ArrayList<>(List.of("ALL")));
                for (Map<String, Object> p : K8s.maps(K8s.list(c, "ports"))) if (p.remove("hostPort") != null) actions.add("xóa hostPort");
                if (!e.getKey().equals("ephemeralContainers") && ids.contains("KR-P18")) {
                    Map<String, Object> res = (Map<String, Object>) c.computeIfAbsent("resources", k -> new LinkedHashMap<>());
                    Map<String, Object> lim = (Map<String, Object>) res.computeIfAbsent("limits", k -> new LinkedHashMap<>());
                    lim.putIfAbsent("cpu", "500m");
                    lim.putIfAbsent("memory", "256Mi");
                }
            }
            actions.add("container: allowPrivilegeEscalation false, drop ALL" + (ids.contains("KR-P13") ? ", readOnlyRootFilesystem" : "") + (ids.contains("KR-P18") ? ", limits 500m/256Mi" : ""));
        }
        // kiểm tra vòng: ghi YAML rồi đọc lại phải ra cùng cấu trúc
        Object back = Yaml.loadAll(Yaml.dump(root)).get(0);
        if (!Json.write(back).equals(Json.write(root))) throw new IllegalStateException("YAML sau sửa không đọc lại được: " + o);
        List<Rules.Finding> after = Rules.scanObject(copy, ctx);
        return new Outcome(copy, before, after, actions);
    }
}
