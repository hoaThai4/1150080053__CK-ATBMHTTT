package dt059;

import java.util.*;

/** Hàm tiện ích đọc cây đối tượng Kubernetes (Map/List) một cách an toàn. */
public final class K8s {
    private K8s() {}

    public static final Set<String> WORKLOADS = Set.of("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
            "ReplicationController", "Job", "CronJob");

    @SuppressWarnings("unchecked")
    public static Map<String, Object> map(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v instanceof Map ? (Map<String, Object>) v : null;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> list(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v instanceof List ? (List<Object>) v : List.of();
    }

    public static String str(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        return v == null ? null : String.valueOf(v);
    }

    /** true / false / null (không đặt). */
    public static Boolean bool(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        if (v instanceof Boolean b) return b;
        if (v instanceof String s && (s.equalsIgnoreCase("true") || s.equalsIgnoreCase("false"))) return Boolean.parseBoolean(s);
        return null;
    }

    public static Long num(Map<String, Object> m, String k) {
        Object v = m == null ? null : m.get(k);
        if (v instanceof Number n) return n.longValue();
        if (v instanceof String s && s.matches("-?\\d+")) return Long.parseLong(s);
        return null;
    }

    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> maps(List<Object> l) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object o : l) if (o instanceof Map) out.add((Map<String, Object>) o);
        return out;
    }

    public static List<String> strings(List<Object> l) {
        List<String> out = new ArrayList<>();
        for (Object o : l) if (o != null) out.add(String.valueOf(o));
        return out;
    }

    /** Pod spec của một workload (Pod: spec; Deployment...: spec.template.spec; CronJob: spec.jobTemplate.spec.template.spec). */
    public static Map<String, Object> podSpec(Map<String, Object> root) {
        String kind = str(root, "kind");
        if (kind == null || !WORKLOADS.contains(kind)) return null;
        Map<String, Object> spec = map(root, "spec");
        if (kind.equals("Pod")) return spec;
        if (kind.equals("CronJob")) spec = map(map(spec, "jobTemplate"), "spec");
        return map(map(spec, "template"), "spec");
    }

    /** Metadata của pod template (annotation seccomp/apparmor kiểu cũ). */
    public static Map<String, Object> podMeta(Map<String, Object> root) {
        String kind = str(root, "kind");
        if ("Pod".equals(kind)) return map(root, "metadata");
        Map<String, Object> spec = map(root, "spec");
        if ("CronJob".equals(kind)) spec = map(map(spec, "jobTemplate"), "spec");
        return map(map(spec, "template"), "metadata");
    }

    /** Danh sách (tên trường, container) gồm containers, initContainers, ephemeralContainers. */
    public static List<Map.Entry<String, Map<String, Object>>> containers(Map<String, Object> podSpec) {
        List<Map.Entry<String, Map<String, Object>>> out = new ArrayList<>();
        for (String f : List.of("containers", "initContainers", "ephemeralContainers"))
            for (Map<String, Object> c : maps(list(podSpec, f))) out.add(Map.entry(f, c));
        return out;
    }

    public static String namespaceOf(Data.Obj o) { return o.namespace() == null ? "default" : o.namespace(); }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> deepCopy(Map<String, Object> m) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (var e : m.entrySet()) out.put(e.getKey(), copy(e.getValue()));
        return out;
    }

    @SuppressWarnings("unchecked")
    static Object copy(Object v) {
        if (v instanceof Map<?, ?> mm) return deepCopy((Map<String, Object>) mm);
        if (v instanceof List<?> l) { List<Object> o = new ArrayList<>(); for (Object x : l) o.add(copy(x)); return o; }
        return v;
    }
}
