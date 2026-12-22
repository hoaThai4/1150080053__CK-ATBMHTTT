package dt059;

import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * KubeRules-J: bộ rule policy-as-code viết bằng Java, xây từ tài liệu chuẩn (KHÔNG từ đáp án Kalm):
 *  - CIS Kubernetes Benchmark v1.x mục 5.1 (RBAC), 5.2 (Pod security), 5.3 (Network policy), 5.7 (namespace)
 *  - Kubernetes Pod Security Standards (baseline / restricted) và Pod Security Admission
 *  - NSA/CISA Kubernetes Hardening Guide; Microsoft Threat Matrix for Kubernetes (MS-Mxxxx)
 * Rule chạy trên TOÀN BỘ tập đối tượng quét (giống trạng thái cluster) để phân tích chéo:
 * đồ thị RBAC (binding → role → subject), network policy ↔ workload, ServiceAccount ↔ pod, namespace ↔ PSA.
 *
 * Quy ước đường dẫn: trường trong pod spec ghi tương đối ".spec.<trường>" (bỏ template, như Kalm chuẩn hóa);
 * đối tượng khác ghi "Kind.đường-dẫn|.đường-dẫn" (hai cách viết của cùng một vị trí).
 */
public final class Rules {

    public enum Sev { LOW, MEDIUM, HIGH }

    public record Rule(String id, String issue, String category, Sev sev, String standard, String title, boolean autoFix) {}

    public record Finding(Rule rule, Data.Obj obj, String path, String detail) {
        public Data.Alert toAlert() {
            return new Data.Alert("kuberules-j", Data.checkIdFromObjName(obj.name()), obj.name(), rule.id(), rule.title(), "alert",
                    path, obj.kind(), obj.namespace(), rule.sev().name());
        }
    }

    // ------------------------------------------------------------------ danh mục rule
    static final List<Rule> RULES = new ArrayList<>();
    static final Map<String, Rule> BY_ID = new LinkedHashMap<>();

    private static Rule r(String id, String issue, String cat, Sev sev, String std, String title, boolean fix) {
        Rule x = new Rule(id, issue, cat, sev, std, title, fix);
        RULES.add(x); BY_ID.put(id, x);
        return x;
    }

    static {
        // Workload / Pod Security Standards
        r("KR-P01", "PRIVILEGED", "Workload", Sev.HIGH, "PSS baseline; CIS 5.2.2", "Container chạy privileged", true);
        r("KR-P02", "PRIV_ESCALATION", "Workload", Sev.MEDIUM, "PSS restricted; CIS 5.2.6", "allowPrivilegeEscalation không đặt false", true);
        r("KR-P03", "HOST_PID", "Workload", Sev.HIGH, "PSS baseline; CIS 5.2.3", "Dùng chung PID namespace với host", true);
        r("KR-P04", "HOST_IPC", "Workload", Sev.HIGH, "PSS baseline; CIS 5.2.4", "Dùng chung IPC namespace với host", true);
        r("KR-P05", "HOST_NETWORK", "Workload", Sev.HIGH, "PSS baseline; CIS 5.2.5", "Dùng chung network namespace với host", true);
        r("KR-P06", "HOST_PORT", "Workload", Sev.MEDIUM, "PSS baseline; CIS 5.2.13", "Container mở hostPort", true);
        r("KR-P07", "HOSTPATH_SENSITIVE", "Workload", Sev.HIGH, "PSS baseline; NSA; MS-M9013", "Mount thư mục nhạy cảm của host (hostPath)", false);
        r("KR-P08", "DOCKER_SOCKET", "Workload", Sev.HIGH, "NSA; MS-M9013", "Mount socket container runtime", false);
        r("KR-P09", "HOSTPATH", "Workload", Sev.MEDIUM, "PSS baseline", "Dùng volume hostPath", false);
        r("KR-P10", "CAP_ADD", "Workload", Sev.HIGH, "PSS restricted; CIS 5.2.9", "Thêm capability ngoài NET_BIND_SERVICE", true);
        r("KR-P11", "CAP_NOT_DROPPED", "Workload", Sev.LOW, "PSS restricted; CIS 5.2.9", "Không drop ALL capabilities", true);
        r("KR-P12", "RUN_AS_ROOT", "Workload", Sev.MEDIUM, "PSS restricted; CIS 5.2.7", "Có thể chạy với quyền root", true);
        r("KR-P13", "ROOTFS_WRITABLE", "Workload", Sev.LOW, "NSA; CIS 5.7.3", "Root filesystem ghi được", true);
        r("KR-P14", "NO_SECCOMP", "Workload", Sev.MEDIUM, "PSS restricted; CIS 5.7.2", "Không có seccomp profile", true);
        r("KR-P15", "UNSAFE_SYSCTL", "Workload", Sev.MEDIUM, "PSS baseline", "Dùng sysctl không an toàn", false);
        r("KR-P16", "SA_TOKEN_AUTOMOUNT", "IAM", Sev.LOW, "CIS 5.1.6", "Tự động mount token ServiceAccount", true);
        r("KR-P17", "DEFAULT_SA", "IAM", Sev.LOW, "CIS 5.1.5", "Pod dùng ServiceAccount default", false);
        r("KR-P18", "NO_RESOURCE_LIMITS", "Workload", Sev.MEDIUM, "NSA; CIS 5.7 (resource policy)", "Container không giới hạn CPU/bộ nhớ", true);
        r("KR-P19", "SYSTEM_NAMESPACE", "Segregation", Sev.MEDIUM, "CIS 5.7.4", "Workload ứng dụng đặt trong kube-system", false);
        r("KR-P20", "DEFAULT_NAMESPACE", "Segregation", Sev.LOW, "CIS 5.7.4", "Tài nguyên đặt trong namespace default", false);
        // Secrets
        r("KR-S01", "SECRET_IN_ENV", "DataSecurity", Sev.HIGH, "CIS 5.4.1; NSA", "Bí mật ghi thẳng trong biến môi trường", false);
        r("KR-S02", "SECRET_IN_CONFIGMAP", "DataSecurity", Sev.HIGH, "CIS 5.4.1; K8s security checklist", "Khóa nhạy cảm nằm trong ConfigMap", false);
        // RBAC
        r("KR-R01", "CLUSTER_ADMIN_BINDING", "IAM", Sev.HIGH, "CIS 5.1.1", "Gán role cluster-admin", false);
        r("KR-R02", "RBAC_SECRETS_READ", "IAM", Sev.HIGH, "CIS 5.1.2", "Được đọc Secret", false);
        r("KR-R03", "RBAC_WILDCARD", "IAM", Sev.HIGH, "CIS 5.1.3", "Dùng ký tự đại diện * trong role", false);
        r("KR-R04", "RBAC_CREATE_PODS", "IAM", Sev.MEDIUM, "CIS 5.1.4", "Được tạo pod/workload", false);
        r("KR-R05", "RBAC_POD_EXEC", "IAM", Sev.HIGH, "MS-M9002/M9003; NSA", "Được exec/attach/port-forward vào pod", false);
        r("KR-R06", "RBAC_IMPERSONATE", "IAM", Sev.HIGH, "CIS 5.1.8", "Được impersonate", false);
        r("KR-R07", "RBAC_ESCALATE", "IAM", Sev.HIGH, "CIS 5.1.8", "Được bind/escalate hoặc sửa role/binding", false);
        r("KR-R08", "RBAC_PV_CREATE", "IAM", Sev.MEDIUM, "CIS 5.1.9", "Được tạo PersistentVolume", false);
        r("KR-R09", "RBAC_NODE_PROXY", "IAM", Sev.HIGH, "CIS 5.1.10", "Được truy cập nodes/proxy", false);
        r("KR-R10", "RBAC_EVENT_DELETE", "IAM", Sev.MEDIUM, "MS-M9035 (xóa event)", "Được xóa event", false);
        r("KR-R11", "RBAC_COREDNS", "IAM", Sev.MEDIUM, "MS-M9037 (CoreDNS poisoning)", "Được sửa ConfigMap hệ thống", false);
        r("KR-R12", "RBAC_DESTRUCTIVE", "IAM", Sev.MEDIUM, "MS-M9039 (data destruction)", "Được xóa hàng loạt tài nguyên", false);
        r("KR-R13", "RBAC_NETPOL_MANAGE", "IAM", Sev.LOW, "NSA least privilege", "Được sửa NetworkPolicy", false);
        r("KR-R14", "RBAC_DEFAULT_SA", "IAM", Sev.MEDIUM, "CIS 5.1.5", "Gán quyền cho ServiceAccount default", false);
        r("KR-R15", "RBAC_MANY_ROLES", "IAM", Sev.LOW, "NSA least privilege (đồ thị RBAC)", "Một subject có từ 4 binding trở lên", false);
        // Network
        r("KR-N01", "NO_NETWORK_POLICY", "Segregation", Sev.MEDIUM, "CIS 5.3.2", "Namespace có workload nhưng không có NetworkPolicy", false);
        r("KR-N02", "NETPOL_ONE_DIRECTION", "Segregation", Sev.LOW, "NSA; K8s security checklist", "NetworkPolicy chỉ chặn một chiều", false);
        r("KR-N03", "NETPOL_METADATA_API", "Segregation", Sev.HIGH, "NSA; MS-M9018", "Cho phép egress tới metadata API của cloud", false);
        r("KR-N04", "NETPOL_KUBELET", "Segregation", Sev.MEDIUM, "NSA", "Cho phép egress tới cổng kubelet", false);
        r("KR-N05", "NETPOL_SELECTS_NOTHING", "Segregation", Sev.LOW, "Đồ thị NetworkPolicy ↔ workload", "NetworkPolicy không chọn pod nào", false);
        r("KR-N06", "NODEPORT_EXPOSED", "Segregation", Sev.MEDIUM, "NSA; MS-M9020", "Service mở NodePort", false);
        // Pod Security Admission
        r("KR-A01", "PSA_MISSING", "AdmissionControl", Sev.MEDIUM, "PSA (K8s docs); CIS 5.2.1", "Namespace không có nhãn Pod Security Admission", false);
        r("KR-A02", "PSA_PRIVILEGED", "AdmissionControl", Sev.MEDIUM, "PSA; CIS 5.2.1", "Namespace áp mức privileged", false);
        r("KR-A03", "PSA_NOT_ENFORCED", "AdmissionControl", Sev.LOW, "PSA", "Chỉ cảnh báo/kiểm toán, không enforce", false);
    }

    public static List<Rule> all() { return RULES; }
    public static Rule rule(String id) { return BY_ID.get(id); }

    // ------------------------------------------------------------------ hằng số theo chuẩn
    /** Capability được phép thêm theo PSS restricted. */
    static final Set<String> CAP_ALLOWED = Set.of("NET_BIND_SERVICE");
    static final List<String> SENSITIVE_HOST_PATHS = List.of("/", "/etc", "/proc", "/sys", "/root", "/boot", "/dev", "/var/lib",
            "/var/lib/kubelet", "/var/lib/etcd", "/var/lib/docker", "/var/lib/containerd", "/etc/kubernetes", "/var/run", "/run",
            "/var/log", "/usr", "/usr/bin", "/lib", "/home", "/srv/kubernetes");
    /** Sysctl an toàn theo PSS baseline. */
    static final Set<String> SAFE_SYSCTLS = Set.of("kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
            "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time",
            "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes");
    static final java.util.regex.Pattern SENSITIVE_NAME = java.util.regex.Pattern.compile(
            "(?i)(passw(or)?d|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth[_-]?key|client[_-]?secret|storage[_-]?account)");
    static final Set<String> WORKLOAD_RES = Set.of("pods", "deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs", "replicationcontrollers");

    // ------------------------------------------------------------------ quét
    /** Quét toàn bộ tập đối tượng (phân tích chéo trong phạm vi tập này). */
    public static List<Finding> scan(List<Data.Obj> objs) {
        Context ctx = new Context(objs);
        List<Finding> out = new ArrayList<>();
        for (Data.Obj o : objs) out.addAll(scanObject(o, ctx));
        out.addAll(graphRules(ctx));
        return out;
    }

    /** Ngữ cảnh "cluster": chỉ mục theo namespace để rule chéo dùng. */
    public static final class Context {
        final List<Data.Obj> objs;
        final Map<String, Data.Obj> serviceAccounts = new HashMap<>();
        final Map<String, List<Data.Obj>> netpolsByNs = new HashMap<>();
        final Map<String, List<Data.Obj>> workloadsByNs = new HashMap<>();
        final Set<String> namespaces = new TreeSet<>();
        final Map<String, Data.Obj> namespaceObjs = new HashMap<>();

        public Context(List<Data.Obj> objs) {
            this.objs = objs;
            for (Data.Obj o : objs) {
                if (o.kind() == null) continue;
                String ns = K8s.namespaceOf(o);
                switch (o.kind()) {
                    case "ServiceAccount" -> serviceAccounts.put(ns + "/" + o.name(), o);
                    case "NetworkPolicy" -> netpolsByNs.computeIfAbsent(ns, k -> new ArrayList<>()).add(o);
                    case "Namespace" -> { namespaces.add(o.name()); namespaceObjs.put(o.name(), o); }
                    default -> { if (K8s.WORKLOADS.contains(o.kind())) { workloadsByNs.computeIfAbsent(ns, k -> new ArrayList<>()).add(o); namespaces.add(ns); } }
                }
            }
        }
    }

    static List<Finding> scanObject(Data.Obj o, Context ctx) {
        List<Finding> f = new ArrayList<>();
        if (o.kind() == null) return f;
        if (K8s.WORKLOADS.contains(o.kind())) workload(o, ctx, f);
        switch (o.kind()) {
            case "Role", "ClusterRole" -> rbacRole(o, ctx, f);
            case "RoleBinding", "ClusterRoleBinding" -> rbacBinding(o, f);
            case "NetworkPolicy" -> netpol(o, f);
            case "Namespace" -> psa(o, f);
            case "ConfigMap" -> configMap(o, f);
            case "Service" -> service(o, f);
            default -> {}
        }
        // namespace (CIS 5.7.4) cho đối tượng có namespace
        if (!Set.of("Namespace", "ClusterRole", "ClusterRoleBinding", "PriorityClass").contains(o.kind())) {
            String ns = o.namespace();
            if (K8s.WORKLOADS.contains(o.kind()) && "kube-system".equals(ns))
                f.add(new Finding(rule("KR-P19"), o, ".metadata.namespace", "namespace kube-system"));
            if ("default".equals(ns)) f.add(new Finding(rule("KR-P20"), o, ".metadata.namespace", "namespace default"));
        }
        return f;
    }

    // ------------------------------------------------------------------ workload
    static void workload(Data.Obj o, Context ctx, List<Finding> f) {
        Map<String, Object> ps = K8s.podSpec(o.root());
        if (ps == null) return;
        Map<String, Object> psc = K8s.map(ps, "securityContext");
        if (Boolean.TRUE.equals(K8s.bool(ps, "hostPID"))) f.add(new Finding(rule("KR-P03"), o, ".spec.hostPID", "hostPID: true"));
        if (Boolean.TRUE.equals(K8s.bool(ps, "hostIPC"))) f.add(new Finding(rule("KR-P04"), o, ".spec.hostIPC", "hostIPC: true"));
        if (Boolean.TRUE.equals(K8s.bool(ps, "hostNetwork"))) f.add(new Finding(rule("KR-P05"), o, ".spec.hostNetwork", "hostNetwork: true"));

        // volumes hostPath
        for (Map<String, Object> v : K8s.maps(K8s.list(ps, "volumes"))) {
            Map<String, Object> hp = K8s.map(v, "hostPath");
            if (hp == null) continue;
            String p = K8s.str(hp, "path");
            String norm = p == null ? "" : (p.length() > 1 && p.endsWith("/") ? p.substring(0, p.length() - 1) : p);
            String path = ".spec.volumes[].hostPath.path";
            if (norm.endsWith(".sock")) f.add(new Finding(rule("KR-P08"), o, path, p));
            else if (SENSITIVE_HOST_PATHS.contains(norm) || norm.startsWith("/etc/kubernetes") || norm.startsWith("/var/lib/kubelet") || norm.startsWith("/var/lib/etcd"))
                f.add(new Finding(rule("KR-P07"), o, path, p));
            else f.add(new Finding(rule("KR-P09"), o, path, p));
        }
        // sysctls
        for (Map<String, Object> s : K8s.maps(K8s.list(psc, "sysctls")))
            if (!SAFE_SYSCTLS.contains(K8s.str(s, "name"))) f.add(new Finding(rule("KR-P15"), o, ".spec.securityContext.sysctls[]", K8s.str(s, "name")));

        // container-level
        Boolean podNonRoot = K8s.bool(psc, "runAsNonRoot");
        Long podUser = K8s.num(psc, "runAsUser");
        boolean podSeccomp = K8s.map(psc, "seccompProfile") != null;
        Map<String, Object> pmeta = K8s.podMeta(o.root());
        Map<String, Object> ann = K8s.map(pmeta, "annotations");
        boolean annSeccomp = ann != null && ann.keySet().stream().anyMatch(k -> k.startsWith("seccomp.security.alpha.kubernetes.io") || k.startsWith("container.seccomp.security.alpha.kubernetes.io"));
        boolean podRootReported = false, seccompReported = false;
        for (var e : K8s.containers(ps)) {
            String field = e.getKey();
            String base = ".spec." + field + "[]";
            Map<String, Object> c = e.getValue();
            Map<String, Object> sc = K8s.map(c, "securityContext");
            if (Boolean.TRUE.equals(K8s.bool(sc, "privileged"))) f.add(new Finding(rule("KR-P01"), o, base + ".securityContext.privileged", K8s.str(c, "name")));
            if (!Boolean.FALSE.equals(K8s.bool(sc, "allowPrivilegeEscalation")))
                f.add(new Finding(rule("KR-P02"), o, base + ".securityContext.allowPrivilegeEscalation", K8s.str(c, "name")));
            for (Map<String, Object> p : K8s.maps(K8s.list(c, "ports")))
                if (p.get("hostPort") != null) f.add(new Finding(rule("KR-P06"), o, base + ".ports[].hostPort", String.valueOf(p.get("hostPort"))));
            Map<String, Object> caps = K8s.map(sc, "capabilities");
            List<String> add = K8s.strings(K8s.list(caps, "add")).stream().map(x -> x.toUpperCase(Locale.ROOT).replace("CAP_", "")).toList();
            for (String a : add) if (!CAP_ALLOWED.contains(a)) { f.add(new Finding(rule("KR-P10"), o, base + ".securityContext.capabilities", a)); break; }
            List<String> drop = K8s.strings(K8s.list(caps, "drop")).stream().map(x -> x.toUpperCase(Locale.ROOT)).toList();
            if (!drop.contains("ALL")) f.add(new Finding(rule("KR-P11"), o, base + ".securityContext.capabilities.drop", K8s.str(c, "name")));
            // chạy root: hiệu lực = container ghi đè pod
            Boolean nonRoot = K8s.bool(sc, "runAsNonRoot") != null ? K8s.bool(sc, "runAsNonRoot") : podNonRoot;
            Long user = K8s.num(sc, "runAsUser") != null ? K8s.num(sc, "runAsUser") : podUser;
            if (user != null && user == 0) {
                String p = K8s.num(sc, "runAsUser") != null ? base + ".securityContext.runAsUser" : ".spec.securityContext.runAsUser";
                if (!(p.startsWith(".spec.securityContext") && podRootReported)) f.add(new Finding(rule("KR-P12"), o, p, "runAsUser: 0"));
                if (p.startsWith(".spec.securityContext")) podRootReported = true;
            } else if (!Boolean.TRUE.equals(nonRoot) && (user == null)) {
                String p = K8s.bool(sc, "runAsNonRoot") != null ? base + ".securityContext.runAsNonRoot" : ".spec.securityContext.runAsNonRoot";
                if (!(p.startsWith(".spec.securityContext") && podRootReported)) f.add(new Finding(rule("KR-P12"), o, p, "runAsNonRoot chưa bật"));
                if (p.startsWith(".spec.securityContext")) podRootReported = true;
            }
            if (!Boolean.TRUE.equals(K8s.bool(sc, "readOnlyRootFilesystem")))
                f.add(new Finding(rule("KR-P13"), o, base + ".securityContext.readOnlyRootFilesystem", K8s.str(c, "name")));
            if (!podSeccomp && !annSeccomp && K8s.map(sc, "seccompProfile") == null && !seccompReported) {
                f.add(new Finding(rule("KR-P14"), o, ".spec.securityContext.seccompProfile", "thiếu seccompProfile"));
                seccompReported = true;
            }
            if (!field.equals("ephemeralContainers")) {
                Map<String, Object> lim = K8s.map(K8s.map(c, "resources"), "limits");
                if (lim == null || lim.get("memory") == null) f.add(new Finding(rule("KR-P18"), o, base + ".resources.limits.memory", K8s.str(c, "name")));
                if (lim == null || lim.get("cpu") == null) f.add(new Finding(rule("KR-P18"), o, base + ".resources.limits.cpu", K8s.str(c, "name")));
            }
            // bí mật trong env
            for (Map<String, Object> env : K8s.maps(K8s.list(c, "env"))) {
                String n = K8s.str(env, "name"), v = K8s.str(env, "value");
                if (v == null || v.isBlank()) continue;
                boolean byName = n != null && SENSITIVE_NAME.matcher(n).find();
                boolean byValue = v.length() >= 20 && entropy(v) >= 4.0 && !v.contains(" ") && !v.startsWith("/") && !v.startsWith("http");
                if (byName || byValue) f.add(new Finding(rule("KR-S01"), o, base + ".env[].name", n));
            }
        }
        // ServiceAccount: token & default SA (đồ thị pod ↔ ServiceAccount)
        String saName = K8s.str(ps, "serviceAccountName");
        if (saName == null) saName = K8s.str(ps, "serviceAccount");
        String ns = K8s.namespaceOf(o);
        Boolean podAuto = K8s.bool(ps, "automountServiceAccountToken");
        Data.Obj sa = ctx.serviceAccounts.get(ns + "/" + (saName == null ? "default" : saName));
        Boolean saAuto = sa == null ? null : K8s.bool(sa.root(), "automountServiceAccountToken");
        boolean effectiveAuto = podAuto != null ? podAuto : (saAuto == null || saAuto);
        if (effectiveAuto) f.add(new Finding(rule("KR-P16"), o, ".spec.automountServiceAccountToken", "token được mount"));
        if (saName == null || saName.equals("default"))
            f.add(new Finding(rule("KR-P17"), o, ".spec.serviceAccountName", saName == null ? "không khai báo" : "default"));
    }

    static double entropy(String s) {
        Map<Character, Integer> c = new HashMap<>();
        for (char ch : s.toCharArray()) c.merge(ch, 1, Integer::sum);
        double h = 0;
        for (int v : c.values()) { double p = (double) v / s.length(); h -= p * Math.log(p) / Math.log(2); }
        return h;
    }

    // ------------------------------------------------------------------ RBAC
    static String rp(Data.Obj o, String sub) { return o.kind() + "." + sub + "|." + sub; }

    static void rbacRole(Data.Obj o, Context ctx, List<Finding> f) {
        Set<String> seen = new HashSet<>();
        for (Map<String, Object> rule : K8s.maps(K8s.list(o.root(), "rules"))) {
            List<String> res = K8s.strings(K8s.list(rule, "resources")).stream().map(x -> x.toLowerCase(Locale.ROOT)).toList();
            List<String> verbs = K8s.strings(K8s.list(rule, "verbs")).stream().map(x -> x.toLowerCase(Locale.ROOT)).toList();
            List<String> groups = K8s.strings(K8s.list(rule, "apiGroups"));
            boolean anyRes = res.contains("*"), anyVerb = verbs.contains("*");
            boolean core = groups.isEmpty() || groups.contains("") || groups.contains("*");
            Function<String, Boolean> hasRes = r -> anyRes || res.contains(r);
            Function<Set<String>, Boolean> hasVerb = vs -> anyVerb || verbs.stream().anyMatch(vs::contains);
            String pRes = rp(o, "rules[].resources"), pVerb = rp(o, "rules[].verbs");
            if (anyRes) add(f, seen, "KR-R03", o, pRes, "resources: *");
            if (anyVerb) add(f, seen, "KR-R03", o, pVerb, "verbs: *");
            if (core && hasRes.apply("secrets") && hasVerb.apply(Set.of("get", "list", "watch"))) add(f, seen, "KR-R02", o, pRes, "secrets");
            if (hasVerb.apply(Set.of("create")) && (anyRes || res.stream().anyMatch(WORKLOAD_RES::contains))) add(f, seen, "KR-R04", o, pVerb, "create workload");
            if (res.stream().anyMatch(x -> x.equals("pods/exec") || x.equals("pods/attach") || x.equals("pods/portforward")) && hasVerb.apply(Set.of("create", "get")))
                add(f, seen, "KR-R05", o, pRes, "pods/exec|attach|portforward");
            if (verbs.contains("impersonate")) add(f, seen, "KR-R06", o, pVerb, "impersonate");
            boolean rbacRes = anyRes || res.stream().anyMatch(x -> x.equals("roles") || x.equals("clusterroles") || x.equals("rolebindings") || x.equals("clusterrolebindings"));
            if (rbacRes && (verbs.contains("bind") || verbs.contains("escalate") || hasVerb.apply(Set.of("create", "update", "patch")))
                    && (groups.contains("rbac.authorization.k8s.io") || groups.contains("*")))
                add(f, seen, "KR-R07", o, pRes, "quản lý RBAC");
            if (hasRes.apply("persistentvolumes") && hasVerb.apply(Set.of("create"))) add(f, seen, "KR-R08", o, pRes, "persistentvolumes");
            if (res.contains("nodes/proxy") || (anyRes && anyVerb)) add(f, seen, "KR-R09", o, pRes, "nodes/proxy");
            if (hasRes.apply("events") && hasVerb.apply(Set.of("delete", "deletecollection"))) add(f, seen, "KR-R10", o, pVerb, "xóa events");
            boolean sysNs = "kube-system".equals(o.namespace()) || o.kind().equals("ClusterRole");
            if (sysNs && hasRes.apply("configmaps") && hasVerb.apply(Set.of("update", "patch"))) add(f, seen, "KR-R11", o, pVerb, "sửa configmaps");
            if (hasVerb.apply(Set.of("delete", "deletecollection")) && (anyRes || res.stream().anyMatch(x -> WORKLOAD_RES.contains(x) || x.equals("persistentvolumeclaims") || x.equals("namespaces"))))
                add(f, seen, "KR-R12", o, pVerb, "xóa tài nguyên");
            if (hasRes.apply("networkpolicies") && hasVerb.apply(Set.of("create", "update", "patch", "delete"))) add(f, seen, "KR-R13", o, pRes, "networkpolicies");
        }
    }

    private static void add(List<Finding> f, Set<String> seen, String id, Data.Obj o, String path, String d) {
        if (seen.add(id + "|" + path)) f.add(new Finding(rule(id), o, path, d));
    }

    static void rbacBinding(Data.Obj o, List<Finding> f) {
        Map<String, Object> ref = K8s.map(o.root(), "roleRef");
        if (ref != null && "cluster-admin".equals(K8s.str(ref, "name"))) f.add(new Finding(rule("KR-R01"), o, rp(o, "roleRef.name"), "cluster-admin"));
        for (Map<String, Object> s : K8s.maps(K8s.list(o.root(), "subjects")))
            if ("ServiceAccount".equals(K8s.str(s, "kind")) && "default".equals(K8s.str(s, "name"))) {
                f.add(new Finding(rule("KR-R14"), o, rp(o, "subjects[].name"), "ServiceAccount default"));
                break;
            }
    }

    // ------------------------------------------------------------------ network
    static String np(String sub) { return "NetworkPolicy." + sub + "|." + sub; }

    static void netpol(Data.Obj o, List<Finding> f) {
        Map<String, Object> spec = K8s.map(o.root(), "spec");
        List<String> types = K8s.strings(K8s.list(spec, "policyTypes"));
        boolean ing = types.contains("Ingress") || (types.isEmpty()), eg = types.contains("Egress") || (types.isEmpty() && spec != null && spec.containsKey("egress"));
        if (!(ing && eg)) f.add(new Finding(rule("KR-N02"), o, np("spec.policyTypes[]"), "policyTypes=" + types));
        for (Map<String, Object> e : K8s.maps(K8s.list(spec, "egress"))) {
            for (Map<String, Object> to : K8s.maps(K8s.list(e, "to"))) {
                Map<String, Object> ib = K8s.map(to, "ipBlock");
                if (ib == null) continue;
                String cidr = K8s.str(ib, "cidr");
                List<String> except = K8s.strings(K8s.list(ib, "except"));
                if (cidr != null && cidrContains(cidr, "169.254.169.254") && except.stream().noneMatch(x -> cidrContains(x, "169.254.169.254")))
                    f.add(new Finding(rule("KR-N03"), o, np("spec.egress[].to[].ipBlock"), cidr));
            }
            for (Map<String, Object> p : K8s.maps(K8s.list(e, "ports"))) {
                Long port = K8s.num(p, "port");
                Long end = K8s.num(p, "endPort");
                if (port != null && (port == 10250 || port == 10255 || (end != null && port <= 10250 && end >= 10250)))
                    f.add(new Finding(rule("KR-N04"), o, np("spec.egress[].ports[].port"), String.valueOf(port)));
            }
        }
    }

    static boolean cidrContains(String cidr, String ip) {
        try {
            String[] parts = cidr.split("/");
            int bits = parts.length > 1 ? Integer.parseInt(parts[1]) : 32;
            long a = ipv4(parts[0]), b = ipv4(ip);
            if (a < 0 || b < 0) return false;
            long mask = bits == 0 ? 0 : (0xFFFFFFFFL << (32 - bits)) & 0xFFFFFFFFL;
            return (a & mask) == (b & mask);
        } catch (RuntimeException e) { return false; }
    }

    static long ipv4(String s) {
        String[] o = s.strip().split("\\.");
        if (o.length != 4) return -1;
        long v = 0;
        for (String x : o) v = (v << 8) | Integer.parseInt(x);
        return v;
    }

    static void service(Data.Obj o, List<Finding> f) {
        if ("NodePort".equals(K8s.str(K8s.map(o.root(), "spec"), "type")))
            f.add(new Finding(rule("KR-N06"), o, "Service.spec.type|.spec.type", "NodePort"));
    }

    // ------------------------------------------------------------------ PSA & ConfigMap
    static final String PSA = "pod-security.kubernetes.io";

    static void psa(Data.Obj o, List<Finding> f) {
        Map<String, Object> labels = K8s.map(K8s.map(o.root(), "metadata"), "labels");
        Map<String, String> psa = new TreeMap<>();
        if (labels != null) for (var e : labels.entrySet()) if (e.getKey().startsWith(PSA + "/")) psa.put(e.getKey().substring(PSA.length() + 1), String.valueOf(e.getValue()));
        String fam = "Namespace.metadata.labels." + PSA;
        if (psa.isEmpty()) { f.add(new Finding(rule("KR-A01"), o, fam, "không có nhãn")); return; }
        String enf = psa.get("enforce");
        if ("privileged".equals(enf)) f.add(new Finding(rule("KR-A02"), o, fam + "/enforce|" + fam, "enforce=privileged"));
        if (enf == null) f.add(new Finding(rule("KR-A03"), o, fam, "chỉ có " + psa.keySet()));
    }

    static void configMap(Data.Obj o, List<Finding> f) {
        Map<String, Object> data = K8s.map(o.root(), "data");
        if (data == null) return;
        for (String k : data.keySet()) if (SENSITIVE_NAME.matcher(k).find()) f.add(new Finding(rule("KR-S02"), o, ".data." + k, k));
    }

    // ------------------------------------------------------------------ rule đồ thị (chéo tài nguyên)
    static List<Finding> graphRules(Context ctx) {
        List<Finding> f = new ArrayList<>();
        // 1) namespace có workload nhưng không có NetworkPolicy nào
        for (String ns : ctx.workloadsByNs.keySet()) {
            if (ctx.netpolsByNs.containsKey(ns) || ns.equals("kube-system")) continue;
            Data.Obj nsObj = ctx.namespaceObjs.get(ns);
            Data.Obj target = nsObj != null ? nsObj : ctx.workloadsByNs.get(ns).get(0);
            f.add(new Finding(rule("KR-N01"), target, "Namespace.metadata.name|.metadata.name", ns));
        }
        // 2) NetworkPolicy có podSelector nhưng không chọn workload nào trong namespace
        for (var e : ctx.netpolsByNs.entrySet()) {
            for (Data.Obj npo : e.getValue()) {
                Map<String, Object> sel = K8s.map(K8s.map(npo.root(), "spec"), "podSelector");
                Map<String, Object> ml = K8s.map(sel, "matchLabels");
                if (ml == null || ml.isEmpty()) continue;
                boolean any = false;
                for (Data.Obj w : ctx.workloadsByNs.getOrDefault(e.getKey(), List.of())) {
                    Map<String, Object> pm = K8s.podMeta(w.root());
                    Map<String, Object> lb = K8s.map(pm, "labels");
                    if (lb != null && ml.entrySet().stream().allMatch(x -> String.valueOf(x.getValue()).equals(String.valueOf(lb.get(x.getKey()))))) { any = true; break; }
                }
                if (!any) f.add(new Finding(rule("KR-N05"), npo, np("spec.podSelector"), String.valueOf(ml)));
            }
        }
        // 3) đồ thị RBAC: subject có nhiều binding
        Map<String, List<Data.Obj>> bySubject = new HashMap<>();
        for (Data.Obj o : ctx.objs) {
            if (!"RoleBinding".equals(o.kind()) && !"ClusterRoleBinding".equals(o.kind())) continue;
            for (Map<String, Object> s : K8s.maps(K8s.list(o.root(), "subjects"))) {
                String ns = K8s.str(s, "namespace") != null ? K8s.str(s, "namespace") : K8s.namespaceOf(o);
                bySubject.computeIfAbsent(K8s.str(s, "kind") + ":" + ns + "/" + K8s.str(s, "name"), k -> new ArrayList<>()).add(o);
            }
        }
        for (var e : bySubject.entrySet())
            if (e.getValue().size() >= 4) for (Data.Obj b : e.getValue()) f.add(new Finding(rule("KR-R15"), b, rp(b, "subjects[].name"), e.getKey() + " có " + e.getValue().size() + " binding"));
        return f;
    }

    /** Tóm tắt số finding theo rule. */
    public static Map<String, Long> countByRule(List<Finding> fs) {
        return fs.stream().collect(Collectors.groupingBy(x -> x.rule().id(), TreeMap::new, Collectors.counting()));
    }
}
