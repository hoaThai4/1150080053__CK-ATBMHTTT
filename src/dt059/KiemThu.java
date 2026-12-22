package dt059;

import com.sun.net.httpserver.HttpServer;

import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/** Bộ kiểm thử unit / integration / negative (không dùng JUnit để giữ Java thuần). */
public final class KiemThu {
    static int pass = 0, fail = 0;

    interface Body { void run() throws Exception; }

    static void test(String name, Body b) {
        try { b.run(); pass++; System.out.println("  PASS  " + name); }
        catch (Throwable e) { fail++; System.out.println("  FAIL  " + name + " → " + e); }
    }

    static void check(boolean c, String msg) { if (!c) throw new AssertionError(msg); }

    static List<Data.Obj> objs(String yaml) {
        List<Data.Obj> out = new ArrayList<>();
        int i = 0;
        for (Object d : Yaml.loadAll(yaml)) {
            @SuppressWarnings("unchecked") Map<String, Object> m = (Map<String, Object>) d;
            Map<String, Object> meta = K8s.map(m, "metadata");
            out.add(new Data.Obj("t.yaml", i++, K8s.str(m, "kind"), K8s.str(meta, "name"), K8s.str(meta, "namespace"), m));
        }
        return out;
    }

    static Set<String> ids(List<Rules.Finding> f) { Set<String> s = new TreeSet<>(); for (Rules.Finding x : f) s.add(x.rule().id()); return s; }

    static final String SECURE_POD = """
            apiVersion: v1
            kind: Pod
            metadata: {name: ok, namespace: app}
            spec:
              automountServiceAccountToken: false
              serviceAccountName: app-sa
              securityContext:
                runAsNonRoot: true
                seccompProfile: {type: RuntimeDefault}
              containers:
              - name: c
                image: nginx@sha256:abc
                securityContext:
                  allowPrivilegeEscalation: false
                  readOnlyRootFilesystem: true
                  capabilities: {drop: [ALL]}
                resources:
                  limits: {cpu: 100m, memory: 64Mi}
            """;

    public static void main(String[] args) throws Exception {
        Path root = Common.root();
        Util.banner("KIỂM THỬ – unit / integration / negative");

        System.out.println("[YAML]");
        test("mapping, sequence, flow, comment", () -> {
            Object o = Yaml.loadAll("a: 1 # chú thích\nb: [x, 'y', \"z\"]\nc:\n  - k: v\n    n: 2\n  - plain\nd: {p: q, r: [1, 2]}\n").get(0);
            check(Json.write(o).equals("{\"a\":1,\"b\":[\"x\",\"y\",\"z\"],\"c\":[{\"k\":\"v\",\"n\":2},\"plain\"],\"d\":{\"p\":\"q\",\"r\":[1,2]}}"), Json.write(o));
        });
        test("block scalar | và >-", () -> {
            Object o = Yaml.loadAll("a: |\n  dòng 1\n  dòng 2\nb: >-\n  gập\n  dòng\n").get(0);
            check(Json.write(o).equals("{\"a\":\"dòng 1\\ndòng 2\\n\",\"b\":\"gập dòng\"}"), Json.write(o));
        });
        test("nhiều document và --- đầu file", () -> check(Yaml.loadAll("---\na: 1\n---\nb: 2\n---\n").size() == 2, "phải 2 document"));
        test("kiểu dữ liệu: bool, null, số, chuỗi số có nháy", () -> {
            Map<?, ?> m = (Map<?, ?>) Yaml.loadAll("t: true\nn: null\ni: 42\nf: 1.5\ns: \"8.5\"\n").get(0);
            check(m.get("t").equals(true) && m.get("n") == null && m.get("i").equals(42L) && m.get("f").equals(1.5) && m.get("s").equals("8.5"), m.toString());
        });
        test("sequence cùng mức thụt lề với khóa", () -> {
            Map<?, ?> m = (Map<?, ?>) Yaml.loadAll("verbs:\n- get\n- list\nx: 1\n").get(0);
            check(m.get("verbs").equals(List.of("get", "list")) && m.get("x").equals(1L), m.toString());
        });
        test("ghi YAML rồi đọc lại giữ nguyên cấu trúc", () -> {
            Object o = Yaml.loadAll(SECURE_POD).get(0);
            check(Json.write(Yaml.loadAll(Yaml.dump(o)).get(0)).equals(Json.write(o)), "vòng lặp YAML lệch");
        });
        test("đọc được toàn bộ 241 manifest Kalm (445 đối tượng)", () -> check(Data.kalmObjects(root).size() == 445, "số đối tượng"));
        test("đọc được 16 file Goat (35 đối tượng)", () -> check(Data.goatObjects(root).size() == 35, "số đối tượng"));
        test("NEGATIVE: YAML thiếu dấu ':' báo lỗi có số dòng", () -> {
            try { Yaml.loadAll("a: 1\nkhông có hai chấm\n"); throw new AssertionError("phải lỗi"); }
            catch (IllegalArgumentException e) { check(e.getMessage().contains("Dòng 2"), e.getMessage()); }
        });
        test("NEGATIVE: file rỗng / chỉ chú thích → 0 document", () -> check(Yaml.loadAll("# rỗng\n\n").isEmpty(), "phải rỗng"));

        System.out.println("[JSON]");
        test("parse/write khứ hồi, escape unicode", () -> {
            String s = "{\"a\":[1,2.5,true,null],\"b\":\"x\\\"y\\u00e9\"}";
            check(Json.write(Json.parse(s)).equals("{\"a\":[1,2.5,true,null],\"b\":\"x\\\"yé\"}"), Json.write(Json.parse(s)));
        });
        test("NEGATIVE: JSON hỏng báo lỗi", () -> {
            try { Json.parse("{\"a\":}"); throw new AssertionError("phải lỗi"); } catch (IllegalArgumentException e) { /* đúng */ }
        });

        System.out.println("[Bộ chấm Kalm]");
        Scorer sc = new Scorer(Data.loadBench(root));
        List<Data.Alert> res = Data.loadScannerResults(root);
        test("pathsMatch: phương án tách '|'", () -> check(Scorer.pathsMatch("A.x|.x", ".y|.x") && !Scorer.pathsMatch(".x", ".y") && Scorer.pathsMatch(null, null), "pathsMatch"));
        test("tái hiện bản Python tham chiếu: KICS F1 0.661, cov 0.493", () -> {
            Scorer.Result r = sc.score(Common.only(res, List.of("kics")));
            check(Math.abs(r.f1() - 0.6607) < 1e-3 && Math.abs(r.coverage() - 0.4933) < 1e-3, r.f1() + " " + r.coverage());
        });
        test("tái hiện bản Python tham chiếu: gộp 10 scanner F1 0.881", () -> check(Math.abs(sc.score(res).f1() - 0.8810) < 1e-3, "union"));
        test("75 check gốc, 229 biến thể", () -> check(sc.baseIds().size() == 75 && sc.bench().size() == 229, "benchmark"));
        test("NEGATIVE: tập cảnh báo rỗng → F1 0, coverage 0", () -> { Scorer.Result r = sc.score(List.of()); check(r.f1() == 0 && r.coverage() == 0, "rỗng"); });
        test("cảnh báo đúng check sai đường dẫn không được tính", () -> {
            Data.Alert a = new Data.Alert("x", "POD-032-2", "pod-032-2-privileged-container", "r", "r", "alert", ".spec.sai", "Deployment", "", "");
            check(!sc.alertMatches(a), "không được khớp");
        });

        System.out.println("[KubeRules-J]");
        test("pod an toàn: không có finding cấp đối tượng nào", () -> {
            List<Data.Obj> o = objs(SECURE_POD);
            List<Rules.Finding> f = Rules.scanObject(o.get(0), new Rules.Context(o));
            check(f.isEmpty(), ids(f).toString());
        });
        test("privileged + hostPID + docker.sock", () -> {
            String y = SECURE_POD.replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: false\n      privileged: true")
                    .replace("  automountServiceAccountToken: false", "  automountServiceAccountToken: false\n  hostPID: true\n  volumes:\n  - name: s\n    hostPath: {path: /var/run/docker.sock}");
            Set<String> s = ids(Rules.scan(objs(y)));
            check(s.containsAll(List.of("KR-P01", "KR-P03", "KR-P08")), s.toString());
        });
        test("runAsUser 0 ở container ghi đè pod", () -> {
            String y = SECURE_POD.replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: true\n      runAsUser: 0");
            check(Rules.scan(objs(y)).stream().anyMatch(x -> x.rule().id().equals("KR-P12") && x.path().contains("containers[]")), "KR-P12");
        });
        test("capability: NET_BIND_SERVICE được phép, SYS_ADMIN bị bắt", () -> {
            check(!ids(Rules.scan(objs(SECURE_POD.replace("drop: [ALL]", "drop: [ALL], add: [NET_BIND_SERVICE]")))).contains("KR-P10"), "NET_BIND_SERVICE");
            check(ids(Rules.scan(objs(SECURE_POD.replace("drop: [ALL]", "drop: [ALL], add: [SYS_ADMIN]")))).contains("KR-P10"), "SYS_ADMIN");
        });
        test("RBAC: wildcard, secrets, exec, impersonate", () -> {
            String y = "kind: ClusterRole\nmetadata: {name: r}\nrules:\n- apiGroups: ['']\n  resources: ['*']\n  verbs: [get]\n- apiGroups: ['']\n  resources: [pods/exec]\n  verbs: [create]\n- apiGroups: ['']\n  resources: [users]\n  verbs: [impersonate]\n";
            check(ids(Rules.scan(objs(y))).containsAll(List.of("KR-R02", "KR-R03", "KR-R05", "KR-R06")), ids(Rules.scan(objs(y))).toString());
        });
        test("RBAC: binding cluster-admin cho ServiceAccount default", () -> {
            String y = "kind: ClusterRoleBinding\nmetadata: {name: b}\nroleRef: {kind: ClusterRole, name: cluster-admin}\nsubjects:\n- {kind: ServiceAccount, name: default, namespace: x}\n";
            check(ids(Rules.scan(objs(y))).containsAll(List.of("KR-R01", "KR-R14")), "binding");
        });
        test("NetworkPolicy: metadata API, kubelet, một chiều", () -> {
            String y = "kind: NetworkPolicy\nmetadata: {name: n, namespace: a}\nspec:\n  podSelector: {}\n  policyTypes: [Egress]\n  egress:\n  - to:\n    - ipBlock: {cidr: 0.0.0.0/0}\n    ports:\n    - {port: 10250}\n";
            check(ids(Rules.scan(objs(y))).containsAll(List.of("KR-N02", "KR-N03", "KR-N04")), ids(Rules.scan(objs(y))).toString());
        });
        test("ipBlock có except 169.254.169.254/32 thì không báo", () -> {
            String y = "kind: NetworkPolicy\nmetadata: {name: n, namespace: a}\nspec:\n  podSelector: {}\n  policyTypes: [Ingress, Egress]\n  egress:\n  - to:\n    - ipBlock: {cidr: 0.0.0.0/0, except: [169.254.169.254/32]}\n";
            check(!ids(Rules.scan(objs(y))).contains("KR-N03"), "không được báo");
        });
        test("đồ thị: namespace có workload mà không có NetworkPolicy", () -> check(ids(Rules.scan(objs(SECURE_POD))).contains("KR-N01"), "KR-N01"));
        test("đồ thị: ServiceAccount automount=false được pod thừa kế", () -> {
            String y = SECURE_POD.replace("  automountServiceAccountToken: false\n", "") + "---\nkind: ServiceAccount\nmetadata: {name: app-sa, namespace: app}\nautomountServiceAccountToken: false\n";
            check(!ids(Rules.scan(objs(y))).contains("KR-P16"), "không được báo");
        });
        test("PSA: thiếu nhãn / privileged", () -> {
            check(ids(Rules.scan(objs("kind: Namespace\nmetadata: {name: a}\n"))).contains("KR-A01"), "A01");
            check(ids(Rules.scan(objs("kind: Namespace\nmetadata:\n  name: a\n  labels: {pod-security.kubernetes.io/enforce: privileged}\n"))).contains("KR-A02"), "A02");
        });
        test("bí mật trong env theo tên, bỏ qua secretKeyRef", () -> {
            String y = SECURE_POD.replace("    resources:", "    env:\n    - {name: DB_PASSWORD, value: hunter2}\n    - name: TOKEN\n      valueFrom: {secretKeyRef: {name: s, key: k}}\n    resources:");
            check(Rules.scan(objs(y)).stream().filter(x -> x.rule().id().equals("KR-S01")).count() == 1, "đúng 1 finding");
        });
        test("Goat: bắt đủ 29/29 lỗ hổng có chủ đích", () -> {
            List<Rules.Finding> f = Rules.scan(Data.goatObjects(root));
            for (Data.GoatLabel l : Data.goatLabels(root))
                check(f.stream().anyMatch(x -> x.obj().file().equals(l.file()) && Objects.equals(x.obj().name(), l.name()) && x.rule().issue().equals(l.issue())), l.toString());
        });

        System.out.println("[Mô hình gộp có học]");
        List<MetaModel.Sample> s = MetaModel.samples(res, sc);
        test("chia fold theo nhóm: một check gốc chỉ ở một fold", () -> {
            Map<String, Integer> f = MetaModel.groupFolds(s, 5, 1);
            Map<String, Set<Integer>> seen = new HashMap<>();
            for (MetaModel.Sample x : s) seen.computeIfAbsent(x.group(), k -> new HashSet<>()).add(f.get(x.group()));
            check(seen.values().stream().allMatch(v -> v.size() == 1), "rò rỉ nhóm");
        });
        test("nhãn cấp cảnh báo: 542 / 4821 khớp lỗi thật", () -> check(s.size() == 4821 && s.stream().mapToInt(MetaModel.Sample::y).sum() == 542, "nhãn"));
        test("target encoding chỉ dùng phần train (fold kiểm tra không có trong prior)", () -> {
            Map<String, Integer> f = MetaModel.groupFolds(s, 5, 1);
            List<MetaModel.Sample> tr = s.stream().filter(x -> f.get(x.group()) != 0).toList();
            MetaModel m = new MetaModel(MetaModel.Config.FULL, Common.scanners(res));
            m.fit(tr, 1);
            long trPos = tr.stream().filter(x -> x.y() == 1).count();
            check(Math.abs(m.globalPrior - (double) trPos / tr.size()) < 1e-12, "prior phải tính trên train");
        });
        test("xác suất dự đoán nằm trong (0,1) và tách được hai lớp (AUC > 0.8)", () -> {
            MetaModel m = new MetaModel(MetaModel.Config.FULL, Common.scanners(res));
            m.fit(s, 1);
            double sp = 0; int np = 0, nn = 0; double[] p = new double[s.size()];
            for (int i = 0; i < s.size(); i++) { p[i] = m.predict(s.get(i)); check(p[i] > 0 && p[i] < 1, "xác suất"); }
            long good = 0, tot = 0;
            Random r = new Random(1);
            for (int k = 0; k < 20000; k++) {
                int a = r.nextInt(s.size()), b = r.nextInt(s.size());
                if (s.get(a).y() == 1 && s.get(b).y() == 0) { tot++; if (p[a] > p[b]) good++; }
            }
            check((double) good / tot > 0.8, "AUC=" + (double) good / tot);
        });

        System.out.println("[Admission & sửa lỗi]");
        test("webhook HTTP: từ chối pod privileged, cho phép pod an toàn, uid khớp", () -> {
            List<Data.Obj> ok = objs(SECURE_POD);
            List<Data.Obj> bad = objs(SECURE_POD.replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: false\n      privileged: true"));
            HttpServer srv = Admission.start(0, Admission.Policy.KUBERULES_J, new Rules.Context(ok));
            try {
                HttpClient c = HttpClient.newHttpClient();
                check((Boolean) Admission.call(c, srv.getAddress().getPort(), ok.get(0), "u1")[0], "phải cho phép");
                check(!(Boolean) Admission.call(c, srv.getAddress().getPort(), bad.get(0), "u2")[0], "phải từ chối");
            } finally { srv.stop(0); }
        });
        test("NEGATIVE: AdmissionReview thiếu request.object → lỗi 400", () -> {
            try { Admission.handle("{\"request\":{\"uid\":\"x\"}}", Admission.Policy.KUBERULES_J, new Rules.Context(List.of())); throw new AssertionError("phải lỗi"); }
            catch (IllegalArgumentException e) { /* đúng */ }
        });
        test("tự sửa: privileged/hostPID/root được sửa, không sinh lỗi mới", () -> {
            String y = SECURE_POD.replace("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true\n      privileged: true").replace("  automountServiceAccountToken: false", "  automountServiceAccountToken: false\n  hostPID: true");
            List<Data.Obj> o = objs(y);
            Remediate.Outcome oc = Remediate.fix(o.get(0), new Rules.Context(o));
            check(oc.fixableBefore() >= 3 && oc.fixableAfter() == 0 && oc.introduced() == 0, oc.fixableBefore() + "→" + oc.fixableAfter() + " mới " + oc.introduced());
        });
        test("tự sửa không đụng vào bản gốc (deep copy)", () -> {
            List<Data.Obj> o = objs(SECURE_POD.replace("  automountServiceAccountToken: false", "  automountServiceAccountToken: false\n  hostPID: true"));
            Remediate.fix(o.get(0), new Rules.Context(o));
            check(Boolean.TRUE.equals(K8s.bool(K8s.podSpec(o.get(0).root()), "hostPID")), "bản gốc bị sửa");
        });
        test("dữ liệu khớp manifest SHA-256", () -> {
            for (String line : Files.readAllLines(root.resolve("data/MANIFEST.sha256"))) {
                if (line.isBlank()) continue;
                check(Util.sha256(root.resolve(line.substring(66))).equals(line.substring(0, 64)), line.substring(66));
            }
        });

        System.out.printf("%nKết quả: %d PASS, %d FAIL%n", pass, fail);
        if (fail > 0) System.exit(1);
    }
}
