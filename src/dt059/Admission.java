package dt059;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Validating admission webhook viết bằng JDK HttpServer: nhận AdmissionReview (JSON), quét đối tượng bằng KubeRules-J
 * với ngữ cảnh là các đối tượng đã có trong cluster, TỪ CHỐI nếu có finding mức HIGH.
 * So sánh với baseline: Pod Security Admission mức "baseline" (tính năng có sẵn của Kubernetes) mô phỏng lại.
 * Lưu ý: webhook thật cần HTTPS; ở đây dùng HTTP cục bộ để kiểm thử.
 */
public final class Admission {
    public enum Policy { KUBERULES_J, PSA_BASELINE }

    public record Decision(boolean allowed, List<String> reasons) {}

    /** Quyết định cho một đối tượng. */
    public static Decision decide(Policy pol, Data.Obj o, Rules.Context ctx) {
        List<String> reasons = new ArrayList<>();
        if (pol == Policy.KUBERULES_J) {
            for (Rules.Finding f : Rules.scanObject(o, ctx))
                if (f.rule().sev() == Rules.Sev.HIGH) reasons.add(f.rule().id() + " " + f.rule().title() + " (" + f.path() + ")");
        } else reasons.addAll(psaBaseline(o));
        return new Decision(reasons.isEmpty(), reasons);
    }

    /** Capability được thêm hợp lệ theo PSS baseline. */
    static final Set<String> BASELINE_CAPS = Set.of("AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
            "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT");

    /** Mô phỏng Pod Security Admission enforce=baseline (chỉ áp dụng cho workload). */
    static List<String> psaBaseline(Data.Obj o) {
        List<String> r = new ArrayList<>();
        Map<String, Object> ps = K8s.podSpec(o.root());
        if (ps == null) return r;
        for (String h : List.of("hostPID", "hostIPC", "hostNetwork")) if (Boolean.TRUE.equals(K8s.bool(ps, h))) r.add("PSA baseline: " + h);
        for (Map<String, Object> v : K8s.maps(K8s.list(ps, "volumes"))) if (v.containsKey("hostPath")) { r.add("PSA baseline: hostPath"); break; }
        for (Map<String, Object> s : K8s.maps(K8s.list(K8s.map(ps, "securityContext"), "sysctls")))
            if (!Rules.SAFE_SYSCTLS.contains(K8s.str(s, "name"))) r.add("PSA baseline: sysctl " + K8s.str(s, "name"));
        for (var e : K8s.containers(ps)) {
            Map<String, Object> sc = K8s.map(e.getValue(), "securityContext");
            if (Boolean.TRUE.equals(K8s.bool(sc, "privileged"))) r.add("PSA baseline: privileged");
            for (String c : K8s.strings(K8s.list(K8s.map(sc, "capabilities"), "add")))
                if (!BASELINE_CAPS.contains(c.toUpperCase(Locale.ROOT).replace("CAP_", ""))) r.add("PSA baseline: capability " + c);
            for (Map<String, Object> p : K8s.maps(K8s.list(e.getValue(), "ports"))) if (p.get("hostPort") != null) r.add("PSA baseline: hostPort");
        }
        return r;
    }

    // ------------------------------------------------------------------ webhook HTTP
    public static HttpServer start(int port, Policy pol, Rules.Context ctx) throws IOException {
        System.setProperty("sun.net.httpserver.nodelay", "true"); // tắt Nagle: tránh trễ 40 ms giả trên localhost
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        srv.createContext("/validate", ex -> {
            String body;
            try (InputStream in = ex.getRequestBody()) { body = new String(in.readAllBytes(), StandardCharsets.UTF_8); }
            String resp;
            int code = 200;
            try { resp = handle(body, pol, ctx); }
            catch (RuntimeException e) { code = 400; resp = Json.write(Map.of("error", String.valueOf(e.getMessage()))); }
            byte[] out = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(code, out.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(out); }
        });
        srv.start();
        return srv;
    }

    @SuppressWarnings("unchecked")
    static String handle(String body, Policy pol, Rules.Context ctx) {
        Map<String, Object> review = (Map<String, Object>) Json.parse(body);
        Map<String, Object> req = K8s.map(review, "request");
        if (req == null) throw new IllegalArgumentException("thiếu request");
        Map<String, Object> obj = K8s.map(req, "object");
        if (obj == null) throw new IllegalArgumentException("thiếu request.object");
        Map<String, Object> meta = K8s.map(obj, "metadata");
        Data.Obj o = new Data.Obj("admission", 0, K8s.str(obj, "kind"), K8s.str(meta, "name"), K8s.str(meta, "namespace"), obj);
        Decision d = decide(pol, o, ctx);
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("uid", K8s.str(req, "uid"));
        r.put("allowed", d.allowed());
        if (!d.allowed()) r.put("status", Map.of("code", 403, "message", String.join("; ", d.reasons())));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("apiVersion", "admission.k8s.io/v1");
        out.put("kind", "AdmissionReview");
        out.put("response", r);
        return Json.write(out);
    }

    public static String review(Data.Obj o, String uid) {
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("uid", uid);
        req.put("operation", "CREATE");
        req.put("object", o.root());
        Map<String, Object> rv = new LinkedHashMap<>();
        rv.put("apiVersion", "admission.k8s.io/v1");
        rv.put("kind", "AdmissionReview");
        rv.put("request", req);
        return Json.write(rv);
    }

    /** Gửi một AdmissionReview tới webhook, trả về [allowed, latency ns]. */
    @SuppressWarnings("unchecked")
    public static Object[] call(HttpClient client, int port, Data.Obj o, String uid) throws IOException, InterruptedException {
        long t0 = System.nanoTime();
        HttpResponse<String> r = client.send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/validate"))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(review(o, uid))).build(),
                HttpResponse.BodyHandlers.ofString());
        long dt = System.nanoTime() - t0;
        Map<String, Object> resp = K8s.map((Map<String, Object>) Json.parse(r.body()), "response");
        if (!uid.equals(K8s.str(resp, "uid"))) throw new IllegalStateException("uid không khớp");
        Map<String, Object> st = K8s.map(resp, "status");
        return new Object[]{Boolean.TRUE.equals(resp.get("allowed")), dt, st == null ? "" : K8s.str(st, "message")};
    }
}
