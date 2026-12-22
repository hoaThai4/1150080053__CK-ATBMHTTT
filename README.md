# DT059: Kiểm toán cấu hình Kubernetes theo policy-as-code (Java)

Đề tài **DT059**, môn An toàn bảo mật HTTT. Viết bằng Java thuần (JDK 17 trở lên), không dùng thư viện ngoài.

- **Sinh viên:** Lâm Thái Hòa, MSSV 1150080053, lớp 11_ĐH_CNPM1
- **Giảng viên hướng dẫn:** ThS. Phạm Trọng Huynh

Phạm vi:
- **Tái lập** kết quả của bài *"A Comparison of Kubernetes Compliance Standards and Configuration Scanners"* (Krieger et al., arXiv 2606.24438, 2026) trên bộ **Kalm Benchmark**.
- **Cải tiến** bằng ba thành phần:
  1. Bộ rule Java **KubeRules-J**.
  2. **Mô hình gộp có học** (stacking) trên kết quả của 10 scanner.
  3. **Admission webhook** kèm **tự sửa lỗi**.

## Cài đặt

1. Cài JDK 17 trở lên, kiểm tra bằng `java -version` và `javac -version`.
2. Tải mã nguồn:

   ```
   git clone https://github.com/hoaThai4/1150080053__CK-ATBMHTTT.git
   cd 1150080053__CK-ATBMHTTT
   ```

3. Chạy toàn bộ: `.\chay_tat_ca.bat` (Windows) hoặc `./chay_tat_ca.sh` (Linux/macOS). Không cần cài thêm thư viện; mỗi lệnh tự biên dịch trước khi chạy.

## Chạy

| Lệnh (Windows `.bat`, Linux/macOS `.sh`) | Việc làm | Thời gian |
|---|---|---|
| `buoc1_du_lieu` | Kiểm tra SHA-256 của 263 file dữ liệu, thống kê dữ liệu (EDA) | 1 s |
| `buoc2_tai_lap` (hoặc `buoc2_scanner`, tên dùng trong báo cáo) | Chấm lại 10 scanner bằng bộ chấm Kalm viết lại bằng Java, so với số công bố | 2 s |
| `buoc3_luat_java` | KubeRules-J: chấm trên Kalm, kiểm tra ngoài trên Kubernetes Goat | 2 s |
| `buoc4_mo_hinh_gop` | Mô hình gộp có học: CV 5 fold theo check gốc × 3 seed, ablation | ~40 s |
| `buoc5_admission` | Webhook HTTP so với Pod Security Admission baseline; tự sửa rồi quét lại | 3 s |
| `buoc6_ket_qua` | Bảng so sánh, kiểm định, phân tích lỗi, chi phí | 2 s |
| `buoc7_demo [file.yaml]` | Quét một file bất kỳ (mặc định: Goat system-monitor) | 1 s |
| `kiem_thu` | 40 kiểm thử unit / integration / negative | 10 s |
| `chay_tat_ca` | Chạy tất cả theo thứ tự | ~1 phút |

Kết quả và log nằm trong `results/`. Mọi seed đều cố định, nên chạy lại cho ra cùng các con số (trừ thời gian chạy).

## Dữ liệu (`data/raw`, kiểm bằng `data/MANIFEST.sha256`)

| Nguồn | Phiên bản | Giấy phép | Dùng làm gì |
|---|---|---|---|
| Kalm Benchmark (github.com/dynatrace-oss/Kalm-Benchmark) | commit `a35077f` (27/10/2026) | Apache-2.0 | 241 manifest, 75 check gốc, 229 biến thể có nhãn alert/pass, đường dẫn YAML, điểm CCSS |
| Kết quả 10 scanner do tác giả Kalm chạy | lưu trong `data/kalm.db` của repo, xuất ra CSV | Apache-2.0 | 15.097 dòng, 4.821 cảnh báo (KICS 2.1.14, Trivy 0.68.2, Checkov 3.2.487, …) |
| Kubernetes Goat (github.com/madhuakula/kubernetes-goat) | commit `723a0db` | MIT | 16 file YAML, 35 đối tượng. Nhãn `data/goat_labels.csv` (29 lỗ hổng có chủ đích ở 10 kịch bản) do em gắn **trước khi** viết rule, theo tài liệu của Goat |

## Kết quả chính

Tất cả chấm bằng cùng một bộ chấm và trên cùng dữ liệu.

| Cấu hình | F1 | Coverage | Cảnh báo | Cảnh báo đúng |
|---|---|---|---|---|
| KICS, tốt nhất trong bài báo (công bố 0.705) | 0.661 | 49.3% | 416 | 22.4% |
| Gộp thô cả 10 scanner | 0.881 | 81.3% | 4.821 | 11.2% |
| KubeRules-J (46 rule Java) | 0.770 | 62.7% | 178 | 84.3% |
| Mô hình gộp có học (3 seed) | 0.790 ± 0.010 | 65.3% | ~700 | 64.0% |
| **LAI: gộp có học + KubeRules-J (3 seed)** | **0.886 ± 0.010** | **~79–81%** | **~880** | **~68%** |

- **LAI so với KICS:** ΔF1 = +0.220, KTC 95% [0.130; 0.326], McNemar p < 0.0001.
- **LAI so với gộp thô 10 scanner:** cùng F1 (0.881 so với 0.881, khác biệt không có ý nghĩa thống kê, p = 0.80) nhưng **ít hơn 5,5 lần cảnh báo**, tỉ lệ cảnh báo đúng 67.8% so với 11.2%.
- **Phần chỉ KubeRules-J phủ được:** 7 check gốc mà không scanner nào phủ, gồm 3 check Pod Security Admission, NP-002, NP-004, RBAC-014, RBAC-017.
- **Kubernetes Goat** (kiểm tra ngoài): KubeRules-J bắt được 29/29 lỗ hổng có chủ đích. Không có finding HIGH nào rơi vào đối tượng không có lỗ hổng.
- **Admission (theo file manifest):**
  - Webhook chặn 45.4% số file có lỗi High/Critical, Pod Security Admission baseline chỉ chặn 22.2%.
  - Chặn nhầm file an toàn: 0% so với 3.1%.
  - Độ trễ p50 khoảng 1.7 ms.
- **Tự sửa lỗi:** sửa được 100% lỗi thuộc diện tự sửa (54 lỗi ở Kalm, 123 lỗi ở Goat), không sinh lỗi mới.

## Giới hạn (đọc trước khi trình bày)

1. **Dữ liệu scanner là lần quét cũ hơn bảng công bố.** Vì vậy F1 tái lập thấp hơn số trong bài báo 0–0.12. Không tải được scanner bản mới trong môi trường làm bài, nên **chưa chạy lại scanner bản mới nhất**.
2. **Rule KubeRules-J được viết sau khi em đã xem danh sách tên check của Kalm** (dù nội dung rule dựa trên CIS/PSS/NSA). Có rủi ro thiên lệch về phía Kalm. Goat là phép thử độc lập, nhưng nhỏ (29 nhãn) và cũng do em gắn.
3. Trên benchmark này F1 gần như chỉ đo **độ phủ**, vì cảnh báo thừa không bị trừ điểm. Chỉ số "cảnh báo đúng %" chỉ là xấp xỉ: một cảnh báo ngoài đáp án chưa chắc đã sai.
4. Ablation cho thấy token tên rule/đường dẫn **không giúp** tăng F1 (bỏ đi còn ít cảnh báo hơn), nên mô hình có thể đơn giản hơn.
5. Webhook chạy HTTP cục bộ và mô phỏng trạng thái cluster bằng tập manifest, **chưa triển khai lên cluster thật** (kind/TLS).
6. Có vài lỗi nhãn của benchmark:
   - NP-003 ghi đường dẫn thiếu `.spec`.
   - RBAC-004 dùng tài nguyên `pod` (số ít), tên này không có thật trong RBAC.

## Cấu trúc thư mục

| Thư mục | Nội dung |
|---|---|
| `src/dt059/` | Mã nguồn Java |
| `data/` | Dữ liệu đầu vào, nhãn Goat, mã băm SHA-256 |
| `results/` | Kết quả CSV và log của từng bước |
| `docs/hinh_anh/` | 21 hình và sơ đồ trong báo cáo |
| `docs/bang_bieu/` | 30 bảng trong báo cáo (CSV) |

Danh mục hình và bảng: [docs/README.md](docs/README.md).

**Lưu ý:** các chuỗi giống khóa hoặc mật khẩu trong `data/raw` là dữ liệu mẫu công khai của Kalm Benchmark và Kubernetes Goat, không phải thông tin bí mật thật.

## Cấu trúc mã nguồn (`src/dt059`)

`Yaml`/`Json` (bộ đọc tự viết, khớp PyYAML trên cả 257 file) · `Data`/`K8s` (nạp dữ liệu) · `Scorer` (bộ chấm Kalm port sang Java) · `Rules` (KubeRules-J, 46 rule, có rule đồ thị) · `MetaModel` (hồi quy logistic tự cài, CV theo nhóm, chọn τ bằng CV lồng) · `Admission` (webhook JDK HttpServer, PSA baseline) · `Remediate` (tự sửa và quét lại) · `Buoc1…7`, `KiemThu`.
