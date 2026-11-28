# 131. Kế hoạch nghiên cứu: agent kiểm toán mã tự chủ, có kiểm chứng

Tài liệu này gộp hướng ở tài liệu 126 (agent lần theo mã) và 130 (đặc tả taint tự tiến hóa) thành một chương trình nghiên cứu. Mục tiêu đổi từ "lọc cảnh báo của công cụ khác" sang **tự đọc mã nguồn, tự đặt giả thuyết và tìm lỗ hổng**, mà mỗi kết luận vẫn kiểm chứng được bằng chương trình.

## 1. Câu hỏi nghiên cứu trung tâm

> Một agent LLM có thể kiểm toán một repository Python/Java như người làm audit (tìm chỗ nhận dữ liệu, lần theo luồng, đặt và bác bỏ giả thuyết) mà vẫn cho kết quả kiểm chứng được và không phụ thuộc danh mục viết tay hay không?

Ba yêu cầu đo được:
- **Độ phủ:** tìm được lỗ hổng mà SAST theo luật bỏ sót, kể cả trên framework chưa có trong danh mục.
- **Độ tin cậy:** mỗi báo cáo kèm hồ sơ đường đi và bằng chứng; phần lớn được xác nhận bằng PoC chạy thật.
- **Tính chân thực của đánh giá:** kết quả không đến từ việc mô hình đã thuộc CVE trong dữ liệu huấn luyện.

## 2. Bối cảnh: các hệ thống gần nhất

| Hệ thống | Cách làm | Điểm mạnh | Khoảng trống so với đề tài |
|---|---|---|---|
| [RepoAudit](https://arxiv.org/abs/2501.18160) (ICML 2025) | Agent có bộ nhớ, phân tích luồng dữ liệu từng hàm theo nhu cầu, tự kiểm trước khi báo | 40 lỗi thật trên 15 dự án, precision gần 80% | Tập trung lỗi bộ nhớ C/C++ (null pointer, leak, UAF); không có PoC thực thi; không học đặc tả |
| [Vulnhuntr](https://github.com/protectai/vulnhuntr) (Protect AI, 2024) | LLM lần call chain Python từ entry point, kéo thêm mã theo nhu cầu bằng Jedi | Tìm được zero-day thật (Ragflow, FastChat) | Công cụ thực hành, không có đánh giá có đối chứng; tác giả nêu còn ảo giác, cần người rà soát |
| Big Sleep / Naptime (Google, 2024) | Agent làm variant analysis từ một bản vá đã biết | Lỗi bộ nhớ khai thác được trong SQLite | Kiến trúc chưa công bố chi tiết; C/C++ |
| [IRIS](https://arxiv.org/abs/2405.17238) (ICLR 2025) | LLM gán nhãn source/sink rồi CodeQL làm phần còn lại | 55/120 lỗ hổng thật so với 27 của CodeQL | Không tự điều tra; không kiểm chứng đặc tả; cần build dự án |
| [KNighter](https://arxiv.org/abs/2503.09002) (SOSP 2025) | LLM tổng hợp checker từ bản vá lịch sử | 92 lỗi mới trong nhân Linux | Cần lịch sử bản vá; chỉ C |

**Khoảng trống đề tài nhắm tới:** chưa có agent kiểm toán nào cho **ứng dụng web Python/Java** kết hợp đồng thời (a) điều tra tự chủ, (b) đặc tả taint tự sinh có kiểm chứng làm "kỹ năng" cho agent, (c) xác nhận bằng PoC thực thi, và (d) giao thức đánh giá chống ghi nhớ CVE.

## 3. Thiết kế: bốn vai, một hồ sơ bằng chứng

```
Recon  ──>  Hypothesis  ──>  Investigation  ──>  Witness  ──>  Report
 │            │                  │                 │
 │            │                  │                 └─ PoC trong sandbox: xác nhận / bác bỏ
 │            │                  └─ đọc mã theo nhu cầu, cập nhật hồ sơ đường đi,
 │            │                     bộ kiểm tra tĩnh xác minh từng chặng
 │            └─ giả thuyết có cấu trúc: (entry, source, sink, CWE, lý do)
 └─ bản đồ bề mặt tấn công + đặc tả taint Σ_P tự sinh (tài liệu 130)
```

1. **Recon agent** dựng bản đồ: entry point (route, controller, CLI), mô hình xác thực, framework, và đặc tả *Σ_P* theo vòng Propose → Verify → Refine của tài liệu 130. Danh mục viết tay chỉ là hạt giống.
2. **Hypothesis agent** sinh giả thuyết có cấu trúc, xếp hạng theo độ nguy hiểm và mức lộ ra ngoài. Mỗi giả thuyết phải chỉ ra entry, source, sink dự kiến và CWE. Ngân sách giả thuyết cố định cho mỗi dự án.
3. **Investigation agent** điều tra từng giả thuyết bằng bộ công cụ có giới hạn: đọc hàm theo tên, tìm nơi gọi, truy vấn đồ thị lời gọi, truy vấn taint trên *Σ_P*. Agent bắt buộc cập nhật **hồ sơ đường đi** (danh sách chặng tệp:dòng). Bộ kiểm tra tĩnh hiện có xác minh từng chặng; chặng không tồn tại bị trả lại kèm lỗi. Kết luận chỉ có ba giá trị: xác nhận, bác bỏ có trích dẫn, chưa đủ bằng chứng.
4. **Witness agent** sinh PoC (request HTTP, input) và chạy ứng dụng trong sandbox (container không mạng, có giới hạn thời gian). Một oracle theo CWE quyết định PoC thành công: tệp ngoài thư mục được đọc, lệnh được thực thi, truy vấn SQL bị đổi cấu trúc, script phản chiếu không bị thoát ký tự. Không dựng được môi trường thì báo cáo ở mức "kiểm chứng tĩnh".

Phần đã có trong Aegis và được dùng lại: bản đồ AST và đồ thị lời gọi Python, phân tích taint Java, bộ kiểm tra hồ sơ đường đi, grounding policy, tác tử sinh đặc tả (bản đầu), hội đồng tranh luận, khung witness (Shannon), dashboard.

## 4. Câu hỏi nghiên cứu và giả thuyết

| RQ | Câu hỏi | Giả thuyết | Đo |
|---|---|---|---|
| RQ1 | Điều tra tự chủ có tìm được lỗ hổng mà SAST theo luật bỏ sót không? | Có, nhất là lỗi liên tệp và trên framework ngoài danh mục | Recall so với Semgrep, CodeQL, IRIS trên cùng tập |
| RQ2 | Hồ sơ đường đi + kiểm tra tĩnh giảm ảo giác bao nhiêu? | Phần lớn báo cáo sai bị chặn ở bước kiểm tra chặng | Tỉ lệ báo cáo sai có và không có bộ kiểm tra |
| RQ3 | Đặc tả tự sinh có kiểm chứng giúp agent tốt hơn danh mục viết tay không? | Recall tăng, precision không giảm | Ablation: không đặc tả / danh mục tay / đặc tả tự sinh |
| RQ4 | PoC thực thi xác nhận được bao nhiêu báo cáo, và có thay được người rà soát không? | Một phần lớn báo cáo đúng có PoC; báo cáo có PoC gần như không sai | Tỉ lệ có PoC; precision của nhóm có PoC |
| RQ5 | Kết quả có đến từ việc mô hình thuộc CVE không? | Hiệu năng trên CVE công bố sau mốc huấn luyện của mô hình không sụt mạnh | So sánh hai nhóm CVE trước/sau mốc |
| RQ6 | Chi phí (token, thời gian) mỗi dự án là bao nhiêu? | Chấp nhận được cho dự án cỡ vừa | Token và phút mỗi dự án, mỗi lỗ hổng tìm được |

## 5. Giao thức đánh giá

- **Dữ liệu chính là lỗ hổng thật**, không phải benchmark tổng hợp:
  - CWE-Bench-Java (120 lỗ hổng thật, có sẵn kết quả CodeQL và IRIS).
  - Tập CVE Python tự xây: 30–50 CVE web (Flask, Django, FastAPI và thư viện liên quan) có commit vá công khai.
  - OWASP Benchmark Python/Java giữ làm kiểm tra hồi quy.
- **Chống ghi nhớ CVE (RQ5):** chia CVE theo ngày công bố so với mốc dữ liệu huấn luyện của mô hình dùng; che tên dự án, mã CVE và thông điệp commit; chỉ đưa mã phiên bản trước vá.
- **Đo false positive bằng phiên bản sau vá:** báo lại đúng lỗ hổng đó trên mã đã vá thì tính là sai.
- **Tiêu chí "tìm đúng" khóa trước:** cùng CWE và chạm hàm hoặc tệp nằm trong bản vá.
- **Hai người xác nhận độc lập** với báo cáo chưa có PoC; đo mức đồng thuận (Cohen's kappa).
- **Kiểm định:** khoảng tin cậy bootstrap; McNemar khi so hai cấu hình trên cùng tập ca.
- **Dự án thật chưa có CVE (tùy chọn):** chạy trên một số dự án mã nguồn mở; lỗi tìm được báo cáo có trách nhiệm cho người duy trì trước khi công bố.

## 6. Lộ trình (12 tháng, khớp thuyết minh)

| Giai đoạn | Thời gian | Việc | Mốc kiểm tra |
|---|---|---|---|
| 0. Chuẩn bị | 01/2027 | Chọn và tải dữ liệu, dựng sandbox Docker, khóa giao thức đánh giá | Tài liệu giao thức được nhóm duyệt trước khi chạy |
| 1. Đặc tả dạng luật | 02/2027 | Chuyển danh mục sang luật khai báo; bộ taint đọc luật | Kết quả OWASP không đổi |
| 2. Recon + đặc tả tự sinh | 03–04/2027 | Propose → Verify → Refine; chỉ số độ phủ đặc tả | RQ3 trên tập dev |
| 3. Hypothesis + Investigation | 04–06/2027 | Bộ công cụ có giới hạn; hồ sơ đường đi bắt buộc | RQ1, RQ2 trên tập dev |
| 4. Witness | 06–08/2027 | PoC và oracle theo CWE trong sandbox | RQ4 |
| 5. Đánh giá chính | 08–10/2027 | Chạy một lần trên tập test đã khóa; RQ5, RQ6 | Bảng kết quả chính |
| 6. Viết | 10–12/2027 | Bài báo, báo cáo tổng kết, dashboard hoàn chỉnh | Nộp bài |

## 7. Chuẩn bị ngay (trước 01/2027)

1. Chốt danh sách CVE Python: lọc từ GitHub Security Advisories theo ecosystem PyPI và CWE web (22, 78, 79, 89, 94, 502, 611, 918), ưu tiên dự án nhỏ dựng được bằng Docker.
2. Tải CWE-Bench-Java và kiểm tra dựng được ít nhất 20 dự án.
3. Viết giao thức đánh giá (mục 5) thành tài liệu khóa, có ngày tháng, trước khi chạy bất kỳ thí nghiệm nào trên tập test.
4. Dựng mẫu sandbox: một container chạy ứng dụng Flask mẫu, không mạng ra ngoài, giới hạn CPU và thời gian.
5. Định nghĩa giao diện công cụ cho Investigation agent và định dạng hồ sơ đường đi (mở rộng bộ kiểm tra hiện có).

## 8. Rủi ro và phương án

| Rủi ro | Phương án |
|---|---|
| Dựng môi trường chạy cho từng CVE tốn công | Ưu tiên dự án nhỏ; witness ở mức hàm cô lập khi không dựng được cả ứng dụng |
| Agent lặp vô hạn hoặc tốn token | Ngân sách cố định mỗi giả thuyết và mỗi dự án; dừng khi hồ sơ không tiến triển |
| Mô hình đã thuộc CVE | Chia theo ngày công bố, che định danh; báo cáo riêng hai nhóm |
| Chạy mã không tin cậy | Container cách ly, không mạng, giới hạn thời gian; không chạy trên máy cá nhân ngoài container |
| Lỗi mới tìm được trên dự án thật | Báo cáo có trách nhiệm cho người duy trì, chờ vá trước khi công bố chi tiết |
