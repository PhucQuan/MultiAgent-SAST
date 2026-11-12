# BÁO CÁO TIẾN ĐỘ NGHIÊN CỨU & PHÁT TRIỂN ĐỀ TÀI KHÓA LUẬN
## Đề tài: Nâng Cấp Hệ Thống Multi-Agent SAST Hợp Nhất (Core v2) – Mở Rộng Full Taxonomy & Chuẩn Hóa Dashboard Doanh Nghiệp

* **Sinh viên thực hiện**: Nhóm nghiên cứu đề tài Aegis-SAST (Phúc Quân, Thế Anh, Minh Tuệ)
* **Thời gian báo cáo**: Tuần 1 - Tháng 11/2026
* **Mục tiêu báo cáo**: Báo cáo giảng viên hướng dẫn về việc giải quyết bài toán giới hạn 4 họ lỗ hổng cũ, mở rộng toàn diện Full Taxonomy (266 Specialist Agents, Semgrep OSS Full, Dynamic Lane Shannon), cơ chế chống ảo giác tranh luận (Anti-Sycophancy) và tái thiết kế giao diện vận hành chuẩn Enterprise Cybersecurity.

---

## 1. Bản Chất Khoa Học: Vì Sao Trước Đây Đề Tài Tập Trung Vào "4 Family"?

Trong các báo cáo và trao đổi trước đây, nhóm thường xuyên nhắc đến **4 Họ Lỗ Hổng Trọng Điểm**:
1. **SQL Injection (SQLi - CWE-89)**
2. **Command Injection (CMDi - CWE-78)**
3. **Path Traversal (CWE-22)**
4. **Insecure Deserialization (CWE-502)**

### 1.1. Mục đích khoa học của việc giới hạn 4 họ ban đầu
* **Yêu cầu đối sánh thực nghiệm chuẩn xác (Benchmarking)**: Trong nghiên cứu khoa học về An toàn thông tin và Công nghệ phần mềm, để chứng minh một giải pháp AI có khả năng giảm Dương tính giả (False Positive - FP) mà không làm tăng Âm tính giả (False Negative - FN), nhóm bắt buộc phải đối sánh trên một tập dữ liệu chuẩn có nhãn thực chứng (Ground Truth).
* **Tập dữ liệu OWASP Benchmark Python (1,230 test cases)**: Đây là bộ benchmark tiêu chuẩn quốc tế được công nhận rộng rãi. Trong 1,230 ca kiểm thử này, toàn bộ các kịch bản lỗ hổng thực tế và mã an toàn đều xoay quanh 4 họ lỗ hổng nguy hiểm bậc nhất nói trên.
* **Đo lường định lượng chính xác**: Bằng cách giới hạn không gian đánh giá vào 4 họ này, nhóm đã tính toán được ma trận nhầm lẫn (Confusion Matrix: TP, FP, TN, FN) với các chỉ số toán học rõ ràng:
  - Độ chính xác F1-Score tăng từ **0.2697** (T1 Core đơn thuần) lên **0.6445** (T1 + AI Triage đối kháng).
  - Tỷ lệ giảm False Positive đạt **87.93%** trên các ca có độ tin cậy cao.

### 1.2. Giới hạn kỹ thuật của phiên bản v1 cần vượt qua
* Ở phiên bản v1, hệ thống chỉ tập trung giải quyết bài toán benchmark nên bộ phân loại quy ước: bất kỳ lỗ hổng nào nằm ngoài 4 họ trên đều bị dồn vào nhãn chung `OTHER`.
* **Hạn chế thực tiễn**: Khi đem hệ thống ra quét các dự án mã nguồn mở thực tế (Real-world enterprise repositories), phần mềm có thể gặp hàng chục loại lỗ hổng khác nhau như XSS, SSRF, Hardcoded Secret, Broken Access Control, CORS, Misconfiguration... Việc dồn vào `OTHER` làm mất đi thông tin ngữ cảnh nghiệp vụ và khiến kỹ sư an ninh khó vận hành.

---

## 2. Kiến Trúc Hợp Nhất Core v2: Mở Rộng Toàn Diện "Full Taxonomy"

Để chuyển đổi từ một công cụ phục vụ nghiên cứu benchmark thành một nền tảng SAST hoàn chỉnh cấp doanh nghiệp, nhóm đã nâng cấp đồng bộ cả 4 tầng công nghệ trong Core v2:

```
+-----------------------------------------------------------------------------------------+
|                              CONTROL PLANE HỢP NHẤT CORE V2                             |
|          FastAPI Unified Backend (:8000)  <--->  Linear/Grafana Dashboard (:3000)       |
+-----------------------------------------------------------------------------------------+
                                             |
     +---------------------------------------+---------------------------------------+
     |                                       |                                       |
[TẦNG 1: AGENTGG]                   [TẦNG 2: SEMGREP OSS FULL]              [TẦNG 3: SHANNON LANE]
266 Specialist Agents               Toàn bộ OWASP Top 10                    Dynamic Pentest Lane
12 danh mục bảo mật chuyên sâu      và CWE Top 25 (Đa ngôn ngữ)             Bắn PoC HTTP xác minh 100%
     |                                       |                                       |
     +---------------------------------------+---------------------------------------+
                                             |
                                             v
                      [TẦNG 4: CHUẨN HÓA TAXONOMY & ĐỒNG THUẬN]
                      - 23 Họ chuẩn tắc + 35+ mã CWE quốc tế
                      - Dynamic Family Preservation (Giữ nguyên phân loại gốc)
                      - Tolerance Line Matching (|line_a - line_b| <= 2)
                      - Mô hình Tranh luận Đối kháng có Ràng buộc AST (Anti-Sycophancy)
```

### 2.1. Tầng AgentGG: 266 Specialist Agents trải rộng 12 Danh mục Bảo mật
Hệ thống tích hợp toàn bộ kho tri thức gồm **266 tác tử chuyên gia AI** độc lập. Mỗi tác tử được đóng gói kèm tiền bộ lọc cú pháp (Regex/AST Pre-filter) và prompt ngữ cảnh chuyên biệt:

| STT | Danh mục Bảo mật (Category) | Số lượng Agents | Các dạng lỗ hổng tiêu biểu được phát hiện |
| :---: | :--- | :---: | :--- |
| 1 | **Injection** | 62 | SQLi, Command Injection, Code Injection (eval/exec), SSTI (Jinja2/Mako), XPath, LDAP, NoSQL Injection, Header Injection, Log Injection. |
| 2 | **Secrets & Credentials** | 90 | Quét rò rỉ khóa cứng: AWS Access Keys, GCP Service Accounts, Private SSH Keys, GitHub PAT, Database Connection Strings, JWT Secrets, Stripe Keys. |
| 3 | **Misconfiguration** | 23 | Cấu hình sai: CORS Wildcard (`*`), thiếu CSP, Open Redirect, Cookie thiếu cờ HttpOnly/Secure/SameSite, bật Debug Mode môi trường Prod. |
| 4 | **Infrastructure & DevOps** | 21 | Dockerfile chạy quyền root, Kubernetes privilege escalation, Terraform security flaws, CI/CD GitHub Actions rò rỉ secrets. |
| 5 | **Information Exposure** | 18 | Lộ dữ liệu nhạy cảm, tràn vết ngăn xếp (Stack trace dump), lộ thông tin định danh cá nhân (PII), lộ mã nguồn qua file backup. |
| 6 | **Auth & Access Control** | 16 | Broken Authentication, sai lệch chữ ký JWT, IDOR (Insecure Direct Object Reference), Session Fixation, bypass phân quyền RBAC. |
| 7 | **Mobile Security** | 9 | Android Exported Activities không an toàn, rò rỉ dữ liệu qua Android Intents, lưu trữ mật mã yếu trên iOS Keychain. |
| 8 | **Business Logic & Concurrency** | 7 | Lỗi logic nghiệp vụ, Race Condition (TOCTOU), lỗi thao túng giá (Price tampering), gian lận luồng thanh toán. |
| 9 | **Cryptography** | 6 | Thuật toán băm yếu (MD5, SHA-1), mã hóa khối chế độ ECB, vector khởi tạo cứng (Hardcoded IV), sinh số ngẫu nhiên dự đoán được. |
| 10 | **AI Security** | 6 | Prompt Injection, Jailbreak LLM, đầu ra LLM truyền trực tiếp vào hàm thực thi (Code Sink), vòng lặp vô hạn của tác tử (Agent loop). |
| 11 | **Cloud Security** | 5 | AWS S3 Bucket mở quyền ghi công khai, leo thang đặc quyền IAM, tấn công SSRF vào dịch vụ Instance Metadata (IMDSv1). |
| 12 | **Smart Contracts** | 3 | Lỗ hổng tái nhập (Reentrancy), tràn số nguyên (Integer Overflow), kiểm tra quyền sở hữu hàm rút tiền. |
| | **TỔNG CỘNG** | **266** | **Bao phủ toàn diện mọi khía cạnh tấn công hiện đại** |

### 2.2. Tầng Semgrep OSS Full
* Tích hợp trọn bộ hồ sơ luật `rules/semgrep-oss-full` kết hợp `rules/semgrep/python_security.yaml`.
* Quét tất định theo mẫu cú pháp (pattern matching) tốc độ cực cao, làm lá chắn tuyến đầu bổ trợ cho các tác tử AI.

### 2.3. Tầng Shannon Dynamic Pentest Lane
* Khác với các công cụ SAST tĩnh thuần túy, Shannon đóng vai trò tác tử kiểm thử động. Khi target có endpoint HTTP/API đang chạy, Shannon tự động kích hoạt payload PoC để bắn thử nghiệm thực tế. Nếu khai thác thành công, phát hiện được gán nhãn `CONFIRMED` với độ tin cậy tuyệt đối (0.95 - 1.0).

### 2.4. Tầng Chuẩn hóa: Thuật toán Dynamic Family Preservation
Để khắc phục triệt để nhược điểm "dồn tất cả vào OTHER", nhóm đã thiết kế lại module `backend/orchestrator/merge.py`:
1. **Mở rộng 23 họ chuẩn tắc chính thức**: `SQL_INJECTION`, `COMMAND_INJECTION`, `CODE_INJECTION`, `PATH_TRAVERSAL`, `INSECURE_DESERIALIZATION`, `SSRF`, `OPEN_REDIRECT`, `XSS`, `XXE`, `HARDCODED_SECRET`, `WEAK_CRYPTO`, `BROKEN_AUTHENTICATION`, `BROKEN_ACCESS_CONTROL`, `CORS_MISCONFIGURATION`, `CSRF`, `RACE_CONDITION`, `PROMPT_INJECTION`,...
2. **Hệ thống liên kết 35+ mã CWE chuẩn mực**: Tự động nhận diện chính xác mã CWE (ví dụ: CWE-918 $\to$ SSRF, CWE-79 $\to$ XSS, CWE-862 $\to$ BROKEN_ACCESS_CONTROL).
3. **Cơ chế Dynamic Family Preservation**: Khi các chuyên gia AgentGG hoặc Shannon phát hiện một loại lỗ hổng đặc thù ngoài danh mục cố định, thuật toán tự động chuẩn hóa chuỗi định danh thành họ lỗ hổng tương ứng (ví dụ: `REENTRANCY`, `DOCKER_MISCONFIG`, `SSTI`) và **bảo toàn nguyên vẹn tên phân loại**, không bị biến thành `OTHER`.

---

## 3. Cải Tiến Giao Diện Vận Hành Chuẩn Enterprise (Linear/Grafana)

Nhóm đã loại bỏ hoàn toàn tình trạng "AI slop" (giao diện màu mè, thiếu tính ứng dụng thực tế do AI tự sinh) và tái cấu trúc Dashboard theo 11 tiêu chuẩn thiết kế phần mềm an ninh doanh nghiệp:

1. **Loại bỏ nhãn thương hiệu rườm rà**:
   - Trước đây: Tiêu đề bị gắn các tiền tố kỹ thuật như `aegis.python.interprocedural.command_injection Â· CWE-78`.
   - Hiện tại: Hiển thị tên nhân văn chuẩn mực quốc tế: `Inter-procedural Command Injection`, dòng phụ hiển thị clean rule ID và mã CWE (`command_injection · CWE-78`). Khắc phục triệt để lỗi hiển thị font ký tự UTF-8 `Â·`.
2. **Xóa bỏ toàn bộ dữ liệu giả lập (AI Mock Slop)**:
   - Loại bỏ hoàn toàn các hàm mẫu bị hardcode như `send_file()`, `cursor.execute` hay các bước phân tích taint giả lập.
   - Nếu phát hiện không có dữ liệu luồng tĩnh (ví dụ phát hiện từ luật cú pháp hoặc dynamic lane), bảng hiển thị trung thực ký tự `-`, không bịa đặt dữ liệu luồng.
3. **Thiết kế tối giản "Ít nút và Gọn" (High Information Density)**:
   - Thanh điều hướng (TopBar) được tinh gọn: loại bỏ hàng loạt thẻ pill CWE trùng lặp gây rối mắt, chỉ giữ lại Breadcrumbs sạch, chỉ số Precision / Actionable / Suppressed, nút chuyển đổi giao diện **Dark Mode / Light Mode** và các chức năng xuất chuẩn SARIF v2.1.0 cùng bản vá `.patch`.
   - Đảm bảo độ tương phản cao đạt chuẩn WCAG AA, viền mỏng tinh tế, không lạm dụng hiệu ứng đổ bóng hoặc gradient tím neon.

---

## 4. Đóng Góp Học Thuật Mới: Phòng Vệ Anti-Sycophancy & Rigid Evidence Grounding

Trong tuần nghiên cứu này, nhóm đã nghiên cứu các công bố khoa học mới nhất (cuối 2025 - đầu 2026 tại NeurIPS/Arxiv về đề tài *When Debate Amplifies Risk: Social-Bias Vulnerabilities in Multi-Agent Deliberation*) và phát hiện một lỗ hổng nguy hiểm của mô hình Multi-Agent Debate thông thường:

### 4.1. Vấn đề: Hiện tượng Sycophantic Drift & Lừa dối phòng thủ thụ động
* **Sycophantic Drift (Tâm lý bầy đàn)**: Các LLM khi tranh luận tự do có xu hướng thuận theo luận điểm của tác tử phát biểu tự tin hơn (*Confidence Asymmetry*). Tác tử Skeptic chỉ cần tuyên bố tự tin: *"Hàm này an toàn vì có dùng thư viện chuẩn"*, LLM Judge sẽ bị thuyết phục và dập tắt lỗ hổng thật (False Negative cực kỳ nguy hiểm).
* **Ảo giác phòng thủ thụ động (Passive Defense Hallucination)**: Các LLM thường nhầm lẫn giữa việc *chuẩn hóa định dạng* (canonicalization) với *kiểm tra biên an toàn* (boundary guard).
  - Ví dụ: `os.path.realpath(path)` hoặc `resolve()` chỉ đưa đường dẫn về dạng tuyệt đối, **hoàn toàn không ngăn chặn Path Traversal** nếu thiếu điều kiện kiểm tra biên thư mục `startswith(BASE_DIR)`.
  - Tương tự, `urllib.parse.urlparse(url)` **không ngăn chặn SSRF** nếu thiếu kiểm tra tên miền trong danh sách cho phép (`netloc in ALLOWED_HOSTS`).

### 4.2. Giải pháp triển khai trong Aegis Core v2: Rigid Evidence Grounding
Nhóm đã triển khai ràng buộc tất định tại `aegis_sast/orchestration/nodes.py`:
* Skeptic **bắt buộc** phải chỉ ra vị trí dòng lệnh và token AST thực sự triệt tiêu dữ liệu bẩn.
* Trọng tài (Judge) đối chiếu trực tiếp:
  - Nếu Skeptic viện dẫn `realpath()` nhưng trong ngữ cảnh mã nguồn **thiếu** lệnh kiểm tra biên `startswith` $\to$ **Bác bỏ ngay lập tức luận điểm của Skeptic**, giữ nguyên cảnh báo lỗ hổng.
  - Nếu viện dẫn `urlparse()` nhưng thiếu kiểm tra danh sách máy chủ $\to$ **Bác bỏ luận điểm**, giữ nguyên cảnh báo SSRF.
* Kết quả kiểm thử tự động: Đã bổ sung bộ kiểm thử `tests/test_orchestration_nodes.py` và toàn bộ **317/317 unit tests** của toàn hệ thống đều đạt trạng thái PASSED.

---

## 5. Kế Hoạch Nghiên Cứu Tuần Tới

1. **Thực nghiệm diện rộng trên kho mã nguồn mở**: Kích hoạt bộ quét hợp nhất trên 5 repository thực tế (Flask, Django, Requests, FastAPI, Celery) để ghi nhận dữ liệu so sánh thực tế giữa Aegis AST + AgentGG + Shannon.
2. **Tổng hợp số liệu vào Luận văn**: Hoàn thiện nội dung Chương 3 (Kiến trúc đề xuất Multi-Agent Hybrid SAST) và Chương 4 (Thực nghiệm & Đánh giá) dựa trên các bảng đo đạc đã hoàn thành.

---
*Báo cáo được trích xuất tự động từ hệ thống tài liệu nghiên cứu đề tài Aegis-SAST.*
