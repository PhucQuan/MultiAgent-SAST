# 133. Cam kết sản phẩm cuối cùng, bộ metric đánh giá và phân công công việc

Tài liệu phục vụ hai mục nộp hạn 30/11/2026: "Bản cam kết sản phẩm cuối cùng và bộ metric đánh giá" và "Bảng phân công công việc theo từng thành viên". Mọi số liệu "hiện tại" là số đã đo, kèm nguồn trong kho mã.

## 1. Sản phẩm cam kết

**Aegis-SAST**: công cụ phân tích mã tĩnh cho **Python và Java**, kết hợp phân tích cấu trúc mã (AST, call graph, taint analysis) với kiến trúc multi-agent dùng LLM để giảm false positive mà vẫn giữ recall cao. Mọi kết luận loại cảnh báo đều phải dựa trên bằng chứng có thật trong mã (evidence-grounded); thiếu căn cứ thì giữ cảnh báo (fail-open).

| # | Thành phần cam kết | Trạng thái | Minh chứng |
|---|---|---|---|
| P1 | Bộ dò ứng viên: Semgrep + đề cử tuyến source-to-sink (Python liên tệp, Java trong phương thức) | Hoàn thành | `aegis/detect`, `aegis/trace` |
| P2 | Tác tử sinh đặc tả taint theo dự án (project skills), kiểm chứng trong mã | Hoàn thành | `aegis/skills` |
| P3 | Triage evidence-grounded bằng LLM; multi-agent debate (prosecutor, defender, judge) ở mức tùy chọn | Hoàn thành, debate đang đánh giá chi phí/lợi ích | `aegis/triage` |
| P4 | Luật kiểm tra loại lỗi không cần luồng dữ liệu (băm, mã hóa, số ngẫu nhiên, cookie) | Hoàn thành | `aegis/trace/java_routes.py` |
| P5 | Giao diện CLI, báo cáo JSON, Markdown, SARIF; bảng điều khiển web | Hoàn thành | `python -m aegis`, `apps/findings-dashboard` |
| P6 | Bộ chấm benchmark có tách dev/test, khoảng tin cậy bootstrap, scorecard OWASP | Hoàn thành | `scripts/run_trace_e2e.py`, `scripts/run_java_benchmark.py`, `scripts/owasp_scorecard.py` |
| P7 | Kiểm chứng trên CVE thật (Python 40, Java 20) | Đang làm: Python mới chạy 16 CVE hợp lệ, Java chưa chạy | `scripts/run_cve_eval.py`, tài liệu 132 |
| P8 | CI: kiểm thử hai phiên bản Python, báo cáo độ phủ, quét secret (gitleaks), tự quét mã bằng Semgrep | Đã có pipeline; chờ chạy trên GitHub để có lịch sử chạy; tài liệu coding convention còn thiếu | `.github/workflows/ci.yml` |

**Phạm vi ngôn ngữ và loại lỗi (điều chỉnh theo thực tế).** Phiên bản cuối cam kết Python và Java. PHP và JavaScript từng có trong phiên bản cũ nhưng đã gỡ khỏi nhánh chính nên **không cam kết**, ghi là hướng mở rộng. Các loại lỗi đã đo được: SQL injection, command injection, code injection, path traversal, insecure deserialization, XSS, XXE, LDAP injection, XPath injection, open redirect, trust boundary, weak crypto, weak random, secure cookie. Các loại sau có playbook tri thức nhưng **chưa được đánh giá định lượng** nên không cam kết số liệu: SSRF, hardcoded secret, broken authentication, broken access control, CORS, CSRF, race condition, prompt injection.

## 2. Bộ metric đánh giá

Quy ước chung: bộ benchmark chia cố định thành dev và test theo băm tên ca; cấu hình chọn trên dev, test chạy một lần; mọi số kèm khoảng tin cậy bootstrap 95%; lượt có lỗi gọi API bị loại. Score OWASP = TPR − FPR.

| # | Metric | Cách đo | Hiện tại (đã đo) | Ngưỡng cam kết |
|---|---|---|---|---|
| M1 | F1, Python, OWASP test (887 ca) | Precision/Recall/F1 theo từng ca | 0,916 (CI 0,893–0,937) | ≥ 0,90 |
| M2 | Recall (TPR), Python | TP/(TP+FN) | 0,981 | ≥ 0,95 |
| M3 | FPR, Python | FP/(FP+TN) | 9,2% | ≤ 12% |
| M4 | Score OWASP, Python | TPR − FPR | +88,9% | ≥ +85% |
| M5 | F1, Java, OWASP test (1.931 ca) | như M1 | 0,840 (CI 0,824–0,856) | ≥ 0,80 |
| M6 | Score OWASP, Java | TPR − FPR | +60,2% | ≥ +55%; mục tiêu mở rộng ≥ +70% |
| M7 | Mức giảm false positive so với Semgrep không lọc, Python | FP trước và sau triage | 150 → 52 (−65%) | ≥ 50% |
| M8 | Recall bị mất do triage | recall trước triage trừ recall sau triage | 0 điểm | ≤ 2 điểm |
| M9 | So với Semgrep cùng bộ luật, F1 Python | cùng tập test | 0,916 so với 0,361 | cao hơn |
| M10 | Tái lập | chạy lại cùng cấu hình, chênh F1 | 0,001 (Python), 0,0002 (Java) | ≤ 0,01 |
| M11 | CVE thật, Python: tỷ lệ phát hiện sau triage, cùng họ CWE, trong tệp bị vá | thí điểm 40 CVE, báo cáo theo nhóm old/new và theo họ CWE | 2/16 (Semgrep 1/16) | Aegis ≥ Semgrep trên cùng tập; báo cáo kèm khoảng tin cậy; mục tiêu mở rộng ≥ 6/16 sau khi cải thiện xếp hạng cảnh báo |
| M12 | CVE thật, Java | 20 CVE CWE-Bench-Java | chưa chạy | chạy xong và báo cáo (không có baseline Semgrep cho Java) |
| M13 | Chi phí và thời gian | thời gian quét, số lần gọi LLM, token mỗi ca/dự án | CVE Python 15–40 phút mỗi dự án (trung vị 273 cảnh báo) | đo và báo cáo trên OWASP và CVE; không cam kết ngưỡng |
| M14 | Chất lượng mã | số test tự động, độ phủ, quét secret, coding convention | 70 test đạt; độ phủ 86% (3.037 dòng) | ≥ 70 test đạt; độ phủ ≥ 80%; CI chạy test mỗi lần đẩy mã |
| M15 | Thực nghiệm người dùng | kịch bản tác vụ, thời gian triage thủ công với và không có Aegis, mức đồng thuận | chưa làm | ≥ 5 người tham gia ẩn danh, báo cáo thời gian và số cảnh báo xác nhận đúng |

**Giới hạn cần nêu khi báo cáo.** (1) OWASP Benchmark là mã sinh tự động, lặp lại; điểm cao không suy ra được cho dự án thật, và kết quả CVE thật hiện thấp hơn nhiều. (2) Tập test Python từng được dùng để phát hiện lỗi rò rỉ nhãn của bộ chạy cũ nên không hoàn toàn held-out. (3) Luật crypto, hash, random, cookie đạt 100% nhiều khả năng do khớp mẫu của benchmark. (4) Phân tích Java chỉ theo dõi trong một phương thức nên FPR các loại cần luồng dữ liệu còn 56–75%. (5) Kết quả phụ thuộc mô hình ngôn ngữ và không hoàn toàn tất định.

## 3. Phân công công việc

Nhóm 3 thành viên chia theo ba mảng. Họ tên điền trước khi nộp.

| Thành viên | Mảng phụ trách | Công việc | Tài liệu và kết quả |
|---|---|---|---|
| [Họ tên 1] (trưởng nhóm) | A. Phân tích tĩnh và kiến trúc | Đề cử tuyến source-to-sink Python (call graph liên tệp) và Java (AST trong phương thức, đọc `.properties`); luật cho loại lỗi không cần luồng dữ liệu; thiết kế kiến trúc tổng thể | `aegis/trace`, `aegis/detect`, tài liệu 04 và 129; điểm OWASP Python +88,9% |
| [Họ tên 2] | B. LLM và multi-agent | Tác tử sinh đặc tả taint theo dự án; triage evidence-grounded và chính sách fail-open; multi-agent debate; thiết kế lời nhắc và kiểm soát chi phí | `aegis/skills`, `aegis/triage`, tài liệu 130, 131; mức giảm FP 150 → 52 |
| [Họ tên 3] | C. Đánh giá, sản phẩm, vận hành | Bộ chấm benchmark và scorecard; kiểm chứng CVE thật; bảng điều khiển web, SARIF; CI/CD, kiểm thử và độ phủ; quét secret; thực nghiệm người dùng | `scripts/`, `apps/findings-dashboard`, `tests_v3`, tài liệu 129, 132; 70 test đạt |

Công việc chung của cả nhóm: viết luận văn và bản thuyết minh (BM01), nhật ký sử dụng AI, SRS/SDD kèm sơ đồ, tài liệu tham khảo và kiểm tra trùng lặp.

| Mốc | Hạn | Công việc | Phụ trách |
|---|---|---|---|
| Phạm vi đề tài | 27/11 | Chốt phạm vi ngôn ngữ và loại lỗi theo mục 1 | cả nhóm |
| Mục tiêu, cam kết và metric, phân công | 30/11 | Tài liệu này | [Họ tên 1] soạn, cả nhóm duyệt |
| SRS/SDD kèm sơ đồ | 01/12 | Đặc tả yêu cầu, thiết kế, sơ đồ kiến trúc | A và B |
| Repository, kiểm thử, CI/CD | 07/12 | Pipeline, báo cáo độ phủ, danh sách defect, link môi trường triển khai | C |
| Quét tĩnh, secret, coding convention; nhật ký AI; thực nghiệm người dùng; luận văn | 08/12 | Báo cáo quét và nhật ký prompt; chạy thực nghiệm 5 người; hoàn thiện luận văn, tài liệu tham khảo | cả nhóm, C chủ trì |

Lịch sử commit của từng thành viên nằm trong kho mã `https://github.com/PhucQuan/MultiAgent-SAST`.
