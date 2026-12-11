# BÁO CÁO TỔNG KẾT ĐỒ ÁN

> **Ghi chú đối chiếu (10/12/2026):** số liệu trong tệp này đã được đối chiếu với minh chứng ở `docs/thesis/nop-bai/minh-chung/` (xem `so-lieu/BANG-DOI-CHIEU.md`). Bản nộp chính thức là tệp `.docx` cùng tên.


## ĐỀ TÀI: AEGIS-SAST — HỆ THỐNG PHÂN TÍCH MÃ NGUỒN TĨNH ĐA NGÔN NGỮ KẾT HỢP ĐA TÁC TỬ AI GIẢM BÁO NHẦM VÀ TỰ ĐỘNG ĐỀ XUẤT BẢN VÁ BẢO MẬT

**Nhóm thực hiện:** [Họ tên thành viên 1], [Họ tên thành viên 2], [Họ tên thành viên 3]  
**Giảng viên hướng dẫn:** [Họ tên giảng viên hướng dẫn]  
**Kho lưu trữ mã nguồn:** https://github.com/PhucQuan/MultiAgent-SAST (nhánh chính `main`)  
**Thời gian hoàn thành:** Tháng 12/2026  

---

## TÓM TẮT ĐỀ TÀI (ABSTRACT)

Phân tích mã nguồn tĩnh (Static Application Security Testing — SAST) là tuyến phòng thủ quan trọng nhằm phát hiện sớm lỗ hổng bảo mật trước khi phần mềm đi vào vận hành. Tuy nhiên, các công cụ SAST truyền thống dựa trên khớp mẫu cú pháp thường gặp đồng thời hai bài toán lớn: **tỷ lệ báo nhầm (False Positive) rất cao** gây quá tải cho lập trình viên, và **độ phủ thấp (Recall thấp)** khi dữ liệu độc hại truyền qua nhiều hàm hoặc nhiều tệp mã nguồn. Ngoài ra, đa số công cụ chỉ dừng ở mức cảnh báo vị trí lỗi mà chưa hỗ trợ lập trình viên kiểm chứng và sinh bản vá an toàn.

Đề tài xây dựng **Aegis-SAST** — một nền tảng phân tích mã nguồn tĩnh lai đa tầng kết hợp phân tích cấu trúc chương trình (cây cú pháp trừu tượng AST và đồ thị lời gọi liên tệp) với mô hình ngôn ngữ lớn (LLM) có kiểm chứng bằng chứng thực tế. Hệ thống đạt được bốn kết quả chính:
1. **Giảm mạnh báo nhầm và nâng cao độ phủ có kiểm chứng định lượng:** Trên tập kiểm thử độc lập của **OWASP Benchmark Python (887 tình huống)**, Aegis-SAST đạt **Precision 85,9%**, **Recall 98,1%**, **F1 0,916** (chạy tái lập **0,917**) và **OWASP Score +88,9%** — giảm **65,3%** báo nhầm so với Semgrep dùng cùng bộ luật (từ 150 xuống 52 ca) trong khi tăng Recall từ 32,3% lên 98,1%. Trên **OWASP Benchmark Java (1.931 tình huống)**, hệ thống đạt **F1 0,840** và **OWASP Score +60,2%**.
2. **Mở rộng phân tích đa ngôn ngữ bằng Semgrep AST & Taint-mode:** Bên cạnh lõi phân tích sâu cho Python và Java, hệ thống mở rộng hỗ trợ **12 nhóm ngôn ngữ & hạ tầng** (Python, Java/Kotlin, TypeScript/React, JavaScript/Node.js, Go, PHP, C, C++, C#, Ruby, Rust, Dockerfile/Kubernetes/Terraform cùng bộ dò khóa bí mật) với tổng cộng **447 luật AST/Taint** tự động chọn lọc theo thành phần ngôn ngữ của từng dự án.
3. **Vòng lặp tự động vá lỗi có kiểm chứng (Verified Human-in-the-Loop Remediation):** Mô hình LLM sinh bản vá tối giản có cấu trúc, đi qua **Cổng kiểm chứng hai lớp** (kiểm tra cú pháp AST và xác minh loại bỏ mẫu lỗ hổng) trước khi cho phép người dùng duyệt để tự động tạo nhánh Git riêng (`aegis-fix/*`), ghi nhận commit hoặc mở Pull Request trên GitHub.
4. **Nền tảng Web Enterprise hoàn chỉnh tích hợp Đa tác tử tự trị:** Tích hợp kiến trúc đa tác tử điều phối bằng Đồ thị tri thức chia sẻ (Knowledge Graph) cùng **208 bộ kỹ năng bảo mật**, cơ sở dữ liệu quan hệ tập trung và giao diện Web 9 phân hệ hỗ trợ đầy đủ chế độ Sáng/Tối.

---

## CHƯƠNG 1. ĐẶT VẤN ĐỀ, MỤC TIÊU VÀ PHẠM VI ĐỀ TÀI

### 1.1. Bối cảnh và đặt vấn đề
Trong quy trình phát triển phần mềm hiện đại (DevSecOps), việc phát hiện lỗ hổng càng sớm trong vòng đời phát triển thì chi phí khắc phục càng thấp. Tuy nhiên, thực tế triển khai các công cụ SAST truyền thống tại doanh nghiệp đối mặt với bốn rào cản lớn:
- **Nhiễu cảnh báo (Alert Fatigue):** Công cụ khớp mẫu thuần túy không hiểu ngữ cảnh làm sạch dữ liệu (sanitization), nhánh điều kiện hằng số hay hàm tiện ích riêng của dự án, dẫn tới hàng trăm cảnh báo sai trên mỗi lần quét.
- **Mù luồng dữ liệu liên tệp:** Nhiều lỗ hổng nghiêm trọng (như chèn lệnh hệ điều hành, chèn câu lệnh SQL, duyệt đường dẫn) chỉ xuất hiện khi dữ liệu đi từ tầng điều khiển web qua nhiều hàm trung gian ở các tệp khác nhau trước khi chạm tới hàm thực thi nguy hiểm.
- **Khoảng cách từ phát hiện đến khắc phục:** Lập trình viên mất nhiều thời gian để đọc lại luồng dữ liệu, xác nhận lỗ hổng có thật hay không, viết bản vá và kiểm tra không làm hỏng chức năng hiện hữu.
- **Tính đa ngôn ngữ của hệ thống thực tế:** Một sản phẩm phần mềm hiện đại thường kết hợp nhiều ngôn ngữ lập trình và tệp cấu hình triển khai (Backend, Frontend, Container/Kubernetes), đòi hỏi công cụ quét phải có khả năng nhận diện và phân tích đồng thời nhiều lớp.

### 1.2. Mục tiêu của đề tài
1. Xây dựng cơ chế **phân tích cấu trúc kết hợp lọc báo nhầm có bằng chứng bằng AI** nhằm đạt F1 trên 0,90 trên OWASP Benchmark Python và trên 0,80 trên OWASP Benchmark Java, đồng thời giảm trên 60% cảnh báo sai so với SAST truyền thống.
2. Đảm bảo tính **trung thực khoa học và khả năng tái lập**: tách cố định tập phát triển (`dev`) và tập kiểm thử (`test`), không rò rỉ nhãn chuẩn, đo phép thử độ bền trước biến đổi mã nguồn (L0/L1/L2) và đánh giá thí điểm trên lỗ hổng thực tế (CVE).
3. Mở rộng nền tảng sang **phân tích đa ngôn ngữ (12 ngôn ngữ & hạ tầng)** và xây dựng **vòng lặp vá lỗi khép kín có cổng kiểm chứng an toàn** nối liền với Git và CI/CD.
4. Hoàn thiện **giao diện Web quản trị chuẩn doanh nghiệp** cùng **Tác tử bảo mật tự trị (Autonomous Security Agent)**, sẵn sàng triển khai thực tế và đóng gói bằng Docker.

### 1.3. Phạm vi và giới hạn của đề tài
- **Phạm vi nghiên cứu chuyên sâu có chấm chuẩn định lượng:** Python (đồ thị lời gọi liên tệp + AI Triage) và Java (phân tích AST trong phương thức + luật mật mã/cấu hình + AI Triage) trên bộ chuẩn OWASP Benchmark và thí điểm CVE Python từ cơ sở dữ liệu OSV.
- **Phạm vi mở rộng ứng dụng thực tế:** 10 ngôn ngữ và định dạng hạ tầng bổ sung (TypeScript/React, JavaScript/Node.js, Go, PHP, C, C++, C#, Ruby, Rust, Dockerfile/Kubernetes/Terraform) chạy qua bộ luật Semgrep AST/Taint và bộ lọc AI có bằng chứng.

---

## CHƯƠNG 2. CƠ SỞ LÝ THUYẾT VÀ CÔNG NGHỆ NỀN TẢNG

### 2.1. Phân tích tĩnh dựa trên AST và Luồng dữ liệu (Taint Analysis)
- **Cây cú pháp trừu tượng (Abstract Syntax Tree — AST):** Thay vì xử lý mã nguồn như văn bản thuần bằng biểu thức chính quy (dễ nhầm với chuỗi chú thích hoặc biến trùng tên), trình phân tích Tree-sitter và Semgrep chuyển mã nguồn thành cấu trúc cây cú pháp có ngữ nghĩa đầy đủ về khai báo hàm, biểu thức, lời gọi và phạm vi biến.
- **Phân tích luồng dữ liệu (Taint Analysis):** Mô hình hóa bài toán tìm lỗ hổng tiêm nhiễm (Injection, XSS, Path Traversal, SSRF) bằng bộ ba *(Nguồn — Source, Lan truyền — Propagation, Đích — Sink)* và *Bộ làm sạch (Sanitizer)*. Một cảnh báo chỉ đáng tin cậy khi tồn tại đường đi từ dữ liệu người dùng kiểm soát tới hàm nguy hiểm mà không bị chặn bởi bộ làm sạch hợp lệ.

### 2.2. Kỹ năng đặc thù dự án (Project-Specific Skills) và Phân loại có bằng chứng (Evidence-Grounded LLM Triage)
Điểm yếu của cả Taint Analysis truyền thống lẫn việc hỏi LLM thông thường là **thiếu tri thức nội bộ của dự án** (ví dụ không biết một hàm tiện ích tự viết có thực sự lọc ký tự nguy hiểm hay không) và **nguy cơ ảo giác (hallucination)** của mô hình ngôn ngữ. Aegis-SAST giải quyết bằng hai cơ chế:
1. **Tự động suy luận kỹ năng theo dự án:** Trước khi phân loại, hệ thống thu thập các hàm tiện ích dùng chung (được gọi từ nhiều tệp) để mô hình phân tích vai trò bảo mật của chúng (nguồn dữ liệu, hàm làm sạch, chuyển tiếp, đích nguy hiểm hay trung tính). Mọi ghi chú sinh ra đều được kiểm chứng lại bằng mã thực (tên hàm phải tồn tại trong dự án, vai trò nằm trong danh mục cho phép); ghi chú không hợp lệ bị hạ mức.
2. **Nguyên tắc phân loại bắt buộc có bằng chứng:** Mỗi cảnh báo được đóng gói thành một *Gói bằng chứng (Evidence Pack)* gồm cửa sổ mã nguồn thực, chuỗi lan truyền dữ liệu, kỹ năng dự án liên quan và tri thức CWE. Mô hình chỉ được phép kết luận *"Báo nhầm (False Positive)"* khi trích dẫn được bằng chứng có thật tồn tại trong gói mã nguồn. Kết luận thiếu trích dẫn bị hạ thành *"Cần rà soát"* và giữ lại cảnh báo — đảm bảo **không bao giờ đánh mất lỗ hổng thật chỉ vì lời giải thích cảm tính của mô hình**.

### 2.3. Tự động vá lỗi phần mềm có Cổng kiểm chứng hai lớp (Verified Program Repair)
Tự động sinh mã vá bằng LLM có thể gây ra lỗi biên dịch hoặc sửa mang tính hình thức. Aegis-SAST áp dụng quy trình kiểm soát bốn bước chặt chẽ:
1. **Trích xuất ngữ cảnh chính xác:** Đọc tệp mã nguồn thực trong phạm vi an toàn (ngăn chặn vượt thư mục) và trích xuất cửa sổ khoảng 60 dòng có đánh số dòng quanh vị trí lỗ hổng cùng giải thích nguyên nhân gốc.
2. **Sinh bản vá JSON cấu trúc và dựng Unified Diff chuẩn:** Yêu cầu mô hình trả về đúng phạm vi dòng cần thay thế (`start_line`, `end_line`, các dòng thay thế và giải thích kỹ thuật), sau đó hệ thống tự dựng bản đối chiếu chuẩn để bảo toàn tuyệt đối thụt lề và không sửa lan sang phần mã khác.
3. **Cổng kiểm chứng hai lớp (Two-Stage Verification Gate):**
   - *Cổng 1 — Kiểm tra cú pháp / AST:* Phân tích lại toàn bộ tệp sau khi vá (kiểm tra cây cú pháp AST đối với Python và cân bằng dấu ngoặc/khối lệnh đối với các ngôn ngữ nhóm C/Java/Go) để đảm bảo tệp biên dịch hợp lệ.
   - *Cổng 2 — Kiểm tra loại bỏ lỗ hổng:* Xác minh mẫu gọi hàm hoặc cấu hình nguy hiểm tại vùng mã đã sửa thực sự không còn tồn tại.
4. **Duyệt bởi con người và cô lập nhánh Git (Human-in-the-Loop Safe Branching):** Chỉ bản vá vượt qua cả hai cổng mới được phép người dùng duyệt. Khi duyệt, hệ thống tự tạo nhánh riêng (`aegis-fix/...`), lưu bản commit và tùy chọn mở Pull Request trên GitHub — tuyệt đối không ghi đè trực tiếp lên nhánh chính (`main`).

### 2.4. Kiến trúc Đa tác tử tự trị dựa trên Đồ thị tri thức (Knowledge-Graph Multi-Agent)
Thay vì chạy một chuỗi lệnh cố định hoặc hỏi đáp AI một lượt đơn giản, phân hệ **Tác tử bảo mật tự trị (Autonomous Security Agent)** điều phối 5 vai trò xung quanh một **Đồ thị tri thức chia sẻ (Shared Knowledge Graph)** lưu trạng thái theo phiên bản:
- **Goals Agent:** Phân rã yêu cầu tự nhiên của người dùng thành danh sách các mục tiêu có thể kiểm chứng bằng số liệu.
- **Planner Agent:** Quan sát trạng thái hiện tại của Knowledge Graph để tự quyết định tác vụ tiếp theo (*Intent*) cần giao cho Worker nào.
- **Specialized Workers:** Gồm 5 nhóm tác tử chuyên trách (Trinh sát bề mặt tấn công, Quét tĩnh & AI Triage, Săn lỗ hổng chuyên sâu, Kiểm tra chuỗi cung ứng/phụ thuộc, Tự động sinh bản vá) được trang bị **208 bộ kỹ năng bảo mật** chọn lọc từ các bộ chuẩn mã nguồn mở uy tín (Trail of Bits, Anthropic Security, Cloudflare Audit, Find-CVE Agent, Claude BugHunter).
- **Stop Condition & Reporter Agent:** Dừng tự động khi mọi mục tiêu đã đạt, tổng hợp báo cáo kiểm toán và lưu bền vững vào cơ sở dữ liệu hệ thống.

---

## CHƯƠNG 3. KIẾN TRÚC HỆ THỐNG VÀ THIẾT KẾ TRIỂN KHAI

### 3.1. Kiến trúc tổng thể 4 lớp

| Tầng kiến trúc | Vai trò và các thành phần chính |
|---|---|
| **Tầng 1 — Tiếp nhận & Định hình (Ingestion & Profiling)** | Tiếp nhận mã nguồn từ 4 kênh: tải tệp nén `.zip` (có bảo vệ chống zip-slip và giới hạn dung lượng), sao chép nông kho Git công khai (`https://`, tắt hook thực thi), dán đoạn mã nhanh, hoặc thư mục cục bộ / Webhook CI/CD. Tự động định hình 12 nhóm ngôn ngữ và lọc sớm thư mục kiểm thử. |
| **Tầng 2 — Lõi Phân tích lai đa tầng (Hybrid Analysis Engine)** | Kết hợp **447 luật Semgrep AST & Taint-mode** (335 luật Python + 43 luật đa ngôn ngữ cho Java, JS/TS/React, Go, PHP, C/C++, C#, Ruby, Rust, Dockerfile/K8s/Terraform), bộ đề cử tuyến đồ thị lời gọi Python/Tree-sitter Java, bộ dò khóa bí mật, và tầng **Evidence-Grounded AI Triage** chạy song song 6 luồng ưu tiên lỗi Nghiêm trọng/Cao. |
| **Tầng 3 — Lõi Khắc phục, Đa tác tử & Lưu trữ (Remediation, Agent & DB)** | Bộ sinh bản vá LLM chạy nền song song (hỗ trợ sửa toàn bộ lỗi có thanh tiến độ trực tiếp), Cổng kiểm chứng hai lớp, Git/PR Automation Bot, Hệ đa tác tử Đồ thị tri thức, và **CSDL quan hệ SQLAlchemy (8 bảng)** dùng chung (SQLite mặc định, chuyển đổi sang PostgreSQL khi chạy Docker Compose) xuất đủ chuẩn **SARIF 2.1.0, Markdown, JSON và `.patch`**. |
| **Tầng 4 — Giao diện Web Enterprise (Next.js Dashboard)** | Gồm 9 phân hệ đồng bộ: Tổng quan an ninh (Security Overview), Tác tử tự trị (Autonomous Agent), Quản trị lỗ hổng (Issues & Triage), Quét mã nguồn (Code Scanner), Trình duyệt mã nguồn (Source Explorer), Trung tâm CI/CD & Duyệt bản vá AI (CI/CD & Auto-Fix PR), Báo cáo kiểm toán (Audit Reports), Quản lý thành viên & phân quyền RBAC (Team & Access), và Cài đặt (Settings). |

### 3.2. Thiết kế cơ sở dữ liệu tập trung (Single Source of Truth)
Mọi lượt quét dù xuất phát từ nguồn nào đều được chuẩn hóa và lưu tập trung trên 8 bảng quan hệ:
- **Quản lý quét & lỗ hổng:** Dự án (`projects`), Lịch sử lượt quét (`scans`), Quyết định rà soát của chuyên viên (`review_dispositions`).
- **Tự động vá lỗi & CI/CD:** Bản vá và nhật ký kiểm chứng (`remediation_patches`), Chính sách tích hợp kho mã nguồn CI/CD (`ci_integrations`).
- **Quản trị doanh nghiệp:** Thành viên & vai trò RBAC (`users`), Khóa truy cập API (`api_tokens`), Nhật ký kiểm toán hoạt động (`audit_logs`).

### 3.3. Đóng gói triển khai
Hệ thống hỗ trợ cả hai chế độ vận hành:
- **Chế độ phát triển gọn nhẹ:** Khởi chạy trực tiếp máy chủ API FastAPI (cổng 8000) và giao diện Next.js (cổng 3000) cùng cơ sở dữ liệu SQLite.
- **Chế độ triển khai chuẩn sản xuất (Docker Compose):** Đóng gói đồng bộ 4 container gồm PostgreSQL 15, Redis 7, Backend FastAPI và Frontend Next.js.

---

## CHƯƠNG 4. KẾT QUẢ THỰC NGHIỆM VÀ ĐÁNH GIÁ HỆ THỐNG

### 4.1. Đánh giá định lượng trên OWASP Benchmark (tập held-out test)

Mỗi bộ dữ liệu OWASP được chia cố định thành tập phát triển (`dev`) và tập kiểm thử (`test`) bằng hàm băm tên tình huống. Mọi tinh chỉnh chỉ thực hiện trên `dev`; tập `test` chạy sau khi khóa cấu hình với **0 lỗi gọi dịch vụ AI**. Khoảng tin cậy 95% tính bằng bootstrap 2.000 lần.

#### Bảng 4.1. So sánh tổng hợp giữa SAST truyền thống (Semgrep) và Aegis-SAST trên tập test

| Bộ dữ liệu & Cấu hình | Số ca | Báo đúng (TP) | Báo nhầm (FP) | Bỏ sót (FN) | Precision | Recall | F1 | OWASP Score (TPR − FPR) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Python** — Semgrep truyền thống (không lọc) | 887 | 104 | 150 | 218 | 40,9% | 32,3% | 0,361 | — |
| **Python** — Semgrep + lọc bằng AI | 887 | 104 | 27 | 218 | 79,4% | 32,3% | 0,459 | — |
| **Python** — Semgrep + phân tích luồng (chưa lọc AI) | 887 | 316 | 326 | 6 | 49,2% | 98,1% | 0,656 | — |
| **Python — Aegis-SAST hoàn chỉnh (Lần 1)** | **887** | **316** | **52** | **6** | **85,9%** | **98,1%** | **0,916** | **+88,9%** |
| **Python — Aegis-SAST hoàn chỉnh (Tái lập lần 2)** | 887 | 316 | 51 | 6 | 86,1% | 98,1% | **0,917** | **+89,1%** |
| **Java — Aegis-SAST hoàn chỉnh (Lần 1)** | **1.931** | **976** | **342** | **29** | **74,1%** | **97,1%** | **0,840** | **+60,2%** |
| **Java — Aegis-SAST hoàn chỉnh (Tái lập lần 2)** | 1.931 | 975 | 340 | 30 | 74,1% | 97,0% | **0,841** | **+60,3%** |

**Phân tích kết quả:**
- Trên OWASP Python: Aegis-SAST giảm **65,3%** báo nhầm so với Semgrep (150 → 52) và loại bỏ **84,0%** báo nhầm sinh ra từ phân tích luồng dữ liệu (326 → 52) mà **không làm rơi lỗ hổng thật nào**; Recall tăng từ **32,3% lên 98,1%**, kéo **F1 từ 0,361 lên 0,916 (+0,555)**.
- **Tính tái lập cao:** Khi chạy lặp lại nguyên cấu hình đã khóa, sai lệch tối đa chỉ 1–2 ca trên gần 2.000 tình huống.

#### Bảng 4.2. Chi tiết OWASP Scorecard theo từng nhóm lỗi trên tập test Python (887 ca)

| Loại lỗ hổng | TP | FN | TN | FP | TPR | FPR | OWASP Score |
|---|---:|---:|---:|---:|---:|---:|---:|
| Command Injection | 9 | 0 | 5 | 0 | 100,0% | 0,0% | +100,0% |
| LDAP Injection | 10 | 0 | 10 | 0 | 100,0% | 0,0% | +100,0% |
| Secure Cookie | 15 | 0 | 12 | 0 | 100,0% | 0,0% | +100,0% |
| SQL Injection | 3 | 0 | 6 | 0 | 100,0% | 0,0% | +100,0% |
| Weak Crypto | 50 | 0 | 53 | 0 | 100,0% | 0,0% | +100,0% |
| Weak Random | 73 | 0 | 165 | 0 | 100,0% | 0,0% | +100,0% |
| Open Redirect | 6 | 0 | 15 | 1 | 100,0% | 6,2% | +93,8% |
| Insecure Deserialization | 12 | 0 | 25 | 2 | 100,0% | 7,4% | +92,6% |
| Code Injection | 14 | 0 | 21 | 4 | 100,0% | 16,0% | +84,0% |
| XXE | 6 | 0 | 10 | 2 | 100,0% | 16,7% | +83,3% |
| Trust Boundary | 14 | 0 | 13 | 3 | 100,0% | 18,8% | +81,2% |
| XSS | 19 | 0 | 31 | 9 | 100,0% | 22,5% | +77,5% |
| Path Traversal | 48 | 0 | 57 | 19 | 100,0% | 25,0% | +75,0% |
| XPath Injection | 37 | 6 | 90 | 12 | 86,0% | 11,8% | +74,3% |
| **Tổng cộng** | **316** | **6** | **513** | **52** | **98,1%** | **9,2%** | **+88,9%** |

### 4.2. Phép thử độ bền trước biến đổi mã nguồn (L0 / L1 / L2)
Để kiểm chứng hệ thống không học vẹt tên biến, chú thích hay tên thư mục của bộ benchmark, nhóm em biến đổi tự động 100 tình huống ngẫu nhiên nhưng giữ nguyên tuyệt đối hành vi thực thi:

| Mức biến đổi | Mô tả phép biến đổi | TP | FP | FN | TN | Điểm F1 |
|---|---|---:|---:|---:|---:|---:|
| **L0** | Mã nguồn gốc | 36 | 5 | 0 | 59 | 0,935 |
| **L1** | Xóa toàn bộ chú thích và đổi chuỗi chứa tên ca / tên loại lỗi | 36 | 4 | 0 | 60 | 0,947 |
| **L2** | L1 + đổi tên toàn bộ biến cục bộ/tham số và chèn lệnh thừa | 36 | 4 | 0 | 60 | 0,947 |

Kết quả cho thấy điểm F1 hoàn toàn không tụt giảm khi xóa bỏ mọi gợi ý bề mặt.

### 4.3. Thí điểm trên lỗ hổng thực tế (16 CVE Python từ cơ sở dữ liệu OSV)
Để đánh giá khách quan ngoài benchmark tổng hợp, nhóm em thí điểm quét trên 16 CVE Python thực tế lấy từ cơ sở dữ liệu OSV (chọn cả CVE công bố trước 07/2025 và từ 03/2026 để tránh thiên lệch dữ liệu huấn luyện):
- **Phát hiện sau AI Triage (trong top 80 ứng viên ưu tiên):** **2/16 CVE** (Semgrep cùng bộ luật chỉ đạt **1/16**).
- **Tính cả ứng viên nằm ngoài top 80:** **9/16 CVE** (trong đó 6/7 ca bổ sung đến từ bộ theo dõi luồng dữ liệu của Aegis).
- **Phân tích nguyên nhân bỏ sót:** 7 CVE nằm ngoài phạm vi 80 ứng viên đầu tiên do dự án thật phát sinh trung vị 273 cảnh báo/dự án; 7 CVE không sinh ứng viên chủ yếu do lỗ hổng nằm ở logic nghiệp vụ phức tạp hoặc sai lệch phân loại CWE trong thông báo gốc — **0 ca bị AI loại nhầm**.

### 4.4. Kiểm chứng vận hành trên dự án thực tế đa ngôn ngữ (VCNAPP)
Thử nghiệm quét dự án thực tế đa ngôn ngữ **VCNAPP** (71,5 MB, 1.874 tệp gồm Python, TypeScript/React, Go, Dockerfile và Kubernetes):

| Tiêu chí đo thực tế trên VCNAPP | Trước mở rộng Polyglot (chỉ Python, 2 luồng) | Bản hoàn thiện cuối (Polyglot 12 ngôn ngữ, 6 luồng) | Cải thiện |
|---|---:|---:|---|
| Số tệp mã nguồn phân tích được | 134 tệp | **287 tệp** (134 Python, 80 TS, 58 IaC, 13 JS, 2 Go) | **+114,2% độ phủ** |
| Thời gian quét toàn trình + AI Triage | 1.042 đến 1.302 giây (134 tệp Python, 373 ứng viên) | **69,26 giây** (lõi quét) | **Khối lượng khác nhau, không so trực tiếp** (hai lượt trước: 1.042 và 1.302 giây trên 134 tệp Python, 373 ứng viên) |
| Nhiễu unit-test loại bỏ tự động | 0 | **54 cảnh báo nhiễu** | Giảm tải tức thì |
| Báo nhầm được AI loại bỏ có bằng chứng | Chưa tách rõ | **41 cảnh báo** (`Suppressed`) | Giảm công sức rà soát |
| Số lỗ hổng actionable phát hiện được | 93 (3 Nghiêm trọng) | **300 (39 Nghiêm trọng, 201 Cao, 57 Trung bình, 3 Thấp)** | Bắt thêm **36 lỗi Nghiêm trọng** ở Go, React, K8s, Docker |
| Tự động sinh bản vá AI + Cổng kiểm chứng | Chưa có | **9/9 bản vá đạt 100% Verification Gate** (Go, Python, K8s YAML) | Khép kín từ tìm lỗi đến sửa lỗi |

### 4.5. Tổng hợp kết quả kiểm thử chất lượng phần mềm
- **Kiểm thử tự động Backend (Pytest):** Toàn bộ bộ kiểm thử đơn vị và kiểm thử tích hợp (gồm luồng phân tích, vá lỗi + tạo nhánh commit Git, xác thực Webhook HMAC, Đa tác tử ARTEN, và kiểm thử luồng taint đa dòng Semgrep AST trên Express JS, PHP, Go, TypeScript, Dockerfile) đều **đạt 100%**.
- **Kiểm tra tĩnh mã nguồn Python (Ruff):** **0 lỗi / 0 cảnh báo**.
- **Biên dịch giao diện Web sản xuất (TypeScript + Next.js Production Build):** **0 lỗi biên dịch**.
- **Kiểm thử trực tiếp trên trình duyệt (1440×900, Light & Dark Mode):** **0 lỗi console**, **0 lỗi mạng HTTP** trên toàn bộ 9 phân hệ chức năng.

---

## CHƯƠNG 5. MINH HỌA GIAO DIỆN SẢN PHẨM VẬN HÀNH THỰC TẾ

### Hình 1. Màn hình Tổng quan an ninh (Security Overview)
Trình bày điểm an ninh tổng thể, phân bổ lỗ hổng theo mức độ nghiêm trọng, số lỗi AI đã xác nhận, số báo nhầm AI đã loại bỏ, biểu đồ xu hướng qua các lượt quét, nhóm CWE phổ biến và danh sách tệp rủi ro nhất.

![Hình 1. Màn hình Tổng quan an ninh (Security Overview)](screenshots/01-dashboard-overview.png)

### Hình 2. Màn hình Quản trị lỗ hổng và phân loại (Issues & Triage)
Quản lý tập trung lỗ hổng theo từng dự án và lịch sử lượt quét, hỗ trợ lọc nhanh theo mức độ/loại lỗi/trạng thái, xem chi tiết chuỗi lan truyền dữ liệu và khởi chạy tác vụ AI tự động đề xuất bản vá cho toàn bộ các lỗi cần xử lý.

![Hình 2. Màn hình Quản trị lỗ hổng và phân loại (Issues & Triage)](screenshots/02-issues-triage.png)

### Hình 3. Màn hình Tác tử bảo mật tự trị (Autonomous Security Agent)
Tích hợp 208 kỹ năng bảo mật, hỗ trợ chuyển đổi linh hoạt trên cùng một không gian làm việc giữa chế độ giao nhiệm vụ cho đa tác tử tự quét và chế độ hỏi đáp trực tiếp kết quả quét hiện tại.

![Hình 3. Màn hình Tác tử bảo mật tự trị (Autonomous Security Agent)](screenshots/03-autonomous-agent.png)

### Hình 4. Màn hình Tích hợp CI/CD và Hàng đợi duyệt bản vá AI (CI/CD & Auto-Fix PR)
Hiển thị quy trình vận hành 3 bước rõ ràng, hàng đợi các bản vá AI đã vượt qua Cổng kiểm chứng hai lớp kèm phần đối chiếu mã thêm/xóa trực quan và các nút duyệt để tạo nhánh Git hoặc mở Pull Request.

![Hình 4. Màn hình Tích hợp CI/CD và Hàng đợi duyệt bản vá AI](screenshots/04-cicd-autofix-pr.png)

### Hình 5. Màn hình Báo cáo kiểm toán (Audit Reports)
Quản lý đồng bộ toàn bộ lịch sử báo cáo từ cơ sở dữ liệu, hiển thị ngôn ngữ phát hiện, phân bổ mức độ nghiêm trọng và hỗ trợ xuất trực tiếp các định dạng báo cáo tiêu chuẩn (SARIF, Markdown, JSON và tệp vá lỗi).

![Hình 5. Màn hình Báo cáo kiểm toán (Audit Reports)](screenshots/05-audit-reports.png)

---

## CHƯƠNG 6. KẾT LUẬN, HẠN CHẾ VÀ HƯỚNG PHÁT TRIỂN

### 6.1. Kết luận
Đề tài đã hoàn thành việc nghiên cứu, thiết kế và triển khai hoàn chỉnh hệ thống **Aegis-SAST** từ lõi phân tích học thuật đến nền tảng Web vận hành thực tế. Các thực nghiệm định lượng khẳng định phương pháp kết hợp **Phân tích cấu trúc + Kỹ năng đặc thù dự án + Phân loại AI có bằng chứng** mang lại bước cải thiện rõ rệt cả về độ chính xác lẫn độ phủ so với SAST truyền thống, đồng thời vòng lặp **AI Auto-Fix + Cổng kiểm chứng hai lớp + Duyệt tạo nhánh Git/PR** giúp rút ngắn đáng kể khoảng cách từ phát hiện lỗ hổng đến vá lỗi an toàn.

### 6.2. Hạn chế nhìn nhận thẳng thắn
- **Sự khác biệt về độ sâu giữa các ngôn ngữ:** Phân tích đồ thị lời gọi liên tệp hiện đạt độ sâu cao nhất trên **Python**. Với **Java**, hệ thống mới theo dõi trong phạm vi một phương thức nên tỷ lệ báo nhầm trên OWASP Java còn ở mức 36,9% (Score +60,2%). Với 10 ngôn ngữ và hạ tầng mở rộng còn lại, hệ thống dựa trên bộ luật Semgrep AST/Taint trong tệp kết hợp lọc AI chứ chưa có đồ thị lời gọi liên tệp.
- **Khoảng cách với lỗi logic thực tế:** Kết quả thí điểm trên 16 CVE Python cho thấy các lỗ hổng logic nghiệp vụ phức tạp hoặc sai lệch xếp hạng ưu tiên ứng viên vẫn là thách thức lớn đối với mọi công cụ SAST hiện nay.
- **Tính không hoàn toàn tất định của LLM:** Dù đã cố định nhiệt độ sinh (`temperature = 0`) và ghi hồ sơ phiên bản mô hình, kết quả giữa hai lần chạy vẫn có thể lệch 1–2 ca trên gần 2.000 tình huống.

### 6.3. Hướng phát triển tiếp theo
1. Mở rộng phân tích luồng dữ liệu liên phương thức cho **Java** và các ngôn ngữ biên dịch phổ biến (Go, TypeScript) nhằm kéo giảm tỷ lệ báo nhầm.
2. Nâng cấp Cổng kiểm chứng bản vá lên **kiểm thử động trong môi trường hộp cát cô lập (Docker Sandbox)** để tự động chạy bộ kiểm thử đơn vị của dự án sau khi vá.
3. Kết hợp cơ chế **kiểm chứng khai thác động (Dynamic Witness Verification)** cho các lỗ hổng mức Nghiêm trọng nhằm loại bỏ hoàn toàn báo nhầm trên mã nguồn thực tế.

---

## TÀI LIỆU THAM KHẢO

1. OWASP Foundation, *OWASP Benchmark Project (Python & Java Test Suites)*, https://owasp.org/www-project-benchmark/.
2. MITRE Corporation, *Common Weakness Enumeration (CWE)*, https://cwe.mitre.org/.
3. Semgrep Inc., *Semgrep Static Analysis Engine & Taint Mode Documentation*, https://semgrep.dev/docs/.
4. Tree-sitter Project, *An Incremental Parsing System for Programming Tools*, https://tree-sitter.github.io/.
5. Z. Li et al., *IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities*, ICLR 2025.
6. J. Guo et al., *RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing*, 2025.
7. Google Open Source Vulnerabilities, *OSV PyPI Vulnerability Database*, https://osv.dev/.
8. Trail of Bits, *Security Audit Skills & Static Analysis Best Practices*, https://github.com/trailofbits.
