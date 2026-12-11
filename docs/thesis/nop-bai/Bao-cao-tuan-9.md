# BÁO CÁO TUẦN 9: CƠ SỞ LÝ THUYẾT, KIẾN TRÚC TRIỂN KHAI ĐA NGÔN NGỮ, TỰ ĐỘNG VÁ LỖI VÀ KẾT QUẢ THỰC NGHIỆM

> **Ghi chú đối chiếu (10/12/2026):** số liệu trong tệp này đã được đối chiếu với minh chứng ở `docs/thesis/nop-bai/minh-chung/` (xem `so-lieu/BANG-DOI-CHIEU.md`). Bản nộp chính thức là tệp `.docx` cùng tên.


**Đề tài:** Aegis-SAST — Hệ thống phân tích mã nguồn tĩnh kết hợp đa tác tử AI giảm báo nhầm và tự động đề xuất bản vá bảo mật  
**Thời gian thực hiện:** 01/12/2026 đến 07/12/2026  
**Nhóm thực hiện:** [Họ tên 1], [Họ tên 2], [Họ tên 3]  
**Giảng viên hướng dẫn:** [Điền tên thầy/cô]  

---

## 1. Đặt vấn đề và mục tiêu của tuần 9

Ở tuần 8, nhóm em đã hoàn tất chấm điểm lõi phát hiện và lọc báo nhầm trên bộ dữ liệu chuẩn OWASP Benchmark (Python và Java). Tuy nhiên, khi đưa hệ thống vào quét thử một dự án ứng dụng thực tế đa ngôn ngữ, nhóm em nhận thấy bốn bài toán kỹ thuật khó cần giải quyết để hệ thống đạt mức vận hành thực tế:

1. **Giới hạn về phạm vi ngôn ngữ:** Các dự án phần mềm hiện đại hiếm khi chỉ dùng một ngôn ngữ duy nhất mà thường kết hợp nhiều lớp (Backend Python/Go/Java, Frontend TypeScript/React, hạ tầng Dockerfile/Kubernetes/Terraform). Nếu chỉ hỗ trợ Python và Java, hệ thống bỏ sót toàn bộ bề mặt tấn công ở các lớp còn lại.
2. **Bài toán hiệu năng và nhiễu trên kho mã lớn:** Dự án thực tế chứa hàng nghìn tệp (bao gồm nhiều tệp kiểm thử tự động, tài nguyên tĩnh và mã phát sinh). Việc kiểm tra AI tuần tự trên tất cả ứng viên dẫn tới thời gian chạy kéo dài hơn 10 phút và tốn chi phí suy luận cho các cảnh báo nhiễu trong thư mục kiểm thử.
3. **Khoảng trống từ "Phát hiện lỗi" đến "Sửa được lỗi":** Công cụ SAST truyền thống chỉ dừng lại ở việc liệt kê vị trí lỗi. Lập trình viên vẫn phải tự đọc ngữ cảnh, viết bản vá và kiểm tra lại tính đúng đắn. Ngược lại, nếu để mô hình AI tự sửa mã mà không có cơ chế kiểm chứng cú pháp và cô lập nhánh Git thì rất dễ làm hỏng mã nguồn.
4. **Tính thống nhất của nền tảng vận hành:** Kết quả từ các luồng quét khác nhau (quét thủ công, quét tự động CI/CD, tác tử AI tự trị) cần được lưu tập trung trên cùng một cơ sở dữ liệu và trình bày trực quan trên giao diện web quản trị.

Mục tiêu của tuần 9 là giải quyết trọn vẹn bốn bài toán trên bằng một **kiến trúc lai đa tầng khép kín**: *Phân tích đa ngôn ngữ → Lọc báo nhầm có bằng chứng song song → Tự động sinh bản vá qua cổng kiểm chứng hai lớp → Người dùng duyệt tạo nhánh Git / Pull Request → Báo cáo đồng bộ*.

---

## 2. Cơ sở lý thuyết và kiến trúc triển khai kỹ thuật

### 2.1. Kiến trúc phân tích lai đa tầng (Hybrid Multi-Stage Analysis) cho đa ngôn ngữ

Trong lĩnh vực phân tích tĩnh bảo mật (SAST), hai cách tiếp cận kinh điển đều có điểm yếu cố hữu:
- **Khớp mẫu cú pháp (Rule/Pattern-based như Semgrep):** tốc độ rất nhanh và dễ mở rộng sang nhiều ngôn ngữ, nhưng không theo dõi được dữ liệu truyền qua nhiều hàm/tệp (độ phủ thấp) và không hiểu ngữ cảnh làm sạch dữ liệu (tỷ lệ báo nhầm cao).
- **Phân tích luồng dữ liệu liên thủ tục (Inter-procedural Taint Analysis):** theo dõi được đường đi từ nguồn dữ liệu người dùng (Source) tới hàm nguy hiểm (Sink) qua nhiều bước gọi hàm, nhưng dễ bị bùng nổ số lượng tuyến ứng viên và khó nhận diện các hàm làm sạch tự viết (custom sanitizer) của riêng từng dự án.

Để khắc phục cả hai nhược điểm này, Aegis-SAST được thiết kế theo **3 tầng phối hợp**:

1. **Tầng 1 — Phân tích cấu trúc, đồ thị lời gọi và nhận diện đa ngôn ngữ (Polyglot Detection):**
   - Trước khi quét, bộ định hình kho mã tự động quét nhanh cấu trúc thư mục để thống kê thành phần ngôn ngữ của dự án (**12 nhóm ngôn ngữ & hạ tầng:** Python, Java/Kotlin, TypeScript/React, JavaScript/Node.js, Go, PHP, C, C++, C#, Ruby, Rust, Dockerfile/Kubernetes/Terraform cùng bộ dò khóa bí mật nhúng cứng CWE-798).
   - Với **Python**, hệ thống dùng bộ phân tích cú pháp Tree-sitter dựng cây cú pháp trừu tượng (AST) và đồ thị lời gọi liên tệp (Inter-procedural Call Graph), tìm và xếp hạng các tuyến lan truyền dữ liệu từ điểm vào web (route/controller) tới điểm nguy hiểm. Với **Java**, hệ thống phân tích AST trong phạm vi phương thức kết hợp bộ luật mật mã và đọc tệp cấu hình dự án. Với các ngôn ngữ còn lại và hạ tầng, lớp dò đa ngôn ngữ quét song song các mẫu lỗ hổng rủi ro cao (chèn lệnh, SQLi, XSS, cấu hình đặc quyền container, lộ bí mật).
   - Đồng thời, bộ lọc cấu trúc đường dẫn tự động nhận diện và loại sớm các cảnh báo phát sinh trong thư mục/tệp kiểm thử tự động (unit test, fixtures, mocks) để tránh gây nhiễu cho bước phân loại AI.

2. **Tầng 2 — Phân loại có bằng chứng chống ảo giác (Evidence-Grounded LLM Triage):**
   - Mỗi cảnh báo ứng viên không được gửi rời rạc cho mô hình ngôn ngữ mà được đóng gói thành một **Gói bằng chứng (Evidence Pack)** gồm: đoạn mã thực xung quanh vị trí lỗi, chuỗi lan truyền dữ liệu (từ nguồn tới đích), vai trò bảo mật của các hàm tiện ích dùng chung trong dự án (Project-specific Skills), và tri thức chuẩn của loại lỗ hổng (CWE).
   - Hệ thống áp dụng **nguyên tắc bảo toàn độ phủ có kiểm chứng:** Mô hình ngôn ngữ chỉ được phép kết luận một cảnh báo là *"Báo nhầm (False Positive)"* khi trích dẫn được bằng chứng có thật tồn tại trong gói mã nguồn (ví dụ: có bước chuẩn hóa đường dẫn, dùng truy vấn tham số hóa, hay giá trị là hằng số cố định). Mọi kết luận thiếu trích dẫn hợp lệ đều bị hạ xuống mức *"Cần rà soát (Needs Review)"* và giữ lại cảnh báo. Nhờ đó, hệ thống loại bỏ được phần lớn báo nhầm mà không làm rơi lỗ hổng thật.

3. **Tầng 3 — Tối ưu thông lượng bằng xử lý song song và ưu tiên rủi ro:**
   - Tập ứng viên sau bước hợp nhất và khử trùng lặp được sắp xếp ưu tiên theo mức độ nghiêm trọng (`Nghiêm trọng → Cao → Trung bình → Thấp`).
   - Bộ điều phối phân loại AI sử dụng nhóm luồng xử lý song song (6 luồng đồng thời thay vì 2 luồng) kết hợp giới hạn ngân sách suy luận hợp lý cho các ứng viên ưu tiên cao nhất và bộ nhớ đệm theo dấu vân tay ngữ cảnh. Các ứng viên vượt ngân sách vẫn được bảo toàn đầy đủ ở trạng thái chờ rà soát thủ công thay vì bị bỏ sót.

### 2.2. Lý thuyết và quy trình Tự động sinh bản vá có cổng kiểm chứng hai lớp

Tự động vá lỗi phần mềm (Automated Program Repair — APR) bằng mô hình ngôn ngữ lớn tiềm ẩn ba rủi ro lớn: (i) sinh ra mã lỗi cú pháp làm gãy biên dịch, (ii) sửa lan sang các đoạn mã không liên quan làm thay đổi hành vi nghiệp vụ, và (iii) sửa mang tính hình thức nhưng chưa thực sự triệt tiêu lỗ hổng bảo mật.

Nhóm em triển khai cơ chế **Tự động vá lỗi có kiểm chứng và con người duyệt (Verified Human-in-the-Loop Remediation)** gồm 4 bước chặt chẽ:

1. **Đóng gói ngữ cảnh đánh số dòng:** Hệ thống đọc tệp mã nguồn thực trong phạm vi an toàn (chống tấn công vượt thư mục path traversal), trích xuất cửa sổ mã khoảng 60 dòng xung quanh vị trí lỗi kèm số dòng chính xác, mã CWE và phân tích nguyên nhân gốc từ bước AI Triage.
2. **Sinh bản vá tối giản có cấu trúc:** Mô hình ngôn ngữ (`Qwen/Qwen3.8-27B-FP8`) được yêu cầu trả về định dạng JSON cấu trúc nghiêm ngặt gồm: dòng bắt đầu sửa, dòng kết thúc sửa, danh sách dòng mã thay thế và giải thích kỹ thuật. Sau đó hệ thống tự dựng bản đối chiếu chuẩn (*Unified Diff*) dựa trên tệp gốc để đảm bảo số dòng, thụt lề và cấu trúc bản vá luôn hợp lệ tuyệt đối. Khi người dùng yêu cầu sửa hàng loạt toàn bộ lỗi trong một lượt quét, tác vụ được chạy nền song song (4 luồng) và cập nhật tiến độ trực tiếp lên giao diện để không bị gián đoạn kết nối.
3. **Cổng kiểm chứng hai lớp (Two-Stage Verification Gate):**
   - **Lớp 1 — Kiểm chứng cú pháp và cấu trúc (Syntax/AST Gate):** Phân tích lại toàn bộ tệp sau khi áp dụng bản vá (dùng trình phân tích cây cú pháp AST với Python và kiểm tra cân bằng cấu trúc khối lệnh với các ngôn ngữ nhóm C/Java/Go) để chắc chắn tệp sau sửa hoàn toàn hợp lệ về mặt cú pháp.
   - **Lớp 2 — Kiểm chứng loại bỏ lỗ hổng (Security Pattern Gate):** Kiểm tra lại vùng mã đã sửa để xác nhận các lời gọi/cấu hình nguy hiểm ban đầu (ví dụ chạy shell trực tiếp, nạp đối tượng không an toàn, cấu hình container đặc quyền, hiển thị HTML thô) đã thực sự bị loại bỏ.
4. **Cô lập thay đổi bằng nhánh Git riêng biệt:** Chỉ những bản vá đạt cả hai lớp kiểm chứng mới được đưa vào hàng đợi duyệt. Khi người vận hành đồng ý, hệ thống tự động tạo một nhánh riêng có tiền tố `aegis-fix/...`, ghi nhận bản sửa (commit) và tùy chọn đẩy lên máy chủ để mở **Pull Request** trên GitHub — tuyệt đối không ghi đè trực tiếp lên nhánh chính (`main`).

### 2.3. Kiến trúc Đa tác tử tự trị dựa trên Đồ thị tri thức (Knowledge-Graph Multi-Agent)

Khác với cách gọi AI đơn lẻ một lượt hỏi–đáp, phân hệ **Tác tử bảo mật tự trị (Autonomous Security Agent)** được xây dựng theo kiến trúc điều phối bằng **Đồ thị tri thức chia sẻ (Shared Knowledge Graph)** gồm 5 vai trò phối hợp vòng lặp:

| Thành phần tác tử | Vai trò kỹ thuật trong vòng lặp điều phối |
|---|---|
| **Goals Agent** (Tác tử mục tiêu) | Phân rã yêu cầu tiếng tự nhiên của người dùng thành danh sách các mục tiêu có thể kiểm chứng được bằng dữ liệu cụ thể (ví dụ: đã lập bản đồ điểm vào, đã kiểm tra nhóm lỗi mục tiêu, đã xác minh bằng chứng, đã sinh bản vá). |
| **Knowledge Graph** (Đồ thị tri thức) | Bộ nhớ trạng thái trung tâm lưu trữ theo phiên bản mọi tài sản mã nguồn, điểm vào web, phát hiện bảo mật, sự kiện khám phá được và bản vá đã sinh. Mọi tác tử đều đọc và ghi qua đồ thị này. |
| **Planner Agent** (Tác tử lập kế hoạch) | Quan sát trạng thái hiện tại của Knowledge Graph và danh sách mục tiêu chưa hoàn thành để tự động quyết định bước tiếp theo (Intent) cần giao cho Worker nào, không phụ thuộc kịch bản cứng. |
| **Specialized Workers** (Các tác tử thực thi) | Gồm 5 nhóm chuyên trách: Trinh sát bề mặt tấn công, Quét tĩnh & AI Triage, Săn lỗ hổng chuyên sâu, Kiểm tra chuỗi cung ứng/thư viện phụ thuộc (SCA), và Tự động sinh bản vá. Các tác tử tự động chọn lọc và nạp tri thức phù hợp từ kho **208 bộ kỹ năng bảo mật (Security Skills)** (Trail of Bits, Anthropic Security, Cloudflare Audit, Find-CVE Agent, Claude BugHunter). |
| **Stop Condition & Reporter Agent** | Kiểm tra điều kiện dừng (khi toàn bộ mục tiêu đều đạt hoặc người dùng bấm dừng), tổng hợp báo cáo kiểm toán chi tiết và tự động lưu bền vững toàn bộ phiên chạy vào cơ sở dữ liệu chung của hệ thống. |

### 2.4. Kiến trúc dữ liệu tập trung và đồng bộ vận hành Web

Toàn bộ dữ liệu vận hành được chuẩn hóa về **một nguồn chân lý duy nhất (Single Source of Truth)** dựa trên cơ sở dữ liệu quan hệ (SQLite mặc định cho triển khai gọn nhẹ, hỗ trợ chuyển đổi sang PostgreSQL qua biến môi trường khi triển khai thực tế với Docker Compose):
- **8 thực thể dữ liệu cốt lõi:** Dự án (`projects`), Lượt quét (`scans`), Trạng thái rà soát của chuyên viên (`review_dispositions`), Bản vá và nhật ký kiểm chứng (`remediation_patches`), Chính sách tích hợp CI/CD (`ci_integrations`), Người dùng & phân quyền RBAC (`users`), Khóa API (`api_tokens`), và Nhật ký kiểm toán hoạt động (`audit_logs`).
- Mọi lượt quét dù xuất phát từ **Tải tệp nén ZIP**, **Kho Git công khai**, **Đoạn mã dán trực tiếp**, **Webhook CI/CD** hay **Tác tử tự trị** đều sinh đủ 3 định dạng báo cáo chuẩn (**SARIF 2.1.0**, **Markdown**, **JSON**) và đồng bộ tức thì lên toàn bộ 9 màn hình của giao diện Web (chế độ Sáng/Tối tức thì, hỗ trợ hỏi đáp trực tiếp kết quả quét kèm trích dẫn bấm nhảy tới đúng dòng lỗi).

---

## 3. Kết quả thực nghiệm trên dự án đa ngôn ngữ thực tế

Nhóm em kiểm chứng hệ thống trên một dự án ứng dụng thực tế đa ngôn ngữ là **VCNAPP** (71,5 MB, gồm 1.874 tệp hỗn hợp cả Python, TypeScript/React, Go, Dockerfile và Kubernetes), cùng hai dự án kiểm chuẩn (`demo-vuln-app` và `cross_file_rce`).

### 3.1. So sánh hiệu năng và độ phủ trên dự án thật VCNAPP (Trước và Sau nâng cấp tuần 9)

| Tiêu chí đo thực tế trên VCNAPP (71,5 MB · 1.874 tệp) | Trước nâng cấp (chỉ quét Python, 2 luồng) | Sau nâng cấp tuần 9 (Đa ngôn ngữ, 6 luồng) | Mức cải thiện |
|---|---:|---:|---|
| Số tệp mã nguồn phân tích được | 134 tệp | **287 tệp** (134 Python, 80 TypeScript, 58 cấu hình hạ tầng, 13 JS, 2 Go) | **Tăng 114,2% độ phủ** |
| Tổng thời gian quét toàn trình và lọc AI | 1.042 đến 1.302 giây (134 tệp Python, 373 ứng viên) | **69,26 giây** (lõi quét) | **Khối lượng khác nhau, không so trực tiếp** |
| Số cảnh báo nhiễu từ tệp kiểm thử được loại sớm | 0 | **54 cảnh báo** | Giảm nhiễu ngay trước bước AI |
| Số báo nhầm được AI tự động loại bỏ có bằng chứng | Chưa tách rõ | **41 cảnh báo** | Giảm tải rà soát thủ công |
| Số lỗ hổng cần xử lý phát hiện được | 93 lỗi (3 Nghiêm trọng) | **300 lỗi (39 Nghiêm trọng, 201 Cao, 57 Trung bình, 3 Thấp)** | Phát hiện thêm **36 lỗi Nghiêm trọng** đa ngôn ngữ |

**Các lỗ hổng thực tế đa ngôn ngữ đã được AI xác nhận (`Confirmed`) trên VCNAPP:**
- **Dịch vụ viết bằng Go (Mức Nghiêm trọng):** Lỗ hổng chèn lệnh hệ điều hành (CWE-78) do nối trực tiếp tham số người dùng vào lệnh chạy shell.
- **Giao diện viết bằng TypeScript/React (Mức Cao):** Lỗ hổng chèn mã kịch bản XSS (CWE-79) do kết xuất trực tiếp chuỗi HTML chưa qua lọc.
- **Hạ tầng Dockerfile và Kubernetes (Mức Cao):** Lộ thông tin bí mật nhúng cứng trong Dockerfile (CWE-798) và cấu hình container chạy với đặc quyền quản trị cao nhất (CWE-250).
- **Dịch vụ viết bằng Python (Mức Nghiêm trọng/Cao):** Lỗ hổng chèn câu lệnh SQL (CWE-89) và truy cập đường dẫn tệp không an toàn (CWE-22).

### 3.2. Kết quả thử nghiệm tự động vá lỗi AI và cổng kiểm chứng

Khi chạy tác vụ tự động sinh bản vá bằng mô hình `Qwen/Qwen3.8-27B-FP8` cho các lỗ hổng đã xác nhận của dự án VCNAPP:
- Hệ thống sinh thành công **9 bản vá hoàn chỉnh** trên cả mã nguồn **Go, Python và tệp cấu hình Kubernetes** (trong đó 5 bản vá do mô hình LLM trực tiếp viết theo ngữ cảnh tệp và 4 bản vá từ bộ quy tắc an toàn).
- **Cả 9/9 bản vá (100%) đều vượt qua Cổng kiểm chứng hai lớp** (hợp lệ cú pháp và đã gỡ bỏ mẫu lỗ hổng), sẵn sàng đưa vào hàng đợi chờ người dùng duyệt tạo nhánh Git hoặc mở Pull Request.

---

## 4. Tổng hợp kết quả chấm chuẩn (OWASP Benchmark) và kiểm thử hệ thống

### 4.1. Đối chiếu hiệu năng trên OWASP Benchmark (tập kiểm thử độc lập, 0 lỗi dịch vụ)

| Bộ dữ liệu và cấu hình | Số ca | Báo đúng (TP) | Báo nhầm (FP) | Bỏ sót (FN) | Precision | Recall | Điểm F1 | Điểm OWASP (TPR − FPR) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Python** — Semgrep truyền thống (không lọc) | 887 | 104 | 150 | 218 | 40,9% | 32,3% | 0,361 | — |
| **Python** — Semgrep + lọc bằng AI | 887 | 104 | 27 | 218 | 79,4% | 32,3% | 0,459 | — |
| **Python** — Semgrep + phân tích luồng dữ liệu (chưa lọc AI) | 887 | 316 | 326 | 6 | 49,2% | 98,1% | 0,656 | — |
| **Python — Aegis-SAST hoàn chỉnh (Lần 1)** | **887** | **316** | **52** | **6** | **85,9%** | **98,1%** | **0,916** | **+88,9%** |
| **Python — Aegis-SAST hoàn chỉnh (Tái lập lần 2)** | 887 | 316 | 51 | 6 | 86,1% | 98,1% | **0,917** | **+89,1%** |
| **Java — Aegis-SAST hoàn chỉnh (Lần 1)** | **1.931** | **976** | **342** | **29** | **74,1%** | **97,1%** | **0,840** | **+60,2%** |
| **Java — Aegis-SAST hoàn chỉnh (Tái lập lần 2)** | 1.931 | 975 | 340 | 30 | 74,1% | 97,0% | **0,841** | **+60,3%** |

**Phân tích khoa học về mức cải thiện:**
- **Hiệu quả giảm báo nhầm:** So với Semgrep truyền thống cùng bộ luật trên Python, Aegis-SAST giảm **65,3%** báo nhầm (150 → 52). Riêng bước **Phân loại có bằng chứng bằng AI** loại bỏ **84,0%** báo nhầm sinh ra từ phân tích luồng dữ liệu (326 → 52) mà **giữ nguyên 100% số lỗ hổng thật đã phát hiện**.
- **Hiệu quả tăng độ phủ:** Bước dựng đồ thị lời gọi và đề cử tuyến giúp Recall tăng từ **32,3% lên 98,1%**, kéo chỉ số tổng hợp **F1 từ 0,361 lên 0,916**.
- **Độ bền trước biến đổi mã nguồn:** Khi thử nghiệm xóa toàn bộ chú thích, ẩn tên loại lỗi trong đường dẫn và đổi tên mọi biến cục bộ (mức L0 → L1 → L2 trên 100 ca), điểm F1 giữ vững ở mức **0,935 → 0,947 → 0,947**, chứng tỏ mô hình không dựa vào gợi ý bề mặt của bộ benchmark.
- **Kiểm thử chất lượng kỹ thuật:** Toàn bộ kịch bản kiểm thử tích hợp cho luồng vá lỗi–commit Git, xác thực webhook HMAC, đa tác tử tự trị và quét đa ngôn ngữ đều đạt **100%**; giao diện web biên dịch **0 lỗi kiểu dữ liệu** và chạy thực tế trên trình duyệt đạt **0 lỗi hệ thống**.

---

## 5. Minh chứng giao diện Web vận hành thực tế

### Hình 1. Màn hình Tổng quan an ninh (Security Overview)
Trình bày điểm an ninh tổng thể, phân bổ lỗ hổng theo mức độ nghiêm trọng, số lỗ hổng AI đã xác nhận, số báo nhầm AI đã lọc bỏ, biểu đồ xu hướng qua các lần quét, nhóm CWE phổ biến và danh sách tệp rủi ro nhất.

![Hình 1. Màn hình Tổng quan an ninh (Security Overview)](screenshots/01-dashboard-overview.png)

### Hình 2. Màn hình Quản trị lỗ hổng và phân loại (Issues & Triage)
Quản lý toàn bộ lỗ hổng theo từng kho mã nguồn và lịch sử lượt quét, hỗ trợ lọc nhanh theo mức độ/loại lỗi/trạng thái và khởi chạy tác vụ AI tự động đề xuất bản vá cho toàn bộ các lỗi cần xử lý.

![Hình 2. Màn hình Quản trị lỗ hổng và phân loại (Issues & Triage)](screenshots/02-issues-triage.png)

### Hình 3. Màn hình Tác tử bảo mật tự trị (Autonomous Security Agent)
Tích hợp 208 kỹ năng bảo mật, cho phép chuyển đổi linh hoạt trên cùng một không gian làm việc giữa chế độ giao nhiệm vụ cho đa tác tử tự quét và chế độ hỏi đáp trực tiếp về kết quả quét hiện tại.

![Hình 3. Màn hình Tác tử bảo mật tự trị (Autonomous Security Agent)](screenshots/03-autonomous-agent.png)

### Hình 4. Màn hình Tích hợp CI/CD và Hàng đợi duyệt bản vá AI (CI/CD & Auto-Fix PR)
Minh họa quy trình vận hành khép kín 3 bước, hàng đợi 9 bản vá đã vượt qua Cổng kiểm chứng hai lớp kèm phần đối chiếu mã thêm/xóa trực quan và các nút duyệt để tạo nhánh Git hoặc mở Pull Request.

![Hình 4. Màn hình Tích hợp CI/CD và Hàng đợi duyệt bản vá AI](screenshots/04-cicd-autofix-pr.png)

### Hình 5. Màn hình Báo cáo kiểm toán (Audit Reports)
Quản lý tập trung toàn bộ lịch sử báo cáo lưu trong cơ sở dữ liệu cùng ngôn ngữ phát hiện, phân bổ mức độ nghiêm trọng và nút xuất trực tiếp các định dạng chuẩn (SARIF, Markdown, JSON và tệp vá lỗi).

![Hình 5. Màn hình Báo cáo kiểm toán (Audit Reports)](screenshots/05-audit-reports.png)

---

## 6. Hạn chế nhìn nhận thẳng thắn và kế hoạch tuần tiếp theo

### Các giới hạn kỹ thuật hiện tại
- **Độ sâu phân tích luồng dữ liệu liên tệp:** Hiện tại đồ thị lời gọi liên tệp mới triển khai sâu cho **Python**. Với **Java**, hệ thống mới theo dõi trong phạm vi một phương thức nên tỷ lệ báo nhầm trên OWASP Java còn ở mức 36,9% (điểm OWASP +60,2%). Với các ngôn ngữ mở rộng khác (Go, TypeScript, PHP, C/C++, hạ tầng), hệ thống chủ yếu dựa trên luật đa ngôn ngữ kết hợp kiểm định bằng AI.
- **Phạm vi vá lỗi phức tạp:** Với các lỗ hổng đòi hỏi sửa đổi kiến trúc trên nhiều tệp cùng lúc, bộ sinh bản vá AI chủ động bỏ qua và ghi nhận rõ lý do để tránh tạo bản vá sai lệch hành vi.
- **Khoảng cách giữa benchmark và lỗ hổng thực tế (CVE):** Như đã ghi nhận ở tuần 8, độ phủ trên tập 16 CVE Python thực tế còn thấp hơn nhiều so với bộ chuẩn OWASP do nhiều CVE thuộc dạng lỗi logic nghiệp vụ sâu.

### Kế hoạch tuần tiếp theo
1. Mở rộng phân tích luồng dữ liệu liên phương thức cho **Java** nhằm kéo giảm mạnh tỷ lệ báo nhầm trên các nhóm lỗi SQL injection, Path traversal và XSS.
2. Nâng cấp Cổng kiểm chứng bản vá lên **mức kiểm thử động trong hộp cát cô lập (Docker Sandbox)** để chạy bộ unit test của dự án sau khi áp dụng bản vá AI.
3. Hoàn thiện kịch bản trình diễn thực tế toàn trình phục vụ nghiệm thu và bảo vệ đồ án.
