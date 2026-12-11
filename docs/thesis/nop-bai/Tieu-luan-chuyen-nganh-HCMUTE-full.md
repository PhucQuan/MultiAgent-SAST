# TIỂU LUẬN CHUYÊN NGÀNH CÔNG NGHỆ PHẦN MỀM

> **Ghi chú đối chiếu (10/12/2026):** số liệu trong tệp này đã được đối chiếu với minh chứng ở `docs/thesis/nop-bai/minh-chung/` (xem `so-lieu/BANG-DOI-CHIEU.md`). Bản nộp chính thức là tệp `.docx` cùng tên.


**TRƯỜNG ĐẠI HỌC SƯ PHẠM KỸ THUẬT TP. HỒ CHÍ MINH**  
**KHOA CÔNG NGHỆ THÔNG TIN · BỘ MÔN CÔNG NGHỆ PHẦN MỀM**

**Đề tài:** NGHIÊN CỨU KIẾN TRÚC MULTI-AGENT HYBRID KẾT HỢP AST VÀ MÔ HÌNH NGÔN NGỮ LỚN (LLM) NHẰM TỐI ƯU HÓA ĐỘ CHÍNH XÁC TRONG KIỂM THỬ BẢO MẬT MÃ NGUỒN  
**Sinh viên thực hiện:** Trần Hoàng Phúc Quân (23110146) · Phạm Thị Vân Ánh (23110076) *(hỗ trợ thử nghiệm benchmark: Nguyễn Lê Đức Tuệ)*  
**Giảng viên hướng dẫn:** TS. Lê Vĩnh Thịnh  
**Thời gian:** TP. Hồ Chí Minh, tháng 12 năm 2026

---

## LỜI CẢM ƠN

Trong suốt quá trình tìm hiểu, xây dựng và hoàn thiện đề tài Tiểu luận chuyên ngành, nhóm chúng em đã nhận được sự hướng dẫn tận tình và nhiều ý kiến đóng góp quý báu từ thầy **TS. Lê Vĩnh Thịnh**. Thầy đã định hướng cho nhóm từ những ngày đầu xác định bài toán khoa học, nhắc nhở nhóm giữ sự trung thực trong cách đo đạc và đánh giá thuật toán, đồng thời gợi mở nhiều góc nhìn thực tế về cách đưa một công cụ phân tích bảo mật vào quy trình phát triển phần mềm hiện đại.

Nhóm cũng xin trân trọng cảm ơn quý thầy cô Khoa Công nghệ Thông tin, Bộ môn Công nghệ Phần mềm — Trường Đại học Sư phạm Kỹ thuật TP. Hồ Chí Minh đã trang bị nền tảng kiến thức về kiến trúc phần mềm, kiểm thử, cơ sở dữ liệu và quy trình quản lý dự án để chúng em có thể vận dụng vào việc thiết kế và hiện thực hóa một hệ thống hoàn chỉnh. Nhóm xin cảm ơn bạn **Nguyễn Lê Đức Tuệ** đã đồng hành hỗ trợ trong giai đoạn thiết lập bộ kiểm thử đối chứng trên các tập dữ liệu chuẩn OWASP.

Mặc dù đã nỗ lực hoàn thiện sản phẩm và rà soát kỹ lưỡng toàn bộ báo cáo, do giới hạn về thời gian triển khai cũng như phần khảo sát thực nghiệm người dùng trên diện rộng chưa kịp hoàn tất trước hạn nộp, tiểu luận khó tránh khỏi những thiếu sót nhất định. Nhóm rất mong nhận được sự góp ý của quý thầy cô trong hội đồng để đề tài tiếp tục được hoàn thiện hơn nữa.

---

## TÓM TẮT

Trong phát triển phần mềm hiện đại, việc kiểm tra bảo mật mã nguồn tĩnh (SAST) giúp phát hiện sớm các điểm yếu ngay từ giai đoạn viết mã. Tuy nhiên, phần lớn các công cụ SAST mã nguồn mở truyền thống như Semgrep chủ yếu dựa trên khớp mẫu cú pháp nên thường rơi vào hai hạn chế trái ngược nhau: hoặc phát sinh quá nhiều cảnh báo nhầm gây mệt mỏi cho lập trình viên, hoặc bỏ sót các lỗ hổng phức tạp lan truyền qua nhiều hàm và nhiều tệp khác nhau. Mặt khác, nếu sử dụng trực tiếp mô hình ngôn ngữ lớn (LLM) để đọc và phán đoán toàn bộ mã nguồn, mô hình rất dễ gặp hiện tượng suy diễn thiếu căn cứ, tự bịa ra đường truyền dữ liệu hoặc gợi ý bản vá làm hỏng cấu trúc biên dịch.

Xuất phát từ thực tế đó, đề tài xây dựng hệ thống **Aegis-SAST**, một nền tảng phân tích mã nguồn tĩnh lai đa ngôn ngữ kết hợp giữa phân tích cấu trúc chương trình truyền thống và kiến trúc đa tác tử AI hướng đến hai đối tượng chính là lập trình viên phát triển và chuyên viên an toàn thông tin. Hệ thống sử dụng bộ phân tích cây cú pháp trừu tượng (AST) kết hợp dựng đồ thị lời gọi hàm liên tệp cho Python, phân tích nội hàm cho Java, và mở rộng độ phủ lên **12 nhóm ngôn ngữ lập trình và cấu hình hạ tầng** thông qua **447 luật phân tích Semgrep** chuyên sâu. Tầng trí tuệ nhân tạo phía sau đảm nhiệm hai vai trò chính: một là đóng vai trò thẩm định viên phân loại cảnh báo dựa trên **bằng chứng mã nguồn cắt lát bắt buộc** (mọi kết luận bác bỏ cảnh báo đều bị kiểm tra ngược lại vị trí trích dẫn thực tế để ngăn ảo giác); hai là phối hợp nhóm tác tử tự trị thông qua Đồ thị tri thức chia sẻ với **208 kỹ năng bảo mật** để săn lỗ hổng, cắt nghĩa luồng tấn công và sinh bản vá đi qua **Cổng kiểm chứng hai lớp** trước khi cho phép người dùng duyệt tạo nhánh Git hoặc Pull Request.

Toàn bộ sản phẩm được triển khai theo kiến trúc dịch vụ tách lớp rõ ràng gồm giao diện web hiện đại trên nền Next.js, máy chủ điều phối FastAPI, hệ quản trị cơ sở dữ liệu quan hệ gồm 8 bảng trên SQLite hoặc PostgreSQL, bộ nhớ đệm Redis và hỗ trợ đóng gói qua Docker Compose. Kết quả thực nghiệm trên **887 tình huống kiểm chuẩn OWASP Benchmark Python** cho thấy hệ thống đạt độ chính xác (Precision) **85,9%**, độ phủ (Recall) **98,1%** và chỉ số **F1 đạt 0,916** (tái lập đạt **0,917**, điểm OWASP **+88,9%**), giúp giảm **65,3%** số cảnh báo sai so với Semgrep đơn lẻ (từ 150 xuống 52 ca) đồng thời nâng độ phủ thêm 65,8 điểm phần trăm. Trên **1.931 tình huống Java**, hệ thống đạt **F1 0,840** (điểm OWASP **+60,2%**). Thử nghiệm thực tế trên một dự án đa ngôn ngữ quy mô vừa (gói mã nguồn **VCNAPP** dung lượng 71,5 MB với 1.874 tệp), quá trình lập chỉ mục và quét trên **287 tệp mã nguồn hoạt động** thuộc 5 ngôn ngữ hoàn tất trong **69,26 giây** (lõi quét), phát hiện **300 lỗ hổng cần xử lý**, loại bỏ 54 cảnh báo nhiễu từ mã kiểm thử cùng 41 cảnh báo giả nhờ AI, và toàn bộ **9/9 bản vá tự động sinh ra đều vượt qua cổng kiểm chứng hai lớp**.

---

## ABSTRACT

Static Application Security Testing (SAST) plays a critical role in identifying vulnerabilities early during software development. However, conventional open-source SAST engines that rely heavily on syntactic pattern matching often suffer from two contrasting weaknesses: generating overwhelming false positives that cause alert fatigue, while missing multi-function or cross-file taint propagation paths. Conversely, passing entire source files directly to Large Language Models (LLMs) frequently leads to hallucinated findings, fabricated execution paths, or syntactically invalid code fixes.

To address these challenges, this thesis presents **Aegis-SAST**, a hybrid multi-language static security analysis platform combining structural program analysis with an evidence-grounded multi-agent AI architecture for both software developers and security engineers. At the structural layer, the system leverages Abstract Syntax Trees (AST) and inter-file call graphs for Python, intra-method route analysis for Java, and **447 Semgrep rules** covering **12 programming languages and infrastructure configurations**. At the reasoning layer, specialized AI agents operate over a shared Knowledge Graph backed by **208 security skills** to hunt for complex flaws, triage candidate alerts under a **strict evidence-grounding policy** (automatically abstaining whenever an LLM fails to cite valid code spans), and generate remediations validated through a **two-stage verification gate** before human approval into isolated Git branches or Pull Requests.

The platform is engineered with a decoupled architecture comprising a Next.js enterprise web console, a FastAPI orchestration server, an 8-table relational database schema (supporting SQLite and PostgreSQL), and Redis task queuing packaged via Docker Compose. On **887 held-out OWASP Benchmark Python cases**, Aegis-SAST achieves **85.9% precision**, **98.1% recall**, and an **F1 score of 0.916** (**+88.9%** OWASP score), cutting false positives by **65.3%** compared to standalone Semgrep (from 150 down to 52) while improving recall by 65.8 percentage points. On **1,931 Java benchmark cases**, the platform achieves an **F1 score of 0.840** (**+60.2%** OWASP score). Evaluated on a real-world polyglot codebase (**VCNAPP**, 71.5 MB, 1,874 files), the system scans **287 active source files** across five ecosystems in **73.7 seconds**, identifies **300 actionable vulnerabilities** after eliminating 54 test-noise candidates and 41 AI-suppressed false positives, and validates **9 out of 9 generated security patches** through its automated verification gate.

---

## DANH MỤC HÌNH

- **Hình 3.1.** Quy trình nghiệp vụ phân tích, lọc báo nhầm và vá lỗi khép kín
- **Hình 4.1.** Sơ đồ ngữ cảnh hệ thống Aegis-SAST
- **Hình 4.2.** Sơ đồ kiến trúc và các thành phần chức năng của hệ thống
- **Hình 4.3.** Sơ đồ thực thể kết hợp (ERD) gồm 8 bảng lưu trữ dữ liệu
- **Hình 4.4.** Sơ đồ tuần tự luồng quét đa ngôn ngữ, thẩm định và phê duyệt bản vá
- **Hình 4.5.** Sơ đồ triển khai hệ thống bằng Docker Compose và môi trường máy trạm
- **Hình 5.1.** Giao diện Tổng quan an ninh (Security Overview) đa dự án
- **Hình 5.2.** Giao diện Quản trị lỗ hổng, truy vết luồng dữ liệu và đề xuất sửa lỗi
- **Hình 5.3.** Giao diện Tác tử bảo mật tự trị với 208 kỹ năng và đồ thị tri thức trực tiếp
- **Hình 5.4.** Giao diện Trung tâm CI/CD và quản lý chính sách tự động mở Pull Request
- **Hình 5.5.** Giao diện Báo cáo kiểm toán lưu trữ lịch sử phiên quét
- **Hình 7.1.** Quy trình kiểm định tự động CI/CD trên GitHub Actions

---

## DANH MỤC CHỮ VIẾT TẮT

| Chữ viết tắt | Ý nghĩa đầy đủ |
|---|---|
| AC | Acceptance Criteria — Tiêu chí chấp nhận |
| API | Application Programming Interface — Giao diện lập trình ứng dụng |
| AST | Abstract Syntax Tree — Cây cú pháp trừu tượng |
| CI/CD | Continuous Integration / Continuous Delivery — Tích hợp và chuyển giao liên tục |
| CLI | Command-Line Interface — Giao diện dòng lệnh |
| CWE | Common Weakness Enumeration — Danh mục phân loại điểm yếu bảo mật phần mềm |
| ERD | Entity Relationship Diagram — Sơ đồ thực thể kết hợp |
| FN / FP | False Negative (Bỏ sót lỗ hổng thật) / False Positive (Cảnh báo nhầm) |
| FPR / TPR | False Positive Rate (Tỷ lệ báo nhầm) / True Positive Rate (Tỷ lệ phát hiện đúng) |
| GVHD / GVPB | Giảng viên hướng dẫn / Giảng viên phản biện |
| HITL | Human-in-the-Loop — Con người kiểm duyệt trong vòng lặp tự động |
| IaC | Infrastructure as Code — Hạ tầng dưới dạng mã nguồn (Dockerfile, YAML, Terraform) |
| KG | Knowledge Graph — Đồ thị tri thức chia sẻ giữa các tác tử |
| KPI | Key Performance Indicator — Chỉ số đo lường hiệu quả |
| LLM | Large Language Model — Mô hình ngôn ngữ lớn |
| NFR | Non-Functional Requirement — Yêu cầu phi chức năng |
| OWASP | Open Worldwide Application Security Project |
| PR | Pull Request — Yêu cầu gộp mã trên hệ thống quản lý phiên bản Git |
| RBAC | Role-Based Access Control — Kiểm soát truy cập dựa trên vai trò |
| SARIF | Static Analysis Results Interchange Format — Định dạng chuẩn trao đổi kết quả SAST |
| SAST | Static Application Security Testing — Kiểm thử bảo mật tĩnh mã nguồn |
| SDD / SRS | Software Design Description / Software Requirements Specification |
| SUS | System Usability Scale — Thang đo đánh giá khả năng sử dụng hệ thống |
| UAT | User Acceptance Testing — Kiểm thử chấp nhận người dùng |

---

## CHƯƠNG 1. ĐỀ CƯƠNG ĐỀ TÀI

### 1.1. Thông tin chung của đề tài

Bảng 1.1 tóm tắt các thông tin hành chính và phạm vi vận hành cơ bản của đề tài tiểu luận chuyên ngành Công nghệ phần mềm.

**Bảng 1.1. Thông tin chung của đề tài**

| Hạng mục | Nội dung |
|---|---|
| Tên đề tài (tiếng Việt) | Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST và Mô hình ngôn ngữ lớn (LLM) nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn |
| Tên đề tài (tiếng Anh) | Research on a Hybrid Multi-Agent Architecture Integrating Abstract Syntax Trees (AST) and Large Language Models (LLMs) to Optimize Accuracy in Source Code Security Testing |
| Loại đồ án | Tiểu luận chuyên ngành Công nghệ phần mềm |
| Giảng viên hướng dẫn | TS. Lê Vĩnh Thịnh |
| Thời gian thực hiện | Học kỳ I năm học 2026–2027 (tổng hợp tiến trình phát triển từ tháng 02/2026 đến tháng 12/2026) |
| Sinh viên thực hiện | Trần Hoàng Phúc Quân (23110146) · Phạm Thị Vân Ánh (23110076) *(hỗ trợ benchmark: Nguyễn Lê Đức Tuệ)* |
| Kho lưu trữ mã nguồn | Kho công khai trên GitHub (`MultiAgent-SAST`), nhánh chính đồng bộ bản hoàn thiện cuối |
| Môi trường vận hành | Vận hành đầy đủ trên máy trạm cục bộ và đóng gói container Docker Compose *(chưa thuê máy chủ công cộng chạy trực tuyến trên Internet)* |

### 1.2. Bối cảnh thực tế và tính cấp thiết

Trong quy trình phát triển phần mềm hiện đại, việc kiểm tra bảo mật mã nguồn ngay tại thời điểm lập trình viên viết hoặc đẩy mã lên kho lưu trữ (chiến lược "Shift-Left Security") giúp giảm rất nhiều chi phí khắc phục so với việc vá lỗi sau khi sản phẩm đã vận hành. Tuy nhiên, khi áp dụng các công cụ phân tích tĩnh (SAST) vào thực tế, các nhóm phát triển thường gặp ba trở ngại rất rõ ràng.

Thứ nhất là **tình trạng quá tải cảnh báo nhầm (False Positives)**. Các bộ công cụ dựa vào bộ luật cú pháp truyền thống như Semgrep kiểm tra từng biểu thức riêng lẻ mà không hiểu ngữ cảnh nghiệp vụ xung quanh. Chúng dễ dàng báo động tại những đoạn mã có điều kiện logic không bao giờ xảy ra, hoặc khi lập trình viên đã viết sẵn một hàm tự chế để lọc sạch dữ liệu đầu vào trước khi đưa vào câu lệnh truy vấn cơ sở dữ liệu. Kết quả đo đạc ban đầu của nhóm trên 887 tình huống kiểm thử Python thuộc bộ chuẩn OWASP Benchmark cho thấy Semgrep bản chuẩn phát sinh tới 150 cảnh báo nhầm, khiến độ chính xác chỉ đạt 40,9%. Khi số lượng cảnh báo giả quá lớn, lập trình viên thường có tâm lý bỏ qua luôn toàn bộ báo cáo bảo mật.

Thứ hai là **khả năng bỏ sót lỗi khi luồng dữ liệu đi qua nhiều tầng hàm và nhiều tệp khác nhau**. Một lỗ hổng nghiêm trọng trong ứng dụng web thực tế hiếm khi nằm gọn trên một dòng mã. Dữ liệu từ yêu cầu HTTP thường đi qua lớp định tuyến, sang lớp kiểm tra trung gian, qua hàm tiện ích xử lý chuỗi ở tệp khác rồi mới chạm tới hàm thực thi lệnh hệ điều hành hay câu lệnh SQL. Do thiếu đồ thị lời gọi liên tệp hoặc mất dấu qua các biến trung gian, Semgrep đơn lẻ đã bỏ sót tới 218 trên tổng số 322 lỗ hổng thật của tập OWASP Python (tỷ lệ phát hiện chỉ đạt 32,3%).

Thứ ba là **khoảng trống giữa việc phát hiện lỗi và hành động khắc phục**. Nhiều công cụ hiện nay chỉ dừng ở việc xuất ra một danh sách hàng trăm dòng cảnh báo thô, buộc lập trình viên tự đọc lại hàng loạt tệp mã nguồn để kiểm chứng xem lỗi đó có thật hay không rồi tự nghĩ cách sửa. Mặt khác, một dự án thực tế thường viết bằng nhiều ngôn ngữ cùng lúc (Python hoặc Java ở backend, TypeScript/JavaScript ở frontend, cùng các tệp cấu hình Docker và Kubernetes). Do đó, nhóm nhận thấy nhu cầu cấp thiết phải xây dựng một nền tảng SAST lai: tận dụng tốc độ và tính chính xác cấu trúc của cây cú pháp (AST) làm nền tảng, dùng hệ đa tác tử AI đọc hiểu ngữ cảnh để lọc báo nhầm kèm trích dẫn chứng cứ xác thực, và hỗ trợ sinh bản vá có kiểm chứng cú pháp trước khi đưa vào quy trình Git/CI/CD.

### 1.3. Phân tích các bên liên quan và nhu cầu hệ thống

> **Ghi chú về tính trung thực số liệu khảo sát:** Nhóm đã thiết kế sẵn kịch bản khảo sát và kế hoạch thực nghiệm đối chứng tại Phụ lục D và Phụ lục H, nhưng đến thời điểm hoàn tất bản thảo này vẫn **chưa thu thập đủ 30 phiếu khảo sát thực tế và 10 người dùng chấm điểm SUS trực tiếp**. Vì vậy, các nhu cầu trong Bảng 1.2 được tổng hợp từ tài liệu đặc tả yêu cầu của nhóm và đối chiếu với chuẩn quy trình DevSecOps; phần biên bản phỏng vấn và số liệu khảo sát thực tế cần được bổ sung khi nộp bản bảo vệ cuối cùng.

**Bảng 1.2. Tổng hợp các bên liên quan và nhu cầu đối với hệ thống**

| Nhóm đối tượng | Vai trò / Trạng thái thu thập | Nhu cầu cốt lõi kỳ vọng ở hệ thống |
|---|---|---|
| Lập trình viên phát triển phần mềm | Xây dựng kịch bản dựa trên quy trình DevSecOps *(chưa có biên bản phỏng vấn riêng)* | Quét nhanh dự án đa ngôn ngữ từ tệp nén hoặc Git mà không phải cấu hình phức tạp; nhìn rõ đường đi từ đầu vào tới điểm lỗi và nhận gợi ý bản vá có thể duyệt tạo nhánh Git ngay |
| Chuyên viên an toàn thông tin (AppSec) | Đối chiếu chuẩn OWASP, SARIF và các nghiên cứu SAST hiện đại | Không tin mù quáng vào AI; yêu cầu mọi kết luận loại bỏ cảnh báo phải kèm trích dẫn vị trí mã thật, không tự ý ẩn lỗi nghiêm trọng và hỗ trợ xuất báo cáo chuẩn SARIF |
| Kỹ sư nghiên cứu và đánh giá thuật toán | Thực hiện nội bộ trong suốt quá trình phát triển | Tách biệt rõ ràng tập tinh chỉnh và tập kiểm chứng để chống rò rỉ đáp án; đo đầy đủ Precision, Recall, F1, điểm OWASP và khả năng chống chịu khi mã nguồn bị biến đổi cấu trúc |
| Sinh viên CNTT / Người đánh giá thử nghiệm | `[CHƯA THU THẬP SỐ LIỆU THẬT]` — Đã hoàn tất bộ kịch bản đối chứng 3 tác vụ | Đánh giá mức độ dễ hiểu của giao diện, tốc độ phân loại lỗi đúng/sai và mức độ hữu ích của bản vá so với đọc báo cáo SAST truyền thống |

### 1.4. Khảo sát và đối sánh các giải pháp hiện có

Trước khi chốt kiến trúc thiết kế, nhóm đã khảo sát và phân tích ưu nhược điểm của ba hướng tiếp cận phổ biến hiện nay để làm cơ sở định vị giải pháp của đề tài (Bảng 1.3).

**Bảng 1.3. So sánh các hướng tiếp cận kiểm thử bảo mật hiện nay với Aegis-SAST**

| Tiêu chí đánh giá | Semgrep OSS (Luật cú pháp thuần) | Dùng trực tiếp LLM đọc toàn tệp | Công cụ thương mại (Snyk, Aikido) | Giải pháp đề tài Aegis-SAST |
|---|---|---|---|---|
| Khả năng truy vết cấu trúc và liên tệp | Mạnh trong phạm vi một tệp, yếu khi truyền qua nhiều tệp Python | Không dựng đồ thị lời gọi chuẩn, dễ mất dấu trên dự án lớn | Hỗ trợ tốt nhưng thuật toán đóng kín | Kết hợp đồ thị lời gọi Python liên tệp, phân tích AST Java và 447 luật Semgrep AST |
| Khả năng lọc báo nhầm theo ngữ cảnh | Thấp, không hiểu hàm tiện ích tự viết của dự án | Trung bình, dễ bị suy diễn sai nếu nạp quá nhiều mã gây nhiễu | Tốt nhưng khó tùy biến luật theo đặc thù nội bộ | Cao nhờ cơ chế nạp bộ kỹ năng dự án và bắt buộc trích dẫn bằng chứng |
| Kiểm soát hiện tượng AI bịa đặt | Không sử dụng AI | Rất dễ tự bịa đường truyền hoặc vị trí dòng không có thật | Kiểm soát nội bộ theo hãng | Chặn bằng lớp chính sách: tự động giữ lại cảnh báo nếu trích dẫn sai vùng |
| Độ phủ đa ngôn ngữ & hạ tầng | Tốt nếu tự biên soạn bộ luật đồng bộ | Hiểu được nhiều ngôn ngữ nhưng chi phí token rất lớn | Hỗ trợ rộng với chi phí bản quyền cao | Tự động nhận diện 12 nhóm ngôn ngữ và cấu hình hạ tầng |
| Khả năng tự đề xuất và kiểm chứng bản vá | Không hỗ trợ sinh bản vá hoàn chỉnh | Có thể gợi ý sửa nhưng dễ gây lỗi cú pháp hoặc thiếu thư viện | Có tính năng gợi ý PR tự động | Sinh bản vá theo ngữ cảnh đi qua cổng kiểm chứng 2 lớp trước khi tạo nhánh Git |
| Chi phí và tính tự chủ dữ liệu | Mã nguồn mở, chạy cục bộ | Tốn nhiều chi phí API nếu gửi toàn bộ kho mã | Chi phí theo đầu lập trình viên khá cao | Mã nguồn mở, đóng gói Docker, tương thích mọi máy chủ LLM chuẩn OpenAI |

### 1.5. Mục tiêu và các chỉ số đo lường (KPI)

Đề tài đặt ra mục tiêu tổng quát là thiết kế, xây dựng và kiểm chứng một nền tảng SAST lai đa tác tử vừa cải thiện rõ rệt hai chỉ số Precision và Recall so với công cụ nền Semgrep, vừa đủ hoàn chỉnh để lập trình viên thao tác trên giao diện web hiện đại. Bảng 1.4 tổng hợp 6 chỉ số định lượng chính mà nhóm đã cam kết và kết quả đo thực tế tính đến thời điểm hoàn tất báo cáo.

**Bảng 1.4. Các chỉ số KPI trọng tâm và kết quả đo thực tế**

| Mã | Chỉ số đánh giá | Ngưỡng mục tiêu ban đầu | Kết quả đo thực tế (10/12/2026) |
|---|---|---|---|
| KPI-01 | Chất lượng phát hiện trên OWASP Benchmark Python (887 tình huống) | F1 đạt từ 0,90 trở lên; điểm OWASP đạt từ +85% trở lên | **Vượt mục tiêu:** F1 đạt **0,916** (chạy tái lập 0,917), điểm OWASP đạt **+88,9%** |
| KPI-02 | Mức độ giảm báo nhầm so với Semgrep đơn lẻ | Giảm ít nhất 50% số ca báo nhầm và không làm tụt Recall quá 2 điểm | **Vượt mục tiêu:** Báo nhầm giảm **65,3%** (từ 150 xuống 52 ca), đồng thời Recall tăng mạnh từ **32,3% lên 98,1%** |
| KPI-03 | Chất lượng phát hiện trên OWASP Benchmark Java (1.931 tình huống) | F1 đạt từ 0,80 trở lên; điểm OWASP đạt từ +55% trở lên | **Đạt mục tiêu:** F1 đạt **0,840** (tái lập 0,841), điểm OWASP đạt **+60,2%** |
| KPI-04 | Độ ổn định khi gọi dịch vụ AI trong phiên chấm chuẩn | Không để xảy ra lỗi kết nối API làm sai lệch tập test | **Đạt:** 0 lỗi API trên cả hai tập kiểm chứng Python và Java |
| KPI-05 | Độ tin cậy phần mềm qua kiểm thử và kiểm tra tĩnh | Đạt tối thiểu 70 ca kiểm thử thành công và 0 lỗi phong cách mã Python | **Đạt:** 90 ca kiểm thử thành công (1 ca bỏ qua có điều kiện), độ phủ tổng thể đạt 79% (lõi phân tích đạt 89–100%), trình kiểm tra mã Python đạt 0 lỗi |
| KPI-06 | Khả năng vận hành trên dự án đa ngôn ngữ thực tế | Quét hoàn chỉnh dự án hỗn hợp nhiều ngôn ngữ và sinh bản vá hợp lệ | **Đạt:** Quét xong 287 tệp thuộc 5 ngôn ngữ của dự án VCNAPP trong 69,26 giây (lõi quét); 9/9 bản vá vượt qua cổng kiểm chứng |

### 1.6. Đối tượng và phạm vi nghiên cứu

Để bảo đảm chiều sâu kỹ thuật trong thời gian thực hiện đồ án, phạm vi hệ thống được xác định rạch ròi giữa các hạng mục thực hiện trọn vẹn và các hướng nằm ngoài giới hạn nghiên cứu hiện tại.

Về **phạm vi thực hiện**, hệ thống tập trung vào phân tích mã nguồn tĩnh cho 12 nhóm ngôn ngữ và tệp cấu hình hạ tầng phổ biến gồm Python, Java/Kotlin, TypeScript/React, JavaScript/Node.js, Go, PHP, C, C++, C#, Ruby, Rust và các cấu hình Dockerfile, Kubernetes YAML, Terraform kèm nhận diện khóa bí mật bị lộ. Trong đó, năng lực truy vết luồng dữ liệu chuyên sâu xuyên nhiều tệp được cài đặt cho Python và phân tích nội hàm theo tuyến web cho Java; 10 ngôn ngữ còn lại được phân tích cấu trúc AST trong phạm vi từng tệp qua hệ thống 447 luật Semgrep kết hợp tầng AI thẩm định ngữ cảnh. Về mặt sản phẩm ứng dụng, đề tài hoàn thiện trọn vẹn từ máy chủ API nền, cơ sở dữ liệu quan hệ 8 bảng, giao diện web 7 phân hệ vận hành, tác tử tự trị nạp 208 kỹ năng, cho tới luồng sinh bản vá và tạo nhánh Git riêng biệt.

Về **ngoài phạm vi thực hiện**, đề tài chưa tiến hành kiểm thử xâm nhập động trên ứng dụng đang chạy trực tiếp trong môi trường thực tế (thành phần đọc báo cáo kiểm thử động hiện chỉ dừng ở mức hỗ trợ đọc tệp kết quả từ bên ngoài). Hệ thống cũng không thực hiện huấn luyện lại trọng số mô hình ngôn ngữ lớn từ đầu mà khai thác khả năng suy luận của mô hình sẵn có thông qua thiết kế kiến trúc tác tử và ràng buộc chứng cứ. Cuối cùng, vì lý do an toàn phát triển phần mềm, mọi bản vá tự động sau khi vượt qua cổng kiểm chứng đều được đưa lên hàng đợi chờ con người bấm xác nhận mới tạo nhánh sửa lỗi, tuyệt đối không tự ý ghi đè thẳng vào nhánh mã nguồn chính.

### 1.7. Phương pháp thực hiện và kỷ luật đánh giá khoa học

Nhóm tổ chức phát triển theo từng vòng lặp ngắn hàng tuần, quản lý phiên bản tập trung trên GitHub với tổng cộng 154 lượt cập nhật được ghi nhận. Mọi thay đổi ở tầng xử lý cốt lõi đều phải vượt qua bộ kiểm thử đơn vị, kiểm thử tích hợp và trình kiểm tra quy tắc mã nguồn trước khi hợp nhất.

Đặc biệt, trong nghiên cứu ứng dụng AI vào phát hiện lỗ hổng, rủi ro lớn nhất khiến kết quả trở nên "ảo" là việc vô tình để thuật toán nhìn thấy nhãn đáp án hoặc tinh chỉnh quá khớp trên chính tập kiểm thử. Nhóm đặt ra kỷ luật chia cố định tập OWASP thành phần phát triển (343 tình huống) dùng để thử nghiệm ý tưởng và phần kiểm chứng mù (887 tình huống Python, 1.931 tình huống Java) chỉ chạy đánh giá sau khi đã khóa toàn bộ tham số. Toàn bộ quá trình chọn tuyến phân tích tuyệt đối không đọc bất kỳ trường dữ liệu gợi ý nào của bộ kiểm chuẩn.

### 1.8. Tổng hợp sản phẩm cam kết và trạng thái thực tế

Bảng 1.5 đối chiếu trung thực toàn bộ danh mục sản phẩm kỹ thuật mà đồ án đã hoàn thành so với các ngưỡng đánh giá của chuyên ngành Công nghệ phần mềm.

**Bảng 1.5. Đối chiếu các hạng mục sản phẩm hoàn thành và phần còn thiếu minh chứng**

| Tiêu chí đánh giá | Yêu cầu / Ngưỡng kỳ vọng | Trạng thái thực tế tại thời điểm nộp báo cáo |
|---|---|---|
| Đặc tả yêu cầu & Thiết kế | Đủ User Story có tiêu chí chấp nhận, tối thiểu 4 loại sơ đồ thiết kế và 5 yêu cầu phi chức năng định lượng | **Hoàn thành:** Đủ 13 nhóm yêu cầu chức năng, 8 User Story trọng tâm, 7 yêu cầu phi chức năng và 6 loại sơ đồ hệ thống |
| Hệ thống phần mềm lõi & Giao diện Web | Vận hành thông suốt từ tải mã nguồn, phân tích, thẩm định đến sinh bản vá | **Hoàn thành trên môi trường cục bộ và Docker:** Đã chụp minh họa 5 màn hình giao diện thực tế khi quét dự án mẫu và VCNAPP |
| Nhật ký sử dụng AI có kiểm soát | Ghi nhận quá trình dùng AI, lỗi AI mắc phải và cách khắc phục | **Hoàn thành:** Lưu đủ 106 lượt tương tác thô giai đoạn lõi và nhật ký phát triển giai đoạn hoàn thiện cùng bảng phân tích 7 lỗi AI thực tế |
| Chất lượng mã nguồn (Lint & Secret) | Không lỗi lint Backend, kiểm soát lỗi Frontend và không lộ khóa bí mật thật | **Cơ bản hoàn thành:** Backend Python đạt 0 lỗi; biên dịch Next.js/TypeScript đạt 0 lỗi; ESLint giao diện còn 4 lỗi hook và 34 cảnh báo nhỏ; 0 khóa thật lộ trong mã nguồn |
| Kiểm thử phần mềm tự động | Đạt tối thiểu 70 ca kiểm thử và độ phủ từ 80% trở lên | **Gần đạt ngưỡng phủ:** Đạt 90 ca thành công (1 ca bỏ qua có điều kiện), độ phủ đạt **79%** trên 5.575 lệnh (chưa đạt 80% do thêm nhiều nhánh giao diện và xử lý CI mới) |
| Đánh giá thực địa trên CVE thật | Kiểm chứng 40 Python CVEs và 20 Java CVEs | **Đạt một phần:** Đã hoàn thành đánh giá trên 16 Python CVEs; chưa kịp mở rộng sang tập 20 Java CVEs |
| Quy trình CI/CD và Vận hành trực tuyến | Có tệp cấu hình CI/CD, đóng gói Docker và ảnh chạy thực tế | **Đã cấu hình đầy đủ, thiếu minh chứng online:** Chưa bổ sung ảnh chụp tab GitHub Actions chạy xanh trên kho công khai và chưa thuê máy chủ trực tuyến |
| Thực nghiệm người dùng (UAT & SUS) | Tối thiểu 10 người dùng đánh giá, điểm SUS đạt từ 80 trở lên | **Chưa hoàn thành thu thập số liệu:** Đã thiết kế đầy đủ kịch bản đối chứng và phiếu khảo sát nhưng chưa tổ chức lấy mẫu thực tế |

### 1.9. Tổ chức thực hiện và phân công thành viên

Quá trình phát triển dự án kéo dài qua nhiều giai đoạn nâng cấp kiến trúc từ phiên bản thử nghiệm đầu tiên (tháng 02–10/2026) tới khi tái cấu trúc hoàn chỉnh thành thế hệ thứ ba vào tháng 11 và tháng 12/2026. Bảng 1.6 tóm tắt lộ trình theo từng mốc thời gian và Bảng 1.7 ghi nhận phân công cụ thể của các thành viên dựa trên lịch sử đóng góp thực tế.

**Bảng 1.6. Tiến trình thực hiện đồ án qua các giai đoạn chính**

| Giai đoạn | Nội dung triển khai trọng tâm | Kết quả chính thu được |
|---|---|---|
| 02/2026 – 10/2026 | Nghiên cứu các công trình nền tảng, thử nghiệm pipeline v1/v2 ban đầu và định hình bài toán | Kho mã nguồn thử nghiệm ban đầu (được đóng thẻ lưu trữ trước khi tái cấu trúc) |
| 11/2026 (Tuần 7–8) | Tái cấu trúc hoàn toàn sang lõi thế hệ 3; dựng đồ thị lời gọi Python liên tệp, bộ trích xuất bằng chứng, phát hiện và vá lỗi rò rỉ nhãn; mở rộng bộ phân tích AST Java và chấm tập kiểm chứng mù OWASP | Hệ thống lõi ổn định, hoàn tất báo cáo đánh giá trên 887 ca Python, 1.931 ca Java, phép thử biến đổi mã và 16 CVE Python |
| 01/12 – 07/12/2026 | Nâng cấp hỗ trợ 12 ngôn ngữ qua 447 luật Semgrep AST/Taint; xây dựng cơ sở dữ liệu quan hệ 8 bảng; hoàn thiện tính năng tự động sửa lỗi đi qua cổng kiểm chứng hai lớp và tạo nhánh Git; thiết kế lại toàn bộ giao diện Web doanh nghiệp cùng không gian tác tử tự trị 208 kỹ năng | Sản phẩm chạy hoàn chỉnh từ đầu đến cuối trên dự án đa ngôn ngữ VCNAPP, 90 ca kiểm thử vượt qua |
| 08/12 – 10/12/2026 | Rà soát toàn diện chất lượng mã nguồn (Ruff, biên dịch Next.js, độ phủ Pytest), vẽ lại hệ thống sơ đồ kiến trúc và biên soạn báo cáo Tiểu luận chuyên ngành 9 chương | Báo cáo hoàn chỉnh kèm bộ sơ đồ kỹ thuật và ảnh chụp màn hình thực tế |

**Bảng 1.7. Phân công vai trò và đóng góp của các thành viên**

| Thành viên | Vai trò và hạng mục đảm nhiệm chính |
|---|---|
| **Trần Hoàng Phúc Quân** (23110146) | Thiết kế kiến trúc lõi phân tích liên tệp Python, cơ chế lọc báo nhầm theo bằng chứng, bộ chống rò rỉ nhãn benchmark, mở rộng động cơ đa ngôn ngữ 12 hệ sinh thái, thiết kế cơ sở dữ liệu 8 bảng, cổng kiểm chứng bản vá hai lớp kết hợp tạo nhánh Git/PR và hoàn thiện toàn bộ tài liệu tổng kết |
| **Phạm Thị Vân Ánh** (23110076) | Thiết kế giao diện người dùng (UI/UX) nền tảng Web trên Next.js theo chuẩn doanh nghiệp (cả giao diện sáng và tối), kết nối API hiển thị danh sách lỗ hổng, luồng truyền dữ liệu trực quan, trợ lý hỏi đáp Copilot và tinh chỉnh công cụ tính điểm Semgrep |
| **Nguyễn Lê Đức Tuệ** *(hỗ trợ thử nghiệm)* | Hỗ trợ triển khai bộ kiểm định bằng chứng, viết các tập kịch bản chạy đối chứng benchmark ở giai đoạn đầu và góp ý tài liệu đặc tả |

### 1.10. Bố cục báo cáo

Báo cáo được trình bày thành 9 chương kèm danh mục tài liệu tham khảo và hệ thống phụ lục A–K. Sau **Chương 1** giới thiệu đề cương và phạm vi đề tài, **Chương 2** trình bày các cơ sở lý thuyết, công nghệ lựa chọn và những công trình khoa học đã tham khảo. **Chương 3** đi sâu vào quy trình nghiệp vụ, quy tắc kiểm soát và đặc tả yêu cầu chức năng, phi chức năng. **Chương 4** trình bày thiết kế hệ thống dưới bốn góc nhìn ngữ cảnh, thành phần, dữ liệu 8 bảng, tuần tự hoạt động và kiến trúc triển khai. **Chương 5** mô tả quá trình xây dựng ứng dụng thực tế, giao diện người dùng và bảng phân tích các lỗi AI thường gặp đã xử lý. **Chương 6** cung cấp đầy đủ số liệu kiểm thử phần mềm, phân tích tĩnh, chấm chuẩn OWASP và quét dự án thực tế VCNAPP. **Chương 7** trình bày quy trình CI/CD và đóng gói vận hành. **Chương 8** đối chiếu mục tiêu cam kết và trình bày kế hoạch thực nghiệm người dùng. Cuối cùng, **Chương 9** đúc kết đóng góp, những hạn chế còn tồn tại và hướng phát triển tiếp theo.

---

## CHƯƠNG 2. CƠ SỞ LÝ THUYẾT VÀ CÔNG NGHỆ

### 2.1. Các khái niệm và nền tảng kỹ thuật cốt lõi

Để hiểu rõ lý do hệ thống được xây dựng theo hướng kết hợp giữa phân tích chương trình truyền thống và AI, phần này giải thích ngắn gọn năm khái niệm kỹ thuật làm nên nền tảng của Aegis-SAST.

#### 2.1.1. Cây cú pháp trừu tượng (AST) và bộ phân tích Tree-sitter

Nếu một công cụ kiểm tra mã nguồn chỉ đọc tệp giống như văn bản thuần túy bằng biểu thức chính quy (Regex), nó rất dễ nhận nhầm một dòng ghi chú hoặc một chuỗi ký tự thông báo là lời gọi hàm nguy hiểm. Để khắc phục điều này, các công cụ hiện đại chuyển mã nguồn thành **Cây cú pháp trừu tượng (AST)** dựa trên văn phạm chính thức của từng ngôn ngữ lập trình. Hệ thống sử dụng **Tree-sitter** — một bộ phân tích cú pháp gia tăng rất nhanh và ổn định — để bóc tách chính xác ranh giới của từng hàm, danh sách tham số đầu vào, câu lệnh gọi hàm và mối quan hệ định nghĩa giữa các mô-đun. Nhờ có cây cú pháp chuẩn xác, hệ thống dựng được **Đồ thị lời gọi (Call Graph)** nối xuyên qua nhiều tệp mã nguồn mà không bị đánh lừa bởi chú thích hay tên biến trùng nhau.

#### 2.1.2. Phân tích luồng dữ liệu nhiễm (Taint Analysis)

Phần lớn các lỗ hổng bảo mật web phổ biến như tiêm nhiễm SQL (SQL Injection), thực thi lệnh hệ điều hành (Command Injection), vượt đường dẫn tệp (Path Traversal) hay tấn công giả mạo yêu cầu phía máy chủ (SSRF) đều có chung một bản chất: **dữ liệu do người dùng bên ngoài gửi vào chưa được kiểm tra hay làm sạch nhưng lại đi thẳng vào một hàm xử lý nhạy cảm**. Trong phân tích tĩnh, người ta mô hình hóa luồng đi này thành ba thành phần:
- **Nguồn dữ liệu (Source):** Điểm tiếp nhận đầu vào không đáng tin cậy, ví dụ tham số truy vấn web, nội dung biểu mẫu hay phần thân gói tin HTTP.
- **Chuỗi lan truyền (Propagation):** Quá trình dữ liệu bị gán sang biến mới, nối chuỗi hoặc truyền qua tham số của nhiều hàm liên tiếp.
- **Điểm thực thi nhạy cảm (Sink):** Nơi dữ liệu gây nguy hiểm nếu bị kiểm soát, ví dụ hàm chạy lệnh hệ điều hành, hàm truy vấn SQL trực tiếp hoặc hàm đọc tệp.

Ngoài ra còn có **Hàm làm sạch (Sanitizer)** — đoạn mã kiểm tra danh sách cho phép, ép kiểu số nguyên hoặc mã hóa ký tự đặc biệt để ngắt luồng nguy hiểm. Tại lớp phân tích cấu trúc ban đầu, Aegis-SAST chủ động chọn chiến lược **đề cử dư ứng viên (over-approximate)**: thà thu nhận rộng các đường dẫn nghi ngờ ở mức có khả năng xảy ra để không bỏ sót lỗ hổng thật, sau đó mới giao việc phân tích ngữ cảnh làm sạch phức tạp cho tầng AI phía sau.

#### 2.1.3. Thẩm định dựa trên bằng chứng và cơ chế phòng chống ảo giác

Một rào cản lớn khi đưa mô hình ngôn ngữ lớn vào kiểm toán mã nguồn là hiện tượng "ảo giác": mô hình có xu hướng trả lời trôi chảy và tự tin ngay cả khi đoán mò, hoặc tự bịa ra một hàm kiểm tra an toàn không hề tồn tại trong mã để kết luận là cảnh báo nhầm. Để triệt tiêu tình trạng này, hệ thống áp dụng nguyên tắc **Thẩm định bắt buộc có bằng chứng (Evidence-Grounded Triage)**:
1. Trước khi hỏi AI, hệ thống cắt lát xung quanh nguồn, điểm nối và điểm thực thi nhạy cảm thành một **Gói bằng chứng (Evidence Pack)**, đánh số dòng cố định cho từng đoạn.
2. Khi được hỏi đây là lỗi thật hay báo nhầm, AI bắt buộc phải chỉ ra được danh sách vị trí dòng mã cụ thể làm căn cứ.
3. Ngay sau khi nhận kết quả, một lớp kiểm tra chính sách tất định kiểm tra lại xem các vị trí AI nêu có thực sự nằm gọn bên trong gói bằng chứng ban đầu hay không. Nếu mô hình kết luận là "báo nhầm" nhưng lại không trích dẫn được vị trí hợp lệ, hệ thống tự động bác bỏ kết luận đó và giữ nguyên cảnh báo ở trạng thái chờ người duyệt theo nguyên tắc **fail-open** (ưu tiên an toàn, thà giữ lại cho con người xem còn hơn bỏ sót lỗi thật).

#### 2.1.4. Tự động sửa lỗi có cổng kiểm chứng hai lớp

Khi lập trình viên yêu cầu sửa lỗi, việc nhận thẳng một đoạn mã sinh ngẫu nhiên từ AI rất nguy hiểm vì dễ gây sai cú pháp, thiếu dấu ngoặc hoặc thậm chí giữ nguyên lỗi cũ theo một cách viết khác. Do đó, mọi bản vá được đề xuất phải xuất ra dưới dạng thay thế cục bộ rõ ràng theo từng khoảng dòng và bắt buộc đi qua **Cổng kiểm chứng hai lớp**: lớp thứ nhất kiểm tra tính hợp lệ của cú pháp chương trình sau khi ghép bản vá (như kiểm tra cây cú pháp Python hoặc cân bằng ngoặc cho các ngôn ngữ khác); lớp thứ hai kiểm tra lại xem mẫu gọi hàm nguy hiểm hoặc cấu hình yếu ban đầu đã thực sự biến mất hay chưa. Chỉ bản vá vượt qua cả hai lớp kiểm tra mới được phép đưa ra hàng đợi cho lập trình viên bấm duyệt tạo nhánh Git.

#### 2.1.5. Điều phối đa tác tử trên Đồ thị tri thức chia sẻ

Thay vì viết một kịch bản chạy tuần tự cứng nhắc từ đầu tới cuối, chế độ **Tác tử tự trị (Autonomous Agent)** vận hành xoay quanh một **Đồ thị tri thức chia sẻ**. Một tác tử lập kế hoạch đóng vai trò điều phối chung dựa trên ba mục tiêu kiểm chứng: lập bản đồ bề mặt tấn công, tối đa hóa độ phủ theo nhóm lỗi và thẩm định loại bỏ báo nhầm. Khi tác tử trinh sát phát hiện ra ngôn ngữ lập trình và các điểm tiếp nhận web của dự án, nó cập nhật vào đồ thị tri thức; trạng thái mới lập tức đánh thức tác tử lập kế hoạch phát lệnh cho tác tử dò quét, thẩm định hoặc kiểm tra phụ thuộc chạy tiếp theo. Nhờ kiến trúc này, quá trình phân tích thích ứng linh hoạt với cấu trúc thực tế của từng kho mã nguồn.

### 2.2. Công nghệ sử dụng và lý do lựa chọn

Bảng 2.1 trình bày các lựa chọn công nghệ chính của hệ thống kèm lý do thực tiễn và các phương án đã được đặt lên bàn cân so sánh.

**Bảng 2.1. Tổng hợp lựa chọn công nghệ cho hệ thống Aegis-SAST**

| Lớp / Phân hệ | Công nghệ lựa chọn | Lý do lựa chọn phù hợp với đề tài | Phương án thay thế đã cân nhắc |
|---|---|---|---|
| Phân tích tĩnh & AST | Semgrep kết hợp Tree-sitter | Semgrep nhẹ, hỗ trợ chế độ taint đa ngôn ngữ sẵn với hàng trăm luật cộng đồng; Tree-sitter phân tích cú pháp nhanh và dễ tùy biến cho luồng liên tệp Python | CodeQL (mạnh nhưng nặng nề, đòi hỏi biên dịch toàn dự án Java/C++ khá tốn thời gian) |
| Máy chủ Backend & API | Python, FastAPI và Uvicorn | Liên thông tự nhiên với các thư viện phân tích dữ liệu và lõi AI bằng Python, hỗ trợ luồng sự kiện thời gian thực (SSE) về trình duyệt và kiểm tra chặt cấu trúc dữ liệu trao đổi | Flask (thiếu cơ chế bất đồng bộ tự nhiên) hoặc Django (quá nặng cho dịch vụ API chuyên biệt) |
| Giao diện Web quản trị | Next.js (TypeScript), Tailwind CSS và thư viện biểu đồ Recharts | Giao diện phản hồi nhanh, hỗ trợ kiểm tra lỗi kiểu dữ liệu ngay lúc biên dịch (`tsc`), dễ xây dựng bố cục bảng dữ liệu nhiều cột và trình xem mã nguồn | React đơn thuần hoặc các khung giao diện cũ thiếu hỗ trợ kiểm tra kiểu chặt |
| Lưu trữ dữ liệu & Hàng đợi | SQLAlchemy (SQLite mặc định / PostgreSQL) kết hợp Redis | Dùng SQLite giúp lập trình viên chạy thử ngay tại máy cá nhân mà không cần cài đặt phức tạp, đồng thời dễ dàng chuyển sang PostgreSQL và Redis khi triển khai qua Docker | Chỉ lưu các tệp JSON rời rạc (gây khó khăn khi truy vấn lịch sử nhiều lượt quét và quản lý bản vá) |
| Kết nối Mô hình ngôn ngữ | Chuẩn giao tiếp OpenAI-Compatible (thực nghiệm trên mô hình Qwen 3) | Không bị phụ thuộc vào một nhà cung cấp đám mây duy nhất; cho phép chạy cả mô hình nội bộ trong mạng riêng doanh nghiệp lẫn API thương mại | Viết cứng vào thư viện riêng của một hãng duy nhất gây khó thay đổi về sau |
| Quy trình tự động & Đóng gói | GitHub Actions, Ruff, ESLint và Docker Compose | Đảm bảo mọi thay đổi mã đều được kiểm tra phong cách mã và kiểm thử tự động trước khi hợp nhất, đồng thời đóng gói trọn bộ hệ thống chỉ bằng một lệnh | Cấu hình cài đặt thủ công nhiều bước dễ phát sinh lỗi khác biệt môi trường |

### 2.3. Tổng hợp các công trình nghiên cứu khoa học đã vận dụng

Giải pháp của đề tài không được xây dựng một cách cảm tính mà kế thừa có chọn lọc từ các công trình nghiên cứu uy tín gần đây về kết hợp SAST và LLM (Bảng 2.2).

**Bảng 2.2. Các công trình khoa học và tiêu chuẩn nền tảng đã vận dụng**

| Công trình / Tiêu chuẩn | Tư tưởng cốt lõi đã tiếp thu | Cách vận dụng vào Aegis-SAST |
|---|---|---|
| **IRIS** (*ICLR 2025*, Li và cộng sự) | Dùng phân tích tĩnh truyền thống làm khung xương vững chắc, chỉ huy động LLM để suy luận ngữ nghĩa tại các hàm tiện ích đóng vai trò nguồn, đích hoặc hàm làm sạch | Tạo thành cơ chế trích xuất kỹ năng đặc thù theo từng dự án và phân loại cảnh báo dựa trên ngữ nghĩa thay vì đoán mò |
| **LLMDFA** (*NeurIPS 2024*, Wang và cộng sự) | Chia nhỏ bài toán theo dõi luồng dữ liệu phức tạp thành từng bước cụ thể có thể kiểm chứng thay vì ném nguyên dự án khổng lồ vào cửa sổ ngữ cảnh của mô hình | Cơ chế dựng đồ thị lời gọi Python liên tệp rồi cắt lát từng mảnh bằng chứng nhỏ gọn gắn số dòng rõ ràng |
| **Vulnerability Detection with Code LMs: How Far Are We?** (*ICSE 2025*, Ding và cộng sự) | Chỉ ra sự sụt giảm mạnh của các mô hình AI khi bước từ tập benchmark tổng hợp sang lỗ hổng CVE ngoài đời thực, đồng thời đề xuất phép thử biến đổi mã giữ nguyên ngữ nghĩa | Nhóm thiết kế phép thử biến đổi mã 3 cấp độ L0/L1/L2 và tách riêng bộ thực nghiệm trên 16 CVE Python thực tế |
| **Multiagent Debate** (Du và cộng sự) & **Vul-RAG** (Du và cộng sự) | Tổ chức hội đồng tranh luận nhiều vai cho các ca mập mờ và bổ sung tri thức CWE/mẫu lỗi vào ngữ cảnh trước khi kết luận | Cung cấp tùy chọn chiến lược thẩm định sâu cho các ca khó và kho 208 kỹ năng bảo mật Markdown |
| **ReAct** (*ICLR 2023*, Yao và cộng sự) | Chu trình Suy luận – Hành động giúp tác tử tự chọn công cụ, đọc kết quả quan sát rồi quyết định bước tiếp theo | Làm nền tảng cho vòng lặp điều phối giữa Tác tử lập kế hoạch, các Tác tử thực thi và Đồ thị tri thức chia sẻ |
| **OWASP Benchmark & OASIS SARIF 2.1.0** | Bộ thước đo tiêu chuẩn công nghiệp cho tỷ lệ phát hiện đúng, tỷ lệ báo nhầm và định dạng trao đổi báo cáo bảo mật | Dùng để chấm điểm định lượng khách quan cả Python và Java, đồng thời xuất kết quả tương thích GitHub Security |

---

## CHƯƠNG 3. PHÂN TÍCH NGHIỆP VỤ VÀ ĐẶC TẢ YÊU CẦU

### 3.1. Mô hình quy trình nghiệp vụ

Quy trình nghiệp vụ mục tiêu của hệ thống được thiết kế thành một vòng đời khép kín gồm 8 bước liên hoàn, giải quyết trọn vẹn bài toán từ lúc lập trình viên đưa mã nguồn vào kiểm tra cho tới khi bản vá an toàn sẵn sàng hợp nhất vào kho mã (Hình 3.1).

1. **Tiếp nhận và lập hồ sơ dự án:** Người dùng tải lên gói mã nguồn nén (`.zip`), chỉ định đường dẫn cục bộ hoặc kết nối sự kiện từ kho GitHub/GitLab. Hệ thống kiểm tra an toàn đường dẫn giải nén (ngăn chặn lỗ hổng ghi đè tệp ngoài thư mục cho phép) rồi tự động nhận diện phân bố ngôn ngữ lập trình hiện có.
2. **Trinh sát bề mặt tấn công và nạp kỹ năng:** Bộ phân tích cây cú pháp trừu tượng xác định các điểm tiếp nhận dữ liệu từ mạng (web routes/endpoints), các hàm thực thi nhạy cảm và lọc chọn nhóm kỹ năng bảo mật phù hợp từ thư viện 208 kỹ năng.
3. **Phát hiện lai (Hybrid Detection):** Hệ thống kích hoạt song song hai nguồn phát hiện gồm bộ quy tắc AST đa ngôn ngữ của Semgrep và bộ truy vết đồ thị lời gọi liên tệp, đồng thời loại bỏ các tệp kiểm thử giả lập để tránh nhiễu.
4. **Đóng gói bằng chứng:** Mọi ứng viên lỗ hổng được chuẩn hóa về một cấu trúc thống nhất, trích xuất các đoạn mã nguồn xung quanh nguồn, bước truyền dẫn trung gian và điểm thực thi kèm số dòng cố định.
5. **Thẩm định bằng AI có ràng buộc:** Mô hình ngôn ngữ lớn đánh giá từng gói bằng chứng để phân biệt lỗi thật và báo nhầm. Kết quả đi qua bộ kiểm soát chính sách để hạ bậc mọi phán quyết thiếu trích dẫn hợp lệ.
6. **Gợi ý sửa lỗi qua cổng kiểm chứng:** Với các lỗ hổng cần xử lý, hệ thống cho phép sinh bản vá tự động và chạy kiểm chứng hai lớp nhằm bảo đảm bản vá sạch cú pháp và triệt tiêu được nguyên nhân gốc.
7. **Phê duyệt và đồng bộ Git:** Kỹ sư bảo mật hoặc lập trình viên xem xét bản đối chiếu thay đổi mã trực tiếp trên giao diện web; khi nhấn phê duyệt, hệ thống tạo nhánh Git mới độc lập để lưu commit hoặc gửi Pull Request.
8. **Lưu trữ lịch sử và báo cáo:** Toàn bộ lượt quét, trạng thái phân loại, bản vá và nhật ký kiểm toán được lưu vào cơ sở dữ liệu phục vụ theo dõi xu hướng an ninh dài hạn và xuất tệp SARIF/JSON/Markdown.

![Hình 3.1. Quy trình nghiệp vụ phân tích, lọc báo nhầm và vá lỗi khép kín](diagrams/hinh-3-1-quy-trinh-nghiep-vu.png)

### 3.2. Các quy tắc nghiệp vụ cốt lõi

Để bảo đảm tính tin cậy của một hệ thống bảo mật ứng dụng trí tuệ nhân tạo, toàn bộ quy trình vận hành phải tuân thủ sáu quy tắc nghiệp vụ nghiêm ngặt trong Bảng 3.1.

**Bảng 3.1. Danh mục các quy tắc nghiệp vụ trọng yếu**

| Mã quy tắc | Tên quy tắc | Nội dung giải thích và lý do áp dụng |
|---|---|---|
| **BR-01** | Bác bỏ cảnh báo phải có bằng chứng | AI chỉ được phép kết luận một cảnh báo là "báo nhầm" nếu trích dẫn chính xác ít nhất một đoạn mã có thật nằm trong gói bằng chứng cung cấp sẵn. Nếu trích dẫn sai hoặc bỏ trống, hệ thống tự động giữ lại cảnh báo cho con người kiểm tra. |
| **BR-02** | Ưu tiên an toàn khi gặp sự cố (Fail-Open) | Khi dịch vụ LLM bị quá tải, mất kết nối mạng hoặc sinh văn bản bị cắt ngang giữa chừng, lượt quét không được phép dừng đột ngột hay làm mất danh sách ứng viên mà phải bảo toàn toàn bộ kết quả tĩnh đã dò được. |
| **BR-03** | Bảo vệ cảnh báo mức Cao và Nghiêm trọng | Trong chế độ vận hành sản phẩm thực tế, các lỗi mức Cao và Nghiêm trọng không được tự động ẩn khỏi danh sách xử lý nếu căn cứ AI đưa ra còn mơ hồ hoặc ở trạng thái chưa chắc chắn. |
| **BR-04** | Cấm rò rỉ nhãn trong quá trình đánh giá | Khi chạy thực nghiệm chấm điểm trên tập OWASP Benchmark, toàn bộ bước chọn đường đi phân tích và nạp tri thức tuyệt đối không được tiếp cận cột nhãn đáp án đúng/sai; đáp án chỉ dùng một lần ở bước thống kê cuối cùng. |
| **BR-05** | Bản vá bắt buộc phải qua Cổng kiểm chứng | Mọi đề xuất sửa lỗi của AI phải vượt qua bước kiểm tra cú pháp và rà soát lại mẫu lỗ hổng trên đoạn mã sau sửa thì mới cho phép người dùng thực hiện thao tác tạo nhánh Git. |
| **BR-06** | Cô lập nhánh sửa lỗi an toàn | Hệ thống chỉ tạo các nhánh sửa lỗi tách biệt dành riêng cho việc vá lỗ hổng, tuyệt đối không cho phép công cụ tự động ghi đè trực tiếp lên nhánh phát triển chính của dự án. |

### 3.3. Đặc tả yêu cầu chức năng

Hệ thống được đặc tả thành 13 nhóm yêu cầu chức năng liên kết chặt chẽ từ khâu nhập liệu đầu vào tới khi hoàn thiện quy trình DevSecOps:
1. **Phát hiện lỗ hổng đa tầng qua bộ luật AST (FR1):** Hỗ trợ dò tìm nhanh điểm yếu theo tập luật ngữ nghĩa Semgrep kết hợp cơ chế phân tích luồng trong phạm vi tệp.
2. **Truy vết luồng dữ liệu liên tệp Python và theo tuyến Java (FR2):** Phân tích cấu trúc cây cú pháp Tree-sitter để nối các hàm truyền dữ liệu xuyên nhiều tệp Python và truy vết trong phương thức xử lý tuyến web Java.
3. **Tách biệt hoàn toàn dữ liệu kiểm chuẩn (FR3):** Đảm bảo cơ chế đề cử tuyến phân tích hoạt động khách quan, hoàn toàn bất biến khi thay đổi nhãn đáp án bên ngoài.
4. **Trích xuất và đóng khung bằng chứng mã nguồn (FR4):** Thu thập đoạn mã xung quanh nguồn, bước truyền dẫn và điểm thực thi kèm số dòng thực tế, đồng thời chặn truy cập ra ngoài thư mục dự án.
5. **Thẩm định phân loại dựa trên bằng chứng và kiểm soát chính sách (FR5):** Phân tách rõ ba nhóm kết luận (lỗi thật, báo nhầm, cần người duyệt) với kiểm tra đối chiếu vị trí mã nguồn nghiêm ngặt.
6. **Xử lý an toàn đầu ra bị cắt cụt từ mô hình suy luận (FR6):** Cô lập phần suy nghĩ nội tâm của các mô hình tư duy sâu (như dòng Qwen 3) khỏi phần trả lời cấu trúc JSON để tránh đọc nhầm kết luận.
7. **Quản lý và tổng hợp kỹ năng bảo mật theo dự án (FR7):** Nạp 208 kỹ năng phân nhóm theo hệ sinh thái và tự kiểm chứng tên các hàm tiện ích dự án có thật trước khi đưa vào ngữ cảnh phân tích.
8. **Điều phối cộng tác đa tác tử tự trị (FR8):** Cho phép người dùng giao mục tiêu kiểm tra bằng ngôn ngữ tự nhiên; hệ thống tự động lập kế hoạch, gọi công cụ trinh sát, dò tìm, thẩm định và cập nhật trực tiếp lên giao diện theo thời gian thực.
9. **Đề xuất bản vá AI và Cổng kiểm chứng hai lớp (FR9):** Sinh bản đối chiếu sửa lỗi tối thiểu, kiểm tra tính đúng đắn cú pháp và loại bỏ mẫu nguy hiểm trước khi cho phép tải tệp vá hoặc tạo nhánh Git.
10. **Hỗ trợ quét đa ngôn ngữ và khử nhiễu kiểm thử (FR10):** Tự động nhận diện 12 nhóm ngôn ngữ và cấu hình hạ tầng khi nhận dự án hỗn hợp, đồng thời bỏ qua các tệp kiểm thử đơn vị để tránh cảnh báo giả.
11. **Giao diện quản trị Web và Trợ lý hỏi đáp theo ngữ cảnh (FR11):** Cung cấp bảng điều khiển tổng quan, màn hình lọc và xem chi tiết luồng tấn công, trình duyệt mã nguồn gắn đánh dấu lỗ hổng và hộp thoại hỏi đáp có gắn thẻ liên kết trực tiếp tới từng lỗi.
12. **Tích hợp CI/CD và tự động hóa Pull Request (FR12):** Quản lý kết nối kho GitHub/GitLab, cấu hình quét tự động khi có Pull Request, kiểm thử kết nối Webhook có chữ ký bảo mật và sinh sẵn cấu hình quy trình tự động.
13. **Lưu trữ bền vững và xuất báo cáo đa định dạng (FR13):** Lưu lịch sử dự án, phiên quét, quyết định thẩm định và bản vá vào cơ sở dữ liệu quan hệ; hỗ trợ xuất báo cáo chuẩn công nghiệp SARIF 2.1.0, JSON và Markdown.

Để làm rõ tiêu chí kiểm nghiệm cụ thể dưới góc nhìn người sử dụng, Bảng 3.2 mô tả 8 kịch bản điển hình (User Story) kèm điều kiện nghiệm thu rõ ràng.

**Bảng 3.2. Các User Story tiêu biểu và tiêu chí chấp nhận**

| Mã | Kịch bản người dùng (User Story) | Tiêu chí chấp nhận (Given – When – Then) |
|---|---|---|
| **US-01** | Là lập trình viên, tôi muốn tải lên một gói mã nguồn nén hỗn hợp nhiều ngôn ngữ để quét mà không cần thiết lập thủ công | **Khi** tải tệp nén chứa đồng thời Python, TypeScript, Go và Dockerfile ở chế độ nhận diện tự động, **hệ thống phải** giải nén an toàn, nhận biết đúng các ngôn ngữ, bỏ qua thư mục kiểm thử và trả về kết quả đa định dạng. |
| **US-02** | Là chuyên viên bảo mật, tôi muốn nhìn thấy đầy đủ đường đi của dữ liệu bị nhiễm qua nhiều tệp Python | **Khi** quét dự án có dữ liệu truyền từ điểm nhận yêu cầu web ở tệp này sang hàm thực thi lệnh ở tệp khác, **hệ thống phải** dựng đồ thị lời gọi và hiển thị từng bước lan truyền theo thứ tự kèm vị trí dòng. |
| **US-03** | Là chuyên viên bảo mật, tôi muốn ngăn AI tự ý kết luận báo nhầm nếu không chỉ ra được chứng cứ xác thực | **Khi** mô hình trả về kết luận báo nhầm nhưng vị trí trích dẫn nằm ngoài vùng bằng chứng hoặc để trống, **hệ thống phải** tự động chuyển trạng thái sang cần người duyệt và giữ nguyên lỗi trong báo cáo. |
| **US-04** | Là kỹ sư nghiên cứu, tôi muốn hệ thống tận dụng thông tin hàm tiện ích nội bộ của dự án nhưng không được tin vào tên hàm do AI bịa ra | **Khi** bộ tổng hợp kỹ năng phân tích vai trò các hàm dùng chung, **chương trình phải** đối chiếu tên hàm đó với cây cú pháp thực tế của dự án trước khi đưa vào gói bằng chứng. |
| **US-05** | Là lập trình viên, tôi muốn sinh bản vá hàng loạt cho các lỗ hổng quan trọng và phê duyệt ghi nhận thẳng vào Git | **Khi** yêu cầu tạo bản vá cho các lỗi đã xác nhận, hệ thống cho chạy qua Cổng kiểm chứng hai lớp đạt trạng thái hợp lệ; **khi** nhấn phê duyệt, hệ thống tạo nhánh sửa lỗi tách biệt và ghi nhận commit thành công. |
| **US-06** | Là kỹ sư DevSecOps, tôi muốn kết nối kho mã nguồn trên màn hình CI/CD và thiết lập chính sách tự động quét | **Khi** lưu cấu hình kho mã và bấm kiểm tra Webhook (hoặc nhận sự kiện từ GitHub có chữ ký HMAC hợp lệ), **hệ thống phải** xác thực chữ ký an toàn, từ chối yêu cầu sai mật khẩu bằng mã lỗi 401 và lưu nhật ký kiểm toán. |
| **US-07** | Là người dùng, tôi muốn giao nhiệm vụ bằng ngôn ngữ tự nhiên cho Tác tử bảo mật tự trị | **Khi** gửi yêu cầu săn lỗi hoặc vá lỗi trên giao diện tác tử, **hệ thống phải** hiển thị từng bước suy luận, công cụ gọi, kỹ năng được nạp và cập nhật tiến độ đồ thị tri thức ngay lập tức lên màn hình. |
| **US-08** | Là người đánh giá thuật toán, tôi muốn bảo đảm quá trình chấm OWASP Benchmark hoàn toàn khách quan | **Khi** chạy đánh giá trên tập kiểm chứng đã khóa, **kết quả** lựa chọn tuyến và dò tìm ứng viên phải hoàn toàn không thay đổi kể cả khi xóa hoặc xáo trộn cột nhãn đáp án. |

### 3.4. Đặc tả yêu cầu phi chức năng

Dựa theo bộ chuẩn chất lượng phần mềm ISO/IEC 25010, Bảng 3.3 xác định 7 yêu cầu phi chức năng định lượng mà hệ thống cần đáp ứng và cách kiểm chứng thực tế.

**Bảng 3.3. Yêu cầu phi chức năng định lượng của hệ thống**

| Mã | Nhóm đặc tính | Chỉ tiêu yêu cầu và phương thức kiểm chứng |
|---|---|---|
| **NFR-01** | An toàn bảo mật thao tác tệp | Ngăn chặn tuyệt đối việc đọc hoặc ghi tệp vượt ra ngoài thư mục dự án (chống tấn công vượt đường dẫn và giải nén độc hại) ở cả khâu tải tệp nén, trích xuất bằng chứng và xem mã nguồn; được xác minh bằng các ca kiểm thử an toàn chuyên biệt. |
| **NFR-02** | Bảo mật thông tin nhạy cảm | Khóa truy cập dịch vụ LLM và mã xác thực GitHub chỉ nạp từ tệp cấu hình môi trường phía máy chủ; mọi phản hồi báo lỗi hoặc điểm cuối kiểm tra trạng thái đều phải tự động che giấu khóa bí mật. |
| **NFR-03** | Tính đúng đắn khoa học | Loại bỏ hoàn toàn hiện tượng rò rỉ nhãn đáp án khi đánh giá benchmark; độ sai lệch kết quả F1 giữa hai lần chạy tái lập phải nằm trong giới hạn dưới 0,01. |
| **NFR-04** | Độ tin cậy và khả năng chịu lỗi | Việc dịch vụ AI bị gián đoạn, trả về văn bản thiếu cấu trúc hoặc quá thời gian chờ không được phép làm sập lượt quét và tuyệt đối không lưu dữ liệu lỗi vào bộ nhớ đệm. |
| **NFR-05** | Hiệu năng xử lý thực tế | Một dự án đa ngôn ngữ quy mô vừa (khoảng 280–300 tệp mã nguồn hoạt động, dung lượng nén trên 70 MB) kết hợp thẩm định AI đa luồng phải hoàn tất trong vòng dưới 90 giây. |
| **NFR-06** | Độ chính xác thuật toán | Tập kiểm chứng OWASP Python đạt F1 tối thiểu 0,90; tập Java đạt tối thiểu 0,80; tỷ lệ cảnh báo sai giảm tối thiểu một nửa so với công cụ nền Semgrep. |
| **NFR-07** | Khả năng triển khai và tương thích | Vận hành ổn định trên cả Windows, môi trường CI Linux và Docker Compose; giao diện web hiển thị rõ nét ở độ phân giải màn hình làm việc phổ biến `1440×900` ở cả hai chế độ nền sáng và tối. |

### 3.5. Từ điển dữ liệu khái quát

Hệ thống quản lý hai tầng dữ liệu rõ ràng: tầng trao đổi trung gian trong quá trình phân tích (Intermediate Representation) nhằm thống nhất định dạng giữa các bộ dò khác nhau với mô hình AI, và tầng lưu trữ bền vững trong cơ sở dữ liệu quan hệ phục vụ vận hành doanh nghiệp. Bảng 3.4 mô tả các khái niệm thực thể dữ liệu cốt lõi nhất.

**Bảng 3.4. Từ điển dữ liệu khái quát các thực thể chính**

| Thực thể | Nhóm thông tin lưu trữ chính | Vai trò và ràng buộc nghiệp vụ |
|---|---|---|
| **Ứng viên lỗ hổng chuẩn hóa** | Mã định danh băm duy nhất, mã loại yếu điểm CWE, mức độ nghiêm trọng (Thấp, Trung bình, Cao, Nghiêm trọng), nguồn phát hiện (bộ luật tĩnh, săn lỗi, phụ thuộc hay truy vết), vị trí tệp và khoảng dòng | Chuẩn hóa đầu ra từ 12 ngôn ngữ và các bộ dò khác nhau về một khuôn mẫu thống nhất trước khi gửi đi thẩm định. |
| **Gói bằng chứng** | Mã liên kết lỗ hổng và danh sách các mảnh trích đoạn mã nguồn đi kèm chữ ký vị trí (tên tệp cùng khoảng dòng bắt đầu–kết thúc) | Đóng khung ngữ cảnh tối thiểu cung cấp cho AI, đồng thời làm tập hợp chuẩn để kiểm tra ngược mọi trích dẫn đầu ra. |
| **Phán quyết thẩm định** | Nhãn kết luận (lỗi thật, báo nhầm, cần duyệt), danh sách vị trí trích dẫn thực tế, lý giải nguyên nhân và nhật ký áp dụng chính sách kiểm soát | Bảo đảm tính minh bạch giải trình; mọi hành động hạ bậc từ báo nhầm sang cần duyệt đều được ghi vết rõ ràng. |
| **Bản vá sửa lỗi** | Mã bản vá, liên kết phiên quét và lỗ hổng, nội dung thay đổi dạng hợp nhất (diff), trạng thái kiểm chứng qua cổng (chờ, đạt, lỗi), tên nhánh Git, mã commit và liên kết Pull Request | Theo dõi trọn vòng đời từ lúc AI sinh đoạn mã sửa, chạy kiểm tra tự động hai lớp cho tới khi được con người gộp mã. |

---

## CHƯƠNG 4. THIẾT KẾ HỆ THỐNG

Chương này trình bày kiến trúc tổng thể và thiết kế chi tiết của nền tảng Aegis-SAST dưới năm góc nhìn chuẩn kỹ nghệ phần mềm: sơ đồ ngữ cảnh tương tác ngoài, kiến trúc thành phần phân lớp, mô hình dữ liệu quan hệ 8 bảng, sơ đồ tuần tự luồng cộng tác đa tác tử và kiến trúc triển khai thực tế.

### 4.1. Sơ đồ ngữ cảnh và ranh giới hệ thống

Như minh họa tại Hình 4.1, Aegis-SAST được đặt ở vị trí trung tâm kết nối giữa con người, hệ thống quản lý mã nguồn và cụm trí tuệ nhân tạo. Ở phía người dùng, hệ thống phục vụ hai nhóm tác nhân chính là lập trình viên (tương tác qua giao diện web để tải tệp nén, xem lỗi và duyệt bản vá) và chuyên viên an toàn thông tin hoặc quản trị DevSecOps (cấu hình chính sách CI/CD, đánh giá báo cáo kiểm toán và xuất chuẩn SARIF).

Ở phía kết nối bên ngoài, hệ thống trao đổi hai chiều với ba khối hạ tầng độc lập. Thứ nhất là hệ thống quản lý kho mã nguồn (GitHub/GitLab), gửi thông báo sự kiện mỗi khi có Pull Request mới thông qua Webhook và tiếp nhận lại các nhánh sửa lỗi hoặc yêu cầu gộp mã do người dùng phê duyệt. Thứ hai là dịch vụ suy luận mô hình ngôn ngữ lớn tương thích chuẩn OpenAI (có thể đặt tại máy chủ GPU nội bộ của tổ chức hoặc qua API bảo mật), chỉ tiếp nhận các gói bằng chứng đã cắt gọn chứ không bao giờ được quyền truy cập trực tiếp toàn bộ ổ đĩa mã nguồn. Thứ ba là kho lưu trữ bộ luật phân tích Semgrep và thư viện kỹ năng bảo mật cục bộ. Toàn bộ việc đọc tệp, phân tích cây cú pháp, kiểm tra ràng buộc trích dẫn và kiểm chứng bản vá đều nằm chặt trong vùng kiểm soát của máy chủ Aegis-SAST.

![Hình 4.1. Sơ đồ ngữ cảnh hệ thống Aegis-SAST](diagrams/hinh-4-1-so-do-ngu-canh.png)

### 4.2. Kiến trúc thành phần và tổ chức mô-đun

Để thuận tiện cho việc bảo trì và mở rộng thêm ngôn ngữ hoặc tác tử mới về sau, hệ thống được chia thành kiến trúc phân tầng rõ ràng giữa giao diện trình diễn, lớp điều phối dịch vụ API, lớp lõi phân tích lai đa tác tử và lớp lưu trữ bền vững (Hình 4.2).

- **Phân hệ Giao diện quản trị Web:** Xây dựng trên nền Next.js, tách biệt hoàn toàn với lõi xử lý Python và giao tiếp qua giao thức HTTP kết hợp kênh truyền sự kiện trực tiếp một chiều (Server-Sent Events) để cập nhật từng bước suy luận của tác tử lên màn hình mà không cần tải lại trang.
- **Phân hệ Điều phối dịch vụ API:** Đóng vai trò cổng tiếp nhận trung tâm trên nền FastAPI. Phân hệ này đảm nhiệm việc kiểm tra an toàn khi người dùng tải lên tệp `.zip`, khởi chạy các phiên quét bất đồng bộ ở chế độ nền, quản lý phiên trò chuyện của trợ lý Copilot và thực thi kiểm tra chữ ký bảo mật Webhook.
- **Phân hệ Trinh sát và Truy vết bề mặt tấn công:** Kết hợp bộ phân tích Tree-sitter để nhận diện phân bố ngôn ngữ trong dự án, đánh dấu các điểm nhận yêu cầu mạng (route/controller) của ứng dụng Python và Java, đồng thời xây dựng đồ thị lời gọi hàm xuyên qua nhiều tệp để tìm ra các đường đi nghi ngờ từ nguồn tới điểm nhạy cảm.
- **Phân hệ Phát hiện đa ngôn ngữ và Tổng hợp ứng viên:** Điều phối chạy bộ 447 luật Semgrep AST/Taint theo đúng hồ sơ ngôn ngữ thực tế vừa phát hiện được, kết hợp bộ lọc đường dẫn để gạt bỏ nhiễu từ mã nguồn kiểm thử đơn vị và quy chuẩn mọi kết quả về một danh sách ứng viên thống nhất.
- **Phân hệ Đóng gói bằng chứng và Thư viện kỹ năng:** Đọc xung quanh vị trí từng ứng viên để cắt lấy đoạn mã nguồn liên quan có đánh số dòng cố định, đồng thời nạp nhóm kỹ năng bảo mật tương ứng từ kho 208 kỹ năng để làm giàu ngữ cảnh trước khi đưa đi phân loại.
- **Phân hệ Thẩm định, Săn lỗi và Sửa lỗi AI:** Gồm Động cơ thẩm định có kiểm soát chính sách trích dẫn, Bộ điều phối Tác tử tự trị xoay quanh Đồ thị tri thức chia sẻ, và Bộ sinh bản vá đi kèm Cổng kiểm chứng hai lớp cùng cơ chế thao tác nhánh Git an toàn.
- **Phân hệ Lưu trữ và Xuất báo cáo:** Kết nối hệ quản trị cơ sở dữ liệu quan hệ (SQLite hoặc PostgreSQL) thông qua lớp ánh xạ đối tượng SQLAlchemy và chuyển đổi kết quả sang chuẩn trao đổi SARIF 2.1.0, JSON hoặc Markdown.

![Hình 4.2. Sơ đồ kiến trúc và các thành phần chức năng của hệ thống](diagrams/hinh-4-2-so-do-thanh-phan.png)

### 4.3. Thiết kế cơ sở dữ liệu và Sơ đồ thực thể kết hợp (ERD)

Khác với những công cụ thử nghiệm nhỏ chỉ ghi kết quả tạm vào một tệp JSON rời rạc, Aegis-SAST sử dụng mô hình cơ sở dữ liệu quan hệ gồm **8 bảng dữ liệu liên kết chặt chẽ** (Hình 4.3) nhằm phục vụ trọn vẹn nhu cầu theo dõi lịch sử, cộng tác nhóm và kiểm toán bảo mật lâu dài:

1. **Bảng Quản lý dự án (`projects`):** Lưu tên dự án, loại nguồn (tải nén hay kho Git), đường dẫn gốc, danh sách ngôn ngữ thống kê được dưới dạng JSON, điểm đánh giá an ninh tổng hợp và thời gian quét gần nhất.
2. **Bảng Phiên quét (`scans`):** Gắn kết 1-nhiều với bảng dự án. Mỗi bản ghi lưu thông tin một lần quét gồm tác nhân kích hoạt (thủ công hay từ Webhook PR), nhánh Git đang quét, mã định danh commit, trạng thái bật/tắt AI, trạng thái thực thi hiện tại, tiến trình trực tiếp và toàn bộ gói kết quả chi tiết kèm bằng chứng.
3. **Bảng Bản vá sửa lỗi (`remediation_patches`):** Gắn kết 1-nhiều với phiên quét và tham chiếu tới từng lỗ hổng cụ thể. Bảng lưu đường dẫn tệp bị ảnh hưởng, mã CWE, nguồn sinh (từ LLM hay mẫu tất định), nội dung thay đổi dạng unified diff, kết quả vượt qua Cổng kiểm chứng hai lớp, tên nhánh sửa lỗi riêng, mã commit và đường dẫn Pull Request đã tạo.
4. **Bảng Tích hợp CI/CD (`ci_integrations`):** Lưu cấu hình liên kết kho mã cho từng dự án, bao gồm nhà cung cấp (GitHub hoặc GitLab), tên đầy đủ của kho lưu trữ, ngưỡng mức độ nghiêm trọng tối thiểu kích hoạt tự động sửa lỗi và thông số kiểm tra kết nối Webhook.
5. **Bảng Quyết định phân loại của chuyên viên (`review_dispositions`):** Dùng mã dấu vân tay duy nhất của từng lỗ hổng làm khóa chính để ghi nhớ nhận định của con người (xác nhận lỗi thật, đánh dấu báo nhầm hoặc chấp nhận rủi ro), kèm tên người duyệt và ghi chú giải thích. Nhờ có bảng này, quyết định của kỹ sư bảo mật không bị mất đi khi quét lại phiên bản mã mới về sau.
6. **Bảng Người dùng (`users`):** Lưu danh sách thành viên truy cập hệ thống cùng email duy nhất, vai trò phân quyền (Quản trị viên, Chuyên viên phân tích, Lập trình viên, Người xem) và trạng thái hoạt động.
7. **Bảng Mã thông báo API (`api_tokens`):** Quản lý các khóa truy cập phục vụ tích hợp tự động từ bên ngoài theo quan hệ 1-nhiều với người dùng; mật khẩu gốc được băm một chiều trước khi lưu và hỗ trợ thu hồi bất kỳ lúc nào.
8. **Bảng Nhật ký kiểm toán (`audit_logs`):** Ghi nhận lại toàn bộ các thao tác quan trọng trong hệ thống như chạy quét, duyệt phân loại lỗi, kích hoạt Webhook hoặc tạo nhánh Git sửa lỗi nhằm đáp ứng yêu cầu truy vết trách nhiệm trong quy trình doanh nghiệp.

![Hình 4.3. Sơ đồ thực thể kết hợp (ERD) gồm 8 bảng lưu trữ dữ liệu](diagrams/hinh-4-3-erd.png)

### 4.4. Thiết kế luồng xử lý cộng tác đa tác tử (Sequence Diagram)

Hình 4.4 mô tả tuần tự tương tác giữa người dùng, giao diện web, máy chủ backend, các động cơ phân tích tĩnh, mô hình LLM và kho lưu trữ Git trong một chu trình đầy đủ từ lúc quét mã nguồn đến lúc tạo bản vá.

Khi người dùng chọn tải mã nguồn hoặc nhập mục tiêu và nhấn quét, giao diện web gửi yêu cầu khởi tạo xuống máy chủ API. Máy chủ lập tức lưu phiên quét mới vào cơ sở dữ liệu với trạng thái đang chạy và trả về mã phiên để trình duyệt mở kênh lắng nghe tiến độ theo thời gian thực. Ở tầng nền, bước trinh sát phân tích cây cú pháp sẽ thống kê ngôn ngữ và điểm tiếp nhận web; tiếp theo động cơ Semgrep và bộ truy vết đồ thị lời gọi chạy song song để thu thập danh sách ứng viên lỗ hổng kèm các đoạn bằng chứng mã nguồn.

Danh sách gói bằng chứng sau đó được gửi song song nhiều luồng tới dịch vụ mô hình ngôn ngữ lớn để phân loại. Mọi phản hồi trở về đều đi qua lớp kiểm tra chính sách đối chiếu trích dẫn: những kết luận báo nhầm có dẫn chứng xác thực sẽ bị gắn cờ loại trừ, còn những trường hợp mập mờ sẽ bị chuyển về trạng thái giữ lại chờ người xem. Khi người dùng chọn kích hoạt sửa lỗi tự động trên các phát hiện đã xác nhận, tác tử sinh bản vá gửi ngữ cảnh lỗi kèm đoạn mã xung quanh để AI trả về phần thay đổi cục bộ. Phần thay đổi này ngay lập tức được đưa qua Cổng kiểm chứng hai lớp để thử ghép lại và kiểm tra cú pháp; chỉ những bản vá đạt chuẩn mới được lưu vào bảng bản vá và hiển thị nút cho phép lập trình viên bấm phê duyệt đẩy nhánh mới lên kho Git.

![Hình 4.4. Sơ đồ tuần tự luồng quét đa ngôn ngữ, thẩm định và duyệt vá lỗi](diagrams/hinh-4-4-so-do-tuan-tu.png)

### 4.5. Thiết kế kiến trúc triển khai (Deployment Architecture)

Để đáp ứng đồng thời cả nhu cầu phát triển, gỡ lỗi nhanh của sinh viên trên máy tính cá nhân lẫn khả năng triển khai đồng nhất trên máy chủ Linux hay trong phòng lab, hệ thống hỗ trợ hai mô hình triển khai linh hoạt (Hình 4.5).

Trong chế độ đóng gói sản phẩm bằng **Docker Compose**, hệ thống chạy gồm các khối container phối hợp qua mạng nội bộ riêng: khối giao diện web Next.js mở cổng `3000` tiếp nhận truy cập trình duyệt; khối máy chủ phân tích Python FastAPI mở cổng `8000` được tích hợp sẵn công cụ dòng lệnh Semgrep, bộ luật đa ngôn ngữ và kho 208 kỹ năng; cùng dịch vụ hàng đợi Redis cổng `6379` và vùng lưu trữ gắn ngoài để bảo toàn dữ liệu quét cũng như cơ sở dữ liệu qua các lần khởi động lại. Khối máy chủ phân tích giao tiếp ra ngoài với cụm suy luận mô hình ngôn ngữ lớn thông qua địa chỉ API cấu hình qua biến môi trường, giúp dễ dàng chuyển đổi giữa máy chủ vLLM tự vận hành và các dịch vụ API bên ngoài mà không phải xây dựng lại bộ cài đặt.

![Hình 4.5. Sơ đồ triển khai hệ thống bằng Docker Compose và môi trường máy trạm](diagrams/hinh-4-5-so-do-trien-khai.png)

### 4.6. Ma trận truy xuất yêu cầu thiết kế (RTM)

Nhằm bảo đảm không có yêu cầu nào của Chương 3 bị bỏ quên ở khâu thiết kế và kiểm thử, Bảng 4.1 thiết lập ánh xạ đối chiếu khép kín từ yêu cầu chức năng, phi chức năng đến khối thành phần đảm nhiệm và nhóm kiểm thử xác minh tương ứng.

**Bảng 4.1. Ma trận truy xuất từ yêu cầu đến thành phần thiết kế và kiểm thử**

| Nhóm yêu cầu | Phân hệ thiết kế đảm nhiệm | Phương thức kiểm chứng xác minh |
|---|---|---|
| **FR1 & FR10** (Phát hiện AST lai 12 ngôn ngữ & khử nhiễu kiểm thử) | Phân hệ Phát hiện đa ngôn ngữ kết hợp bộ luật Semgrep và bộ lọc đường dẫn | Nhóm ca kiểm thử tích hợp quét kho hỗn hợp đa ngôn ngữ và quét thực địa trên dự án VCNAPP |
| **FR2 & FR3** (Truy vết liên tệp Python, nội hàm Java & chống rò rỉ nhãn) | Phân hệ Trinh sát cây cú pháp Tree-sitter và Bộ dựng đồ thị lời gọi | Nhóm ca kiểm thử truy vết liên tệp, đối chứng bề mặt Python/Java và ca kiểm thử xáo trộn nhãn chuẩn |
| **FR4, FR5 & FR6** (Đóng gói bằng chứng, hạ bậc khi thiếu trích dẫn & tách khối suy nghĩ AI) | Phân hệ Đóng gói bằng chứng và Bộ kiểm soát chính sách thẩm định | Nhóm ca kiểm thử kiểm tra biên trích dẫn, cắt cụt JSON đầu ra của mô hình suy luận và bảo toàn ngưỡng High/Critical |
| **FR7 & FR8** (208 kỹ năng, đối chiếu hàm AST & Đồ thị tri thức đa tác tử) | Thư viện kỹ năng, Bộ tổng hợp ngữ cảnh và Động cơ Tác tử tự trị | Bộ ca kiểm thử nạp gói kỹ năng, kiểm chứng tên ký hiệu thực trên AST và luồng cập nhật Đồ thị tri thức |
| **FR9** (Sinh bản vá AI qua Cổng kiểm chứng hai lớp) | Tác tử sửa lỗi và Cổng kiểm chứng cú pháp/mẫu nguy hiểm | Kiểm thử chặn bản vá sai cú pháp, chấp nhận diff hợp lệ và thực nghiệm đạt 9/9 bản vá trên VCNAPP |
| **FR11, FR12 & FR13** (Web Dashboard, Copilot, CI/CD, SQLite & SARIF) | Giao diện Next.js, Dịch vụ API FastAPI, CSDL 8 bảng và Bộ xuất SARIF | Nhóm 21 ca kiểm thử giao diện API web, 4 ca kiểm thử quy trình sửa lỗi – CI/CD và kiểm tra cấu trúc tệp SARIF |
| **NFR-01 đến NFR-07** (An toàn đường dẫn, che khóa, chịu lỗi, hiệu năng & độ chính xác) | Cơ chế kiểm tra đường dẫn toàn hệ thống, bộ che khóa lỗi và toàn bộ đường ống xử lý | Đạt tổng cộng 90 ca kiểm thử tự động thành công, độ chính xác OWASP Python F1 = 0,916 và Java F1 = 0,840 |


---

## CHƯƠNG 5. TRIỂN KHAI HỆ THỐNG VÀ TÍCH HỢP TRÍ TUỆ NHÂN TẠO

Chương này mô tả cách nhóm chuyển hóa bản thiết kế ở Chương 4 thành hệ thống hoạt động hoàn chỉnh, tập trung làm rõ cách kết hợp chặt chẽ giữa động cơ phân tích cấu trúc và mô hình ngôn ngữ lớn nhằm kiểm soát ảo giác, cùng giao diện vận hành thực tế và những bài học từ các lỗi AI đã xử lý.

### 5.1. Hiện thực hóa hạ tầng phân tích lai

Toàn bộ hệ thống được tổ chức thành hai khối dịch vụ song hành: phần lõi phân tích và cung cấp API viết bằng Python chạy trên nền FastAPI, còn giao diện quản trị viết bằng TypeScript trên nền Next.js. Việc tách biệt hai khối giúp đội ngũ dễ dàng nâng cấp thuật toán dò lỗi hoặc thay đổi bộ luật bảo mật mà không ảnh hưởng đến trải nghiệm hiển thị phía trình duyệt.

Ở tầng xử lý đầu vào, khi người dùng tải lên một gói mã nguồn nén hoặc chọn một thư mục dự án, hệ thống thực hiện kiểm tra an toàn đường dẫn ngay từ khâu giải nén để loại bỏ nguy cơ tệp độc hại ghi đè ra ngoài khu vực lưu trữ tạm. Sau đó, mô-đun nhận diện ngôn ngữ rà soát toàn bộ cấu trúc thư mục, phân loại tệp theo phần mở rộng và nội dung cấu hình, đồng thời chủ động đánh dấu bỏ qua các thư mục chứa thư viện bên thứ ba, mã biên dịch sẵn hoặc các tệp kiểm thử đơn vị nhằm tránh làm loãng kết quả phân tích.

### 5.2. Động cơ đa tác tử và cơ chế chống ảo giác AI

Nếu chỉ gửi nguyên một tệp mã nguồn dài hàng nghìn dòng vào mô hình ngôn ngữ lớn và hỏi xem có lỗ hổng nào hay không, mô hình rất dễ bị mất tập trung ở phần giữa đoạn mã, hoặc tự suy diễn ra một luồng chạy không có thật. Để giải quyết tận gốc vấn đề này, Aegis-SAST triển khai cơ chế cộng tác đa tác tử gắn chặt với bằng chứng cấu trúc theo bốn tầng phối hợp:

1. **Tác tử Trinh sát và Lập bản đồ bề mặt tấn công:** Dùng bộ phân tích cây cú pháp Tree-sitter quét qua toàn bộ dự án để thống kê phân bố ngôn ngữ, tìm ra các điểm tiếp nhận dữ liệu từ bên ngoài (chẳng hạn các hàm định tuyến HTTP trong Flask, FastAPI hay Spring Boot) và ghi nhận kết quả vào Đồ thị tri thức chia sẻ.
2. **Tác tử Săn lỗi chủ động:** Dựa trên bản đồ bề mặt tấn công vừa lập, tác tử này không chỉ chạy các bộ luật tĩnh có sẵn mà còn tham chiếu kho kỹ năng bảo mật đặc thù để truy tìm những điểm nối nghi ngờ đi qua các hàm tiện ích tự viết của riêng dự án. Với Python, bộ truy vết dựng đồ thị lời gọi xuyên qua nhiều tệp khác nhau để giữ nguyên mạch truyền dữ liệu từ điểm nhận đầu vào đến điểm thực thi nhạy cảm; với Java, bộ truy vết phân tích luồng truyền trong phạm vi từng phương thức xử lý tuyến web.
3. **Bộ thẩm định bắt buộc có bằng chứng và chính sách kiểm soát:** Mỗi ứng viên lỗ hổng trước khi chuyển sang mô hình AI đều được cắt gọn thành một gói bằng chứng gồm các trích đoạn mã xung quanh nguồn, điểm truyền trung gian và điểm thực thi, có đánh số dòng cố định. Mô hình AI được yêu cầu phân loại đây là cảnh báo đúng hay báo nhầm, giải thích lý do và bắt buộc phải liệt kê đúng danh sách vị trí dòng mã làm căn cứ. Ngay khi nhận câu trả lời, bộ kiểm soát chính sách sẽ kiểm tra ngược lại: nếu mô hình kết luận đây là báo nhầm nhưng lại bỏ trống trích dẫn hoặc nêu một khoảng dòng nằm ngoài vùng bằng chứng được cấp, kết luận đó lập tức bị bác bỏ và chuyển về trạng thái "giữ lại chờ người duyệt". Nhờ vậy, hệ thống hoàn toàn không phụ thuộc mù quáng vào sự tự tin của AI.
4. **Bộ bóc tách an toàn cho mô hình suy luận sâu:** Khi vận hành với các mô hình có bước suy nghĩ trung gian trước khi trả lời (như dòng Qwen 3), đôi khi mô hình tiêu tốn quá nhiều dung lượng từ cho phần suy nghĩ nội tâm khiến cấu trúc phản hồi cuối cùng bị cắt ngang giữa chừng. Nhóm đã xây dựng riêng bộ phân tích giúp tách biệt hoàn toàn phần suy luận nội tâm khỏi câu trả lời chính thức: hệ thống chỉ khôi phục nhãn từ phần câu trả lời hợp lệ và từ chối đưa vào bộ nhớ đệm những kết quả bị cắt dở.

### 5.3. Kho 208 kỹ năng bảo mật và cơ chế kiểm chứng tên hàm

Một lỗ hổng trong dự án thực tế thường đi qua những hàm bọc hoặc lớp trung gian mang tên nghiệp vụ riêng, ví dụ một hàm kiểm tra phân quyền tự viết hoặc một hàm chuẩn hóa đường dẫn nội bộ. Nếu công cụ SAST không biết vai trò của những hàm dùng chung này, nó sẽ đánh đồng mọi trường hợp thành lỗi và sinh ra hàng loạt cảnh báo sai.

Hệ thống tích hợp sẵn một thư viện gồm **208 kỹ năng bảo mật** được viết dưới dạng tài liệu hướng dẫn có cấu trúc, gom thành sáu bộ sưu tập chuyên biệt: nhóm kỹ năng xây dựng ngữ cảnh và phát hiện góc cạnh nguy hiểm của *Trail of Bits* (99 kỹ năng), bộ kỹ năng săn lỗi logic và kiểm thử cục bộ của *Claude BugHunter* (85 kỹ năng), nhóm kỹ năng thẩm định giảm báo nhầm của *Find-CVE Agent* (21 kỹ năng), cùng các bộ quy chuẩn cốt lõi từ *Aegis Core*, *Anthropic Security* và *Cloudflare Audit* (mỗi nhóm 1 bộ chuyên sâu).

Khi quét một dự án cụ thể, bộ tổng hợp kỹ năng sẽ lọc lấy các hướng dẫn phù hợp với ngôn ngữ của kho mã đang xét, đồng thời đọc các hàm tiện ích dùng chung của dự án để suy luận xem hàm nào làm nhiệm vụ làm sạch dữ liệu, hàm nào đóng vai trò nguồn nhận đầu vào. Để đề phòng AI bịa ra tên hàm tiện ích không tồn tại, mọi tên hàm do mô hình đề xuất đều phải đi qua bước đối chiếu ngược với cây cú pháp thực tế của dự án; chỉ những định danh xác nhận có thật mới được đưa vào gói bằng chứng phục vụ thẩm định.

### 5.4. Mở rộng hỗ trợ đa ngôn ngữ (12 ngôn ngữ và hạ tầng)

Từ phiên bản lõi ban đầu chỉ tập trung vào hai ngôn ngữ nghiên cứu là Python và Java, hệ thống đã được mở rộng năng lực nhận diện và phân tích tĩnh cho **12 nhóm ngôn ngữ và cấu hình hạ tầng** phổ biến trong phát triển phần mềm hiện đại gồm: Python, Java/Kotlin, TypeScript/React, JavaScript/Node.js, Go, PHP, C, C++, C#, Ruby, Rust và nhóm cấu hình hạ tầng (Dockerfile, Kubernetes YAML, Terraform) kết hợp phát hiện rò rỉ khóa bí mật.

Để bảo đảm tính minh bạch khoa học trước hội đồng, nhóm phân định rõ hai cấp độ phân tích hiện có trong sản phẩm:
- **Cấp độ phân tích luồng liên tệp và tuyến web chuyên sâu:** Đã cài đặt hoàn chỉnh cho Python (truy vết xuyên nhiều mô-đun) và phân tích nội hàm theo tuyến web cho Java.
- **Cấp độ phân tích cấu trúc AST trong phạm vi tệp qua Semgrep:** Cho phép quét toàn bộ 10 ngôn ngữ và hạ tầng còn lại thông qua tổng cộng **447 luật phân tích** (gồm 335 luật nền tảng ưu tiên và 43 luật đa ngôn ngữ bổ sung đã kiểm định hợp lệ). Tuy độ sâu liên tệp cho nhóm ngôn ngữ mở rộng chưa bằng Python, việc kết hợp bộ lọc bỏ qua tệp kiểm thử và tầng AI thẩm định bằng chứng giúp giảm đáng kể nhiễu cảnh báo khi kiểm toán các dự án hỗn hợp thực tế.

### 5.5. Giao diện vận hành doanh nghiệp và Cổng kiểm chứng bản vá

Toàn bộ luồng làm việc từ lúc quét đến lúc sửa lỗi được đưa lên nền tảng giao diện web được thiết kế nhất quán theo phong cách các sản phẩm bảo mật doanh nghiệp hiện đại, hỗ trợ cả nền sáng độ tương phản cao và nền tối. Các màn hình vận hành chính đã chạy ổn định và chụp ảnh kiểm chứng trực tiếp từ trình duyệt gồm:

- **Màn hình Tổng quan an ninh (Security Overview — Hình 5.1):** Hiển thị các chỉ số quan trọng trên toàn bộ các dự án đã quét gồm tổng số lỗ hổng đang mở, số lượng lỗi nghiêm trọng và cao, tỷ lệ báo nhầm đã loại bỏ, biểu đồ xu hướng qua nhiều lần kiểm toán và bảng xếp hạng mức độ rủi ro của từng kho mã nguồn.
- **Màn hình Quản trị lỗ hổng và Truy vết luồng tấn công (Issues & Triage — Hình 5.2):** Chia bố cục ba cột trực quan giúp chuyên viên vừa chọn phiên quét, vừa lọc danh sách lỗ hổng theo mức độ hoặc mã CWE, vừa theo dõi ngay ở khung bên phải từng bước dữ liệu di chuyển từ nguồn vào tới điểm thực thi nhạy cảm cùng phần giải thích của AI và nút bấm sinh bản vá.
- **Màn hình Tác tử bảo mật tự trị (Autonomous Agent — Hình 5.3):** Cho phép tải trực tiếp tệp `.zip`, lựa chọn hoặc gõ nhiệm vụ bằng ngôn ngữ tự nhiên để kích hoạt 208 kỹ năng bảo mật. Phía bên trái hiển thị dòng nhật ký từng bước gọi công cụ của tác tử, trong khi phía bên phải cập nhật trực tiếp trạng thái Đồ thị tri thức, mục tiêu hoàn thành và danh sách phát hiện mới.
- **Màn hình Trung tâm CI/CD và Hàng đợi sửa lỗi tự động (CI/CD & Auto-PR — Hình 5.4):** Quản trị kết nối kho mã nguồn GitHub/GitLab lưu trong cơ sở dữ liệu, cấu hình ngưỡng tự động sinh bản vá cho lỗi Nghiêm trọng/Cao, kiểm tra kết nối Webhook, sinh sẵn tệp cấu hình quy trình tự động và đặc biệt là cung cấp danh sách bản vá đã vượt qua **Cổng kiểm chứng hai lớp** (đảm bảo hợp lệ cú pháp và đã triệt tiêu mẫu nguy hiểm) để người dùng bấm phê duyệt tạo nhánh Git riêng hoặc mở Pull Request.
- **Màn hình Báo cáo kiểm toán (Audit Reports — Hình 5.5):** Lưu trữ lâu dài toàn bộ lịch sử phiên quét theo thời gian kèm công cụ tải về định dạng JSON, Markdown hoặc chuẩn SARIF 2.1.0, đồng thời liên thông trực tiếp với trợ lý hỏi đáp **Copilot** cho phép lập trình viên đặt câu hỏi bằng tiếng tự nhiên về kho mã và nhấn thẳng vào thẻ mã lỗi để nhảy tới vị trí cần sửa.

![Hình 5.1. Giao diện Tổng quan an ninh (Security Overview) đa dự án](screenshots/01-dashboard-overview.png)

![Hình 5.2. Giao diện Quản trị lỗ hổng, truy vết luồng dữ liệu và đề xuất sửa lỗi](screenshots/02-issues-triage.png)

![Hình 5.3. Giao diện Tác tử bảo mật tự trị với 208 kỹ năng và đồ thị tri thức trực tiếp](screenshots/03-autonomous-agent.png)

![Hình 5.4. Giao diện Trung tâm CI/CD và quản lý chính sách tự động mở Pull Request](screenshots/04-cicd-autofix-pr.png)

![Hình 5.5. Giao diện Báo cáo kiểm toán lưu trữ lịch sử phiên quét](screenshots/05-audit-reports.png)

### 5.6. Nhật ký sự cố kỹ thuật và các lỗi AI điển hình đã khắc phục

Trong suốt quá trình triển khai từ các mẫu kiểm thử nhỏ tới lúc quét dự án thực tế nhiều ngôn ngữ, nhóm gặp không ít trường hợp mô hình AI hoạt động sai lệch hoặc giao tiếp giữa các phân hệ bị gãy khúc. Bảng 5.1 tổng hợp 7 lỗi điển hình nhất mà nhóm đã phát hiện, truy tìm nguyên nhân gốc và xử lý triệt để bằng các ca kiểm thử hồi quy.

**Bảng 5.1. Tổng hợp các lỗi AI và sự cố kỹ thuật điển hình đã xử lý trong quá trình phát triển**

| STT | Hiện tượng sự cố ghi nhận | Nguyên nhân gốc rễ | Giải pháp khắc phục và cách kiểm chứng |
|---|---|---|---|
| 1 | Kết quả chấm điểm thử nghiệm ban đầu tăng cao bất thường một cách thiếu tự nhiên | Cơ chế chọn tuyến phân tích ở phiên bản cũ vô tình tham chiếu tới trường dữ liệu gợi ý loại lỗ hổng có sẵn trong bộ benchmark | Gỡ bỏ hoàn toàn việc đọc nhãn đáp án khỏi toàn bộ luồng phân tích; bổ sung ca kiểm thử xác minh tính bất biến của thuật toán khi xáo trộn nhãn chuẩn |
| 2 | Mô hình AI thỉnh thoảng kết luận cảnh báo là "báo nhầm" nhưng không đưa ra được đoạn mã chứng minh | Khi ngữ cảnh phức tạp, mô hình có xu hướng đoán theo cảm tính với danh sách trích dẫn rỗng hoặc ghi số dòng nằm ngoài phạm vi bằng chứng | Bổ sung lớp kiểm soát chính sách hậu kiểm: tự động hạ bất kỳ kết luận báo nhầm nào thiếu trích dẫn hợp lệ về trạng thái giữ lại chờ người duyệt |
| 3 | Kết quả thẩm định bị sai nhãn khi mô hình suy luận sâu sinh văn bản vượt quá giới hạn độ dài | Phần suy nghĩ nội tâm của mô hình chứa nhiều từ khóa phân tích thử khiến bộ phân tích JSON cũ bóc nhầm kết luận khi chuỗi bị cắt ngang | Cô lập hoàn toàn khối suy nghĩ nội tâm ra khỏi phần kết luận chính thức và chặn việc lưu các phản hồi chưa hoàn chỉnh vào bộ nhớ đệm |
| 4 | Bộ tổng hợp kỹ năng dự án đôi khi đưa ra tên các hàm kiểm tra an toàn không có thật | AI suy diễn tên hàm tiện ích theo thói quen đặt tên phổ biến thay vì bám sát mã nguồn thực tế của kho đang quét | Thiết lập bước đối chiếu ngược toàn bộ tên hàm AI đề xuất với cây cú pháp AST thật của dự án; loại bỏ mọi định danh không tồn tại |
| 5 | Tính năng AI tự động sửa lỗi luôn trả về mẫu sửa cứng đơn giản thay vì sinh bản vá thông minh theo ngữ cảnh | Lời gọi giao tiếp tới mô hình ngôn ngữ trong phân hệ sửa lỗi gọi sai tên phương thức, làm mọi yêu cầu rơi vào nhánh dự phòng im lặng | Chuẩn hóa lại giao thức gọi dịch vụ AI thống nhất theo định dạng JSON, khôi phục khả năng sinh bản vá bằng Qwen kết hợp Cổng kiểm chứng hai lớp |
| 6 | Khi quét dự án đa ngôn ngữ quy mô vừa xảy ra lỗi không lưu được một số cảnh báo mới | Bộ dò đa ngôn ngữ xuất nhãn mức độ viết hoa và tên nguồn phát hiện chưa đồng bộ với ràng buộc chuẩn của mô hình dữ liệu trung gian | Đồng nhất bộ từ điển chuẩn hóa nhãn và bảo đảm mọi cảnh báo đa ngôn ngữ đều gắn đủ mã định danh trước khi đưa đi thẩm định |
| 7 | Bảng thống kê do trợ lý Copilot trả về bị vỡ cấu trúc và vùng chọn dòng mã khó đọc | Thành phần hiển thị văn bản trên giao diện web chưa hỗ trợ định dạng bảng Markdown tiêu chuẩn và dùng màu nền trùng màu chữ khi đánh dấu dòng lỗi | Bổ sung bộ phân tích bảng tiêu chuẩn kèm thẻ liên kết lỗi tương tác trực tiếp và điều chỉnh lại bảng màu có độ tương phản rõ nét |

---

## CHƯƠNG 6. KIỂM THỬ, PHÂN TÍCH TĨNH VÀ THỰC NGHIỆM ĐỊNH LƯỢNG

Chương này trình bày toàn bộ số liệu kiểm chứng thu được trên phiên bản mã nguồn cuối cùng tại nhánh chính, bao gồm kiểm thử chức năng tự động, kiểm tra chất lượng mã tĩnh, đo hiệu năng trên hai bộ chuẩn OWASP Benchmark, thí điểm lỗ hổng CVE thực tế và quét dự án đa ngôn ngữ ngoài thực địa.

### 6.1. Chiến lược kiểm thử ba tầng

Để đánh giá cả độ tin cậy kỹ thuật phần mềm lẫn chất lượng bảo mật của thuật toán, hệ thống được kiểm chứng theo mô hình ba tầng kế tiếp nhau:

- **Tầng 1 — Kiểm thử đơn vị (Unit Testing):** Kiểm tra độc lập từng thành phần nhạy cảm nhất như bộ phân tích AST liên tệp, cơ chế chặn truy cập đường dẫn trái phép, lớp kiểm soát trích dẫn bằng chứng, bộ chống rò rỉ nhãn benchmark, bộ bóc tách JSON bị cắt cụt và cổng kiểm chứng bản vá.
- **Tầng 2 — Kiểm thử tích hợp toàn luồng (Integration Testing):** Khởi chạy khép kín đường ống từ lúc tải tệp nén qua API web, lưu vào cơ sở dữ liệu quan hệ, gọi dịch vụ thẩm định giả lập tất định, xuất báo cáo SARIF, hỏi đáp Copilot cho tới thao tác cấu hình CI/CD và nhận Webhook có chữ ký bảo mật.
- **Tầng 3 — Thực nghiệm định lượng (Empirical Evaluation):** Đánh giá độc lập bằng thước đo chuẩn OWASP trên 887 tình huống Python và 1.931 tình huống Java, thử nghiệm độ bền trước các phép biến đổi cấu trúc mã nguồn, đối chứng trên 16 lỗ hổng CVE Python thực tế và chạy kiểm toán hoàn chỉnh trên dự án hỗn hợp đa ngôn ngữ `VCNAPP`.

### 6.2. Kết quả kiểm thử tự động và độ phủ mã nguồn

Kết quả chạy toàn bộ bộ kiểm thử tự động phía máy chủ ngày 10/12/2026 ghi nhận **90 ca kiểm thử đạt thành công và 1 ca bỏ qua có điều kiện** trên tổng số 91 ca kiểm thử hiện có (thời gian chạy toàn bộ quy trình hết 399,64 giây do bao gồm các lượt gọi thực thi trình quét Semgrep thật trên nhiều mẫu tích hợp). Ca bỏ qua duy nhất thuộc nhóm kiểm tra điều kiện môi trường phụ thuộc tùy chọn.

Tổng độ phủ mã nguồn đạt **79%** trên tổng số **5.575 lệnh thực thi** của gói máy chủ lõi. Bảng 6.1 thống kê chi tiết độ phủ phân bổ theo từng phân hệ chức năng, cho thấy các thành phần lõi thuật toán và điều phối đều đạt độ phủ từ 89% đến 100%, trong khi phần thấp hơn nằm ở các nhánh xử lý lỗi mạng hoặc lời gọi dịch vụ bên ngoài chưa có môi trường thật trong lúc chạy kiểm thử ngoại tuyến.

**Bảng 6.1. Thống kê độ phủ mã nguồn theo từng phân hệ chức năng lõi**

| Nhóm phân hệ chức năng | Độ phủ đo được (%) | Đánh giá mức độ bao phủ |
|---|---|---|
| Biểu diễn dữ liệu trung gian, Lược đồ CSDL, Đồ thị tri thức và Xuất báo cáo | **100%** | Toàn bộ cấu trúc dữ liệu, quan hệ bảng và quy trình chuyển đổi định dạng chuẩn SARIF được kiểm chứng kín các nhánh |
| Tác tử Săn lỗi, Tầng Thẩm định có chính sách kiểm soát và Quản trị phiên quét web | **92% – 98%** | Hầu hết các tình huống trích dẫn sai, cắt ngang văn bản AI, khử báo nhầm và nạp lịch sử báo cáo đều có ca kiểm thử bảo vệ |
| Truy vết bề mặt tấn công, Đóng gói bằng chứng và Tri thức tác tử | **89% – 94%** | Bao phủ tốt cả luồng phân tích Python liên tệp, tuyến web Java và kiểm soát giới hạn phạm vi thư mục |
| Động cơ Tác tử tự trị, Trợ lý Copilot, Giải nén tệp và Bộ tổng hợp kỹ năng | **83% – 89%** | Xác minh đầy đủ luồng nạp 208 kỹ năng, đối chiếu tên hàm AST và trao đổi theo từng lượt quét |
| Nhận diện đa ngôn ngữ, Giao tiếp LLM, Đường ống chung và Tích hợp Semgrep | **71% – 81%** | Đã kiểm chứng các đường đi chính; còn một số nhánh dự phòng khi công cụ ngoài trả về mã lỗi hiếm gặp |
| Tầng API mở rộng, Truy vấn CSDL phụ trợ và Sinh bản vá trực tiếp | **56% – 64%** | Độ phủ thấp hơn mặt bằng chung do nhiều nhánh gọi mô hình AI sinh diff thật và thao tác Git thực tế chưa được mô phỏng hết trong kiểm thử tự động |

### 6.3. Kết quả phân tích tĩnh và kiểm tra an toàn mã nguồn nội bộ

Bên cạnh kiểm thử hành vi, nhóm tiến hành rà soát chất lượng mã nguồn trên cả phía máy chủ lẫn giao diện trước khi chốt báo cáo (Bảng 6.2). Kết quả cho thấy mã nguồn Python đạt **0 lỗi** trên trình kiểm tra quy tắc Ruff và giao diện Next.js biên dịch sạch **0 lỗi** kiểu dữ liệu. Tuy nhiên, trình kiểm tra phong cách giao diện ESLint vẫn ghi nhận còn **38 cảnh báo** (giảm so với 55 cảnh báo ở cuối tháng 11), trong đó có 4 lỗi liên quan tới cách cập nhật trạng thái trong React Hook cần tiếp tục tối ưu hóa ở phiên bản sau. Về an toàn khóa bí mật, rà soát kho mã nguồn theo dõi không phát hiện khóa thật bị lộ; một chuỗi khóa thử nghiệm từng xuất hiện ở bản ghi tương tác thô cũ đã được phát hiện, che lại và khuyến nghị xoay vòng thu hồi.

**Bảng 6.2. Tổng hợp kết quả phân tích tĩnh, biên dịch và kiểm tra bí mật**

| Hạng mục kiểm tra | Công cụ / Phương pháp | Kết quả ghi nhận | Tình trạng xử lý |
|---|---|---|---|
| Kiểm tra quy chuẩn mã nguồn Backend Python | Ruff | **0 lỗi** (đạt toàn bộ quy tắc) | Đã khắc phục dứt điểm 46 lỗi ban đầu và 6 lỗi phát sinh trong đợt nâng cấp |
| Biên dịch và kiểm tra kiểu tĩnh giao diện | Trình biên dịch TypeScript & Next.js | **0 lỗi** biên dịch | Giao diện sẵn sàng đóng gói phát hành |
| Kiểm tra quy chuẩn lập trình React/Next.js | ESLint | **38 vấn đề** (4 lỗi, 34 cảnh báo nhỏ) | Giảm 17 vấn đề so với cuối tháng 11; cần dọn tiếp 4 lỗi hook React |
| Kiểm tra rò rỉ khóa bí mật (Secrets Scan) | Rà soát kho lưu trữ và nhật ký | **0 khóa thật** trong mã nguồn theo dõi | Đã ẩn chuỗi khóa thử nghiệm cũ tại dòng 51 nhật ký tương tác và khuyến nghị thu hồi |

### 6.4. Đánh giá hiệu năng trên OWASP Benchmark (Python và Java)

Để bảo đảm đánh giá công bằng và khách quan, toàn bộ cấu hình thuật toán chỉ được điều chỉnh trên tập phát triển (343 tình huống), sau đó khóa tham số để chạy chấm một lần trên hai tập kiểm chứng mù quy mô lớn gồm **887 tình huống Python** và **1.931 tình huống Java** trải rộng trên nhiều nhóm yếu điểm phổ biến (tiêm nhiễm lệnh, tiêm nhiễm SQL, vượt đường dẫn, mã hóa yếu, SSRF, giải tuần tự không an toàn...). Bảng 6.3 tổng hợp đầy đủ các chỉ số đối chứng thu được.

**Bảng 6.3. Kết quả thực nghiệm trên bộ chuẩn OWASP Benchmark (Python & Java)**

| Tập dữ liệu & Đối tượng đo | TP | FP | FN | Precision | Recall | F1-Score | Độ chính xác | Điểm OWASP |
|---|---|---|---|---|---|---|---|---|
| **OWASP Python Test (887 ca)** — Semgrep đơn lẻ | 104 | 150 | 218 | 40,9% | 32,3% | 0,361 | — | — |
| **OWASP Python Test (887 ca)** — **Aegis-SAST (chính)** | **316** | **52** | **6** | **85,9%** | **98,1%** | **0,916** | **93,5%** | **+88,9%** |
| **OWASP Python Test (887 ca)** — Aegis-SAST (chạy tái lập) | — | — | — | — | — | **0,917** | — | **+89,1%** |
| **OWASP Java Test (1.931 ca)** — **Aegis-SAST (chính)** | **976** | **342** | **29** | **74,1%** | **97,1%** | **0,840** | **80,8%** | **+60,2%** |
| **OWASP Java Test (1.931 ca)** — Aegis-SAST (chạy tái lập) | — | — | — | — | — | **0,841** | — | **+60,3%** |

Qua bảng số liệu có thể rút ra ba nhận định quan trọng:
1. **Sự cải thiện đột phá cả hai chiều trên Python:** So với công cụ nền Semgrep, Aegis-SAST không chỉ **giảm được 65,3% số lượng báo nhầm** (từ 150 ca xuống còn 52 ca) mà đồng thời **tăng tỷ lệ phát hiện lỗ hổng thật từ 32,3% lên tới 98,1%** (chỉ sót 6 trên 322 ca có lỗi). Kết quả đưa chỉ số F1 từ mức 0,361 lên **0,916** (tái lập đạt **0,917**, sai lệch cực nhỏ `0,001`), vượt mốc cam kết 0,90 và đạt điểm OWASP **+88,9%**.
2. **Khoảng cách hợp lý giữa Python và Java:** Trên tập Java quy mô lớn gấp đôi (1.931 ca), hệ thống đạt Recall rất cao (**97,1%**, chỉ bỏ sót 29 ca) và **F1 đạt 0,840** (tái lập **0,841**), vượt ngưỡng cam kết 0,80. Tuy nhiên độ chính xác Precision của Java (74,1%) thấp hơn Python (85,9%) do trình truy vết Java hiện tại mới dừng ở phân tích nội hàm từng phương thức, chưa nối đồ thị lời gọi liên tệp qua các lớp dịch vụ phức tạp như Python.
3. **Độ bền vững trước biến đổi cấu trúc mã nguồn (L0 → L1 → L2):** Để kiểm chứng xem hệ thống có học vẹt tên biến mẫu của OWASP hay không, nhóm thực hiện phép thử biến đổi mã giữ nguyên hành vi (đổi tên biến, chèn bước gán trung gian ở mức L1 và thay đổi cấu trúc điều khiển ở mức L2) trên 100 ca Python. Kết quả độ chính xác không hề tụt giảm mà duy trì ổn định từ **93,5% (L0)** lên **94,7% (L1)** và **94,7% (L2)**, khẳng định mô hình thực sự dựa vào cấu trúc luồng dữ liệu trên cây cú pháp.

### 6.5. Thử nghiệm trên 16 CVE Python thực tế và dự án đa ngôn ngữ VCNAPP

Nhiều nghiên cứu chỉ ra rằng các công cụ đạt điểm rất cao trên bộ mẫu tổng hợp như OWASP vẫn có thể sụp đổ khi gặp mã nguồn dự án thật ngoài đời. Nhóm tiếp tục thử nghiệm hệ thống trên hai phép thử thực địa sau:

Thứ nhất là tập **16 lỗ hổng CVE Python thực tế** trích xuất từ cơ sở dữ liệu an ninh mã nguồn mở, nơi mã nguồn dài và có cấu trúc phức tạp hơn hẳn bài mẫu OWASP. Ở điều kiện công bằng không gợi ý trước, Semgrep chạy độc lập chỉ khớp đúng **1/16 CVE**. Trong khi đó, đường ống đầy đủ của Aegis-SAST phát hiện tổng cộng **9/16 CVE** nếu tính cả tầng đề cử mở rộng, và giữ nguyên **2/16 CVE** sau tầng thẩm định khắt khe (phân bố theo độ khó: 7 dự án nhóm A, 7 nhóm B, 2 nhóm C, 0 nhóm D). Trung vị số cảnh báo thô phát sinh trên mỗi kho mã nguồn thực tế là 273 cảnh báo. Kết quả này phản ánh trung thực thách thức lớn nhất hiện nay của SAST dựa trên AI: việc lọc bớt báo nhầm quá gắt ở dự án dài dễ làm rơi một số lỗ hổng liên dịch vụ nếu ngữ cảnh gọi hàm bị đứt đoạn.

Thứ hai là phiên kiểm toán trực tiếp dự án **VCNAPP** — một kho mã nguồn đa ngôn ngữ thực tế ở dạng tệp nén dung lượng **71,5 MB** gồm tổng cộng **1.874 tệp** (Bảng 6.4). Hệ thống tự động giải nén an toàn, bỏ qua các tệp phụ thuộc ngoài phạm vi, lập chỉ mục **287 tệp mã nguồn hoạt động** trải trên **5 hệ sinh thái** gồm Python (134 tệp), TypeScript (80 tệp), cấu hình hạ tầng YAML/Dockerfile (58 tệp), JavaScript (13 tệp) và Go (2 tệp). Toàn bộ quá trình từ lúc tiếp nhận tới khi hoàn tất thẩm định AI song song chỉ mất **69,26 giây** (lõi quét) (riêng lõi phân tích mất 69,26 giây ; hai lượt quét trước mất 1.302 và 1.042 giây nhưng trên 134 tệp Python và đưa cả 373 ứng viên cho mô hình, nên không so trực tiếp được). Bộ lọc đường dẫn tự động gạt bỏ **54 ứng viên nhiễu từ tệp kiểm thử**; tiếp đó tầng thẩm định AI **loại thêm 41 cảnh báo giả** (nhận diện chính xác các vòng lặp thăm dò dữ liệu hợp lệ) và giữ lại **300 lỗ hổng cần xử lý** (39 mức Nghiêm trọng, 201 mức Cao, 57 mức Trung bình và 3 mức Thấp), phát hiện được cả lỗi thực thi lệnh trong Go lẫn cấu hình leo thang đặc quyền trong tệp triển khai Kubernetes. Sau khi kích hoạt chức năng sinh bản vá, **9/9 bản vá đề xuất đều vượt qua Cổng kiểm chứng hai lớp**, bao gồm 5 bản vá sinh trực tiếp từ mô hình ngôn ngữ Qwen 3 và 4 bản vá theo mẫu quy tắc an toàn.

**Bảng 6.4. Tóm tắt kết quả kiểm toán thực địa dự án đa ngôn ngữ VCNAPP**

| Chỉ số đo thực tế trên VCNAPP | Giá trị ghi nhận |
|---|---|
| Dung lượng gói đầu vào & Tổng số tệp giải nén | **71,5 MB** / **1.874 tệp** |
| Số tệp mã nguồn hoạt động được lập chỉ mục & quét | **287 tệp** thuộc **5 ngôn ngữ/hạ tầng** (Python 134, TypeScript 80, IaC 58, JavaScript 13, Go 2) |
| Tổng thời gian xử lý toàn luồng / Lõi phân tích | **69,26 giây** (lõi); khoảng 70 giây theo giờ của lượt quét |
| Nhiễu kiểm thử loại bỏ tự động / Báo nhầm AI khử bỏ | **54 ứng viên kiểm thử** + **41 báo nhầm** được loại trừ |
| Tổng lỗ hổng giữ lại cần xử lý | **300 lỗ hổng** (39 Nghiêm trọng, 201 Cao, 57 Trung bình, 3 Thấp) |
| Hiệu quả sinh bản vá & Cổng kiểm chứng hai lớp | **9/9 bản vá vượt cổng kiểm chứng** (5 bản vá AI + 4 bản vá tất định) |

---

## CHƯƠNG 7. TÍCH HỢP LIÊN TỤC VÀ TRIỂN KHAI VẬN HÀNH

### 7.1. Quy trình CI/CD trên GitHub Actions

Để bảo đảm chất lượng của chính mã nguồn nền tảng Aegis-SAST trong suốt quá trình phát triển nhiều thành viên, nhóm đã thiết lập quy trình kiểm định tự động (CI) chạy mỗi khi có thay đổi đẩy lên hoặc mở Pull Request nhắm vào nhánh chính (Hình 7.1).

Quy trình được tổ chức thành hai nhánh kiểm tra chạy song song trên hạ tầng máy ảo Linux chuẩn. Nhánh thứ nhất kiểm tra phần máy chủ Python với môi trường Python 3.11: hệ thống tự động cài đặt toàn bộ thư viện cần thiết, chạy kiểm tra quy chuẩn mã nguồn bằng Ruff và thực thi bộ kiểm thử tự động kèm đo độ phủ. Nhánh thứ hai kiểm tra phần giao diện người dùng trên nền Node.js 20: cài đặt chính xác các gói phụ thuộc theo tệp khóa phiên bản, chạy trình kiểm tra phong cách ESLint và biên dịch thử toàn bộ ứng dụng Next.js để đảm bảo không có lỗi kiểu dữ liệu làm hỏng bản dựng phát hành.

![Hình 7.1. Quy trình kiểm định tự động CI/CD trên GitHub Actions](diagrams/hinh-7-1-pipeline-cicd.png)

### 7.2. Đóng gói vận hành bằng Docker Compose

Nhằm giúp người đánh giá hoặc doanh nghiệp có thể triển khai nhanh toàn bộ hệ thống mà không phải cài đặt thủ công từng môi trường Python, Node.js hay công cụ Semgrep trên máy chủ đích, nhóm đã thiết lập cấu hình đóng gói đồng bộ qua Docker Compose gồm ba dịch vụ liên kết chặt chẽ:

- **Dịch vụ Bộ nhớ đệm và Hàng đợi Redis:** Khởi chạy trước cùng cơ chế kiểm tra sức khỏe sẵn sàng cổng 6379 để làm kênh truyền thông điệp cho các phiên quét bất đồng bộ.
- **Dịch vụ Máy chủ Phân tích Backend:** Đóng gói hoàn chỉnh Python 3.11, FastAPI, công cụ dòng lệnh Semgrep cùng toàn bộ 447 luật bảo mật và thư viện 208 kỹ năng. Các dữ liệu quét và tệp cơ sở dữ liệu được gắn ra vùng lưu trữ bền vững bên ngoài container để không bị mất khi nâng cấp hệ thống. Địa chỉ máy chủ mô hình ngôn ngữ lớn được truyền linh hoạt qua biến môi trường, tuyệt đối không gắn cứng khóa API vào bản đóng gói.
- **Dịch vụ Giao diện Web Frontend:** Đóng gói ứng dụng Next.js ở chế độ sản xuất, lắng nghe cổng 3000 và giao tiếp trực tiếp với máy chủ backend thông qua mạng nội bộ Docker.

### 7.3. Tích hợp Webhook và Tự động hóa Pull Request trong sản phẩm

Không chỉ áp dụng CI/CD cho chính mình, Aegis-SAST còn tích hợp sẵn tính năng kết nối DevSecOps cho các dự án của người dùng thông qua trang **CI/CD & Auto-PR**:
- Cho phép liên kết nhiều kho lưu trữ GitHub hoặc GitLab khác nhau với cấu hình lưu bền vững trong cơ sở dữ liệu quan hệ.
- Hỗ trợ sinh tự động đoạn mã cấu hình quy trình kiểm tra bảo mật chuẩn YAML để lập trình viên chỉ cần sao chép đưa vào kho mã của dự án mình, kích hoạt quét tự động mỗi khi có Pull Request mới.
- Cung cấp nút kiểm tra nhanh kết nối Webhook đi kèm cơ chế xác thực chữ ký HMAC-SHA256 giúp từ chối các yêu cầu giả mạo và thiết lập ngưỡng mức độ lỗi tối thiểu kích hoạt đề xuất bản vá tự động.

### 7.4. Trạng thái vận hành thực tế và minh chứng cần bổ sung

Hiện nay toàn bộ kịch bản kiểm thử, biên dịch giao diện, đóng gói Docker Compose và phiên kiểm toán thực tế trên `VCNAPP` đều đã vận hành thông suốt trên môi trường máy trạm cục bộ của nhóm (`localhost:3000` và `localhost:8000`). Tuy nhiên, để hồ sơ bảo vệ tiểu luận đạt mức hoàn thiện cao nhất theo tiêu chí triển khai thực tế, có hai minh chứng nhóm ghi nhận vẫn **cần bổ sung trước ngày bảo vệ**:

- **`[CẦN BỔ SUNG MINH CHỨNG THỰC TẾ]` Ảnh chụp lịch sử chạy GitHub Actions:** Nhóm đã hoàn thiện tệp cấu hình quy trình tự động trong kho mã nhưng chưa đính kèm ảnh chụp tab Actions hiển thị trạng thái chạy xanh đầy đủ các bước kiểm định trên đám mây GitHub sau khi khắc phục hết 4 cảnh báo ESLint còn lại ở giao diện.
- **`[CẦN BỔ SUNG MINH CHỨNG THỰC TẾ]` Địa chỉ chạy trực tuyến công khai (Staging URL):** Hệ thống hiện chạy đầy đủ trên máy cục bộ và cụm Docker tại máy phát triển nhưng chưa thuê máy chủ đám mây để cấp địa chỉ truy cập công khai trên Internet cho hội đồng dùng thử từ xa.

---

## CHƯƠNG 8. ĐÁNH GIÁ KẾT QUẢ VÀ THỰC NGHIỆM NGƯỜI DÙNG

### 8.1. Đối chiếu toàn diện mục tiêu cam kết và kết quả đạt được

Bảng 8.1 tổng hợp một cách thẳng thắn và đầy đủ tất cả các cam kết từ đầu đề tài so với những con số thực đo được tính tới thời điểm nộp báo cáo, chỉ rõ cả những điểm vượt chỉ tiêu lẫn những hạng mục mới hoàn thành một phần hoặc chưa triển khai thực địa.

**Bảng 8.1. Tổng kết đối chiếu giữa mục tiêu đề ra và kết quả thực tế**

| STT | Hạng mục cam kết ban đầu | Kết quả thực đo đến ngày 10/12/2026 | Mức độ đạt |
|---|---|---|---|
| 1 | Chỉ số F1 trên OWASP Benchmark Python đạt từ `0,90` trở lên | Đạt **`0,916`** (chạy tái lập **`0,917`**), điểm OWASP **`+88,9%`**, giảm 65,3% báo nhầm và tăng Recall lên `98,1%` | **Vượt mục tiêu** |
| 2 | Chỉ số F1 trên OWASP Benchmark Java đạt từ `0,80` trở lên | Đạt **`0,840`** (chạy tái lập **`0,841`**), điểm OWASP **`+60,2%`**, Recall đạt `97,1%` | **Vượt mục tiêu** |
| 3 | Cơ chế kiểm soát AI chống bịa đặt bằng chứng khi loại cảnh báo sai | Lớp chính sách đối chiếu trích dẫn hoạt động hiệu quả; mọi kết luận thiếu trích dẫn hợp lệ tự động giữ lại chờ duyệt | **Đạt** |
| 4 | Xây dựng bộ kỹ năng bảo mật đặc thù dự án kèm kiểm chứng ký hiệu | Hoàn thiện kho **`208` kỹ năng bảo mật** trong 6 bộ sưu tập kèm kiểm chứng ngược tên hàm AST | **Vượt mục tiêu** |
| 5 | Mở rộng khả năng phân tích đa ngôn ngữ thực tế | Hỗ trợ nhận diện và quét **12 nhóm ngôn ngữ & hạ tầng** với **447 luật Semgrep**, kiểm chứng chạy dự án `VCNAPP` với phần lõi `69,26` giây | **Đạt** |
| 6 | Nền tảng Web hoàn chỉnh và khả năng tự sửa lỗi qua cổng kiểm chứng | Hoàn thiện giao diện Web Light/Dark mode, đồng bộ CSDL 8 bảng, trợ lý Copilot và đạt **`9/9` bản vá vượt cổng kiểm chứng** trên VCNAPP | **Đạt** |
| 7 | Kiểm chứng ngoài tự nhiên trên `40` Python CVEs và `20` Java CVEs | Đã hoàn thành chấm thử nghiệm **`16` Python CVEs** (phát hiện 9/16 tổng, 2/16 sau tầng lọc khắt khe so với 1/16 của Semgrep); **chưa chạy xong 20 Java CVEs** | **Đạt một phần** |
| 8 | Tối thiểu `70` ca kiểm thử phần mềm đạt và độ phủ từ `80%` trở lên | Vượt số lượng test (**`90` ca đạt**, 1 bỏ qua), nhưng độ phủ chung dừng ở **`79%`** trên `5.575` dòng (do bổ sung nhiều API giao diện và CI mới ở tuần cuối) | **Gần đạt** |
| 9 | Đánh giá chấp nhận người dùng (`10` người tham gia, SUS từ `80` trở lên) | Đã soạn xong kịch bản đối chứng và bộ câu hỏi chuẩn SUS, nhưng **chưa thu thập số liệu chấm điểm từ người dùng thật** | **Chưa hoàn thành** |

### 8.2. Kế hoạch thực nghiệm người dùng (UAT) và thang đo SUS

Nhằm đo lường giá trị thực tế của sản phẩm đối với người dùng cuối chứ không chỉ dựa vào độ chính xác thuật toán trên tập benchmark, nhóm đã xây dựng chi tiết kịch bản đánh giá người dùng tại Phụ lục H theo phương pháp **thiết kế đối chứng trong cùng một chủ thể (within-subject design)**:

- **Đối tượng và quy mô mẫu dự kiến:** Từ 5 đến 10 lập trình viên hoặc sinh viên năm 3–4 ngành Công nghệ phần mềm có kinh nghiệm lập trình Python/Java.
- **Nhiệm vụ đánh giá đối chứng:** Mỗi người tham gia thẩm định **12 cảnh báo lỗ hổng** trích từ các dự án mẫu thực tế, chia làm 6 ca sử dụng báo cáo dạng bảng thô truyền thống của Semgrep và 6 ca sử dụng giao diện Web Aegis-SAST (có trích đoạn bằng chứng, chuỗi truyền dữ liệu nhiều bước, trợ lý Copilot và đề xuất bản vá). Với mỗi ca, người dùng thực hiện ba tác vụ: (T1) phân định lỗi thật hay báo nhầm; (T2) giải thích ngắn gọn đường đi dữ liệu từ nguồn tới điểm nhạy cảm; và (T3) đánh giá mức độ hợp lý của phương án sửa lỗi.
- **Thước đo định lượng và định tính:** Ghi nhận thời gian trung bình hoàn thành mỗi cảnh báo, tỷ lệ phán đoán chính xác so với đáp án chuẩn và chấm điểm mức độ hài lòng theo **thang đo khả năng sử dụng hệ thống SUS rút gọn** gồm 5 tiêu chí mức 1–5.
- **`[CHƯA CÓ SỐ LIỆU / CẦN BỔ SUNG MINH CHỨNG THỰC TẾ]`:** Đến thời điểm hoàn tất bản thảo này, quá trình lấy mẫu thực địa trên 5–10 người tham gia vẫn chưa được triển khai. Nhóm tuyệt đối không tự điền số liệu ước lượng và sẽ tổ chức thực hiện phiên đánh giá này để bổ sung kết quả trung thực vào Phụ lục H trước khi bảo vệ trước hội đồng.

### 8.3. Thảo luận ưu điểm và giới hạn thực tế

Nhìn tổng thể, điểm thành công lớn nhất của đề tài là chứng minh được rằng **trí tuệ nhân tạo trong bảo mật mã nguồn chỉ thực sự đáng tin cậy khi bị đóng khung trong các ràng buộc kỹ thuật phần mềm nghiêm ngặt**. Thay vì giao phó toàn bộ quyền phán đoán cho LLM, việc đặt cây cú pháp Tree-sitter, bộ luật Semgrep, đồ thị lời gọi, kiểm tra trích dẫn bằng chứng và cổng kiểm chứng bản vá hai lớp làm "hàng rào an toàn" giúp hệ thống vừa đạt độ chính xác cao trên các tập chuẩn OWASP, vừa tạo ra được giao diện trực quan gắn thẳng với quy trình Git/CI/CD của lập trình viên.

Ở chiều ngược lại, kết quả thực nghiệm trên 16 CVE Python thực tế cũng cho thấy bài toán phân tích tĩnh vẫn còn rất nhiều thách thức khi bước ra khỏi khuôn mẫu phòng thí nghiệm: trong các kho mã lớn có nhiều lớp trừu tượng và cấu hình phức tạp, nếu giữ ngưỡng lọc báo nhầm quá gắt dễ làm rơi một số lỗ hổng khó. Bên cạnh đó, việc gọi mô hình AI phân tích từng lô cảnh báo vẫn phụ thuộc nhất định vào tốc độ máy chủ suy luận GPU bên ngoài.

---

## CHƯƠNG 9. KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

### 9.1. Kết luận chung

Đồ án **Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST và Mô hình ngôn ngữ lớn nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn (Aegis-SAST)** đã hoàn thành trọn vẹn các mục tiêu cốt lõi đặt ra. Nhóm đã xây dựng thành công một hệ thống phân tích tĩnh lai từ tầng lõi thuật toán tới nền tảng web vận hành hoàn chỉnh, hỗ trợ nhận diện 12 nhóm ngôn ngữ và cấu hình hạ tầng, trang bị kho 208 kỹ năng bảo mật, áp dụng cơ chế thẩm định có bằng chứng kèm Cổng kiểm chứng bản vá hai lớp và đồng bộ quy trình tạo nhánh Git/Pull Request. Hệ thống đạt kết quả vượt mức cam kết trên cả hai bộ chuẩn OWASP Benchmark Python (`F1 = 0,916`) và Java (`F1 = 0,840`), vượt qua 90 ca kiểm thử tự động với 0 lỗi quy chuẩn Python, đồng thời vận hành thực tế trơn tru khi quét dự án đa ngôn ngữ VCNAPP (`71,5 MB`) trong 69,26 giây (lõi quét) với 9/9 bản vá vượt qua cổng kiểm định.

### 9.2. Đóng góp học thuật và kỹ thuật

1. **Về phương pháp kiểm soát ảo giác AI trong SAST:** Hiện thực hóa thành công cơ chế thẩm định bắt buộc có trích dẫn bằng chứng kết hợp chính sách tự động giữ lại cảnh báo khi trích dẫn không khớp vùng mã cung cấp, cùng kỹ thuật cô lập khối suy nghĩ nội tâm của mô hình suy luận sâu và kiểm chứng ngược tên hàm theo cây cú pháp AST.
2. **Về kỹ nghệ xây dựng hệ thống phần mềm hoàn chỉnh:** Tích hợp nhịp nhàng bộ phân tích AST liên tệp Python, tuyến web Java, 447 luật Semgrep đa ngôn ngữ, mô hình điều phối đa tác tử trên Đồ thị tri thức chia sẻ, cơ sở dữ liệu quan hệ 8 bảng và giao diện Web Next.js hỗ trợ trợ lý Copilot và quy trình tự động sửa lỗi Git an toàn.

### 9.3. Hạn chế còn tồn tại

1. Năng lực truy vết luồng dữ liệu xuyên nhiều tệp mới hoàn thiện sâu cho ngôn ngữ Python; ngôn ngữ Java hiện dừng ở phân tích nội hàm theo tuyến web và 10 ngôn ngữ mở rộng dựa trên phân tích AST đơn tệp qua bộ luật Semgrep.
2. Tập kiểm chứng thực địa ngoài tự nhiên mới đạt mức thí điểm 16 CVE Python (chưa hoàn thành toàn bộ mục tiêu 40 Python + 20 Java CVEs), và độ phủ kiểm thử tự động tổng thể đạt 79% (cần thêm các ca kiểm thử mô phỏng nhánh sửa lỗi và API mở rộng để vượt ngưỡng 80%, cũng như dọn 4 cảnh báo React Hook trên giao diện).
3. Chưa hoàn thành thu thập số liệu thực nghiệm người dùng UAT/SUS thực tế, chưa bổ sung ảnh chụp tab GitHub Actions chạy trên kho công khai và kết quả kiểm tra tỷ lệ trùng lặp chính thức từ phần mềm của Khoa.

### 9.4. Hướng phát triển tương lai

- **Mở rộng đồ thị lời gọi liên tệp đa ngôn ngữ:** Xây dựng bộ giải tham chiếu biểu tượng thống nhất dựa trên Tree-sitter cho TypeScript/JavaScript, Go và Java để nâng cao độ chính xác và khả năng phát hiện lỗ hổng xuyên tầng ở các ứng dụng doanh nghiệp lớn.
- **Tích hợp kiểm chứng động trong hộp cát cô lập (Isolated Witness Sandbox):** Bổ sung môi trường container Docker tách biệt giúp tự động chạy kịch bản kiểm thử đơn vị của dự án hoặc chạy thử mã khai thác kiểm chứng đối với các lỗ hổng mức Nghiêm trọng trước khi gợi ý gộp mã.
- **Hoàn thiện đánh giá quy mô lớn:** Tiếp tục mở rộng thử nghiệm đủ 40 Python CVEs cùng 20 Java CVEs, nâng độ phủ kiểm thử phần mềm lên trên 85% và tổ chức khảo sát đầy đủ trên 10–15 lập trình viên để thu thập điểm SUS thực tế.

---

## TÀI LIỆU THAM KHẢO

[1] Z. Li, S. Dutta, và M. Naik, "LLM-Assisted Static Analysis for Detecting Security Vulnerabilities," *International Conference on Learning Representations (ICLR) / arXiv:2405.17238*, 2025. (Hệ thống IRIS).

[2] C. Wang và cộng sự, "LLMDFA: Analyzing Dataflow in Code with Large Language Models," *Advances in Neural Information Processing Systems (NeurIPS) / arXiv:2402.10754*, 2024.

[3] G. Guo và cộng sự, "RepoAudit: An Autonomous LLM-Agent for Repository-Level Code Auditing," *arXiv preprint arXiv:2501.18160*, 2025.

[4] Y. Ding và cộng sự, "Vulnerability Detection with Code Language Models: How Far Are We?," *IEEE/ACM International Conference on Software Engineering (ICSE) / arXiv:2403.18624*, 2025.

[5] Y. Du và cộng sự, "Improving Factuality and Reasoning in Language Models through Multiagent Debate," *arXiv preprint arXiv:2305.14325*, 2023.

[6] X. Du và cộng sự, "Vul-RAG: Enhancing LLM-based Vulnerability Detection via Knowledge-level RAG," *arXiv preprint arXiv:2406.11147*, 2024.

[7] S. Yao và cộng sự, "ReAct: Synergizing Reasoning and Acting in Language Models," *International Conference on Learning Representations (ICLR) / arXiv:2210.03629*, 2023.

[8] OWASP Foundation, "OWASP Benchmark Project for Java and Python (v1.2)," *GitHub Repository*, 2024. [Trực tuyến]. Địa chỉ: https://owasp.org/www-project-benchmark/.

[9] OASIS Open, "Static Analysis Results Interchange Format (SARIF) Version 2.1.0," *OASIS Standard*, 2020.

[10] Semgrep Inc. & Tree-sitter Contributors, "Semgrep Static Analysis Engine Documentation & Tree-sitter Incremental Parsing System," 2025. [Trực tuyến]. Địa chỉ: https://semgrep.dev/docs/ và https://tree-sitter.github.io/.

---

## PHỤ LỤC

### Phụ lục A. Phiếu nhận xét của Giảng viên hướng dẫn và Giảng viên phản biện

- **`[CẦN BỔ SUNG KHI NỘP BẢN CỨNG]`:** Đính kèm bản quét hoặc bản in có chữ ký xác nhận của Giảng viên hướng dẫn **TS. Lê Vĩnh Thịnh** và Giảng viên phản biện theo đúng biểu mẫu quy định của Bộ môn Công nghệ Phần mềm — Khoa Công nghệ Thông tin, Trường Đại học Sư phạm Kỹ thuật TP.HCM.

### Phụ lục B. Tổng hợp lịch sử đóng góp và phân công trên Git

Tính đến ngày 10/12/2026, kho lưu trữ dự án trên nhánh chính ghi nhận tổng cộng **154 lượt cập nhật (commit)** trải đều qua quá trình nghiên cứu và hoàn thiện sản phẩm trong năm 2026 (tháng 02: 4 lượt; tháng 07: 10 lượt; tháng 08: 9 lượt; tháng 09: 21 lượt; tháng 10: 34 lượt; tháng 11: 55 lượt; tháng 12: 19 lượt). Tỷ lệ đóng góp được phân bổ rõ ràng:
- **Trần Hoàng Phúc Quân (23110146):** Đảm nhiệm kiến trúc lõi phân tích thế hệ thứ 3, cơ chế truy vết liên tệp Python, bộ lọc bằng chứng chống ảo giác, hệ thống benchmark chống rò rỉ nhãn, mở rộng động cơ đa ngôn ngữ 12 hệ sinh thái, thiết kế cơ sở dữ liệu 8 bảng, cổng kiểm chứng bản vá hai lớp kết hợp tạo nhánh Git và hoàn thiện hệ thống tài liệu tổng kết.
- **Phạm Thị Vân Ánh (23110076):** Đảm nhiệm thiết kế và xây dựng giao diện Web Dashboard hiện đại (hỗ trợ nền sáng và nền tối), tích hợp luồng hiển thị trực quan dữ liệu truy vết, bảng điều khiển tổng quan, trợ lý Copilot và phối hợp tinh chỉnh bộ quy tắc đánh giá Semgrep.
- **Nguyễn Lê Đức Tuệ (Hỗ trợ kỹ thuật):** Phối hợp thiết lập khung kiểm thử đối chứng trên tập benchmark OWASP và tài liệu đặc tả kiến trúc giai đoạn đầu.

*(Ghi chú minh bạch: Trong nhật ký kỹ thuật của Git có xuất hiện tài khoản cấu hình cục bộ tên dùng chung cho máy thử nghiệm trong giai đoạn nước rút đồng bộ máy chủ, phần vai trò thực tế của từng thành viên đã được đối chiếu đúng theo từng Pull Request và phân hệ đảm nhiệm như trên).*

### Phụ lục C. Cam kết liêm chính học thuật

- **`[CẦN KÝ TÊN KHI NỘP BẢN CỨNG]`:** Sinh viên thực hiện cam kết toàn bộ số liệu thực nghiệm, biểu đồ và nội dung trong tiểu luận được đo đạc trung thực từ hệ thống do nhóm tự thiết kế, xây dựng và kiểm chứng; trích dẫn đầy đủ các nghiên cứu tham khảo, bộ luật và gói kỹ năng mã nguồn mở đã sử dụng, đồng thời công khai trung thực mọi phần việc chưa hoàn tất.

### Phụ lục D. Khảo sát yêu cầu thực tế và phỏng vấn các bên liên quan

- **`[CHƯA CÓ SỐ LIỆU / CẦN BỔ SUNG MINH CHỨNG THỰC TẾ]`:** Tài liệu yêu cầu hiện tại được đúc kết từ phân tích nghiệp vụ đối chiếu các công cụ SAST thương mại/mã nguồn mở và góp ý trong nhóm phát triển. Nếu hội đồng yêu cầu bổ sung minh chứng khảo sát đầu vào, nhóm cần thu thập đủ biên bản phỏng vấn hoặc phiếu khảo sát nhu cầu người dùng thực tế để đính kèm vào phụ lục này.

### Phụ lục E. Bộ 10 quy ước lập trình của dự án

Toàn bộ thành viên phát triển tuân thủ thống nhất 10 quy ước kỹ thuật sau nhằm bảo đảm độ sạch và tính an toàn của kho mã nguồn:
1. Áp dụng tự động công cụ kiểm tra quy chuẩn Ruff cho toàn bộ mã nguồn Python và ESLint kết hợp TypeScript cho phần giao diện web.
2. Mọi dữ liệu trao đổi giữa các tầng phân tích đều đi qua mô hình kiểm định kiểu chặt chẽ để ngăn lỗi sai lệch định dạng.
3. Nghiêm cấm tuyệt đối việc đọc thông tin nhãn đáp án ở bất kỳ bước chọn lộ trình hoặc tổng hợp tri thức nào trong chế độ đánh giá benchmark.
4. Mọi kết luận bác bỏ cảnh báo do AI đưa ra bắt buộc phải có trích dẫn vị trí mã nguồn nằm trong vùng bằng chứng đã cung cấp; trường hợp sai lệch phải tự động giữ lại chờ con người xem.
5. Luôn cô lập phần suy nghĩ nội tâm của mô hình suy luận sâu khỏi kết quả cấu trúc đầu ra và không lưu giữ phản hồi bị cắt dở vào bộ nhớ đệm.
6. Không lưu khóa bí mật dưới dạng chữ rõ trong mã nguồn theo dõi; mọi thông tin nhạy cảm nạp từ biến môi trường và bị che mờ trong thông báo lỗi.
7. Tách biệt rạch ròi tầng truy xuất cơ sở dữ liệu với tầng xử lý nghiệp vụ và điều phối API.
8. Bảo toàn nguyên trạng chú thích giải thích và tài liệu kỹ thuật hiện có khi chỉnh sửa các phần mã không liên quan.
9. Mọi bản vá tự động phải vượt qua kiểm tra cú pháp và kiểm tra loại bỏ mẫu lỗ hổng tại Cổng kiểm chứng hai lớp trước khi mở cho người dùng duyệt tạo nhánh Git.
10. Mọi số liệu đưa vào tài liệu báo cáo phải đối chiếu trực tiếp từ kết quả chạy kiểm thử hoặc thực nghiệm thật, tuyệt đối không suy đoán hay làm tròn thiếu căn cứ.

### Phụ lục F. Chi tiết phân tích số liệu kiểm thử và Benchmark

Phụ lục này tóm lược đầy đủ các bộ số liệu thực nghiệm đã chạy trên nhánh mã nguồn hoàn thiện cuối:
- **Kiểm thử phần mềm tự động:** Chạy trên toàn bộ bộ kiểm thử thế hệ thứ ba đạt **90 ca thành công, 1 ca bỏ qua có điều kiện** trong `399,64` giây; độ phủ đạt **79%** trên `5.575` dòng lệnh thực thi của máy chủ Python.
- **OWASP Benchmark Python (887 tình huống):** Đạt 316 ca đúng (TP), 52 cảnh báo nhầm (FP), 6 ca bỏ sót (FN); Precision `85,9%`, Recall `98,1%`, F1 `0,916` (lần chạy tái lập `0,917`), Accuracy `93,5%` (`829/887`), điểm OWASP `+88,9%` (`+89,1%`). Giảm `65,3%` báo nhầm so với 150 FP của Semgrep gốc.
- **OWASP Benchmark Java (1.931 tình huống):** Đạt 976 ca đúng (TP), 342 cảnh báo nhầm (FP), 29 ca bỏ sót (FN); Precision `74,1%`, Recall `97,1%`, F1 `0,840` (lần chạy tái lập `0,841`), Accuracy `80,8%` (`1.560/1.931`), điểm OWASP `+60,2%` (`+60,3%`).
- **Thử nghiệm biến đổi mã giữ hành vi (100 ca Python):** Mức gốc L0 đạt độ chính xác `93,5%`, mức biến đổi tên biến L1 đạt `94,7%`, mức biến đổi cấu trúc điều khiển L2 giữ nguyên `94,7%`.
- **Thử nghiệm 16 lỗ hổng CVE Python thực tế:** Hệ thống phát hiện được `9/16` CVE ở tầng đề cử mở rộng và giữ lại `2/16` sau tầng lọc khắt khe (phân nhóm độ khó: 7 nhóm A, 7 nhóm B, 2 nhóm C, 0 nhóm D), vượt trội so với mức `1/16` của Semgrep độc lập; trung vị số cảnh báo thô trước thẩm định là 273 cảnh báo mỗi kho mã.

### Phụ lục G. Tóm tắt hạ tầng CI/CD và đóng gói sản phẩm

Hệ thống cung cấp sẵn hai bộ cấu hình tự động hóa tiêu chuẩn trong kho lưu trữ:
- **Quy trình kiểm định GitHub Actions:** Gồm hai nhánh thực thi song song trên nền Ubuntu mới nhất mỗi khi đẩy mã hoặc mở Pull Request — nhánh Backend (Python 3.11, kiểm tra quy chuẩn Ruff và chạy toàn bộ bộ kiểm thử có đo độ phủ) và nhánh Frontend (Node.js 20, cài gói từ tệp khóa, chạy ESLint và biên dịch thử ứng dụng Next.js).
- **Cấu hình Docker Compose:** Điều phối ba container chạy đồng thời gồm Redis 7 (hàng đợi), máy chủ FastAPI kèm công cụ Semgrep, 447 luật bảo mật và 208 kỹ năng (cổng 8000), cùng ứng dụng giao diện web Next.js (cổng 3000) liên kết vùng lưu trữ dữ liệu bền vững.
- **`[CẦN BỔ SUNG]`:** Ảnh chụp lịch sử chạy thành công thực tế trên giao diện tab GitHub Actions khi kích hoạt trên kho mã công khai.

### Phụ lục H. Kịch bản thực nghiệm người dùng (UAT) và phiếu chấm điểm SUS

Quy trình đánh giá thực nghiệm người dùng đối chứng thiết kế gồm 3 tác vụ thực hành trên 12 mẫu cảnh báo (6 mẫu đọc kết quả thô Semgrep, 6 mẫu dùng giao diện Web Aegis-SAST):
- **Tác vụ T1:** Xác định cảnh báo là lỗ hổng thật hay cảnh báo nhầm và ghi nhận thời gian ra quyết định.
- **Tác vụ T2:** Xác định đúng điểm nhận dữ liệu vào và điểm thực thi nhạy cảm cùng các hàm trung gian.
- **Tác vụ T3:** Đánh giá bản vá gợi ý của AI về tính chính xác và mức độ sẵn sàng áp dụng vào mã nguồn.

Sau khi hoàn thành, người tham gia chấm điểm trải nghiệm theo **5 câu hỏi thang đo SUS (từ 1 — Hoàn toàn không đồng ý tới 5 — Hoàn toàn đồng ý)**:
1. Việc hiển thị sẵn đoạn mã bằng chứng cắt lát và đường đi dữ liệu giúp tôi xác định đúng lỗi nhanh hơn cách xem bảng cảnh báo thông thường.
2. Các trích dẫn vị trí dòng mã đi kèm giải thích của AI mang lại sự tin tưởng rõ ràng để tôi ra quyết định xử lý.
3. Bố cục giao diện Web, bộ lọc lỗi và hộp thoại hỏi đáp Copilot dễ làm quen và thao tác thuận tiện.
4. Tính năng gợi ý sửa lỗi tự động đã qua cổng kiểm chứng mang lại giá trị thiết thực trong công việc lập trình.
5. Tôi sẵn sàng tích hợp công cụ này vào quy trình rà soát mã nguồn hoặc CI/CD của nhóm phát triển.

- **`[CHƯA CÓ SỐ LIỆU / CẦN BỔ SUNG MINH CHỨNG THỰC TẾ]`:** Bảng tổng hợp thời gian xử lý, độ chính xác từng người dùng và điểm SUS trung bình từ 5–10 người tham gia cần được bổ sung sau khi tổ chức chạy thực nghiệm chính thức.

### Phụ lục I. Báo cáo kiểm tra tỷ lệ trùng lặp tài liệu

- **`[CẦN BỔ SUNG MINH CHỨNG THỰC TẾ]`:** Tại thời điểm bàn giao bản thảo này, tài liệu chưa được gửi qua hệ thống kiểm tra độ trùng lặp chính thức của Trường hoặc Khoa (Turnitin / công cụ kiểm định học thuật). Nhóm cần xuất bản báo cáo PDF từ hệ thống kiểm tra của Khoa sau khi hoàn chỉnh bản Word để đính kèm vào phụ lục này.

### Phụ lục J. Nhật ký sử dụng trí tuệ nhân tạo có kiểm soát

Trong suốt quá trình thực hiện đồ án, nhóm tuân thủ nguyên tắc **sử dụng AI như trợ lý kỹ thuật có con người kiểm chứng**, tuyệt đối không sao chép mù quáng mã nguồn hoặc kết quả sinh ra mà không chạy kiểm thử xác minh:
- **Giai đoạn nghiên cứu và tinh chỉnh lõi (15/11/2026 – 28/11/2026):** Toàn bộ **106 lượt hỏi đáp gốc** cùng dấu thời gian thực tế đã được lưu trữ đầy đủ trong tệp nhật ký minh chứng của kho dự án. Các câu lệnh tập trung vào việc rà soát thiết kế gói bằng chứng, phát hiện và vá lỗi rò rỉ nhãn OWASP, xử lý lỗi mô hình Qwen 3 khi phản hồi bị cắt ngang, viết thêm các ca kiểm thử biên an toàn và đối chiếu số liệu báo cáo thực nghiệm. Tại dòng thứ 51 của nhật ký thô từng xuất hiện một chuỗi khóa thử nghiệm đã được nhóm phát hiện và ẩn đi kịp thời.
- **Giai đoạn hoàn thiện sản phẩm đa ngôn ngữ, giao diện và tài liệu (01/12/2026 – 10/12/2026):** Sử dụng AI hỗ trợ kiểm tra tái cấu trúc giao diện web sang mô hình vận hành doanh nghiệp, rà soát bổ sung bộ luật đa ngôn ngữ cho Semgrep, sửa lỗi giao tiếp trong bộ sinh bản vá, chạy kiểm thử lại toàn bộ hệ thống và hỗ trợ biên tập bản báo cáo tổng kết. Mọi thay đổi mã đều đã được kiểm chứng bằng bộ kiểm thử tự động, trình kiểm tra quy tắc tĩnh và chạy thực nghiệm trên dự án thật `VCNAPP`.

### Phụ lục K. Danh mục toàn bộ hình ảnh kiến trúc và giao diện lưu trữ

Hệ thống minh họa trực quan trong tiểu luận bao gồm **12 hình ảnh** độ phân giải cao lưu trữ đồng bộ trong thư mục minh chứng báo cáo của kho mã nguồn:
- **7 sơ đồ kỹ thuật kiến trúc & quy trình:** Sơ đồ quy trình nghiệp vụ (`Hình 3.1`), Sơ đồ ngữ cảnh (`Hình 4.1`), Sơ đồ thành phần kiến trúc (`Hình 4.2`), Sơ đồ thực thể kết hợp 8 bảng (`Hình 4.3`), Sơ đồ tuần tự xử lý (`Hình 4.4`), Sơ đồ triển khai Docker (`Hình 4.5`) và Sơ đồ quy trình CI/CD (`Hình 7.1`).
- **5 ảnh chụp màn hình giao diện thực tế (`1440×900`, nền sáng):** Tổng quan an ninh (`Hình 5.1`), Quản trị lỗ hổng và truy vết (`Hình 5.2`), Tác tử bảo mật tự trị (`Hình 5.3`), Trung tâm CI/CD và tự động mở PR (`Hình 5.4`) và Báo cáo kiểm toán (`Hình 5.5`).
