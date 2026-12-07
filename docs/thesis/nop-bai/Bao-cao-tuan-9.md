# BÁO CÁO TUẦN 9: HOÀN THIỆN HỆ THỐNG ĐA NGÔN NGỮ, TỰ ĐỘNG VÁ LỖI VÀ GIAO DIỆN QUẢN TRỊ

**Đề tài:** Aegis-SAST — Hệ thống phân tích mã nguồn tĩnh kết hợp trí tuệ nhân tạo giảm báo nhầm và hỗ trợ vá lỗi bảo mật  
**Thời gian thực hiện:** 01/12/2026 đến 07/12/2026  
**Nhóm thực hiện:** [Họ tên 1], [Họ tên 2], [Họ tên 3]  
**Giảng viên hướng dẫn:** [Điền tên thầy/cô]  

---

## 1. Mục tiêu của tuần 9

Ở tuần 8, nhóm em đã hoàn tất chấm điểm trên tập kiểm thử OWASP Benchmark cho Python và Java. Tuy nhiên khi đưa hệ thống vào quét thử một dự án thực tế có nhiều loại mã nguồn khác nhau, nhóm em nhận thấy ba hạn chế lớn cần giải quyết ngay:

1. **Hệ thống mới chỉ quét được Python và Java**, nên khi gặp một dự án thực tế có cả giao diện web (TypeScript/JavaScript), dịch vụ viết bằng Go, hoặc tệp cấu hình triển khai (Dockerfile, Kubernetes) thì bỏ sót hoàn toàn các lỗ hổng ở những phần này.
2. **Tốc độ quét dự án lớn còn chậm và dễ bị nhiễu**, do quét lẫn cả các tệp kiểm thử tự động (unit test) và xử lý kiểm tra AI tuần tự chậm.
3. **Mới dừng ở mức phát hiện lỗi, chưa hỗ trợ người dùng sửa lỗi trọn vẹn**, và giao diện web còn rời rạc giữa các màn hình quản lý báo cáo, điều tra lỗ hổng và tích hợp quy trình phát triển phần mềm (CI/CD).

Vì vậy, mục tiêu của tuần 9 là hoàn thiện trọn vẹn sản phẩm web theo đúng quy trình vận hành thực tế: **tải mã nguồn lên → quét đa ngôn ngữ → AI lọc báo nhầm → AI đề xuất bản vá đã kiểm tra an toàn → người dùng duyệt để lưu vào Git hoặc tạo yêu cầu gộp mã (Pull Request) → xuất báo cáo chuẩn**.

---

## 2. Các công việc đã hoàn thành trong tuần

### 2.1. Mở rộng quét đa ngôn ngữ và tối ưu tốc độ xử lý
- **Mở rộng từ 2 ngôn ngữ lên 12 nhóm ngôn ngữ và tệp cấu hình:** Bên cạnh lõi phân tích sâu cho Python và Java đã có, nhóm em bổ sung bộ dò đa ngôn ngữ hỗ trợ thêm TypeScript/React, JavaScript/Node.js, Go, PHP, C, C++, C#, Ruby, Rust, các tệp hạ tầng (Dockerfile, Kubernetes YAML, Terraform) và bộ dò khóa bí mật bị lộ trong mã nguồn (mật khẩu, khóa API nhúng cứng).
- **Tự động lọc nhiễu tệp kiểm thử:** Hệ thống tự nhận diện và loại bỏ các cảnh báo sinh ra từ thư mục kiểm thử mẫu để tập trung vào mã nguồn chạy thật.
- **Tăng tốc độ phân loại bằng AI:** Chuyển cơ chế kiểm tra bằng mô hình ngôn ngữ sang chạy song song nhiều luồng (6 luồng cùng lúc thay vì 2 luồng), ưu tiên kiểm tra các lỗi mức Nghiêm trọng và Cao trước, giúp rút ngắn thời gian quét dự án lớn từ hơn 10 phút xuống chỉ còn hơn 1 phút.

### 2.2. Xây dựng luồng tự động đề xuất bản vá và kiểm chứng an toàn
- Thay vì chỉ báo vị trí lỗi cho lập trình viên tự tìm cách sửa, hệ thống nay cho phép bấm một nút để **mô hình AI đọc trực tiếp đoạn mã nguồn xung quanh vị trí lỗi và đề xuất đoạn mã sửa tối giản**.
- **Cổng kiểm tra bản vá tự động:** Trước khi hiển thị cho người dùng, mỗi bản vá đều phải vượt qua hai bước kiểm tra tự động: (1) kiểm tra cú pháp đảm bảo mã nguồn sau khi sửa không bị lỗi biên dịch, và (2) kiểm tra lại đảm bảo mẫu lỗ hổng ban đầu đã thực sự được loại bỏ.
- **Quyền duyệt thuộc về con người:** Người dùng xem trực quan phần mã thêm/xóa (dạng đối chiếu xanh/đỏ). Nếu đồng ý, chỉ cần bấm nút để hệ thống tự tạo một nhánh riêng an toàn trên Git, lưu bản sửa (commit) hoặc mở Pull Request lên GitHub — tuyệt đối không ghi đè trực tiếp lên nhánh chính của dự án.

### 2.3. Chuẩn hóa lưu trữ dữ liệu và tích hợp tác tử tự trị (Autonomous Agent)
- **Thống nhất một kho lưu trữ duy nhất:** Mọi lượt quét (dù tải tệp nén, dán đường dẫn Git, quét tự động qua CI/CD hay chạy bằng tác tử AI) đều được lưu tập trung vào cơ sở dữ liệu cùng đầy đủ báo cáo chuẩn SARIF, Markdown và JSON. Khi người dùng chuyển trang hay tải lại trình duyệt, toàn bộ lịch sử quét và bản vá đều được giữ nguyên.
- **Nâng cấp tác tử kiểm toán tự trị:** Tích hợp kho **208 bộ hướng dẫn kỹ năng bảo mật** (từ các bộ chuẩn mã nguồn mở uy tín như Trail of Bits, Anthropic Security, Cloudflare Audit...) giúp tác tử AI vừa có thể tự lập kế hoạch tìm lỗi theo yêu cầu tiếng tự nhiên của người dùng, vừa cho phép hỏi đáp trực tiếp về kết quả quét (ví dụ: *"Những tệp nào rủi ro nhất?"*, *"Nên sửa lỗi nào trước?"*).

### 2.4. Hoàn thiện giao diện quản trị Web (Chế độ Sáng & Tối)
- Hoàn thiện và đồng bộ bản thiết kế giao diện mới cho toàn bộ 9 màn hình chức năng (Tổng quan an ninh, Tác tử tự trị, Danh sách lỗ hổng, Quét mã nguồn, Trình duyệt mã, Tích hợp CI/CD & Duyệt bản vá, Báo cáo kiểm toán, Quản lý nhóm & quyền truy cập, Cài đặt).
- Khắc phục triệt để các lỗi hiển thị trên màn hình máy tính (tràn bảng ngang, chữ khó đọc khi chuyển chế độ Sáng/Tối, nút quay lại ở trang chi tiết lỗ hổng, hiển thị bảng kết quả trong khung trò chuyện AI).
- Toàn bộ mã nguồn đã được rà soát, kiểm thử tự động và đồng bộ sạch sẽ lên nhánh chính của kho lưu trữ GitHub.

---

## 3. Kết quả quét thực tế trên dự án đa ngôn ngữ

Để kiểm chứng hiệu quả thực tế ngoài bộ dữ liệu mẫu, nhóm em thử nghiệm quét một dự án ứng dụng thực tế đa ngôn ngữ có tên **VCNAPP** (dung lượng 71,5 MB, gồm 1.874 tệp hỗn hợp cả Python, TypeScript/React, Go, Dockerfile và Kubernetes), cùng 2 dự án kiểm chuẩn nhỏ hơn (`demo-vuln-app` và `cross_file_rce`).

### 3.1. So sánh hiệu quả trên dự án thật VCNAPP (Trước và Sau nâng cấp tuần 9)

| Tiêu chí đánh giá | Trước nâng cấp (chỉ quét Python) | Sau nâng cấp tuần 9 (Đa ngôn ngữ + AI song song) | Mức cải thiện |
|---|---:|---:|---|
| Số tệp mã nguồn phân tích được | 134 tệp | **287 tệp** (134 Python, 80 TypeScript, 58 cấu hình hạ tầng, 13 JS, 2 Go) | **Tăng 114% độ phủ** |
| Tổng thời gian quét và lọc AI | Hơn 10 phút | **73,7 giây** | **Nhanh hơn khoảng 8 lần** |
| Số cảnh báo nhiễu từ tệp kiểm thử được loại sớm | 0 | **54 cảnh báo** | Giảm nhiễu ngay từ đầu |
| Số báo nhầm được AI tự động loại bỏ | Chưa tách rõ | **41 cảnh báo** (có trích dẫn mã chứng minh) | Giảm mạnh công sức rà soát |
| Số lỗ hổng cần xử lý phát hiện được | 93 lỗi (3 Nghiêm trọng) | **300 lỗi (39 Nghiêm trọng, 201 Cao, 57 Trung bình, 3 Thấp)** | Phát hiện thêm **36 lỗi Nghiêm trọng** ở nhiều ngôn ngữ |

**Các lỗ hổng thực tế nổi bật đã được AI xác nhận trên nhiều lớp của dự án VCNAPP:**
- **Dịch vụ viết bằng Go (Mức Nghiêm trọng):** Lỗ hổng chèn lệnh hệ điều hành (CWE-78) do nối trực tiếp đầu vào người dùng vào lệnh chạy shell.
- **Giao diện viết bằng TypeScript/React (Mức Cao):** Lỗ hổng chèn mã kịch bản XSS (CWE-79) do hiển thị trực tiếp chuỗi HTML chưa lọc.
- **Tệp hạ tầng Dockerfile và Kubernetes (Mức Cao):** Lộ thông tin nhạy cảm nhúng cứng trong Dockerfile (CWE-798) và cấu hình container chạy với đặc quyền quản trị cao nhất (CWE-250).
- **Dịch vụ viết bằng Python (Mức Nghiêm trọng/Cao):** Lỗ hổng chèn câu lệnh SQL (CWE-89) và truy cập đường dẫn tệp không an toàn (CWE-22).

### 3.2. Kết quả thử nghiệm tính năng AI tự động đề xuất bản vá

Khi chạy tính năng tự động đề xuất bản vá cho các lỗi đã xác nhận trên dự án VCNAPP:
- Hệ thống đã sinh thành công **9 bản vá hoàn chỉnh** đưa vào hàng đợi chờ người dùng duyệt (gồm cả lỗi trên mã nguồn Go, Python và tệp cấu hình Kubernetes).
- **Cả 9/9 bản vá (100%) đều vượt qua cổng kiểm tra cú pháp và kiểm tra xóa mẫu lỗ hổng**, sẵn sàng để người dùng xem đối chiếu mã và bấm duyệt tạo nhánh sửa lỗi.

---

## 4. Tổng hợp kết quả chấm chuẩn (OWASP Benchmark) và mức cải thiện

Nhóm em tổng hợp lại bảng đối chiếu hiệu năng của Aegis-SAST so với công cụ quét tĩnh truyền thống (Semgrep dùng cùng bộ luật) trên hai tập kiểm thử độc lập của **OWASP Benchmark** (mọi lượt chạy đều hoàn thành không có lỗi gọi dịch vụ AI):

| Bộ dữ liệu và cấu hình | Số tình huống | Báo đúng | Báo nhầm | Bỏ sót | Độ chính xác (Precision) | Độ phủ (Recall) | Điểm F1 | Điểm OWASP (TPR − FPR) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Python** — Semgrep truyền thống (không lọc) | 887 | 104 | 150 | 218 | 40,9% | 32,3% | 0,361 | — |
| **Python** — Semgrep + lọc bằng AI | 887 | 104 | 27 | 218 | 79,4% | 32,3% | 0,459 | — |
| **Python** — Semgrep + phân tích luồng dữ liệu (chưa lọc AI) | 887 | 316 | 326 | 6 | 49,2% | 98,1% | 0,656 | — |
| **Python — Aegis-SAST hoàn chỉnh (Lần 1)** | **887** | **316** | **52** | **6** | **85,9%** | **98,1%** | **0,916** | **+88,9%** |
| **Python — Aegis-SAST hoàn chỉnh (Chạy tái lập lần 2)** | 887 | 316 | 51 | 6 | 86,1% | 98,1% | **0,917** | **+89,1%** |
| **Java — Aegis-SAST hoàn chỉnh (Lần 1)** | **1.931** | **976** | **342** | **29** | **74,1%** | **97,1%** | **0,840** | **+60,2%** |
| **Java — Aegis-SAST hoàn chỉnh (Chạy tái lập lần 2)** | 1.931 | 975 | 340 | 30 | 74,1% | 97,0% | **0,841** | **+60,3%** |

**Nhận xét về mức cải thiện:**
- **Giảm mạnh báo nhầm:** Trên tập Python, Aegis-SAST giảm **65,3%** số cảnh báo nhầm so với Semgrep truyền thống (từ 150 xuống 52 ca) và loại bỏ tới **84,0%** số cảnh báo nhầm phát sinh từ bước theo dõi luồng dữ liệu (từ 326 xuống 52 ca) mà **không làm mất lỗ hổng thật nào**.
- **Tăng vượt trội độ phủ và điểm tổng hợp:** Tỷ lệ phát hiện đúng lỗ hổng (Recall) tăng từ **32,3% lên 98,1%**, đẩy chỉ số **F1 từ 0,361 lên 0,916**.
- **Độ ổn định và độ bền cao:** Khi chạy lặp lại, kết quả chỉ chênh lệch tối đa 1–2 ca trên gần 2.000 tình huống. Trong phép thử biến đổi mã nguồn (xóa toàn bộ chú thích và đổi tên tất cả biến cục bộ trên 100 ca), điểm F1 vẫn giữ vững ở mức **0,947** (không bị tụt điểm).
- **Kiểm thử chất lượng hệ thống phần mềm:** Toàn bộ bộ kiểm thử tự động cho các chức năng mới (tự động vá lỗi, tạo nhánh Git, tích hợp webhook, tác tử tự trị, quét đa ngôn ngữ) đều đạt **100%**, giao diện web biên dịch **0 lỗi** và kiểm tra thực tế trên trình duyệt đạt **0 lỗi hệ thống**.

---

## 5. Minh chứng giao diện Web thực tế

### Hình 1. Màn hình Tổng quan an ninh (Security Overview)
Hiển thị điểm an ninh tổng thể, số lượng lỗi theo mức độ nghiêm trọng, số lỗi AI đã xác nhận, số báo nhầm AI đã lọc, biểu đồ xu hướng qua các lần quét, phân bổ nhóm lỗi phổ biến (CWE) và danh sách các tệp rủi ro nhất.

![Hình 1. Màn hình Tổng quan an ninh (Security Overview)](screenshots/01-dashboard-overview.png)

### Hình 2. Màn hình Quản trị lỗ hổng và phân loại (Issues & Triage)
Cho phép chọn từng dự án và lịch sử lượt quét, lọc nhanh theo mức độ/loại lỗi/trạng thái, xem chi tiết đường đi dữ liệu của từng lỗi và bấm nút để AI tự động đề xuất bản vá cho toàn bộ các lỗi cần xử lý.

![Hình 2. Màn hình Quản trị lỗ hổng và phân loại (Issues & Triage)](screenshots/02-issues-triage.png)

### Hình 3. Màn hình Tác tử bảo mật tự trị (Autonomous Security Agent)
Tích hợp 208 kỹ năng bảo mật, hỗ trợ hai chế độ ngay trên cùng một khung làm việc rộng rãi: giao nhiệm vụ cho tác tử tự quét mã nguồn và hỏi đáp trực tiếp về kết quả quét hiện tại.

![Hình 3. Màn hình Tác tử bảo mật tự trị (Autonomous Security Agent)](screenshots/03-autonomous-agent.png)

### Hình 4. Màn hình Tích hợp CI/CD và Hàng đợi duyệt bản vá AI (CI/CD & Auto-Fix PR)
Hiển thị quy trình vận hành 3 bước rõ ràng, hàng đợi các bản vá do AI đề xuất đã vượt qua cổng kiểm tra an toàn kèm phần đối chiếu mã xanh/đỏ trực quan và các nút duyệt để lưu vào Git hoặc mở Pull Request.

![Hình 4. Màn hình Tích hợp CI/CD và Hàng đợi duyệt bản vá AI](screenshots/04-cicd-autofix-pr.png)

### Hình 5. Màn hình Báo cáo kiểm toán (Audit Reports)
Quản lý tập trung toàn bộ lịch sử báo cáo từ cơ sở dữ liệu, hiển thị ngôn ngữ phát hiện, phân bổ mức độ nghiêm trọng và cho phép tải nhanh các định dạng báo cáo tiêu chuẩn (SARIF, Markdown, JSON và tệp vá lỗi).

![Hình 5. Màn hình Báo cáo kiểm toán (Audit Reports)](screenshots/05-audit-reports.png)

---

## 6. Hạn chế nhìn nhận thẳng thắn và kế hoạch tuần tiếp theo

### Các điểm còn hạn chế
- **Phân tích luồng dữ liệu xuyên nhiều tệp** hiện mới phát huy sâu nhất ở **Python**. Với **Java**, hệ thống mới theo dõi trong phạm vi một phương thức nên tỷ lệ báo nhầm trên OWASP Java còn cao (36,9%, điểm OWASP +60,2%). Với các ngôn ngữ mới mở rộng (Go, TypeScript, PHP, C/C++, hạ tầng), hệ thống chủ yếu kết hợp dò mẫu đa ngôn ngữ với kiểm định bằng AI.
- **Với các lỗ hổng phức tạp cần sửa đổi kiến trúc trên nhiều tệp cùng lúc**, mô hình AI hiện tại sẽ chủ động bỏ qua và ghi rõ lý do thay vì sinh ra bản vá thiếu an toàn.
- **Trên tập lỗ hổng thực tế (CVE)** đã thử nghiệm ở tuần 8, độ phủ còn thấp hơn nhiều so với bộ chuẩn OWASP do nhiều lỗi nằm ở logic nghiệp vụ sâu chứ không chỉ là mẫu gọi hàm nguy hiểm.

### Kế hoạch tuần tiếp theo
1. Mở rộng phân tích luồng dữ liệu liên phương thức cho **Java** nhằm kéo giảm tỷ lệ báo nhầm và nâng điểm OWASP Java.
2. Đánh giá định lượng chất lượng bản vá tự động bằng cách chạy kiểm thử đơn vị (unit test) trong môi trường hộp cát cô lập (Docker) sau khi áp dụng bản vá AI.
3. Chuẩn bị kịch bản trình diễn thực tế toàn trình (tải mã nguồn → quét đa ngôn ngữ → AI lọc báo nhầm → AI vá lỗi → duyệt tạo Pull Request) phục vụ buổi bảo vệ.
