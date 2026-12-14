# Lõi ReAct, kỹ năng kiểm toán và đóng góp nghiên cứu

Ngày 13/12/2026. Mục tiêu của Aegis là tìm lỗ hổng thật, giảm FP và điều tra CVE bằng vòng quan sát, đặt giả thuyết, gọi công cụ và cập nhật bằng chứng. Lõi nhiều tác tử, công cụ đọc mã, đồ thị và lưu phiên đã có trong kho.

## 1. Khảo sát các nguồn người dùng gửi

| Nguồn chính thức | Điều có thể học | Cách dùng trong Aegis |
|---|---|---|
| https://github.com/elementalsouls/Claude-BugHunter | Tổ chức kỹ năng theo họ lỗi và giai đoạn săn lỗi | Tách hướng dẫn tìm dấu hiệu, kiểm tra điều kiện và xác nhận tác động |
| https://github.com/awarexone/Agentic-Bug-Hunter | Quy trình recon, tìm lỗi, xác minh và báo cáo, có giao diện MCP theo mô tả dự án | Thiết kế công cụ có đầu vào rõ và lưu dấu vết các bước |
| https://github.com/cloudflare/security-audit-skill | Ranh giới tin cậy, rà mã theo đơn vị và kiểm chứng phát hiện | Gắn cảnh báo với chủ thể, tài nguyên, đường đi và tác động cụ thể |
| https://github.com/lufox-digital/security-audit-skill | Kho được chuyển hướng từ netresearch, hướng tới audit PHP | Tham khảo danh mục kiểm tra theo ngôn ngữ, mức hỗ trợ PHP của Aegis cần được đánh giá riêng |
| https://github.com/cdmx-in/security-review | Điều phối scanner và xác minh lại từ mã nguồn | Giữ nguồn tạo ứng viên và lý do loại hoặc giữ |

Đã mở trang kho của các nguồn, nội dung SKILL.md của Cloudflare và mô tả công khai của cdmx-in. Đây là khảo sát định hướng, chưa phải đánh giá độc lập hiệu quả của các công cụ. Các hướng dẫn mới của Aegis được viết cho API và mô hình dữ liệu hiện có. Số lượng kỹ năng và tuyên bố hiệu quả của nguồn ngoài cần đo lại khi đưa vào bài.

Năm kho nguồn đã được tải bản nông vào `refs/external_skills/` để registry quét tài liệu Markdown: `claude-bughunter`, `agentic-bug-hunter`, `cloudflare-security-audit`, `lufox-security-audit` (nguồn thay cho liên kết netresearch) và `cdmx-security-review`. Mã thực thi bên ngoài không được chạy tự động; chỉ nội dung hướng dẫn được dùng làm ngữ cảnh.

## 2. Khoảng trống thực tế đã sửa

Trước thay đổi, AutonomousOrchestrator chọn tên kỹ năng và ghi sự kiện kích hoạt. Investigator chưa nhận nội dung các tệp đó trong lời nhắc. Hiện `aegis/skills/runtime.py` chọn và nạp nội dung theo ngân sách ký tự, giữ dấu vân tay SHA-256, ghi việc bị cắt và chuyển nội dung tới Investigator; Explorer cũng nhận cùng ngữ cảnh. Khi không có chỉ dẫn riêng, Explorer được chạy một lượt với mục tiêu tự rà toàn bộ mã, nên hệ thống không còn phụ thuộc vào việc người vận hành phải nêu trước loại lỗi.

Hai kỹ năng đã viết là `skills/aegis-evidence-audit/SKILL.md` cho lần dữ liệu và bác bỏ FP, cùng `skills/aegis-cve-research/SKILL.md` cho advisory, phiên bản, bản vá và biến thể. Các kỹ năng là hướng dẫn cho tác tử thu thập bằng chứng. Chúng không phải bằng chứng của một lỗ hổng.

## 3. Đề xuất đóng góp để kiểm chứng

**Điều phối công cụ và kỹ năng theo nghĩa vụ bằng chứng dưới ngân sách cố định.** Mỗi giả thuyết đi kèm các câu hỏi chưa giải được, gồm đầu vào có kiểm soát được, lời gọi có tới sink, dữ liệu có đổi giá trị, guard có chi phối mọi đường, và tác động có quan sát được. Planner chọn kỹ năng và công cụ theo câu hỏi còn thiếu. Mỗi lượt ghi câu hỏi, hành động, bằng chứng mới, kết quả kiểm tra và ngân sách còn lại.

Sự mới cần khảo sát thêm trong công trình liên quan. Giả thuyết nghiên cứu là cách chọn này tìm được nhiều lỗi thật hơn với cùng số token so với chọn kỹ năng theo từ khóa hoặc đưa mọi hướng dẫn vào prompt. Một giả thuyết khác là việc yêu cầu bằng chứng cho từng điều kiện giúp giảm số kết luận sai mà không loại lỗi thật do thiếu ngữ cảnh.

**Mức hiện thực.** Bản đầu đã nạp nội dung và lưu phiên bản kỹ năng, còn lựa chọn đang dựa trên từ khóa của finding. Cơ chế xếp hạng theo nghĩa vụ bằng chứng và ước lượng giá trị thông tin cần được triển khai rồi đo. ReAct và nhiều vai cùng mô hình là các thành phần sẵn có, chưa đủ để tuyên bố đóng góp mới.

## 4. Hợp đồng công cụ nghiên cứu CVE qua MCP

Danh sách công cụ dự kiến gồm truy vấn advisory theo định danh, tra package và phiên bản, lấy thông tin bản vá, đọc diff trên repo đã tải và tìm lời gọi API bị ảnh hưởng. Đầu ra mỗi công cụ có nguồn, thời điểm lấy, package, phiên bản và trạng thái thành công hoặc lỗi. Dữ liệu advisory được giữ như bằng chứng bên ngoài, còn kết luận về ảnh hưởng ứng dụng cần trích dẫn mã nguồn. `aegis/research/mcp.py` hiện đã cung cấp client JSON-RPC an toàn, giới hạn kích thước/thời gian, chỉ gọi đúng tool CVE mà máy chủ công bố; không cấu hình endpoint thì không có gọi mạng.

MCP là giao thức vận chuyển lời gọi. Tầng công cụ cần kiểm tra tham số, ngân sách, thời gian chờ, danh sách công cụ cho phép và ghi log. Client MCP đã có kiểm thử giả lập; việc nối vào một máy chủ CVE thật vẫn là phép thử triển khai, phụ thuộc endpoint và chính sách mạng của môi trường chạy.

Trong thí nghiệm tìm lại CVE, công cụ tra cứu không được trả đáp án vị trí vá của chính ca giữ kín cho tác tử. Chế độ nghiên cứu bản vá có thể đọc diff và tìm biến thể, nhưng phải ghi rõ nhiệm vụ là phân tích bản vá. Hai nhiệm vụ trả lời hai câu hỏi nghiên cứu khác nhau.

## 5. Phép đo đóng góp

Giữ cùng bộ dò, tập ứng viên, mô hình và ngân sách. So sánh năm cấu hình gồm ReAct cơ sở, ReAct với hướng dẫn cố định, ReAct chọn kỹ năng theo từ khóa, chọn theo câu hỏi bằng chứng còn thiếu và thêm hội đồng cho ca khó. Chạy đối chứng bỏ lần lượt chia sẻ hồ sơ, kiểm tra trích dẫn và công cụ CVE để thấy tác dụng từng phần.

Đo recall CVE, FP trên mỗi dự án, recall bị mất do triage, tỷ lệ abstain, số câu hỏi được giải bằng chứng, số công cụ không đem lại thông tin mới, token và thời gian mỗi lỗi thật. Báo theo từng repo, tách tập phát triển và giữ kín theo repo. Lưu toàn bộ đầu ra gốc, lời nhắc, mã kỹ năng và phiên bản công cụ.

Điều kiện để viết kết luận định lượng là có đối chứng theo cặp trên repo độc lập và khoảng tin cậy. Nếu kỹ năng không giúp hoặc làm tăng FP, báo cáo kết quả đó. Thí nghiệm cần trả lời vì sao hệ thống tốt hơn, ở loại lỗi nào và với chi phí bao nhiêu.

## 6. Thứ tự hoàn thiện

1. Kiểm tra tác tử thực sự đọc hướng dẫn bằng log và phép thử với mô hình giả. Bước nạp nội dung và khám phá tự động đã được cài đặt.
2. Thêm cấu trúc câu hỏi bằng chứng còn thiếu và kết quả từng công cụ vào hồ sơ điều tra.
3. Cấu hình endpoint MCP, kiểm tra lỗi và lưu nguồn dữ liệu advisory; lớp giao thức đã có, cần chạy thử với máy chủ được cấp quyền.
4. Đưa việc chọn kỹ năng theo trạng thái vào Planner, cho phép quay lại điều tra khi bằng chứng mới thay đổi giả thuyết.
5. Chạy ma trận đối chứng trên tập phát triển, khóa cấu hình rồi đo tập CVE giữ kín mới.

Tên bài làm việc có thể là *Evidence-Obligation Guided Tool and Skill Selection for Multi-Agent Vulnerability Auditing*. Tiêu đề và tuyên bố tính mới cần cập nhật theo kết quả khảo sát và phép đo thực tế.
