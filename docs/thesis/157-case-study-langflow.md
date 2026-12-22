# Case study trên dự án thật: Langflow

Ngày chạy: 20/12/2026. Tài liệu này thay cho case study VCNAPP trong phần đánh giá trên dự án thật. VCNAPP là dữ liệu mật nên không công bố được mã nguồn hay kết quả chi tiết. Langflow là dự án mã nguồn mở (giấy phép MIT), ai cũng chạy lại được.

Minh chứng: `docs/thesis/nop-bai/minh-chung/langflow-2026-12-20/`.

## 1. Đối tượng và phạm vi

| Mục | Giá trị |
|---|---|
| Dự án | langflow-ai/langflow, commit `28adacade959d86f06041b86154a5cdefc86b3f1` (17/12/2026) |
| Phạm vi quét | Mã máy chủ: `src/backend/base/langflow` và `src/lfx`, gồm 2.717 tệp Python |
| Mô hình | Qwen3.8-27B (mô hình mở, qua cổng nội bộ) |
| Máy chạy | Laptop 16 GB RAM, Windows 11 |

Lần đầu nhóm em quét toàn bộ kho (9.780 tệp: Python, TypeScript, tài liệu). Semgrep chạy 4 luồng làm máy hết RAM, thoát với mã 2, nên lượt quét chỉ đạt mức partial. Sản phẩm báo đúng trạng thái partial, không báo "sạch". Lượt đó còn lộ một lỗi: 80 finding đầu tiên được gửi cho AI đều nằm trong thư mục `docs/`. Nhóm em đã sửa để mã sản phẩm được xếp trước tài liệu và ví dụ (mục 5). Sau đó phạm vi được thu hẹp về mã máy chủ, là phần có bề mặt tấn công.

## 2. Lượt quét pipeline có AI triage

| Chỉ số | Kết quả |
|---|---|
| Trạng thái | complete, hết 5 phút 9 giây (17:29:45 → 17:34:54) |
| Ứng viên | 3.431: 1.009 từ Semgrep, 2.421 từ taint liên tệp, 1 từ IaC. Ngoài ra loại 1.712 ứng viên trong thư mục test |
| Call graph | 27.019 lời gọi đã resolve, 115.635 chưa resolve |
| AI triage | 80 ứng viên ưu tiên cao (ngân sách mặc định). 16 bị loại, có trích dẫn; 64 giữ ở needs-review |
| Phần vượt ngân sách | 3.351 ứng viên giữ lại để người duyệt, không bị loại âm thầm |

Không ứng viên nào trong 80 được AI xác nhận là khai thác được. Với phần lớn ứng viên, AI lập luận là báo nhầm, kèm dòng code cụ thể:
- SQL trong migration Alembic chỉ ghép hằng số hoặc tên bảng lấy từ schema;
- "XSS" ở endpoint trả JSON hoặc SSE;
- `compile()` được dùng để kiểm tra cú pháp, không có `exec`.

Chính sách citation chỉ cho phép loại finding mức High/Critical khi bằng chứng đủ vững. Vì vậy nhiều kết luận "báo nhầm" vẫn ở trạng thái needs-review. Đây là thiết kế có chủ đích: thà để người duyệt còn hơn bỏ sót.

## 3. Lượt agent tự trị (multi-agent)

Yêu cầu giao cho agent: tìm lỗ hổng mà người dùng từ xa có thể khai thác (vượt xác thực hoặc phân quyền, thực thi mã qua flow hoặc component, path traversal ở endpoint tệp, SSRF), mỗi kết luận phải có trace và trích dẫn dòng code.

| Chỉ số | Kết quả |
|---|---|
| Thời gian | 757 giây, 66 bước |
| Vai trò tham gia | planner (9 quyết định, đều do LLM chọn), worker, investigator (42 bước), explorer, reporter |
| Recon | 2.717 tệp, 40 entrypoint |
| Knowledge graph | 35.726 node, 59.617 cạnh |
| Investigator | điều tra lại 36 ứng viên, mỗi ứng viên 5 lần gọi công cụ và 4–5 trích dẫn |
| Coverage ledger | 787 cặp surface–risk: 396 không có vấn đề, 391 cần theo dõi thêm |
| Explorer | tự đề xuất 4 ứng viên mới, ngoài danh sách của SAST |

Bốn ứng viên của explorer đều nằm trong router của trợ lý agentic. Nhóm em đã kiểm tra tay từng ứng viên:

| Ứng viên | Kết luận khi đọc mã |
|---|---|
| CWE-22: `flow_name` lấy từ URL rồi ghép thành `{flow_name}.json` | Báo nhầm. Hàm resolve đường dẫn ở phía sink từ chối `..` và `\`, sau đó kiểm tra đường dẫn đã resolve vẫn nằm trong thư mục flow. Tham số đường dẫn của FastAPI cũng không chứa được `/` |
| CWE-863: flow không có chủ thì ai cũng truy cập được | Quyết định thiết kế: đó là các flow hệ thống do bước khởi tạo tạo ra. Agent đã xếp mức LOW |
| CWE-522: biến của nhà cung cấp mô hình được đưa vào biến toàn cục của flow | Cần người hiểu mô hình tin cậy của Langflow đánh giá; chưa kết luận |
| CWE-209: thông báo lỗi liệt kê các provider đã bật của chính người gọi | Rò rỉ thông tin mức thấp, chỉ lộ cho chính người dùng đó |

Nhóm em cũng kiểm tra tay hai ứng viên mà AI ở bước pipeline nói rõ là thiếu bằng chứng:
- Endpoint đọc tệp của trợ lý: có kiểm tra hình dạng đường dẫn, sandbox riêng từng người dùng và đọc không đi theo symlink. Đây là báo nhầm.
- Tên bảng trong backend PostgreSQL của knowledge base: là hash SHA-256, được kiểm tra bằng regex `^lf_[0-9a-f]{24}$` trước khi ghép vào câu SQL. Đây là báo nhầm.

## 4. Kết luận trung thực

- Trên commit này, Aegis **không tìm thấy lỗ hổng nào xác nhận được** trong phần mã máy chủ. Nhóm em không có bằng chứng nào để nói hơn thế.
- Langflow có lịch sử CVE thật về thực thi mã, ví dụ CVE-2025-3248 ở endpoint kiểm tra code. Các lỗi đó đã được vá trước commit này. Muốn đo khả năng phát hiện, phải quét phiên bản trước khi vá; việc đó đã làm theo cách có kiểm soát trong bộ 10 CVE thật (tài liệu 149).
- Giá trị của lượt chạy này nằm ở chỗ khác:
  - sản phẩm chạy trọn vẹn trên một dự án lớn, đang được phát triển thật;
  - mỗi kết luận đều kèm trích dẫn để người duyệt kiểm tra;
  - khi không đủ bằng chứng, AI nói thẳng thay vì đoán;
  - lượt chạy làm lộ ra những điểm yếu cụ thể, nêu ở mục 5.

## 5. Điểm yếu lộ ra và việc đã sửa

| Điểm yếu | Xử lý |
|---|---|
| Ngân sách AI bị dùng hết vào `docs/`, `examples/` | **Đã sửa:** mã sản phẩm được xếp trước tài liệu, ví dụ, demo và benchmark khi chia ngân sách AI |
| Semgrep 4 luồng làm máy 16 GB hết RAM trên kho 9.780 tệp | Chưa sửa. Hướng sửa: cho cấu hình số luồng và giới hạn bộ nhớ, tự chạy lại với 1 luồng khi Semgrep chết |
| Tiến trình `semgrep-core` sót lại khi một lượt quét bị dừng giữa chừng | Chưa sửa. Hướng sửa: dừng cả nhóm tiến trình khi hủy |
| Evidence pack cắt mất hàm kiểm tra nằm ở tệp khác hoặc cách xa sink (2 ca ở mục 3) | Chưa sửa. Hướng sửa: thêm vào evidence pack các hàm do sink gọi tới |
| Investigator dùng lượt cho migration Alembic | Chưa sửa. Hướng sửa: hạ ưu tiên thư mục migration trong planner |
