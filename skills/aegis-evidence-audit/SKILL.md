---
name: aegis-evidence-audit
description: security audit taint fp-check injection source sink sanitizer SQL command path traversal Python Java
---

# Điều tra luồng dữ liệu và bác bỏ cảnh báo

Với một cảnh báo, ghi giả thuyết ngắn gồm dữ liệu do ai kiểm soát, điểm vào, phép biến đổi, thao tác nguy hiểm và điều kiện cần để tạo tác động.

Chọn công cụ tiếp theo theo bằng chứng đang thiếu. Thiếu nơi nhận dữ liệu thì tìm callers và đọc hàm điểm vào. Thiếu bước truyền thì đọc thân hàm trung gian hoặc kg_neighbors. Thiếu cơ chế chặn thì tìm guard, sanitizer và nhánh return trước sink. Dừng một nhánh khi không thu được bằng chứng mới và nêu rõ phần chưa giải được.

Để bác bỏ FP, chỉ ra giá trị thực tới sink và cơ chế bảo vệ áp dụng trên mọi đường đang được xét. Kiểm tra thứ tự gán, nhánh điều kiện, lời gọi gián tiếp và đường bỏ qua sanitizer. Chuẩn hóa đường dẫn phải đi cùng kiểm tra ranh giới thư mục. Tham số hóa SQL phải tách dữ liệu khỏi cấu trúc câu truy vấn.

Trích dẫn mã đã đọc cho kết luận cuối. Trích dẫn tồn tại chỉ chứng minh vị trí, còn lập luận phải giải thích quan hệ dữ liệu và điều kiện thực thi. Chọn abstain khi thiếu thân hàm hoặc không giải được lời gọi.
