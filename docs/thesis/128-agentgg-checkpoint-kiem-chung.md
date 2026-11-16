# Checkpoint cho bước kiểm chứng của AgentGG

Khi lượt AgentGG dài bị ngắt, trạng thái tiến độ từng ghi đã kiểm chứng 307/550 cảnh báo, nhưng báo cáo cuối chưa được tạo. Mã cũ chỉ ghi các kết quả kiểm chứng sau khi cả đợt xử lý xong. Do đó tiến độ hiển thị giữa đợt không bảo đảm các kết quả tương ứng đã nằm trên đĩa; khi chạy lại có thể phải gọi mô hình lại và tốn thêm token.

Bản sửa ghi checkpoint ngay sau từng cảnh báo được kiểm chứng, bao gồm các thay đổi vị trí cảnh báo chính trong nhóm trùng. Nếu thiếu bản ghi hoặc không ghi được checkpoint, lượt chạy báo lỗi thay vì tiếp tục và coi như thành công. Bản ghi từng tệp được AgentGG ghi bằng thao tác thay thế tệp; nhiều tệp của một nhóm không tạo thành một giao dịch nguyên tử, nên vẫn cần kiểm tra trạng thái sau sự cố.

Kiểm thử phục hồi xác nhận kết quả đầu tiên đã có trên đĩa khi kết quả thứ hai còn đang chờ. Các kiểm thử nhóm trùng và kiểm tra kiểu dữ liệu cũng đã chạy. Đây là kiểm thử tự động, không phải kết quả benchmark bằng mô hình thật; lượt AgentGG thực phải tiếp tục và xác nhận riêng số batch thất bại, số tệp và báo cáo cuối.

Trước khi nối lại lượt thực ngày 16/11/2026, thống kê AgentGG ghi nhận 2.795 lượt gọi và khoảng 106,4 triệu token đầu vào. Số liệu chi phí bằng tiền chưa có; việc tiến trình bị ngắt có thể khiến thống kê chưa đầy đủ. Không dùng số batch đã hiển thị làm bằng chứng mọi kết quả đã được lưu ở phiên bản cũ.
