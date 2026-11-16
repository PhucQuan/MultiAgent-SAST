# Đọc báo cáo Shannon và kiểm tra dữ liệu chấm OWASP

## Kết quả đã thực hiện

- Bộ điều phối enterprise đọc thêm `Security-Assessment-Report.md` trong thư mục kết quả Shannon. Bộ đọc chỉ lấy các mục có định danh lỗ hổng nằm dưới tiêu đề `Successfully Exploited Vulnerabilities`.
- Mỗi mục được giữ ở trạng thái cần xem lại. Đường dẫn URL hoặc tham số trong báo cáo động không được tự coi là vị trí dòng mã nguồn; hệ thống không tự ghép và xác nhận cảnh báo SAST.
- Những cảnh báo không có đường dẫn tệp được cấp mã riêng và giữ thông tin công cụ, mã nguồn gốc. Vì vậy các mục cùng loại không bị trùng mã chỉ do cùng thiếu vị trí.
- Báo cáo mẫu `shannon-report-crapi.md` được đọc thử thành 22 mục. Đây là kiểm tra với báo cáo có sẵn, chưa phải lần chạy Shannon mới.
- Bộ chấm AgentGG báo số cảnh báo thuộc nhóm được chọn nhưng thiếu mã ca OWASP và số cảnh báo có mã ca không tồn tại trong tập nhãn. Cảnh báo thiếu mã bị loại khỏi phép chấm; mã không có trong nhãn được bộ chấm tính vào nhóm ngoài danh mục tương ứng. Cần xem các số này trước khi diễn giải điểm.
- Có thể dùng `--agentgg-state` để chấm thêm các finding được lưu trước khi báo cáo AgentGG gộp trùng. Bộ chấm yêu cầu lượt chạy hoàn tất, số finding khớp thống kê lượt chạy và kiểm tra mã băm các tệp được state ghi lại. Kết quả trước và sau gộp được xuất riêng; nhãn do AgentGG tự đưa ra không thay cho nhãn OWASP.
- Tùy chọn `--snapshot-report` kiểm tra chính xác danh sách tệp và mã băm từ báo cáo đối chứng. Đã kiểm tra thành công 1.230 tệp của snapshot OWASP trong lượt chạy hiện tại.

## Kiểm tra và giới hạn

- Bộ `tests/`: 384 đạt, 2 bỏ qua. Bộ kiểm thử dịch vụ AI tự dùng cấu hình giả lập, không cần khóa thật. Một số kiểm thử dùng dữ liệu mô phỏng; các kết quả này không phải benchmark hệ thống hoàn chỉnh.
- Chưa xác minh bộ đọc Markdown với đầu ra mới từ Shannon đang chạy. Một báo cáo đổi cấu trúc hoặc không có mục được nhận diện có thể cần xử lý thủ công; khi không đọc được finding, bộ điều phối giữ trạng thái chưa hoàn chỉnh.
- Việc đọc mục báo khai thác thành công không tự chứng minh nội dung báo cáo chính xác hay chứng minh một cảnh báo SAST cụ thể trùng với mục đó.
- Các sửa đổi này nằm trong bộ điều phối enterprise của nhánh công việc. Bản V3 chưa được Git theo dõi ở thư mục chính có bộ đọc Shannon riêng và vẫn cần sửa lỗi ghép bằng chứng được mô tả trong tài liệu 129.
