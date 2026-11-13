# Rà soát nhánh và điều phối dashboard

## Nhánh đã đẩy lên

Đã cập nhật thông tin từ `origin`. Tại thời điểm kiểm tra, `origin/fix/detection-engine-tuning` có một commit chưa có trong `main` (`ca50cf0`): bổ sung đồ thị điều tra, màn hình luồng dữ liệu, điều hướng và kiểm tra giao diện trên nhiều kích thước. Các nhánh `anh/frontend`, `feature/connect-frontend-backend`, `feat/ai-evidence-grounded-triage` và `feat/ai-multiagent-triage` không có commit riêng mới hơn `main`. Nhánh `fix/detection-engine-tuning` còn dùng API cũ đã bị thay thế trong `main`; cần chuyển từng ý tưởng và kiểm thử theo API hiện tại, không nhập nguyên nhánh.

## Luồng hiện tại

```text
Dashboard → API tạo lượt quét → Aegis / Semgrep / AgentGG / Shannon
                                      ↓
                           Chuẩn hóa và ghép cảnh báo
                                      ↓
                         AI triage cho cảnh báo Aegis
                                      ↓
                    Kết quả, lỗi từng công cụ và quality gate
```

Các công cụ hiện chạy tuần tự. AI triage chỉ áp dụng cho cảnh báo Aegis; chưa kiểm chứng đầy đủ cảnh báo từ các công cụ ngoài. Shannon cần URL ứng dụng đang chạy và mã nguồn; chỉ dùng trên mục tiêu được phép kiểm thử. AgentGG có thể tiêu thụ nhiều token, có giới hạn thời gian và không bảo đảm hoàn tất trên kho lớn. Cần tách lượt chạy, lưu tiến độ từng bước, đặt giới hạn token/chi phí và hỗ trợ tiếp tục sau lỗi trước khi mở rộng quy mô.

Dashboard nay gửi lựa chọn công cụ, URL Shannon và chế độ SAST của AgentGG theo hợp đồng API; hiển thị lỗi từng công cụ và số lượt AI gặp lỗi. Khi có báo cáo từng phần, kết quả vẫn được giữ để xem và trạng thái lượt quét vẫn báo lỗi. Màn hình Settings hiện chỉ lưu trong trình duyệt và chưa điều khiển backend.

## Việc cần tiếp tục

- Hoàn thiện bộ đọc báo cáo thực tế của Shannon; chạy thử chỉ trên hệ thống có quyền và có sẵn môi trường.
- Giới hạn kích thước ngữ cảnh, thời gian và ngân sách AgentGG; thử nghiệm có kiểm soát để đo token và chi phí.
- Kiểm tra AI theo từng bước trên mô hình đã cấu hình, hiển thị chi tiết lỗi và tránh coi số kết quả đã xử lý là số kết quả thành công.
- Tham khảo đồ thị điều tra và kịch bản kiểm tra giao diện trong nhánh `fix/detection-engine-tuning`; nối với hợp đồng dữ liệu hiện tại và kiểm thử trên nhiều kích thước.
- Tách trạng thái từng công cụ, tiến độ, hàng đợi, quyền truy cập và lưu trữ bền vững trước khi gọi là sẵn sàng cho doanh nghiệp.

Chưa có kết quả chạy hoàn chỉnh đồng thời Aegis, AgentGG và Shannon trong đợt sửa này; chưa có kết quả benchmark mới hoặc bằng chứng đã giảm chi phí AI.
