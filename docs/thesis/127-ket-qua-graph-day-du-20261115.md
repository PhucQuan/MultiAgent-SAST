# Kết quả graph AI trên OWASP Benchmark Python

## Phạm vi và cách chạy

Graph được chạy với mô hình thật trên 1.057 cảnh báo của lượt quét tĩnh Aegis trước khi thêm quy tắc số ngẫu nhiên yếu. Bộ dữ liệu gồm 1.230 tệp, phiên bản `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`; mã graph tương ứng `e734ec2`. Đã đối chiếu lại mã băm toàn bộ tệp sau khi chạy, không có tệp thay đổi hoặc thừa.

Lượt chạy bị ngắt do máy khởi động lại và do ổ C thiếu chỗ. Hệ thống tiếp tục từ checkpoint, chạy lại các ca lỗi; số luồng thay đổi từ 4 xuống 3 rồi 1 ở lượt thử cuối. Không dùng thời gian của lần cuối làm thời gian toàn bộ. Kết quả cuối có đủ 1.057 cảnh báo, không còn ca thất bại hoàn toàn hoặc bị bỏ qua bởi bộ lọc; 297 ca được gắn `confirmed` và 760 ca `needs-review`. Lượt này không chạy AgentGG hoặc Shannon.

## Điểm trên các nhóm có nhãn tương ứng

| Cách xem | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lõi tĩnh, giữ mọi cảnh báo | 208 | 201 | 244 | 50,86% | 46,02% | 48,32% |
| Lõi + graph AI, giữ mọi cảnh báo | 208 | 201 | 244 | 50,86% | 46,02% | 48,32% |
| Lõi tĩnh, chỉ nhóm độ tin cậy cao | 144 | 166 | 308 | 46,45% | 31,86% | 37,80% |
| Lõi + graph AI, chỉ nhóm độ tin cậy cao | 159 | 98 | 293 | 61,87% | 35,18% | 44,85% |

Giữ tất cả cảnh báo cho F1 không đổi; graph không phát hiện thêm ca ngoài tập cảnh báo lõi và không làm thay đổi số cảnh báo hiển thị trong phép chấm này. Trong chế độ lọc độ tin cậy cao, AI giúp nhóm được lọc có precision cao hơn và giảm FP so với cùng chế độ của lõi. Tuy nhiên chế độ đó vẫn bỏ sót 293 ca dương tính có nhãn: 244 ca đã không được lõi phát hiện và 49 ca vốn có trong danh sách đầy đủ bị lọc ra. Vì vậy không được thay thế danh sách đầy đủ bằng nhóm này. Còn 535 cảnh báo ngoài nhóm nhãn tương ứng ở chế độ giữ mọi cảnh báo; không coi chúng là đúng hoặc sai.

## Tài nguyên và giới hạn

Cộng các checkpoint của các lần chạy và thử lại ghi nhận ít nhất 55.169.745 token đầu vào, 3.370.317 token đầu ra, 9.812 lượt gọi API và 374 lượt gọi lỗi. Có 127 bản ghi thống kê tài nguyên chưa đầy đủ; các yêu cầu đang thực hiện lúc tiến trình bị ngắt có thể không xuất hiện trong checkpoint. Vì vậy đây là số tối thiểu đã ghi nhận, không phải đầy đủ chi phí; chưa có bảng giá để tính tiền.

Điểm trên dùng lõi cũ, chưa gồm 56 ca số ngẫu nhiên yếu phát hiện thêm trong [báo cáo quy tắc](126-so-ngau-nhien-yeu.md). Hai kết quả không được cộng lại như một lượt quét AI đầy đủ của phiên bản mới. Muốn đánh giá kiến trúc hiện tại, cần chạy lại có kiểm soát với cùng dữ liệu và các cấu hình đối chứng: lõi tĩnh mới; lõi mới cùng AI chọn ưu tiên; và khi cần, AgentGG hoặc Shannon ở các lượt riêng. Cần thêm bộ dữ liệu độc lập vì quá trình phát triển đã tham khảo lỗi trên OWASP.
