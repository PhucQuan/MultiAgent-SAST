# Kiểm tra số ngẫu nhiên yếu trong phiên và cookie

Lượt quét tĩnh Aegis trước thay đổi không phát hiện ca nào trong 99 ca dương tính thuộc nhóm `WEAK_RANDOMNESS` của OWASP Benchmark Python. Nhóm này có 326 tệp được gán nhãn: 99 dương tính và 227 âm tính.

Quy tắc mới theo dõi giá trị từ một số hàm của mô-đun Python `random`, bao gồm `randbytes`, tới phép lưu vào biến có tên gợi ý phiên, xác thực, token hoặc cookie, hoặc tới giá trị `set_cookie`. Đây là cảnh báo cần xem xét ngữ cảnh sử dụng; không phải mọi cookie đều mang ý nghĩa xác thực. Quy tắc không coi mô-đun `secrets` là nguồn ngẫu nhiên yếu và cần tôn trọng phép gán lại giá trị an toàn.

Phiên bản đầu của quy tắc chạy riêng trên toàn bộ 1.230 tệp cho 56 ca đúng, 0 ca sai trong 227 ca âm tính của nhóm và bỏ sót 43 ca dương tính. Sau khi xem các ca bỏ sót, quy tắc được bổ sung mẫu đổi giá trị ngẫu nhiên thành chuỗi rồi cắt lát. Việc chỉnh quy tắc có tham khảo lỗi trên chính bộ OWASP; điểm dưới đây là kết quả trên tập phát triển, cần một bộ dữ liệu độc lập để đánh giá khả năng tổng quát.

Quy tắc đã nhận diện một số dạng `str(random.hàm(...))[...]` có cắt lát. Các cách chuyển đổi khác, biến thể API, bí danh và luồng liên hàm chưa được chứng minh đã bao phủ. Tệp kiểm thử có ví dụ phiên và cookie không an toàn, `secrets`, tính toán thông thường, gán lại và các dạng cắt lát.

Quy tắc được nối vào cấu hình Semgrep mặc định của Aegis; khi người dùng chỉ định `--rules`, cấu hình chỉ định vẫn ghi đè. Kiểm tra tích hợp thực trên một tệp thử đã đưa ba cảnh báo vào Aegis với loại `WEAK_RANDOMNESS` và không báo lỗi. Lượt chấm lại toàn bộ Aegis sau tích hợp được thực hiện riêng; không sử dụng điểm quy tắc đơn lẻ làm điểm hệ thống.

Ngày 15/11/2026 đã chạy lại Aegis tĩnh thật trên bản sao đủ 1.230 tệp cho cả phiên bản đầu và phiên bản có cắt lát. Danh sách tệp và mã băm khớp lượt trước; Semgrep được sử dụng, không chuyển sang bộ quét dự phòng. Trong phạm vi cùng nhóm có nhãn, kết quả thay đổi như sau:

| Chỉ số | Trước | Quy tắc đầu | Có cắt lát |
| --- | ---: | ---: | ---: |
| Ca đúng được phát hiện (TP) | 208 | 264 | 307 |
| Cảnh báo sai (FP) | 201 | 201 | 201 |
| Ca đúng bị bỏ sót (FN) | 244 | 188 | 145 |
| Precision | 50,86% | 56,77% | 60,43% |
| Recall | 46,02% | 58,41% | 67,92% |
| F1 | 48,32% | 57,58% | 63,96% |

Riêng nhóm `WEAK_RANDOMNESS` tăng từ 0 lên 99 TP, 0 FN và 0 FP trong nhóm có nhãn của bộ này. Cả 99 cảnh báo mới có mức `MEDIUM` và trạng thái `needs-review`, không được tự động khẳng định có thể khai thác. Các lượt đều có 535 cảnh báo ngoài nhóm nhãn tương ứng, không xếp các cảnh báo đó là đúng hay sai. Đây là điểm quét tĩnh trên một bộ dữ liệu đã được dùng để phân tích lỗi; chưa bao gồm graph AI, AgentGG hoặc Shannon và chưa chứng minh hiệu quả trên bộ dữ liệu độc lập.

Trên máy hạn chế tài nguyên, đặt `AEGIS_SEMGREP_JOBS=1` để giới hạn Semgrep còn một tiến trình. Tùy chọn này không thay đổi ý nghĩa quy tắc; nó có thể làm lượt quét lâu hơn.
