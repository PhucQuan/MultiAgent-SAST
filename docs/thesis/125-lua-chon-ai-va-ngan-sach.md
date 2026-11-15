# Chọn cảnh báo cho AI và theo dõi tài nguyên

Luồng quét chính trước đây lấy N cảnh báo đầu tiên theo thứ tự báo cáo, sau đó mới kiểm tra điều kiện gọi mô hình. Nếu các cảnh báo đầu không phù hợp hoặc ít quan trọng, ngân sách không được dùng cho những cảnh báo đáng xem hơn xuất hiện phía sau.

Luồng mới chuyển toàn bộ cảnh báo lõi sang hợp đồng AI, xếp theo điểm ưu tiên tất định hiện có, kiểm tra điều kiện và giới hạn theo lượt quét, theo tệp, rồi mới gửi danh sách được chọn cho graph. Báo cáo lưu số cảnh báo có sẵn, ngân sách, số đã chọn và lý do của từng quyết định. Cảnh báo không chọn vẫn giữ nguyên kết quả quét tĩnh; không được coi là an toàn. Nếu dữ liệu không hợp lệ, lượt AI được báo chưa hoàn chỉnh thay vì làm hỏng kết quả lõi.

Giới hạn này là giới hạn số cảnh báo, không phải giới hạn tiền hay tổng token cứng. Thống kê mới cộng số token và lượt gọi nhận được cho mỗi lần quét, đồng thời ghi rõ khi số liệu thiếu. Chưa tính tiền vì chưa có bảng giá đáng tin cậy. Quy tắc ưu tiên là heuristic có sẵn, chưa có bằng chứng tối ưu hay cải thiện độ chính xác.

Giao diện cho phép đặt số cảnh báo tối đa gửi AI, rồi hiển thị số được chọn trên tổng số, giới hạn thực tế và token đầu vào/đầu ra đã ghi nhận. Giới hạn thực tế không vượt cấu hình máy chủ. Khi số liệu nhà cung cấp không đầy đủ, giao diện ghi rõ trạng thái đó.

Trong thử nghiệm thật ngày 14/11/2026, hệ thống chọn 2 từ 1.057 cảnh báo OWASP và xử lý xong cả 2 qua mô hình; không có lượt gọi lỗi, ghi nhận 148.854 token đầu vào và 11.563 token đầu ra. Mẫu hai ca chỉ kiểm tra kết nối và điều phối, không đại diện benchmark. Lượt graph toàn bộ đang chạy với phiên bản trước thay đổi chọn ưu tiên và được giữ riêng làm đối chứng.

Một lượt kiểm tra tích hợp khác gọi API sản phẩm với hai tệp OWASP và bản sao bất biến: Aegis và Semgrep hoàn tất, graph xử lý 4/4 cảnh báo ở chế độ `shadow`, bản sao được xác nhận không đổi. Có hai lượt gọi mô hình lỗi trong quá trình thử lại; số liệu ghi nhận 175.669 token đầu vào, 13.908 đầu ra nhưng đánh dấu chưa đầy đủ. Cổng trả `PASS` khi cấu hình `fail_on=none`; đây không phải bằng chứng mã nguồn an toàn. Lượt này không chạy AgentGG hoặc Shannon và không dùng để suy ra điểm benchmark đầy đủ.

Thử lại chính API với giới hạn một cảnh báo: hệ thống chọn và xử lý 1/4, bản sao không đổi; ghi nhận 58.266 token đầu vào và 3.785 đầu ra, không có lượt gọi lỗi. Các cảnh báo còn lại giữ kết quả quét tĩnh. Đây vẫn là kiểm tra chức năng trên mẫu nhỏ.

Auditor có một trần riêng tối đa 5 lượt thực thi công cụ trên mỗi cảnh báo, xuyên suốt các vòng tranh luận. Đã sửa trường hợp mô hình yêu cầu nhiều công cụ trong cùng một phản hồi: chỉ chạy trong phạm vi còn lại, trả lý do hết ngân sách cho yêu cầu thừa và ghi sự kiện vào dấu vết. Trần này khác ngân sách của bộ lập kế hoạch điều tra, chưa phải trần token chung cho toàn graph.

Sau bản sửa Auditor, API được thử lại thật với cùng cấu hình hai tệp và giới hạn một cảnh báo: Aegis và Semgrep hoàn tất, AI `shadow` xử lý 1/1 cảnh báo đã chọn, bản sao giữ nguyên; ghi nhận 50.103 token đầu vào, 3.220 đầu ra và không có lượt gọi lỗi. Đây là một lượt xác nhận tích hợp, không phải so sánh có ý nghĩa thống kê về token hoặc độ chính xác.

AgentGG và Shannon tiếp tục là công cụ bổ sung được bật theo mục tiêu và điều kiện chạy. Một lượt có yêu cầu chúng mà gặp lỗi vẫn phải báo chưa hoàn chỉnh; kết quả của chúng không tự trở thành nhãn chuẩn.
