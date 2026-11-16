# Kiểm tra bản Aegis v3 có trên máy — 16/11/2026

Bản `aegis/` và `tests_v3/` đang có trong thư mục chính nhưng ở thời điểm kiểm tra là tệp chưa được Git theo dõi. Sau khi cập nhật các nhánh của remote `origin`, không thấy `aegis/pipeline.py` trong các nhánh remote hiện có. Không suy ra rằng các tệp này đã được đẩy lên một kho hoặc nhánh khác. Tổng mã băm SHA-256 của bản kê 39 tệp Python trong `aegis/`, tính trên JSON sắp xếp khóa, là `eefe655f527064a80d32ad854476698b532bd7bd6798d52afcd8212021c47f67`; các tệp không đổi trong lượt thử dưới đây. Đây không phải mã commit Git.

## Thành phần quan sát được

- Luồng có các phần Context, Spec, Detect, Hunt, Evidence, Triage, Policy, Witness và Report; nhiều phần tùy chọn và ghi trạng thái bỏ qua khi thiếu phụ thuộc.
- `Court` cho công tố, bào chữa và thẩm phán trao đổi; chính sách sản phẩm giữ cảnh báo mức cao hoặc nghiêm trọng khi AI kết luận là sai.
- Luồng chính hiện đọc báo cáo Shannon có sẵn nếu được truyền vào; chưa chứng minh tự khởi chạy Shannon trong cùng lượt. AgentGG cung cấp kiến thức/playbook và một nhánh tìm kiếm theo mẫu tùy chọn; điều đó không đồng nghĩa đã chạy đầy đủ AgentGG.
- Việc tham chiếu đúng đoạn bằng chứng chỉ chứng minh đoạn đó tồn tại, chưa tự chứng minh kết luận an toàn là đúng. Những trường hợp có nguy cơ bị ẩn vẫn cần kiểm chứng và đối chiếu nhãn.
- Bộ đọc Shannon trong bản v3 hiện tách mọi tiêu đề dạng `### ...-VULN-...`, không kiểm tra mục đó nằm trong phần khai thác thành công. Hàm ghép chỉ cần một từ trùng; nếu cảnh báo có CWE thì kiểm tra thêm họ CWE, còn thiếu CWE thì bỏ qua kiểm tra này. Sau đó nó nâng kết luận lên `true_positive` với độ tin cậy 1,0. Một báo cáo thử tự tạo có mục khai thác thất bại đã tái hiện được kết quả nâng nhầm. Đây là kiểm thử bằng văn bản giả lập, không phải kết luận về một báo cáo Shannon thật. Cần chỉ nhận bằng chứng đã xác nhận và liên kết rõ route/vị trí/phiên bản trước khi tự nâng trạng thái; nếu không đủ căn cứ, giữ bằng chứng để người xem đối chiếu.

## Những gì đã kiểm tra

`pytest tests_v3` có 27 kiểm thử đạt. Một số kiểm thử dùng mô hình mô phỏng; không coi đây là benchmark AI thật.

Đã chạy S1 trên một cảnh báo có sẵn trong SARIF OWASP bằng Qwen thật, không dùng bộ nhớ đệm: ca `BenchmarkTest00001:CWE-22` có nhãn dương tính và S1 kết luận dương tính; một lượt gọi, khoảng 9,31 giây. Mã ghi nhận 1.048 token đầu vào và 282 đầu ra, nhưng trình khách v3 có thể ước tính nếu nhà cung cấp thiếu số liệu, nên không khẳng định đó là số đo tuyệt đối. Một ca chỉ xác nhận đường gọi và xử lý kết quả; chưa đánh giá chất lượng S1 hay Court trên toàn bộ dữ liệu.

Trong kết quả có sẵn `bench_test120`, tệp kết quả ghi 121 cảnh báo được lấy mẫu và cho S1 F1 0,731, S3 F1 0,701. Khi dùng `--limit`, mã đặt `baseline_missed=0`: recall ở đây chỉ đánh giá các cảnh báo đã được bộ phát hiện tìm thấy trong mẫu, không bao gồm lỗi thật mà bộ phát hiện bỏ sót. Các số này không so trực tiếp với điểm trên toàn bộ 1.230 tệp. Cần ghi rõ tập, chính sách `research`/`product`, số ca bỏ sót ban đầu, thời gian và số liệu token thực khi làm đối chứng.

Không tự sao chép hoặc ghi đè bản v3 chưa được theo dõi vào nhánh đang chạy; cần xác định đúng kho/nhánh chứa thay đổi người dùng muốn tích hợp trước khi hợp nhất mã.
