# Bảng kết quả và kiến trúc Aegis-SAST

## 1. Bảng kết quả OWASP Benchmark Python

| Cấu hình | Tập đo | TP | FP | FN | TN | Precision | Recall | F1 | OWASP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Aegis + Semgrep, không triage | 1.230 ca | 161 | 206 | 291 | 572 | 0,439 | 0,356 | 0,393 | 14,91/100 |
| Pipeline tích hợp có đề cử tuyến và triage LLM | Tập thi 887 ca | — | — | — | — | — | — | Chưa có điểm hợp lệ | — |
| Cổng loại cảnh báo theo hồ sơ đường đi | Tập phát triển | — | — | — | — | 0,804 | 0,346 | — | Không dùng để loại cảnh báo |

Điểm 14,91/100 là scorecard lịch sử của khối phát hiện tĩnh, không phải điểm toàn pipeline. Những điểm F1 triage trước đây bị rút khỏi kết luận vì bộ chạy đã dùng nhãn CWE chuẩn để chọn tuyến trước khi gọi mô hình. Tập thi đã tham gia dò lỗi phương pháp, vì vậy kết quả chạy lại trên chính tập này không còn là đánh giá giữ kín. Không sử dụng các điểm cũ 0,872–0,886 như kết quả nghiên cứu hợp lệ.

### Trạng thái theo nhóm CWE của pipeline tích hợp

| Nhóm lỗ hổng | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| COMMAND_INJECTION | — | — | — | — | — | — | Chưa đo hợp lệ |
| CODE_INJECTION | — | — | — | — | — | — | Chưa đo hợp lệ |
| INSECURE_DESERIALIZATION | — | — | — | — | — | — | Chưa đo hợp lệ |
| WEAK_CRYPTO | — | — | — | — | — | — | Chưa đo hợp lệ |
| LDAP_INJECTION | — | — | — | — | — | — | Chưa đo hợp lệ |
| PATH_TRAVERSAL | — | — | — | — | — | — | Chưa đo hợp lệ |
| OPEN_REDIRECT | — | — | — | — | — | — | Chưa đo hợp lệ |
| SECURE_COOKIE | — | — | — | — | — | — | Chưa đo hợp lệ |
| SQL_INJECTION | — | — | — | — | — | — | Chưa đo hợp lệ |
| TRUST_BOUNDARY | — | — | — | — | — | — | Chưa đo hợp lệ |
| WEAK_RANDOM | — | — | — | — | — | — | Chưa đo hợp lệ |
| XPATH_INJECTION | — | — | — | — | — | — | Chưa đo hợp lệ |
| XSS | — | — | — | — | — | — | Chưa đo hợp lệ |
| XXE | — | — | — | — | — | — | Chưa đo hợp lệ |

Dấu gạch ngang không có nghĩa là bằng 0; đó là số liệu chưa được xác nhận bằng một lượt đánh giá độc lập. Phép đo tiếp theo phải dùng tập mới được khóa trước, không tái sử dụng nhãn để chọn ứng viên.

## 2. Sơ đồ kiến trúc kỹ thuật

![Aegis-SAST system architecture](128-so-do-kien-truc-aegis.png)

**Figure 1.** Kiến trúc phân tách phát hiện tĩnh, triage có bằng chứng, kiểm tra hồ sơ đường đi và đánh giá. Bộ kiểm tra đường đi xác minh cấu trúc khai báo; khi thiếu bằng chứng, cảnh báo được giữ.

## 3. Thuật toán và cách phối hợp LLM

### 3.1. Lập bản đồ cấu trúc mã

Mã Python được chuyển thành AST. Từ AST, hệ thống lập chỉ mục hàm, tham số, lệnh gọi và một số điểm vào web; lời gọi có thể giải quyết được tạo thành cạnh của đồ thị. Catalog bảo mật gán nhãn một tập hữu hạn API nhận dữ liệu và API nguy hiểm. Cách làm này có thể giải thích và kiểm tra được, nhưng bỏ sót framework hoặc API tùy biến chưa nằm trong catalog.

### 3.2. Lan truyền taint và đề cử tuyến

Từ các điểm vào, thuật toán duyệt đồ thị gọi hàm theo chiều sâu với giới hạn bốn cạnh, tránh chu trình. Tham số có khả năng chứa dữ liệu không tin cậy được ánh xạ sang tham số lời gọi tương ứng. Trong mỗi hàm, trạng thái taint được cập nhật lặp qua phép gán, cập nhật đối tượng và một số cấu trúc lặp đến khi đạt điểm cố định. Tín hiệu taint cùng loại điểm vào, độ dài tuyến và độ tin cậy của API được dùng xếp hạng. Đây là phép xấp xỉ để ưu tiên ứng viên; nó không chứng minh khả năng khai thác và không dùng nhãn benchmark.

### 3.3. Triage và xử lý đầu ra

Mỗi cảnh báo được đóng gói cùng đoạn mã, vị trí và ngữ cảnh liên quan. Một mô hình ngôn ngữ trả về một trong ba trạng thái: có căn cứ là lỗ hổng, có căn cứ là báo nhầm, hoặc chưa đủ bằng chứng. Đầu ra được kiểm tra theo lược đồ; nếu nhãn sai định dạng, hệ thống hỏi lại tối đa một lần. Lỗi API được ghi riêng và làm lượt chấm không hợp lệ. Trường hợp chưa chắc được giữ để người phân tích xem xét.

Hội đồng nhiều vai là bước leo thang tùy chọn cho ca chưa chắc: một vai nêu lập luận ủng hộ, một vai tìm phản chứng, một vai tổng hợp trên cùng bằng chứng. Các vai hiện dùng chung mô hình nền nên chưa đại diện cho ý kiến độc lập của nhiều mô hình. Nhánh này không tham gia điểm chuẩn.

### 3.4. Kiểm tra hồ sơ đường đi

Khi có hồ sơ source-to-sink, bộ kiểm tra xác nhận tệp và dòng tồn tại, điểm đầu/cuối phù hợp với source/sink, và các cạnh giữa chặng có liên hệ qua lời gọi hoặc dữ liệu. Kiểm tra cấu trúc đường đi không đủ để chứng minh sanitizer thực sự an toàn. Vì vậy, khi không xác minh được, chính sách đúng là hạ độ tin cậy hoặc yêu cầu rà soát, không tự động xóa cảnh báo.

## 4. Quy trình đánh giá tiếp theo

Hiệu chỉnh chỉ trên tập phát triển. Trước khi đo giữ kín, khóa phiên bản mã, prompt, mô hình, cấu hình rule, phiên bản Semgrep, dữ liệu và cách tính chỉ số. Tập thi OWASP Python đã tham gia phát hiện lỗi rò rỉ nhãn nên không được dùng lại làm bằng chứng giữ kín. Phép xác nhận mới cần benchmark độc lập hoặc tập CVE Python có cặp trước/sau vá và nhãn được che khỏi hệ thống.

Lệnh vận hành kỹ thuật trên Windows được giữ trong hướng dẫn cài đặt; lệnh chấm bộ phát triển là `python scripts/run_trace_e2e.py dev --benchmark-root "D:\BenchmarkPython"`. Không chạy lại tập thi cũ để tuyên bố kết quả nghiên cứu mới.
