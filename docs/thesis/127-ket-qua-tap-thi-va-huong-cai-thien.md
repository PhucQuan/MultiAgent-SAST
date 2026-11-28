# Kết quả đánh giá Aegis-SAST trên OWASP Benchmark Python

## 1. Kết luận hiện tại

Aegis-SAST có pipeline quét Python kết hợp luật tĩnh, phân tích cấu trúc mã, đề cử tuyến dữ liệu và triage bằng mô hình ngôn ngữ. Tuy nhiên, hiện chưa có điểm tập thi hợp lệ cho **một cấu hình tích hợp đã khóa**, vì phát hiện sai sót trong bộ chạy cũ: bước chọn tuyến có sử dụng loại CWE trong nhãn chuẩn. Do đó, các điểm trước đây của cấu hình có triage cần được rút khỏi kết luận khoa học; không chạy lại tập thi đã dùng để chỉnh sửa.

Điểm OWASP 14,91/100 dưới đây là một phép đo lịch sử của bộ dò sản phẩm Aegis kết hợp Semgrep, không có triage bằng mô hình. Chỉ giữ số này làm đường cơ sở kỹ thuật, không xem là điểm của pipeline nghiên cứu đầy đủ. Kết quả có thể trích dẫn chính thức cho cấu hình tích hợp mới sẽ được báo cáo sau khi đánh giá trên một tập giữ kín độc lập.

## 2. Cách chấm và phạm vi

OWASP Benchmark Python cung cấp ca có lỗ hổng và ca an toàn theo từng nhóm CWE. Một cảnh báo chỉ được tính đúng cho nhóm khi loại lỗ hổng của cảnh báo khớp nhãn chuẩn của ca. Precision, Recall và F1 được tính từ TP, FP, FN; điểm OWASP là trung bình theo nhóm của (TPR − FPR) × 100, không phải F1.

| Phép đo | Phạm vi | Kết quả | Cách sử dụng |
|---|---|---:|---|
| Aegis + Semgrep, không triage | 1.230 ca, 14 nhóm lỗi | 14,91/100 điểm OWASP; Precision 0,439; Recall 0,356; F1 0,393 | Đường cơ sở lịch sử của bộ dò |
| Pipeline tích hợp gồm phát hiện, đề cử tuyến và S1 | Tập thi 887 ca | Chưa có điểm hợp lệ | Điểm cũ bị rút do lỗi phương pháp; không chạy lại trên cùng tập |
| Tuyến một mỗi ca + S1 (cấu hình chuẩn hiện tại) | Tập phát triển, 343 ca (130 thật) | Precision 0,832; Recall 0,838; F1 0,835; OWASP 76,58; 0 lỗi API | Số sơ bộ hợp lệ; bỏ sót toàn bộ 21 ca băm yếu |
| Tuyến mỗi loại lỗi + S1 (ứng viên, cờ thử nghiệm) | Tập phát triển, 343 ca (130 thật) | Precision 0,833; Recall 1,000; F1 0,909; OWASP 83,29; 0 lỗi API | Số sơ bộ hợp lệ; chọn tuyến không đọc nhãn; cần khóa trước khi đo trên tập giữ kín |
| Cổng loại cảnh báo theo hồ sơ đường đi | Tập phát triển | Precision 0,804; Recall 0,346; 0 lỗi dịch vụ | Không dùng để loại cảnh báo; độ phủ quá thấp |

Các số trên không được cộng hoặc ghép thành một điểm duy nhất. Phép đo đầu là bộ dò không triage; phép đo thứ hai là pipeline nghiên cứu tích hợp; phép đo thứ ba chỉ đánh giá bộ kiểm tra đường đi trên tập phát triển.

## 3. Vì sao rút các điểm triage trước đây

Trong bộ chạy cũ, việc chọn tuyến được giới hạn theo loại CWE đúng của từng ca. Nhãn chuẩn vì thế đã ảnh hưởng đến ứng viên đưa vào LLM trước khi tính điểm. Đây là rò rỉ nhãn, khiến các chỉ số Precision, Recall và F1 của cấu hình có triage không phản ánh cách hệ thống sẽ hoạt động khi quét mã chưa biết đáp án. Các kết quả 0,872, 0,876, 0,878, 0,886 và 81,62/100 được lưu trong báo cáo cũ đều không còn được dùng làm kết luận.

Bộ chạy chuẩn hiện chọn tuyến có điểm cao nhất của từng ca mà không đọc nhãn CWE; chỉ sau khi toàn bộ phát hiện và triage hoàn tất mới đối chiếu nhãn để chấm. Do tập thi đã được dùng để phát hiện lỗi phương pháp và định hướng sửa bộ chạy, kết quả từ lần chạy lại trên cùng tập không được xem là đánh giá giữ kín. Cần dùng một bản benchmark độc lập hoặc tập CVE mới, được khóa trước khi đo.

## 4. Cấu hình đánh giá tích hợp cần khóa

Để người đánh giá chạy cùng một pipeline, hồ sơ chuẩn gồm các thành phần sau:

1. Phát hiện cảnh báo bằng các luật Aegis và Semgrep.
2. Phân tích AST và đồ thị lời gọi Python để đề cử tối đa một tuyến điểm cao nhất cho mỗi ca, không dùng nhãn chuẩn.
3. Đưa cảnh báo cần theo dõi luồng dữ liệu qua S1; giữ cảnh báo khi kết quả là chưa đủ bằng chứng.
4. Giữ theo luật các điểm nguy hiểm không yêu cầu luồng dữ liệu.
5. Không bật cổng loại cảnh báo và không bật hội đồng nhiều vai trong điểm chính.
6. Chỉ chấp nhận phép đo khi không có lỗi gọi dịch vụ; lỗi API phải làm lệnh kết thúc với trạng thái thất bại.

Kết quả chuẩn cần lưu số ca, TP, FP, FN, TN, Precision, Recall, F1, điểm OWASP theo nhóm, tỷ lệ câu trả lời không đọc được, số lỗi API, dấu vân tay dữ liệu, phiên bản mã, lời nhắc, mô hình và phiên bản Semgrep. Thông tin xác thực không được ghi vào báo cáo.

## 5. Lệnh chạy và tái lập

Trên Windows, cài các gói theo hướng dẫn vận hành, chuẩn bị máy chủ mô hình tương thích OpenAI và đặt thư mục bộ dữ liệu OWASP Benchmark Python vào máy. Sau đó chạy:

```bat
scripts\chay_aegis.cmd bench "D:\BenchmarkPython"
```

Lệnh in một bảng theo nhóm CWE và lưu bản tóm tắt cùng danh sách phát hiện vào thư mục kết quả làm việc. Cần đọc dòng trạng thái cuối: nếu có lỗi API, lượt chấm không hợp lệ. Tập thi OWASP hiện có đã được dùng để dò lỗi phương pháp, vì vậy không dùng kết quả chạy lại trên chính tập này làm bằng chứng giữ kín trong khóa luận.

Trong giai đoạn phát triển, chỉ điều chỉnh trên tập dev bằng lệnh kỹ thuật:

```powershell
python scripts/run_trace_e2e.py dev --benchmark-root "D:\BenchmarkPython"
```

## 6. Phân tích lỗi và hướng cải thiện

- **Duyệt đường dẫn:** tập phát triển cho thấy cần phân biệt kiểm tra thư mục gốc sau chuẩn hóa, kiểm tra tiền tố chuỗi, chỉ lấy tên tệp, denylist và giá trị đã bị ghi đè bởi nhánh hằng số.
- **XPath:** đánh giá phải xét truy vấn có tham số, danh sách giá trị cho phép, giá trị thực tế sau nhánh điều kiện và cách thoát theo đúng thư viện.
- **Đầu ra mô hình:** định dạng có cấu trúc và hỏi lại một lần khi không đọc được; lỗi dịch vụ được ghi riêng, không được tính là kết luận an toàn.
- **Bỏ sót ở bước đề cử:** tám ca thật từng không có tuyến trong một phép đo cũ cần được phân tích trên tập dev; chưa dùng con số đó làm kết quả hiện hành nếu giao thức và phiên bản dữ liệu không trùng khớp.
- **Cổng đường đi:** không loại cảnh báo khi thiếu bằng chứng. Kết quả trên dev cho thấy chính sách loại cứng làm mất nhiều lỗ hổng thật; chỉ dùng để bổ sung bằng chứng hoặc hạ kết luận.

Mỗi thay đổi lời nhắc hay luật cần được đo theo cặp trên cùng tập dev. Không chọn biến thể dựa trên điểm của tập thi.

## 7. Đánh giá trên CVE thực

OWASP Benchmark là tập tổng hợp, không thay thế kiểm chứng trên phần mềm thực. Kế hoạch CVE cần chọn dự án Python và phiên bản có bản vá công khai; giữ cặp trước/sau vá; che nhãn và vị trí bản vá khỏi hệ thống; khóa tiêu chí “phát hiện đúng”; cho ít nhất hai người đánh giá độc lập xác nhận; ghi thời gian, token và lỗi dịch vụ. Với cỡ mẫu nhỏ, kết luận chỉ là thí điểm khả thi, không khái quát cho mọi dự án.

## 8. Tuyên bố phù hợp cho khóa luận

**Hiện trạng:** nguyên mẫu SAST Python chạy được, kết hợp phát hiện tĩnh, đề cử tuyến, triage bằng chứng và xuất báo cáo.

**Khoảng trống:** điểm tích hợp có triage hiện chưa có đánh giá giữ kín hợp lệ; độ chính xác với duyệt đường dẫn và XPath còn cần cải thiện; phân tích liên tệp chưa bao quát mọi cấu trúc Python.

**Đóng góp nghiên cứu:** thiết kế pipeline kết hợp đề cử tuyến bằng phân tích tĩnh, phân loại có bằng chứng bằng mô hình ngôn ngữ và kiểm tra độc lập; đóng góp về hiệu quả chỉ được khẳng định khi phép đo độc lập mới hoàn tất.

**Giá trị trình diễn:** quét dự án Python, xem cảnh báo cùng bằng chứng, xuất báo cáo và chạy một lệnh chấm có hồ sơ cấu hình tái lập.

Không tuyên bố hệ thống tìm được mọi lỗ hổng, tự chủ phát hiện mọi CVE hoặc đạt mức sẵn sàng vận hành thay thế sản phẩm SAST chuyên dụng.

## 9. Ghi chú về hai cách chọn tuyến (cập nhật)

Cấu hình chuẩn giữ một tuyến điểm cao nhất mỗi ca. Với nhóm băm yếu, tuyến này thua tuyến của loại lỗi khác trong cùng tệp nên 21/21 ca bị bỏ sót. Cách giữ một tuyến điểm cao nhất cho **từng loại lỗi** trong mỗi ca (cờ `--routes-per-cwe`) vẫn không đọc nhãn CWE và đưa độ phủ trên tập phát triển từ 0,838 lên 1,000 với độ chính xác gần như không đổi (0,832 so với 0,833). Hai số này chỉ đo trên tập phát triển. Nếu chọn cách này làm cấu hình chuẩn thì phải khóa trước, rồi đo một lần trên bộ dữ liệu giữ kín mới; không dùng tập thi OWASP đã được dùng để dò lỗi phương pháp. Các nhóm còn báo nhầm nhiều nhất ở tập phát triển: duyệt đường dẫn (10/27), XXE (4/8), XPath (4/33), XSS (4/18), LDAP (3/3).
