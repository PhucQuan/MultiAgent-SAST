# Hướng dẫn cài đặt, quét và chấm Aegis-SAST v3

Hướng dẫn này dành cho máy Windows có Python 3.12. Gói v3 chạy bằng dòng lệnh; không cần khởi động backend riêng. Các lệnh PowerShell bên dưới dùng đường dẫn Windows thông thường.

## 1. Cài đặt

Mở PowerShell tại thư mục dự án:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements-aegis.txt
python -m pip install -r requirements-dev.txt
python -m pytest tests_v3 -q
```

Để quét mã, cần Semgrep trong môi trường Python. LLM không bắt buộc cho lượt quét tĩnh; nó cần thiết cho triage, hội đồng và xác minh hồ sơ đường đi.

## 2. Cấu hình máy chủ LLM và thư mục dữ liệu

Tạo `.env.local` ở thư mục gốc của kho mã. Không gửi tệp này lên Git và không đưa khóa vào báo cáo:

```text
OPENAI_COMPATIBLE_BASE_URL=https://<dia-chi-may-chu>/v1
OPENAI_COMPATIBLE_API_KEY=<khoa-do-nguoi-dung-cap>
OPENAI_COMPATIBLE_MODEL=<ten-mo-hinh>
AEGIS_WORK=D:/aegis_work
```

Địa chỉ máy chủ cần có phần `/v1`. Thư mục làm việc chứa bộ nhớ đệm mô hình và tệp tạm; chọn ổ có đủ dung lượng. Trên máy không có ổ D:, đổi giá trị này sang thư mục phù hợp với máy đó.

## 3. Quét dự án

Quét tĩnh, triage bằng một lượt LLM, thêm tuyến Python và kiểm tra hồ sơ đường đi:

```powershell
python -m aegis --mode research --workers 4 scan "D:\duong-dan\du-an" --strategy S1 --trace-routes --verify-paths --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua-quet"
```

Thay đường dẫn dự án bằng đường dẫn trên máy của bạn. Kết quả gồm báo cáo JSON đầy đủ, Markdown để đọc và SARIF để mở bằng công cụ tương thích. Trường hợp chưa xác minh được đường đi được giữ để rà soát; không diễn giải nó thành kết luận an toàn.

Nếu chỉ cần quét tĩnh mà không dùng LLM:

```powershell
python -m aegis --mode product scan "D:\duong-dan\du-an" --strategy S0 --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua-quet"
```

## 4. Chấm OWASP Benchmark Python

Tải OWASP Benchmark Python từ nguồn chính thức và giải nén. Thư mục gốc phải có thư mục `testcode` và một tệp `expectedresults` dạng CSV. Không chấm đường dẫn này cho đến khi chuẩn bị xong dữ liệu.

### Chạy tập phát triển

Chỉ dùng tập phát triển để xem lỗi, điều chỉnh cấu hình và lời nhắc:

```powershell
python scripts/run_trace_e2e.py dev --benchmark-root "D:\BenchmarkPython" --output-dir "D:\aegis_work\owasp-dev" --workers 4
```

Lệnh tắt:

```powershell
scripts\chay_aegis.cmd bench "D:\BenchmarkPython" dev
```

### Chạy tập thi cuối

Sau khi khóa mã, mô hình, lời nhắc, ngưỡng và quy tắc chấm, chạy tập thi đúng một lần:

```powershell
python scripts/run_trace_e2e.py test --benchmark-root "D:\BenchmarkPython" --output-dir "D:\aegis_work\owasp-test-final" --workers 4
```

Hoặc:

```powershell
scripts\chay_aegis.cmd bench "D:\BenchmarkPython" test
```

Không thay đổi hệ thống dựa trên điểm tập thi. Số liệu kiểm tra đường đi chỉ hợp lệ khi dòng log báo **0 lỗi gọi API**; nếu có lỗi, cần chạy lại tập phát triển và không dùng lượt lỗi làm kết quả.

## 5. Cấu hình triage khác

Các chiến lược có sẵn gồm: không triage, một lượt LLM, LLM có công cụ, hội đồng nhiều vai, hội đồng có ngưỡng và kết hợp lượt đầu với hội đồng chọn lọc. Tham số đặt trước tiểu lệnh, ví dụ:

```powershell
python -m aegis --mode research --workers 4 --theta 0.8 bench owasp-python --root "D:\BenchmarkPython" --strategies S0 S1 S5 --split dev -o "D:\aegis_work\so-sanh-dev"
```

Đây là phép so sánh triage trên cảnh báo do Semgrep cung cấp; nó không phải cùng cấu hình với phép đo đề cử tuyến nêu ở mục 4. Không so trực tiếp các kết quả nếu khác detector, tập dữ liệu hoặc chính sách giữ cảnh báo.

## 6. Đọc chỉ số và báo cáo

- **TP:** cảnh báo đúng trên ca có lỗ hổng.
- **FP:** cảnh báo còn lại trên ca an toàn.
- **FN:** ca có lỗ hổng nhưng không được phát hiện hoặc bị loại.
- **TN:** ca an toàn không còn cảnh báo.
- **Precision:** TP / (TP + FP), phản ánh tỷ lệ cảnh báo được giữ là đúng.
- **Recall:** TP / (TP + FN), phản ánh tỷ lệ lỗ hổng thật được giữ.
- **F1:** trung bình điều hòa của Precision và Recall.
- **Điểm OWASP:** scorecard riêng theo CWE, không đồng nghĩa với F1.

Khi báo cáo, ghi rõ dữ liệu, số ca, cấu hình, tập phát triển hay tập thi, lỗi API, chi phí token và cách xử lý trường hợp chưa đủ bằng chứng. Không gọi F1 của một nhánh là điểm của toàn bộ dự án.

## 7. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Không tìm thấy lệnh Semgrep | Cài lại các gói trong danh sách phụ thuộc của v3 rồi kiểm tra môi trường Python đang kích hoạt |
| Lỗi kết nối hoặc HTTP 403 | Kiểm tra địa chỉ có hậu tố `/v1`, mô hình được cấp quyền và khóa cục bộ; không ghi khóa vào log hoặc báo cáo |
| Máy chủ giới hạn tốc độ | Giảm `--workers` xuống 1 hoặc 2 và thử trên tập phát triển |
| Ổ đĩa đầy | Đặt `AEGIS_WORK` sang ổ còn dung lượng và dọn các kết quả tạm không cần thiết |
| Mô hình trả lời sai định dạng | Hệ thống hỏi lại một lần; nếu vẫn không hợp lệ, kết quả không được tính như kết luận an toàn |
| Báo cáo SARIF không mở được | Kiểm tra JSON đầu ra và thử với trình đọc SARIF tương thích phiên bản 2.1.0 |

## 8. Tình trạng kết quả

Tài liệu kết quả benchmark ghi riêng scorecard luồng sản phẩm mặc định, số đo pipeline nghiên cứu trên tập thi và thí nghiệm phát triển. Điểm giữ lại có thể báo cáo là F1 0,872 cho cấu hình đề cử tuyến, triage LLM và hạ kết luận trên tập thi 887 ca; đây không phải điểm của mọi tính năng tùy chọn hoặc điểm bảo đảm trên dự án thực.
