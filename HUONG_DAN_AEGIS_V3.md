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

Quét dự án Python bằng phân tích tĩnh, đề cử tuyến và một lượt LLM:

```powershell
python -m aegis --mode research --workers 1 scan "D:\duong-dan\du-an" --strategy S1 --trace-routes --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua-quet"
```

Thay đường dẫn dự án bằng đường dẫn trên máy của bạn. Kết quả gồm JSON, Markdown và SARIF. Cảnh báo không đủ bằng chứng vẫn được giữ để người dùng rà soát.

Nếu chỉ cần quét tĩnh mà không dùng LLM:

```powershell
python -m aegis --mode product scan "D:\duong-dan\du-an" --strategy S0 --config rules/semgrep-oss-full -o "D:\aegis_work\ket-qua-quet"
```

## 4. Chấm OWASP Benchmark Python

Tải OWASP Benchmark Python 0.1 và giải nén. Thư mục cần có `testcode` cùng `expectedresults-0.1.csv`. Bạn của bạn chỉ cần chạy lệnh chuẩn duy nhất:

```powershell
scripts\chay_aegis.cmd bench "D:\BenchmarkPython"
```

Lệnh luôn dùng cùng cấu hình: bộ dò Aegis và Semgrep, đề cử tuyến Python không dùng nhãn chuẩn, S1, giữ cảnh báo khi thiếu bằng chứng; không chạy cổng thử nghiệm hay hội đồng. Bảng in ra và tệp kết quả có đủ TP, FP, FN, TN, Precision, Recall và F1 theo nhóm. Nếu API báo lỗi, chương trình đánh dấu lượt chấm không hợp lệ.

**Giới hạn hiện tại:** các điểm triage trước đây trên tập thi 887 ca đã bị rút khỏi kết luận vì bộ chạy cũ dùng CWE chuẩn để chọn tuyến. Tập thi này đã được dùng để phát hiện và sửa lỗi phương pháp nên kết quả chạy lại không thể được xem là đánh giá giữ kín độc lập. Cần xác nhận trên một tập mới trước khi trích dẫn điểm tích hợp trong khóa luận. Đường cơ sở Aegis + Semgrep không triage đạt 14,91/100 theo scorecard OWASP trên 1.230 ca; đây không phải điểm của toàn pipeline.

## 5. Đọc chỉ số và báo cáo

- **TP:** cảnh báo đúng trên ca có lỗ hổng.
- **FP:** cảnh báo còn lại trên ca an toàn.
- **FN:** ca có lỗ hổng nhưng không được phát hiện hoặc bị loại.
- **TN:** ca an toàn không còn cảnh báo.
- **Precision:** TP / (TP + FP), phản ánh tỷ lệ cảnh báo được giữ là đúng.
- **Recall:** TP / (TP + FN), phản ánh tỷ lệ lỗ hổng thật được giữ.
- **F1:** trung bình điều hòa của Precision và Recall.
- **Điểm OWASP:** scorecard riêng theo CWE, không đồng nghĩa với F1.

Khi báo cáo, ghi rõ dữ liệu, số ca, cấu hình, tập phát triển hay tập thi, lỗi API, chi phí token và cách xử lý trường hợp chưa đủ bằng chứng. Không gọi F1 của một nhánh là điểm của toàn bộ dự án.

## 6. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Không tìm thấy lệnh Semgrep | Cài lại các gói trong danh sách phụ thuộc của v3 rồi kiểm tra môi trường Python đang kích hoạt |
| Lỗi kết nối hoặc HTTP 403 | Kiểm tra địa chỉ có hậu tố `/v1`, mô hình được cấp quyền và khóa cục bộ; không ghi khóa vào log hoặc báo cáo |
| Máy chủ giới hạn tốc độ | Giảm `--workers` xuống 1 hoặc 2 và thử trên tập phát triển |
| Ổ đĩa đầy | Đặt `AEGIS_WORK` sang ổ còn dung lượng và dọn các kết quả tạm không cần thiết |
| Mô hình trả lời sai định dạng | Hệ thống hỏi lại một lần; nếu vẫn không hợp lệ, kết quả không được tính như kết luận an toàn |
| Báo cáo SARIF không mở được | Kiểm tra JSON đầu ra và thử với trình đọc SARIF tương thích phiên bản 2.1.0 |

## 7. Tình trạng kết quả

Hiện chưa có điểm tập thi hợp lệ cho cấu hình tích hợp sau khi sửa rò rỉ nhãn. Không dùng các điểm F1 cũ trong báo cáo. Trên tập phát triển, cổng đường đi đạt Precision 0,804 và Recall 0,346 với 0 lỗi dịch vụ; vì độ phủ thấp, không dùng cổng để loại cảnh báo.
