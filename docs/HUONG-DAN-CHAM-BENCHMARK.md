# Hướng dẫn chấm OWASP Benchmark bằng Aegis-SAST

Dành cho thành viên nhóm muốn chạy lại và kiểm tra kết quả. Làm theo thứ tự, mỗi bước một lệnh.

## 1. Cần có
- Windows, Python 3.10 trở lên, Git.
- Một máy chủ mô hình ngôn ngữ tương thích OpenAI (địa chỉ kết thúc bằng `/v1`, khóa và tên mô hình). Không có mô hình thì quét được nhưng không có bước lọc, nên không ra điểm của Aegis.
- Khoảng 5 GB ổ đĩa trống.

## 2. Lấy mã và cài thư viện
```powershell
git clone https://github.com/PhucQuan/MultiAgent-SAST.git
cd MultiAgent-SAST
python -m pip install -r requirements-dev.txt
python -m pytest tests_v3 -q
```
Kết quả mong đợi: `71 passed`.

## 3. Tải hai bộ benchmark (ngoài kho mã)
```powershell
git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git D:\BenchmarkPython
git clone https://github.com/OWASP-Benchmark/BenchmarkJava.git D:\BenchmarkJava
```
Có thể đặt ở thư mục khác, miễn là truyền đường dẫn ở bước 5.

## 4. Điền thông tin mô hình
```powershell
Copy-Item .env.example .env.local
notepad .env.local
```
Điền `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY`, `OPENAI_COMPATIBLE_MODEL`. Tệp `.env.local` đã bị Git bỏ qua, không đưa khóa lên GitHub.

## 5. Chạy chấm
Chấm cả Python và Java trên tập test, rồi in bảng scorecard:
```powershell
scripts\cham_benchmark.cmd test D:\BenchmarkPython D:\BenchmarkJava
```
Muốn chạy nhanh để thử, dùng tập dev (nhỏ hơn):
```powershell
scripts\cham_benchmark.cmd dev D:\BenchmarkPython D:\BenchmarkJava
```
Kết quả nằm ở thư mục `ketqua_cham\` (mỗi ngôn ngữ một thư mục có `summary.json` và `findings.json`). Chạy tập test lần đầu mất vài giờ vì phải gọi mô hình cho từng ca.

## 6. Cách đọc kết quả
- **TP, FP, FN, TN:** đếm theo từng ca benchmark. Ca có lỗ hổng thật mà Aegis báo đúng loại lỗi là TP; ca an toàn mà Aegis vẫn báo là FP.
- **TPR = TP / (TP + FN)**, **FPR = FP / (FP + TN)**, **Score = TPR − FPR**: cách tính điểm theo chuẩn của OWASP Benchmark.
- **Precision, Recall, F1** và khoảng tin cậy 95% nằm trong `summary.json`.

## 7. Kết quả của nhóm để đối chiếu
Tập test, đã chạy hai lần với cùng cấu hình (tệp gốc ở `docs/thesis/nop-bai/minh-chung/ketqua-owasp/`):

| | Lượt gốc | Chạy lại | F1 | Score |
|---|---|---|---|---|
| Python (887 ca) | TP 316, FP 52, FN 6, TN 513 | TP 316, FP 51, FN 6, TN 514 | 0,916 và 0,917 | +88,9% và +89,1% |
| Java (1.931 ca) | TP 976, FP 342, FN 29, TN 584 | TP 975, FP 340, FN 30, TN 586 | 0,840 và 0,841 | +60,2% và +60,3% |

Chênh lệch vài ca là bình thường vì mô hình ngôn ngữ không hoàn toàn tất định. Nếu dùng mô hình khác, kết quả sẽ khác. Bảng chi tiết theo từng loại lỗi nằm ở `docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md`.

## 8. Lưu ý khi diễn giải
- OWASP Benchmark là mã sinh tự động, cấu trúc lặp lại. Điểm cao ở đây không có nghĩa là công cụ cũng tốt trên dự án thật: trên 16 CVE Python thật, Aegis chỉ phát hiện 2/16 (tài liệu `docs/thesis/132-du-lieu-kiem-chung-cve.md`).
- Tập test Python từng được dùng để dò lỗi rò rỉ nhãn nên không hoàn toàn độc lập.
- Java F1 0,84 đo bằng script `scripts/run_java_benchmark.py`. Lệnh `aegis scan --language java` chạy được nhưng chưa được đo đầy đủ.

## 9. Chạy giao diện web (tùy chọn)
```powershell
scripts\chay_web.cmd
```
Mở `http://localhost:3000`, bấm **New scan**, nhập một thư mục mã nguồn (ví dụ `examples`).
