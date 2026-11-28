# Pipeline CI/CD và môi trường (hạn 07/12)

## 1. Tệp cấu hình pipeline
`.github/workflows/ci.yml` nằm trong repo, chạy khi đẩy mã lên `main` và khi mở pull request. Có 3 công việc:

| Công việc | Làm gì |
|---|---|
| `test` | Cài thư viện, chạy `pytest` với Python 3.10 và 3.12, sinh báo cáo độ phủ `coverage.xml` và lưu lại |
| `secret-scan` | Chạy gitleaks quét secret, kể cả lịch sử commit |
| `self-scan` | Dùng Semgrep quét chính mã Aegis, lưu kết quả SARIF |

## 2. Lịch sử các lần chạy
**Chưa hoàn thành.** Tệp cấu hình vừa được đẩy lên ngày 26/11/2026 và chưa có lần chạy nào được ghi nhận khi viết mục này. Việc cần làm: mở tab Actions trên GitHub, kiểm tra lần chạy đầu, sửa nếu lỗi, rồi chụp lịch sử. Hạn 07/12.

Các bước mình đã kiểm tra trên máy trước khi đẩy: `pytest` đạt 71/71 và độ phủ 86% (cùng lệnh với CI); tệp YAML đọc được.

Có thể gặp lỗi ở lần chạy đầu: gitleaks có thể đòi giấy phép nếu repo thuộc tổ chức. Nếu vậy sẽ đổi sang chạy gitleaks bằng dòng lệnh trong CI.

## 3. Môi trường đang chạy
**Chưa hoàn thành.** Hiện chỉ chạy trên máy cá nhân (`scripts\chay_web.cmd`, web ở `http://localhost:3000`). Chưa có link công khai nên chưa đo được thời gian hoạt động.

Lý do: công cụ cần gọi máy chủ LLM bằng khóa riêng và Semgrep chạy nặng, nên chưa chọn được nơi lưu trữ phù hợp. Đã có `Dockerfile` ở thư mục gốc repo để đóng gói backend (cài Python và Semgrep, chạy `python -m aegis serve`; khóa LLM truyền bằng biến môi trường lúc chạy). Kế hoạch đến 07/12:
1. Dựng thử và chạy ảnh Docker. Chưa hoàn thành: ngày 28/11 Docker Desktop trên máy chưa bật nên chưa dựng được, `Dockerfile` chưa được kiểm tra. Dựng thử bằng `docker build -t aegis-sast .` rồi đưa ảnh lên nơi chạy.
2. Đưa lên một máy chủ miễn phí hoặc máy của trường, khóa API đặt trong biến môi trường, không đưa vào repo.
3. Ghi lại thời gian hoạt động bằng một lệnh kiểm tra mỗi 5 phút.

Nếu không triển khai kịp, nhóm sẽ quay video demo và nói rõ trong báo cáo.
