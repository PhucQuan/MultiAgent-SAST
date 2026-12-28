# Hướng dẫn cài đặt và chạy MultiAgent-SAST (Aegis-SAST)

Đề tài: Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST và Mô hình ngôn ngữ lớn (LLM) nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn.
Nhóm: Trần Hoàng Phúc Quân (23110146), Phạm Thị Vân Ánh (23110076). GVHD: TS. Lê Vĩnh Thịnh.
Mã nguồn: https://github.com/PhucQuan/MultiAgent-SAST

Có hai cách chạy. Cách 1 dùng Docker, ít bước nhất. Cách 2 chạy trực tiếp trên máy, dùng khi cần sửa mã hoặc chạy kiểm thử.

## 1. Gói nộp gồm những gì

| Thành phần | Vị trí |
|---|---|
| Mã nguồn lõi phân tích, máy chủ web và tác tử | `aegis/` |
| Giao diện web (Next.js) | `apps/findings-dashboard/` |
| Bộ luật Semgrep | `rules/` |
| Cơ sở dữ liệu (cấu trúc bảng và dữ liệu mẫu) | `database/aegis_sast.sql` |
| Dữ liệu AI (mục 6) | `aegis/knowledge/`, `artifacts/`, `datasets_manifest/` |
| Bộ kiểm thử tự động | `tests_v3/` |
| Dự án mẫu có lỗ hổng để thử | `examples/` |
| Cấu hình Docker | `Dockerfile`, `docker-compose.yml`, `docker/` |
| Pipeline CI | `.github/workflows/ci.yml` |

## 2. Yêu cầu

| Thành phần | Phiên bản | Ghi chú |
|---|---|---|
| Docker Desktop | 4.x trở lên | Bắt buộc với cách 1; với cách 2 chỉ cần nếu muốn bước kiểm chứng bằng thực thi |
| Python | 3.10 trở lên (nhóm dùng 3.12) | Cách 2 |
| Node.js | 20 trở lên | Cách 2, cho giao diện web |
| Git | bất kỳ | Để quét kho mã từ đường dẫn Git |
| Máy chủ LLM | API tương thích OpenAI | Không bắt buộc; thiếu thì hệ thống chạy như công cụ quét tĩnh |

Máy nên có từ 8 GB RAM. Quét một dự án cỡ 2.700 tệp Python cần khoảng 15 đến 20 phút khi bật LLM.

## 3. Cấu hình mô hình ngôn ngữ (không bắt buộc)

Sao chép tệp mẫu rồi điền thông tin máy chủ mô hình:

```powershell
Copy-Item .env.example .env.local
```

Trong `.env.local`:

```
OPENAI_COMPATIBLE_BASE_URL=https://<máy chủ mô hình>/v1
OPENAI_COMPATIBLE_API_KEY=<khóa>
OPENAI_COMPATIBLE_MODEL=Qwen/Qwen3.8-27B-FP8
```

Nhóm dùng Qwen3.8-27B-FP8. Có thể dùng bất kỳ máy chủ nào theo chuẩn OpenAI (vLLM, Ollama, OpenAI, OpenRouter...). Tệp `.env.local` đã bị Git bỏ qua; không đưa khóa vào mã nguồn. Gói nộp không kèm khóa của nhóm.

Không có `.env.local` thì hệ thống vẫn chạy: chọn chiến lược "No filtering" (S0) khi quét.

## 4. Cách 1: chạy bằng Docker

```powershell
docker compose up --build
```

Lệnh này dựng ba container: PostgreSQL 15 (cơ sở dữ liệu), backend (cổng 8000) và giao diện (cổng 3000). Lần đầu mất khoảng 5 đến 10 phút.

Bản Docker luôn yêu cầu đăng nhập. Khóa quản trị được in một lần ở lần chạy đầu:

```powershell
docker compose logs backend
```

Mở http://localhost:3000 và đăng nhập bằng khóa đó. Mất khóa thì tạo khóa mới:

```powershell
docker compose stop backend
docker compose run --rm --service-ports backend python -m aegis serve --host 0.0.0.0 --new-admin-key
```

### Nạp dữ liệu mẫu vào PostgreSQL

Ứng dụng tự tạo bảng khi khởi động. Để nạp sẵn các lượt quét mẫu:

```powershell
Get-Content database\aegis_sast.sql | docker compose exec -T db psql -U aegis -d aegis_sast
```

Thông tin kết nối mặc định (đổi trong biến môi trường `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` trước khi triển khai thật): người dùng `aegis`, cơ sở dữ liệu `aegis_sast`.

## 5. Cách 2: chạy trực tiếp trên Windows

```powershell
git clone https://github.com/PhucQuan/MultiAgent-SAST.git
cd MultiAgent-SAST
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
npm --prefix apps/findings-dashboard install
```

Chạy máy chủ và giao diện (hai cửa sổ):

```powershell
python -m aegis serve --port 8000
```

```powershell
npm --prefix apps/findings-dashboard run dev -- --port 3000
```

Hoặc chạy cả hai bằng một lệnh:

```powershell
scripts\chay_web.cmd
```

Mở http://localhost:3000. Khi máy chủ chỉ nghe trên localhost thì không cần đăng nhập.

Ở cách này, cơ sở dữ liệu là SQLite, tự tạo tại `.aegis_cache/web_scans/aegis.db` (hoặc trong thư mục `AEGIS_WORK` nếu có đặt). Muốn dùng PostgreSQL thì đặt biến `AEGIS_DATABASE_URL`, ví dụ `postgresql+psycopg2://aegis:<mật khẩu>@localhost:5432/aegis_sast`.

### Dùng dòng lệnh, không cần giao diện

```powershell
python -m aegis scan examples/cross_file_rce --strategy S0 -o out
python -m aegis scan examples/cross_file_rce --strategy S1 --trace-routes -o out
```

Kết quả nằm trong `out/`: `aegis-report.json`, `aegis-report.md`, `aegis.sarif`, `scan-summary.json`.

### Bật bước kiểm chứng bằng thực thi

Bước này cần Docker đang chạy. Mặc định (`AEGIS_POC=auto`) hệ thống dùng image `python:3.12-slim`; thư viện nào của dự án không có trong image sẽ được thay bằng mock. Muốn đoạn mã gọi tới thư viện thật của dự án được quét, dựng image riêng cho dự án đó một lần (chỉ lúc dựng mới có mạng):

```powershell
docker build -f docker/poc.Dockerfile --build-arg REQUIREMENTS=requirements.txt -t aegis-poc:myproj <thư mục dự án>
```

Sau đó đặt `AEGIS_POC=docker` và `AEGIS_POC_IMAGE=aegis-poc:myproj` trong `.env.local`. Không có Docker thì bước này tự bỏ qua và báo cáo ghi rõ lý do.

## 6. Dữ liệu AI

Hệ thống không huấn luyện mô hình riêng. Mô hình được gọi qua API, nên "dữ liệu AI" gồm tri thức nạp vào lời nhắc, nhãn do mô hình sinh ra và kết quả thực nghiệm:

| Dữ liệu | Vị trí | Nội dung |
|---|---|---|
| Playbook và tri thức CWE | `aegis/knowledge/playbooks/`, `aegis/knowledge/cwe.py` | Hướng dẫn theo loại lỗi đưa vào gói bằng chứng cho tác tử |
| Nhãn API bên ngoài | `aegis/knowledge/api_models.json` | Nhãn sink, propagator, safe do người duyệt; nhãn do LLM học được lưu riêng trong thư mục làm việc |
| Lời nhắc của các tác tử | `aegis/triage/`, `aegis/autonomous/` | Câu lệnh hệ thống của tác tử thẩm định, điều tra, lập kế hoạch, khám phá |
| Kết luận của mô hình trên benchmark | `artifacts/aegis_v3/` | Kết luận từng cảnh báo, điểm số, khoảng tin cậy |
| Kết quả kiểm chứng bằng thực thi | `artifacts/dismissal_audit/` | 63 ca tự dựng và 7 CVE thật |
| Danh sách bộ dữ liệu | `datasets_manifest/` | Danh sách CVE thí điểm và các ca của OWASP Benchmark |
| Bộ ca dựng sẵn và trình điều khiển CVE | `benchmarks/` | Mã nguồn tạo lại các thực nghiệm |

OWASP Benchmark Python và Java không nằm trong gói vì dung lượng lớn; tải tại https://github.com/OWASP-Benchmark. Lệnh chạy lại từng thực nghiệm có trong `scripts/` và trong báo cáo đầy đủ, chương 6.

## 7. Kịch bản thử nhanh

1. Mở http://localhost:3000, vào trang Scans.
2. Nhập đường dẫn thư mục `examples/cross_file_rce` (đường dẫn tuyệt đối), chọn chiến lược có LLM nếu đã cấu hình, bấm Start scan.
3. Theo dõi tiến trình. Khi xong, vào Issues: cảnh báo chèn lệnh đi qua ba tệp (route Flask, hàm dịch vụ, hàm gọi `os.system`) hiện kèm luồng dữ liệu và đoạn mã được trích dẫn.
4. Bấm vào cảnh báo để xem bằng chứng, đánh dấu đúng hoặc sai, rồi xuất SARIF hoặc Markdown ở trang Reports.

## 8. Chạy kiểm thử

```powershell
python -m pytest tests_v3 -q
ruff check aegis tests_v3 scripts
npm --prefix apps/findings-dashboard exec tsc -- --noEmit
```

Bộ kiểm thử đầy đủ mất khoảng 10 đến 17 phút. Trên máy có Docker, đặt `AEGIS_POC=off` nếu muốn kết quả giống trên CI.

## 9. Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Giao diện báo không gọi được API | Kiểm tra backend đang chạy ở cổng 8000; nếu đổi cổng giao diện thì thêm địa chỉ đó vào `AEGIS_ALLOWED_ORIGINS` |
| Báo "Model-based triage needs a model server configured" | Chưa có `.env.local`; điền mục 3 hoặc chọn chiến lược S0 |
| Semgrep chạy lâu hoặc bị dừng trên dự án lớn | Tăng `AEGIS_SEMGREP_TIMEOUT`, giảm `AEGIS_SEMGREP_JOBS` nếu máy ít RAM |
| Bước PoC bị bỏ qua | Docker chưa chạy, hoặc chưa dựng image sandbox (mục 5) |
| Docker báo trùng cổng 3000, 8000 hoặc 5432 | Tắt chương trình đang dùng cổng đó hoặc đổi cổng trong `docker-compose.yml` |
| Lỗi font tiếng Việt trong cửa sổ lệnh Windows | Đặt `PYTHONUTF8=1` trước khi chạy |
