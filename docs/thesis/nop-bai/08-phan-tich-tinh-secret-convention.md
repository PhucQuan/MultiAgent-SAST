# Báo cáo phân tích tĩnh mã nguồn, quét secret và coding convention

Số liệu đo lại ngày 26/12/2026 trên commit `6d3ad07`. Tệp kết quả gốc nằm trong `minh-chung/do-lai-2026-12-26/`.

## 1. Phân tích tĩnh mã nguồn

### 1.1. Python: Ruff

- Công cụ: Ruff 0.17.6. Cấu hình trong `pyproject.toml`: bộ quy tắc E, F (lỗi cơ bản), I (thứ tự import), UP (cú pháp hiện đại), B (lỗi dễ gây bug); bản Python đích 3.10.
- Phạm vi chính (mã sản phẩm, kiểm thử, script): `ruff check aegis tests_v3 scripts`.

| Lượt | Phạm vi | Kết quả |
|---|---|---|
| Trước khi sửa (11/2026) | `aegis`, `tests_v3`, `scripts` | 46 lỗi ([ruff-truoc-khi-sua.txt](minh-chung/ruff-truoc-khi-sua.txt)) |
| 26/12/2026 | `aegis`, `tests_v3`, `scripts` | 0 lỗi ([ruff.txt](minh-chung/do-lai-2026-12-26/ruff.txt)) |
| 26/12/2026 | Toàn repo | 27 lỗi ([ruff-toan-repo.txt](minh-chung/do-lai-2026-12-26/ruff-toan-repo.txt)) |

27 lỗi ở lượt toàn repo nằm ngoài mã sản phẩm: 17 lỗi trong `examples/` (các tệp mẫu cố ý viết có lỗ hổng để thử công cụ) và 10 lỗi trong script vẽ hình, xuất tài liệu của `docs/thesis/`. Nhóm giữ nguyên các tệp mẫu vì sửa sẽ làm mất ca thử.

Ruff chạy tự động trong job `lint` của CI ở mỗi lần đẩy mã.

### 1.2. Giao diện: ESLint, TypeScript, Next.js

| Kiểm tra | Lệnh (trong `apps/findings-dashboard`) | Kết quả 26/12 |
|---|---|---|
| ESLint (bộ luật của Next.js) | `npx eslint src` | 0 lỗi, 35 cảnh báo ([eslint.txt](minh-chung/do-lai-2026-12-26/eslint.txt)) |
| Kiểm tra kiểu TypeScript | `npx tsc --noEmit` | 0 lỗi (job `frontend` của CI) |
| Biên dịch Next.js | `npx next build` | Thành công (job `frontend` của CI) |

Phân loại 35 cảnh báo ESLint:
- 31 cảnh báo biến hoặc import khai báo mà không dùng (`@typescript-eslint/no-unused-vars`).
- 3 cảnh báo về `react-hooks/exhaustive-deps` (một `useEffect` thiếu phụ thuộc, hai chỉ thị tắt luật không còn cần).
- 1 cảnh báo trình biên dịch React bỏ qua một thành phần dùng thư viện không tương thích.

So với lượt 10/12 (4 lỗi `react-hooks/set-state-in-effect` và 34 cảnh báo), 4 lỗi đã được sửa. Các cảnh báo còn lại không làm giao diện chạy sai; nhóm ghi chúng là nợ kỹ thuật mức thấp.

### 1.3. Tự quét bằng Semgrep

Job `self-scan` của CI dùng Semgrep với bộ luật của chính dự án để quét `aegis` và `scripts`, lưu kết quả SARIF thành artifact `self-scan-sarif` ở mỗi lần chạy. Báo cáo tự quét trước đây: `docs/thesis/97-bao-cao-self-scan-aegis-sast-2026-11-06.md`.

## 2. Quét secret

### 2.1. gitleaks trên toàn bộ lịch sử commit

Job `secret-scan` của CI chạy gitleaks với `fetch-depth: 0`, tức là quét cả lịch sử commit chứ không chỉ phiên bản hiện tại. Job này đạt ở tất cả các lần chạy từ lần 19 đến lần 28 (18/12 đến 23/12/2026); lịch sử ở hạng mục pipeline và `minh-chung/lich-su-ci.csv`. Các lần lỗi trước đó: 8, 15, 17, 18.

### 2.2. Quét mẫu trên phiên bản hiện tại

Lệnh: `python -I -X utf8 docs/thesis/nop-bai/minh-chung/quet-secret.py`. Script tìm các mẫu `sk-…`, `AKIA…`, `ghp_…`, khóa riêng (private key), `API_KEY=…` trên mọi tệp văn bản Git theo dõi, chỉ ghi tên mẫu, tệp và dòng.

Kết quả 26/12: 1.702 tệp, 25 kết quả khớp, 0 khóa thật ([quet-secret-HEAD.txt](minh-chung/do-lai-2026-12-26/quet-secret-HEAD.txt)).

| Nơi khớp | Số | Đánh giá |
|---|---|---|
| `aegis/knowledge/playbooks/secrets/*.md` | 23 | Ví dụ minh họa trong tài liệu hướng dẫn xử lý lộ khóa |
| `.env.example` | 1 | Giá trị giữ chỗ dạng "thay bằng khóa của bạn" |
| `tests_v3/test_remediate_ci.py` | 1 | Khóa giả trong ca kiểm thử |

### 2.3. Quản lý khóa thật

- Khóa của máy chủ LLM chỉ nằm trong `.env.local`. Tệp này có trong `.gitignore` và không có trong Git.
- Thông báo lỗi của trình gọi LLM che khóa (ca kiểm thử `test_llm_errors_redact_api_keys`).
- Khóa từng được dán vào một phiên trò chuyện với trợ lý AI. Bản nhật ký AI nộp kèm đã che khóa này. Nhóm cần đổi khóa trên máy chủ LLM trước khi bảo vệ.

## 3. Coding convention của nhóm

Các quy tắc dưới đây đã áp dụng vào mã; quy tắc nào kiểm tra được bằng công cụ thì có ghi kèm.

| # | Quy tắc | Kiểm tra bằng |
|---|---|---|
| 1 | Python 3.10 trở lên; hàm công khai có chú thích kiểu | Ruff `UP`, CI chạy Python 3.10 và 3.12 |
| 2 | Đặt tên: hàm và biến `snake_case`, lớp `PascalCase`, hằng `CHỮ_HOA`; không đặt tên một chữ `l`, `O`, `I` | Ruff `E741` |
| 3 | Dòng dài tối đa khoảng 130 ký tự (khai báo `line-length = 130`; lỗi E501 tắt nên đây là quy ước, không chặn) | Xem lại khi review |
| 4 | Import sắp xếp theo chuẩn, không import thừa | Ruff `I`, `F401` |
| 5 | Mọi tầng dùng chung các lớp dữ liệu trong `aegis/ir/models.py`, không tự tạo định dạng riêng | Ca kiểm thử hợp đồng dữ liệu giữa API và giao diện |
| 6 | Không nuốt lỗi âm thầm; khi gọi LLM lỗi thì giữ cảnh báo (fail-open) và ghi lý do | `test_pipeline_fail_open_and_fp_suppression_in_sarif` |
| 7 | Khóa bí mật chỉ đặt trong `.env.local`; không đưa vào mã, tài liệu, log | gitleaks trong CI, script quét mẫu |
| 8 | Mỗi chức năng mới có ca kiểm thử trong `tests_v3/`, kèm ít nhất một ca lỗi hoặc ca an toàn | Job `test` của CI |
| 9 | Commit một việc một lần, tiêu đề dạng `feat:`, `fix:`, `docs:`, `refactor:`, `test:`; dùng đúng tên và email Git của mình | Xem lịch sử commit |
| 10 | Không rò rỉ nhãn khi chấm: mã chọn tuyến không đọc đáp án; chỉnh cấu hình trên tập dev, chạy tập test một lần | `test_benchmark_route_selection_does_not_read_expected_cwe` |
| 11 | Giao diện TypeScript: không lỗi kiểu, không lỗi ESLint; cảnh báo được giảm dần | Job `frontend` của CI |

Quy tắc 9 chỉ được tuân thủ đầy đủ từ ngày 22/12. Trước đó phần lớn commit mang tên `test` vì máy của một thành viên chưa đặt tên Git (xem hạng mục repository).
