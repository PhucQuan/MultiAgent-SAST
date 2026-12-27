# Bảng phân công công việc theo từng thành viên

Đề tài: Nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST và Mô hình ngôn ngữ lớn (LLM) nhằm tối ưu hóa độ chính xác trong kiểm thử bảo mật mã nguồn
GVHD: TS. Lê Vĩnh Thịnh
Repository: https://github.com/PhucQuan/MultiAgent-SAST

| Thành viên | MSSV | Vai trò |
|---|---|---|
| Phạm Thị Vân Ánh | 23110076 | Giao diện web, tích hợp giao diện với backend, đánh giá đối chứng với Semgrep |
| Trần Hoàng Phúc Quân | 23110146 | Nhóm trưởng; lõi phân tích, đánh giá thực nghiệm, CI, tài liệu kỹ thuật |

Hai phần việc nối với nhau qua định dạng dữ liệu chung của cảnh báo, bằng chứng và trạng thái rà soát. Khi một bên đổi định dạng này, cả hai cùng kiểm tra lại giao diện và API.

## 1. Phạm Thị Vân Ánh

| Việc | Kết quả và link |
|---|---|
| Thiết kế lại giao diện thành bàn làm việc rà soát cảnh báo (danh sách, chi tiết, mã nguồn) | [commit 8784719](https://github.com/PhucQuan/MultiAgent-SAST/commit/8784719), [PR #2](https://github.com/PhucQuan/MultiAgent-SAST/pull/2) |
| Nối giao diện với backend: gửi lượt quét, theo dõi trạng thái, hiển thị kết quả | [commit a7a8121](https://github.com/PhucQuan/MultiAgent-SAST/commit/a7a8121) |
| Cập nhật cách tính điểm OWASP Benchmark | [PR #1](https://github.com/PhucQuan/MultiAgent-SAST/pull/1), [commit 7f21901](https://github.com/PhucQuan/MultiAgent-SAST/commit/7f21901) |
| Chỉnh bộ phát hiện Semgrep cho lỗ hổng web | [PR #5](https://github.com/PhucQuan/MultiAgent-SAST/pull/5), [commit 0d3ecc6](https://github.com/PhucQuan/MultiAgent-SAST/commit/0d3ecc6) |
| Giao diện điều tra lỗ hổng và điều hướng giữa các lượt quét | [commit ca50cf0](https://github.com/PhucQuan/MultiAgent-SAST/commit/ca50cf0) |
| Kiểm thử luồng nhận kho mã và tính toàn vẹn API | [commit 90e629a](https://github.com/PhucQuan/MultiAgent-SAST/commit/90e629a), [commit 31d7bfa](https://github.com/PhucQuan/MultiAgent-SAST/commit/31d7bfa) |
| Thiết kế lại bảng điều khiển (bản cuối, gộp vào nhánh chính ngày 02/12) | [commit a08d9d0](https://github.com/PhucQuan/MultiAgent-SAST/commit/a08d9d0), [commit 7cf3b36](https://github.com/PhucQuan/MultiAgent-SAST/commit/7cf3b36), [commit gộp c785d2f](https://github.com/PhucQuan/MultiAgent-SAST/commit/c785d2f) |
| Đánh giá đối chứng với Semgrep, tổng hợp kết quả thực nghiệm cho báo cáo | Chương 6 của báo cáo cuối |

Sản phẩm bàn giao: giao diện web (`apps/findings-dashboard`); chức năng khởi tạo và theo dõi phiên phân tích; trang chi tiết lỗ hổng có luồng dữ liệu và bằng chứng; quản lý dự án và lịch sử quét; bảng thống kê cảnh báo.

## 2. Trần Hoàng Phúc Quân (nhóm trưởng)

| Việc | Kết quả và link |
|---|---|
| Xây lại lõi phân tích (Aegis v3): truy vết luồng dữ liệu Python liên tệp, đề cử tuyến Java, tự sinh đặc tả taint theo dự án, triage dựa trên bằng chứng | [commit a539be1](https://github.com/PhucQuan/MultiAgent-SAST/commit/a539be1), thư mục `aegis/trace`, `aegis/skills`, `aegis/triage` |
| Bộ chấm OWASP Benchmark Python và Java: tách dev/test, khoảng tin cậy bootstrap, scorecard | [commit 95b0866](https://github.com/PhucQuan/MultiAgent-SAST/commit/95b0866), `scripts/run_trace_e2e.py`, `scripts/run_java_benchmark.py` |
| Phát hiện và sửa lỗi rò rỉ nhãn trong bộ chấm cũ, rút lại số liệu cũ | [commit 665b453](https://github.com/PhucQuan/MultiAgent-SAST/commit/665b453), `docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md` |
| Đánh giá trên CVE thật (24 CVE Python đã thử, 16 hợp lệ) | `scripts/run_cve_eval.py`, `docs/thesis/132-du-lieu-kiem-chung-cve.md` |
| Nối bảng điều khiển với lõi mới, lệnh chạy web một bước | [commit e35fc69](https://github.com/PhucQuan/MultiAgent-SAST/commit/e35fc69), `scripts/chay_web.cmd` |
| Chạy benchmark qua đúng bộ phát hiện của sản phẩm (Semgrep và Bandit) | [commit 4ea57ac](https://github.com/PhucQuan/MultiAgent-SAST/commit/4ea57ac) |
| Kiểm chứng quyết định loại cảnh báo bằng thực thi trong container cách ly; bộ 63 ca và 7 CVE thật | [commit 1b2e493](https://github.com/PhucQuan/MultiAgent-SAST/commit/1b2e493), `aegis/poc/`, `docs/thesis/161-ket-qua-kiem-chung-dismissal-bang-thuc-thi.md` |
| Pipeline CI (lint, giao diện, Docker Compose, test kèm độ phủ, gitleaks, tự quét) | `.github/workflows/ci.yml`, [lịch sử chạy](https://github.com/PhucQuan/MultiAgent-SAST/actions) |
| Thuyết minh NCKH, bản thảo bài báo, tài liệu kỹ thuật | `docs/thesis/BM01-thuyet-minh-NCKH-2027-Aegis-SAST.docx`, `docs/thesis/163-paper-execution-verified-triage.md` |

Sản phẩm bàn giao: lõi phân tích (`aegis/`); bộ luật phát hiện đa ngôn ngữ; mô-đun truy vết luồng dữ liệu; mô-đun đóng gói bằng chứng; bộ công cụ đánh giá thực nghiệm (`benchmarks/`, `scripts/`); mô-đun kiểm chứng bằng thực thi; bộ kiểm thử tự động (`tests_v3/`).

## 3. Việc làm chung

| Việc | Người thực hiện | Kết quả |
|---|---|---|
| Thống nhất định dạng cảnh báo, bằng chứng, trạng thái rà soát giữa lõi và giao diện | Cả hai | `aegis/ir/models.py`, API trong `aegis/web/` |
| Viết báo cáo cuối và các báo cáo tuần | Cả hai | Báo cáo cuối (PDF), các báo cáo tuần trên hệ |
| Chuẩn bị và chạy thực nghiệm người dùng | Cả hai | `docs/thesis/nop-bai/thuc-nghiem-nguoi-dung/` (chưa có dữ liệu, xem hạng mục thực nghiệm người dùng) |

## 4. Ghi chú về lịch sử commit

- Phần lớn commit từ 15/07 đến 20/12 mang tên `test <test@test.com>` vì máy của Phúc Quân chưa đặt tên Git. Từ 22/12 các commit dùng đúng tên và email của thành viên.
