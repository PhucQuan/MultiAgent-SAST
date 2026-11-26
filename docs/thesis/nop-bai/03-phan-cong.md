# Bảng phân công công việc (hạn 30/11)

Gốc link: `https://github.com/PhucQuan/MultiAgent-SAST`. Danh sách dưới đây lấy từ lịch sử commit và pull request; mã của các phiên bản cũ nằm ở thẻ Git `legacy-truoc-don-dep`.

## Phạm Thị Vân Anh
| Việc | Kết quả (link) |
|---|---|
| Làm lại giao diện bảng điều khiển thành bàn làm việc duyệt cảnh báo (danh sách, chi tiết, mã nguồn) | [commit 8784719](https://github.com/PhucQuan/MultiAgent-SAST/commit/8784719), thư mục `apps/findings-dashboard/src/components` |
| Nối giao diện với backend (gọi quét, hiển thị kết quả) | [commit a7a8121](https://github.com/PhucQuan/MultiAgent-SAST/commit/a7a8121), [PR #2](https://github.com/PhucQuan/MultiAgent-SAST/pull/2) |
| Cập nhật cách tính điểm OWASP Benchmark | [PR #1](https://github.com/PhucQuan/MultiAgent-SAST/pull/1) |
| Chỉnh bộ dò Semgrep để quét lỗ hổng web | [PR #5](https://github.com/PhucQuan/MultiAgent-SAST/pull/5), [commit 0d3ecc6](https://github.com/PhucQuan/MultiAgent-SAST/commit/0d3ecc6) |

## Nguyễn Lê Đức Tuệ
| Việc | Kết quả (link) |
|---|---|
| Thiết kế lọc cảnh báo bằng LLM dựa trên bằng chứng, khóa ngân sách gọi LLM | [PR #4](https://github.com/PhucQuan/MultiAgent-SAST/pull/4), [commit c2aebc9](https://github.com/PhucQuan/MultiAgent-SAST/commit/c2aebc9) |
| Viết bộ chấm cho benchmark PySASTBench và RealVuln | [commit ed8e585](https://github.com/PhucQuan/MultiAgent-SAST/commit/ed8e585), [commit 2a85a35](https://github.com/PhucQuan/MultiAgent-SAST/commit/2a85a35), [commit 3c05af8](https://github.com/PhucQuan/MultiAgent-SAST/commit/3c05af8) |
| Sửa bộ kiểm tra đầu ra của tác tử (bỏ sót gán cộng dồn, lời gọi thay đổi trạng thái) | [commit 48c3d77](https://github.com/PhucQuan/MultiAgent-SAST/commit/48c3d77) |

## Trần Hoàng Phúc Quân
| Việc | Kết quả (link) |
|---|---|
| Xây lại lõi Aegis v3: đề cử tuyến source-to-sink Python và Java, tự sinh đặc tả taint theo dự án, triage dựa trên bằng chứng | [commit a539be1](https://github.com/PhucQuan/MultiAgent-SAST/commit/a539be1), thư mục `aegis/trace`, `aegis/skills`, `aegis/triage` |
| Bộ chấm OWASP Benchmark Python và Java (tách dev/test, khoảng tin cậy) và bảng scorecard | `scripts/run_trace_e2e.py`, `scripts/run_java_benchmark.py`, `scripts/owasp_scorecard.py`, [commit 95b0866](https://github.com/PhucQuan/MultiAgent-SAST/commit/95b0866) |
| Sửa lỗi rò rỉ nhãn của bộ chạy cũ và rút lại số cũ | [commit 665b453](https://github.com/PhucQuan/MultiAgent-SAST/commit/665b453), [tài liệu 129](https://github.com/PhucQuan/MultiAgent-SAST/blob/main/docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md) |
| Đánh giá CVE thật (script, dữ liệu thí điểm, kết quả 16 CVE Python) | `scripts/run_cve_eval.py`, [tài liệu 132](https://github.com/PhucQuan/MultiAgent-SAST/blob/main/docs/thesis/132-du-lieu-kiem-chung-cve.md) |
| Nối bảng điều khiển với Aegis v3, lệnh chạy web một bước | [commit e35fc69](https://github.com/PhucQuan/MultiAgent-SAST/commit/e35fc69), `scripts/chay_web.cmd` |
| Pipeline CI (test, độ phủ, gitleaks, quét tĩnh) | `.github/workflows/ci.yml` |
| Thuyết minh NCKH, kế hoạch nghiên cứu 130 và 131 | `docs/thesis/BM01-thuyet-minh-NCKH-2027-Aegis-SAST.docx`, tài liệu 130, 131 |

## Việc chưa hoàn thành
| Việc | Người nhận | Lý do | Hạn |
|---|---|---|---|
| Chạy nốt CVE Python và 20 CVE Java, xác nhận thủ công | Quân, Tuệ | Mỗi dự án quét 15 đến 40 phút | 05/12 |
| Chạy ruff, gitleaks, nộp báo cáo; viết tài liệu coding convention | Vân Anh | Chưa chạy trên repo | 07/12 |
| Kế hoạch kiểm thử, test case kèm ca lỗi, danh sách defect | Tuệ | Mới có test tự động, chưa có tài liệu | 07/12 |
| Triển khai môi trường demo, ghi lịch sử CI | Vân Anh | Chưa chọn nơi lưu trữ | 07/12 |
| Thực nghiệm 5 người dùng, báo cáo | Cả nhóm | Chưa chiêu mộ người tham gia | 08/12 |
| SRS/SDD kèm sơ đồ khớp mã, nhật ký AI | Quân, Tuệ | Đang soạn | 01/12 và 08/12 |
