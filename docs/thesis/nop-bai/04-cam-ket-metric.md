# Cam kết sản phẩm cuối kỳ và bộ metric (hạn 30/11)

## Cam kết trạng thái sản phẩm cuối kỳ
| Thành phần | Trạng thái | Minh chứng |
|---|---|---|
| Quét Python và Java, báo cáo JSON, Markdown, SARIF | Hoàn thành, chạy được | `python -m aegis scan`, 70 test đạt |
| Bảng điều khiển web (Next.js và máy chủ FastAPI) | Hoàn thành, chạy local | `scripts\chay_web.cmd` |
| Chấm OWASP Benchmark, scorecard TPR/FPR | Hoàn thành | `docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md` |
| Đánh giá CVE thật | Chưa hoàn thành: mới 16 CVE Python hợp lệ, Java chưa chạy. Lý do: mỗi dự án quét 15 đến 40 phút. Hoàn thành trước 05/12 | `docs/thesis/132-du-lieu-kiem-chung-cve.md` |
| CI trên GitHub (test, độ phủ, gitleaks, quét tĩnh) | Đã có tệp cấu hình; chưa có lịch sử chạy. Có trước 07/12 | `.github/workflows/ci.yml` |
| Môi trường demo triển khai trực tuyến | Chưa hoàn thành: hiện chỉ chạy local. Lý do: chưa chọn nơi lưu trữ. Dự kiến 07/12 | chưa có |

## Metric (đo được)
| # | Metric | Cách đo | Hiện tại | Cam kết |
|---|---|---|---|---|
| 1 | F1 Python, OWASP test (887 ca) | Precision/Recall theo ca | 0,916 | ≥ 0,90 |
| 2 | Recall Python | TP/(TP+FN) | 0,981 | ≥ 0,95 |
| 3 | FPR Python | FP/(FP+TN) | 9,2% | ≤ 12% |
| 4 | Score OWASP Python | TPR − FPR | +88,9% | ≥ +85% |
| 5 | F1 Java, OWASP test (1.931 ca) | như trên | 0,840 | ≥ 0,80 |
| 6 | Score OWASP Java | TPR − FPR | +60,2% | ≥ +55% |
| 7 | Giảm false positive so với Semgrep không lọc | FP trước và sau triage | 150 → 52 (−65%) | ≥ 50% |
| 8 | Recall mất do triage | recall trước trừ sau | 0 điểm | ≤ 2 điểm |
| 9 | Tái lập | chạy lại cùng cấu hình, chênh F1 | 0,001 | ≤ 0,01 |
| 10 | CVE thật Python | phát hiện sau triage, cùng họ CWE, trong tệp bị vá | 2/16 (Semgrep 1/16) | Aegis ≥ Semgrep |
| 11 | Số test đạt | `pytest tests_v3` | 70 | ≥ 70 |
| 12 | Độ phủ mã | `pytest --cov=aegis` | 86% | ≥ 80% |
| 13 | Thời gian hoạt động môi trường demo | % thời gian truy cập được | chưa có môi trường trực tuyến | ≥ 95% trong tuần chấm, sau khi triển khai |

## Metric cho phần AI (LLM triage)
| # | Metric | Cách đo | Hiện tại | Cam kết |
|---|---|---|---|---|
| A1 | Độ chính xác kết luận trên bộ ca mẫu (đúng/tổng) | tập test OWASP có nhãn: (TP+TN)/số ca | Python 93,5% (829/887); Java 80,8% (1.560/1.931) | Python ≥ 90%; Java ≥ 78% |
| A2 | Precision của cảnh báo sau triage | TP/(TP+FP) | Python 0,859; Java 0,741 | ≥ 0,85; ≥ 0,72 |
| A3 | Tỷ lệ lỗi gọi LLM | số lỗi API/số lần gọi | 0 lỗi trên lượt chấm test | 0 trên lượt chấm cuối |
| A4 | Thời gian phản hồi triage một cảnh báo | trung bình và p95, đo trong log lượt chạy | chưa đo riêng; quét CVE 15 đến 40 phút mỗi dự án gồm 80 cảnh báo triage | đo và báo cáo trước 05/12 |

## Giới hạn
Điểm OWASP là hiệu năng trên benchmark sinh tự động; kết quả CVE thật thấp hơn nhiều (2/16). Tập test Python từng được dùng để phát hiện lỗi rò rỉ nhãn nên không hoàn toàn held-out.
