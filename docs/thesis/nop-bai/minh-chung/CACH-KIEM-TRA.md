# Cách kiểm tra từng số liệu

**Cập nhật 26/12/2026:** số liệu đo lại ngày 26/12 (Ruff, ESLint, quét secret, kiểm thử và độ phủ) nằm trong `do-lai-2026-12-26/`; nhật ký prompt xuất lại bằng `xuat-nhat-ky-ai.py` (266 prompt). Bảng dưới giữ nguyên số của lượt 10/12 để đối chiếu.

Mọi lệnh chạy từ thư mục gốc của repository, trên Windows, Python 3.12, Node.js 24. Tệp kết quả nằm trong `do-lai-2026-12-10/` (đo ngày 10/12/2026).

| Số liệu | Lệnh | Tệp kết quả |
|---|---|---|
| 91 test, 90 đạt, 1 bỏ qua, 399,64 giây | `python -m pytest tests_v3 -q -p no:cacheprovider --cov=aegis --cov-report=term --cov-report=json:<đích>/coverage.json --junitxml=<đích>/junit.xml` | `pytest-cov.txt`, `junit.xml` |
| Độ phủ 79% trên 5.575 lệnh | cùng lệnh trên | `coverage.json` |
| Ruff 0 lỗi (aegis, tests_v3, scripts) | `ruff check aegis tests_v3 scripts` | `ruff-aegis-tests-scripts.txt` |
| Ruff toàn repo: 21 lỗi, đều ở `docs/thesis/export_docx.py` | `ruff check .` | `ruff.txt` |
| ESLint 38 vấn đề (4 lỗi, 34 cảnh báo) | `cd apps/findings-dashboard && npx eslint src` | `eslint.txt` |
| TypeScript 0 lỗi | `cd apps/findings-dashboard && npx tsc --noEmit` | `tsc.txt` (rỗng) |
| Next.js build thành công | `cd apps/findings-dashboard && npx next build` | `next-build.txt` |
| 447 luật Semgrep hợp lệ (404 + 43) | `semgrep --validate --config rules/semgrep-oss-full --metrics off` và `--config rules/polyglot-semgrep` | `semgrep-validate.txt` |
| Cấu hình Docker Compose hợp lệ | `docker compose -f docker-compose.yml config -q` | `docker-compose-config.txt` |
| Quét mẫu khóa bí mật | `python -I -X utf8 docs/thesis/nop-bai/minh-chung/quet-secret.py` (mẫu `sk-`, `AKIA`, `ghp_`, khóa riêng, `API_KEY=` trên `git ls-files`) | `quet-secret-HEAD.txt` |
| 208 kỹ năng, 8 bảng, 4 dịch vụ Compose, 6 job CI, 106 prompt | `python -I -X utf8 docs/thesis/nop-bai/minh-chung/tai-lap-so-lieu.py` | `so-lieu/so-lieu-do-duoc.json` |
| 154 commit, theo tháng, Pull Request | cùng script (đọc `git log`) | `so-lieu/git-commits.csv` |
| OWASP Python, Java: TP/FP/FN/TN, Precision, Recall, F1, điểm | script tính lại từ bốn tệp trong `ketqua-owasp/`; tệp Python ghi mã băm tập dữ liệu và tập đáp án, tệp Java ghi mã băm lời nhắc và tên mô hình | `so-lieu/so-lieu-do-duoc.json` |
| Semgrep không lọc: 104/150/218, F1 0,361 | đọc `aegis/web/data/evaluation.json` (commit 95b0866) | `so-lieu/BANG-DOI-CHIEU.md` |
| Phép thử biến đổi L0, L1, L2 | `scripts/build_mutated_benchmark.py` rồi chấm lại với cấu hình cũ | `bien-doi/summary_mut.json` |
| 24 CVE Python đã thử, 16 hợp lệ | `scripts/run_cve_eval.py python` | `cve/*.json`, `cve/cve_full_py.rows.txt` |
| VCNAPP: 287 tệp, 69,26 giây, 300 giữ, 41 loại, 54 test bị loại, 9/9 bản vá | quét qua giao diện web (tải zip), sao chép kết quả bằng `tai-lap-so-lieu.py --ngoai D:/aegis_work` | `vcnapp/job.json`, `report-summary.json`, `ban-va.csv` |
| Tác tử điều tra (Mục 4.8.6): 100 cảnh báo cân bằng, 60 ca khó, 20 ca dev; một lần chạy thật | `python scripts/eval_investigator.py` (tập test; thêm `hard` cho tập khó), `pytest tests_v3/test_autonomous.py`; lần chạy thật qua `POST /api/v1/autonomous/runs` | `tac-tu-dieu-tra/danh-gia-*.json`, `chay-thuc-cross-file-rce.json` |

Bản ghi quét VCNAPP có đồng hồ ở mức giây: bắt đầu 10:36:21, kết thúc 10:37:31 ngày 04/12/2026; `report-summary.json` ghi thời gian lõi 69,26 giây. Con số 73,7 giây từng xuất hiện trong bản thảo không có bản ghi nào đi kèm, nên đã bỏ.

## Những gì chưa có minh chứng (ghi trong bản thảo là chưa có)

- Khảo sát bên liên quan: chưa có biên bản hoặc 30 phiếu (Phụ lục D).
- Thực nghiệm người dùng và điểm SUS: chưa có số liệu (Chương 8, Phụ lục H).
- ~~Lịch sử chạy GitHub Actions~~: đã có (cập nhật 26/12). Kho đã công khai; 28 lần chạy workflow CI từ 26/11 đến 23/12, bảy lần gần nhất đạt. Bảng ở `lich-su-ci.csv`.
- Dựng container Docker: mới kiểm tra cú pháp cấu hình, chưa dựng.
- Bản cam kết và sổ theo dõi tiến độ có chữ ký (Phụ lục A, C).
- Báo cáo kiểm tra trùng lặp của Khoa (Phụ lục I).
- ~~Quét khóa bí mật trên lịch sử Git~~: đã có (cập nhật 26/12). Job gitleaks của CI quét toàn bộ lịch sử commit và đạt từ lần chạy 19 đến 28.
- Tỷ lệ thay đổi qua Pull Request và tỷ lệ tuần có commit chưa đạt ngưỡng tham chiếu của Mẫu 4.

## Bổ sung 28/12/2026: dẫn chứng cho Bảng 6.4 và Phụ lục F

| Số liệu | Lệnh | Tệp kết quả |
|---|---|---|
| Bốn dòng Python của Bảng 6.4 và bảng theo nhóm lỗi (Bảng F.3) | `python -I -X utf8 docs/thesis/nop-bai/minh-chung/cham-lai-owasp.py --bench <thư mục OWASP Python> --sarif docs/thesis/nop-bai/minh-chung/do-lai-2026-12-28/semgrep-owasp-python.sarif.gz` | `ketqua-owasp/python-test-findings.json.gz` (4.211 cảnh báo kèm kết luận S1, lượt 25/11), kết quả in ra ở `ketqua-owasp/CHAM-LAI-OWASP.md` |
| Semgrep chạy độc lập: 104/150/218/415, F1 0,361 | `semgrep --config rules/semgrep-oss-full --sarif --metrics=off --timeout 20 --jobs 4 -o <tệp> <thư mục OWASP>/testcode` | `do-lai-2026-12-28/semgrep-owasp-python.sarif.gz`, `semgrep-chay-rieng.log` (1 phút 59 giây, 4.177 cảnh báo) |
| Langflow 1.938 / 241 / 1.697, 18 phút 44 giây | quét qua giao diện Web ngày 23/12 | `langflow-2026-12-23/job.json` (nhật ký phiên), `aegis-report.md` |
