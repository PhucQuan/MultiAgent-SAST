# Bảng đối chiếu số liệu trong bản thảo với minh chứng

Sinh tự động bởi `tai-lap-so-lieu.py`; mọi giá trị ở cột 'Đo được' lấy từ tệp ở cột 'Nguồn' (đường dẫn tính từ thư mục `minh-chung/`).

| Mục | Nội dung | Bản thảo ghi | Đo được | Kết luận | Nguồn |
|---|---|---|---|---|---|
| 6.4 | OWASP Python: TP/FP/FN/TN (887 ca) | 316 / 52 / 6 / 513 | 316 / 52 / 6 / 513 | khớp | ketqua-owasp/python-test-summary.json |
| 6.4 | OWASP Python: Precision | 85,9% | 85,9% | khớp | ketqua-owasp/python-test-summary.json |
| 6.4 | OWASP Python: Recall | 98,1% | 98,1% | khớp | ketqua-owasp/python-test-summary.json |
| 6.4 | OWASP Python: F1 | 0,916 | 0,916 | khớp | ketqua-owasp/python-test-summary.json |
| 6.4 | OWASP Python: F1 chạy lại | 0,917 | 0,917 | khớp | ketqua-owasp/python-test-rerun-summary.json |
| 6.4 | OWASP Python: điểm OWASP (TPR - FPR) | +88,9% | +88,9% | khớp | tính lại từ TP/FP/FN/TN |
| 6.4 | OWASP Java: Precision / Recall / F1 (1.931 ca) | 74,1% / 97,1% / 0,840 | 74,1% / 97,1% / 0,840 | khớp | ketqua-owasp/java-test-summary.json |
| 6.4 | OWASP Java: F1 chạy lại; điểm OWASP | 0,841; +60,2% | 0,841; +60,2% | khớp | ketqua-owasp/java-test-rerun-summary.json |
| 1.2 | Semgrep không lọc: TP/FP/FN | 104 / 150 / 218 | 104 / 150 / 218 | khớp | aegis/web/data/evaluation.json (commit 95b0866) |
| 1.2 | Semgrep không lọc: Precision / Recall / F1 | 40,9% / 32,3% / 0,361 | 40,9% / 32,3% / 0,361 | khớp | aegis/web/data/evaluation.json |
| 6.4 | Giảm cảnh báo sai so với Semgrep | 65,3% (150 xuống 52) | 65,3% (150 xuống 52) | khớp | tính từ hai dòng trên |
| 6.4 | Recall tăng so với Semgrep | 65,8 điểm | 65,8 điểm | khớp | tính từ hai dòng trên |
| 6.4 | Phép thử biến đổi L0/L1/L2 (100 ca): F1 | 93,5% / 94,7% / 94,7% (gọi là độ chính xác) | 0,935 / 0,947 / 0,947 (là F1, không phải độ chính xác) | đã sửa trong bản thảo | bien-doi/summary_mut.json |
| 6.4 | 16 CVE Python: có ứng viên đúng vị trí | 9/16 | 9/16 | khớp | cve/*.json (aegis_hit_incl_unreviewed) |
| 6.4 | 16 CVE Python: còn lại sau tầng lọc / Semgrep | 2/16 và 1/16 | 2/16 và 1/16 | khớp | cve/*.json |
| 6.4 | Số CVE đã thử / hợp lệ | 16 hợp lệ | 16 hợp lệ trên 24 đã thử (4 lỗi mô hình, 4 không đổi mã) | khớp (bổ sung số đã thử) | cve/cve_full_py.rows.txt |
| 6.4 | VCNAPP: tệp nén / tệp giải nén | 71,5 MB; 1.874 tệp | 71.5 MB; 1874 tệp | khớp | vcnapp/job.json (sự kiện upload) |
| 6.4 | VCNAPP: số tệp mã nguồn được quét | 287 | 287 | khớp | vcnapp/report-summary.json |
| 6.4 | VCNAPP: thời gian quét | 73,7 giây | 69.26 giây (lõi); 70 giây theo giờ của lượt quét | đã sửa trong bản thảo | vcnapp/report-summary.json, vcnapp/job.json |
| 6.4 | VCNAPP: lỗ hổng giữ lại / loại bởi mô hình | 300 / 41 | 300 / 41 | khớp | vcnapp/job.json |
| 6.4 | VCNAPP: ứng viên test bị loại sớm | 54 | 54 | khớp | vcnapp/job.json |
| 6.4 | VCNAPP: mức nghiêm trọng | 39 / 201 / 57 / 3 | 39 / 201 / 57 / 3 | khớp | vcnapp/report-summary.json |
| 6.4 | VCNAPP: số ứng viên do mô hình xem | không nêu | 80 trên 341 ứng viên (261 ứng viên còn lại giữ nguyên chờ người duyệt) | bổ sung thông tin | vcnapp/job.json |
| 6.5 | Mốc so sánh 'hơn 600 giây' trước đây | hơn 600 giây | 1302.01 giây (134 tệp Python, 373 ứng viên); 1042.03 giây (134 tệp Python, 373 ứng viên). Khối lượng khác nên không so trực tiếp | đã sửa trong bản thảo | vcnapp/job-VCNAPP_*.json |
| 5.1 | Bản vá qua cổng kiểm chứng | 9/9 (5 AI + 4 tất định) | 9/9 (5 AI + 4 tất định) | khớp | vcnapp/ban-va.csv (bảng remediation_patches) |
| 6.2 | Tổng số test / đạt / bỏ qua | 91 / 90 / 1 | 91 / 90 / 1 | khớp | do-lai-2026-12-10/junit.xml |
| 6.2 | Thời gian chạy | 382,59 giây | 399,64 giây | đã sửa trong bản thảo | do-lai-2026-12-10/junit.xml |
| 6.2 | Độ phủ / số lệnh | 79% / 5.575 | 79% / 5.575 | khớp | do-lai-2026-12-10/coverage.json |
| 6.2 | Test theo tầng: lõi / web / tích hợp | 53 / 25 / 13 | 55 / 21 / 15 | đã sửa trong bản thảo | do-lai-2026-12-10/junit.xml (đếm theo tệp test) |
| 5.4 | Ruff (aegis, tests_v3, scripts) | 0 lỗi | 0 lỗi | khớp | do-lai-2026-12-10/ruff-aegis-tests-scripts.txt (phạm vi aegis, tests_v3, scripts) |
| 5.4 | ESLint giao diện | 38 vấn đề (4 lỗi, 34 cảnh báo) | 38 vấn đề (4 lỗi, 34 cảnh báo) | khớp | do-lai-2026-12-10/eslint.txt |
| 5.4 | TypeScript (tsc --noEmit) | 0 lỗi | 0 lỗi | khớp | do-lai-2026-12-10/tsc.txt |
| 2.2 | Phiên bản Node.js trên máy phát triển | Node.js 20 | v24.11.0 | đã sửa trong bản thảo | node --version |
| 2.2 | Phiên bản Python | 3.12 | 3.12 | khớp | python --version (đo được 3.12.10) |
| 1.8 | Số luật Semgrep | 378 | 447 (404 trong semgrep-oss-full + 43 trong polyglot-semgrep) | đã sửa trong bản thảo | do-lai-2026-12-10/semgrep-validate.txt |
| 1.8 | Số kỹ năng bảo mật | 208 | 208 | khớp | aegis.skills.registry.discover_skills() (6 bộ: aegis-core 1, anthropic-security-review 1, claude-bughunter 85, cloudflare-security-audit 1, find-cve-agent 21, trailofbits-skills 99) |
| 4.3 | Số bảng cơ sở dữ liệu | 8 | 8 | khớp | aegis.db.models (SQLAlchemy) |
| 7.1 | Số job trong CI | 6 chặng (Ruff, ESLint, tsc, pytest, secret, Docker) | 6 job trong .github/workflows/ci.yml: lint, frontend, docker-config, test, secret-scan, self-scan (cấu hình lúc viết bản thảo chỉ có 3 job; 3 job còn lại được bổ sung khi đối chiếu) | đã sửa (bổ sung ci.yml) | .github/workflows/ci.yml |
| 7.1 | Số dịch vụ trong docker-compose.yml | 3 (Redis, FastAPI, Next.js) | 4: db, redis, backend, frontend | đã sửa trong bản thảo | docker-compose.yml |
| 5.4 | Biên dịch Next.js (next build) | 0 lỗi | 0 lỗi | khớp | do-lai-2026-12-10/next-build.txt |
| 7.1 | docker compose config | không nêu | hợp lệ (exit 0) | bổ sung thông tin | do-lai-2026-12-10/docker-compose-config.txt |
| 5.4 | Quét khóa bí mật (mẫu) trên tệp được Git theo dõi | 0 khóa thật | 25 khớp mẫu; ngoài ví dụ/placeholder: 0 | khớp (kèm giải thích) | do-lai-2026-12-10/quet-secret-HEAD.txt |
| 6.2 | Độ phủ các mô-đun lõi | 89% đến 100% | ir 100,0%; db.models 100,0%; report (SARIF, JSON, Markdown) 100,0%; hunt 96,9%; triage 90,8%; evidence 90,4%; trace 90,5%; web.server 63,8% | đã sửa trong bản thảo | do-lai-2026-12-10/coverage.json |
| 4.2 | Số mục điều hướng của giao diện | chín màn hình (5.1) và bảy không gian (4.2) | 9 | đã sửa trong bản thảo | apps/findings-dashboard/src/components/app-rail.tsx |
| 6.5 | Commit loại fix/polish trong kho | 10 khiếm khuyết nhỏ khác | 16 commit loại fix/polish (không có danh sách 10 khiếm khuyết riêng) | đã sửa trong bản thảo | so-lieu/git-commits.csv |
| 5.5 | Số commit trên nhánh chính | 152 | 154 (đến 2026-12-10) | đã sửa trong bản thảo | so-lieu/git-commits.csv |
| 5.5 | Commit theo tháng | 55 trong tháng 11; 19 đầu tháng 12; 'trải đều từ tháng 02' | 2026-02: 4, 2026-07: 10, 2026-08: 9, 2026-09: 21, 2026-10: 34, 2026-11: 55, 2026-12: 21 (không có commit tháng 3 đến 6) | đã sửa trong bản thảo | so-lieu/git-commits.csv |
| 5.5 | Pull Request đã gộp | #1, #2, #4, #5 | #1, #2, #4, #5 | khớp | so-lieu/git-commits.csv |
| B | Số prompt gốc đã lưu | 106 | 106 | khớp | prompts-goc.json |
