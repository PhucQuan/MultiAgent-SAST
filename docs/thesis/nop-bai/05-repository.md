# Link repository (Git)

Link: https://github.com/PhucQuan/MultiAgent-SAST
Chế độ: công khai (public), nhánh mặc định `main`. Hội đồng mở được mà không cần cấp quyền riêng.
Sản phẩm bàn giao: MultiAgent-SAST. Aegis-SAST là tên của lõi phân tích bên trong (gói `aegis/`); Core v2 và Aegis v3 là tên các phiên bản lõi trong quá trình làm. Bản bàn giao là mã trên nhánh `main`.

## 1. Lịch sử commit

Tính đến commit `6d3ad07` ngày 25/12/2026, nhánh `main` có 189 commit, từ 06/02/2026 đến 25/12/2026.

| Tháng | 02 | 07 | 08 | 09 | 10 | 11 | 12 |
|---|---|---|---|---|---|---|---|
| Số commit | 4 | 10 | 9 | 21 | 34 | 55 | 56 |

Commit trải đều từ tháng 7 đến tháng 12, tăng dần ở giai đoạn hiện thực và đánh giá, không dồn vào một lần đẩy. Danh sách đầy đủ: `git log --format="%h %ad %an %s" --date=short`, hoặc xem tab Commits trên GitHub.

## 2. Người đóng góp

| Tên trong Git | Số commit | Là ai |
|---|---|---|
| `test` | 127 | Máy của Trần Hoàng Phúc Quân trước khi đặt tên Git (15/07 đến 20/12) |
| `Tran Hoang Phuc Quan`, `PhucQuan` | 26 | Trần Hoàng Phúc Quân |
| `Anhhvann`, `Pham Thi Van Anh` | 22 | Phạm Thị Vân Ánh |

14 commit còn lại thuộc tài khoản ngoài nhóm.

Pull request đã gộp: [#1](https://github.com/PhucQuan/MultiAgent-SAST/pull/1) chấm OWASP, [#2](https://github.com/PhucQuan/MultiAgent-SAST/pull/2) giao diện, [#5](https://github.com/PhucQuan/MultiAgent-SAST/pull/5) bộ phát hiện web. Phần giao diện bản cuối của Vân Ánh được gộp qua nhánh tích hợp (commit `c785d2f`, 02/12).

## 3. Cấu trúc chính

| Thư mục | Nội dung |
|---|---|
| `aegis/` | Lõi phân tích: phát hiện, truy vết, bằng chứng, triage, kiểm chứng bằng thực thi, máy chủ web |
| `apps/findings-dashboard/` | Giao diện Next.js |
| `tests_v3/` | Bộ kiểm thử tự động |
| `benchmarks/`, `scripts/` | Chấm OWASP Benchmark, CVE, kiểm chứng dismissal |
| `docs/thesis/` | Tài liệu kỹ thuật, báo cáo; `docs/thesis/nop-bai/` là hồ sơ nộp |
| `.github/workflows/ci.yml` | Pipeline CI |

## 4. Cách chạy lại

```powershell
python -m pip install -r requirements-dev.txt
```
```powershell
python -m pytest tests_v3 -q
```
```powershell
scripts\chay_web.cmd
```

Lệnh cuối mở giao diện ở `http://localhost:3000`. Cách chạy lại từng số liệu trong báo cáo nằm ở `docs/thesis/nop-bai/minh-chung/CACH-KIEM-TRA.md`.

## 5. Ghi chú

- Mã các phiên bản cũ đã gỡ khỏi `main` cho gọn. Bản lưu nằm ở thẻ Git `legacy-truoc-don-dep`.
- Khóa API của máy chủ LLM chỉ nằm trong `.env.local`, tệp này có trong `.gitignore`. Job gitleaks trong CI quét cả lịch sử commit và đạt ở các lần chạy gần nhất.
