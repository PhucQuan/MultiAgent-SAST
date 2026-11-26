# Repository Git (hạn 07/12)

**Link:** https://github.com/PhucQuan/MultiAgent-SAST (công khai, nhánh `main`).

**Lịch sử commit:** Hơn 120 commit, commit đầu ngày 06/02/2026, commit mới nhất 26/11/2026. Số commit theo tháng: tháng 2 có 4, tháng 7 có 10, tháng 8 có 9, tháng 9 có 21, tháng 10 có 33, tháng 11 có 44. Nghĩa là làm đều qua nhiều tháng, không đẩy dồn một lần.

**Người đóng góp trong lịch sử commit:**
- PhucQuan: 4 commit đầu (tháng 2).
- Anhhvann và Pham Thi Van Anh: giao diện web, chấm OWASP, 3 pull request.
- Nguyen Le Duc Tue và tuenguyen: lọc cảnh báo bằng AI, bộ chấm benchmark.
- Phần lớn commit ở tháng 7 và tháng 11 mang tên `test`, vì máy của nhóm trưởng chưa đặt tên Git. Từ nay nhóm đặt đúng tên và email để thấy rõ ai làm gì.

**Cách chạy** (theo `README.md`):
1. `python -m pip install -r requirements-dev.txt`
2. `python -m pytest tests_v3 -q` cho kết quả 70 test đạt.
3. `scripts\chay_web.cmd` mở web ở `http://localhost:3000`.

**Chưa hoàn thành:**
- Cấp quyền cho tài khoản hội đồng: đang chờ hướng dẫn trong hệ thống, sẽ làm trước 07/12. Repo đã công khai nên hội đồng vẫn mở được.
- Mã của các phiên bản cũ đã gỡ khỏi nhánh `main` cho gọn. Bản lưu nằm ở thẻ `legacy-truoc-don-dep`.
