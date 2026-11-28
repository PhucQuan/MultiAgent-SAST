# Phân tích tĩnh, quét secret và coding convention (hạn 08/12)

## 1. Phân tích tĩnh bằng ruff (Python)
- Công cụ: ruff 0.17.6. Lệnh: `python -m ruff check aegis scripts tests_v3`.
- Bộ quy tắc của nhóm khai báo trong `pyproject.toml`: E, F (lỗi cơ bản), I (thứ tự import), UP (cú pháp hiện đại), B (lỗi dễ gây bug).
- **Trước khi sửa: 46 cảnh báo.** Báo cáo: [ruff-truoc-khi-sua.txt](minh-chung/ruff-truoc-khi-sua.txt).
- Mình chạy `ruff --fix` (chỉ các sửa an toàn), chạy lại test: 70 test vẫn đạt.
- **Sau khi sửa: 0 cảnh báo** ("All checks passed"). Báo cáo: [bao-cao-ruff.txt](minh-chung/bao-cao-ruff.txt). Các sửa gồm: đổi tên biến `l` thành tên rõ nghĩa, thêm `strict=` cho `zip`, bỏ biến không dùng, bỏ định dạng chuỗi kiểu `%`, và cho phép nhiều câu lệnh ngắn trên một dòng riêng với thư mục `scripts/` (khai báo trong `pyproject.toml`). 71 test vẫn đạt.

Các tệp trong `scripts/docs_v3`, `rules`, `refs`, `scratch` được loại khỏi kiểm tra vì là mã sinh tài liệu hoặc dữ liệu bên thứ ba.

## 1b. Phân tích tĩnh bằng ESLint (bảng điều khiển Next.js)
- Lệnh: `npx eslint src` trong `apps/findings-dashboard` (cấu hình `eslint.config.mjs`, bộ luật của Next.js).
- Kết quả nguyên bản: [bao-cao-eslint.txt](minh-chung/bao-cao-eslint.txt): **55 vấn đề, gồm 4 lỗi và 51 cảnh báo**.
- 51 cảnh báo là biến khai báo mà không dùng (`no-unused-vars`).
- 4 lỗi cùng một loại (`react-hooks/set-state-in-effect`): gọi `setState` ngay trong `useEffect`. Đây là quy tắc về hiệu năng vẽ lại của React, không phải lỗi chạy sai; giao diện vẫn hoạt động.
- Chưa sửa. Lý do: ưu tiên phần lõi. Dự kiến sửa trước 08/12.

## 2. Quét secret
- Công cụ cam kết: **gitleaks**, chạy trong CI (`.github/workflows/ci.yml`, job `secret-scan`). Chưa chạy được lần nào trên GitHub, nên chưa có báo cáo gitleaks. Sẽ nộp báo cáo gốc sau lần chạy đầu, trước 07/12.
- Trong lúc chờ, mình quét thủ công toàn bộ tệp đang theo dõi bằng mẫu khóa phổ biến (`sk-...`, `Bearer ...`, `AKIA...`, `ghp_...`, khóa riêng). Kết quả: **không có khóa thật** trong tệp đang theo dõi. Các chỗ trùng mẫu chỉ là ví dụ trong thư mục playbook.
- Tìm khóa của máy chủ LLM trong lịch sử Git: không thấy. Khóa nằm trong `.env.local`, đã khai báo trong `.gitignore`.
- Lưu ý: khóa này từng được dán vào khung trò chuyện với trợ lý AI, nên nhóm cần đổi khóa.
- Đây là quét bằng mẫu, không thay thế gitleaks.

## 3. Coding convention của nhóm
Các quy tắc này đã áp dụng thật vào mã (kiểm tra bằng ruff).

1. **Ngôn ngữ:** Python 3.10 trở lên, chú thích kiểu cho hàm công khai.
2. **Đặt tên:** hàm và biến dùng `snake_case`, lớp dùng `PascalCase`, hằng số dùng `CHỮ_HOA`. Không đặt tên một chữ `l`, `O`, `I`.
3. **Độ dài dòng:** tối đa 130 ký tự (`line-length` trong `pyproject.toml`).
4. **Import:** sắp xếp theo thứ tự chuẩn, không import thừa (ruff I và F401).
5. **Dữ liệu dùng chung:** mọi tầng dùng các lớp trong `aegis/ir/models.py`, không tự tạo định dạng riêng.
6. **Lỗi:** không nuốt lỗi âm thầm. Khi gọi LLM lỗi thì giữ cảnh báo (fail-open) và ghi lý do.
7. **Bí mật:** khóa API chỉ để trong `.env.local`, không đưa vào mã, tài liệu hay log. Thông báo lỗi phải che khóa.
8. **Kiểm thử:** mỗi chức năng mới có test trong `tests_v3/`, kèm ít nhất một ca lỗi. Test phải đạt trước khi đẩy mã.
9. **Commit:** một commit một việc, tiêu đề dạng `feat:`, `fix:`, `docs:`, `refactor:`; dùng đúng tên và email Git của mình.
10. **Không rò rỉ nhãn khi chấm:** mã chọn tuyến không được đọc đáp án; chỉnh cấu hình chỉ trên tập dev, tập test chạy một lần.
