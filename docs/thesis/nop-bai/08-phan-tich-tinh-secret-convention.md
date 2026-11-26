# Phân tích tĩnh, quét secret và coding convention (hạn 08/12)

## 1. Phân tích tĩnh bằng ruff (Python)
- Công cụ: ruff 0.17.6. Lệnh: `python -m ruff check aegis scripts tests_v3`.
- Bộ quy tắc của nhóm khai báo trong `pyproject.toml`: E, F (lỗi cơ bản), I (thứ tự import), UP (cú pháp hiện đại), B (lỗi dễ gây bug).
- **Trước khi sửa: 46 cảnh báo.** Báo cáo: [ruff-truoc-khi-sua.txt](minh-chung/ruff-truoc-khi-sua.txt).
- Mình chạy `ruff --fix` (chỉ các sửa an toàn), chạy lại test: 70 test vẫn đạt.
- **Sau khi sửa: còn 23 cảnh báo.** Báo cáo nguyên bản: [bao-cao-ruff.txt](minh-chung/bao-cao-ruff.txt).

| Quy tắc | Số | Ý nghĩa | Xử lý |
|---|---|---|---|
| E702 | 11 | nhiều câu lệnh trên một dòng | còn mở, nằm trong script chấm điểm |
| E741 | 7 | tên biến mơ hồ (`l`) | còn mở |
| UP031 | 2 | định dạng chuỗi kiểu cũ | còn mở |
| B007, F841, B905 | 3 | biến không dùng, `zip` thiếu `strict` | còn mở |

Các cảnh báo còn lại không ảnh hưởng chức năng. Nhóm sẽ sửa dần; các tệp trong `scripts/docs_v3`, `rules`, `refs`, `scratch` được loại khỏi kiểm tra vì là mã sinh tài liệu hoặc dữ liệu bên thứ ba.

Bảng điều khiển Next.js (`apps/findings-dashboard`) chưa chạy ESLint. Việc chưa hoàn thành, sẽ làm trước 08/12.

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
