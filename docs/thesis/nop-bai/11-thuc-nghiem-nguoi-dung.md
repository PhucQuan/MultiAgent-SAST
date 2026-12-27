# Báo cáo thực nghiệm người dùng

Trạng thái (26/12/2026): đã có thiết kế, kịch bản, công cụ ghi và phân tích dữ liệu; chưa có người tham gia nên chưa có số liệu. Nhóm không điền số liệu giả định. Thiết kế dưới đây khớp với Mục 6.4 và Phụ lục H của báo cáo cuối. Bộ công cụ nằm ở `docs/thesis/nop-bai/thuc-nghiem-nguoi-dung/`.

## 1. Câu hỏi thực nghiệm

Giao diện MultiAgent-SAST có gói bằng chứng và luồng dữ liệu có giúp người rà soát phân loại cảnh báo chính xác hơn, nêu lý do đầy đủ hơn hoặc làm nhanh hơn so với báo cáo tĩnh hay không?

## 2. Người tham gia

| Mục | Nội dung |
|---|---|
| Đối tượng | Sinh viên công nghệ thông tin hoặc lập trình viên đọc được Python, không thuộc nhóm làm đề tài |
| Số lượng | Tối thiểu 10 người theo bản cam kết. Nếu làm đợt thử trước với 5 người thì đợt đó chỉ dùng để kiểm tra kịch bản và cách ghi |
| Ẩn danh | Mỗi người có mã U1, U2…; không ghi tên. Phiếu đồng ý được lưu riêng |
| Thông tin nền | Số năm lập trình, đã từng rà soát bảo mật hay chưa (ghi trước buổi thử) |

Danh sách người tham gia (ẩn danh): chưa có.

| Mã | Năm lập trình | Đã rà soát bảo mật | Thứ tự điều kiện | Hoàn thành |
|---|---|---|---|---|
| | | | | |

## 3. Kịch bản tác vụ

Bộ cảnh báo gồm 12 ca lấy từ tập test của OWASP Benchmark Python (6 lỗ hổng thật, 6 false positive), cố định trước khi thu dữ liệu. Có hai bộ tương đương về độ khó và nhóm lỗi.

| Tác vụ | Việc người tham gia làm | Chấm |
|---|---|---|
| T1 | Với mỗi cảnh báo, quyết định giữ hay loại và nêu bằng chứng | Đúng/sai so với đáp án; lý do có chỉ ra vị trí mã hay không |
| T2 | Với một cảnh báo được giữ, chỉ ra source, các bước lan truyền và sink, hoặc nói còn thiếu thông tin gì | Theo thang chấm cố định trước |
| T3 | Đọc phần thay đổi của một bản vá, cho biết cần kiểm tra thêm gì trước khi áp dụng | Có phân biệt được bản vá mới qua kiểm tra tĩnh với bản vá đã qua kiểm thử hay không |

Hai điều kiện, đổi thứ tự:
- A: cảnh báo trình bày dưới dạng báo cáo tĩnh.
- B: giao diện MultiAgent-SAST có gói bằng chứng và các bước truy vết.

Mỗi người làm cả A và B trên hai bộ khác nhau. Thứ tự A–B và B–A xếp luân phiên. Các ca dùng để hướng dẫn tách riêng khỏi 12 ca chấm. Người điều phối không gợi ý đáp án.

Một buổi khoảng 35 phút: giới thiệu và ký phiếu đồng ý (3 phút), làm quen trên một dự án khác (2 phút), hai lượt tác vụ, phiếu SUS (3 phút), câu hỏi mở (3 phút).

## 4. Dữ liệu thu thập và chỉ số đo

| Chỉ số | Cách đo |
|---|---|
| Độ chính xác phân loại (T1) | Số ca đúng trên 12, so với đáp án |
| Mức đầy đủ của lý do | Theo thang chấm cố định |
| Thời gian mỗi tác vụ | Từ lúc mở cảnh báo đến lúc nộp đáp án; ghi lý do nếu bị gián đoạn |
| Lỗi thao tác | Bấm nhầm, hỏi chức năng ở đâu, phải quay lại màn hình trước |
| Mức dễ dùng | Thang SUS 10 câu (Brooke, 1996), quy về 0–100; mốc cam kết 80 |
| Câu hỏi bổ sung | 5 câu về việc đọc bằng chứng và bản vá |
| Ý kiến tự do | "Điều gì khiến bạn tin hoặc không tin một kết luận của công cụ?", "Chỗ nào làm bạn mất thời gian nhất?" |

Phân tích: tính chênh lệch B trừ A theo từng người; báo trung vị và độ phân tán. Với cỡ mẫu nhỏ, kết quả chỉ mô tả xu hướng, không kết luận có ý nghĩa thống kê. Người bỏ dở được báo cùng tỷ lệ hoàn thành, không loại âm thầm.

Công cụ:

| Tệp | Dùng để |
|---|---|
| `tao-du-an-mau.py` | Tạo hai bộ 12 ca và tệp đáp án |
| `mau-ghi-du-lieu.csv` | Mẫu bảng ghi số liệu từng người, từng điều kiện |
| `phan-tich.py` | Tính thời gian, số phân loại sai, điểm SUS theo điều kiện; in bảng kết quả |

## 5. Kết quả

Chưa có. Bảng sẽ được điền bằng đầu ra của `phan-tich.py` sau các buổi thử.

| Điều kiện | Số người | Đúng T1 (/12) | Thời gian T1 (giây) | Lỗi thao tác | SUS |
|---|---|---|---|---|---|
| A: báo cáo tĩnh | | | | | |
| B: MultiAgent-SAST | | | | | |

## 6. Cải tiến đã thực hiện

Các cải tiến dưới đây đến từ rà soát nội bộ của nhóm, không phải từ người tham gia (Mục 6.4.4 của báo cáo cuối):

| Vấn đề phát hiện | Thay đổi đã làm |
|---|---|
| Bảng Markdown trong khung trợ lý bị vỡ bố cục | Hỗ trợ bảng chuẩn GFM khi hiển thị |
| Vùng tô màu dòng mã khó đọc (màu nền trùng màu chữ) | Đổi phối màu vùng tô |
| Khó mở từng bước của luồng dữ liệu | Thêm phần hiển thị luồng dữ liệu theo từng bước |
| Không xem lại được các lượt quét trước | Thêm lịch sử phiên quét theo dự án |

Khi có dữ liệu thật, mỗi cải tiến xuất phát từ phản hồi người tham gia sẽ được ghi thành một dòng gồm phản hồi, thay đổi và link commit. Nhóm dự kiến kiểm tra riêng việc người tham gia có hiểu khác nhau hai nhãn trạng thái Needs Review và Confirmed hay không.
