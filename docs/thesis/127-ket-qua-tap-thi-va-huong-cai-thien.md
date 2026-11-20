# 127. Kết quả đo trên tập thi và hướng cải thiện

Ngày đo: 20/11/2026. Dữ liệu: phần tập thi của bộ OWASP Benchmark bản Python, gồm 887 case, trong đó 322 case có lỗ hổng thật.
Tập thi được tách riêng từ đầu và không dùng để chỉnh lời nhắc hay luật, nên số đo trên tập này phản ánh khả năng tổng quát hóa.

## 1. Bảng kết quả

| Cấu hình | Số cảnh báo giữ lại | Đúng | Độ chính xác | Độ phủ | F1 |
|---|---|---|---|---|---|
| Semgrep (công cụ đối chứng), không lọc | 254 | 104 | 0,409 | 0,323 | 0,361 |
| Semgrep + bộ lọc LLM | 153 | 101 | 0,660 | 0,314 | 0,425 |
| Aegis: tuyến đề cử, không lọc | 626 | 314 | 0,502 | 0,975 | 0,662 |
| **Aegis: tuyến đề cử + bộ lọc LLM** | **396** | **313** | **0,790** (0,75–0,83) | **0,972** (0,95–0,99) | **0,872** |

Khoảng trong ngoặc là khoảng tin cậy 95% tính bằng lấy mẫu lại.

Nhận xét chính:

- **Độ phủ đến từ bước đề cử tuyến.** Semgrep chỉ chạm tới khoảng 1/3 số lỗ hổng thật. Bước đề cử tuyến của Aegis chạm tới 314/322 (97,5%). Bộ lọc LLM không thể cứu những lỗ hổng mà bước trước bỏ sót, nên trần độ phủ do bước đề cử quyết định.
- **Độ chính xác đến từ bộ lọc LLM.** Trên cùng bộ tuyến, bộ lọc nâng độ chính xác từ 0,50 lên 0,79 mà chỉ đánh rơi 1 lỗ hổng thật (độ phủ 0,975 → 0,972). Trên Semgrep, bộ lọc cũng nâng độ chính xác từ 0,41 lên 0,66, đánh rơi 3 lỗ hổng thật.
- So với Semgrep có lọc, Aegis cao hơn cả độ chính xác (0,79 so với 0,66) lẫn độ phủ (0,97 so với 0,31).

## 2. Kết quả theo nhóm lỗi (Aegis, tuyến đề cử + bộ lọc)

| Nhóm lỗi | Lỗ hổng thật được giữ | Case an toàn bị báo nhầm |
|---|---|---|
| Duyệt đường dẫn | 48/48 | **33/76** |
| Chèn biểu thức XPath | 35/35 | **19/96** |
| Chèn mã | 14/14 | 6/25 |
| Chèn XML thực thể ngoài | 6/6 | 6/12 |
| Vượt ranh giới tin cậy | 14/14 | 5/16 |
| Chuyển hướng mở | 5/6 | 4/16 |
| Giải tuần tự hóa không an toàn | 12/12 | 3/10 |
| Chèn mã kịch bản (XSS) | 19/19 | 3/40 |
| Chèn lệnh hệ điều hành | 9/9 | 2/5 |
| Chèn truy vấn LDAP | 10/10 | 2/10 |
| Chèn truy vấn SQL | 3/3 | 0/6 |
| Băm yếu, số ngẫu nhiên yếu, cookie thiếu cờ bảo mật | 138/138 | 0/0 |

Tổng cộng có 83 cảnh báo nhầm. Riêng **duyệt đường dẫn và XPath chiếm 52 cảnh báo, tức 63%**. Đây là chỗ đáng cải thiện nhất.
Có 2,2% case mà câu trả lời của mô hình không đọc được. Những case này được xử lý theo hướng giữ lại cảnh báo, nên chúng góp vào số báo nhầm.

## 3. Hướng cải thiện đề xuất (xếp theo lợi ích dự kiến)

### 3.1 Dùng bộ kiểm tra đường đi làm cổng thứ hai (đã thử, chưa đạt)

**Kết quả thử trên tập phát triển (244 tuyến, 130 thật, không có lỗi gọi API):** bộ lọc LLM đạt độ chính xác 0,855, độ phủ 1,000, F1 0,922. Khi thêm cổng và loại mọi kết luận có đường đi không hợp lệ, độ chính xác 0,804, độ phủ **0,346**, F1 0,484. Cổng loại phần lớn lỗ hổng thật nên **chưa dùng được ở dạng này** và chưa được bật trong quy trình chính; số đo ở mục 1 không dùng cổng. Chưa xác định chắc nguyên nhân; giả thuyết là bộ kiểm tra bác những đường đi mà mô hình khai đúng ý nhưng khác cách bộ kiểm tra tính chặng. Hướng tiếp: thống kê lý do bị bác trên các lỗ hổng thật, nới bộ kiểm tra hoặc dùng cổng để hạ mức cảnh báo thay vì loại hẳn.

Thiết kế ban đầu:

- **Hiện trạng ban đầu:** bộ lọc LLM chỉ trả lời "có lỗ hổng" hoặc "an toàn". Bộ kiểm tra hồ sơ đường đi (bước 4 trong thiết kế ở tài liệu 126) đã viết xong và có kiểm thử, nhưng chưa được dùng khi đo.
- **Đề xuất:** khi kết luận "có lỗ hổng", mô hình phải nộp kèm đường đi cụ thể từ chỗ nhận dữ liệu người dùng tới điểm nguy hiểm. Bộ kiểm tra xác minh đường đi đó bằng phân tích mã, không dùng LLM; nếu không hợp lệ thì yêu cầu mô hình xem lại một lần. Khi kết luận "an toàn", mô hình phải chỉ ra chỗ làm sạch dữ liệu.
- **Lý do:** phần lớn báo nhầm ở nhóm duyệt đường dẫn và XPath là các case có bước làm sạch hoặc nhánh điều kiện khiến dữ liệu không tới được điểm nguy hiểm. Bắt mô hình chỉ ra đường đi cụ thể sẽ làm lộ ra những kết luận thiếu căn cứ.
- **Cách đo:** chạy lại trên tập phát triển trước. Chỉ khi cải thiện ở đó mới đo lại tập thi một lần, để tránh chỉnh theo tập thi.

### 3.2 Kiến thức riêng cho hai nhóm duyệt đường dẫn và XPath

- Bổ sung vào lời nhắc danh sách các kiểu làm sạch phổ biến của từng nhóm, chẳng hạn chuẩn hóa đường dẫn rồi kiểm tra thư mục gốc, chỉ lấy tên tệp, truy vấn XPath có tham số, hoặc so với danh sách giá trị cho phép.
- Kèm phân tích các case báo nhầm trên tập phát triển (không dùng tập thi) để tìm mẫu chung.

### 3.3 Giảm số câu trả lời không đọc được (2,2%)

- Ép mô hình trả lời theo khuôn dạng có cấu trúc và tự động hỏi lại một lần khi không đọc được, thay vì mặc định giữ cảnh báo.
- Lợi ích dự kiến: bớt một phần báo nhầm mà không mất độ phủ.

### 3.4 Nâng trần độ phủ của bước đề cử tuyến

- Bước đề cử bỏ sót 8/322 lỗ hổng thật (2,5%), và bộ lọc đánh rơi thêm 1 case chuyển hướng mở. Cần xem từng case bị sót để biết thiếu nguồn dữ liệu, thiếu điểm nguy hiểm hay thiếu lời gọi giữa các tệp.

### 3.5 Kiểm chứng ngoài bộ dữ liệu tổng hợp

- OWASP Benchmark là mã sinh tự động với cấu trúc lặp lại, nên kết quả trên đó có thể lạc quan hơn thực tế.
- Bước tiếp theo về mặt nghiên cứu là đo trên các lỗ hổng thật đã công bố (CVE) trong dự án Python mã nguồn mở, theo kế hoạch của agent lần theo mã ở tài liệu 126.

### 3.6 Điều kiện máy khi chạy đo

- Trong lúc đo, tệp bộ nhớ hoán đổi của Windows phình từ 17,7 GB lên 22,9 GB và làm ổ C: gần đầy. Đó nhiều khả năng là nguyên nhân hai lượt chạy trước dừng giữa chừng.
- Nên đặt tệp hoán đổi sang ổ D: hoặc giảm số luồng chạy song song trước các lượt đo lớn.

## 4. Phân tách theo yêu cầu khóa luận

- **Đã hiện thực:** đề cử tuyến theo bản đồ mã, bộ lọc LLM, bộ kiểm tra đường đi và cổng thử nghiệm (chưa đạt, chưa bật mặc định), quy trình đo có tách tập phát triển và tập thi.
- **Khoảng trống kỹ thuật:** chưa nối cổng kiểm tra đường đi, báo nhầm tập trung ở hai nhóm lỗi, còn câu trả lời không đọc được.
- **Đóng góp nghiên cứu:** cho thấy tách vai trò "đề cử rộng bằng phân tích mã" và "lọc bằng LLM" cho F1 0,872, so với 0,425 của Semgrep có cùng bộ lọc trên cùng tập thi.
- **Giá trị trình diễn:** bảng ở mục 1, cùng ví dụ một đường đi bị bộ kiểm tra bác bỏ.
