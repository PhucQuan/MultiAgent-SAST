# Thực nghiệm với người dùng (hạn 08/12)

**Trạng thái: chưa hoàn thành.** Chưa mời người tham gia và chưa thu thập dữ liệu. Lý do: sản phẩm vừa gom thành một bản duy nhất ngày 24/11. Dự kiến chạy thực nghiệm từ 01/12 đến 05/12, nộp báo cáo ngày 08/12. Dưới đây là kế hoạch đã chuẩn bị. Khi báo cáo cuối, các bảng kết quả sẽ được điền số thật.

## 1. Người tham gia
- 5 đến 8 sinh viên ngành công nghệ thông tin biết lập trình Python hoặc Java, nhưng không thuộc nhóm làm đề tài.
- Ẩn danh: mỗi người có một mã (U1, U2...), không ghi tên.
- Mỗi người ký giấy đồng ý tham gia.

## 2. Kịch bản tác vụ
Mỗi người làm 3 tác vụ trên cùng một dự án mẫu có 12 cảnh báo (6 đúng, 6 sai, đã biết trước đáp án), ở hai điều kiện: (A) xem danh sách cảnh báo thô của Semgrep, (B) xem kết quả của Aegis. Chia người thành hai nhóm, đổi thứ tự để công bằng.

| Tác vụ | Việc làm |
|---|---|
| T1 | Chạy quét dự án mẫu trên giao diện web (nhập thư mục, bấm quét) |
| T2 | Với mỗi cảnh báo, phân loại là lỗ hổng thật hoặc cảnh báo sai |
| T3 | Chọn một cảnh báo thật và mô tả cách sửa; xuất báo cáo SARIF |

## 3. Dữ liệu thu thập
| Chỉ số | Cách đo |
|---|---|
| Thời gian hoàn thành mỗi tác vụ | đồng hồ bấm giờ |
| Số phân loại sai ở T2 | so với đáp án |
| Số lỗi thao tác (bấm nhầm, không tìm thấy chức năng) | quan sát |
| Mức dễ dùng | thang điểm 1 đến 5 (SUS rút gọn 5 câu) |
| Ý kiến tự do | câu hỏi mở |

## 4. Mẫu bảng ghi dữ liệu
| Mã | Điều kiện | T1 (giây) | T2 (giây) | T2 sai (/12) | T3 (giây) | Lỗi thao tác | Điểm dễ dùng (1-5) | Ghi chú |
|---|---|---|---|---|---|---|---|---|
| U1 | | | | | | | | |

## 5. Cải tiến sau phản hồi
Sẽ ghi sau khi có phản hồi thật: mỗi dòng gồm phản hồi, thay đổi đã làm, link commit. Hiện chưa có mục nào.
