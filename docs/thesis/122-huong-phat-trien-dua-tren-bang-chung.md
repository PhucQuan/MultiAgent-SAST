# Hướng phát triển Aegis dựa trên bằng chứng

## 1. Đề xuất

Giữ sản phẩm là công cụ tìm lỗ hổng trong mã nguồn, nhưng chuyển trọng tâm của phần nghiên cứu sang **kiểm tra từng cảnh báo bằng bằng chứng có thể truy lại**. Hệ thống vẫn có thể sử dụng Aegis, Semgrep, AgentGG, Shannon và multi-agent graph; mỗi thành phần có nhiệm vụ và giới hạn riêng.

Ví dụ: một quy tắc phát hiện chỗ có thể dính SQL injection. Thay vì hỏi nhiều mô hình “có lỗi hay không?”, hệ thống đưa ra các câu hỏi kiểm tra được: đầu vào có tới biến query không, biến nào thực sự được truyền đến `execute`, có nhánh nào ghép chuỗi, có tham số tách riêng không. Mỗi câu hỏi cần bằng chứng hoặc ghi rõ chưa xác minh. Người xem được mở đoạn mã và biết vì sao hệ thống đề nghị giữ cảnh báo.

Đây là hướng thiết kế để đánh giá; chưa chứng minh được là ý tưởng mới hay tốt hơn phương pháp khác.

## 2. Vì sao cần thay đổi

- Lượt graph ngày 14/11 dừng ở 83/1.057 cảnh báo; 28 lượt ghi lỗi ở ít nhất một bước AI. Đây là số của một lượt dở, không phải tỷ lệ lỗi tổng quát.
- Lượt AgentGG trên OWASP bị ngắt trước báo cáo cuối, đã ghi khoảng 4,87 triệu token đầu vào. Chưa có giá thực; không kết luận chi phí bằng 0.
- Shannon chưa ra báo cáo cuối; kiểm thử động cần ứng dụng tương ứng và môi trường riêng, không thể dùng các tệp OWASP làm URL.
- Đối chứng bốn họ ở tài liệu 121 cho thấy Aegis có recall cao hơn cấu hình Semgrep đã chọn nhưng cũng có nhiều cảnh báo sai hơn. Các cấu hình dùng bộ quy tắc khác nhau và Aegis có Semgrep bridge; không suy rộng ra mọi cấu hình.
- Nếu các tác tử dựa trên cùng một bộ quy tắc hoặc cùng mô hình, ý kiến trùng nhau không tự biến thành bằng chứng độc lập.

## 3. Hệ thống nên làm việc như thế nào

```mermaid
flowchart LR
    S[Mã nguồn và phiên bản] --> A[Aegis và Semgrep tìm cảnh báo]
    S --> G[AgentGG tìm thêm theo phạm vi được giao]
    A --> N[Chuẩn hóa và giữ nguồn gốc]
    G --> N
    N --> P[Chọn mức kiểm tra]
    P --> V[Phân tích AST DFG và validator]
    V --> Q[Giả thuyết và phản biện có căn cứ]
    Q --> R[Kết quả và lý do]
    H[Shannon trên ứng dụng thử riêng] --> R
    R --> U[Người xem đối chiếu mã và trạng thái]
```

1. **Phát hiện:** chạy các engine được chọn trên cùng phiên bản mã; mỗi kết quả giữ engine, quy tắc, tệp, dòng và trạng thái thực thi. AgentGG có thể tìm thêm ngoài cảnh báo của quy tắc, nhưng phải được đo như một nguồn phát hiện riêng.
2. **Chuẩn hóa:** nhóm các cảnh báo có liên quan nhưng không xóa bản gốc. Cần phân biệt quy tắc giống nhau, bản bridge và kết quả độc lập.
3. **Chọn mức kiểm tra:** ưu tiên bằng chứng tĩnh và validator chi phí thấp; đưa AI vào các trường hợp cần giải thích hoặc chưa rõ. Nếu không đưa một cảnh báo qua AI, phải ghi rõ lý do và giữ cảnh báo ban đầu.
4. **Kiểm chứng:** lưu giả thuyết và bằng chứng có trạng thái `supported`, `refuted` hoặc `unknown`. `unknown` không được đổi thành an toàn. Đối với SQL injection, xác định giá trị đi vào `execute` trước khi đánh giá truy vấn và tham số.
5. **Phản biện:** Auditor và Skeptic nêu nhận định dựa vào evidence ID; Judge chỉ tổng hợp và ghi điểm còn bất đồng. Khi một bước AI lỗi, không áp verdict lỗi đó vào đầu ra.
6. **Kiểm thử động tùy chọn:** Shannon chạy trên ứng dụng thử nghiệm được phép; một kết quả động chỉ được coi là đã kiểm chứng khi có bằng chứng thực thi phù hợp. Không có báo cáo Shannon không đồng nghĩa mã an toàn.
7. **Người xem:** giao diện hiển thị đường dữ liệu, các điểm chưa xác định, trạng thái từng công cụ, chi phí và nhận định để người phụ trách quyết định.

## 4. Công việc kỹ thuật theo thứ tự

| Ưu tiên | Việc cần làm | Cách kiểm tra |
|---|---|---|
| 1 | Cô lập cache AI theo lượt, commit và bằng chứng; không áp verdict khi một bước AI lỗi | Kiểm thử hai worker khác bằng chứng, đổi commit, lỗi giữa graph và cây mã chưa commit |
| 2 | Đo token và số lần gọi theo từng finding, từng vai trò; đặt trần và trạng thái hết ngân sách | Provider giả lập trả usage, không trả usage và timeout; số liệu không được tự ghi 0 khi không biết |
| 3 | Làm vững đầu ra có cấu trúc và tách lỗi mô hình khỏi kết luận | Bộ phản hồi hợp lệ, thiếu trường, JSON lỗi, timeout; không tự gán nhãn đúng khi lỗi |
| 4 | Hoàn thiện SQL validator theo biến tới sink, nhánh, gán lại và gọi hàm | Các cặp an toàn/không an toàn, liên tệp, và ca cố ý thiếu chứng cứ |
| 5 | Lưu tiến độ và kết quả từng engine ngay sau khi xong | Dừng giữa lượt và khởi động lại; kết quả cũ vẫn xem được, không báo `completed` giả |
| 6 | Tích hợp Shannon và AgentGG với giới hạn riêng, phân tích output và giữ artifact gốc | Lượt nhỏ trên bản sao có URL tương ứng; từng engine có trạng thái và thời gian |
| 7 | Bảo vệ API và dashboard | Xác thực, phân quyền, giới hạn thư mục và kiểm tra truy cập trái phép |

## 5. Cách chấm để biết có tốt hơn hay không

Đánh giá hai bài toán riêng:

**Phát hiện lỗ hổng.** Trên cùng snapshot và nhãn, chạy Aegis, Semgrep và AgentGG theo cấu hình được ghi rõ. Đo TP, FP, FN, precision, recall, F1, số tệp đã quét, thời gian và các lượt lỗi. Giữ nguyên những phát hiện ngoài nhóm chưa có nhãn để đánh giá riêng. Cần nêu Aegis có dùng Semgrep bridge khi so sánh.

**Xác minh cảnh báo.** Lấy cùng một tập cảnh báo đã gắn nhãn và so sánh: quy tắc gốc; một AI không có evidence; AI có evidence; AI có evidence và validator. Đo số FP được loại, số lỗi thật bị ẩn, số ca cần người xem, tỉ lệ AI lỗi, thời gian và token. Không tính lượt lỗi như verdict hợp lệ. Shannon chỉ chấm trên ứng dụng động có nhãn và điều kiện thử tương ứng.

Để giảm nguy cơ chọn số đẹp, phải công bố cả phạm vi công cụ, phiên bản mã và quy tắc, số ca lỗi, nhãn bị thiếu, ngưỡng sử dụng AI và điều kiện dừng. Chưa có phép đo này thì chưa khẳng định cải thiện.

## 6. Hướng đề xuất cho bài báo

- **Câu hỏi:** Bằng chứng và validator có giúp giảm cảnh báo sai mà không làm tăng số lỗi thật bị ẩn hay không? Chi phí và thời gian đổi lại bao nhiêu?
- **Đơn vị so sánh:** cùng cảnh báo và cùng nhãn cho các biến thể xác minh; đo khả năng phát hiện bổ sung của AgentGG ở một thí nghiệm riêng.
- **Đóng góp có thể kiểm chứng:** cấu trúc bằng chứng và trạng thái chưa xác định, cơ chế phản biện, validator SQL, và thực nghiệm bóc tách từng thành phần.
- **Giá trị sản phẩm:** người xem có thể truy lại tệp, dòng, dữ liệu liên quan, lỗi công cụ và lý do cần xem, thay vì chỉ nhận một nhãn do AI đưa ra.

Không đặt mục tiêu chứng minh “hơn tuyệt đối” một công cụ khác. Công bố giới hạn nếu lỗi AI, chi phí hoặc dữ liệu khiến kết quả không đủ tin cậy.
