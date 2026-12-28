# Kịch bản video demo MultiAgent-SAST

Yêu cầu: video demo hệ thống, có mặt các thành viên và phân công phần trình bày của mỗi người. Độ dài gợi ý 10 đến 12 phút.

Cách quay: quay màn hình kèm camera góc nhỏ (OBS hoặc Microsoft Teams/Zoom ghi lại cuộc họp). Mỗi người bật camera khi đến phần của mình. Đầu video cả hai cùng xuất hiện.

## Chuẩn bị trước khi quay

- Bật Docker Desktop nếu muốn quay bước kiểm chứng bằng thực thi.
- Chạy backend và giao diện (`scripts\chay_web.cmd`), mở sẵn http://localhost:3000.
- Quét xong trước một dự án thật (khoảng 5 phút với dự án cỡ glances, 15 đến 20 phút với Langflow) để khi quay không phải chờ. Giữ lại một dự án nhỏ (`examples/cross_file_rce`) để quét trực tiếp trên video, mất khoảng 1 phút.
- Mở sẵn báo cáo PDF ở Bảng 6.4 và Phụ lục J.
- Tắt thông báo trên máy, ẩn tệp `.env.local` và mọi khóa API khỏi màn hình.

## Phân công

| Phần | Người trình bày | Thời lượng |
|---|---|---|
| 1. Giới thiệu nhóm và đề tài | Quân (cả hai xuất hiện) | 1 phút |
| 2. Bài toán và kiến trúc | Quân | 2 phút |
| 3. Demo giao diện: tạo lượt quét, theo dõi tiến trình | Ánh | 2 phút |
| 4. Demo giao diện: xem cảnh báo, bằng chứng, rà soát, báo cáo | Ánh | 2 phút |
| 5. Demo lõi: thẩm định bằng LLM, kiểm chứng bằng thực thi, tác tử tự trị | Quân | 2 phút 30 giây |
| 6. Kết quả thực nghiệm | Quân | 1 phút 30 giây |
| 7. Hạn chế, hướng phát triển và kết thúc | Ánh (cả hai xuất hiện) | 1 phút |

## 1. Giới thiệu (Quân, cả hai trên camera)

> Chào thầy, nhóm em gồm Trần Hoàng Phúc Quân, MSSV 23110146, nhóm trưởng, và Phạm Thị Vân Ánh, MSSV 23110076. Đề tài của nhóm là nghiên cứu kiến trúc Multi-Agent Hybrid kết hợp AST và mô hình ngôn ngữ lớn để tăng độ chính xác trong kiểm thử bảo mật mã nguồn, do thầy Lê Vĩnh Thịnh hướng dẫn. Em phụ trách lõi phân tích, các tác tử và thực nghiệm; Ánh phụ trách giao diện web, tích hợp với backend và đánh giá đối chứng với Semgrep.

## 2. Bài toán và kiến trúc (Quân)

Màn hình: sơ đồ kiến trúc trong báo cáo (Chương 4).

> Công cụ quét bảo mật tĩnh báo rất nhiều cảnh báo, phần lớn là sai, nên người dùng hay bỏ qua cả lỗi thật. Hệ thống của nhóm em chạy Semgrep và Bandit, thêm các luồng dữ liệu do bộ truy vết trên AST tìm ra, rồi gửi từng cảnh báo kèm đoạn mã, luồng dữ liệu và vị trí tham chiếu cho tác tử LLM thẩm định. Muốn loại một cảnh báo thì mô hình phải trích đúng dòng mã có thật; chưa đủ bằng chứng thì giữ lại cho người xem. Sau đó, những cảnh báo bị loại có thể được chạy thật trong container cách ly với payload tấn công; nếu payload chạm tới chỗ nguy hiểm thì cảnh báo được khôi phục.

## 3. Tạo lượt quét (Ánh)

Màn hình: trang Scans.

1. Nhập đường dẫn `examples/cross_file_rce`, chọn chiến lược có LLM thẩm định, bấm Start scan.
2. Chỉ vào sơ đồ tiến trình: tiếp nhận mã, chạy bộ phát hiện, truy vết, thẩm định, kiểm chứng.

> Người dùng có thể quét thư mục, tệp ZIP, đường dẫn Git hoặc dán một đoạn mã. Tiến trình hiện theo thời gian thực, từng bước một. Dự án mẫu này có ba tệp: một route Flask nhận tham số, một hàm dịch vụ ghép chuỗi lệnh, và một hàm gọi `os.system`.

## 4. Xem cảnh báo và rà soát (Ánh)

Màn hình: trang Issues, chọn dự án thật đã quét trước.

1. Trang tổng quan: số lỗ hổng đang mở, số cần người quyết định, quality gate đạt hay không.
2. Mở một cảnh báo: luồng dữ liệu từ source tới sink, đoạn mã mô hình trích dẫn, nguồn kết luận (luật, AI, thực thi hay người).
3. Mở một cảnh báo bị loại: lý do và dòng mã trích dẫn.
4. Đánh dấu một cảnh báo là false positive, chọn lý do; chỉ vào lịch sử quyết định và số đang mở giảm đi một.
5. Vào Reports, xuất SARIF hoặc Markdown.

> Mỗi quyết định của người rà soát được lưu kèm người làm và thời gian, và vẫn giữ ở lần quét sau dù mã phía trên thay đổi.

## 5. Lõi phân tích (Quân)

Màn hình: kết quả lượt quét `cross_file_rce` vừa chạy, rồi chế độ Autonomous Agent.

1. Mở cảnh báo chèn lệnh của dự án mẫu: luồng dữ liệu đi qua ba tệp, kết luận của LLM kèm dòng trích dẫn.
2. Nếu Docker đang bật: chỉ vào trạng thái Confirmed by execution, nghĩa là payload đã chạy tới `os.system` trong container không có mạng.
3. Mở chế độ Autonomous Agent, xem lại lượt chạy trên Spring AI bản 2.0.2: tác tử lập kế hoạch, khám phá, liệt kê ranh giới tin cậy và chỉ ra dòng lỗi của CVE-2026-59344.

> Bước thực thi chỉ được khôi phục cảnh báo, không được loại, vì không chạm được sink trong môi trường giả lập không chứng minh được mã an toàn. CVE-2026-59344 trong Spring AI là lỗi em phát hiện và báo cho Spring trong quá trình làm đề tài; khi quét lại, quét tĩnh không ra cảnh báo nào vì chưa có luật, còn tác tử tự trị chỉ đúng dòng lỗi ở bản lỗi và không báo gì ở bản vá.

## 6. Kết quả (Quân)

Màn hình: Bảng 6.4 trong báo cáo.

> Trên 887 ca của OWASP Benchmark Python, Semgrep đạt F1 0,361; cấu hình đầy đủ đạt 0,916 và số ca báo sai giảm từ 150 xuống 52. Đây là cấu hình đã hiệu chỉnh trên chính bộ dữ liệu, nên nhóm em coi là mức tốt nhất chứ chưa phải kết quả độc lập. Với Java, F1 là 0,840 trên 1.931 ca. Bước kiểm chứng bằng thực thi phân biệt đúng cả 14 phiên bản lỗi và đã vá của bảy CVE thật, trong đó có lỗi chèn lệnh của glances mà mô hình loại nhầm. Trên Langflow, hệ thống quét 2.723 tệp trong khoảng 19 phút.

## 7. Hạn chế và kết thúc (Ánh, cả hai trên camera)

> Hạn chế hiện tại: truy vết liên tệp và kiểm chứng bằng thực thi mới hỗ trợ Python; chưa có độ chính xác đo trên dự án thật vì chưa có nhãn của hai người độc lập; chưa chứng minh được nhiều tác tử tốt hơn một tác tử. Hướng tiếp theo là đo trên dữ liệu độc lập, mở rộng sang Java và thu thập đánh giá của người dùng. Nhóm em cảm ơn thầy đã theo dõi.

## Sau khi quay

- Xuất video MP4, 1080p. Nếu nặng thì nén bằng HandBrake (preset Fast 1080p30).
- Đặt tên tệp: `Video-demo_MultiAgent-SAST_23110076_23110146.mp4`.
- Xem lại một lượt để chắc không lộ khóa API, email hay đường dẫn máy chủ mô hình.
