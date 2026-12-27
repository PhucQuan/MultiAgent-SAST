# 167. Ranh giới tin cậy và nhãn API học dần: tìm lỗi khi không có rule

Ngày 27/12/2026.

## 1. Vấn đề

Khi quét lại CVE-2026-59344 trong Spring AI, quét tĩnh của Aegis không ra cảnh báo nào ở cả bản lỗi lẫn bản vá. Lý do đơn giản: bộ luật không có sink cho lớp trích xuất của Coherence. Viết thêm rule cho lớp đó không giải quyết được gốc rễ, vì số thư viện và API trên thế giới là vô hạn, còn rule chỉ bắt được những gì đã biết.

Câu hỏi đặt ra: khi không có rule cho một API, công cụ làm gì để vẫn không bỏ sót?

## 2. Các công cụ khác xử lý thế nào

| Công cụ | Cách làm | Điều Aegis lấy |
|---|---|---|
| CodeQL | Truy vấn "untrusted data to external API" liệt kê mọi chỗ dữ liệu từ ngoài vào đi tới API chưa có mô hình, kèm bảng đếm theo API. Mô hình khai báo dạng dữ liệu, có cột nguồn gốc. Trình soạn mô hình có chế độ quét thư viện, trong đó tham số API công khai là đầu vào. | Liệt kê ranh giới thay vì đoán sink; chế độ thư viện; cột nguồn gốc của nhãn |
| IRIS (ICLR 2025) | LLM gán nhãn source/sink cho API ngoài rồi đổ vào CodeQL. Trên 120 lỗi Java, CodeQL bắt 27, IRIS bắt 55. | LLM chỉ phân loại API, không tự viết luật |
| Seldon (PLDI 2019, nay thuộc Snyk) | Học đặc tả taint từ rất nhiều mã nguồn mở bằng bài toán ràng buộc. | Ý tưởng học dần đặc tả thay vì viết tay |
| Pysa (Meta) | Bộ sinh mô hình tự đánh dấu tham số điểm vào. | Sinh điểm vào theo quy luật |
| Shannon (AGPL-3.0) | Vẽ kiến trúc, ranh giới tin cậy, luồng dữ liệu trước, rồi mở từng cuộc điều tra có mục tiêu; chỉ báo lỗi đã khai thác được trên ứng dụng đang chạy. | Vẽ ranh giới trước khi điều tra. Không lấy nguyên tắc "không khai thác được thì bỏ" |
| Strix (Apache-2.0) | Nhiều tác tử chia việc và chia sẻ phát hiện; sổ độ phủ. | Sổ độ phủ đã có từ trước |
| DeepAudit (AGPL-3.0) | Chia mã thành lát kiểm toán theo rủi ro, phủ toàn bộ tệp liên quan bảo mật, rồi săn, phản biện, xác minh. | Ghi nhận cho việc chia lát (chưa làm) |
| Vulnhuntr | LLM lần theo chuỗi lời gọi từ điểm vào, xin thêm mã theo từng bước. | Đã có tác tử khám phá tương tự |

Lý do không lấy nguyên tắc của Shannon: Spring AI là thư viện, không có ứng dụng chạy sẵn để khai thác. Nếu "không khai thác được thì bỏ", CVE này đã bị loại. Aegis giữ nguyên tắc cũ: thực thi chỉ dùng để xác nhận hoặc khôi phục cảnh báo, không dùng để loại.

## 3. Hiện trạng sau khi làm

Bước mới chạy ngay sau bước dựng đồ thị tri thức trong chế độ tác tử tự trị:

1. **Tìm điểm vào.** Nếu có route web (annotation của Spring, JAX-RS, servlet thật, decorator của Flask/FastAPI) thì dùng route. Nếu không có route thì coi là thư viện: mọi phương thức public của lớp public là điểm vào, và mọi tham số của chúng là dữ liệu không tin cậy.
2. **Lan taint.** Trong một hàm, taint đi theo tên biến; lời gọi không rõ thì coi là truyền taint qua. Giữa các hàm, taint lan theo vị trí tham số tới điểm bất động. Hỗ trợ Java (tree-sitter) và Python (ast).
3. **Liệt kê ranh giới.** Mỗi chỗ dữ liệu bẩn đi vào một API không thuộc dự án được ghi lại cùng chuỗi gọi từ điểm vào. Các lớp chuẩn chỉ chứa dữ liệu (collection, chuỗi, logging) được bỏ qua.
4. **Gán nhãn API.** Mỗi API chưa có trong kho được LLM gán nhãn một lần: sink, chỉ truyền dữ liệu, an toàn, hoặc chưa rõ. Câu hỏi dùng một danh sách kiểm tra chung về cách API diễn giải dữ liệu, không nêu tên lớp nào. Không chắc thì phải trả "chưa rõ", không được trả "an toàn". Nhãn lưu kèm nguồn gốc (người duyệt hoặc máy), tên mô hình và phiên bản câu hỏi; nhãn của người duyệt luôn thắng.
5. **Đưa vào điều tra.** Chỗ rơi vào sink thành ứng viên "cần xem lại" cho tác tử điều tra. Chỗ còn lại ghi vào sổ độ phủ, kèm lý do. Tác tử khám phá được xem danh sách ranh giới là sink hoặc chưa rõ để đọc có mục tiêu.

Hai lỗi của tác tử được sửa trong cùng đợt: công cụ đọc tệp chỉ trả một dòng khi mô hình không ghi dòng kết thúc, và cắt ngầm nội dung theo ký tự trong khi vẫn báo đã đọc hết đoạn.

## 4. Kết quả trên CVE-2026-59344

Cùng một câu yêu cầu chung (không nêu tên tệp hay tên lớp), chạy trên module Coherence:

| | Bản lỗi 2.0.2 | Bản vá 2.0.3 |
|---|---|---|
| Quét tĩnh thuần | 0 cảnh báo | 0 cảnh báo |
| Ranh giới tìm được | 25 chỗ, 23 API | 24 chỗ, 22 API |
| API bị gán sink | 4 | 4 (cùng nhóm, trừ lớp trích xuất cũ) |
| Dòng lỗi gốc | Dòng 77 thành ứng viên CWE-470: khóa do người gọi chọn đi vào lớp trích xuất được Coherence phân giải bằng reflection. Tác tử điều tra để ở trạng thái cần xem lại. | Chỗ tương ứng (dòng 93) được tác tử điều tra loại, vì khóa đi vào lớp trích xuất của chính dự án, không dùng reflection |
| Nhãn sink sai | 3, đều bị tác tử điều tra loại | 3, đều bị loại |

Cơ chế hai lớp hoạt động như thiết kế: LLM gán nhãn rộng tay để không bỏ sót, tác tử điều tra đọc mã để lọc lại.

## 5. Giới hạn

- Nhãn của LLM không ổn định. Trước khi sửa câu hỏi, cùng lớp trích xuất được gán sink ở một lần và an toàn ở lần khác. Câu hỏi đã được thêm nguyên tắc chung: tra thuộc tính theo tên do người ngoài chọn là reflection không an toàn. Nguyên tắc này được thêm sau khi thấy ca này, nên kết quả trên ca này không tính là đánh giá độc lập.
- Mô hình có thể đã biết CVE này (công bố 19/11/2026) qua dữ liệu huấn luyện. Cần tập CVE công bố sau ngày cắt dữ liệu của mô hình để đánh giá công bằng.
- Taint thô: theo tên biến, không theo trường của đối tượng, không theo kiểu chính xác. Gọi phương thức trùng tên trong dự án được coi là gọi nội bộ.
- Chưa có giao diện để người dùng duyệt nhãn (chuyển từ máy sang người duyệt); hiện phải sửa tệp nhãn bằng tay.
- Chưa sinh luật Semgrep từ nhãn đã học; nhãn mới chỉ được dùng trong chế độ tác tử tự trị.
- Chỉ hỗ trợ Java và Python.

## 6. Đóng góp nghiên cứu

Câu hỏi có thể đo: liệt kê ranh giới kết hợp LLM gán nhãn API bắt được bao nhiêu lỗi có sink lạ mà bộ luật không có, và sau một lần học thì quét lại có bắt được không cần gọi LLM nữa không. Cách đo đề xuất:

- Tập thử là các CVE có sink nằm trong thư viện ít phổ biến, chia theo ngày công bố so với ngày cắt dữ liệu của mô hình.
- So ba cấu hình: chỉ bộ luật; bộ luật cộng ranh giới với kho nhãn rỗng; bộ luật cộng ranh giới với kho nhãn đã học từ các dự án khác.
- Đo thêm số ranh giới phải xét trên mỗi nghìn dòng mã, để biết chi phí người đọc.

## 7. Giá trị khi demo

Chạy tác tử tự trị trên bản 2.0.2 và 2.0.3 của Spring AI. Mở tab Findings: ở bản lỗi, dòng 77 còn mở với lý do reflection; ở bản vá, chỗ tương ứng đã bị loại kèm trích dẫn. Ảnh chụp và dữ liệu nằm trong thư mục minh chứng của bài nộp.
