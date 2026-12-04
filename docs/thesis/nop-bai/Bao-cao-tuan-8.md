# BÁO CÁO TUẦN 8: KẾT QUẢ

Đề tài Aegis-SAST     Công việc từ 24/11/2026 đến 30/11/2026  
Nhóm: [Họ tên 1], [Họ tên 2], [Họ tên 3]     GVHD: [điền]  

## 1. Mục tiêu của tuần

Sau tuần 7 nhóm em đã chọn được cách làm trên tập dev. Tuần 8 nhóm em muốn làm ba việc: gom các phần thành một sản phẩm dùng được cho cả Python và Java; chấm điểm trên tập test một lần để có số liệu đáng tin; và thử hệ thống trên lỗ hổng thật (CVE) để biết kết quả ngoài benchmark.


## 2. Triển khai sản phẩm

Ngày 24/11 nhóm em gom các phần rời thành một gói Python duy nhất tên aegis, gỡ phần mã cũ (bản lưu giữ ở thẻ Git legacy-truoc-don-dep), và nối với giao diện web Next.js có sẵn. Các module chính:


| Module | Việc làm |
|---|---|
| detect | Chạy Semgrep với bộ luật của nhóm, đọc kết quả dạng SARIF thành danh sách cảnh báo |
| trace | Python: đồ thị gọi hàm liên tệp và theo dõi dữ liệu. Java: dùng cây cú pháp tree-sitter, theo dõi trong một phương thức, có luật cho băm yếu, mã hóa yếu, số ngẫu nhiên yếu, cookie thiếu cờ secure, và đọc cả tệp .properties của dự án |
| skills | Mô hình đọc các hàm tiện ích của dự án và ghi lại vai trò bảo mật của từng hàm (xem bên dưới) |
| evidence | Đóng gói bằng chứng cho từng cảnh báo |
| triage | Các chiến lược lọc bằng mô hình và chính sách quyết định (mục 4 của báo cáo tuần 7) |
| web | Máy chủ FastAPI: quét, xem kết quả, xuất SARIF và Markdown, đánh dấu cảnh báo |
| eval | Bộ chấm OWASP, tách dev và test, tính chỉ số và khoảng tin cậy |

Tính năng mới của tuần là kỹ năng theo dự án. Nhiều lỗi mà bước theo dõi dữ liệu thấy chỉ có thể kết luận đúng khi biết một hàm tiện ích của dự án làm gì. Ví dụ một hàm escape_for_html tự viết có thực sự làm sạch dữ liệu không, hay một hàm lấy tham số có đọc từ request không. Cách nhóm em làm: chương trình tìm các hàm dùng chung (được gọi từ nhiều tệp, không phải điểm vào của framework), đưa mã của hàm đó và các tệp nó dùng cho mô hình, mô hình ghi lại vai trò (nguồn dữ liệu, làm sạch, chuyển tiếp, điểm nguy hiểm, hoặc trung tính). Mỗi ghi chú được kiểm tra lại: tên hàm phải có thật trong dự án, vai trò phải thuộc danh sách cho phép. Ghi chú nào không qua kiểm tra thì bị hạ mức. Các ghi chú hợp lệ được chèn vào gói bằng chứng ngay sau đoạn mã. Bước này không đọc đáp án của benchmark.


| Tập dev | Không có kỹ năng | Có kỹ năng |
|---|---|---|
| Python (F1) | 0,919 | 0,932 |
| Java (F1) | 0,809 | 0,828 |

Có kỹ năng cho F1 cao hơn 0,013 với Python và 0,019 với Java trên tập dev, không có lỗi gọi dịch vụ ở cả hai lượt. Nhóm em đã đặt quy tắc từ trước: nếu F1 dev tăng và không có lỗi gọi dịch vụ thì bật kỹ năng trong lượt chấm test. Cả hai đều đạt nên bật.


## 3. Cách chấm điểm

Mỗi bộ benchmark được chia cố định thành tập dev và tập test bằng cách băm tên từng ca, nên không cần lưu danh sách chia. Mọi chỉnh sửa chỉ làm trên tập dev. Tập test chỉ chạy sau khi đã chốt cấu hình, và nhóm em chấm một lần chính thức. Khoảng tin cậy 95% tính bằng bootstrap (lấy mẫu lại có hoàn lại). Lượt chạy nào có lỗi gọi dịch vụ mô hình thì bị đánh dấu không hợp lệ và chạy lại. Nhãn đáp án chỉ dùng ở bước đếm đúng sai cuối cùng. Một điều cần nói rõ: tập test Python từng được dùng để dò ra lỗi rò rỉ đáp án ở tuần 7, nên nó không còn hoàn toàn độc lập.


## 4. Kết quả trên OWASP Benchmark

Score là TPR trừ FPR, cách tính điểm của OWASP. TPR là tỷ lệ ca có lỗi mà hệ thống báo đúng loại lỗi, FPR là tỷ lệ ca an toàn mà hệ thống báo nhầm.


| Tập test | Báo đúng | Báo nhầm | Bỏ sót | F1 | Score |
|---|---|---|---|---|---|
| Python, 887 ca | 316 | 52 | 6 | 0,916 (0,89 đến 0,94) | +88,9% |
| Python, chạy lại lần hai | 316 | 51 | 6 | 0,917 | +89,1% |
| Java, 1.931 ca | 976 | 342 | 29 | 0,840 (0,82 đến 0,86) | +60,2% |
| Java, chạy lại lần hai | 975 | 340 | 30 | 0,841 | +60,3% |
| Python, Semgrep không lọc | 104 | 150 | 218 | 0,361 | không tính |

So với Semgrep không lọc, số cảnh báo nhầm trên Python giảm từ 150 xuống 52 (giảm 65%) trong khi số ca có lỗi tìm được tăng từ 104 lên 316. Chạy lại lệch nhau tối đa 2 ca, vì mô hình ngôn ngữ không cho đúng một kết quả mỗi lần.

Kết quả theo từng loại lỗi của Python (tập test):


| Loại lỗi | Báo đúng | Báo nhầm | Bỏ sót | TPR | FPR | Score |
|---|---|---|---|---|---|---|
| Code injection | 14 | 4 | 0 | 100% | 16,0% | +84,0% |
| Command injection | 9 | 0 | 0 | 100% | 0% | +100% |
| Insecure deserialization | 12 | 2 | 0 | 100% | 7,4% | +92,6% |
| LDAP injection | 10 | 0 | 0 | 100% | 0% | +100% |
| Open redirect | 6 | 1 | 0 | 100% | 6,2% | +93,8% |
| Path traversal | 48 | 19 | 0 | 100% | 25,0% | +75,0% |
| Secure cookie | 15 | 0 | 0 | 100% | 0% | +100% |
| SQL injection | 3 | 0 | 0 | 100% | 0% | +100% |
| Trust boundary | 14 | 3 | 0 | 100% | 18,8% | +81,2% |
| Weak crypto | 50 | 0 | 0 | 100% | 0% | +100% |
| Weak random | 73 | 0 | 0 | 100% | 0% | +100% |
| XPath injection | 37 | 12 | 6 | 86,0% | 11,8% | +74,3% |
| XSS | 19 | 9 | 0 | 100% | 22,5% | +77,5% |
| XXE | 6 | 2 | 0 | 100% | 16,7% | +83,3% |

Các loại yếu nhất của Python là path traversal (25% ca an toàn bị báo nhầm), XSS (22,5%) và code injection (16%). XPath injection là loại duy nhất còn bỏ sót (6 ca). Ngược lại các loại chỉ cần luật kiểm tra (băm yếu, mã hóa yếu, số ngẫu nhiên yếu, cookie) đều đạt 100%. Nhóm em nghi con số 100% này có phần do luật viết khớp đúng mẫu mã của benchmark.

Với Java, Score thấp hơn nhiều (+60,2%). Các loại cần theo dõi dữ liệu có tỷ lệ ca an toàn bị báo nhầm rất cao: SQL injection 70%, path traversal 74,5%, LDAP injection 73,9%, XSS 56,6%. Lý do chính là phân tích Java của nhóm mới theo dõi dữ liệu trong phạm vi một phương thức, không đi qua các hàm khác, nên không biết dữ liệu đã được làm sạch ở hàm khác hay chưa. Việc này nhóm em chưa giải quyết.


## 5. Kết quả trên lỗ hổng thật (CVE)

Dữ liệu. Với Python, nhóm em tải cơ sở dữ liệu OSV của PyPI (27.082 thông báo lỗ hổng), lọc những thông báo có mã CVE, thuộc nhóm lỗi web, và chỉ có đúng một commit vá trên GitHub, còn 1.099 CVE trong 473 dự án. Từ đó chọn 40 CVE theo hạn ngạch từng loại lỗi, một nửa công bố trước 01/07/2025 và một nửa từ 01/03/2026 (để xem mô hình đã thấy CVE trong lúc huấn luyện hay chưa), mỗi dự án tối đa một CVE. Với Java, nhóm em lấy 20 CVE từ bộ CWE-Bench-Java (213 CVE trong 135 dự án). Mỗi CVE tải về hai bản: bản có lỗi và bản đã vá. Quy tắc chọn được viết trong chương trình trước khi chạy.

Cách chấm. Với mỗi CVE nhóm em quét bản có lỗi và xem có cảnh báo cùng họ loại lỗi nằm trong tệp bị vá không. Tệp bị vá lấy từ sự khác nhau giữa hai bản (bỏ qua tệp test, tài liệu, ví dụ). Mỗi dự án chỉ cho mô hình xem 80 cảnh báo đầu theo điểm tuyến, cảnh báo còn lại vẫn được giữ nhưng không tính là phát hiện đã được xem xét. Nhóm em cũng quét bản đã vá, nếu vẫn có cảnh báo gần dòng đã sửa thì ghi lại.

Kết quả. Mỗi CVE mất 15 đến 40 phút để quét, nên nhóm em chạy được 24 CVE Python, trong đó 16 có kết quả hợp lệ (4 cái lỗi do máy chủ mô hình trả lỗi tạm thời, 4 cái bản vá không có thay đổi mã nguồn thuộc phạm vi). Java chưa chạy.


| Chỉ số (16 CVE Python) | Kết quả |
|---|---|
| Hệ thống của nhóm, cảnh báo đã được mô hình xem và giữ lại | 2/16 |
| Hệ thống của nhóm, tính cả cảnh báo nằm ngoài 80 cảnh báo đầu | 9/16 |
| Semgrep cùng bộ luật | 1/16 |
| Số cảnh báo trung vị mỗi dự án | 273 (nhiều nhất 2.991) |
| Theo nhóm công bố: trước 07/2025 / từ 03/2026 | 1/10 và 1/6 |

Đây là chênh lệch rất lớn so với con số 0,916 của OWASP. Nhóm em chia 16 CVE theo chỗ lỗi bị mất:


| Nhóm | Ý nghĩa | Số CVE |
|---|---|---|
| A | Không có cảnh báo nào cùng họ lỗi ở tệp bị vá: mất ở bước tìm ứng viên | 7 |
| B | Có cảnh báo, nhưng nằm ngoài 80 cảnh báo đầu nên mô hình không xem tới | 7 |
| C | Có cảnh báo và được giữ lại: phát hiện được | 2 |
| D | Có cảnh báo nhưng bị mô hình loại nhầm | 0 |

Điều này cho thấy lỗi thật không mất ở bước lọc bằng mô hình mà mất ở hai bước trước nó: không tìm ra ứng viên, hoặc ứng viên đúng bị chôn giữa hàng trăm cảnh báo. Trong nhóm B, 6 trên 7 cảnh báo đúng đến từ bước theo dõi dữ liệu của nhóm em chứ không phải Semgrep. Cần lưu ý chỉ có 2 cảnh báo đúng được mô hình thực sự xem, nên con số 0 ở nhóm D chưa chắc.

Nhóm em đọc bản vá của 7 CVE nhóm A để biết vì sao không tìm ra:


| CVE | Bản vá làm gì | Lý do mất |
|---|---|---|
| CVE-2019-7537 | Đổi yaml.load thành yaml.safe_load | Thông báo ghi loại lỗi là chèn lệnh (CWE-77) nhưng lỗi thật là nạp YAML không an toàn (CWE-502). Nhóm em chạy lại thì bước theo dõi dữ liệu có tìm đúng dòng đó, chỉ vì khác loại nên bị tính trượt oan |
| CVE-2021-22557 | Đổi yaml.Loader thành yaml.SafeLoader | Cũng ghi nhầm loại lỗi. Ở tệp này nhóm em chưa thấy tuyến nào cho dòng đó, chưa rõ vì sao |
| CVE-2024-5225 | Đổi câu SQL nối chuỗi thành tham số $1 | Câu SQL chạy qua hàm query_raw của Prisma, không có trong danh mục điểm nguy hiểm |
| CVE-2026-62982 | Thêm hàm làm sạch ký tự điều khiển shell, có đệ quy | Bản vá chỉ thêm dòng mới. Lỗi là hàm làm sạch thiếu sót, thuộc loại lỗi logic |
| CVE-2026-49264 | Bỏ tham số callback kiểu JSONP | Lỗi nằm ở thiết kế tính năng, không có điểm nguy hiểm để khớp |
| CVE-2015-7316 | Thêm kiểm tra chuỗi javascript: cho địa chỉ | Thiếu bước kiểm tra đầu vào, thuộc loại lỗi logic |
| CVE-2020-36245 | Chỉ đổi số phiên bản trong version.py và setup.py | Dữ liệu lỗi: các tệp bị vá không chứa bản sửa thật |

Kết luận rút ra từ phần này. Một là cách chấm theo nhãn loại lỗi trong thông báo CVE chưa đáng tin (ít nhất một CVE ghi sai), cần chấm theo vị trí bản vá. Hai là chỉ khoảng 1 trong 7 CVE bị mất là do danh mục thiếu một API, còn lại do cách chấm, dữ liệu, hoặc lỗi logic mà cách tìm theo danh mục khó bắt. Ba là mẫu mới có 16 CVE nên đây là hướng đi, chưa phải kết luận.


## 6. Phép thử độ bền: đổi mã mà giữ nguyên hành vi

Vì lời nhắc đã được chỉnh theo kiểu mã của benchmark (báo cáo tuần 7, mục 7), nhóm em kiểm tra xem điểm có bền không. Nhóm em lấy ngẫu nhiên 100 ca từ tập dev rồi viết chương trình biến đổi mã mà không đổi hành vi. Mức L1 bỏ chú thích và tài liệu trong mã, và đổi các chuỗi chứa tên ca và tên nhóm lỗi trong đường dẫn (ví dụ pathtraver). Mức L2 làm thêm L1, rồi đổi tên mọi biến cục bộ và tham số, và thêm câu lệnh thừa vào đầu mỗi hàm. Chương trình có kiểm tra rằng sau biến đổi, các lời gọi hàm và câu lệnh import của từng ca vẫn y như cũ: cả 100 ca đều qua. Sau đó chấm lại với đúng cấu hình cũ.


| Mức | Mô tả | Báo đúng | Báo nhầm | Bỏ sót | Đúng không lỗi | F1 |
|---|---|---|---|---|---|---|
| L0 | Bản gốc | 36 | 5 | 0 | 59 | 0.935 |
| L1 | Bỏ chú thích, đổi tên chuỗi chứa tên ca và nhóm lỗi | 36 | 4 | 0 | 60 | 0.947 |
| L2 | L1 cộng đổi tên mọi biến cục bộ và thêm câu lệnh thừa | 36 | 4 | 0 | 60 | 0.947 |

Kết quả: F1 của L0, L1, L2 lần lượt là 0,935, 0,947, 0,947. Cả ba mức đều có 36 ca báo đúng và 0 ca bỏ sót; số ca an toàn bị báo nhầm là 5, 4 và 4. Không có mức nào tụt điểm. Nghĩa là điểm không dựa vào chú thích, tên biến hay tên nhóm lỗi trong đường dẫn. Nhưng phép đo này còn nông: mẫu chỉ 100 ca (khoảng tin cậy 95% của F1 khoảng 0,87 đến 0,99 nên chênh lệch nhỏ không có ý nghĩa), và các biến đổi chưa động tới cấu trúc mã. Những kiểu mã mà lời nhắc đã được chỉnh theo (nhánh toàn hằng số, phép cắt chuỗi, thao tác trên danh sách) vẫn còn nguyên sau biến đổi, nên phép thử này chưa trả lời được câu hỏi hệ thống có dựa vào các kiểu mã đặc trưng của benchmark hay không. Muốn trả lời cần thử biến đổi sâu hơn (bọc hàm, viết lại nhánh điều kiện) hoặc thử trên mã thật.


## 7. Chất lượng sản phẩm


| Hạng mục | Hiện tại |
|---|---|
| Test tự động | 71 test đều đạt, độ phủ mã 86% |
| Ruff (kiểm tra mã Python) | 46 cảnh báo ban đầu, sửa còn 0 |
| ESLint (giao diện web) | 55 vấn đề (4 lỗi, 51 cảnh báo), chưa sửa |
| Quét khóa bí mật | quét thủ công bằng mẫu khóa phổ biến, không thấy khóa thật; gitleaks sẽ chạy trong CI |
| CI GitHub Actions | đã viết tệp cấu hình (test, độ phủ, quét khóa, tự quét mã), chưa có lịch sử chạy |
| Docker | đã viết Dockerfile, chưa dựng thử vì Docker Desktop chưa bật |
| Quét Java trong lệnh chính | đã nối (28/11); thử trên 100 ca dev cho F1 0,717, thấp hơn script chấm (0,83 trên dev) vì giữ mọi tuyến của mỗi ca |


## 8. Khó khăn trong tuần và cách xử lý

- Tiến trình chạy nền hay chết giữa chừng khi đóng phiên làm việc, mất nhiều giờ chạy lại. Nhóm em chuyển sang chạy bằng Task Scheduler của Windows và lưu kết quả riêng từng CVE để chạy tiếp được chỗ dở.
- Mỗi CVE quét mất 15 đến 40 phút và máy chủ mô hình có lúc chậm hoặc trả lời rỗng, nên mới chạy được 24 trên 40 CVE Python và chưa chạy Java. Nhóm em dừng ở đây để dành thời gian cho phần khác.
- Tải mã CVE trên Windows lỗi vì có thư mục tên không hợp lệ (như aux) hoặc đường dẫn quá dài. Nhóm em bật chế độ đường dẫn dài của Git và thay bằng CVE kế tiếp cùng nhóm theo quy tắc đã viết trước, ghi 4 CVE bị thay vào danh sách.
- Chấm CVE đầu tiên coi cảnh báo chưa được mô hình xem là phát hiện, nên số bị cao (8/13). Nhóm em sửa quy tắc để chỉ tính cảnh báo đã được xem, và tách số tính cả cảnh báo chưa xem để so sánh.
- Điểm CVE thật thấp hơn nhiều so với OWASP. Nhóm em phân tích nguyên nhân ở mục 5 và thấy cách chấm cần sửa.
- Thử hỏi mô hình chỉ bằng tên tệp OWASP để xem nó có nhớ đáp án không: mô hình chỉ trả lời hợp lệ 6 đến 13 trong 100 ca nên không kết luận được. Nhóm em bỏ phép thử đó và thay bằng phép đổi mã ở mục 6.
- Khi vẽ bản đồ mã nhóm em thấy ba lỗi chưa sửa: máy chủ web chỉ quét Python, các đường dẫn API chưa kiểm tra người gọi, và trang Integrations trong giao diện còn lệnh của gói cũ đã gỡ.

## 9. Kế hoạch tuần 9

- Sửa cách chấm CVE theo vị trí bản vá và loại các CVE có dữ liệu lỗi, rồi chạy đủ 40 CVE Python để biết chắc lỗi mất ở khâu nào.
- Thử một bộ xếp hạng cảnh báo để tăng tỷ lệ phát hiện khi mô hình chỉ được xem 80 cảnh báo đầu, đánh giá trên các dự án chưa dùng để chỉnh.
- Chạy CI trên GitHub, dựng thử Docker, đưa bản demo lên mạng.
- Chuẩn bị thực nghiệm với 5 người dùng và hoàn thiện nhật ký sử dụng AI.

## 10. Phân công


| Thành viên | Việc đã làm trong hai tuần | Minh chứng |
|---|---|---|
| [Họ tên 1] | Gom sản phẩm; bước theo dõi dữ liệu; lọc bằng mô hình và chính sách; bộ chấm và bảng điểm; sửa lỗi rò rỉ đáp án; dữ liệu và chương trình chấm CVE; CI, Docker, ruff; tài liệu nộp | Commit trên nhánh main từ 20/11 đến 28/11 |
| [Họ tên 2] | [điền] | [điền link commit hoặc tệp] |
| [Họ tên 3] | [điền] | [điền link commit hoặc tệp] |

