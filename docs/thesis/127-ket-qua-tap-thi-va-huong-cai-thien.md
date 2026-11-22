# 127. Kết quả đo trên tập thi và hướng cải thiện

Ngày đo: 21/11/2026. Dữ liệu: phần tập thi của bộ OWASP Benchmark bản Python, gồm 887 case, trong đó 322 case có lỗ hổng thật.
Tập thi được tách riêng từ đầu và không dùng để chỉnh lời nhắc hay luật, nên số đo trên tập này phản ánh khả năng tổng quát hóa.

**Phân biệt hai luồng:** điểm OWASP 14,91/100 ở phần đầu là của luồng SAST mặc định Aegis + Semgrep, chấm theo CWE. F1 0,872 ở phần sau là của nguyên mẫu nghiên cứu gồm đề cử tuyến, S1 và cổng hạ kết luận; đây không phải một bước đang được gọi trong luồng SAST mặc định. Không cộng hoặc gộp hai điểm để tạo kết quả “toàn hệ thống”. Muốn đánh giá cấu hình tích hợp, cần định nghĩa và chạy một phép đo riêng trên cùng các ca, với quy tắc gộp đã khóa trước.

## Bảng điểm OWASP chính thức cho tuyến SAST mặc định

Ngày 21/11/2026, toàn bộ 1.230 ca của OWASP Benchmark Python v0.1 được chấm bằng tiện ích scorecard chính thức của OWASP BenchmarkUtils. Tập có 452 ca lỗ hổng thật và 778 ca an toàn, thuộc 14 nhóm CWE. Tuyến SAST mặc định trong lượt này gồm bộ phân tích Aegis, Semgrep và hợp nhất cảnh báo; cả hai engine hoàn tất, lần lượt tạo 880 và 819 phát hiện thô, hợp nhất còn 1.131 vị trí.

**Điểm OWASP tổng thể: 14,91/100.** Theo định nghĩa của [OWASP Benchmark](https://owasp.org/projects/benchmark?tab=scoring), điểm từng nhóm là chỉ số Youden chuẩn hóa, tức (TPR − FPR) × 100; điểm tổng là trung bình trên các nhóm, không phải F1. Khi tính thêm các chỉ số vi mô theo 1.230 ca: TP=161, FN=291, TN=572, FP=206; Precision=0,439, Recall=0,356 và F1=0,393. Vì vậy, cần dùng 14,91/100 khi đối chiếu theo scorecard OWASP và chỉ dùng F1=0,393 như chỉ số bổ sung ở mức ca. Scorecard được sinh bằng [OWASP BenchmarkUtils](https://github.com/OWASP-Benchmark/BenchmarkUtils).

| Nhóm lỗ hổng | CWE | Ca | TP | FN | TN | FP | TPR (%) | FPR (%) | Điểm nhóm (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Chèn lệnh hệ điều hành | 78 | 20 | 13 | 0 | 0 | 7 | 100,00 | 100,00 | 0,00 |
| Chèn mã | 94 | 53 | 20 | 0 | 0 | 33 | 100,00 | 100,00 | 0,00 |
| Giải tuần tự hóa không an toàn | 502 | 54 | 18 | 0 | 24 | 12 | 100,00 | 33,33 | 66,67 |
| Thuật toán băm yếu | 328 | 151 | 0 | 71 | 80 | 0 | 0,00 | 0,00 | 0,00 |
| Chèn truy vấn LDAP | 90 | 29 | 4 | 12 | 11 | 2 | 25,00 | 15,38 | 9,62 |
| Duyệt đường dẫn | 22 | 168 | 41 | 24 | 49 | 54 | 63,08 | 52,43 | 10,65 |
| Chuyển hướng không an toàn | 601 | 34 | 7 | 6 | 17 | 4 | 53,85 | 19,05 | 34,80 |
| Cookie thiếu thuộc tính bảo mật | 614 | 39 | 24 | 0 | 0 | 15 | 100,00 | 100,00 | 0,00 |
| Chèn truy vấn SQL | 89 | 16 | 5 | 0 | 11 | 0 | 100,00 | 0,00 | 100,00 |
| Vượt ranh giới tin cậy | 501 | 37 | 0 | 18 | 19 | 0 | 0,00 | 0,00 | 0,00 |
| Số ngẫu nhiên yếu | 330 | 326 | 0 | 99 | 227 | 0 | 0,00 | 0,00 | 0,00 |
| Chèn biểu thức XPath | 643 | 186 | 13 | 38 | 97 | 38 | 25,49 | 28,15 | -2,66 |
| Chèn mã kịch bản trên trang | 79 | 89 | 8 | 23 | 37 | 21 | 25,81 | 36,21 | -10,40 |
| Chèn thực thể XML ngoài | 611 | 28 | 8 | 0 | 0 | 20 | 100,00 | 100,00 | 0,00 |
| **Tổng / điểm OWASP** | — | **1.230** | **161** | **291** | **572** | **206** | — | — | **14,91** |

Để so sánh theo cách thường dùng trong nghiên cứu phát hiện lỗ hổng, bảng sau bổ sung Precision, Recall và F1 cho từng nhóm. Precision được quy ước bằng 0 nếu nhóm không có cảnh báo; nhờ đó các nhóm bị bỏ qua hoàn toàn không bị loại khỏi phép tính trung bình.

| Nhóm lỗ hổng | TP | FP | FN | TN | Precision (%) | Recall (%) | F1 (%) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Chèn lệnh hệ điều hành | 13 | 7 | 0 | 0 | 65,00 | 100,00 | 78,79 |
| Chèn mã | 20 | 33 | 0 | 0 | 37,74 | 100,00 | 54,79 |
| Giải tuần tự hóa không an toàn | 18 | 12 | 0 | 24 | 60,00 | 100,00 | 75,00 |
| Thuật toán băm yếu | 0 | 0 | 71 | 80 | 0,00 | 0,00 | 0,00 |
| Chèn truy vấn LDAP | 4 | 2 | 12 | 11 | 66,67 | 25,00 | 36,36 |
| Duyệt đường dẫn | 41 | 54 | 24 | 49 | 43,16 | 63,08 | 51,25 |
| Chuyển hướng không an toàn | 7 | 4 | 6 | 17 | 63,64 | 53,85 | 58,33 |
| Cookie thiếu thuộc tính bảo mật | 24 | 15 | 0 | 0 | 61,54 | 100,00 | 76,19 |
| Chèn truy vấn SQL | 5 | 0 | 0 | 11 | 100,00 | 100,00 | 100,00 |
| Vượt ranh giới tin cậy | 0 | 0 | 18 | 19 | 0,00 | 0,00 | 0,00 |
| Số ngẫu nhiên yếu | 0 | 0 | 99 | 227 | 0,00 | 0,00 | 0,00 |
| Chèn biểu thức XPath | 13 | 38 | 38 | 97 | 25,49 | 25,49 | 25,49 |
| Chèn mã kịch bản trên trang | 8 | 21 | 23 | 37 | 27,59 | 25,81 | 26,67 |
| Chèn thực thể XML ngoài | 8 | 20 | 0 | 0 | 28,57 | 100,00 | 44,44 |
| **Vi mô trên 1.230 ca** | **161** | **206** | **291** | **572** | **43,87** | **35,62** | **39,32** |
| **Trung bình theo 14 nhóm** | — | — | — | — | **41,38** | **56,66** | **44,81** |

F1 vi mô được tính từ tổng TP, FP, FN trên toàn bộ ca; F1 trung bình là trung bình cộng F1 của 14 nhóm. Kết quả toàn cục vì vậy là Precision=43,87%, Recall=35,62%, F1 vi mô=39,32% và F1 trung bình theo nhóm=44,81%. F1 là chỉ số bổ sung dễ diễn giải, còn 14,91/100 vẫn là điểm OWASP chuẩn để đối chiếu scorecard.

Đối chứng trong cùng lần chấm, theo cùng bộ chuẩn và cách ánh xạ CWE: Aegis riêng đạt 14,48/100 (TP=130, FN=322, TN=592, FP=186; F1=0,339); Semgrep riêng đạt 7,40/100 (TP=89, FN=363, TN=680, FP=98; F1=0,279). Tổ hợp cải thiện điểm OWASP và độ phủ so với từng engine riêng, nhưng vẫn có báo nhầm cao ở một số nhóm và bỏ sót nhiều ca ở nhóm băm yếu, số ngẫu nhiên yếu, LDAP, XPath và XSS.

Đây là kết quả của tuyến SAST đã chạy được trên toàn bộ tập, không phải bằng chứng rằng mọi mô-đun tùy chọn của sản phẩm đã được đánh giá. Lớp khám phá không được bật. Lớp phân loại đa tác tử có cấu hình thử nghiệm nhưng 20/20 lượt gọi mô hình trong lượt chạy tương ứng gặp lỗi HTTP 403, nên không được tính vào scorecard. Các tích hợp động hoặc chuyên biệt khác không tham gia lượt chấm mã nguồn này. Không được diễn giải 14,91/100 như điểm của AI triage hoặc của toàn bộ tích hợp sản phẩm.

Phép đo trước đó cho ra F1=0,2681 bằng bộ chấm nội bộ đã gộp nhóm CWE; con số đó không phải điểm OWASP chính thức và được thay thế ở đây bằng scorecard theo từng CWE. Điểm 14,91/100 mô tả tuyến phát hiện SAST mặc định trước khi lọc bằng S1. Scorecard của làn nghiên cứu đã lọc được trình bày riêng bên dưới.

## Scorecard OWASP của làn nghiên cứu sau lọc S1

Ngày 22/11/2026, các phán quyết S1 đã lưu của tập phát triển và tập thi được ghép theo mã ca rồi chấm lại bằng OWASP BenchmarkUtils trên đủ 1.230 ca. Đây là phép chấm lại đầu ra hiện có, không gọi lại LLM hay quét lại tập thi. Quy tắc là: ca thật chỉ tính đúng khi cảnh báo khớp CWE chuẩn; ca an toàn tính báo nhầm nếu còn cảnh báo sau S1. Các trường hợp S1 không kết luận được được giữ lại để người dùng xem xét, nên được tính là cảnh báo trong scorecard.

| Cấu hình | Ca | TP | FP | FN | TN | Precision | Recall | F1 vi mô | Điểm OWASP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| SAST mặc định trước S1: Aegis + Semgrep + hợp nhất | 1.230 | 161 | 206 | 291 | 572 | 0,439 | 0,356 | 0,393 | 14,91/100 |
| **Làn nghiên cứu: đề cử tuyến + S1, giữ trường hợp cần xem xét** | **1.230** | **443** | **105** | **9** | **673** | **0,808** | **0,980** | **0,886** | **81,62/100** |

Làn nghiên cứu giữ 443/452 ca thật và bỏ sót 9 ca. Precision vi mô tăng từ 0,439 lên 0,808; Recall từ 0,356 lên 0,980; F1 từ 0,393 lên 0,886. Điểm OWASP tăng từ 14,91 lên 81,62. Đây là so sánh mô tả giữa hai cấu hình, không phải thí nghiệm ablation hoàn toàn đồng nhất: tuyến nghiên cứu có bước đề cử và đánh giá riêng, còn cấu hình mặc định là đầu ra hai engine đa năng sau hợp nhất.

| Nhóm lỗ hổng | Số ca | TP | FP | FN | TN | Precision (%) | Recall (%) | F1 (%) | Điểm OWASP (%) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Chèn lệnh hệ điều hành | 20 | 13 | 2 | 0 | 5 | 86,67 | 100,00 | 92,86 | 71,43 |
| Chèn mã | 53 | 20 | 7 | 0 | 26 | 74,07 | 100,00 | 85,11 | 78,79 |
| Giải tuần tự hóa không an toàn | 54 | 18 | 3 | 0 | 33 | 85,71 | 100,00 | 92,31 | 91,67 |
| Thuật toán băm yếu | 151 | 71 | 0 | 0 | 80 | 100,00 | 100,00 | 100,00 | 100,00 |
| Chèn truy vấn LDAP | 29 | 16 | 3 | 0 | 10 | 84,21 | 100,00 | 91,43 | 76,92 |
| Duyệt đường dẫn | 168 | 65 | 42 | 0 | 61 | 60,75 | 100,00 | 75,58 | 59,22 |
| Chuyển hướng không an toàn | 34 | 12 | 5 | 1 | 16 | 70,59 | 92,31 | 80,00 | 68,50 |
| Cookie thiếu thuộc tính bảo mật | 39 | 24 | 0 | 0 | 15 | 100,00 | 100,00 | 100,00 | 100,00 |
| Chèn truy vấn SQL | 16 | 5 | 0 | 0 | 11 | 100,00 | 100,00 | 100,00 | 100,00 |
| Vượt ranh giới tin cậy | 37 | 18 | 5 | 0 | 14 | 78,26 | 100,00 | 87,80 | 73,68 |
| Số ngẫu nhiên yếu | 326 | 99 | 0 | 0 | 227 | 100,00 | 100,00 | 100,00 | 100,00 |
| Chèn biểu thức XPath | 186 | 43 | 27 | 8 | 108 | 61,43 | 84,31 | 71,07 | 64,31 |
| Chèn mã kịch bản trên trang | 89 | 31 | 4 | 0 | 54 | 88,57 | 100,00 | 93,94 | 93,10 |
| Chèn thực thể XML ngoài | 28 | 8 | 7 | 0 | 13 | 53,33 | 100,00 | 69,57 | 65,00 |
| **Vi mô / điểm trung bình OWASP** | **1.230** | **443** | **105** | **9** | **673** | **80,84** | **98,01** | **88,60** | **81,62** |

F1 vi mô là 0,886; F1 trung bình theo 14 nhóm là 0,8855. Điểm OWASP 81,62/100 là trung bình theo CWE của TPR−FPR đã chuẩn hóa, không phải F1. Làn nghiên cứu phát hiện được lỗ hổng thật trong cả 14 nhóm; phần yếu nhất còn lại là precision của duyệt đường dẫn (60,75%) và độ phủ XPath (84,31%).

Kết quả gộp 1.230 ca gồm cả tập phát triển đã dùng để hoàn thiện quy trình lẫn tập thi. Vì thế, 0,886 và 81,62/100 là số mô tả toàn bộ dữ liệu, không phải ước lượng độc lập về khả năng tổng quát hóa. Kết quả tập thi riêng — F1=0,872, Recall=0,972, Precision=0,790 — vẫn là số chính để báo cáo trên tập giữ lại. Không dùng kết quả gộp để thay thế kết quả đó.

## 1. Bảng kết quả tập thi

Lượt đánh giá cuối được chạy một lần sau khi khóa mã và cấu hình, trên toàn bộ tập thi OWASP Benchmark Python gồm 887 ca, trong đó 322 ca có lỗ hổng thật. Bảng dưới phân biệt cấu hình lọc trực tiếp với cấu hình thử nghiệm có cổng. Kết quả Semgrep là mốc đối chứng đã đo trước; lượt chạy cuối chỉ chạy Aegis.

| Cấu hình | Cảnh báo giữ | Đúng | Độ chính xác | Độ phủ | F1 |
|---|---:|---:|---:|---:|---:|
| Semgrep, không lọc | 254 | 104 | 0,409 | 0,323 | 0,361 |
| Semgrep + bộ lọc LLM | 153 | 101 | 0,660 | 0,314 | 0,425 |
| Aegis: tuyến đề cử, không lọc | 626 | 314 | 0,502 | 0,975 | 0,662 |
| Aegis + S1 trên mọi tuyến | 406 | 313 | 0,771 | 0,972 | 0,860 |
| Aegis + S1, giữ theo luật các điểm nguy hiểm không cần luồng dữ liệu | 407 | 314 | 0,771 | 0,975 | 0,861 |
| **Aegis + S1 + cổng hạ kết luận, giữ cảnh báo** | **396** | **313** | **0,790** (0,75–0,83) | **0,972** (0,95–0,99) | **0,872** |

Khoảng trong ngoặc là khoảng tin cậy 95% tính bằng lấy mẫu lại.

Nhận xét chính:

- Bước đề cử tạo tuyến cho 314/322 lỗ hổng thật (độ phủ 0,975). Bộ lọc không thể phục hồi tám ca chưa được đề cử.
- S1 trực tiếp giữ 314/322 lỗ hổng thật khi các điểm nguy hiểm không cần luồng dữ liệu được giữ theo luật. Cổng hạ kết luận làm giảm một cảnh báo đúng và loại mười cảnh báo nhầm, đưa F1 lên 0,872 trong lượt đánh giá này.
- So với mốc Semgrep + S1 đã đo trước, cấu hình cổng hạ kết luận có độ chính xác cao hơn (0,790 so với 0,660) và độ phủ cao hơn (0,972 so với 0,314). Đây là so sánh giữa kết quả hiện tại và mốc đối chứng đã lưu, không phải hai lượt chạy đồng thời.

## 2. Kết quả theo nhóm lỗi

Bảng dưới thống kê các tuyến được đề cử và kết quả S1 có giữ theo luật các điểm nguy hiểm không cần luồng dữ liệu. Tám lỗ hổng thật không được đề cử không xuất hiện trong mẫu này.

| Nhóm lỗi | Lỗ hổng thật được giữ | Ca an toàn bị giữ |
|---|---:|---:|
| Duyệt đường dẫn | 48/48 | **29/76** |
| Chèn biểu thức XPath | 35/35 | **15/96** |
| Chèn mã | 14/14 | 10/25 |
| Chèn XML thực thể ngoài | 6/6 | 7/12 |
| Vượt ranh giới tin cậy | 14/14 | 3/16 |
| Chuyển hướng mở | 6/6 | 5/16 |
| Giải tuần tự hóa không an toàn | 12/12 | 6/10 |
| Chèn mã kịch bản (XSS) | 19/19 | 12/40 |
| Chèn lệnh hệ điều hành | 9/9 | 2/5 |
| Chèn truy vấn LDAP | 10/10 | 2/10 |
| Chèn truy vấn SQL | 3/3 | 2/6 |
| Băm yếu, số ngẫu nhiên yếu, cookie thiếu cờ bảo mật | 138/138 | 0/0 |

Có 93 cảnh báo nhầm trong 407 cảnh báo được giữ ở cấu hình S1 kết hợp quy tắc giữ điểm nguy hiểm không cần luồng dữ liệu. Duyệt đường dẫn và XPath đóng góp 44/93 cảnh báo nhầm. Trong cấu hình cổng hạ kết luận, tổng số báo nhầm giảm xuống 83 và số lỗ hổng thật được giữ là 313/322.

## 3. Thử nghiệm và hướng cải thiện

### 3.1 Chẩn đoán và điều chỉnh cổng đường đi

Trên mẫu chẩn đoán gồm 80 tuyến có lỗ hổng thật, 48 tuyến cần xác minh luồng dữ liệu và 32 tuyến là điểm nguy hiểm không đòi hỏi luồng dữ liệu. Trong nhóm thứ nhất, 25 tuyến được xác minh, 23 tuyến bị bác; nguyên nhân thường gặp là không chứng minh được liên kết giữa hai chặng liên tiếp. Trong nhóm thứ hai, 30/32 tuyến bị bác, dù yêu cầu lần theo nguồn đến điểm nguy hiểm không phù hợp với loại điểm nguy hiểm này. Một số câu trả lời của mô hình cũng không đọc được hoặc khai thiếu chặng. Đây là mẫu chẩn đoán, không phải toàn bộ tập phát triển.

Điều chỉnh bỏ qua kiểm tra đường đi với điểm nguy hiểm không cần luồng dữ liệu. Nếu đường đi còn lại không được xác minh sau lượt hỏi lại, kết luận được hạ thành cần người xem xét nhưng cảnh báo vẫn được giữ. Trên tập phát triển gồm 244 tuyến, trong đó có 130 tuyến thật, máy chủ không gặp lỗi gọi API. Có 52 tuyến được xác minh, 56 tuyến không cần kiểm tra luồng dữ liệu và 47 kết luận được hạ mức nhưng vẫn giữ cảnh báo. Bộ lọc đơn đạt độ chính xác 0,812, độ phủ 1,000 và F1 0,897. Cổng theo cách loại cảnh báo đạt độ chính xác 0,898 nhưng độ phủ chỉ 0,746 và F1 0,815; cách hạ kết luận, giữ cảnh báo đạt cùng kết quả với bộ lọc đơn. Trên tập thi đã khóa, cổng ghi 0/626 lỗi gọi API; 127 tuyến được xác minh, 137 tuyến không cần kiểm tra luồng dữ liệu và 123 kết luận được hạ mức nhưng vẫn giữ cảnh báo. Cách loại cảnh báo đạt độ chính xác 0,883, độ phủ 0,724 và F1 0,795; cách hạ kết luận, giữ cảnh báo đạt độ chính xác 0,790, độ phủ 0,972 và F1 0,872. Cổng chưa bật mặc định; bảng mục 1 tách rõ kết quả có và không có cổng.

### 3.2 Giảm báo nhầm ở duyệt đường dẫn và XPath

Lời nhắc đã được bổ sung cách đánh giá theo luồng thực tế: với đường dẫn, kiểm tra đường dẫn sau chuẩn hóa có còn nằm trong thư mục gốc hay không, và việc chỉ lấy tên tệp có loại được dấu phân cách của hệ điều hành không; với XPath, phân biệt truy vấn có tham số với ghép chuỗi, xét ngữ cảnh dấu nháy và không xem mã hóa HTML/XML là biện pháp thoát XPath. Trên lượt đo phát triển mới, nhóm duyệt đường dẫn còn 8/27 cảnh báo nhầm và nhóm XPath còn 7/33. Tổng 15 trường hợp này không giảm so với lượt đo phát triển trước; do đó chưa có bằng chứng rằng lời nhắc mới đã cải thiện hai nhóm. Cần tiếp tục phân loại từng trường hợp an toàn và mở rộng bằng chứng mã đưa cho mô hình.

### 3.3 Câu trả lời có cấu trúc và lượt hỏi lại

Mô hình được yêu cầu trả lời theo cấu trúc JSON và chỉ được hỏi lại một lần khi định dạng hoặc nhãn không hợp lệ; câu trả lời hợp lệ nhưng chủ động chọn chưa đủ bằng chứng không bị hỏi lại. Trên tập phát triển, tỷ lệ không đọc được là 0,4% (1/244). Trên tập thi cuối, tỷ lệ này là 3,8% (24/626 tuyến cần LLM). Kết quả khác nhau giữa hai tập cho thấy định dạng có cấu trúc chưa loại bỏ được lỗi đầu ra; chưa có cơ sở để quy thay đổi chỉ số phân loại cho riêng cơ chế định dạng.

### 3.4 Các lỗ hổng bước đề cử bỏ sót

Rà soát chỉ đọc 8 lỗ hổng thật mà bước đề cử bỏ sót trên tập thi cho thấy chúng cùng liên quan đến kiểu truy vấn XPath đã biên dịch. Quan sát này được ghi nhận để định hướng công việc sau, nhưng chưa dùng để sửa luật hay lời nhắc nhằm giữ nguyên tính độc lập của tập thi. Bộ lọc cũng từng đánh rơi một trường hợp chuyển hướng mở trong số đo tập thi.

### 3.5 Thí điểm với CVE Python đã công bố

Theo quy trình trong tài liệu 126, đã khảo sát ba cặp mã trước và sau bản vá: Langflow, MLflow và Google ADK, tương ứng với CVE-2026-33309, CVE-2026-0596 và CVE-2026-4810. Thông tin ảnh hưởng và phiên bản đã sửa được đối chiếu với [cảnh báo Langflow](https://github.com/advisories/GHSA-g2j9-7rj2-gm6c), [cảnh báo MLflow](https://github.com/advisories/GHSA-rvhj-8chj-8v3c) và [cảnh báo Google ADK](https://github.com/advisories/GHSA-rg7c-g689-fr3x).

Đây là thí điểm trên các lát mã nguồn gắn với điểm vào, điểm nguy hiểm và đường đi đã công bố, không phải phép quét toàn bộ ba kho mã. Phân tích tĩnh tìm được điểm nguy hiểm phù hợp trong một trường hợp nhưng không nối được chắc chắn với điểm vào đã chú giải; hai trường hợp còn lại chưa tạo được tuyến nguồn đến điểm nguy hiểm phù hợp. Với trường hợp MLflow, khi cung cấp thêm đoạn mã của thành phần dựng lệnh, bộ lọc nhận diện đúng bản dễ tổn thương; trên bản đã vá, mô hình chọn cần xem xét thay vì kết luận an toàn. Như vậy, thử nghiệm cho thấy khả năng nhận diện có điều kiện khi bằng chứng liên quan được cung cấp, nhưng chưa chứng minh được khả năng phân biệt bản trước và sau vá một cách tự động. Ba trường hợp không đủ để suy rộng độ chính xác hoặc độ phủ.

### 3.6 Điều kiện máy khi chạy đo

Trong các lần đo trước, tệp bộ nhớ hoán đổi của Windows tăng từ 17,7 GB lên 22,9 GB và làm ổ C: gần đầy; đây có thể là một nguyên nhân khiến một số lượt chạy dừng giữa chừng. Các lượt đo hiện tại ghi dữ liệu lớn và bộ nhớ đệm LLM trên ổ D:.

### 3.7 Tích hợp S1 với hội đồng nhiều vai trên tập phát triển

Ngày 22/11/2026, pipeline tích hợp được chạy trên tập phát triển gồm 343 ca, trong đó 130 ca thật. Bước đề cử tạo 244 tuyến. Lượt chạy báo cáo dùng tối đa hai ca gọi mô hình đồng thời; cổng ghi nhận **0/244 lỗi gọi API**, nên số liệu của lượt này hợp lệ theo tiêu chí vận hành. Một lượt chạy trước với mức đồng thời cao hơn gặp 11 lỗi kết nối và bị loại khỏi bảng.

| Cấu hình trên cùng 244 tuyến | TP | Cảnh báo giữ | Precision | Recall trên 130 ca thật | F1 | Token trung bình mỗi ca |
|---|---:|---:|---:|---:|---:|---:|
| S1 và hạ kết luận khi không xác minh được đường đi | 130 | 159 | 0,818 | 1,000 | 0,900 | 2.301 |
| S1 → hội đồng cho ca chưa chắc → kiểm tra đường đi | 129 | 156 | 0,827 | 0,992 | 0,902 | 4.724 |

Hội đồng được gọi cho 14/244 ca; toàn nhánh dùng 453 lượt gọi mô hình. Chênh lệch F1 là 0,002, nhỏ hơn mức có thể kết luận từ một lần chạy; khoảng tin cậy 95% hai cấu hình chồng lấn rộng. Recall giảm một lỗi thật, trong khi token trung bình tăng khoảng 105%. Vì vậy, kết quả chưa chứng minh hội đồng cải thiện chất lượng so với S1; chỉ hỗ trợ quyết định giữ nhánh này ở chế độ tùy chọn để tiếp tục đánh giá.

S1 ở lượt chạy hợp lệ này đạt Precision 0,818, Recall 1,000 và F1 0,900, khác nhẹ với lượt dev trước do máy chủ mô hình có thể trả lời khác dù giữ nhiệt độ bằng không. Đây là phép đo phát triển, không phải điểm benchmark cuối. **Không chạy lại tập thi** cho thí nghiệm tích hợp này; chỉ được chạy một lần sau khi khóa mã, ngưỡng, cấu hình máy chủ và quy tắc chấm.

## 4. Phân tách theo yêu cầu khóa luận

### Hiện trạng

Aegis dựng bản đồ mã Python, đề cử tuyến từ nguồn đến điểm nguy hiểm, dùng LLM đánh giá cảnh báo và có bộ kiểm tra đường đi bằng mã. Trên tập thi OWASP Python, cấu hình lọc trực tiếp đạt F1 0,861 khi giữ theo luật các điểm nguy hiểm không cần luồng dữ liệu; cấu hình cổng hạ kết luận đạt F1 0,872. Cổng vẫn là cấu hình thử nghiệm, chưa bật mặc định. Thí điểm CVE mới giới hạn ở ba cặp lát mã nguồn.

### Khoảng trống kỹ thuật

Bộ kiểm tra đường đi còn bác các tuyến thật khi thiếu bằng chứng liên kết giữa chặng; các điểm nguy hiểm không cần luồng dữ liệu không nên chịu cùng điều kiện kiểm tra. Báo nhầm vẫn tập trung ở duyệt đường dẫn và XPath. Tỷ lệ câu trả lời không đọc được chưa về không, và bước đề cử còn bỏ sót một số lỗ hổng. Thí điểm CVE chưa xác minh được toàn bộ luồng từ điểm vào đến điểm nguy hiểm trên các dự án.

### Đóng góp nghiên cứu

Lượt đánh giá cuối ghi nhận F1 0,861 cho lọc trực tiếp và 0,872 cho cấu hình thử nghiệm có cổng hạ kết luận; mốc Semgrep + bộ lọc LLM đã đo trước đạt F1 0,425. Trên tập phát triển, loại cảnh báo theo cổng làm giảm độ phủ; hạ kết luận và giữ cảnh báo bảo toàn độ phủ. Đây là các kết quả đo trên OWASP Benchmark, không chứng minh agent có thể phát hiện mọi lỗ hổng chưa biết trước. Cần đọc cùng giới hạn về dữ liệu tổng hợp và độ dao động của mô hình.

### Giá trị trình diễn

Có thể trình bày luồng từ điểm nhận dữ liệu, qua các chặng xử lý, đến thao tác nguy hiểm; sau đó cho thấy bằng chứng nào được LLM dùng và cách bộ kiểm tra độc lập xác minh tuyến. Ví dụ CVE MLflow minh họa cả giới hạn hiện tại: mô hình nhận ra bản dễ tổn thương khi có đủ đoạn mã liên quan, nhưng chưa đủ bằng chứng để xác nhận bản đã vá là an toàn.
