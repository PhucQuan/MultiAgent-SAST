# 136. Khảo sát bài báo 2025–2026 và đề xuất ý tưởng nghiên cứu

Mục đích: tìm xem hướng SAST kết hợp LLM đã có những gì, còn trống chỗ nào, để chọn đóng góp thật sự mới thay vì làm lại cái đã có. Khảo sát ngày 28/11/2026. Mức xác minh của từng bài ghi ở mục 6.

## 1. Những gì đã có (nên không coi là mới)

| Nhóm | Công trình | Làm gì | Rút ra cho Aegis |
|---|---|---|---|
| Lọc cảnh báo SAST bằng LLM | Sifting the Noise (arXiv 2601.22952), SastBench (2601.02941), QASecClaw (2605.01885), Klieber và cộng sự (2607.09979), LLM4PFA (2506.10322) | Dùng agent hoặc nhiều lần chạy để loại cảnh báo sai. SastBench ghép CVE thật làm cảnh báo đúng với cảnh báo SAST đã lọc làm cảnh báo sai gần đúng. Klieber dùng kiểm tra nhất quán qua nhiều lần chạy | Lọc bằng LLM là hướng đông người làm. Chính sách "trích dẫn bằng chứng" của Aegis không đủ để coi là đóng góp chính |
| Đặc tả taint do LLM sinh | IRIS (ICLR 2025), SemTaint (2601.10865), MoCQ (2504.16057), Soundness Checking of Taint Flow Models (2609.28750) | LLM suy ra nguồn, điểm nguy hiểm, mô hình lan truyền cho CodeQL. SemTaint phát hiện 106 trong 162 lỗ hổng mà CodeQL không thấy (npm) | Kỹ năng theo dự án của Aegis cùng họ với hướng này |
| Xác minh bằng khai thác | PoC-Adapt (2604.06618), PoC-Gym (2602.04165), SEC-bench Pro (2605.26548), Ulysses (2610.31831), DeepAudit, Shannon | Sinh PoC, chạy trong sandbox. Điểm chung: chạy được chưa đủ, cần oracle ngữ nghĩa hoặc chạy trên bản lỗi và bản vá để biết PoC đúng lỗ hổng | Muốn xác minh bằng thực thi phải có oracle, không chỉ "chạy không lỗi" |
| Lịch sử bản vá thành bộ phát hiện | BUGSTONE-E2E (2609.05335) | Khai thác luật từ commit sửa lỗi của 19.325 CVE, quét theo dạng phễu, kiểm chứng bằng chạy và kiểm thử chênh lệch hai phía | Gần với ý "học từ CVE đã vá"; không nên cạnh tranh trực tiếp |
| Độ bền và rò rỉ | Cao và cộng sự (2611.17123), JavaVulBench (2607.02825), PrimeVul | Viết lại mã giữ nguyên lỗ hổng làm CodeQL im lặng 26,2% cảnh báo (JavaScript). JavaVulBench tách CVE công bố trước và sau ngày cắt dữ liệu huấn luyện. PrimeVul cho thấy điểm trên benchmark cũ sụp khi dữ liệu sạch hơn | Cách kiểm tra độ bền và rò rỉ đã có phương pháp; áp vào pipeline SAST kết hợp LLM thì chưa thấy |

## 2. Khoảng trống tìm được (theo những gì mình tìm thấy, chưa phải khảo sát toàn diện)

- **G1. Chưa thấy bài phân rã lỗi thật bị mất ở khâu nào dưới ngân sách triage cố định.** Các bài lọc cảnh báo hoặc đo triage trên cảnh báo đã có sẵn (SastBench), hoặc đo F1 đầu cuối. Cả hai đều giả định cảnh báo đã tồn tại và đã tới tay mô hình. Kết quả của nhóm trên 16 CVE Python cho thấy điều ngược lại: 7 CVE mất vì không có cảnh báo, 7 mất vì nằm ngoài ngân sách triage 80, và 0 do triage loại nhầm. Nếu đúng ở quy mô lớn thì đây là kết quả đáng báo cáo.
- **G2. Phép đo độ bền kiểu "giữ lỗ hổng, phá cảnh báo" mới làm cho CodeQL và JavaScript.** Chưa thấy áp cho pipeline SAST cộng LLM, và chưa thấy kết hợp với nỗi lo benchmark sinh tự động trong OWASP.
- **G3. Phép chấm CVE thường dựa vào nhãn CWE của advisory.** Nhóm đã gặp ví dụ nhãn sai (CVE-2019-7537 ghi chèn lệnh, lỗi thật là nạp YAML không an toàn) làm hệ thống bị tính trượt oan. Chấm theo vị trí bản vá cộng nhãn độc lập là cách sạch hơn.

## 3. Ý tưởng đề xuất

**Tên tạm: Aegis-LD (loss decomposition).** Một khung phân tích và cải thiện SAST kết hợp LLM theo từng khâu mất lỗi, với kiểm soát rò rỉ và độ bền. Gồm ba đóng góp, từ chắc đến rủi ro:

**C1. Phương pháp phân rã mất lỗi (đóng góp chính, chắc nhất).**
Với mỗi cặp bản lỗi và bản vá, phân loại lỗi thật vào bốn nhóm: không có ứng viên (phát hiện), có ứng viên nhưng ngoài ngân sách (xếp hạng), có ứng viên đã xem xét nhưng bị loại (triage), phát hiện được. Chấm theo vị trí bản vá và ghi riêng "đúng vị trí" với "đúng họ CWE". Báo cáo cho OWASP, CVE Python và CVE Java, kèm Semgrep làm đối chứng. Kết quả sơ bộ đã có (tài liệu 135).

**C2. Cải thiện hai khâu mất nhiều nhất (đóng góp kỹ thuật).**
- Khâu xếp hạng: bộ xếp hạng ưu tiên cảnh báo dưới ngân sách K bằng đặc trưng rẻ (điểm tuyến, số bước gọi, loại điểm nguy hiểm, mức nhạy của tệp). Đo recall@K trên repo chưa thấy (chia theo repo, không chia theo CVE).
- Khâu phát hiện: mở rộng danh mục điểm nguy hiểm từ cặp lỗi và bản vá của nhóm huấn luyện, đánh giá trên nhóm CVE khác. Chỉ khoảng 1/7 CVE bị mất ở phát hiện là do thiếu API (Prisma `query_raw`), còn lại do nhãn, dữ liệu hoặc lỗi mức logic, nên mục tiêu thực tế khiêm tốn.

**C3. Kiểm tra độ bền và rò rỉ cho pipeline SAST cộng LLM (đóng góp đo lường).**
- Biến đổi giữ nghĩa trên ca OWASP (đổi tên biến, bọc hàm trung gian, chèn mã chết, đảo thứ tự lệnh độc lập) rồi chấm lại; F1 tụt bao nhiêu cho biết phần điểm đến từ khớp mẫu.
- Phép thử tên tệp (mục 4) và tách CVE công bố trước và sau ngày cắt dữ liệu của mô hình.
- Nói riêng từng thành phần: luật quyết 100% so với phần LLM quyết.

**C4. (Tùy chọn, cần Docker) Xác minh khai thác có oracle chênh lệch.** PoC phải khai thác được bản lỗi và thất bại trên bản vá. Chỉ làm cho 4 họ lỗi dễ xác minh nếu còn thời gian. Đây là hướng của PoC-Adapt và SEC-bench Pro nên không tính là mới; giá trị là làm oracle cho C1.

## 4. Phép thử tên tệp: kết quả không kết luận được
Đã chạy ngày 28/11/2026: hỏi mô hình chỉ bằng tên tệp của ca OWASP Python (không có mã), có và không kèm nhóm lỗi, mẫu 100 ca mỗi tập.

| Tập | Điều kiện | Số ca mô hình trả lời được | Độ chính xác | Tỷ lệ nền (đoán số đông) |
|---|---|---|---|---|
| dev | chỉ tên tệp | 13/100 | 0,462 | 0,60 |
| dev | tên tệp và nhóm lỗi | 10/100 | 0,500 | 0,60 |
| test | chỉ tên tệp | 6/100 | 0,333 | 0,68 |
| test | tên tệp và nhóm lỗi | 10/100 | 0,200 | 0,68 |

**Không rút ra được kết luận.** Mô hình chỉ đưa ra câu trả lời hợp lệ cho 6 đến 13 trong 100 ca (phần còn lại trả về rỗng hoặc không đúng định dạng, kể cả sau 4 lần thử). Với 6 đến 13 ca, độ chính xác không có ý nghĩa thống kê. Cần chạy lại với lời nhắc ép phải đoán và giới hạn đầu ra phù hợp, hoặc dùng cách đo khác (xem biến đổi giữ nghĩa ở C3). Không dùng kết quả này làm bằng chứng cho hay chống việc mô hình nhớ nhãn.

## 5. Kế hoạch thí nghiệm và tiêu chí đạt
| Thí nghiệm | Đo | Ghi trước kết quả được xem là |
|---|---|---|
| E1. Phân rã mất lỗi trên 40 CVE Python (chấm theo vị trí vá) | tỷ lệ nhóm A, B, C, D | Nếu A và B cộng lại vẫn trên 70% thì kết luận "triage không phải nút thắt" đứng được |
| E2. Bộ xếp hạng | recall@20, @40, @80 trên repo held-out so với xếp hạng hiện tại và ngẫu nhiên | Đạt nếu recall@80 tăng ít nhất 10 điểm; nếu không thì ghi là kết quả âm |
| E3. Độ bền | F1 OWASP trước và sau biến đổi giữ nghĩa | Tụt trên 10 điểm nghĩa là điểm cũ chủ yếu do khớp mẫu. **Kết quả ngày 01/12 (100 ca dev): F1 bản gốc 0,935, L1 0,947, L2 0,947, không tụt.** Biến đổi mới ở mức bề mặt (chú thích, tên biến, tên nhóm lỗi, mã thừa) nên chưa loại trừ được việc hệ thống dựa vào kiểu mã đặc trưng của benchmark; cần biến đổi cấu trúc sâu hơn (script scripts/build_mutated_benchmark.py) |
| E4. Rò rỉ | độ chính xác phép thử tên tệp so với tỷ lệ nền (cần chạy lại, lần đầu không kết luận được); CVE trước và sau ngày cắt | Gần tỷ lệ nền nghĩa là không có ghi nhớ nhãn theo tên tệp |

## 6. Mức xác minh các tài liệu
Đã mở trang tóm tắt và đối chiếu tiêu đề, tác giả, ngày, nội dung chính: 2609.05335, 2611.17123, 2601.10865, 2607.09979, 2601.02941; và từ khảo sát trước IRIS (2405.17238), LLMDFA (2402.10754), LLift (2308.00245), PrimeVul (2403.18624), Multiagent Debate (2305.14325), Vul-RAG (2406.11147).
Chỉ thấy qua kết quả tìm kiếm, chưa mở bài, cần đối chiếu trước khi trích dẫn: 2601.22952, 2605.01885, 2506.10322, 2601.19239, 2604.06618, 2602.04165, 2605.26548, 2610.31831, 2504.16057, 2609.28750, 2607.02825.

## 7. Trung thực về tính mới
- Từng thành phần (lọc LLM, đặc tả taint, PoC, rút luật từ bản vá) đã có người làm. Đóng góp mới nằm ở cách đo (phân rã khâu mất lỗi dưới ngân sách, có kiểm soát rò rỉ và độ bền) và ở các kết luận thực nghiệm rút ra.
- Mức này phù hợp khóa luận và hội thảo, khó đủ cho hội nghị hàng đầu nếu không có tập CVE lớn hơn nhiều.
- Mọi kết luận phụ thuộc vào việc chạy hết CVE; mẫu 16 CVE hiện tại chỉ để định hướng.
