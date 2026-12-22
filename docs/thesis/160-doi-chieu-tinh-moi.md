# Đối chiếu tính mới của Aegis-SAST với các công trình đã công bố

Ngày tra cứu: 21/12/2026. Mục đích: xác định phần nào của Aegis đã có người làm, phần nào còn bỏ ngỏ, để chọn đóng góp nghiên cứu cho khóa luận một cách trung thực.

## 1. Kết luận ngắn

Gần như mọi thành phần riêng lẻ của Aegis đã xuất hiện trong các công trình năm 2025–2026. Nếu trình bày Aegis như "một pipeline LLM giảm false positive" thì không có gì mới. Một khoảng trống còn mở và khớp với những gì Aegis đã có: **kiểm chứng bằng thực thi các verdict false positive dựa vào sanitizer**, tức là khi model bác bỏ cảnh báo vì "đã có hàm làm sạch", hệ thống chạy thử hàm đó với payload tấn công trước khi chấp nhận verdict.

## 2. Bảng đối chiếu từng thành phần

| Thành phần trong Aegis | Đã có ở đâu | Đánh giá |
|---|---|---|
| LLM phân loại cảnh báo SAST kèm evidence (đường taint, ngữ cảnh, kiến thức theo CWE) | ZeroFalse (arXiv 2510.02534), IRIS (ICLR 2025), "Sifting the Noise" (ISSTA 2026) | Không mới |
| Verdict FP phải trích dẫn dòng code và được kiểm tra lại; thiếu bằng chứng thì abstain | Nhiều công cụ mã nguồn mở (llm-sast-triage, sast-triage), VulnSAGE (arXiv 2610.23035), bài nói ZeroFalse tại OFFZONE | Không mới, đã thành thực hành phổ biến |
| Đưa thân hàm được gọi (callee) vào evidence để model không tin tên hàm | "What the Model Cannot See" (arXiv 2612.00086) đã đo: giữ lại 96–100% cảnh báo thật khi có retrieval | Không mới |
| Triage theo lô để phủ toàn bộ cảnh báo | QASecClaw (arXiv 2605.01885) xử lý theo lô, giữ nguyên lô khi JSON lỗi | Không mới |
| Agent đọc code để phản biện route | So sánh agent (Sifting the Noise), Memoir (arXiv 2608.09181) | Không mới |
| PoC chạy trong Docker để xác nhận lỗi thật | OpenAnt (arXiv 2606.19149), "Beyond Static Guarantees" (arXiv 2609.10762), SAST-Genius (arXiv 2509.15433), "Using LLMs to Adjudicate…" (arXiv 2607.09979) | Không mới |
| Tách Vulnerability / Hotspot | Security Hotspot của SonarQube | Không mới |
| Variant analysis từ bản vá CVE | Phân tích biến thể của CodeQL và nhiều công trình về patch-based variant | Không mới về ý tưởng; số liệu riêng trên 10 CVE vẫn có giá trị thực nghiệm |
| Kiểm tra tham số hằng trước khi gọi model | Lọc tất định trước LLM là kỹ thuật kỹ nghệ thông thường | Không mới |

## 3. Khoảng trống còn mở

Bài "What the Model Cannot See" (30/11/2026) cho thấy:

- đưa mã của sanitizer cho model xem đã khắc phục được lỗi tin tên hàm;
- nhưng trên dự án thật, model vẫn bác bỏ CVE khi sanitizer **có làm việc nhưng không đủ** cho sink. Ví dụ là CVE path traversal, model bác bỏ dù đã thấy hàm `canonical()`.

Nhóm tác giả ghi rõ hướng tiếp theo: sanitizer phải được phân tích đối chiếu với sink bằng một bước kiểm chứng bên ngoài model, không dựa vào việc model tự sửa. Nghiên cứu đó chỉ làm trên Java, với bốn model không suy luận.

Bài "Using LLMs to Adjudicate Static-Analysis Alerts" (arXiv 2607.09979) dùng thực thi để xác nhận **true positive**. Còn với verdict **false positive**, model chỉ phải đưa ra phác thảo chứng minh (proof sketch), không có bước thực thi. Bài cũng ghi nhận công cụ kích hoạt động chỉ xác nhận được 60% true positive, nên không kích hoạt được thì không có nghĩa là an toàn.

Saner (IEEE S&P 2008) đã kết hợp phân tích tĩnh và động để kiểm tra sanitizer trong ứng dụng web PHP, nhưng chưa có LLM, và không dùng để kiểm tra verdict của model.

Do đó, điều chưa thấy công trình nào làm là: **lấy đúng sanitizer mà model trích dẫn để bác bỏ cảnh báo, chạy nó với payload tấn công theo CWE, rồi lật verdict nếu payload vẫn tới sink với ký tự nguy hiểm còn nguyên.**

## 4. Đề xuất đóng góp: "dismissal được kiểm chứng bằng thực thi"

Câu hỏi nghiên cứu: khi verdict false positive của LLM dựa vào một sanitizer, bước thực thi sanitizer với payload có giúp giữ lại cảnh báo thật không, và tốn thêm bao nhiêu chi phí?

Aegis đã có gần đủ thành phần:

- trích dẫn có kiểm tra, nên biết chính xác model dựa vào dòng nào để bác bỏ;
- harness PoC có canary payload theo CWE, audit hook và mock ghi lại lời gọi, chạy được trong Docker và ở chế độ nhẹ;
- các cặp bản lỗi / bản đã vá của CVE thật (doc 149, 158).

Phần cần làm thêm:

1. Khi verdict là FP và trích dẫn trỏ vào một hàm (sanitizer), gọi harness trên hàm bao chứa sink. Nếu kết quả là confirmed thì lật verdict thành TP và ghi lại lần chạy làm bằng chứng. Mọi kết quả khác giữ nguyên verdict, vì kết luận chỉ có một chiều.
2. Bộ dữ liệu:
   - OWASP Benchmark Python, có chèn sanitizer "làm việc nhưng không đủ" (ví dụ chặn `../` nhưng không chặn đường dẫn tuyệt đối, escape `'` nhưng truy vấn dùng ngoặc kép);
   - các cặp CVE bản lỗi / bản vá: bản vá phải không bị lật, bản lỗi phải bị lật.
3. Thước đo:
   - tỉ lệ cảnh báo thật được giữ lại (true-alert retention) trước và sau bước thực thi;
   - số FP đúng bị lật nhầm thành TP;
   - thời gian và token tăng thêm.
4. Đối chứng: cùng model, (a) không retrieval, (b) có retrieval như arXiv 2612.00086, (c) retrieval cộng thực thi.

Đóng góp có thể bảo vệ: mở rộng kết quả của arXiv 2612.00086 sang Python, và đóng đúng khoảng trống mà nhóm tác giả đó nêu ra bằng một bước kiểm chứng ngoài model, có đo đạc.

## 5. Giới hạn cần nói trước

- Harness gọi hàm trực tiếp, không đi qua HTTP. Vì vậy nó chứng minh payload đi qua được sanitizer tới sink, chứ không chứng minh kẻ tấn công chưa xác thực có thể kích hoạt.
- Khi thiếu thư viện của dự án, phần thư viện bên thứ ba bị thay bằng mock, nên một số ca sẽ kết thúc ở trạng thái inconclusive.
- Chỉ làm cho Python. Java cần một harness khác.

## Nguồn

- ZeroFalse: https://arxiv.org/abs/2510.02534
- IRIS: https://arxiv.org/abs/2405.17238
- Sifting the Noise: https://arxiv.org/html/2601.22952v2
- What the Model Cannot See: https://arxiv.org/abs/2612.00086
- Using LLMs to Adjudicate Static-Analysis Alerts: https://arxiv.org/pdf/2607.09979
- VulnSAGE: https://arxiv.org/html/2610.23035
- QASecClaw: https://arxiv.org/pdf/2605.01885
- Memoir: https://arxiv.org/html/2608.09181v1
- OpenAnt: https://arxiv.org/html/2606.19149
- Beyond Static Guarantees: https://arxiv.org/html/2609.10762
- SAST-Genius: https://arxiv.org/pdf/2509.15433
- LLM4PFA: arXiv 2506.10322
- Saner (IEEE S&P 2008): https://sites.cs.ucsb.edu/~chris/research/doc/oakland08_saner.pdf
- Project-scale study: https://arxiv.org/pdf/2601.19239

## 6. Cập nhật 21/12/2026

Đã cài đặt và chạy thực nghiệm đầu tiên trên 45 ca tổng hợp; kết quả và diễn giải ở tài liệu 161. Tóm tắt: kiểm chứng bằng thực thi không lật nhầm ca nào và sửa hết dismissal sai khi model không xem được mã sanitizer, nhưng khi model đã xem được mã thì trên bộ dữ liệu này không thêm được gì. Giả thuyết về sanitizer "làm việc thật nhưng không đủ" cần được kiểm định tiếp trên sanitizer trích từ CVE thật. Lượt thử trên ba CVE thật đã kiểm định được điều này: với glances (GHSA-73wf-9vmv-5pv9), model bác bỏ sai CVE ngay cả khi retrieval đã đưa nguyên văn mã sanitizer vào prompt, và chỉ bước kiểm chứng bằng thực thi mới lật lại được. Hiện tượng này không xuất hiện trên bộ dữ liệu tổng hợp, chỉ xuất hiện trên mã thật (tài liệu 161, mục 6).
