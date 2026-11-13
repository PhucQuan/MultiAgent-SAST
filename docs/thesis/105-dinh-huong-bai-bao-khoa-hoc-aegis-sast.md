# Đề xuất bài báo khoa học cho Aegis-SAST

Ngày rà soát: 13/11/2026. Tài liệu này là đề cương nghiên cứu dựa trên mã nguồn và kết quả đã lưu, chưa phải bài báo đã có kết luận khoa học.

## 1. Đề tài nên tập trung vào vấn đề gì?

**Đề xuất:** nghiên cứu khả năng giảm cảnh báo sai của SAST bằng cơ chế kiểm duyệt AI dựa trên bằng chứng luồng dữ liệu, đồng thời đo số lỗi thật bị ẩn nhầm và chi phí vận hành.

Tên tạm: **Aegis-SAST: Kiểm duyệt cảnh báo bảo mật dựa trên bằng chứng luồng dữ liệu và phản biện đa vai trò**. Nếu đưa thêm tranh biện nhiều vòng, bộ nhớ hoặc kiểm chứng ràng buộc thì phải triển khai và đo riêng; tên bài có thể đổi sau khi có kết quả.

**Vấn đề:** công cụ quét tĩnh thường trả nhiều cảnh báo cần kiểm tra thủ công. AI có thể đọc ngữ cảnh, nhưng nếu không thấy đủ nguồn dữ liệu, điểm nguy hiểm và cách kiểm tra đầu vào thì cũng có thể xóa nhầm lỗi thật. Bài báo đặt câu hỏi: *cung cấp bằng chứng luồng dữ liệu và ràng buộc quyết định ẩn cảnh báo có cải thiện việc kiểm duyệt so với các cách đơn giản hơn không?*

Đây là giả thuyết cần kiểm chứng. Ý tưởng kết hợp phân tích tĩnh, AI và nhiều vai trò không tự nó là mới: [VulTrial](https://arxiv.org/abs/2505.10961) đã nghiên cứu nhiều vai trò cho phát hiện lỗ hổng; [Argus](https://arxiv.org/abs/2604.06633) nghiên cứu phối hợp nhiều tác tử với phân tích tĩnh; [SWE-Debate](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/282/SWE-Debate-Competitive-Multi-Agent-Debate-for-Software-Issue-Resolution) nghiên cứu tranh biện cho xử lý vấn đề phần mềm. Phải đọc toàn văn và đối chiếu kỹ trước khi khẳng định tính mới hoặc lợi thế so với từng công trình.

## 2. Hiện tại dự án có gì?

| Thành phần | Hiện có trong dự án | Ý nghĩa với bài báo và giới hạn |
|---|---|---|
| Lõi quét | Plugin Python, Java, JavaScript, PHP; luật và Tree-sitter | Có hệ thống để tạo cảnh báo. Chiều sâu khác nhau theo ngôn ngữ. |
| Luồng dữ liệu Python | Đồ thị luồng, theo dõi nguồn–đích và một phần liên hàm, liên tệp | Có thể tạo ngữ cảnh cho cảnh báo. Chưa chứng minh bao phủ mọi kiểu import, gọi hàm động hoặc ngôn ngữ khác. |
| Semgrep | Bộ nối luật/cảnh báo vào Aegis; trong một đường chạy lõi, Semgrep được dùng trước cầu nối luồng dữ liệu | Cần phân biệt Semgrep độc lập với Aegis dùng Semgrep bên trong; hai kết quả không mặc nhiên độc lập. |
| AI và vai trò phản biện | Có workflow auditor, skeptic, judge; đường AI triage và các kiểm tra điều kiện/chính sách | Một số đường là các bước tất định hoặc mô phỏng nhiều vai trò trong một lời gọi; không gộp tất cả thành tranh luận tự chủ nhiều vòng. |
| Điều phối công cụ | Có bộ nối Aegis, Semgrep, AgentGG, Shannon và gộp cảnh báo | Sự tồn tại của bộ nối chưa chứng minh các công cụ đã chạy thành công trên cùng bộ dữ liệu. Shannon có kiểm thử động, không phải điều kiện bắt buộc để đánh giá SAST. |
| Sản phẩm | CLI, API, giao diện xem cảnh báo, JSON/Markdown/SARIF | Hữu ích để demo và kiểm duyệt bằng tay; không thay thế đóng góp nghiên cứu. |
| Đánh giá | Có chương trình chấm OWASP, baseline và các báo cáo đã lưu | Cần kiểm tra lại phạm vi, phiên bản và cách tính trước khi trích dẫn; hiện `reports/` bị Git bỏ qua. |

Bốn tác tử SAST bổ sung cho AgentGG, chương trình Gitleaks và thay đổi chọn tác tử hiện còn ở **workspace cục bộ, chưa commit lên `main`** tại thời điểm rà soát. Gitleaks chỉ quét lịch sử Git qua chương trình riêng; chưa tự đi vào luồng gộp hay giao diện. Không coi các thành phần chưa được phát hành là đã sẵn có cho mọi thành viên.

Đã chạy lại 38 kiểm thử liên quan tới workflow, pipeline, tác tử AgentGG và Gitleaks: **38 đạt**. Các kiểm thử này chứng minh những trường hợp kiểm thử đã chạy, không chứng minh chất lượng phát hiện trên dự án thực hoặc tính mới của bài báo.

## 3. Số liệu hiện có và giới hạn

Một kết quả đã lưu ở `reports/benchmark/owasp/triaged_score_10fam_full/owasp_score_summary.md` dùng báo cáo quét 1.230 tệp, 1.230 nhãn được nạp, trong đó **677 ca được chấm** thuộc 10 họ lỗ hổng. Hai dòng sau là chế độ trong cùng báo cáo kết quả đã lưu:

| Chế độ | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Giữ tất cả cảnh báo | 130 | 640 | 110 | 0,1688 | 0,5417 | 0,2574 |
| `visible` sau triage | 129 | 192 | 111 | 0,4019 | 0,5375 | 0,4599 |
| `high-confidence` sau triage | 128 | 172 | 112 | 0,4267 | 0,5333 | 0,4741 |

Ví dụ, ở chế độ `visible`, FP được ghi nhận giảm 70% so với `all`, nhưng FN tăng từ 110 lên 111. Báo cáo tiến độ mô tả lần triage này là **một prompt mô phỏng tranh luận**, có 22 kết quả fallback; không được mô tả con số đó là thành quả đã chứng minh của nhiều agent độc lập hoặc của chính sách mới nhất. Kết quả là tín hiệu ban đầu, phải tái chạy và đối chiếu log, model, prompt, commit và điều kiện thực thi trước khi dùng làm kết luận.

**Cách chấm:** chương trình chấm theo ca và họ lỗ hổng, rồi cộng theo họ. Một cảnh báo sai họ có thể được tính vào FP; vì vậy không tự diễn giải các số tổng thành ma trận nhầm lẫn nhị phân duy nhất của 677 ca. Cần công bố quy tắc ghép ca/họ, danh sách ngoài phạm vi, kết quả từng họ và số lượng ca được chấm. Không lấy tổng 1.230 tệp để nói rằng 1.230 ca đều được đánh giá.

Tài liệu tổng hợp cũ còn ghi số 111/224/129 và giảm FP 65% là `visible`; trong tệp gốc của lần chạy tương ứng, đó là **`high-confidence`**, còn `visible` giảm FP 8,75%. Không trộn hai lần chạy hoặc hai chế độ.

## 4. Câu hỏi nghiên cứu và thí nghiệm

### RQ1: Bằng chứng luồng dữ liệu có giúp kiểm duyệt tốt hơn không?

Cố định cùng danh sách cảnh báo đầu vào, cùng mô hình và ngân sách. So sánh AI chỉ nhận đoạn mã quanh sink với AI nhận thêm source, sink, đường đi và phạm vi phân tích. Đo precision, recall, F1, TP/FP/FN sau lọc; đặc biệt đếm ca TP bị ẩn nhầm. Nếu không có đường đi, ghi nhận thiếu bằng chứng thay vì bịa dữ liệu.

### RQ2: Phản biện và chính sách kiểm chứng có giúp giảm ẩn nhầm lỗi thật không?

So sánh một lời gọi AI đơn, một lời gọi mô phỏng auditor–skeptic–judge, và workflow nhiều bước khi đã triển khai. Với từng cách, so sánh tắt/bật chính sách kiểm chứng trước khi ẩn. Báo số quyết định cần người xem lại, số lần AI lỗi và số TP bị ẩn sai. Không gọi workflow hai vòng là đã có trước khi hoàn thành.

### RQ3: Đổi độ chính xác lấy chi phí bao nhiêu?

Ghi thời gian quét và triage riêng, số lần gọi mô hình, token, chi phí nếu có, thời gian chờ, lỗi/quota và số ca fallback. Chạy lặp khi mô hình không tất định. Nếu thử bộ nhớ hoặc chọn lọc ca để giảm chi phí, bật/tắt riêng từng thành phần và kiểm tra ảnh hưởng lên FN.

### RQ4: Phân tích liên tệp giúp được những trường hợp nào?

Trên bộ ca có nhãn và kiểm soát, so sánh cùng detector khi chỉ phân tích trong tệp với khi bật liên tệp. Phân loại theo nguồn/đích cùng tệp hoặc khác tệp, theo các dạng import và lời gọi. Báo riêng các ca không xây được đồ thị. Bộ ablation hiện có chỉ 6 ca, phù hợp kiểm tra ban đầu, chưa đủ đại diện cho kết luận rộng.

## 5. Ma trận đối chứng đề xuất

| Mã | Cấu hình | Dùng để trả lời |
|---|---|---|
| B0 | Semgrep độc lập, cấu hình và luật được khóa | Baseline phát hiện. |
| B1 | Cùng detector của Aegis, giữ mọi cảnh báo | Mốc trước triage. |
| B2 | B1 và triage tất định | Giá trị của triage không AI. |
| B3 | B1 và AI một lời gọi với đoạn mã cục bộ | Baseline AI; cùng mô hình và ngân sách. |
| B4 | B3 và bằng chứng luồng source–sink | Giá trị bổ sung của bằng chứng. |
| B5 | B4 và phản biện/chính sách ẩn có bằng chứng | Tác động của workflow và chính sách. Chỉ báo khi chạy được thực tế. |
| B6 | B5 và bộ nhớ hoặc hai vòng | Thử nghiệm mở rộng sau khi có triển khai; bật/tắt riêng, không gộp nhiều cải tiến rồi gán nguyên nhân. |

Với B1–B6 phải dùng cùng **một báo cáo detector đầu vào**, giữ toàn bộ cảnh báo và cùng nhãn để đánh giá tác dụng của triage. B0 là so sánh công cụ phát hiện riêng: phải công bố phiên bản, bộ luật, thời gian chạy, phạm vi họ và cách ghép tương đương. Nếu Aegis dùng Semgrep bên trong thì cần mô tả rõ; không xem hai detector là độc lập. Kết quả không nên viết là “Aegis đánh bại Semgrep” nếu chưa bảo đảm so sánh công bằng.

## 6. Dữ liệu và tính tái lập

1. **Benchmark có nhãn:** cố định bộ OWASP Python, phiên bản, tập ca/họ, bản chấm và lệnh. Dùng các lớp đang được ánh xạ rõ; ghi cả phần bị loại. OWASP là ca tổng hợp, không đại diện hoàn toàn mã thực.
2. **Ca kiểm soát:** xây thêm các cặp an toàn/không an toàn về source–sink, sanitizer và luồng liên tệp; giữ riêng tập dùng chỉnh luật và tập đánh giá, không tạo ca theo đúng heuristic rồi coi là bằng chứng tổng quát.
3. **Mã thực:** chọn các lỗi đã xác nhận có vị trí và bản vá; có cả trường hợp không lỗi được người đánh giá xem xét. Tách theo repository hoặc thời gian để hạn chế trùng mã giữa phát triển và kiểm tra; mô tả rõ nhãn chưa chắc chắn.
4. **Cố định phép đo:** lưu commit, checksum dữ liệu, luật, lệnh, cấu hình, phiên bản môi trường, mô hình và prompt, đầu ra thô/triage, mã chấm, thời gian và log fallback. Không công bố khóa, token hoặc mã riêng tư.
5. **Phân tích sai số:** liệt kê TP bị ẩn, FN và mẫu FP theo từng họ; kiểm tra thủ công dựa trên bằng chứng. Tính khoảng tin cậy hoặc kiểm định ghép cặp khi đủ dữ liệu, nêu đơn vị lấy mẫu và trường hợp phụ thuộc cùng repository.

Tại thời điểm rà soát, báo cáo benchmark nằm trong `reports/` vốn bị Git bỏ qua, và bộ OWASP được tham chiếu qua đường dẫn ngoài kho. Trước khi cộng tác hoặc nộp bài cần chuẩn bị gói dữ liệu và kết quả được phép chia sẻ, không giả định người khác clone repo sẽ tự có toàn bộ thực nghiệm.

## 7. Kiến trúc nghiên cứu đề xuất

```mermaid
flowchart LR
    A[Mã nguồn] --> B[Detector và luật]
    B --> C[Cảnh báo gốc cố định]
    A --> D[AST và luồng dữ liệu]
    C --> E[Đóng gói vị trí và bằng chứng]
    D --> E
    E --> F[AI đánh giá và phản biện]
    F --> G[Chính sách kiểm chứng]
    G --> H[Giữ cảnh báo / cần xem / ẩn]
    H --> I[Đối chiếu nhãn và đo chi phí]
```

**Hiện có:** detector, các thành phần phân tích và workflow AI ở các đường chạy khác nhau. **Cần hoàn thiện:** thống nhất đường chạy thực nghiệm, bằng chứng có phiên bản, lưu vết quyết định và các ca lỗi. **Đóng góp đề xuất:** cơ chế kiểm duyệt dựa trên bằng chứng và đánh giá tác động của từng thành phần; tính mới cần xác minh với công trình liên quan. **Demo:** chọn một cảnh báo, xem luồng source–sink, lập luận hai phía và quyết định cuối cùng.

## 8. Phân công và tiêu chí hoàn thành

| Nhóm việc | Đầu ra có thể kiểm tra |
|---|---|
| Lõi phân tích | Bộ ca source–sink liên tệp, kết quả trước/sau, mô tả ca graph thất bại. |
| AI và bằng chứng | Định dạng bằng chứng, ba cấu hình AI/đối chứng, log từng quyết định và fallback. |
| Đánh giá | Bộ dữ liệu khóa phiên bản, chương trình chấm, bảng từng họ, kiểm tra TP bị ẩn và chi phí. |
| Sản phẩm/demo | Dashboard hiển thị nguồn, vị trí, bằng chứng, trạng thái công cụ và quyết định người duyệt. |
| Viết bài | Đối chiếu toàn văn công trình liên quan, trình bày phương pháp, đe dọa tính hợp lệ và cách tái lập. |

**Mức tối thiểu để bắt đầu viết bản nháp:** có một câu hỏi chính, ít nhất một baseline, dữ liệu và phép chấm cố định, bảng số đo cùng phạm vi, ví dụ lỗi và giới hạn. **Trước khi gửi:** tái hiện kết quả trên môi trường khác, rà TP bị ẩn, đối chiếu nguồn dữ liệu và công trình liên quan. Không đảm bảo khả năng được nhận bởi bất kỳ hội nghị nào.

## 9. Cấu trúc bài báo

1. Mở đầu: nêu khó khăn về cảnh báo sai và rủi ro ẩn nhầm.
2. Nền tảng và công trình liên quan: SAST, triage AI, evidence và các hệ đa tác tử.
3. Phương pháp: dữ liệu cảnh báo, evidence, vai trò và chính sách quyết định.
4. Thiết kế thực nghiệm: RQ, tập dữ liệu, baseline, cấu hình, cách chấm và chi phí.
5. Kết quả: bảng tổng, từng họ, ablation, lỗi cụ thể và độ biến thiên.
6. Thảo luận: giới hạn tập tổng hợp, thiếu evidence, phụ thuộc mô hình, tính tổng quát và an toàn ẩn cảnh báo.
7. Kết luận: trả lời đúng các câu hỏi đã đo, không khẳng định vượt phạm vi thí nghiệm.
