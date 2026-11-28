# 134. Phạm vi, mục tiêu và hướng phát triển

Tài liệu điều chỉnh phạm vi và mục tiêu cho khớp với sản phẩm thực tế, và trình bày hướng phát triển cho các phần chưa làm, dựa trên sản phẩm và công trình nghiên cứu hiện có. Số liệu thực nghiệm lấy từ tài liệu 129, 132, 133.

## 1. Mục tiêu

**Mục tiêu tổng quát.** Đề xuất và xây dựng kiến trúc multi-agent hybrid kết hợp phân tích tĩnh (AST, call graph, taint analysis) với mô hình ngôn ngữ lớn (LLM) nhằm giảm false positive trong kiểm thử bảo mật mã nguồn mà vẫn giữ recall cao, với mọi kết luận loại cảnh báo phải dựa trên bằng chứng có thật trong mã (evidence-grounded).

**Mục tiêu cụ thể và mức đạt được.**

| # | Mục tiêu cụ thể | Mức đạt được hiện tại |
|---|---|---|
| 1 | Nghiên cứu cơ sở lý thuyết: phân tích tĩnh, AST, data flow, taint analysis, LLM cho phát hiện lỗ hổng | Đã tổng hợp (tài liệu 99, BM01) |
| 2 | Đề xuất kiến trúc multi-agent hybrid | Đã xây dựng: đề cử tuyến, sinh đặc tả taint theo dự án, triage evidence-grounded, debate tùy chọn |
| 3 | Dùng thông tin AST và luồng dữ liệu làm đầu vào cho LLM, hạn chế nhận định thiếu căn cứ | Đã làm: gói bằng chứng (evidence pack) và chính sách fail-open |
| 4 | Cơ chế phối hợp và kiểm chứng giữa các agent | Đã làm ở mức triage và debate; kiểm chứng bằng thực thi (witness) mới ở mức thiết kế, xem mục 3 |
| 5 | Mô hình thử nghiệm trên một số ngôn ngữ | Python và Java |
| 6 | Đánh giá bằng Precision, Recall, F1, FP, FN, chi phí so với phương pháp đối chứng | OWASP Benchmark: Python F1 0,916, Java F1 0,840; so với Semgrep; thí điểm 16 CVE Python; chi phí mới đo thời gian |

## 2. Phạm vi

**Trong phạm vi.**
- Đối tượng: mã nguồn phía máy chủ, tập trung vào các điểm nhận dữ liệu đầu vào.
- Ngôn ngữ: **Python và Java**.
- Loại lỗi có đánh giá định lượng: SQL injection, command injection, code injection, path traversal, insecure deserialization, XSS, XXE, LDAP injection, XPath injection, open redirect, trust boundary, weak crypto, weak random, secure cookie.
- Phương pháp: AST, call graph, taint analysis, phân tích ngữ nghĩa có LLM, multi-agent triage.
- Đối chứng: Semgrep không lọc, Semgrep cộng LLM triage, taint không lọc.
- Dữ liệu: OWASP Benchmark (Python, Java) và tập thí điểm CVE thật.

**Ngoài phạm vi.** PHP và JavaScript (có trong bản đề cương đầu nhưng đã gỡ khỏi nhánh chính, xem mục 3); các loại lỗi chưa có đánh giá định lượng (SSRF, hardcoded secret, broken authentication, broken access control, CORS, CSRF, race condition, prompt injection); kiểm thử xâm nhập trên hệ thống đang vận hành; DAST và IAST ở quy mô hoàn chỉnh; huấn luyện LLM từ đầu; thay thế chuyên gia bảo mật.

## 3. Hướng phát triển

Mỗi hướng gồm hiện trạng, khoảng trống, và công trình hoặc sản phẩm tham khảo để triển khai.

### 3.1. Cải thiện Java: taint analysis liên thủ tục
- **Hiện trạng và khoảng trống.** Java chỉ theo dõi dữ liệu trong một phương thức; FPR của SQL, path, LDAP, XSS từ 56% đến 75% (Score OWASP Java +60,2%).
- **Tham khảo.** CodeQL (GitHub) phân tích taint liên thủ tục bằng cơ sở dữ liệu mã; Joern dùng code property graph (kết hợp AST, control flow, data flow). IRIS (Li, Dutta, Naik) dùng LLM suy ra đặc tả source/sink cho CodeQL trên CWE-Bench-Java, cho thấy có thể kết hợp đặc tả do LLM sinh với bộ phân tích liên thủ tục.
- **Hướng làm.** Xây call graph Java từ tree-sitter, mở rộng route sang gọi phương thức liên lớp, rồi tiếp tục dùng đặc tả theo dự án đã có. Mục tiêu: FPR các loại cần luồng dữ liệu giảm xuống dưới 40%.

### 3.2. Đặc tả taint tự tiến hóa, kiểm chứng bằng thực thi
- **Khoảng trống.** Đặc tả hiện kiểm chứng tĩnh trong mã, chưa kiểm chứng động.
- **Tham khảo.** IRIS (đặc tả do LLM sinh); LLMDFA (Wang và cộng sự, NeurIPS 2024) tách phân tích luồng dữ liệu thành các bước con và dùng công cụ ngoài để kiểm chứng nhằm hạn chế hallucination.
- **Hướng làm.** Vòng Propose, Verify, Refine, Evolve: LLM đề xuất đặc tả, chạy payload trong sandbox để xác nhận, đặc tả sai được tinh chỉnh. Kế hoạch chi tiết ở tài liệu 130.

### 3.3. Agent kiểm toán mã tự chủ
- **Khoảng trống.** Hệ thống hiện chủ yếu lọc cảnh báo của bộ dò, chưa tự tìm lỗ hổng mới.
- **Tham khảo.** Google Big Sleep (Project Zero và DeepMind) dùng agent LLM tìm lỗ hổng trong mã thật; DARPA AI Cyber Challenge (AIxCC) là cuộc thi hệ thống tự động tìm và vá lỗ hổng; ReAct (Yao và cộng sự) là khung agent suy luận xen kẽ hành động cho điều tra nhiều bước.
- **Hướng làm.** Agent gồm bốn pha: recon, hypothesis, investigation, witness. Kế hoạch chi tiết ở tài liệu 131.

### 3.4. Xếp hạng cảnh báo và ngân sách triage
- **Khoảng trống.** Trên CVE thật, mỗi dự án có trung vị 273 cảnh báo nhưng ngân sách triage chỉ 80; 9/16 CVE chỉ được "giữ" mà chưa được xem xét. Đây là nút thắt chính của kết quả thực tế (2/16).
- **Tham khảo.** Semgrep Assistant và GitHub Copilot Autofix (CodeQL kết hợp LLM) là các sản phẩm đã đưa triage và sửa lỗi bằng LLM vào quy trình thực tế.
- **Hướng làm.** Học bộ xếp hạng ưu tiên theo điểm tuyến, độ dài tuyến, độ nhạy của sink, và lịch sử xác nhận; triage theo lô cho cảnh báo cùng hàm; đo trên tập CVE lớn hơn.

### 3.5. Tăng độ tin cậy bằng multi-agent debate có kiểm soát
- **Hiện trạng.** Debate prosecutor, defender, judge đã có, tùy chọn.
- **Tham khảo.** Du và cộng sự (Multiagent Debate) cho thấy tranh luận nhiều vòng cải thiện độ chính xác và giảm hallucination; Vul-RAG (Du và cộng sự) bổ sung tri thức mức nguyên nhân gốc bằng retrieval-augmented generation để lập luận tốt hơn.
- **Hướng làm.** Đo chi phí và lợi ích debate trên ca có độ tin cậy thấp; thêm kho tri thức nguyên nhân gốc từ CVE đã sửa; yêu cầu mọi lập luận trích dẫn bằng chứng trong mã.

### 3.6. Đánh giá chặt chẽ hơn, tránh benchmark quá khớp
- **Khoảng trống.** OWASP Benchmark là mã sinh tự động; điểm cao không suy ra cho dự án thật.
- **Tham khảo.** PrimeVul (Ding và cộng sự, ICSE 2025) cho thấy một mô hình đạt F1 68,26% trên BigVul chỉ còn 3,09% trên bộ dữ liệu được lọc trùng và gán nhãn kỹ hơn; CWE-Bench-Java của IRIS cung cấp CVE Java có commit lỗi và commit vá.
- **Hướng làm.** Chạy hết 60 CVE (Python 40, Java 20); đo riêng nhóm CVE công bố sau thời điểm cắt dữ liệu huấn luyện của mô hình; hai thành viên xác nhận thủ công độc lập; mở rộng sang dự án có nhãn do con người đánh giá.

### 3.7. Mở rộng ngôn ngữ và loại lỗi
- **Khoảng trống.** PHP, JavaScript, và các loại lỗi như SSRF, broken access control, CSRF chưa đánh giá.
- **Tham khảo.** Semgrep có luật cho nhiều ngôn ngữ và tree-sitter có ngữ pháp cho PHP và JavaScript; SARIF (OASIS 2.1.0) là định dạng chuẩn để tích hợp công cụ.
- **Hướng làm.** Thêm bộ trích xuất route cho JavaScript trước (giá trị thực tế cao), dùng playbook đã có cho loại lỗi logic; chỉ cam kết số liệu sau khi có tập đánh giá.

### 3.8. Tích hợp quy trình phát triển
- **Hiện trạng.** Đã có đầu ra SARIF, bảng điều khiển web, và pipeline CI (kiểm thử, độ phủ, quét secret, tự quét).
- **Tham khảo.** CodeQL và Semgrep đều tích hợp pull request qua GitHub Actions; GitHub Code Scanning đọc SARIF.
- **Hướng làm.** Action quét chỉ phần thay đổi trong pull request, đăng bình luận cảnh báo đã triage, đề xuất bản vá có kiểm tra lại bằng bộ test của dự án.

## 4. Tài liệu tham khảo

Mã arXiv và thông tin tác giả dưới đây đã được đối chiếu với trang gốc.

1. Z. Li, S. Dutta, M. Naik. *IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities.* arXiv:2405.17238 (ICLR 2025). [ngoại ngữ]
2. C. Wang, W. Zhang, Z. Su, X. Xu, X. Xie, X. Zhang. *LLMDFA: Analyzing Dataflow in Code with Large Language Models.* NeurIPS 2024, arXiv:2402.10754. [ngoại ngữ]
3. H. Li, Y. Hao, Y. Zhai, Z. Qian. *The Hitchhiker's Guide to Program Analysis: A Journey with Large Language Models.* arXiv:2308.00245. [ngoại ngữ]
4. Y. Ding, Y. Fu, O. Ibrahim, C. Sitawarin, X. Chen, B. Alomair, D. Wagner, B. Ray, Y. Chen. *Vulnerability Detection with Code Language Models: How Far Are We?* ICSE 2025, arXiv:2403.18624. [ngoại ngữ]
5. Y. Du, S. Li, A. Torralba, J. B. Tenenbaum, I. Mordatch. *Improving Factuality and Reasoning in Language Models through Multiagent Debate.* arXiv:2305.14325. [ngoại ngữ]
6. X. Du, G. Zheng, K. Wang, và cộng sự. *Vul-RAG: Enhancing LLM-based Vulnerability Detection via Knowledge-level RAG.* arXiv:2406.11147. [ngoại ngữ]
7. S. Yao và cộng sự. *ReAct: Synergizing Reasoning and Acting in Language Models.* arXiv:2210.03629 (ICLR 2023). [ngoại ngữ; chưa đối chiếu lại trang gốc]
8. OWASP Foundation. *OWASP Benchmark Project.* [ngoại ngữ]
9. OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0.* [ngoại ngữ]
10. Sản phẩm và tài liệu công khai của nhà phát triển, cần đối chiếu và ghi ngày truy cập trước khi nộp luận văn: CodeQL và GitHub Copilot Autofix (GitHub), Semgrep và Semgrep Assistant, Joern, Google Big Sleep (Project Zero và DeepMind), DARPA AI Cyber Challenge. [ngoại ngữ]
