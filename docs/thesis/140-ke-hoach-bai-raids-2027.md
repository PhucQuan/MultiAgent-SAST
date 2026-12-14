# Hồ sơ bài EAI RAIDS 2027 cho Aegis-SAST

Ngày rà soát: 13/12/2026. Hội nghị trong liên kết người dùng gửi là **EAI RAIDS (Responsible Artificial Intelligence and Data Science)**, không phải hội nghị bảo mật RAID. Hạn nộp bài 01/01/2027; bài ngắn 6–11 trang, bài đầy đủ 12–22 trang, định dạng Springer LNICST, PDF ẩn danh và viết bằng tiếng Anh. Nguồn: https://raids.eai-conferences.org/2027/call-for-papers/.

## Quyết định về bài nộp

**Ưu tiên bài ngắn.** Chủ đề: *Evidence-Grounded Static Analysis and LLM Triage for Real-World Vulnerability Discovery*. Ba câu hỏi chính: (1) số cảnh báo sai giảm bao nhiêu; (2) số lỗ hổng thật tìm được và bị bỏ sót ở từng khâu là bao nhiêu; (3) trên CVE thật, bằng chứng từ cặp mã trước/sau vá có xác nhận được cảnh báo hay chỉ báo lại cùng mẫu mã?

Đóng góp phù hợp hội nghị là đánh giá **khả năng tìm lỗi thật đồng thời giảm báo nhầm**, kèm khả năng giải thích và giới hạn của quyết định LLM. Phân rã mất lỗi theo bộ dò, thứ tự ưu tiên và triage để không quy mọi kết quả cho LLM. Không trình bày việc ghép Semgrep, phân tích taint và LLM như thuật toán hoàn toàn mới. Nếu thí nghiệm cho thấy chính sách bằng chứng không tạo lợi ích có ý nghĩa, báo cáo kết quả âm tính thay vì đổi tiêu chí sau khi xem tập thi.

## Trạng thái chứng cứ

| Phần | Hiện có | Việc còn thiếu để tuyên bố trong bài |
|---|---|---|
| Cơ chế | Gói bằng chứng, triage, chính sách giữ cảnh báo khi thiếu căn cứ; ngày 13/12 đã sửa việc `extra_refs` tự xác thực trích dẫn | Rà toàn bộ đường đi tạo bằng chứng; khóa phiên bản mã và lời nhắc |
| OWASP Python/Java | Có đối chứng trên benchmark và số phát triển; tài liệu 129 ghi kết quả tập thi | Tập Python cũ đã tham gia dò lỗi phương pháp, nên không gọi là giữ kín độc lập; báo rõ điều này |
| CVE thật | 24/40 hồ sơ Python đã có kết quả, chỉ 16 hợp lệ; 2/16 được triage giữ lại; Java chưa chạy | Hoàn tất hoặc báo số mẫu thực sự hợp lệ, xác nhận thủ công vị trí vá và nhãn lỗi; không suy rộng từ 16 ca |
| Ablation chính sách | Có chế độ `research` và `product` | Chạy cùng một tập ứng viên với cùng mô hình/bộ nhớ đệm: không lọc, LLM không cổng bằng chứng, LLM có cổng bằng chứng; đo TP/FP/FN, abstain, lỗi dịch vụ, token, thời gian |

## Các cổng hoàn thành trước khi nộp

1. **Khóa luận điểm và giao thức:** bài ngắn đo đồng thời phát hiện lỗ hổng và giảm FP; định nghĩa TP/FP/FN, recall theo CVE, đơn vị lấy mẫu và ngân sách trước khi xem kết quả mới. Không thay đổi tập đánh giá, ngưỡng hoặc ngân sách sau khi xem điểm.
2. **Kiểm tra dữ liệu CVE:** loại rõ ca không có bản vá mã nguồn hoặc lỗi dịch vụ; đánh giá theo vị trí vá và xác nhận thủ công, ghi riêng nhãn CWE do advisory cung cấp. Hai người duyệt độc lập các ca tranh cãi.
3. **Đối chứng công bằng:** cùng bộ dò, cùng danh sách ứng viên, cùng ngân sách, cùng mô hình và lời nhắc; chỉ thay chính sách triage. Báo cả độ phủ ứng viên và độ phủ trong ngân sách để tránh quy lỗi cho LLM khi lỗi mất trước triage.
4. **Độ tin cậy và tái lập:** lưu phiên bản mã, phiên bản mô hình, lời nhắc, cấu hình, dấu vân tay tập dữ liệu, số lỗi API và chi phí. Lỗi dịch vụ không được tính là kết luận an toàn.
5. **Bài và hiện vật:** viết bài tiếng Anh theo mẫu Springer, ẩn danh PDF và gói tái lập; kiểm tra tài liệu tham khảo, các tuyên bố về chỉ mục và phí từ trang chính thức. Không nộp đồng thời cùng bài ở nơi khác.

**Phạm vi CVE:** đối chiếu CVE đã công bố và cặp phiên bản trước/sau vá là nghiên cứu trên lỗ hổng thật. Muốn tuyên bố phát hiện CVE mới, cần lỗ hổng chưa công bố, xác nhận độc lập hoặc bằng khai thác có oracle, và quy trình công bố có trách nhiệm; kết quả thí điểm hiện tại chưa hỗ trợ tuyên bố đó.

## Quy tắc dừng

Nếu trước hạn 01/01/2027 chưa có ablation hợp lệ và số liệu CVE được rà độc lập, **không gọi bản thảo là bài thực nghiệm hoàn chỉnh**. Có thể nộp bài ngắn chỉ khi mọi kết luận được thu hẹp đúng theo chứng cứ hiện có; không dùng điểm OWASP Python cũ làm kết luận giữ kín. Việc nộp bài cần bản thảo và quyết định cuối của các đồng tác giả.

## Phép đo đối chứng đã bổ sung ngày 13/12

`scripts/run_trace_e2e.py` hiện lưu `raw_verdict` cạnh `verdict` cho từng cảnh báo và ghi `paired_ablation` trong `summary.json`. Ba hàng là bộ dò không triage, LLM trước chính sách bằng mã, và LLM sau chính sách. Cùng một kết luận mô hình được dùng cho hai hàng LLM; do đó phép đo chỉ quy kết **phần tác động của chính sách bằng mã**, không quy kết tác động của yêu cầu trích dẫn trong lời nhắc. Chỉ chạy trên tập phát triển để thử cơ chế; muốn tuyên bố hiệu quả tổng quát vẫn cần tập độc lập mới.

`scripts/run_cve_eval.py` hiện ghi `loss_stage` cho từng CVE: không có cảnh báo ứng viên, có cảnh báo nhưng ngoài ngân sách triage, bị triage loại, hoặc được giữ sau triage. Bảng tổng hợp chỉ tính các CVE có trạng thái `ok`; kết quả cũ thiếu trường này được ghi `not_recorded`, không được tự suy diễn thành một nhóm mất lỗi. Cách ghép hiện vẫn dùng họ CWE từ advisory và tệp bị vá; cần xác nhận nhãn và vị trí bằng tay trước khi công bố.

Kết quả mới ghi vào `D:\aegis_work\cve_eval\v2` để không trộn với phép đo cũ. Một CVE có lỗi dịch vụ triage được ghi `error` và lần sau phải chạy lại; dữ liệu cũ vẫn giữ ở thư mục cha. Chỉ các hồ sơ `ok` của v2 được đưa vào bảng chính sau khi rà thủ công.

## Bổ sung ngày 14/12: Benchmark Patch-Delta Variant Analysis & Đề cương bài nộp

- Đã bổ sung bộ đo đối chứng đa ngôn ngữ (`scripts/eval_variant_bench.py`) gồm 48 ca có kiểm soát (12 họ × 4 biến thể: trước vá, sau vá, vá thiếu/guard yếu, tệp anh em liên tệp trên Java/PHP/Python). Kết quả chạy thực tế (1,24s, 0 token LLM) lưu tại `artifacts/aegis_v3/variant_bench/summary.json`: Aegis Patch-Delta đạt F1 = 1,000 (12/12 phân biệt sau vá, 12/12 bắt vá thiếu, 12/12 bắt tệp anh em có đường từ điểm vào), vượt baseline chỉ khớp sink (F1 = 0,815, 12 FP trên mã đã vá) và baseline guard đơn giản (F1 = 0,875, 8 FN trên ca vá thiếu).
- Đề cương bài ngắn tiếng Anh hoàn chỉnh (6–11 trang, Springer LNICST, double-blind) cùng lịch 18 ngày trước hạn 01/01/2027 được đặt tại `docs/thesis/148-de-cuong-bai-bao-raids-2027.md`.
