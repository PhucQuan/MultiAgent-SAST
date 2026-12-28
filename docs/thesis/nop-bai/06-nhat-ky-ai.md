# Nhật ký sử dụng AI (AI Usage Log)

Nhóm: Trần Hoàng Phúc Quân (23110146, nhóm trưởng), Phạm Thị Vân Ánh (23110076)
Cập nhật: 28/12/2026

## 1. Nguồn của nhật ký

Nhật ký gồm ba nguồn, đều kiểm tra lại được:

| Nguồn | Giai đoạn | Nội dung | Tệp minh chứng |
|---|---|---|---|
| Bản ghi tự động của Claude Code (ứng dụng máy tính) trên máy của Phúc Quân | 15/11 đến 28/12/2026 | 282 prompt gốc, có thời gian và tên mô hình trả lời | `minh-chung/prompts-goc.json` (toàn văn), `minh-chung/nhat-ky-ai-bang.md` (bảng rút gọn); tóm tắt theo đầu việc ở mục 6 |
| Dòng `Co-Authored-By` mà trợ lý AI tự thêm vào commit | 11/2026 đến 12/2026 | 64 commit của thành viên có dấu của trợ lý AI | Lịch sử Git của repository |
| Các mục đã khai trên hệ thống quản lý đề tài | Theo tuần | 4 mục: ChatGPT, Copilot, Codex | Hệ thống quản lý đề tài |

Bản ghi tự động trước ngày 15/11 không còn trên máy, nên giai đoạn trước 15/11 chỉ còn dấu vết qua commit (mục 3) và phần thành viên tự khai (mục 5). Bảng prompt được xuất lại bằng `minh-chung/xuat-nhat-ky-ai.py`; script bỏ kết quả công cụ và nội dung hệ thống tự chèn, chỉ giữ tin nhắn do người dùng gõ, và che các chuỗi trông giống khóa bí mật (1 chỗ được che).

## 2. Công cụ AI đã dùng

| Công cụ | Người dùng | Dùng cho việc gì | Cách nhóm kiểm tra đầu ra |
|---|---|---|---|
| Claude Code (các mô hình Claude Sonnet và Opus) | Phúc Quân | Viết và sửa mã lõi phân tích, kiểm thử, script chấm benchmark; đọc bài báo, gợi ý kiến trúc; soạn bản nháp tài liệu và báo cáo tuần; vẽ sơ đồ | Chạy bộ kiểm thử tự động và Ruff trước khi commit; chạy lại số liệu bằng script; đối chiếu số liệu trong tài liệu với tệp kết quả |
| ChatGPT | Theo các mục đã khai trên hệ | Tra cứu, hỏi đáp kỹ thuật | Đọc lại, đối chiếu tài liệu gốc |
| GitHub Copilot | Vân Ánh | Hỗ trợ khi làm giao diện và gộp nhánh (1 commit có dấu Copilot, 11/2026) | Kiểm tra kiểu TypeScript, ESLint, bản dựng Next.js |
| Codex | Theo các mục đã khai trên hệ | Hỗ trợ viết mã | Chạy kiểm thử |

Mô hình ngôn ngữ dùng bên trong sản phẩm (để thẩm định cảnh báo) là một thành phần của hệ thống, không phải công cụ hỗ trợ làm bài; cách kiểm soát đầu ra của nó được mô tả ở SRS/SDD và Chương 5 của báo cáo cuối.

## 3. Dấu vết AI trong lịch sử commit

Số commit có dòng `Co-Authored-By` của trợ lý AI, theo tháng và người commit:

| Tháng | Người commit | Trợ lý | Số commit |
|---|---|---|---|
| 11/2026 | `test` (máy của Phúc Quân) | Claude Sonnet 5.5, Claude Opus 5.5 | 18 |
| 11/2026 | `Anhhvann` (Vân Ánh) | Copilot (commit gộp nhánh) | 1 |
| 12/2026 | `test` (máy của Phúc Quân) | Claude Opus 5.5, Claude Sonnet 5.5 | 19 |
| 12/2026 | `Tran Hoang Phuc Quan` | Claude Opus 5.5, Claude Opus 4.8, Claude Opus 5.6 | 26 |

Tổng cộng 64 commit của hai thành viên. Lệnh kiểm tra: `git log --all --format="%ad %an %(trailers:key=Co-Authored-By,valueonly)" --date=format:%Y-%m`, lọc theo tên của hai thành viên. Commit không có dòng này vẫn có thể đã dùng AI, vì không phải công cụ nào cũng tự ghi dấu.

## 4. Đối chiếu với khai báo hằng tuần

Giảng viên phản biện đề nghị làm rõ mức hỗ trợ AI khi soạn báo cáo tuần 7 và 8. Theo minh chứng ở trên:

- Từ tháng 11/2026, Phúc Quân dùng Claude Code hằng ngày để viết mã, chạy thực nghiệm và soạn tài liệu (bản ghi 282 prompt, 63 commit có dấu Claude).
- Báo cáo tuần 8 (nộp 20/11) được soạn với Claude Code: prompt số 7 ngày 15/11 nhờ viết báo cáo tuần 8 từ tài liệu kiến trúc của nhóm. Ngày 01/12, nhóm tiếp tục nhờ viết lại chi tiết hơn phần nội dung tuần 7 và 8 (prompt số 116).
- Báo cáo tuần 7 (nộp 09/11) nằm trước giai đoạn còn bản ghi tự động, nên nhật ký này không có prompt của nó. Nhóm bổ sung ở mục 5.
- Các báo cáo tuần 9 và 11 trong thư mục `docs/thesis/nop-bai/` được soạn cùng Claude Code (commit ngày 07/12 và 20/12).

Như vậy, việc khai "không dùng AI" ở một số tuần là chưa đúng với thực tế. Nhóm xin đính chính bằng nhật ký này. Phần nội dung kỹ thuật và số liệu trong các báo cáo là kết quả nhóm đã chạy và kiểm tra lại; AI hỗ trợ ở khâu diễn đạt, trình bày và một phần mã nguồn.

## 5. Phần thành viên tự khai bổ sung

Các mục dưới đây không có bản ghi tự động; mỗi thành viên tự điền theo trí nhớ và lịch sử trò chuyện còn lưu trong tài khoản của mình.

| Thành viên | Tuần | Công cụ | Việc | Prompt chính (chép lại nếu còn) |
|---|---|---|---|---|
| Phạm Thị Vân Ánh | | | | |
| Trần Hoàng Phúc Quân | Tuần 7 | | Báo cáo tuần 7 | |

## 6. Nhật ký theo đầu việc

Bảng dưới đây gom 282 prompt thành các đầu việc chính. Cột "Nhờ AI" là tóm tắt của nhóm, không phải nguyên văn prompt. Cột "Nhóm tự quyết định, phản biện" ghi những chỗ nhóm đặt câu hỏi, chọn hướng hoặc bác bỏ đầu ra của AI. Cột cuối ghi số thứ tự prompt để đối chiếu với bản ghi gốc (mục 7) và commit tương ứng trong lịch sử Git.

| Thời gian | Đầu việc | Nhờ AI (tóm tắt) | Nhóm tự quyết định, phản biện | Kiểm tra và kết quả | Prompt, commit |
|---|---|---|---|---|---|
| 15–20/11 | Dựng lại kiến trúc lõi (Aegis v3) | Đánh giá mã nguồn cũ; đề xuất kiến trúc kết hợp SAST truyền thống với tác tử LLM; tham khảo DeepAudit, Shannon; viết mã lõi | Chọn làm đủ bốn hướng; yêu cầu so S1 (một tác tử) với hội đồng tác tử rồi chạy cả tập thi thay vì tin đánh giá của AI | Chấm trên OWASP Benchmark; hội đồng tác tử cho kết quả kém hơn nên không dùng làm cấu hình chính | 1–4, 8, 11, 15–17; `050a1d8` |
| 21–28/11 | Độ tin cậy của số liệu benchmark | Viết bộ chấm OWASP, tách tập dev/test, bảng scorecard | Cảnh báo nguy cơ chỉnh tri thức theo đúng benchmark nên không có độ phủ trên tập khác (#91); nghi ngờ F1 cao bất thường (#102–103); kiểm tra khóa API có bị đẩy lên kho mã không (#104) | Bộ chấm được sửa để không dùng nhãn CWE (`547fe9a`); báo cáo ghi rõ F1 0,916 là mức của cấu hình đã hiệu chỉnh; sau đó đo lại bằng đúng bộ phát hiện của sản phẩm (`4ea57ac`) | 87–92, 100–104 |
| 24–28/11 | Tính mới cho nghiên cứu | Tìm và tóm tắt bài báo liên quan; đề xuất hướng mở rộng | Nhận xét tri thức viết tay không tổng quát được, đề nghị mô hình tự sinh tri thức theo dự án trước khi quét (#63, #75); yêu cầu hệ thống có khả năng đọc mã và tự điều tra chứ không chỉ lọc FP (#76, #109) | Thêm tri thức tự sinh theo dự án (`a539be1`); hướng tác tử tự trị được làm ở đầu việc sau | 63, 74–76, 105–109 |
| 02–11/12 | Giao diện web và gộp nhánh của Vân Ánh | Gộp nhánh giao diện, thêm tải ZIP và nhật ký quét trực tiếp, cải thiện giao diện | Yêu cầu gộp nhưng chưa đẩy lên để kiểm tra trước (#122); yêu cầu hiển thị tiến trình quét để người dùng giám sát được (#124) | Chạy thử web sau mỗi lần sửa; sửa lỗi treo lượt quét trên Windows (`c509c6a`) | 118–126, 130–132 |
| 11/12 | Tác tử tự trị | Thiết kế planner, đồ thị tri thức, tác tử điều tra | Hỏi lại khi trò chuyện sau một lượt chạy thì tác tử có dùng lại ngữ cảnh cũ không, và chạy một lần có đủ không (#141–142); phát hiện kết quả hiển thị source trùng sink (#147) | Thêm khả năng chạy tiếp một lượt đã xong qua khung chat và lưu, nạp lại phiên (`9e63375`) | 135–147 |
| 17–18/12 | Sản phẩm dùng được, không chỉ để demo | Rà soát và làm lại các trang, đồ thị tiến trình | Yêu cầu chức năng phải đúng chứ không chỉ đẹp (#149, #152); phát hiện giới hạn tải lên quá nhỏ với mã nguồn lớn (#174) | Giới hạn tải lên chỉnh được bằng cấu hình (`b65a644`) | 148–175 |
| 20–23/12 | Giảm FP thật trên mã thật | Thêm Bandit chạy song song; xây bước chạy thử trong Docker; thu hẹp mô hình sink | Nhận xét công cụ mới chỉ so mẫu, cần khả năng suy luận ngoài luật (#179, #187); đề xuất thêm công cụ SAST song song (#190); chỉ ra quét ra 190 cảnh báo mà không chạy thử để xác nhận thì nhiều FP (#221); chỉ ra mâu thuẫn "nền tảng giảm FP mà quét ra rất nhiều FP" (#232) | Bandit song song (`16030b6`); kiểm chứng bằng thực thi (`caf8fd9`); mô hình đối số mang payload (`1c79187`); bỏ 109 luật chất lượng mã không có CWE, giảm 47% cảnh báo trên Langflow (`5753fde`) | 179–190, 204, 221, 232 |
| 22–24/12 | Bài báo và báo cáo trung thực | Soạn bản thảo bài báo, LaTeX, bảng số liệu | Hỏi đồ án đã đủ chuẩn để đem đi nghiên cứu khoa học chưa (#239); yêu cầu quét một dự án thầy biết (Langflow) thay vì dự án cá nhân (#241–245) | Viết lại bài báo theo số đã đo, bỏ các tuyên bố không có số liệu (`e92cb26`); quét Langflow 2.723 tệp | 192–209, 239–245 |
| 24–25/12 | Nghiệp vụ web và trạng thái cảnh báo | Thiết kế vòng đời cảnh báo, quality gate, đăng nhập, ý kiến thứ hai | Yêu cầu xem lại toàn bộ nghiệp vụ của web chứ không chỉ thêm chức năng (#250–251, #258) | Trạng thái cảnh báo phản ánh đúng nguồn kết luận (`eecb9de`); ý kiến thứ hai độc lập, đo trên tập test (`6d3ad07`) | 250–263 |
| 26–27/12 | Lỗi không có luật (CVE-2026-59344) | Quét lại Spring AI; tìm hiểu cách CodeQL, IRIS, Shannon, Strix xử lý | Đặt câu hỏi khi bộ luật không có sink thì công cụ làm gì, và phản bác cách viết thêm luật cho từng thư viện vì không bao giờ phủ hết (#270); chỉ định tham khảo Shannon, Strix (#272–274) | Bước tìm ranh giới tin cậy và gán nhãn API bằng LLM (`638ed75`); ghi rõ câu hỏi gửi LLM được chỉnh sau khi thấy ca này | 265–275 |
| Cả kỳ | Báo cáo tuần, tiểu luận, tài liệu nộp | Soạn bản nháp, chuyển sang mẫu của trường, vẽ sơ đồ | Yêu cầu viết dễ hiểu, đúng thực tế của dự án, bỏ lối văn AI (#98, #114–116, #160, #228); kiểm tra lại từng chương (#227) | Số liệu trong tài liệu được đối chiếu với tệp kết quả; báo cáo tuần 8 và nội dung tuần 7, 8 có dùng AI như đã nêu ở mục 4 | 5–7, 95–98, 113–117, 127–134, 160, 163, 225–228 |

Những chỗ AI làm sai và nhóm phải sửa, rút ra từ các đầu việc trên:

- Số liệu benchmark ban đầu có rò rỉ nhãn CWE; số F1 cao cần được ghi rõ là đã hiệu chỉnh.
- Tài liệu có lúc viết sai so với mã nguồn hoặc nêu tuyên bố không có số liệu; nhóm yêu cầu sửa lại theo số đã đo (`504fa22`, `e92cb26`).
- Tác tử tự trị đọc tệp chỉ được một dòng khi mô hình không ghi dòng kết thúc, và bỏ qua câu yêu cầu của người dùng; phát hiện khi quét lại CVE-2026-59344.

## 7. Phụ lục: bản ghi prompt gốc

Toàn văn 282 prompt (15/11 đến 28/12/2026), giữ nguyên văn kể cả lỗi chính tả, nằm trong tệp đính kèm:

- `minh-chung/prompts-goc.json`: toàn văn từng prompt kèm thời gian (UTC) và tên mô hình trả lời;
- `minh-chung/nhat-ky-ai-bang.md`: bảng rút gọn, mỗi prompt tối đa 300 ký tự.

Hai tệp được xuất tự động bằng `minh-chung/xuat-nhat-ky-ai.py`, chỉ giữ tin nhắn do người dùng gõ và che các chuỗi trông giống khóa bí mật (1 chỗ được che). Theo mô hình trả lời: Claude Sonnet 5.5 120, Claude Opus 5.5 114, Claude Opus 4.8 33, Claude Opus 5.6 6, Claude Opus 5 1, không rõ 8.
