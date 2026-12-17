# Đánh giá hiện trạng và kế hoạch hoàn thiện Aegis-SAST cho đồ án

Ngày đánh giá: 17/12/2026. Phạm vi: các commit tới `84430b2` trên `main`, cộng 27 tệp đang sửa dở chưa commit trong cây làm việc, và các tài liệu 00, 150, 152. Tài liệu này bổ sung cho [rà soát mã nguồn 152](152-ra-soat-ma-nguon-va-lo-trinh-hoan-thien-san-pham.md), không lặp lại các phát hiện chi tiết ở đó.

Mục tiêu người dùng đặt ra có ba trục:

1. Chức năng dùng được thật, không chỉ ở mức demo.
2. Có đóng góp nghiên cứu đo được so với baseline.
3. Web đủ chỉn chu để trình diễn và dùng hằng ngày.

## 1. Kết luận ngắn

Aegis đang **rộng nhưng chưa sâu**. Hệ thống có nhiều nhánh: quét lai, triage có căn cứ, agent tự trị, đồ thị tri thức, phân tích biến thể từ bản vá, Auto-PR, chat. Nhưng chưa nhánh nào được khóa lại thành một tính năng dùng thật có nghiệm thu, và chưa có một kết luận nghiên cứu nào thắng baseline một cách thuyết phục.

Đề xuất chính là **ngừng mở rộng, chuyển sang đóng gói một luồng chính và một luận điểm khoa học**:

- **Luồng sản phẩm:** quét một repo → xem và phân loại cảnh báo → so sánh với lần quét trước → chặn PR có lỗi mới → xuất SARIF. Luồng này phải có đăng nhập, lưu trữ bền và chạy được từ bản cài sạch.
- **Luận điểm nghiên cứu:** triage có căn cứ, fail-open giảm cảnh báo sai của SAST mà không làm mất lỗi thật, tốt hơn LLM-as-judge thông thường cùng mô hình. Luận điểm được đo trên tập đủ lớn, có kiểm định thống kê.
- **Các nhánh còn lại:** agent tự trị, variant, chat giữ làm tính năng phụ và giá trị trình diễn, không phải trụ cột kết luận.

## 2. Đánh giá theo bốn mục

### 2.1 Hiện trạng triển khai

| Mảng | Đã có | Mức độ |
|---|---|---|
| Phát hiện | Semgrep 447 luật và 43 luật đa ngôn ngữ. Taint Python liên tệp. Tuyến Java trong phương thức, có slicer gọi hàm cùng lớp ở bộ chạy nghiên cứu. | Python khá; Java một phần; ngôn ngữ khác chỉ khớp mẫu, không có source (vừa sửa để không bịa source) |
| Triage | Evidence pack, LLM S1, chính sách R1–R4, fail-open | Lõi tốt nhất của dự án |
| Agent tự trị | Planner, đồ thị tri thức, sổ độ phủ, investigator, explorer, chat chạy tiếp, lưu phiên | Chạy được; chưa chứng minh lợi ích định lượng |
| Variant | Trích sink và guard từ diff, so khớp Python/Java/PHP | Tốt trên 48 ca tự dựng; trên CVE thật còn báo 6/10 bản đã vá |
| Sản phẩm | FastAPI 57 endpoint, Next.js 12 trang, SARIF, Auto-PR có người duyệt, Docker | Một người dùng, cục bộ, không xác thực |

### 2.2 Khoảng trống kỹ thuật (bổ sung cho tài liệu 152)

**Kiến trúc mã**

- `aegis/web/server.py` dài 2.133 dòng và `dashboard-shell.tsx` dài 2.099 dòng. Hai tệp này gánh gần hết logic, nên khó kiểm thử và khó sửa an toàn.
- Web chỉ có 3 route. Các trang khác chuyển bằng state trong shell, nên không có đường dẫn riêng (deep link), không quay lại được, không chia sẻ link một trang cụ thể.
- Không endpoint nào có bước kiểm tra danh tính. Trang "Team & Access" có giao diện nhưng backend chưa áp quyền.
- Trạng thái lượt quét nằm ở cả tệp JSON lẫn SQL. Lượt quét chạy bằng luồng trong tiến trình, nên khởi động lại máy chủ là mất lượt đang chạy.

**Tính năng sản phẩm còn thiếu, đây là chỗ làm Aegis trông "đơn giản"**

- Chưa so sánh lượt quét: chưa phân biệt cảnh báo mới, đã sửa, còn nguyên giữa hai lần quét. Đây là tính năng cốt lõi của SAST dùng trong CI.
- Chưa có cổng chặn PR theo ngưỡng, ví dụ chặn khi có cảnh báo High mới.
- Dấu vân tay cảnh báo phụ thuộc số dòng, nên chèn một dòng phía trên là mất quyết định triage cũ.
- Chưa có tệp baseline hay danh sách bỏ qua lưu trong repo, kiểu `.aegisignore`.
- Chưa quét tăng dần theo diff của PR.
- Chưa có người được giao, bình luận, lịch sử trạng thái của từng cảnh báo.

**Tính nhất quán**

- Tên sản phẩm lẫn lộn: trang FastAPI ghi "Veritrace", dashboard ghi "AEGIS", bài báo ghi "ToolX".
- Giao diện tiếng Anh nhưng giải thích của AI và câu chat là tiếng Việt.
- Có phần hiển thị chưa chắc là dữ liệu thật, cần rà từng chỗ: số lượng skill trên thanh "SKILLS", các ô trên trang Team.

### 2.3 Đóng góp nghiên cứu: đánh giá thẳng

| Thí nghiệm | Kết quả | Có thắng baseline không |
|---|---|---|
| OWASP 20 ca, `seed=42` | Aegis F1 0,818; ReAct cùng mô hình 0,952; Codex CLI 0,842 | **Không**, thua ReAct |
| OWASP 20 ca, `seed=99` | Aegis 0,857; ReAct 0,900 | **Không** |
| Tập cân bằng n=100 (mục 4.8.6) | S1 0,901; agent 0,893; cascade 0,917 | Chênh nhỏ, chưa có kiểm định |
| 10 CVE thật, kiểm toán mù | Aegis trúng dòng 7/10, Semgrep 5/10. Bản đã vá: 6/10 và 5/10 theo cùng thước đo | **Chưa phân biệt được** bản lỗi và bản vá |
| Variant 48 ca tự dựng | Patch-delta F1 1,000; ReAct 0,986 | Tập do nhóm tự dựng, dễ bị chê là khớp với cách thiết kế |

**Vấn đề phương pháp cần sửa trước khi viết kết luận**

- Cỡ mẫu 10–20 ca và chạy một lần, nên mọi chênh lệch đều nằm trong nhiễu.
- Bảng CVE dùng thước đo rộng cho bản lỗi nhưng thước đo chặt cho bản vá. Bài báo còn ghi tên thật Aegis trong phần tóm tắt dù là bài ẩn danh. Chi tiết ở lần rà commit `84430b2`.
- **Cần kiểm tra ngay:** bảng OWASP ghi `aegis_grounded` dùng 0 token và 0 lần gọi LLM, dù bộ chạy có gọi triage LLM và thời gian chạy là 100–164 giây. Bộ đếm token có thể không ghi nhận (lượt gọi trúng cache, hoặc chạy ở luồng khác). Cũng có thể LLM không được gọi. Bài báo đang ghi "cached" thay cho số token. Nếu so chi phí với ReAct và Codex thì phải có số thật.
- Các bản sửa Java được làm sau khi xem kết quả `seed=42`. Như vậy chỉ `seed=99` mới là tập giữ kín, và chỉ được chạy một lần.

### 2.4 Giá trị trình diễn

Phần mạnh khi demo: trang chi tiết cảnh báo có sơ đồ taint nhiều bước liên tệp; agent tự trị có luồng sự kiện và đồ thị tri thức; chat bảo agent "tìm tiếp"; bản vá có cổng kiểm tra và nút commit. Phần yếu: thiếu đăng nhập, thiếu so sánh lượt quét, nhiều cảnh báo đa ngôn ngữ chỉ có một ô "Detection Site".

## 3. Luận điểm nghiên cứu đề xuất

### 3.1 Câu hỏi chính

> Với cùng một mô hình ngôn ngữ, triage có căn cứ và fail-open có giảm cảnh báo sai của SAST tốt hơn LLM-as-judge thông thường không, trong khi giữ được lỗi thật và chi phí thấp hơn agent tự do?

Câu hỏi này chọn đúng chỗ Aegis khác các công cụ khác: chính sách bắt buộc trích dẫn có căn cứ và không bỏ cảnh báo khi không chắc. Nó đo được trên tập lớn, không cần thắng ReAct ở F1 trên vài ca.

### 3.2 Thiết kế thí nghiệm

| Thành phần | Đề xuất |
|---|---|
| Dữ liệu | OWASP Benchmark Java (2.740 ca) và Python (1.230 ca), chia dev/test cố định và khóa test. Thêm 30–50 cặp CVE thật vulnerable/fixed: mở rộng từ `cwe_bench_java_pilot` và `cve_python_pilot` đang có. |
| Đầu vào chung | Mọi cấu hình triage nhận cùng một tập cảnh báo của Semgrep cộng bộ dò Aegis, để chỉ phần triage thay đổi. |
| Baseline | B0: SAST không lọc. B1: LLM-as-judge chỉ đọc đoạn mã quanh dòng. B2: LLM-as-judge đọc cả tệp. B3: agent ReAct tự do cùng mô hình, có ngân sách token. |
| Phương pháp | S1: evidence pack và chính sách R1–R4. S1+: thêm tuyến liên tệp và slicer Java. Agent investigator chỉ chạy trên ca khó. |
| Ablation | Bỏ kiểm tra trích dẫn (R1). Bỏ fail-open (R3/R4). Bỏ tuyến. Bỏ slicer Java. |
| Chỉ số | Tỉ lệ cảnh báo sai được loại; recall giữ lại; **tỉ lệ bỏ nhầm lỗi thật** (unsafe suppression); tỉ lệ trích dẫn không có căn cứ; token, thời gian, lỗi dịch vụ. Với CVE: top-k và precision, phân biệt bản lỗi với bản vá theo cùng một thước đo. |
| Thống kê | 3 lần chạy mỗi cấu hình. McNemar cho từng cặp cấu hình. Khoảng tin cậy bootstrap 95%. Báo cáo cả ca abstain. |
| Tái lập | Ghi commit, phiên bản luật, mô hình, nhiệt độ, thời điểm vào tệp kết quả. Không trộn kết quả cũ bằng `--resume` trong bảng cuối. |

### 3.3 Kết quả kỳ vọng và cách viết

- Nếu S1 giảm cảnh báo sai tương đương B1 hoặc B2 nhưng tỉ lệ bỏ nhầm thấp hơn rõ ràng, có ý nghĩa thống kê, thì đó là đóng góp chính.
- Nếu không thắng, vẫn viết được một kết quả trung thực: grounding đổi một ít recall lấy khả năng kiểm toán. Khi đó bảng ablation là phần đóng góp.
- Agent tự trị và variant được báo như nghiên cứu phụ, kèm giới hạn. Với variant, hãy chạy thêm bước kiểm chứng guard bằng LLM (`aegis_patch_delta_verify`, đã có trên tập tự dựng) trên CVE thật, để xem tỉ lệ báo bản đã vá có giảm từ 6/10 không.

### 3.4 Ngân sách ước tính

Khoảng 4.000 ca OWASP × 3 lần × 5 cấu hình có LLM, mỗi lượt vài nghìn token, cho ra khoảng 100–200 triệu token. Con số này phải kiểm lại bằng một lần chạy thử 100 ca. Nếu máy chủ Qwen không gánh nổi, hãy lấy mẫu phân tầng khoảng 600 ca test và tính khoảng tin cậy cho cỡ mẫu đó.

## 4. Kế hoạch sản phẩm: từ demo lên dùng được

Ưu tiên P0 là bắt buộc trước khi bảo vệ; P1 nên có; P2 làm nếu còn thời gian.

| Ưu tiên | Hạng mục | Tiêu chí nghiệm thu |
|---|---|---|
| P0 | Commit hoặc loại bỏ 27 tệp đang sửa dở, chạy lại toàn bộ test | Cây làm việc sạch; pytest, ruff, tsc, test hợp đồng Node đều xanh trong CI |
| P0 | Sửa các mục "Trước demo" ở tài liệu 152: mẫu GitHub Actions, trạng thái quét một phần, Docker cài sạch | Có bài thử trên máy sạch: `docker compose up`, quét, xuất SARIF, khởi động lại vẫn còn dữ liệu |
| P0 | Đăng nhập và phân quyền theo dự án: phiên hoặc JWT, vai trò admin/reviewer/viewer, mọi endpoint đi qua một dependency kiểm quyền | Test: thiếu token trả 401, sai dự án trả 403, hai nhóm không thấy dữ liệu của nhau |
| P0 | Dấu vân tay ổn định: luật, tệp, đoạn mã đã chuẩn hóa, ngữ cảnh hàm; không dùng số dòng | Chèn hoặc xóa dòng phía trên không làm mất quyết định triage |
| P0 | So sánh lượt quét: cảnh báo mới, đã sửa, còn nguyên so với baseline của nhánh chính | API và trang so sánh; demo sửa một lỗi rồi quét lại thì thấy lỗi chuyển sang "đã sửa" |
| P1 | Cổng chặn PR: GitHub Action chỉ báo lỗi mới vượt ngưỡng, đăng SARIF và bình luận tóm tắt | Một PR thử nghiệm bị chặn, sau khi sửa thì qua |
| P1 | Hàng đợi bền: lưu tác vụ trong CSDL kèm một tiến trình worker riêng, giới hạn đồng thời, khôi phục sau khi khởi động lại | Tắt máy chủ giữa lượt quét, bật lại thì lượt quét được chạy lại hoặc đánh dấu lỗi rõ ràng |
| P1 | Một nguồn sự thật: báo cáo và cảnh báo lưu trong CSDL, tệp chỉ là bản xuất; thêm công cụ nâng cấp lược đồ (Alembic) | Bỏ đọc JSON để lấy trạng thái |
| P1 | Quy trình triage: người được giao, bình luận, lịch sử, thao tác hàng loạt, `.aegisignore` có lý do và hạn | Thử trên 300+ cảnh báo của VCNAPP |
| P1 | Tách mã: `server.py` thành các router theo miền (scan, findings, patches, autonomous, admin); shell web thành route thật | Không tệp nào quá khoảng 600 dòng; mỗi router có test riêng |
| P2 | Quét tăng dần theo diff; taint cho JS/TS hoặc Go; slicer Java đưa vào luồng sản phẩm | Đo thời gian và độ phủ trước và sau |

## 5. Kế hoạch web: làm "xịn" có tiêu chí

| Hạng mục | Việc cụ thể |
|---|---|
| Điều hướng | Mỗi trang có URL riêng: `/projects/:id`, `/scans/:id`, `/scans/:id/compare/:base`, `/findings/:id`, `/agent/:runId`. Có breadcrumb, nút quay lại hoạt động. |
| Trang đăng nhập và chọn dự án | Màn hình đăng nhập, danh sách dự án theo quyền, mời thành viên. |
| Tổng quan dự án | Xu hướng cảnh báo theo thời gian, mới và đã sửa theo từng lượt, MTTR, phân bố theo CWE và mức độ. Dùng số thật từ CSDL. |
| Bảng cảnh báo | Ảo hóa danh sách cho 1.000+ dòng, bộ lọc lưu được, nhóm theo luật hoặc tệp, thao tác hàng loạt, phím tắt cho người rà soát (j/k để di chuyển, chọn trạng thái). |
| Chi tiết cảnh báo | Giữ sơ đồ taint hiện có. Thêm tab lịch sử và bình luận, bản vá đề xuất, và nhãn "không truy vết được nguồn" cho ca chỉ khớp mẫu. |
| Trang so sánh lượt quét | Ba cột mới, đã sửa, còn nguyên; xem diff mã giữa hai lần quét. |
| Agent tự trị | Giữ chat chạy tiếp. Thêm chi phí token và thời gian theo từng bước, và nút xuất phiên. |
| Nhất quán | Một tên sản phẩm duy nhất. Một ngôn ngữ giao diện, hoặc i18n Anh/Việt đầy đủ, kể cả lời nhắc AI. Bỏ hoặc nối dữ liệu thật cho mọi ô đang hiển thị số chưa có nguồn. |
| Trạng thái | Skeleton khi tải, trang trống có hướng dẫn, trang lỗi có hành động thử lại, thông báo đồng nhất. |
| Chất lượng | Bộ kiểm thử Playwright cho luồng chính chạy trong CI. Lighthouse đạt từ 90 trở lên cho hiệu năng và khả năng truy cập. ESLint 0 cảnh báo. Dùng được trên màn hình 1280px và máy tính bảng. |

## 6. Lộ trình gợi ý (6 tuần, điều chỉnh theo hạn nộp)

| Tuần | Sản phẩm | Nghiên cứu | Web |
|---|---|---|---|
| 1 | Dọn cây làm việc, sửa các mục trước demo của 152, Docker cài sạch | Kiểm tra bộ đếm token; sửa bảng CVE và phần ẩn danh của bài báo; chốt giao thức 3.2 | Thống nhất tên và ngôn ngữ; rà dữ liệu giả |
| 2 | Đăng nhập và phân quyền; dấu vân tay ổn định | Dựng tập dev/test, chạy thử 100 ca để ước chi phí | Trang đăng nhập; route thật |
| 3 | So sánh lượt quét; cổng chặn PR | Chạy B0, B1, B2, S1 trên dev; sửa lỗi, khóa cấu hình | Trang so sánh; bảng cảnh báo ảo hóa |
| 4 | Hàng đợi bền; CSDL là nguồn sự thật | Chạy test một lần × 3 lần lặp; ablation | Tổng quan dự án có xu hướng; quy trình triage |
| 5 | Tách router; tăng độ phủ test | Thống kê, viết chương kết quả; variant có kiểm chứng trên CVE thật | Playwright e2e, Lighthouse, trạng thái rỗng và lỗi |
| 6 | Đóng băng tính năng, sửa lỗi, kịch bản demo | Cập nhật khóa luận và bài báo với số liệu mới | Chỉnh giao diện cuối, quay video demo dự phòng |

## 7. Định nghĩa "xong" cho buổi bảo vệ

- Từ một máy sạch: `docker compose up`, đăng nhập, quét một repo Git, xem và phân loại cảnh báo, sửa một lỗi, quét lại thấy "đã sửa", PR thử nghiệm bị chặn rồi qua, tải SARIF.
- Mọi con số trong khóa luận có tệp kết quả kèm commit và lệnh tái lập.
- Một bảng chính so Aegis với ít nhất 3 baseline trên tập test giữ kín, có khoảng tin cậy và kiểm định. Thêm một bảng ablation.
- Phần giới hạn nói rõ: taint liên tệp chỉ có Python và Java; agent tự trị và variant là hướng phụ chưa chứng minh vượt trội.
