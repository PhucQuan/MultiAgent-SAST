# Thiết kế hướng lần theo mã để tìm lỗ hổng (CVE)

Bản thiết kế khởi tạo ngày 19/11/2026; trạng thái được cập nhật ngày 22/11/2026. Phần dưới giữ lại câu hỏi nghiên cứu ban đầu và phân biệt rõ phần đã có nguyên mẫu với phần mới dừng ở thiết kế.

## Trạng thái nguyên mẫu ngày 22/11/2026

Đã có nguyên mẫu chạy được cho một phần phương pháp: phân tích AST để dựng bề mặt nguồn và điểm nguy hiểm, sinh và xếp hạng tuyến trên đồ thị lời gọi có giới hạn, đóng gói bằng chứng mã, dùng một lượt LLM để phân loại, rồi yêu cầu mô hình nêu các chặng để bộ kiểm tra tĩnh xác minh. Câu trả lời sai định dạng được hỏi lại một lần. Khi đường đi không xác minh được, nguyên mẫu hạ kết luận thành “chưa đủ bằng chứng” và vẫn giữ cảnh báo.

Đây **chưa phải agent tự chủ đi tìm CVE** theo vòng lặp đọc mã, chọn công cụ và tự mở rộng điều tra như đề xuất ở các mục sau. Hiện LLM đánh giá những tuyến do phân tích tĩnh đề cử; nó không tự quyết định file tiếp theo cần đọc. Vì vậy, đóng góp có thể kiểm chứng ở thời điểm này là **đề cử tuyến có định hướng bằng đồ thị, triage có bằng chứng và kiểm tra đường đi bằng mã**. Cơ chế điều tra tự chủ vẫn là hướng phát triển.

Trên tập thi OWASP Python gồm 887 ca, cấu hình có S1 và cổng hạ kết luận, giữ cảnh báo khi không xác minh được đường đi, đạt Precision 0,790, Recall 0,972 và F1 0,872; không có lỗi gọi API trong lượt đo. Đây là kết quả của làn nghiên cứu riêng, không phải kết quả của lệnh quét sản phẩm mặc định Aegis + Semgrep. Tập phát triển, cổng loại cảnh báo, các phép đo CVE và các biến thể khác phải được đọc riêng theo tài liệu kết quả.

Các giả thuyết về agent tự chủ, khả năng tìm CVE chưa biết, khả năng chống ghi nhớ CVE và hiệu quả trên nhiều dự án **chưa được kiểm chứng**. Thí điểm ba CVE chỉ là kiểm tra quy trình với mẫu rất nhỏ; không đủ để trả lời các câu hỏi đó.

Ngày 22/11/2026, nguyên mẫu được nối thêm nhánh hội đồng nhiều vai sau S1 và trước bước xác minh đường đi. Trên tập phát triển, cấu hình S1 → hội đồng cho ca chưa chắc → kiểm tra đường đi đạt Precision 0,827, Recall 0,992 và F1 0,902, với 0/244 lỗi gọi mô hình ở cổng. So với S1 đơn, F1 chỉ tăng 0,002, Recall giảm một ca thật, còn token trung bình tăng khoảng 105%; do đó hội đồng vẫn là nhánh tùy chọn, chưa phải đóng góp đã chứng minh. Chi tiết phép đo được trình bày trong tài liệu kết quả benchmark.

## 1. Vì sao đổi hướng

Aegis hiện tại làm theo kiểu "Semgrep tìm, LLM lọc". Trên tập thi OWASP Python (254 cảnh báo), phần lọc đã đạt mức giảm 70,7% cảnh báo sai mà không loại nhầm lỗi thật nào, nhưng Recall đầu-cuối chỉ 0,323. Lý do: Semgrep chỉ báo 104 trong 322 lỗi thật, mà lỗi không được báo thì không có gì để lọc.

Người đi tìm CVE không chờ công cụ báo. Họ tìm chỗ nhận dữ liệu từ bên ngoài, lần theo dữ liệu đó qua các hàm và các file, xem có chỗ nào làm sạch không, rồi dừng ở chỗ nguy hiểm. Hướng này đưa quy trình đó vào một agent, và dùng lại khối kiểm chứng hiện có để giữ độ tin cậy.

Một số quan sát từ lượt đo trước ảnh hưởng thẳng đến thiết kế:
- LLM có công cụ hiện tại (S2) chỉ gọi công cụ trung bình 0,2 bước mỗi cảnh báo, tức là gần như không đi tìm thêm gì. Muốn lần theo mã thì phải ép quy trình, không thể trông vào việc mô hình tự nguyện đi tìm.
- Một phép đo trước cho thấy hội đồng nhiều vai chạy trên mọi cảnh báo tốn gấp 8 lần mà chưa hơn một LLM đơn. Vì vậy, không dùng tranh luận đại trà; chỉ chuyển ca chưa chắc sang các vai phản biện và thẩm định, rồi so sánh chi phí cùng chất lượng trên tập phát triển.
- Kết luận chỉ được tin khi dẫn ra được dòng code có thật. Quy tắc này đã có và chạy tốt, giữ nguyên.

### Thiết kế tích hợp theo hướng nhiều tác tử có chọn lọc

Kiến trúc nghiên cứu được tổ chức thành một pipeline thống nhất: phân tích AST và đồ thị lời gọi để đề cử tuyến; mô hình thứ nhất đánh giá từng tuyến; chỉ ca có độ tin cậy thấp mới chuyển sang hội đồng gồm vai trò lập luận ủng hộ, phản biện và thẩm định; cuối cùng bộ kiểm tra tĩnh đối chiếu các chặng trong hồ sơ. Khi bằng chứng đường đi không đủ, hệ thống hạ kết luận thành cần xem xét thay vì xóa cảnh báo. Các vai trò hiện dùng chung một mô hình nền, nên đây là đa tác tử về quy trình và vai trò, chưa phải nhiều mô hình độc lập.

Thiết kế này kế thừa nguyên tắc điều phối theo giai đoạn và chuyên môn hóa vai trò trong [QASecClaw](https://arxiv.org/abs/2605.01885), cách kết hợp đồ thị tĩnh với suy luận mô hình trong [SemTaint](https://arxiv.org/abs/2601.10865), và ý tưởng chỉ leo thang ca cần xác minh trong [VulnAgent-R2](https://arxiv.org/abs/2603.13384). Đây là tham khảo thiết kế, không phải số liệu đối chứng trực tiếp: các công trình dùng ngôn ngữ, tập dữ liệu và quy tắc chấm khác nhau. Aegis phải được đánh giá bằng ablation trên cùng tập phát triển để xác định liệu nhánh hội đồng có cải thiện chất lượng đủ bù chi phí hay không.

## 1b. Khung nghiên cứu

**Vấn đề.** Công cụ quét tĩnh bỏ sót phần lớn lỗi thật (Recall 0,323 trên OWASP Python), và lọc cảnh báo không sửa được vế này. LLM có thể đọc mã giống người, nhưng kết luận của nó dễ bịa đường đi dữ liệu mà không ai kiểm được. Câu hỏi nghiên cứu là làm sao để LLM tìm được lỗ hổng mà kết quả vẫn kiểm chứng được từng bước.

**Ý tưởng cần kiểm chứng.** Buộc agent đưa ra một "hồ sơ đường đi" có cấu trúc, rồi để công cụ phân tích tĩnh kiểm tra từng chặng bằng mã. LLM đề xuất, phân tích tĩnh xác nhận.

**Câu hỏi nghiên cứu**
- **RQ1.** Agent lần theo mã có tìm được nhiều CVE thật hơn Semgrep, và hơn Semgrep cộng khối lọc hiện tại không?
- **RQ2.** Bộ kiểm tra đường đi bằng mã loại bao nhiêu giả thuyết bịa, và có làm mất lỗi thật không?
- **RQ3.** Mỗi thành phần đóng góp bao nhiêu? Thử bỏ lần lượt:
  - (a) agent tự do, không ép hồ sơ đường đi (tương đương S2 hiện tại);
  - (b) có hồ sơ đường đi nhưng bỏ bộ kiểm tra bằng mã;
  - (c) bỏ bước chọn tuyến bằng đồ thị, để agent tự chọn chỗ đọc;
  - (d) đồ thị lời gọi khớp theo tên thay cho đồ thị đã giải lời gọi;
  - (e) đầy đủ.
- **RQ4.** Chi phí trên mỗi CVE tìm được là bao nhiêu so với khối lọc S5?
- **RQ5.** Kết quả có khác nhau giữa CVE công bố trước và sau thời điểm kiến thức của mô hình không, tức là agent lần ra hay chỉ nhớ lại?

**Giả thuyết có thể bị bác bỏ** (ngưỡng cụ thể đặt trên tập luyện, trước khi chạy tập thi)
- **H1.** (e) tìm được nhiều CVE hơn Semgrep thô, khoảng tin cậy của hiệu không chứa 0.
- **H2.** (e) có tỉ lệ giả thuyết bịa thấp hơn (b) mà không mất CVE nào đã tìm được.
- **H3.** (a) cho Recall thấp hơn (e). Nếu không, ý tưởng ép hồ sơ đường đi không có giá trị và phải nói thẳng.
- **H4.** Kết quả trên CVE công bố muộn không kém hẳn CVE công bố sớm. Nếu kém hẳn thì phần lớn thành tích là nhớ lại.

**Đóng góp dự kiến, nếu H1 đến H3 đứng vững**
1. Hồ sơ đường đi kiểm chứng được, làm hợp đồng giữa LLM và công cụ phân tích tĩnh.
2. Phép đo cặp trước/sau vá để tách "tìm ra lỗi" khỏi "đoán trúng".
3. Số liệu thực nghiệm về khi nào agent lần theo hơn lọc cảnh báo, kèm chi phí.
Mức độ mới so với các công trình khác (DeepAudit, các hệ thống LLM kết hợp phân tích tĩnh) **chưa được kiểm tra qua khảo sát tài liệu**, nên chưa được tuyên bố trong báo cáo. Đây là việc phải làm trước khi viết khóa luận.

**Mối đe dọa tới tính đúng đắn**
- Mô hình có thể đã thuộc CVE (RQ5 đo phần này).
- Vị trí bản vá không luôn là vị trí gốc của lỗi, nên "tìm được" phải định nghĩa rõ (cùng hàm, cùng file, hay cùng đường đi) và báo cáo theo từng mức.
- Cỡ mẫu nhỏ, khoảng tin cậy rộng.
- Một mô hình duy nhất, một ngôn ngữ, và dự án mã nguồn mở nổi tiếng, nên chưa suy ra được cho phần mềm khác.
- Nhiễu mà người xem lại có thể thiên vị theo kỳ vọng. Dùng nhiều hơn một người xem và ghi mức đồng thuận.

## 1c. Tài liệu đã đọc (19/11/2026) và điều rút ra

Phần này đọc từ trang giới thiệu và bản tóm tắt bài báo, chưa đọc toàn văn hay mã nguồn. Những chỗ chưa kiểm được ghi rõ.

| Nguồn | Cách làm | Điều rút ra cho Aegis |
|---|---|---|
| [DeepAudit](https://github.com/lintsinghua/DeepAudit) (AGPL-3.0) | Bốn agent: điều phối, khảo sát cấu trúc và điểm vào, phân tích (RAG và AST), kiểm chứng bằng PoC chạy trong Docker có tự sửa | Khung đúng với thiết kế này. Nhưng trang giới thiệu không có đánh giá học thuật; con số 49 CVE là của bản đóng, không phải bản mở. Chỗ trống nghiên cứu là đo có kỷ luật |
| [VulnGym](https://arxiv.org/abs/2608.02001) | 184 cảnh báo bảo mật, 23 repo, có chú thích từng dòng: điểm vào, thao tác nguy hiểm, đường đi. Cảnh báo công bố sau thời điểm kiến thức của mô hình. Hai người xem độc lập, κ = 0,87 | Đây chính là khung đo mà thiết kế này cần, và giải được rủi ro "mô hình đã thuộc CVE" |
| [VulnAgent-R2](https://arxiv.org/abs/2603.13384) | Nhiều agent có agent phản biện, chỉ chạy kiểm chứng động khi cần, giảm 38,3% token so với luôn chạy đủ; có bootstrap và khoảng tin cậy | Cùng ý với S5 (chỉ leo thang ca khó) và cùng cách báo số |
| [IRIS](https://arxiv.org/abs/2405.17238) (ICLR 2025) | LLM gán nhãn API là nguồn hay đích, đưa vào CodeQL. CWE-Bench-Java, 120 lỗ hổng thật: 55 so với CodeQL 27 | Đây là ý tưởng C. Dùng để dựng danh mục điểm vào và điểm nguy hiểm thay vì viết tay |
| [Shannon](https://github.com/KeygraphHQ/shannon) (AGPL-3.0) | Kiểm thử xâm nhập ứng dụng web: đọc mã rồi khai thác thật, "không khai thác được thì không báo cáo" | Cần ứng dụng đang chạy; hợp để kiểm chứng sau, không phải để tìm lỗi trong mã |
| [Sifting the Noise](https://arxiv.org/abs/2601.22952) | So sánh các agent lọc cảnh báo sai | Đã dùng cho phần lọc |
| AgentGG (đã nằm sẵn trong kho của nhóm, giấy phép Apache-2.0) | Kho 274 tệp mô tả agent chuyên gia theo loại lỗi (injection 62, secrets 90, misconfiguration 23, exposure 18, infrastructure 21, auth 16, logic 7...). Mỗi agent có điều kiện chạy bằng regex (264 agent có) và lời nhắc kiểu "lần giá trị về nguồn gốc, kiểm tra chỗ làm sạch" | Phù hợp làm **chuyên gia theo loại lỗi cho bước 3** và **cổng lọc rẻ cho bước 2**: chỉ lần theo khi dự án dùng đúng framework. Hiện Aegis mới dùng làm sổ tay trong hồ sơ bằng chứng (kết quả thử bỏ ra không rõ tác dụng) và một làn regex chưa đo. Ghi chú: lần tìm web ban đầu không thấy bài báo nào tên này, nhưng kho đã có trong dự án |

**Số làm mốc quan trọng nhất.** Trên VulnGym, tác nhân tốt nhất trong bài đạt Advisory Recall 22,58%, còn Qwen3.5-27B (cỡ mô hình nhóm đang dùng) chỉ 12,90% với agent đa dụng. Hơn 56% lỗi thất bại là bỏ sót hẳn file có lỗi hoặc xác định sai dòng; tìm điểm vào khó hơn tìm thao tác nguy hiểm. Nên mục tiêu thực tế là cải thiện so với mốc đó, không phải "tìm được hầu hết CVE".

**Hệ quả cho thiết kế:**
1. Bước 1 và 2 (bản đồ điểm vào và thao tác nguy hiểm bằng phân tích tĩnh) đánh đúng vào nguyên nhân thất bại chiếm nhiều nhất. Câu hỏi nghiên cứu sắc nhất: **bản đồ tĩnh có sửa được lỗi bỏ sót file và sai dòng của agent tự do không?** Đây là nhánh thử (c) ở RQ3.
2. Đo thêm bằng chỉ số của VulnGym: Recall điểm vào, Recall thao tác nguy hiểm, độ chính xác của đường đi. Không chỉ "có tìm được CVE hay không".
3. Phân biệt hai chế độ: **1-day** (có sẵn mô tả cảnh báo, cần định vị lỗi trong mã) và **0-day** (không có mô tả, tự tìm). Nhiệm vụ đầu-cuối của VulnGym cung cấp mô tả cảnh báo, nên gần với 1-day. 0-day khó đo hơn nhiều vì không có đáp án đối chiếu; chỉ đo được gián tiếp (báo cáo lỗi mới do người xem xác nhận).
4. Bộ dữ liệu VulnGym **đã được công bố** (trên GitHub của Tencent và trên Hugging Face, giấy phép CC-BY-4.0): mỗi bản ghi có địa chỉ repo, commit chứa lỗi, điểm vào, thao tác nguy hiểm, đường đi, loại lỗi và cờ đã được người kiểm tra; có sẵn tập lệnh chấm, khớp theo đường dẫn với dung sai 5 dòng. Dùng luôn thay vì tự dựng bộ CVE. **Còn chưa rõ:** ngôn ngữ của 23 repo (tài liệu không nêu), và nhiệm vụ đầu-cuối có đưa mô tả cảnh báo cho agent hay không (hai nguồn nói khác nhau). Tập lệnh chấm của họ chỉ đo Recall, không đo Precision, nên phần đo nhiễu phải tự làm.
5. Danh mục điểm vào và nguy hiểm: thử cách IRIS (LLM đề xuất, kiểm tra bằng mã) thay cho viết tay.
6. Kiểm chứng bằng PoC trong sandbox như DeepAudit để lại làm hướng phát triển. Không chép mã hay lời nhắc vì giấy phép AGPL.

## 2. Các phần đã có và các phần còn thiếu

**Đã có, dùng lại:**
- Một kiểu dữ liệu chung cho cảnh báo, bằng chứng và kết luận.
- Bằng chứng cắt lùi luồng dữ liệu bằng AST (từ một dòng, lần ngược các biến ảnh hưởng đến nó).
- Công cụ đọc file, tìm theo mẫu, tìm nơi hàm được gọi, lấy thân hàm.
- Quy tắc chốt kết quả bằng mã: kết luận phải dẫn dòng có trong hồ sơ.
- Bộ chấm điểm có chia tập luyện và tập thi, khoảng tin cậy, đo token.
- Bộ phân tích cú pháp nhiều ngôn ngữ và thư viện đồ thị đã cài sẵn trong môi trường (chưa dùng trong mã Aegis v3 hiện tại).

**Còn thiếu, phải làm:**
- **Đồ thị lời gọi thật.** Hiện chỉ có khớp theo tên hàm: hai hàm cùng tên ở hai file bị coi là một, và lời gọi qua đối tượng không giải được. Với một repo thật, độ chính xác này không đủ.
- **Danh mục điểm vào và điểm nguy hiểm** theo từng loại lỗi (route web, đọc request, đọc file, tham số dòng lệnh; chạy lệnh, truy vấn SQL, mở file theo đường dẫn, giải tuần tự hóa, dựng HTML).
- **Vòng lần theo của agent**, có ghi lại từng bước.
- **Bộ kiểm tra đường lần theo** bằng mã, không dùng LLM.
- **Bộ dữ liệu CVE thật** để đo.

## 3. Kiến trúc

Năm bước. Bước 1, 2, 4 chạy bằng mã tất định, bước 3 là phần LLM, bước 5 dùng lại khối lọc đã có.

### Bước 1. Dựng bản đồ ứng dụng (không dùng LLM)
Phân tích AST toàn bộ repo, dựng đồ thị lời gọi, gắn nhãn cho mỗi hàm. Với lời gọi không giải được chắc chắn thì đánh dấu "mơ hồ", không đoán.

### Bước 2. Chọn các tuyến cần lần theo (không dùng LLM)
Từ danh mục, tìm mọi cặp (điểm vào, điểm nguy hiểm) có đường đi trên đồ thị trong giới hạn số bước nhảy. Cả những cặp chỉ đi được qua lời gọi mơ hồ cũng được giữ, gắn nhãn "cần agent xác nhận". Xếp hạng tuyến theo loại lỗi nghiêm trọng và độ dài đường đi. Mục đích là giới hạn số tuyến để chi phí tính được trước.

### Bước 3. Agent lần theo (LLM)
Cho mỗi tuyến, agent chạy vòng đọc và suy luận có ngân sách bước và token. Mỗi bước, agent chọn một thao tác: đọc hàm, xem ai gọi, xem hàm gọi gì, cắt lùi luồng dữ liệu tại một dòng, tìm theo mẫu. Điều ép buộc quan trọng:
- Agent phải ghi **hồ sơ đường đi**: danh sách các chặng, mỗi chặng gồm vị trí, dữ liệu đang ở dạng gì, và biến đổi gì xảy ra ở đó (gán, nối chuỗi, lọc, mã hóa, kiểm tra điều kiện).
- Muốn kết luận có lỗ hổng, hồ sơ phải đi từ điểm vào đến điểm nguy hiểm không đứt đoạn và nêu rõ vì sao không có chặng nào làm sạch được.
- Muốn kết luận không có lỗ hổng, phải chỉ ra chặng làm sạch hoặc điều kiện chặn, kèm vị trí.
- Hết ngân sách mà chưa đủ thì kết luận "chưa rõ", chuyển người xem, không bao giờ kết luận có lỗi vì mệt.

### Bước 4. Kiểm tra đường lần theo (không dùng LLM)
Đây là hàng rào chống bịa. Mỗi giả thuyết phải qua các kiểm tra bằng mã:
- Mọi vị trí trong hồ sơ có thật, đúng file đúng dòng.
- Mỗi cặp chặng liền nhau có quan hệ thật: hàm trước gọi hàm sau, hoặc biến ở chặng trước thực sự chảy vào chặng sau theo phân tích AST.
- Điểm vào thực sự đọc dữ liệu từ bên ngoài, điểm nguy hiểm thực sự là thao tác nguy hiểm theo danh mục.
- Chặng bị agent gọi là "không làm sạch" không khớp với mẫu làm sạch đã biết của loại lỗi đó.

Giả thuyết trượt kiểm tra bị hạ xuống "chưa rõ" kèm lý do, hoặc cho agent một lượt sửa. Không bị xóa im lặng, để biết agent bịa bao nhiêu.

### Bước 5. Thẩm tra và xuất kết quả
Giả thuyết qua bước 4 đi qua khối lọc hiện có (LLM đơn, hoặc S5 nếu ca chưa chắc), như một cảnh báo thường. Kết quả xuất theo định dạng SARIF với luồng mã (code flow) mang đúng hồ sơ đường đi, nên người xem trong công cụ chuẩn thấy được từng chặng. Đây cũng là đóng góp trình bày được: kết quả có thể kiểm chứng từng bước.

## 4. Cách đo

Đo trên lỗ hổng thật, không đo trên dữ liệu tổng hợp.

**Bộ dữ liệu.** Chọn các dự án Python có CVE đã được vá và có bản ghi cho biết commit vá. Với mỗi CVE lấy hai phiên bản: ngay trước khi vá và ngay sau khi vá.

**Đo gì:**
- **Tìm được CVE:** agent báo lỗ hổng trong hàm hoặc file mà bản vá sửa, đúng loại lỗi. Đây là số chính (Recall trên CVE thật).
- **Cặp trước/sau vá:** cùng báo cáo đó phải biến mất hoặc đổi trạng thái trên bản đã vá. Báo cáo vẫn còn nguyên sau khi vá là dấu hiệu agent đoán trúng vì lý do sai. Cách đo này giảm nguy cơ tính nhầm.
- **Nhiễu:** số báo cáo khác trên bản trước vá nằm ngoài chỗ được vá. Có thể là lỗi thật chưa có CVE, nên mẫu báo cáo nhiễu phải được người xem lại, không tự coi là sai.
- **So với đường chuẩn:** Semgrep thô, và Semgrep cộng khối lọc hiện tại, trên đúng các snapshot đó.
- **Chi phí:** token và thời gian trên mỗi dự án.
- **Tỉ lệ bịa:** phần giả thuyết trượt bước 4.

**Kỷ luật đo:** chia các dự án thành tập luyện và tập thi trước khi chạy. Chỉnh giới hạn số bước nhảy, ngân sách bước, cách xếp hạng tuyến trên tập luyện. Tập thi chạy đúng một lần với cấu hình đã khóa.

**Cỡ mẫu.** Đề xuất khoảng 40 CVE, chia 15 luyện và 25 thi. Với cỡ mẫu này khoảng tin cậy sẽ rộng; báo cáo phải nói rõ thay vì khẳng định chắc.

**Rủi ro lớn nhất khi đo: mô hình đã thuộc CVE.** Nhiều CVE nổi tiếng nằm trong dữ liệu huấn luyện, nên mô hình có thể "nhớ" chứ không phải "lần ra". Cách giảm: ưu tiên CVE công bố sau thời điểm kiến thức của mô hình, ghi ngày công bố của từng CVE, báo cáo kết quả riêng cho nhóm CVE công bố muộn, và dùng cặp trước/sau vá như đã nói. Thời điểm kiến thức của Qwen3.8-27B cần xác nhận lại từ nguồn chính thức, mình chưa kiểm.

## 4b. Hai bộ đo, và ưu tiên 1-day

Quyết định ngày 19/11: làm 1-day trước, nhưng vẫn phải chấm được trên OWASP Python để so với toàn bộ số đo đã có.

| | OWASP Python | VulnGym |
|---|---|---|
| Vai trò | Bộ đo chính để so với phần lọc cũ, và để kiểm tra từng nhánh thử bỏ thành phần | Bộ đo thực tế: lỗ hổng thật, công bố sau thời điểm kiến thức của mô hình |
| Đầu vào của agent | Một thư mục mã, không có mô tả (chế độ mù, gần 0-day) | Repo ở commit có lỗi, kèm mô tả cảnh báo (1-day) nếu nhiệm vụ cho phép |
| Cách chấm | Cùng bộ chấm hiện có, cùng tập thi 254 cảnh báo | Tập lệnh chấm của VulnGym (Recall) cộng phần đo nhiễu tự làm |
| Câu hỏi trả lời được | Trong 218 lỗi thật mà Semgrep bỏ sót ở tập thi (322 lỗi thật, Semgrep bắt 104), agent lần theo tìm thêm được bao nhiêu và kèm bao nhiêu cảnh báo sai? | Agent định vị đúng điểm vào, thao tác nguy hiểm và đường đi trên lỗ hổng thật được bao nhiêu? |

**Kết quả xem dữ liệu VulnGym (đã tải hai tệp bản ghi, 1,9 MB, về `D:/aegis_work/vulngym_data`; chưa clone repo nào):**
- 408 bản ghi, 184 cảnh báo, 23 repo, đều đã được người kiểm tra. Mô tả từng chặng viết bằng tiếng Trung.
- **Phần lớn là TypeScript:** trong các đường dẫn tệp của bản ghi có 302 tệp `.ts` so với 74 tệp `.py` và 19 tệp `.go`. Riêng repo openclaw chiếm 196 bản ghi (48%).
- **68% bản ghi thuộc loại "logic nghiệp vụ"** (278/408), loại mà thiết kế này chủ động không làm.
- **Phần dùng được cho Python rất nhỏ:** 26 cảnh báo mà mọi tệp đều là Python (thêm 4 cảnh báo lẫn Python và ngôn ngữ khác), thuộc khoảng 12 repo (NeMo, langflow, mlflow, fastmcp, adk-python, airflow, langchain-core, onnx, AutoGPT, nltk, litellm, open-webui). Chỉ **13 cảnh báo** có entry thuộc loại luồng dữ liệu (giải tuần tự hóa, chèn mã, duyệt đường dẫn, SSRF, chèn mẫu, chèn lệnh).
- Hệ quả: với 13 cảnh báo thì khoảng tin cậy rất rộng, không đủ làm số liệu chính. Dùng VulnGym phần Python như **kiểm tra thực tế và các ca nghiên cứu**, còn số liệu định lượng chính vẫn là OWASP Python. Muốn có bộ thực tế đủ lớn thì phải hỗ trợ TypeScript (bộ phân tích cú pháp JavaScript/TypeScript đã cài sẵn) hoặc tìm thêm nguồn Python, nhưng cả hai đều ngoài phạm vi "Python trước".

Đầu ra của agent là cảnh báo có tệp, dòng và loại lỗi, cùng định dạng như hiện nay. Nhờ đó cùng một bộ chấm dùng được cho cả hai bộ đo, và kết quả của agent đặt cạnh S0, S1, S5 trong một bảng.

Các nhánh thử bỏ thành phần ở RQ3 chạy trên OWASP Python trước vì rẻ và nhanh. Chỉ nhánh tốt nhất và các nhánh chuẩn mới chạy trên VulnGym.

## 5. Phạm vi và những gì không làm

- Python trước. Ngôn ngữ khác chỉ khi có số đo.
- Chỉ các loại lỗi dựa trên luồng dữ liệu: chèn lệnh, chèn SQL, duyệt đường dẫn, XSS, giải tuần tự hóa không an toàn, SSRF. Không làm lỗi logic nghiệp vụ, lỗi phân quyền, lỗi cấu hình.
- Không chạy mã của dự án đích, không sinh khai thác. Chỉ đọc mã tĩnh. Kiểm chứng bằng chạy thử để hướng phát triển.
- Không chép mã hay lời nhắc từ DeepAudit và Shannon (giấy phép AGPL-3.0), chỉ học ý tưởng. Những gì nhóm biết về các hệ thống này lấy từ báo cáo tuần trước, chưa đọc lại nguồn; nên đọc trước khi chốt.
- Không thêm hội đồng tranh luận.

## 6. Rủi ro kỹ thuật

| Rủi ro | Cách xử lý |
|---|---|
| Python động: lời gọi qua đối tượng, decorator, framework làm đồ thị lời gọi thiếu | Đánh dấu cạnh mơ hồ, cho agent tìm theo mẫu để lấp; đo tỉ lệ tuyến mất vì đồ thị thiếu |
| Repo lớn, số tuyến bùng nổ | Giới hạn bước nhảy, xếp hạng, ngân sách cứng mỗi repo; ghi số tuyến bị bỏ để biết đã cắt gì |
| Agent bịa đường đi | Bước 4 kiểm tra bằng mã; đo tỉ lệ bịa như một chỉ số |
| Báo động giả tràn ngập | Bước 5 lọc; ca chưa chắc chuyển người xem |
| Model đã thuộc CVE | Xem mục 4 |
| Chi phí | Ước tính trước từ số tuyến; chạy thử trên 2 dự án để chốt trước khi chạy cả bộ |

## 7. Kế hoạch bốn tuần

| Tuần | Việc | Dừng khi |
|---|---|---|
| 9 | Đồ thị lời gọi thật, danh mục điểm vào và nguy hiểm, bước chọn tuyến. Thử trên OWASP Python xem tuyến có bao phủ các lỗi thật Semgrep bỏ sót không | Bước chọn tuyến không bao phủ nhiều hơn Semgrep thì sửa đồ thị trước khi làm tiếp |
| 10 | Vòng lần theo của agent và bước kiểm tra đường đi. Dựng bộ CVE (xem mục 8) | Tỉ lệ bịa quá cao trên OWASP thì sửa bước 3 và 4 |
| 11 | Chỉnh trên tập luyện CVE, rồi khóa cấu hình và chạy tập thi một lần | Không hơn Semgrep trên tập luyện thì dừng và báo thẳng |
| 12 | Viết báo cáo, so sánh với phần lọc cũ | |

## 8. Việc cần bạn quyết trước khi làm tiếp

1. **Tải dữ liệu VulnGym.** Trước hết chỉ tải tệp bản ghi (điểm vào, thao tác nguy hiểm, đường đi) để xem ngôn ngữ và số repo dùng được cho Python. Chỉ clone repo sau khi bạn duyệt danh sách cụ thể kèm dung lượng.
2. **Thầy có chấp nhận đổi đóng góp chính** từ phần lọc sang tìm lỗi bằng lần theo mã không? Nếu không, nên giữ phần lọc làm chính và coi hướng này là mở rộng.
3. **Có đọc lại nguồn DeepAudit, AgentGG, Shannon** để chỉ ra cụ thể chỗ nào nên làm theo trước khi code không (chi phí khoảng một buổi).

## 9. Kết quả bước 1 và 2 trên OWASP Python (19/11/2026)

Đã viết bản đồ ứng dụng và bước chọn tuyến, chưa có LLM. Danh mục điểm vào và nguy hiểm được chỉnh **chỉ trên tập luyện** (343 case), khóa lại, rồi chạy tập thi (887 case, 322 lỗi thật) **đúng một lần**. Danh mục dựa trên API của thư viện phổ biến, không dùng tên biến hay cấu trúc riêng của benchmark.

**Một case thật được tính là "được phủ"** khi có ít nhất một tuyến ở đúng tệp với đúng loại lỗi của case đó.

| | Tập luyện | Tập thi |
|---|---|---|
| Lỗi thật được phủ | 130/130 (100%) | 314/322 (98%) |
| Trong số lỗi thật Semgrep bỏ sót | 80/80 | 212/218 (97%) |
| Semgrep tự bắt được | 50/130 (38%) | 104/322 (32%) |
| Tuyến đúng loại lỗi mỗi tệp | 1,52 | 1,49 |
| Tệp giả có tuyến (không phải lỗi thật) | 114/213 | 312/565 |

**Cách đọc các số này cho đúng:**
- Đây là Recall của bước đề cử tuyến, chưa phải Recall của hệ thống. Nó cho biết trần: nếu các bước sau không loại nhầm thì Recall đầu-cuối có thể lên tới 0,975 thay vì 0,323 của Semgrep.
- Độ chính xác của riêng bước này khoảng 0,50 (314 thật trên 626 tệp có tuyến đúng loại lỗi), so với tỉ lệ nền 0,36. Phần phân biệt thật và giả là việc của agent lần theo, chưa làm.
- **Khoảng một nửa phần "phủ thêm" đến từ hai loại lỗi dùng API, không cần luồng dữ liệu:** băm yếu và số ngẫu nhiên yếu (123 trong 212 ca Semgrep bỏ sót). Bộ luật Semgrep đang dùng không có luật cho hai loại này, nên đây là chuyện danh mục chứ không phải khả năng suy luận. Ở hai loại đó danh mục phân biệt được hoàn toàn (0 tệp giả có tuyến). Phần còn lại, 89 ca, thuộc các loại cần luồng dữ liệu: XPath 27, duyệt đường dẫn 23, ranh giới tin cậy 14, XSS 14, LDAP 8, chuyển hướng 3.
- **Với các loại cần luồng dữ liệu, bước này gần như không phân biệt được thật và giả:** gần như mọi tệp giả cũng có tuyến (ví dụ XSS 40/40, duyệt đường dẫn 76/76), vì các case giả được thiết kế để dữ liệu nhìn như chảy tới điểm nguy hiểm nhưng bị đổi giá trị trước đó. Đây đúng là chỗ agent phải làm việc.
- Gợi ý dữ liệu nhiễm (theo dõi thô) không loại thêm tuyến thật nào trên cả hai tập, nên chỉ dùng để xếp hạng.

**Chỗ còn thiếu, đã biết:** 8 ca XPath trên tập thi không được phủ vì danh mục thiếu một API biên dịch truy vấn XPath của thư viện lxml. Mình **không sửa** sau khi nhìn tập thi để giữ kết quả sạch; nếu thêm vào thì phải ghi rõ là sửa sau, và chỉnh lại trên tập luyện. Hạn chế khác: đồ thị lời gọi vẫn xấp xỉ (nhiều lời gọi đối tượng không giải được: khoảng 9.100 không giải được so với 2.800 giải được trên toàn bộ benchmark), và chỉ Python.

**Việc kế tiếp:** đưa các tuyến này qua khối lọc hiện có (S1, S5) để đo Recall và Precision đầu-cuối, rồi mới viết vòng agent lần theo cho các tuyến cần luồng dữ liệu.

## 10. Kết quả đầu-cuối: tuyến đề cử rồi S1 lọc (19/11/2026)

Cùng cấu hình lọc với lần đo Semgrep + S1 (sổ tay bật, 8192 token, nhiệt độ 0), chỉ khác nguồn cảnh báo. Mỗi (test case, loại lỗi) lấy tuyến xếp hạng cao nhất làm một cảnh báo. Tập luyện chạy trước để kiểm tra đường chạy, tập thi chạy một lần với mã đã khóa. Ghi chú: lần chạy đầu dừng ở 270/626 do sự cố không rõ nguyên nhân (mã thoát 4, không có thông báo lỗi), được chạy lại đúng cấu hình, các câu trả lời đã xong dùng lại từ bộ nhớ đệm. Khoảng tin cậy 95% bootstrap lấy lại mẫu theo toàn bộ 887 case, kể cả case không có tuyến.

| Tập thi (887 case, 322 lỗi thật) | Precision | Recall đầu-cuối | F1 |
|---|---|---|---|
| Semgrep thô | 0,409 | 0,323 | 0,36 |
| Semgrep + S1 | 0,671 | 0,323 | 0,44 |
| Semgrep + S5 (θ = 0,8) | 0,703 | 0,323 | 0,44 |
| Tuyến đề cử, không lọc | 0,502 (0,46–0,54) | 0,975 (0,96–0,99) | 0,66 |
| **Tuyến đề cử + S1** | **0,764 (0,72–0,81)** | **0,947 (0,92–0,97)** | **0,85** |

Tập luyện (343 case): Precision 0,814, Recall 0,977. Hai tập cho cùng hướng.

**Cách đọc cho đúng:**
- Recall tăng từ 0,323 lên 0,947 là kết quả chắc: khoảng tin cậy không chạm nhau. Precision cao hơn mốc Semgrep + S1 (0,764 so với 0,671), nhưng hai quần thể cảnh báo khác nhau và chưa tính khoảng tin cậy cho mốc cũ, nên chưa kết luận Precision hơn.
- **Hai nhóm kết quả khác bản chất.** Lỗi dùng API (băm yếu, số ngẫu nhiên yếu, cookie không secure): 138 lỗi thật, 138 được giữ, 0 cảnh báo giả, nhưng đây là phép khớp theo luật chứ không phải suy luận. Lỗi cần luồng dữ liệu: 167 trong 184 lỗi thật được giữ (Recall 0,91, so với Semgrep thô 0,48 trên cùng nhóm) và Precision chỉ 0,64 (167 thật, 94 giả được giữ). Phần luồng dữ liệu mới là phần đáng nói về suy luận.
- Toàn bộ 9 lỗi thật bị S1 loại nhầm đều thuộc một loại: ranh giới tin cậy (chỉ giữ 5/14). S1 chưa từng gặp loại này trước đây vì Semgrep bỏ sót cả 14 ca. Đọc lý do của S1 thì mô hình hiểu nhầm số hiệu CWE-501 thành "lộ thông tin nhạy cảm" (một tên CWE khác) rồi kết luận "không có dữ liệu nhạy cảm nên không phải lỗi". Nghĩa là lỗi nằm ở cách ta đưa loại lỗi vào lời nhắc (chỉ có số CWE, không có tên và định nghĩa), không hẳn ở khả năng của mô hình. Cách sửa đúng: đưa tên và định nghĩa CWE vào hồ sơ cảnh báo, chỉnh trên tập luyện rồi mới đo lại tập thi. **Chưa làm**, để không chỉnh sau khi đã nhìn tập thi.
- 8 lỗi thật còn lại không được đề cử (XPath, thiếu API trong danh mục, mục 9). Cộng với 9 lỗi bị loại, Recall 305/322.
- Kết quả giữa hai lần chạy tập luyện lệch khoảng 3 kết luận trên 244 dù nhiệt độ bằng 0 (máy chủ không tất định hoàn toàn); báo cáo cần ghi độ dao động này.
- 5,1% câu trả lời của S1 không đọc được (giống lần đo trước), tính như giữ lại để người xem.
- Chưa đo S5 cho tuyến mới (cần S3 trên các ca chưa chắc). Chưa đo vòng agent lần theo: kết quả này là **bản đề cử bằng phân tích tĩnh cộng bộ lọc hiện có**, chưa phải agent.

**Hệ quả cho hướng đi:** phần agent lần theo cần tập trung vào các ca cần luồng dữ liệu mà S1 vẫn giữ nhầm: duyệt đường dẫn (giữ 32/76 ca giả), XPath (26/96), chuyển hướng (8/16), chèn mã (9/25). Đó là nơi đo được agent hơn S1 hay không.

## 11. Sửa lời nhắc: thêm tên và định nghĩa loại lỗi (19/11/2026)

Nguyên nhân 9 lỗi thật bị loại nhầm ở mục 10 là lời nhắc chỉ có số hiệu CWE. Bản sửa: mỗi cảnh báo mang thêm một dòng nêu tên và định nghĩa ngắn của loại lỗi (16 loại). Bản sửa này **khởi nguồn từ việc đã đọc kết quả tập thi** nên được ghi rõ là bản sửa sau; chỉnh và kiểm tra chỉ trên tập luyện.

Tập luyện (343 case, 130 lỗi thật), cùng tuyến đề cử, cùng S1:

| | Trước | Sau |
|---|---|---|
| Precision | 0,814 | 0,828 (0,77–0,89) |
| Recall đầu-cuối | 0,977 | 1,000 |
| Ranh giới tin cậy, lỗi thật được giữ | 1/4 | 4/4 |
| Ranh giới tin cậy, ca giả bị giữ | 0/3 | 0/3 |
| Câu trả lời không đọc được | 4,1% | 6,1% |

Các loại khác không đổi theo hướng xấu: không loại nào mất lỗi thật. Hạn chế: mẫu ranh giới tin cậy trên tập luyện chỉ có 4 lỗi thật, nên đây là bằng chứng nhỏ, và chênh lệch Precision nằm trong dao động giữa các lần chạy (đã quan sát lệch khoảng 3 kết luận trên 244 giữa hai lần chạy cùng cấu hình). Chưa đo lại tập thi; cần đo lại cả đường Semgrep + S1/S5 với lời nhắc mới để so sánh công bằng.

## 12. Định hướng nghiên cứu: tìm lỗi không cần mô tả từng CVE

### 12.1 Câu hỏi và ranh giới tuyên bố

Mục tiêu nghiên cứu không phải viết một luật hoặc hướng dẫn riêng cho từng CVE. Câu hỏi là: **khi chỉ nhận toàn bộ mã nguồn Python và một yêu cầu rà soát bảo mật chung, agent có thể tự phát hiện, lần theo và đưa ra bằng chứng cho lỗ hổng ở cấp kho mã hay không?** Trong lượt tìm kiếm, agent không được cung cấp mã CVE, mô tả bản vá, vị trí lỗi, loại CWE cụ thể hay luật được viết riêng cho ca đó.

Không nên tuyên bố công cụ tìm được mọi lỗ hổng. Không gian lỗi bảo mật không hữu hạn trong một danh mục thực tế, ngữ cảnh triển khai có thể quyết định khả năng khai thác, và mô hình có thể bỏ sót hoặc suy luận sai. Tuyên bố có thể kiểm chứng là mức tổng quát hóa trên những dự án, loại lỗi và thời điểm công bố đã tách khỏi quá trình phát triển.

### 12.2 Phân biệt kiến thức chung với luật theo từng lỗi

Hướng dẫn của agent nên mô tả mục tiêu rà soát, cách dùng công cụ đọc mã, yêu cầu trích dẫn bằng chứng và cách tự bác bỏ giả thuyết. Đây là quy trình chung, không phải bộ mô tả từng lỗ hổng đã biết. Phân tích tĩnh hiện có vẫn hữu ích để dựng đồ thị lời gọi, truy vết giá trị, tìm ranh giới tin cậy và kiểm tra vị trí; danh mục điểm vào và điểm nguy hiểm được xem là một nguồn gợi ý có giới hạn, không phải danh sách đầy đủ quyết định agent được phép tìm gì.

Một kiến trúc nghiên cứu có thể tách bốn vai trò: (1) khảo sát dự án và xác định bề mặt tiếp xúc; (2) lập giả thuyết rủi ro từ những bất thường trong mã; (3) thu thập thêm mã liên quan theo yêu cầu của giả thuyết; (4) thẩm tra độc lập luồng dữ liệu, điều kiện bảo vệ, khả năng tiếp cận và bằng chứng ngược. Agent được phép bắt đầu từ điểm đáng ngờ do chính nó tìm ra, không chỉ từ điểm nguy hiểm có sẵn trong danh mục. Mỗi phát hiện phải liên kết đến bằng chứng mã kiểm tra được; trường hợp thiếu bằng chứng được giữ ở trạng thái chưa chắc.

DeepAudit mô tả quy trình nhiều agent gồm khảo sát, phân tích và xác minh trong môi trường thử nghiệm; tài liệu của dự án cũng liệt kê các họ lỗi mà hệ thống tập trung hỗ trợ. Shannon mã nguồn mở ghép phân tích mã với kiểm thử khai thác trên ứng dụng đang chạy, và chỉ đưa vào báo cáo lỗi có bằng chứng khai thác tái lập được. Đây là hai hướng tham khảo cho tổ chức điều tra và xác minh, nhưng khác phạm vi với Aegis SAST tĩnh; không nên so sánh trực tiếp số liệu hay khẳng định tương đương chỉ từ mô tả tính năng. Tham khảo [DeepAudit](https://github.com/lintsinghua/DeepAudit) và [Shannon](https://github.com/KeygraphHQ/shannon).

### 12.3 Thiết kế đánh giá mù và không tối ưu theo tập thi

Với mỗi dự án, chuẩn bị hai ảnh chụp mã: trước vá và sau vá. Người vận hành nạp mã nguồn, chạy rà soát chung và lưu báo cáo trước khi mở thông tin CVE, bản vá hoặc vị trí lỗi cho người chấm. Sau đó, người chấm đối chiếu báo cáo với bản vá và đánh giá thủ công xem phát hiện có đúng nguyên nhân, đúng luồng và có bằng chứng đủ hay không. Báo cáo còn nguyên trên bản đã vá được tính là chưa phân biệt được bản an toàn; báo cáo khác ngoài vùng vá được xem xét riêng, không tự động gán là báo nhầm vì có thể là lỗi chưa công bố.

Không thêm luật, gợi ý hoặc ví dụ riêng theo từng ca kiểm tra. Chia tập theo dự án, tránh để các phiên bản của cùng dự án xuất hiện ở cả tập phát triển và tập đánh giá cuối. Ưu tiên lỗi công bố sau mốc kiến thức của mô hình nếu xác định được mốc đó. OWASP Benchmark được dùng như phép đo chuẩn hóa bổ sung, không làm mục tiêu duy nhất của agent; tập thi OWASP chỉ chạy một lần sau khi khóa mã và cấu hình.

So sánh tối thiểu ba cấu hình trên cùng dự án: phân tích tĩnh hiện có; LLM điều tra mã mà không nhận luật riêng theo CVE; và agent được dẫn hướng bởi đồ thị mã cùng bước thẩm tra độc lập. Báo cáo độ chính xác và độ phủ theo CVE, độ chính xác vị trí, tỷ lệ phân biệt được cặp trước/sau vá, số cảnh báo ngoài vùng vá đã được con người phân loại, tỷ lệ giả thuyết thiếu căn cứ, thời gian và chi phí. Cần công bố số dự án, số CVE, cách chọn mẫu, khoảng tin cậy và mọi trường hợp không thể chấm.

Ba cặp mã trong thí điểm hiện tại chỉ chứng minh quy trình đọc và đối chiếu có thể chạy; chúng không phải phép đo mù vì các lát mã được chọn theo chú giải có sẵn, và một trường hợp còn được bổ sung mã của thành phần liên quan cho lượt LLM. Không dùng kết quả đó làm bằng chứng rằng agent đã tự phát hiện lỗ hổng chưa biết trước. Trước khi đưa ra kết luận tổng quát, cần xây dựng một tập gồm nhiều dự án độc lập, khóa tiêu chí chấm trước khi chạy và công bố toàn bộ ca bỏ sót cùng ca báo nhầm đã được người đánh giá xác nhận.
