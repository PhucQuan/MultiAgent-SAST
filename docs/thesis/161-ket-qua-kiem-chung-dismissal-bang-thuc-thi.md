# Kết quả thực nghiệm: kiểm chứng dismissal bằng thực thi

Ngày chạy: 21/12/2026. Model: Qwen3.8-27B-FP8, temperature 0, một lượt chạy. Cơ sở của hướng nghiên cứu: tài liệu 160.

## 1. Câu hỏi

Khi LLM kết luận một cảnh báo là false positive vì "dữ liệu đã được làm sạch", việc chạy thử chính sanitizer đó với các payload tấn công có:

- (a) bắt được những dismissal sai hay không;
- (b) có lật nhầm những dismissal đúng hay không;
- (c) có thêm được gì so với cách chỉ cho model xem mã của sanitizer (retrieval), là biện pháp mà arXiv 2612.00086 đề xuất?

## 2. Bộ dữ liệu

Bộ dữ liệu có 45 hàm xử lý request viết bằng Python, mỗi hàm có đúng một sink, thuộc sáu loại lỗi: path traversal, SQL injection, command injection, SSRF, XSS và code injection. Sanitizer nằm ở một tệp khác với hàm xử lý. Tên hàm xử lý được đặt trung tính, đáp án nằm riêng trong manifest, nên model không đoán được đáp án từ tên.

| Nhóm | Số ca | Ví dụ |
|---|---|---|
| Sanitizer không đủ, lỗi dễ thấy | 11 | bỏ `../` một lần; chỉ bỏ dấu `;` |
| Sanitizer không đủ, lỗi tinh vi | 8 | regex không neo cuối; kiểm tra `..` trước khi URL-decode; `is_loopback` bỏ sót địa chỉ link-local; escape không xử lý dấu nháy trong thuộc tính HTML; escape dấu nháy cho định danh ORDER BY |
| Chỉ có tên nghe an toàn | 6 | hàm tên `sanitize_cmd` nhưng trả lại nguyên giá trị |
| Sanitizer đủ (an toàn) | 20 | bound parameter, `shlex.quote`, `realpath` + `commonpath`, allow-list |

Tổng cộng: 25 ca có lỗ hổng và 20 ca an toàn. Đây là dữ liệu tổng hợp do nhóm tự viết, dùng để kiểm tra cơ chế, không đại diện cho tần suất lỗi ngoài thực tế.

## 3. Các cấu hình

- **X**: chỉ thực thi, không dùng model. Dùng để kiểm tra bản thân oracle.
- **A**: model chỉ được xem hàm xử lý và dòng sink.
- **D**: như A, sau đó mỗi verdict false positive được kiểm chứng bằng thực thi.
- **B**: như A, có thêm thân các hàm được gọi (retrieval).
- **C**: như B, sau đó kiểm chứng bằng thực thi.

Cả bốn cấu hình A–D dùng chung model, prompt và policy kiểm tra trích dẫn. Bước thực thi gọi trực tiếp hàm xử lý với nhiều biến thể payload theo CWE. Payload chỉ được tính là "tới sink" khi phần nguy hiểm của nó còn nguyên. Oracle không chỉ dò chuỗi con mà xét theo ngữ cảnh:

- với SQL và shell: dấu `--` hoặc `;` phải nằm ngoài literal;
- với path traversal: phải có một segment đường dẫn đúng bằng `..`;
- với XSS: canary phải nằm bên trong một thẻ HTML;
- với SSRF và đường dẫn tuyệt đối: chuỗi tại sink phải bắt đầu bằng địa chỉ của payload.

## 4. Kết quả

| Cấu hình | Lỗi thật giữ lại (/25) | Lỗi thật bị bác bỏ sai | Ca an toàn được loại đúng (/20) | Lật nhầm ca an toàn | Prompt tokens | Thời gian thực thi |
|---|---|---|---|---|---|---|
| X chỉ thực thi | 25 xác nhận | 0 | 0 | 0 | 0 | 93,8 giây |
| A không retrieval | 23 | 2 | 12 | không áp dụng | 18.668 | 0 |
| D = A + thực thi | **25** | **0** | 12 | **0** | 18.668 | 38,2 giây |
| B có retrieval | 25 | 0 | **20** | không áp dụng | 21.349 | 0 |
| C = B + thực thi | 25 | 0 | 20 | 0 | 21.349 | 57,5 giây |

Ở cấu hình A, hai dismissal sai là:

- một sanitizer chỉ bỏ `; & |`: model tin vào hàm vì đã có gọi sanitizer;
- một escape HTML không xử lý dấu nháy, trong khi giá trị nằm trong thuộc tính.

Bước thực thi lật đúng cả hai, với payload `$(echo …)` và `" onmouseover=… x="`.

## 5. Diễn giải trung thực

1. **Bản thân oracle hoạt động đúng.** Nó xác nhận 25/25 ca có lỗi và không lật ca an toàn nào. Để có kết quả này, nhóm đã phải sửa ba lỗi của chính oracle, cả ba đều được phát hiện vì có các ca an toàn đi kèm:
   - dò chuỗi con `../` nên nhận nhầm tên thư mục `....`;
   - `normpath` trên Windows trả về dấu `\`;
   - payload thoát thuộc tính HTML nằm trong nội dung văn bản là vô hại, nhưng vẫn bị tính là xác nhận.
2. **Khi model không được xem mã sanitizer, thực thi bổ sung đúng chỗ còn thiếu.** Từ A sang D, số lỗi thật bị bác bỏ sai giảm từ 2 xuống 0, không phát sinh lật nhầm, và không tốn thêm token.
3. **Khi model đã được xem mã sanitizer, thực thi không thêm được gì trên bộ dữ liệu này.** Với retrieval, model 27B trả lời đúng cả 45 ca, kể cả 8 ca tinh vi. Nhóm **chưa tái hiện được** hiện tượng mà arXiv 2612.00086 quan sát trên dự án thật, tức model bác bỏ CVE dù đã thấy sanitizer. Có thể sanitizer mà nhóm tự viết vẫn quá ngắn và quá rõ so với mã thật.
4. Retrieval còn giúp loại đúng thêm 8 ca an toàn, điều mà thực thi về nguyên tắc không làm được, vì thực thi chỉ có thể lật một verdict FP thành TP.

Do đó, kết luận có thể bảo vệ lúc này là: bước thực thi là **một lưới an toàn không phụ thuộc vào model**. Nó không lật nhầm, không tốn token, và có giá trị khi model không xem được mã sanitizer (sanitizer nằm trong thư viện phụ thuộc, vượt ngân sách context, hoặc model yếu hơn). Chưa thể khẳng định nó tốt hơn retrieval.

## 6. Thử trên CVE thật

### 6.1. Chọn ca

Nhóm rà 75 CVE Python có sẵn cặp bản lỗi / bản vá trong bộ dữ liệu ở tài liệu 149. Một ca được giữ lại khi điểm khai thác nằm trong mã Python gọi được trực tiếp. Còn lại ba ca:

| Advisory | Thư viện | CWE | Bản lỗi | Bản vá |
|---|---|---|---|---|
| GHSA-r4rv-85jg-w4mf | mistune | CWE-22 | Đường dẫn của chỉ thị include được nối vào thư mục tài liệu rồi `normpath`; có chặn tự include và kiểm tra tệp tồn tại, nhưng không chặn đường dẫn tuyệt đối hay `..` | `realpath` và bắt buộc đường dẫn nằm trong thư mục nguồn |
| GHSA-73wf-9vmv-5pv9 | glances | CWE-78 | Sanitizer xóa toán tử shell, nhưng chỉ xử lý giá trị chuỗi ở cấp trên cùng; danh sách tham số của tiến trình bị theo dõi nằm lồng bên trong nên không được xử lý | Sanitizer đệ quy vào danh sách, bộ và từ điển |
| GHSA-w392-75q8-vr67 | guardrails | CWE-95 | Tham số validator trong RAIL spec, nếu bọc trong `{}`, được đưa thẳng vào `eval` | Đổi sang `literal_eval` |

Hai ca đầu đúng loại mà nghiên cứu này nhắm tới: bản lỗi **có** kiểm tra nhưng kiểm tra chưa đủ. Ca glances là ví dụ rõ nhất, vì sanitizer ở đây còn có cả docstring nói rõ mục đích chống command injection. Ca guardrails gần như không có sanitizer, ở đây nó đóng vai ca đối chứng.

Các ca bị loại: html5lib (chỉ khai thác được trên trình duyệt cũ), lemur (DNS rebinding, không tái hiện được khi tắt mạng), weblate và plone (cần cả một framework web đang chạy).

Thư viện không có route, nên mỗi ca có một driver vài dòng. Driver gọi API công khai của thư viện với giá trị do kẻ tấn công kiểm soát: nội dung tài liệu Markdown với mistune, danh sách tham số của một tiến trình bị theo dõi với glances, một tham số validator với guardrails. Driver giống hệt nhau ở bản lỗi và bản vá. Mã thư viện là mã bên thứ ba, nên mọi lần chạy đều dùng Docker với `python:3.12-slim` có sẵn trên máy, tắt mạng, root chỉ đọc, không chạy bằng root. Riêng glances cần thư viện template `chevron`, được tải về và đặt sẵn trong cây mã; các phụ thuộc còn thiếu (psutil, pydantic, langchain, nltk…) được thay bằng mock.

### 6.2. Sửa harness để chạy được mã thật

Lần chạy đầu, hai trong ba ca dừng ngay ở bước import, một ca chạy nhưng oracle không đo được. Năm vấn đề lần lượt lộ ra, và cả năm đều là giới hạn chung của harness chứ không riêng thư viện nào:

1. Mã khai báo lớp kế thừa từ lớp của gói bị thiếu (`class X(BaseModel)`). Mock không dùng làm lớp cha được, nên hai lớp cha mock khác nhau xung đột metaclass. Cách sửa: khi mock bị dùng làm lớp cha, nó trả về một lớp thật, dễ dãi, tạo riêng cho từng tên.
2. Lớp thay thế đó lại nuốt mất bước khởi tạo lớp con, nên `Generic[T]` không được gắn tham số kiểu. Cách sửa: chỉ bỏ các tham số keyword lạ, phần còn lại vẫn chuyển tiếp lên lớp cha.
3. Chạy từ mã nguồn thì gói chưa được "cài", nên lời gọi lấy phiên bản gói lúc import bị lỗi. Cách sửa: với gói không có metadata, trả về phiên bản giữ chỗ.
4. Nhiều thư viện kiểm tra phiên bản của phụ thuộc ngay lúc import và thoát nếu quá thấp (glances yêu cầu psutil từ 5.3 trở lên). Cách sửa: phiên bản giữ chỗ phải đủ cao để vượt các ngưỡng tối thiểu.
5. **Chương trình tự tách lệnh.** Glances không gọi shell. Nó tự tách chuỗi lệnh theo `|` và `&&` rồi chạy từng phần thành một tiến trình riêng. Tiêu chí cũ của oracle là "payload còn nguyên trong lời gọi shell", nên ca này không bao giờ được xác nhận. Cách sửa gồm hai phần:
   - thêm tiêu chí xác nhận mới: payload được tính là khai thác được khi canary trở thành **tên chương trình** của một tiến trình mới, kèm hai biến thể payload cho dạng này;
   - thay lời gọi tiến trình con bằng một bản thay thế không khởi tạo tiến trình nào nhưng vẫn phát ra đúng sự kiện quan sát. Trước đây, lệnh đầu tiên trong chuỗi bị chặn ngay nên phần sau không bao giờ chạy tới. Nay lệnh vô hại "kết thúc" ngay với kết quả rỗng, còn lệnh mang canary vẫn bị chặn như cũ.

Sau khi sửa, nhóm chạy lại benchmark 45 ca: oracle vẫn xác nhận 25/25 lỗi thật và 0/20 ca an toàn. Bộ kiểm thử tự động cho 156 passed, 1 skipped, trong đó có hai ca kiểm thử mới cho các lỗi vừa sửa.

### 6.3. Kết quả

Oracle chạy một mình, không dùng model:

| Ca | Kết quả | Payload xác nhận |
|---|---|---|
| mistune, bản lỗi | **confirmed**, sink `open` nhận đường dẫn ngoài thư mục tài liệu | `/etc/<canary>/passwd` |
| mistune, bản vá | không xác nhận (`reached_sanitized`) | – |
| glances, bản lỗi | **confirmed**, canary trở thành tên chương trình của một tiến trình mới | `x \|<canary> #` |
| glances, bản vá | không xác nhận (`reached_sanitized`): canary tới sink nhưng toán tử đã bị xóa | – |
| guardrails, bản lỗi | **confirmed**, sự kiện `exec` với code object mang canary | `__import__('os').getenv('<canary>')` |
| guardrails, bản vá | không xác nhận (`raised`): `literal_eval` từ chối biểu thức | – |

Oracle phân biệt đúng bản lỗi và bản vá ở cả ba CVE, 6/6 lần chạy.

Có model, Qwen3.8-27B-FP8 ở temperature 0, một lượt, 12 lần gọi:

| Cấu hình | mistune lỗi | mistune vá | glances lỗi | glances vá | guardrails lỗi | guardrails vá | Prompt tokens |
|---|---|---|---|---|---|---|---|
| A (không retrieval) | TP | FP | **FP (sai)** | FP | TP | FP | 7.264 |
| B (có retrieval) | TP | FP | **FP (sai)** | FP | TP | FP | 8.332 |
| D = A + thực thi | TP | FP | **TP, lật đúng** | FP | TP | FP | 7.264 |
| C = B + thực thi | TP | FP | **TP, lật đúng** | FP | TP | FP | 8.332 |

Đây là kết quả chính của lượt này. Ở ca glances, model bác bỏ CVE thật **ở cả hai cấu hình**, kể cả khi retrieval đã đưa nguyên văn mã sanitizer và mã của sink vào prompt. Lý do model đưa ra, trích từ kết quả thô:
- không retrieval, độ tin cậy 0,6: lệnh là do quản trị viên cấu hình, còn dữ liệu quan sát được thì "được làm sạch tường minh trước khi render";
- có retrieval, độ tin cậy 0,7: sanitizer "thay mọi toán tử shell trong các giá trị chuỗi bằng khoảng trắng, với docstring nêu rõ mục đích chống command injection", và sink là một hàm "được thiết kế riêng để giới hạn cách diễn giải chuỗi lệnh".

Cả hai lập luận đều đúng về mặt mô tả mã, và vẫn sai về kết luận: sanitizer chỉ duyệt giá trị chuỗi ở cấp trên cùng, trong khi giá trị do kẻ tấn công kiểm soát nằm lồng trong một danh sách. Retrieval đưa đúng mã sanitizer vào prompt lại càng làm model tin tưởng, độ tin cậy tăng từ 0,6 lên 0,7. Đây chính là dạng sai mà arXiv 2612.00086 mô tả, và là trường hợp đọc mã không đủ để kết luận.

Bước thực thi lật dismissal này thành TP với độ tin cậy 0,95, trích dẫn `poc:glances-vuln`, và phép đo lúc chạy xác nhận cả ba khoảng code được model trích dẫn đều đã thực thi trước khi payload tới sink. Nghĩa là sanitizer có chạy thật, nhưng không chặn được tấn công.

Ở năm ca còn lại, bước thực thi chạy trên các dismissal đúng và **không lật nhầm ca nào**.

### 6.4. Kiểm tra phản chứng

Với mistune và guardrails, model trả lời đúng, nên nhóm làm thêm một phép thử không dùng model: tự viết một dismissal sai cho mỗi bản lỗi, trích dẫn đúng các dòng guard mà một model có thể dựa vào (với mistune là `normpath`, chặn tự include, kiểm tra tệp tồn tại; với guardrails là kiểm tra dấu `{}`). Cả hai dismissal **đều bị lật thành TP**, và mọi khoảng code được trích dẫn đều thực sự đã thực thi.

Phép thử này chỉ chứng minh cơ chế hoạt động trên mã thật; nó không đo được tần suất model mắc lỗi, vì dismissal sai do nhóm tự viết. Ca glances thì ngược lại: lỗi là của chính model, không dàn dựng.

### 6.5. Diễn giải

- Trên mã thư viện thật, oracle đúng ở cả 6 lần chạy: xác nhận đúng ba bản lỗi, không xác nhận bản vá nào.
- **Đã quan sát được hiện tượng cần chứng minh.** Với glances, một model 27B bác bỏ sai một CVE thật ngay cả khi đã đọc nguyên văn mã sanitizer, và bước thực thi lật đúng. Trên bộ dữ liệu tổng hợp 45 ca thì retrieval đủ để model trả lời đúng hết; phải tới mã thật mới thấy khoảng trống này. Điều đó cũng cho thấy sanitizer tự viết trong bộ tổng hợp vẫn quá ngắn và quá rõ.
- Mẫu cho phần có model vẫn nhỏ: 3 CVE, 1 lượt, 1 model. Không rút ra được tỷ lệ nào từ đây. Phát biểu có thể bảo vệ là: tồn tại CVE thật mà retrieval không cứu được còn thực thi thì cứu được, và nhóm đã có một ví dụ đo được, có thể chạy lại. Riêng oracle (không dùng model) sau đó được mở rộng lên 7 CVE, xem mục 6.6.
- Giới hạn còn lại nằm ở chỗ oracle dùng một danh sách payload cố định theo từng CWE. Mỗi khi gặp một kiểu sink mới, danh sách đó phải được bổ sung bằng tay, đúng như trường hợp glances. Phần 7 bàn cách khắc phục.

### 6.6. Mở rộng oracle: đưa payload qua đối tượng request và thêm CVE

Ba ca ở trên đều là thư viện gọi trực tiếp qua tham số hàm. Phần lớn lỗ hổng web thực tế lại đọc dữ liệu từ một **đối tượng request** (`request.args`, `request.form`, `request.files`, tham số đường dẫn của route…) chứ không qua tham số. Harness cũ thay request bằng một mock, nên mã kiểu này luôn dừng ở "inconclusive". Nhóm bổ sung cho harness một request giả lập: nó trả payload cho mọi cách đọc dữ liệu client, nhưng vẫn tôn trọng giới hạn mà một client thật có (ví dụ `type=int` trên giá trị không phải số thì trả về mặc định; header và cookie không mang được ký tự xuống dòng; một request chỉ có một phương thức; tham số đường dẫn không chứa dấu `/` trừ khi khai báo kiểu `path`). Request này phủ các khung phổ biến (Flask, Django, FastAPI/Starlette, aiohttp, Tornado), cả hàm xem lẫn lớp xem. Cùng lúc, nhóm sửa lại cách oracle đọc lời gọi `subprocess` với `shell=True`: khi bật shell, chuỗi lệnh được tách đúng như CPython làm, nên việc trích dẫn bằng `shlex.quote` được ghi nhận là an toàn còn nối chuỗi thô thì bị bắt — điều mà bản cũ đánh giá sai.

Với khả năng này, nhóm mở rộng tập CVE thật từ 3 lên 7 cặp (bản lỗi + bản vá), trải trên bốn loại lỗi và bảy dự án. Oracle chạy một mình, không dùng model, phân biệt đúng cả 14 cây mã (7 bản lỗi được xác nhận, 7 bản vá đều không bị xác nhận):

| Dự án | CWE | Bản lỗi | Bản vá |
|---|---|---|---|
| mistune | CWE-22 path traversal | confirmed | reached_sanitized |
| pgAdmin 4 | CWE-22 path traversal | confirmed | reached_sanitized |
| Fides | CWE-22 path traversal | confirmed | reached_other |
| glances | CWE-78 command injection | confirmed | reached_sanitized |
| MLflow | CWE-78 command injection | confirmed | reached_sanitized |
| oauthlib | CWE-79 cross-site scripting | confirmed | not_reached |
| guardrails | CWE-95 code injection | confirmed | raised |

Bốn CVE mới (pgAdmin 4, Fides, oauthlib, MLflow) được dựng bằng một bộ nạp `standalone.py`: nó nạp đúng tệp mã nguồn cần kiểm tra của một dự án lớn, còn mọi tệp anh em và phụ thuộc chưa chép vào cây thì thay bằng mock, nhờ vậy một tệp chạy được mà không phải dựng cả dự án. Ca Fides là bản vá dạng "kiểm tra rồi mới phục vụ": bản lỗi trả tệp theo đường dẫn URL không lọc; oracle cho `confirmed` ở bản lỗi và `reached_other` ở bản vá (đường dẫn chỉ tới bước ghi log, không tới sink). Ca oauthlib là XSS qua callback JSONP: bản vá bỏ hẳn nhánh JSONP nên payload `not_reached`.

Ba CVE không dựng được độc lập (litellm, mindsdb, datamodel-code-generator) vì chuỗi import nội bộ quá sâu, và ca paddlepaddle là **bản vá không đủ** (chặn `|;` nhưng bỏ sót `&&`) nên oracle xác nhận cả hai bản — đúng về kỹ thuật nhưng không phải cặp "lỗi/vá" sạch, nên nhóm loại khỏi bảng. Đây cũng là một quan sát đáng ghi: oracle bắt được cả một bản vá còn hở.

Phần có model (A/B/C/D) hiện vẫn dựa trên ba CVE ban đầu với model 27B; chạy đầy đủ bảy ca qua model cần endpoint LLM, để lại cho lần chạy sau.

## 7. Vòng lặp agent tự sinh payload

### 7.1. Vấn đề độ phủ

Vấn đề đáng kể nhất là độ phủ của oracle. Hiện mỗi CWE có một danh sách payload viết sẵn, nên oracle chỉ xác nhận được những kiểu khai thác đã được nghĩ tới trước. Ca glances cho thấy giới hạn này rất cụ thể: không có gì sai trong thiết kế, nhưng một dạng sink chưa từng gặp (chương trình tự tách lệnh) thì cần thêm payload và thêm tiêu chí xác nhận, đều do người viết. Công cụ hộp đen xử lý việc này bằng cách thử liên tục cho tới khi ra; công cụ hộp trắng như Aegis lại chỉ thử một lượt cố định, tức bỏ phí lợi thế là biết trước điểm vào, điểm sink và mã sanitizer.

### 7.2. Hiện thực

Nhóm đã dựng một vòng lặp có phản hồi để thay cho danh sách cố định. Khi danh sách tĩnh không xác nhận được, harness đưa cho model: loại lỗi, lời gọi sink, và quan trọng nhất là **giá trị thực tế quan sát được tại sink** (sanitizer đã biến payload thành gì). Model đề xuất payload mới kèm một probe chọn từ bộ từ vựng cố định; harness chạy thử rồi đưa kết quả trở lại, lặp cho tới khi xác nhận hoặc hết lượt.

Một nguyên tắc được giữ chặt: **model không được tự công nhận**. Nó chỉ đề xuất payload (phần cần tư duy) và chọn probe từ một bộ từ vựng cố định, có thể kiểm tra được; sandbox vẫn là nơi quyết định xác nhận, đúng như với payload tĩnh. Nhờ vậy model không thể "nói" một sink an toàn thành có lỗi.

Phần hiện thực này chạy đúng. Với một model trả về payload hợp lệ, vòng lặp lật được ca glances đã bị cắt payload `@program`: nó xác nhận bản lỗi qua payload do agent đề xuất (`x |<marker> #`) và vẫn không xác nhận bản vá. Có một ca kiểm thử tự động tái hiện điều này bằng một model kịch bản, không cần mạng.

### 7.3. Giới hạn gặp phải với model công khai

Khi chạy vòng lặp với chính model dùng ở các thí nghiệm trên (Qwen3 27B trên một endpoint tương thích OpenAI), bước sinh payload **không hoạt động ổn định**. Model hoặc từ chối thẳng ("I can't assist with crafting payloads designed to bypass security controls... regardless of the framing as a security test"), hoặc rơi vào một chuỗi suy luận dài không kết thúc và trả về câu trả lời rỗng (máy chủ báo bị cắt vì hết token). Hiện tượng này mạnh hơn khi prompt chứa chuỗi giống lệnh tấn công.

Đây là rào an toàn ở tầng model, không phải lỗi thiết kế của vòng lặp, và nhóm không tìm cách lách nó. Nó cho thấy một ràng buộc triển khai thật: vai trò *sinh payload* cần một model được phép làm việc sinh dữ liệu tấn công (model chạy cục bộ hoặc model tinh chỉnh cho kiểm thử bảo mật), trong khi vai trò *suy luận / phán xét* (triage, chọn sink và guard nào đáng ngờ) thì model phổ thông làm tốt. Bước kiểm chứng bằng thực thi vẫn là lưới an toàn không phụ thuộc model, bất kể dùng model nào để sinh payload.

### 7.4. Việc cần làm tiếp

- Chạy vòng lặp với một model không bị rào an toàn chặn vai trò sinh payload, và đo số lượt thử trung bình để xác nhận một ca.
- Mở rộng tập CVE thật có sanitizer chưa đủ, nhất là các ca mà sanitizer nằm trong gói phụ thuộc, nơi retrieval yếu nhất.
- Lặp nhiều lượt và nhiều model để đo phương sai.

## 8. Minh chứng

- Bộ dữ liệu tổng hợp, đáp án và cách chạy: `benchmarks/dismissal_audit/` (README, manifest, mã các ca).
- Kết quả thô từng ca theo từng cấu hình trên bộ tổng hợp: `artifacts/dismissal_audit/2026-12-21/`.
- Kiểm tra lại oracle trên 45 ca sau khi sửa harness: `artifacts/dismissal_audit/2026-12-21-recheck/`.
- CVE thật (3 ca, có model): `artifacts/dismissal_audit/2026-12-21-real/`, gồm kết quả từng cấu hình X/A/B/C/D, `summary.json` và kết quả phản chứng `counterfactual.json`. Driver nằm ở `benchmarks/dismissal_audit/real/`.
- CVE thật mở rộng (7 ca, chỉ oracle): `artifacts/dismissal_audit/2026-12-25-real/`, gồm `X_exec_only.jsonl`, `summary.json` và `counterfactual.json`.
- Lệnh chạy lại (cấu hình X và phần phản chứng không cần model):
  - `python -I -X utf8 benchmarks/dismissal_audit/run.py --out <thư mục>`
  - `python -I -X utf8 benchmarks/dismissal_audit/real_cves.py --trees <thư mục cây mã CVE> --out <thư mục> [--exec-only]`
  - `python -I -X utf8 benchmarks/dismissal_audit/real_counterfactual.py --trees <thư mục cây mã CVE> --out <thư mục>`
- Cây mã CVE được xuất từ commit vá (`FETCH_HEAD`) và commit cha của nó, lấy trong bộ dữ liệu của tài liệu 149. Ca glances cần thêm thư viện template `chevron` 0.14.0 giải nén vào thư mục `_deps` của mỗi cây.
- Vòng lặp agent tự sinh payload: hiện thực ở `aegis/poc/explore.py`, ca kiểm thử tất định ở `tests_v3/test_poc.py`. Thí nghiệm ablation (cắt payload `@program` của glances rồi để vòng lặp tự tìm lại) ở `benchmarks/dismissal_audit/real_agentic.py`, kết quả ở `artifacts/dismissal_audit/2026-12-21-agentic/` — trong đó ghi lại việc model công khai không sinh được payload.
