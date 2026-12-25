# Hoàn thiện sản phẩm Aegis-SAST và bước ý kiến thứ hai

Tài liệu này ghi lại đợt hoàn thiện ngày 25/12/2026, tiếp nối bản đánh giá số 165. Đợt này trả lời ba câu hỏi: vì sao kết quả quét vẫn còn nhiều false positive, nghiệp vụ của web đã đúng chưa, và giao diện còn thiếu gì so với một sản phẩm doanh nghiệp.

## 1. Tóm tắt theo bốn góc nhìn

| Góc nhìn | Nội dung |
|---|---|
| **Hiện trạng triển khai** | Pipeline có thêm bước gộp các luật cùng báo một dòng mã và bước ý kiến thứ hai do một tác tử độc lập thực hiện. Web có vòng đời cảnh báo, quality gate, lịch sử quyết định, đăng nhập theo vai trò và nhật ký thao tác. |
| **Khoảng trống kỹ thuật** | Lần quét vẫn chạy trong tiến trình web; chưa quét theo diff; chưa có SSO; bước thực thi chưa phủ nhiều trên dự án thật. |
| **Đóng góp nghiên cứu** | Ý kiến thứ hai độc lập, chỉ áp dụng cho phần còn mở và do mã chương trình gộp phiếu, tăng F1 trên tập test thêm 0,055 so với triage một lượt mà không mất thêm lỗ hổng thật nào. |
| **Giá trị trình diễn** | Trên langflow-core, danh sách mở giảm từ 198 xuống 85 cảnh báo; người dùng thấy ngay quality gate đạt hay không đạt và vì sao. |

## 2. Vì sao vẫn còn nhiều false positive

Rà lại lần quét langflow-core lúc 12 giờ 34 (198 cảnh báo mở), nhóm tìm ra năm nguyên nhân.

1. **Một dòng mã bị đếm nhiều lần.** Semgrep, Bandit và bộ phân tích luồng dữ liệu cùng báo một dòng với mã CWE hơi khác nhau, và mỗi báo cáo thành một cảnh báo riêng.
2. **LLM đã kết luận false positive nhưng cảnh báo vẫn mở.** Chính sách không cho một câu trả lời duy nhất loại cảnh báo mức High hoặc Critical. Quy tắc này đúng, nhưng trước đây không có bước nào tiếp theo để giải quyết.
3. **Thiếu ngữ cảnh.** LLM chỉ thấy hàm chứa sink mà không thấy nơi gọi hàm, nên phải trả lời "chưa đủ căn cứ".
4. **Lỗi trong tác tử kiểm chứng luồng dữ liệu.** Pipeline đã có sẵn một tác tử phản biện cho các luồng dữ liệu ưu tiên, nhưng định dạng trích dẫn của tác tử không khớp với bước kiểm tra, nên mọi trích dẫn đều bị coi là sai và kết luận của nó bị bỏ.
5. **Mô hình sink còn rộng** ở CWE-79, CWE-601 và CWE-78. Ví dụ, giá trị trả về của một hàm API trả JSON bị coi là HTML.

## 3. Bước ý kiến thứ hai

![Ý kiến thứ hai](so-do/bao-ve/07_y_kien_thu_hai.png)

Tác tử thứ nhất đọc cảnh báo như trước. Những cảnh báo còn mở được chuyển cho tác tử thứ hai. Tác tử này không được cho biết câu trả lời đầu tiên, được xem thêm các nơi gọi hàm trong call graph (hai cấp), và phải thử dựng cuộc tấn công trước khi kết luận an toàn. Mã chương trình gộp hai phiếu theo các quy tắc sau:

- Cảnh báo mức High và Critical chỉ được loại khi cả hai tác tử đều kết luận false positive và tác tử thứ hai trích dẫn đúng dòng mã.
- Cảnh báo mức thấp hơn được loại khi tác tử thứ nhất chưa quyết được và tác tử thứ hai chứng minh được là an toàn.
- Hai phiếu trái ngược thì tác tử thứ ba, có công cụ đọc mã, phân xử. Nó cũng chỉ được loại khi trích dẫn được.
- Mọi trường hợp còn lại, kể cả lời gọi LLM bị lỗi, cảnh báo được giữ.

### 3.1 Kết quả trên OWASP BenchmarkPython

Quy tắc được chỉnh trên tập dev, sau đó chạy một lần trên tập test. Khoảng tin cậy 95% tính bằng bootstrap ghép cặp 10.000 lần.

| Tập test (316 cảnh báo, 322 ca thật) | Còn mở | TP | FP | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Chỉ bộ phát hiện | 316 | 160 | 156 | 0,506 [0,451; 0,562] | 0,497 | 0,502 [0,453; 0,547] |
| Thêm LLM triage theo lô | 260 | 156 | 104 | 0,600 [0,539; 0,659] | 0,484 | 0,536 [0,486; 0,584] |
| Thêm ý kiến thứ hai | 206 | 156 | 50 | **0,757** [0,698; 0,815] | 0,484 | **0,591** [0,540; 0,639] |

So với triage một lượt, ý kiến thứ hai tăng F1 thêm 0,055 (khoảng tin cậy từ 0,041 đến 0,070) và loại thêm 54 false positive mà không loại thêm true positive nào (McNemar p ≈ 1,1·10⁻¹⁶). Tính cả hai bước, 67,9% false positive của bộ phát hiện đã được loại. Trên tập dev, precision đi từ 0,559 lên 0,670 rồi 0,854, mất một true positive.

Bốn điểm cần nói rõ khi dùng các số này:

- **Có mất lỗ hổng thật.** Bước triage theo lô loại nhầm 4 ca trên tập test, đều thuộc CWE-614 (cookie thiếu cờ Secure). Nhóm không chỉnh lại quy tắc sau khi thấy lỗi này, vì làm vậy tập test không còn là tập giữ kín.
- **Khác cấu hình trong bài báo.** Bài báo dùng triage từng cảnh báo (precision 0,599, F1 0,543, không mất true positive). Bảng trên dùng triage theo lô, đúng như cách web quét, nên hai bộ số không trộn lẫn với nhau.
- **Recall không tăng.** Bộ phát hiện chỉ tìm được 160 trong 322 ca thật; không bước triage nào bù được phần này.
- **Tác tử thứ ba chưa được kiểm nghiệm.** Trên OWASP không có cặp phiếu trái ngược nào, nên chưa có số liệu về chất lượng phân xử.

Tổng cộng tập test tốn khoảng 549 nghìn token cho 60 lần gọi, tức khoảng 1.700 token mỗi cảnh báo.

### 3.2 Có mâu thuẫn với kết quả "hội đồng tác tử kém hơn" không

Không. Hội đồng ba tác tử tranh luận (S3) cho F1 thấp hơn LLM đơn 0,024 và tốn khoảng 11 lần token. Bước mới khác ở bốn điểm: chỉ chạy trên phần còn mở, hai tác tử không đọc ý kiến của nhau, tác tử thứ hai có thêm bằng chứng mới, và người gộp phiếu là mã chứ không phải một LLM khác. Nhóm chưa tách riêng đóng góp của từng điểm; muốn biết phần nào quan trọng nhất thì cần một thí nghiệm ablation.

### 3.3 Kết quả trên langflow-core

Hai lần quét dùng cùng kho mã, cùng mô hình và cùng máy, trong cùng ngày 25/12.

| Chỉ số | Trước (12 giờ 34) | Sau (16 giờ 35) |
|---|---:|---:|
| Cảnh báo sau gộp | 1.030 | 898 |
| Bị loại bằng chứng minh hằng số | 175 | 174 |
| LLM đọc | 855 | 724 |
| Chuyển sang ý kiến thứ hai | không có | 149 |
| Ý kiến thứ hai loại thêm | không có | 76 (45 theo đồng thuận, 31 do tác tử thứ hai chứng minh) |
| **Còn mở** | **198** (63 vulnerability, 135 hotspot) | **85** (17 vulnerability, 68 hotspot) |
| Trong đó Likely | 30 | 15 |
| Thời gian quét | khoảng 22 phút, máy bận | khoảng 14 phút |

Phần giảm đến từ cả bốn thay đổi (gộp luật cùng dòng, thu hẹp mô hình sink, sửa tác tử kiểm chứng luồng dữ liệu, ý kiến thứ hai). Trong 113 cảnh báo giảm đi, bảng trên chỉ cho biết ý kiến thứ hai trực tiếp loại 76.

Trong 17 vulnerability còn lại, 10 cảnh báo CWE-94 nằm ở cùng một tệp kiểm tra và thực thi mã do người dùng nhập. Khu vực này từng có lỗ hổng đã công bố (CVE-2025-3248), nên giữ lại để người xem là hợp lý.

**Đây là mức giảm số lượng, chưa phải precision.** Nhóm đọc thử 9 trong 76 cảnh báo bị loại. Phần lớn có lý do kiểm tra được trên mã: giá trị do máy chủ sinh, tham số ép về số nguyên, tên bảng cố định trong script migration. Một trường hợp còn đáng ngờ: đường dẫn thư mục ghép từ tên người dùng lấy trong cơ sở dữ liệu được coi là an toàn, trong khi tên này ban đầu do người dùng đặt. Trường hợp này cần người có chuyên môn xem lại và nên có trong mẫu gán nhãn.

Bước thực thi không chạy trong lần quét cuối vì Docker đang tắt. Một lần quét trước đó cùng ngày bị ngắt giữa chừng, nhưng đã chạy PoC thật cho 5 luồng dữ liệu; cả 5 đều không kết luận được vì sandbox thiếu thư viện của langflow. Muốn bước này có ích trên langflow, cần dựng image có sẵn các thư viện đó.

## 4. Nghiệp vụ web: những chỗ sai và cách sửa

| Vấn đề | Cách xử lý hiện tại |
|---|---|
| Dashboard và trang Issues đếm theo hai cách khác nhau | Hai trang dùng chung một cách đếm, chỉ tính lần quét mới nhất của mỗi kho mã. Tổng hiện vẫn hơn 6.000 vì gồm 13 kho, trong đó 4.179 cảnh báo thuộc các lần quét cũ mà AI chưa đọc; giao diện ghi rõ con số này. Muốn giảm thì quét lại các kho đó |
| Lần quét thiếu một engine được dùng làm mốc so sánh, khiến lỗi cũ hiện thành "mới" | Lần quét có engine bị lỗi không được chọn làm mốc |
| Vulnerability và hotspot bị cộng chung | Hai loại luôn đếm riêng; hotspot không làm quality gate thất bại |
| Quyết định của người dùng không làm thay đổi số liệu | Quyết định của người luôn thắng kết luận của máy và có hiệu lực ở mọi trang, báo cáo và tệp SARIF |
| Đánh dấu false positive không cần lý do | Bắt buộc chọn lý do; mỗi lần đổi quyết định được lưu kèm người thực hiện và thời gian |
| Chấp nhận rủi ro có hiệu lực mãi mãi | Có thể đặt thời hạn; hết hạn thì cảnh báo tự mở lại |
| Không biết lần quét này có gì mới | So với lần quét trước: mới, mở lại, vẫn còn, không còn thấy. Khi phiên bản engine hoặc cấu hình khác nhau, hệ thống nói rõ và không gọi phần chênh lệch là "đã sửa" |
| Không trả lời được câu hỏi "có phát hành được không" | Quality gate theo từng kho mã. Còn cảnh báo chưa ai quyết định thì kết quả là "cần quyết định"; quét thiếu thì là "chưa đủ dữ liệu". Cả hai đều không tính là đạt |
| Cảnh báo do người xác nhận hiện nhãn "Confirmed by execution" | Tách "Confirmed by reviewer" khỏi "Confirmed by execution", vì đây là hai loại bằng chứng khác nhau |
| Trang chi tiết dùng lời giải thích của AI làm lý do loại dù người dùng quyết định ngược lại | Tiêu đề ghi rõ lập luận của máy đã bị reviewer bác bỏ |
| API không kiểm tra người gọi | Có đăng nhập bằng access key, bốn vai trò (viewer, developer, analyst, admin) và token giới hạn phạm vi cho CI. Bắt buộc khi máy chủ mở ra ngoài localhost |
| Webhook chấp nhận yêu cầu không có chữ ký | Từ chối khi chưa cấu hình secret; bỏ qua sự kiện từ fork, xóa nhánh và pull request đã đóng |
| Auto-Fix sinh bản vá cho cả cảnh báo đã loại | Chỉ sinh cho vulnerability còn mở |
| Semgrep dừng ở 600 giây, nên máy bận thì kho lớn bị quét thiếu | Thời gian chờ tăng theo số tệp; nhật ký báo khi từng engine chạy xong |

## 5. Giao diện

- Trang tổng quan trả lời ba câu hỏi theo thứ tự: có bao nhiêu lỗ hổng đang mở, bao nhiêu cái cần người quyết định, và kho mã nào chưa đạt quality gate.
- Trang Issues mở đầu bằng kết quả quality gate, lý do và thay đổi so với lần quét trước. Có bộ lọc "chỉ xem cái mới" và thao tác quyết định hàng loạt.
- Trang chi tiết có khung quyết định và lịch sử quyết định cạnh bằng chứng.
- Trang vulnerability cũ có các nút và thẻ không hoạt động đã được gỡ bỏ.
- Nhóm kiểm tra bằng trình duyệt tự động: đăng nhập, đánh dấu một cảnh báo là false positive và thấy số đang mở giảm từ 110 xuống 109; xem ở chế độ sáng, tối và màn hình điện thoại, trang không bị tràn ngang.

## 6. Hạn chế còn lại

- **Precision trên dự án thật chưa có số chính thức.** Số cảnh báo giảm không đồng nghĩa phần còn lại đúng. Cần hai người gán nhãn độc lập trên mẫu của trang Evaluate. Đây là việc quan trọng nhất còn thiếu cho phần nghiên cứu.
- Bước thực thi chỉ đưa payload qua tham số của hàm. Route Flask đọc dữ liệu từ đối tượng request toàn cục thì payload không tới được sink, nên kết quả là "không kết luận được" kể cả với lỗi rõ ràng. Kết quả này không sai lệch, vì hệ thống không coi đó là an toàn, nhưng nó giới hạn mạnh độ phủ. Khi mở rộng phần này cần chạy lại thí nghiệm 63 ca của bài báo.
- Hai tác tử dùng cùng một mô hình nên có thể sai giống nhau. Dùng hai mô hình khác nhau là hướng thử tiếp theo.
- Mới thử nghiệm với một mô hình, mỗi cấu hình chạy một lần.
- Chưa tách worker quét khỏi tiến trình web (G3): khởi động lại máy chủ sẽ làm gián đoạn lần quét đang chạy.
- Chưa quét theo diff cho pull request (G5) và chưa tự đo benchmark trong CI (G6).
- Đăng nhập chỉ bằng access key, chưa có SSO hay xác thực hai lớp.

## 7. Câu hỏi vấn đáp bổ sung

**AI có thật sự tham gia không, hay chỉ là luật?**
Có. Bộ phát hiện chỉ đề xuất cảnh báo; LLM đọc mã của từng cảnh báo và phải trích dẫn đúng dòng mới được loại. Phần còn mở được tác tử thứ hai đọc lại độc lập. Trang chi tiết ghi rõ kết luận đến từ luật, từ AI, từ thực thi hay từ người.

**Có phải multi-agent không?**
Có, nhưng có giới hạn. Hai tác tử bỏ phiếu độc lập, tác tử thứ ba chỉ xuất hiện khi hai phiếu trái ngược. Nhóm không dùng hội đồng tranh luận vì đã đo và thấy kém hơn.

**Vì sao không để LLM quyết định luôn việc gộp phiếu?**
Quy tắc trong mã thì kiểm thử được, giải thích được và không thay đổi giữa các lần chạy. Một LLM làm trọng tài có thể bị thuyết phục bởi một lập luận sai nhưng trôi chảy.

**Precision 0,757 vậy 24% còn lại là sai, có dùng được không?**
Đó là số trên bộ ca tổng hợp, nơi mã thật và mã giả gần như giống hệt nhau. Mức cải thiện từ 0,506 trên cùng tập cảnh báo mới là điều nhóm khẳng định. Trên dự án thật, nhóm chưa công bố precision vì chưa đủ nhãn.

## 8. Tái tạo số liệu

Kết quả từng cảnh báo nằm trong `artifacts/aegis_v3/second_opinion/`. Tính lại bảng thống kê mà không cần gọi LLM:

```
python scripts/eval_second_opinion.py report artifacts/aegis_v3/second_opinion/owasp_test.json
```
