# Kiến trúc Aegis-SAST: hiện trạng và hướng hoàn thiện

## 1. Phạm vi kiến trúc

Aegis-SAST có hai cấu hình vận hành liên quan nhưng không đồng nhất. Cấu hình sản phẩm kết hợp bộ phát hiện của Aegis với Semgrep, hợp nhất cảnh báo và xuất báo cáo. Cấu hình nghiên cứu Python bổ sung đề cử tuyến nguồn–điểm nguy hiểm, triage LLM và xác minh hồ sơ đường đi. Hội đồng nhiều vai là nhánh tùy chọn, chỉ nhận ca chưa chắc.

Sơ đồ dưới đây mô tả các khối khái niệm và luồng dữ liệu ở mức hiện thực hiện tại. Các nhánh tùy chọn được thể hiện bằng nét đứt; chúng không được xem là một phần của điểm benchmark nếu chưa tham gia cùng phép đo.

```mermaid
flowchart TB
    subgraph INPUT[Tiếp nhận và lập chỉ mục]
        R[Kho mã nguồn] --> P[Phát hiện ngôn ngữ và hồ sơ quét]
        P --> AST[Phân tích cú pháp AST]
        AST --> CG[Đồ thị lời gọi và chỉ mục ký hiệu]
    end

    subgraph DETECT[Phát hiện tất định]
        RULE[Luật và mẫu phát hiện]
        TAINT[Phân tích nguồn, luồng dữ liệu và điểm nguy hiểm]
        SEM[Máy quét Semgrep]
        RULE --> MERGE
        TAINT --> MERGE
        SEM --> MERGE[Chuẩn hóa và hợp nhất cảnh báo]
    end

    CG --> TAINT
    CG --> ROUTE[Đề cử tuyến nguồn đến điểm nguy hiểm]
    ROUTE --> MERGE
    MERGE --> EVIDENCE[Đóng gói mã nguồn và bằng chứng]

    subgraph TRIAGE[Triage có bằng chứng]
        EVIDENCE --> S1[Lượt phân loại bằng LLM]
        S1 --> POLICY[Chính sách giữ, loại hoặc cần xem xét]
        S1 -. ca chưa chắc .-> PANEL[Hội đồng lập luận nhiều vai]
        PANEL --> POLICY
    end

    POLICY --> VERIFY[Kiểm tra vị trí và liên kết chặng bằng mã]
    VERIFY --> REPORT[JSON, Markdown và SARIF]
    REPORT --> REVIEW[Rà soát của chuyên gia]
    REPORT --> EVAL[Đối chiếu ground truth và chỉ số]

    OPTIONAL[Phân tích phụ thuộc, truy vấn chuyên biệt, kiểm chứng động] -. tùy cấu hình .-> MERGE
```

## 2. Trách nhiệm từng khối

| Khối | Đầu vào và phép xử lý | Đầu ra | Giới hạn hiện tại |
|---|---|---|---|
| Tiếp nhận | Thư mục mã, ngôn ngữ và hồ sơ quét | Tập tệp phù hợp để phân tích | Chưa phải dịch vụ quản lý nhiều dự án hay quét từ xa hoàn chỉnh |
| Phân tích cú pháp | Cấu trúc AST và khai báo hàm | Chỉ mục ký hiệu, quan hệ lời gọi | Lời gọi động, phản chiếu và framework tùy biến có thể chưa giải được |
| Phát hiện tĩnh | Luật, nguồn, điểm nguy hiểm và Semgrep | Cảnh báo thô | Phạm vi phụ thuộc bộ luật, cấu hình và từng ngôn ngữ |
| Đề cử tuyến | Đồ thị lời gọi cùng nhãn nguồn/đích | Các tuyến ứng viên có xếp hạng | Hiện ưu tiên Python; giới hạn độ sâu và số tuyến có thể làm bỏ sót |
| Đóng gói bằng chứng | Vị trí cảnh báo, đoạn mã và tri thức liên quan | Bó bằng chứng cho triage | Bằng chứng có thể thiếu ngữ cảnh liên tệp hoặc luồng điều khiển |
| Triage LLM | Finding và bó bằng chứng | Nhãn có lỗi, báo nhầm hoặc cần xem xét | Phụ thuộc máy chủ, mô hình, lời nhắc; không thay thế detector |
| Hội đồng chọn lọc | Các ca thấp tin cậy từ lượt đầu | Kết luận có phản biện và chi phí tăng | Các vai hiện dùng chung mô hình nền; hiệu quả tăng thêm chưa rõ |
| Kiểm tra đường đi | Hồ sơ chặng do LLM đề xuất và đồ thị tĩnh | Đã xác minh, chưa xác minh hoặc cần xem xét | Xác minh vị trí/liên kết chưa đồng nghĩa chứng minh sanitizer an toàn |
| Báo cáo và đánh giá | Cảnh báo cùng kết luận | JSON, Markdown, SARIF và chỉ số | Cần kiểm thử thêm với hệ tiêu thụ bên ngoài và các bộ dữ liệu thực |

## 3. Ranh giới tin cậy

1. **Mã nguồn không tin cậy:** được đọc và phân tích, không thực thi trong luồng quét tĩnh.
2. **Luật và cấu hình:** quyết định nguồn, điểm nguy hiểm và mức bao phủ; mọi thay đổi ảnh hưởng kết quả nên có kiểm thử hồi quy.
3. **Máy chủ mô hình:** nhận đoạn mã và bằng chứng; thông tin gửi ra ngoài phụ thuộc nhà cung cấp. Khóa truy cập chỉ lấy từ môi trường cục bộ.
4. **Đầu ra mô hình:** được xem là giả thuyết. Vị trí, định dạng và liên kết chặng cần kiểm tra; lỗi gọi dịch vụ phải được ghi riêng.
5. **Báo cáo:** giữ lại bằng chứng và lý do phân loại để người dùng có thể rà soát, không chỉ lưu một nhãn cuối.

## 4. Cách diễn giải kết quả

- Scorecard 14,91/100 thuộc luồng Aegis cộng Semgrep trên bộ 1.230 ca.
- F1 0,876 thuộc cấu hình nghiên cứu đề cử tuyến và triage LLM trên 887 ca thi, không dùng cổng đường đi. Lượt mới có 8 lỗi gọi API tại cổng nên không có chỉ số cổng hợp lệ.
- F1 0,902 là một lượt phát triển có hội đồng chọn lọc; mức tăng nhỏ đi kèm chi phí token cao hơn đáng kể, nên chưa đủ căn cứ bật mặc định.
- Không dùng số gộp có tập phát triển để thay cho số tập thi. Không diễn giải điểm của một cấu hình như điểm toàn dự án.

## 5. Hướng hoàn thiện theo thứ tự

### Giai đoạn 1: độ tin cậy của phân tích Python

- Phân nhóm các tuyến thật bị loại hoặc không được đề cử theo lỗi vị trí, phân giải lời gọi, ranh giới hàm và thiếu nhãn nguồn.
- Giữ cảnh báo ở trạng thái cần xem xét khi bộ xác minh thiếu bằng chứng; chỉ loại khi có bằng chứng an toàn cụ thể.
- Bổ sung kiểm thử hồi quy nhỏ cho các trường hợp liên tệp, làm sạch đường dẫn và ràng buộc XPath.

### Giai đoạn 2: giảm báo nhầm có kiểm soát

- Rà case phát triển của duyệt đường dẫn và XPath.
- Mô tả trong triage các phép kiểm tra có ý nghĩa bảo mật: chuẩn hóa đường dẫn, đối chiếu với thư mục gốc, loại bỏ đường dẫn con, tham số hóa truy vấn, và danh sách giá trị cho phép.
- Đo cùng một tập phát triển khi bật/tắt tri thức bổ sung; theo dõi cả Precision, Recall, F1 và tỷ lệ abstain.

### Giai đoạn 3: ổn định tương tác mô hình

- Yêu cầu đầu ra có cấu trúc, kiểm tra lược đồ và chỉ hỏi lại tối đa một lần.
- Tách lỗi API, câu trả lời không hợp lệ và kết luận chưa đủ bằng chứng trong log và chỉ số.
- Đặt giới hạn đồng thời, thời gian chờ, bộ nhớ đệm và ngân sách token có thể cấu hình.

### Giai đoạn 4: kiểm chứng ngoài benchmark tổng hợp

- Dùng tập cảnh báo CVE có phiên bản trước và sau bản vá; khóa tiêu chí khớp vị trí trước khi chạy.
- Có ít nhất hai người rà soát các báo cáo mới, ghi mức đồng thuận và các trường hợp chưa phân xử.
- Báo riêng kết quả Python, CVE công bố trước/sau thời điểm kiến thức mô hình, chi phí và giới hạn mẫu.

### Giai đoạn 5: đóng gói sản phẩm

- Kiểm chứng cài đặt sạch trên máy Windows/Linux mới, quét dự án mẫu và xuất báo cáo.
- Cung cấp một lệnh dễ dùng cho benchmark toàn bộ, nhưng mặc định hướng dẫn hiệu chỉnh chỉ dùng tập phát triển.
- Kiểm thử định dạng SARIF, tài liệu cài đặt, và quy trình CI trước khi tuyên bố mức sẵn sàng vận hành.

## 6. Phân biệt đóng góp và giá trị trình diễn

**Đóng góp nghiên cứu** là quy trình phân tích tĩnh đề cử tuyến, triage LLM trên bằng chứng và kiểm tra hồ sơ đường đi bằng mã; hiệu quả cần được lập luận từ phép đo có chia tập và đối chứng.

**Giá trị kỹ thuật** là khả năng kết hợp nhiều bộ dò, chuẩn hóa finding, tạo các báo cáo có thể đọc bằng công cụ phổ biến và giữ lý do triage để kiểm tra lại.

**Giá trị trình diễn** là cho người xem theo dõi từ mã nguồn, tuyến dữ liệu và bằng chứng đến báo cáo; không đồng nghĩa với độ bao phủ đầy đủ mọi CWE hoặc mức sẵn sàng triển khai doanh nghiệp.
