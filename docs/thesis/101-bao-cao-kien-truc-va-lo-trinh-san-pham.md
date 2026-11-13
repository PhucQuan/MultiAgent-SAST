# Báo cáo kiến trúc và lộ trình phát triển sản phẩm Aegis-SAST

Ngày rà soát: 10/11/2026. Phạm vi: mã nguồn và tài liệu tại commit `0493295`; không phải chứng nhận sản phẩm sẵn sàng triển khai doanh nghiệp.

## 1. Tóm tắt và định hướng sản phẩm

Aegis-SAST hướng tới công cụ giúp nhóm phát triển phát hiện, ưu tiên và xử lý lỗ hổng trong mã nguồn. Điểm khác biệt dự kiến là kết hợp phân tích tĩnh có thể kiểm chứng với lớp AI hỗ trợ giải thích, phản biện và cung cấp bằng chứng cho người kiểm duyệt. Nhóm sử dụng mục tiêu ban đầu là nhóm phát triển Python và người phụ trách an toàn ứng dụng trong nhóm nhỏ; đây là lựa chọn đề xuất, cần xác nhận với người dùng thực tế.

Luồng giá trị: chọn mã nguồn → quét → gộp kết quả kèm nguồn → xem bằng chứng → người dùng xác nhận hoặc bác bỏ → theo dõi sửa lỗi → quét lại → xuất báo cáo hoặc kiểm tra trong CI. Một kết quả chưa được phân tích, một công cụ bị lỗi, và một kho không có cảnh báo phải được thể hiện khác nhau.

## 2. Rà soát commit và tình trạng hiện tại

- Tại thời điểm rà soát, `git status` sạch, `HEAD`, `main` và tham chiếu `origin/main` đã lưu tại máy cùng trỏ tới `0493295`. Chưa truy vấn máy chủ từ xa nên không khẳng định trạng thái từ xa hiện thời.
- `0493295` bổ sung báo cáo tiến độ Markdown và DOCX; thay đổi mã chống thiên lệch trong multi-agent nằm ở `ee7dbf2`. Không thể chỉ nhìn trạng thái Git để kết luận tính đúng đắn của hệ thống.
- Đã chạy `python -m pytest tests/test_orchestration_nodes.py tests/test_enterprise_pipeline.py tests/test_multi_agent_pipeline.py -q`: **35 kiểm thử đạt**. Đây là kiểm thử chọn lọc, không xác nhận con số toàn bộ kiểm thử hay hiệu quả trên dữ liệu thật.
- Báo cáo `100-bao-cao-tien-do-mo-rong-full-taxonomy-va-hop-nhat-multiagent.md` có những khẳng định cần rà soát trước khi dùng để bảo vệ hoặc quảng bá: độ bao phủ toàn diện, xác minh 100%, độ tin cậy tuyệt đối, hiệu quả AI và số lượng tác tử thực sự chạy. Số cấu hình hoặc tên phân loại không chứng minh khả năng phát hiện thực tế.
- Trong `aegis_sast/orchestration/nodes.py`, phần kiểm tra biện pháp phòng vệ được rà soát có các điều kiện tìm chuỗi trong ngữ cảnh. Việc import và sử dụng AST ở chỗ khác không chứng minh mọi quyết định phòng vệ được đối chiếu AST và luồng điều khiển. Cần tránh mô tả đây là chứng minh ngữ nghĩa đầy đủ.
- Ví dụ bản vá đường dẫn trong `nodes.py` dùng `startswith` trên chuỗi đường dẫn; tiền tố như thư mục `base` và `base-other`, cùng liên kết tượng trưng, làm cách kiểm tra này có thể không an toàn. Cần coi gợi ý sửa là bản nháp để kiểm duyệt; bổ sung kiểm thử và kiểm tra ranh giới đường dẫn theo thành phần trước khi áp dụng.

## 3. Hiện trạng kiến trúc

| Thành phần | Bằng chứng trong kho | Giới hạn cần giữ rõ |
|---|---|---|
| Quét lõi | `aegis_sast/analysis/vulnerability_detector.py`, `rule_engine.py`, các plugin ngôn ngữ | Phân tích liên tệp sâu chủ yếu ở Python; độ phủ các ngôn ngữ không đồng đều. |
| Điều phối quét | `backend/orchestrator/pipeline.py`, `engines.py` | Công cụ ngoài phụ thuộc môi trường và có thể không chạy; cần ghi nhận trạng thái từng công cụ. |
| Chuẩn hóa, gộp | `backend/orchestrator/merge.py` | Gần dòng và cùng họ là phép gần đúng, có thể gộp nhầm hoặc bỏ sót; đồng thuận không phải xác suất đã hiệu chỉnh. |
| AI triage | `backend/orchestrator/ai_triage.py`, `aegis_sast/orchestration/nodes.py` | Lớp AI tùy chọn; phạm vi áp dụng phụ thuộc bằng chứng và cấu hình; không mặc định kết luận AI đã giảm FP trên mọi tập dữ liệu. |
| Khám phá bổ sung | `backend/orchestrator/discovery.py` | Chọn vùng theo entropy là heuristic, không chứng minh vùng có hoặc không có lỗ hổng. |
| Báo cáo và giao diện | `backend/api.py`, `ui/`, `apps/findings-dashboard/`, `aegis_sast/reporting/` | Cần thống nhất luồng sản phẩm, nguồn dữ liệu và hợp đồng giữa các giao diện. |
| Đánh giá | `scripts/score_owasp_benchmark.py`, `reports/benchmark/` | Kết quả phụ thuộc phiên bản dữ liệu, họ lỗ hổng, cách ghép và chế độ lọc. |

Sơ đồ hiện trạng rút gọn:

```mermaid
flowchart LR
    U[Người dùng / CLI] --> I[Nhận mã nguồn và cấu hình]
    I --> D[Aegis core và công cụ ngoài được chọn]
    D --> M[Chuẩn hóa, gộp, giữ nguồn]
    M --> A[AI triage tùy chọn]
    M --> X[Khám phá bằng AI tùy chọn]
    A --> G[Gate và báo cáo]
    X --> G
    G --> V[Giao diện xem kết quả]
    G --> E[JSON / SARIF]
```

## 4. Chấm bằng tệp nào và đọc kết quả thế nào?

Với OWASP Benchmark Python, chương trình chấm là `scripts/score_owasp_benchmark.py`. Đầu vào gồm báo cáo quét JSON của Aegis và bảng nhãn `D:\BenchmarkPython\expectedresults-0.1.csv`; mã nguồn mẫu nằm ở `D:\BenchmarkPython\testcode`. Hai đường dẫn dữ liệu này có tồn tại trên máy tại lúc rà soát, nhưng dữ liệu gốc không nằm trong danh sách tệp được Git theo dõi. Những bộ dữ liệu khác có chương trình chấm riêng, ví dụ `scripts/score_pysastbench.py` và `scripts/score_realvuln.py`.

Ví dụ chấm lại một báo cáo đã lưu, ghi ra thư mục mới:

```powershell
python scripts/score_owasp_benchmark.py `
  --report reports/benchmark/owasp/owasp_run_20261106_170048/aegis_sast_report.json `
  --expected-results D:/BenchmarkPython/expectedresults-0.1.csv `
  --output-dir reports/benchmark/owasp/kiem-tra-lai
```

Tùy chọn `--family` có thể lặp lại để giới hạn họ lỗ hổng. Kết quả xuất thành `owasp_score_summary.md` và `owasp_score_summary.json`. Đây là lệnh chấm lại báo cáo đã tồn tại, không phải quét lại phiên bản mới nhất. Với kết quả có thể tái lập cần lưu commit, nguồn và phiên bản dữ liệu, cấu hình luật, lệnh quét, phiên bản công cụ, chế độ và cả báo cáo gốc.

Tệp `reports/benchmark/owasp/owasp_run_20261106_170048/score/owasp_score_summary.md` ghi 1.230 tệp đã quét, 1.230 nhãn đã nạp, **677 ca được chấm** trong các họ được chọn. Do cách chấm theo cặp ca và họ, các con số tổng hợp theo họ không nên được tự động diễn giải thành một ma trận nhầm lẫn nhị phân duy nhất của 677 ca; FP còn có thể gồm ca bị phát hiện sai họ. Đối chiếu mã chấm và phạm vi trước khi suy ra TN hoặc so sánh với một phép chấm khác.

| Chế độ trong kết quả đã lưu | TP | FP | FN | Precision | Recall | F1 | Giảm FP so với `all` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `all` | 130 | 640 | 110 | 0,1688 | 0,5417 | 0,2574 | — |
| `visible` | 119 | 584 | 121 | 0,1693 | 0,4958 | 0,2524 | 8,75% |
| `high-confidence` | 111 | 224 | 129 | 0,3313 | 0,4625 | 0,3861 | 65,00% |

Các giá trị 111/224/129 và giảm FP 65% thuộc `high-confidence` trong tệp nguồn này, không phải `visible` như mô tả tại mục 5.4 của `00-tong-hop-da-lam.md`. Đây là kết quả lịch sử của lần chạy đó, không chứng minh cải thiện do AI hoặc hiệu quả của commit mới. Mỗi phép so sánh phải cùng tập ca, công cụ, cấu hình và định nghĩa chế độ; cần báo cả sự thay đổi FN/recall, không chỉ giảm FP.

## 5. Kiến trúc sản phẩm mục tiêu

Kế thừa sáu lớp trong `04-kien-truc-muc-tieu.md`, đề xuất bổ sung quản lý tác vụ và phản hồi để tạo một sản phẩm có vòng đời rõ ràng:

```mermaid
flowchart TD
    UI[Giao diện / CLI / CI] --> API[API và xác thực]
    API --> JOB[Tác vụ quét và chính sách]
    JOB --> IN[Tiếp nhận kho và xác định phiên bản]
    IN --> WORK[Tiến trình quét cô lập]
    WORK --> DET[Lõi phân tích và bộ nối công cụ]
    DET --> NORM[Chuẩn hóa, gộp và lưu nguồn]
    NORM --> TRI[Phân loại tất định và AI tùy chọn]
    TRI --> STORE[(Kết quả, bằng chứng, lịch sử)]
    STORE --> UI
    UI --> FB[Phản hồi người kiểm duyệt]
    FB --> STORE
    STORE --> OUT[Báo cáo / SARIF / CI gate]
    EVAL[Bộ đánh giá độc lập] --> DET
    EVAL --> TRI
```

Sơ đồ trên là **mục tiêu đề xuất**, không khẳng định đã có hàng đợi, xác thực, cơ sở dữ liệu hay cơ chế cô lập hoàn chỉnh. Giai đoạn đầu có thể chạy cục bộ một người dùng; chỉ bổ sung dịch vụ và phân tán khi có yêu cầu thực tế.

### 5.1. Hợp đồng dữ liệu và trạng thái

- `Scan`: mã tác vụ, phiên bản mã nguồn, cấu hình và phiên bản luật, thời điểm, trạng thái tổng và trạng thái từng công cụ (`completed`, `failed`, `skipped`, `partial`).
- `Finding`: mã ổn định theo kho và phiên bản quy tắc, loại, mức độ, vị trí, bằng chứng, nguồn công cụ, phiên bản schema và liên kết tới kết quả gốc. Tách mức nghiêm trọng khỏi độ tin cậy; không coi số công cụ đồng thuận là xác suất đã được chứng minh.
- `Review`: quyết định con người, lý do, người quyết định, thời điểm và phiên bản finding. Phản hồi cũ chỉ tái sử dụng khi bằng chứng còn tương ứng; lưu lịch sử thay vì ghi đè.
- `Evidence`: đoạn mã và vị trí, nguồn–đích nếu có, nguồn tạo bằng chứng, giới hạn và dấu hiệu dữ liệu thiếu. AI phải trả về bằng chứng kiểm tra được; thiếu bằng chứng thì chuyển người dùng xem xét.
- `Gate`: quy tắc kiểm tra CI được cấu hình rõ theo mức độ và trạng thái. Quét không hoàn tất không được báo là sạch; việc AI ẩn cảnh báo cần chính sách riêng và có thể kiểm toán.

### 5.2. Ranh giới tin cậy

Mã nguồn được quét và nội dung báo cáo là dữ liệu không đáng tin; không thực thi mã dự án để phân tích tĩnh. Giới hạn đường dẫn, kích thước, thời gian, tài nguyên và quyền của tiến trình công cụ ngoài. Khi dùng LLM từ xa cần cho phép quản trị chọn phạm vi dữ liệu được gửi, che thông tin nhạy cảm và lưu dấu cấu hình; nội dung trong kho không được trở thành chỉ thị hệ thống. Đề xuất bản vá chỉ hiển thị để duyệt và kiểm thử; không tự động áp dụng hoặc thực hiện kiểm thử động vào mục tiêu chưa được cho phép.

### 5.3. Trải nghiệm tối thiểu

Người dùng chọn thư mục và cấu hình quét; thấy tiến độ cùng lỗi của từng công cụ; mở danh sách cảnh báo có vị trí, bằng chứng, nguồn và trạng thái; xác nhận, bác bỏ hoặc yêu cầu xem xét; xuất SARIF và chạy lại. Một màn hình chi tiết cần phân biệt bằng chứng thực tế, suy luận AI và bản vá gợi ý. Lần quét tiếp theo cần đối chiếu cảnh báo mới, còn tồn tại và đã mất, với quy tắc nhận diện ổn định.

## 6. Khoảng cách kỹ thuật và thứ tự triển khai

| Giai đoạn | Việc cần làm | Tiêu chí hoàn thành đề xuất |
|---|---|---|
| 0. Củng cố bằng chứng | Rà lại báo cáo 100 và các số liệu mâu thuẫn; khóa bộ dữ liệu, cấu hình và kết quả; kiểm thử ví dụ bản vá đường dẫn. | Mỗi chỉ số có tệp nguồn và lệnh tái lập; không khẳng định hiệu quả chưa đo. |
| 1. Sản phẩm cục bộ | Thống nhất đường chạy API/CLI, schema, trạng thái công cụ và danh sách cảnh báo; kiểm tra `--rules` đi hết pipeline. | Một kho Python có thể quét, xem kết quả thật, xuất SARIF và báo lỗi từng công cụ. |
| 2. Quy trình xử lý | Lưu quyết định người dùng và lịch sử, nhận diện cảnh báo qua các lần quét, hỗ trợ CI gate. | Có thể xử lý rồi quét lại, giữ lịch sử; chạy lỗi không bị coi là sạch. |
| 3. AI có kiểm chứng | Chuẩn hóa bằng chứng, giới hạn phạm vi áp dụng, ghi phiên bản mô hình và prompt; kiểm thử thiếu bằng chứng, lỗi LLM và prompt injection. | AI chỉ được áp dụng theo chính sách rõ; có thể tắt và so sánh với cùng đầu vào không AI. |
| 4. Mở rộng có đo lường | Thêm ngôn ngữ, bộ luật và triển khai nhiều người dùng theo nhu cầu; kiểm soát tài nguyên, quyền và lưu trữ. | Mỗi ngôn ngữ/công cụ có bộ ca và chỉ số riêng; kiểm thử cách ly và phục hồi lỗi đạt yêu cầu đã định. |

Không ấn định thời gian khi chưa biết nhân lực và ưu tiên. Tránh phát triển đồng thời quá nhiều công cụ trước khi luồng quét → kiểm duyệt → quét lại ổn định.

## 7. Kế hoạch thực nghiệm và đóng góp nghiên cứu

**Hiện có:** lõi quét, phân loại, tích hợp công cụ, các tệp chấm và một số kết quả thực nghiệm đã lưu. **Khoảng trống kỹ thuật:** chất lượng dữ liệu bằng chứng, ghép kết quả, kiểm chứng bản vá, sự nhất quán cấu hình, vận hành an toàn và tái lập kết quả. **Đóng góp nghiên cứu đề xuất:** đánh giá xem triage có ràng buộc bằng chứng làm thay đổi precision, recall và FN thế nào so với cùng detector không AI và triage AI không ràng buộc. Đây là giả thuyết, chưa phải kết quả đã chứng minh. **Giá trị demo:** người xem lần theo một cảnh báo từ mã nguồn đến bằng chứng, quyết định và lần quét lại.

Thiết kế thí nghiệm: khóa cùng tập và nhãn; so sánh detector gốc, detector cộng triage tất định, AI không ràng buộc và AI có ràng buộc; chạy lặp khi đầu ra AI không tất định; báo TP/FP/FN, precision, recall, F1, chi phí và thời gian cùng số ca không phân tích được. Tách bộ phát triển và bộ đánh giá, rà thủ công mẫu FP/FN, ghi rõ tiêu chí ghép cảnh báo và trường hợp sai họ. So sánh công cụ khác chỉ khi cấu hình, phạm vi và phép chấm tương đương; tránh suy rộng từ benchmark tổng hợp sang hiệu quả triển khai thực tế.

## 8. Quyết định tiếp theo

Ưu tiên chốt một hành trình Python cục bộ có kết quả và báo cáo đáng tin, sau đó mới bổ sung bộ nhớ kiểm duyệt và CI. Cần xác định người dùng mục tiêu thực tế, môi trường chạy cục bộ hay máy chủ và yêu cầu dữ liệu trước khi thiết kế triển khai nhiều người dùng. Các quyết định này không cản trở việc củng cố phép chấm và sửa các khẳng định chưa được chứng minh ngay bây giờ.

## 9. Hướng nghiên cứu Aegis-Court được đề xuất bổ sung

Tên Aegis-Court tạm dùng cho hướng triage có phản biện nhiều vòng dựa trên bằng chứng phân tích tĩnh. Đây là thiết kế tương lai, chưa khẳng định là đóng góp mới so với toàn bộ nghiên cứu hiện có hoặc đủ điều kiện đăng hội nghị hàng đầu. Bộ điều phối đang có phải được đo và đối chiếu theo từng đường thực thi trước khi gọi toàn bộ hệ thống là một lượt hay tự chủ.

### 9.1. Đối chiếu tài liệu tham khảo

- [VulTrial](https://arxiv.org/abs/2505.10961) đề xuất mô hình nhiều tác tử lấy cảm hứng từ phiên tòa để phát hiện lỗ hổng. Không đủ cơ sở từ bản tóm tắt để khẳng định công trình hoàn toàn thiếu mọi công cụ phân tích tĩnh hoặc không xử lý được mọi trường hợp liên tệp.
- [SWE-Debate](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/282/SWE-Debate-Competitive-Multi-Agent-Debate-for-Software-Issue-Resolution) thuộc nhánh nghiên cứu ICSE 2026 và tập trung xử lý vấn đề phần mềm; không đồng nhất trực tiếp với benchmark SAST. Cần đọc đầy đủ bài báo trước khi khẳng định số vòng hoặc chi tiết đồ thị.
- [Argus](https://arxiv.org/abs/2604.06633) là bản thảo nghiên cứu về phối hợp tác tử với phân tích tĩnh và ReAct; không gán là bài ICSE 2026 khi chưa có bằng chứng. Vì đã có hướng kết hợp tương tự, lợi thế cạnh tranh cần xác định bằng so sánh chi tiết và thực nghiệm.

### 9.2. Luồng đề xuất và hợp đồng thực thi

1. Bộ định tuyến chọn `deterministic`, `debate` hoặc `manual-review` dựa trên bằng chứng sẵn có, độ bất định và ngân sách; lưu lý do. Đường không dùng LLM không được mặc định precision 100%.
2. Với `debate`, auditor đưa kết luận và danh sách bằng chứng; skeptic phản biện và trích dẫn bằng chứng; auditor có tối đa một lượt phản hồi; judge trả trạng thái, lý do, nguồn chứng cứ và phần chưa biết. Áp giới hạn số lượt, thời gian, token, công cụ và điều kiện dừng; lỗi công cụ hoặc thiếu bằng chứng dẫn tới `needs-review`, không tự động loại cảnh báo.
3. Cung cấp công cụ chỉ đọc để truy xuất đoạn liên quan, tìm nơi gọi và truy vấn đường đi, nếu đồ thị hiện có hỗ trợ. Mỗi kết quả phải có vị trí, phiên bản mã, phạm vi phân tích và trạng thái `unknown` khi dữ liệu không đủ. Không diễn giải việc không tìm thấy đường đi thành chứng minh không thể khai thác.
4. Bộ nhớ lưu một nhận định sanitizer có điều kiện theo phiên bản kho, hàm, họ lỗ hổng, điều kiện đầu vào, bằng chứng và nguồn phê duyệt. Bản ghi hết hiệu lực khi mã, cấu hình hoặc phụ thuộc liên quan thay đổi; kết luận chưa được kiểm chứng không tự động làm mất cảnh báo. Không giả định tăng tốc ba lần hoặc nhất quán tuyệt đối khi chưa đo.
5. Kiểm thử động chỉ là bước tùy chọn trên môi trường và mục tiêu được phép, có giới hạn phạm vi. Phản hồi HTTP 500 hay stack trace không tự chứng minh khai thác thành công; phân biệt bằng chứng xác thực, kết quả không kết luận được và thất bại. Không suy ra an toàn từ một payload không thành công.

### 9.3. Thứ tự xây dựng và đánh giá

Trước hết định nghĩa schema bằng chứng và phiên bản hóa cấu hình; tiếp đó thêm một lượt phản hồi có giới hạn, theo dõi từng bước và kiểm thử lỗi; sau đó mới thêm công cụ tra cứu và bộ nhớ có cơ chế hết hiệu lực. Chạy đối chứng cùng tập dữ liệu giữa một lượt và hai lượt, sau đó bật/tắt từng thành phần định tuyến, công cụ và bộ nhớ. Báo riêng F1, FN, tỉ lệ cần kiểm duyệt, thời gian, token, chi phí, lỗi công cụ và kết quả qua nhiều lần chạy. Chỉ triển khai kiểm thử động sau khi có môi trường cô lập và tiêu chí đánh giá bằng chứng phù hợp.
