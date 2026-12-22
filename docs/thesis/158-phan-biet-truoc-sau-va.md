# Đánh giá khả năng phân biệt mã trước và sau bản vá

## Hiện trạng và khoảng trống

Aegis-SAST có phân tích luồng dữ liệu liên tệp cho Python và phân tích theo phương thức cùng các hàm được gọi cho Java. Semgrep và các bộ dò cấu hình bổ sung độ phủ. Chất lượng phân tích sâu cần được đánh giá theo từng ngôn ngữ. [Mô tả hệ thống](../../README.md#how-it-works)

Trong lượt quét 2.717 tệp máy chủ Langflow, bộ dò đưa ra 3.431 ứng viên. AI xem 80 ứng viên (2,3%). Kết quả ghi nhận 16 cảnh báo bị ẩn và 3.415 cảnh báo cần xem xét, trong đó 3.351 nằm ngoài ngân sách AI. Tình trạng `complete` trong hồ sơ xác nhận lượt quét đã chạy xong. Số liệu này mô tả khối lượng rà soát trên một dự án lớn. [Hồ sơ lượt quét](nop-bai/minh-chung/langflow-2026-12-20/pipeline-summary.json)

## Kết quả tính lại trên 10 cặp mã đã lưu

Mỗi cặp gồm một phiên bản có CVE đã công bố và một phiên bản đã vá. Phép tính dùng cùng tiêu chí cho cả hai phiên bản: cảnh báo cách vị trí sửa tối đa 30 dòng. Với từng hệ thống và từng cặp, ghép `vulnerable` với `fixed` trong hồ sơ kết quả và đếm bốn tổ hợp của `line_hit_any_cwe`. Cột cuối lặp lại phép đếm chỉ báo trước vá với tiêu chí chặt hơn là `line_hit_cwe`. Ba hệ thống trong bảng chạy theo chế độ đánh giá mù của thí nghiệm gốc, với 0 lỗi được ghi cho 60 lượt theo phiên bản. Đây là phân tích lại dữ liệu đã có. [Dữ liệu gốc](../../artifacts/aegis_v3/real_cve_vs_harness/summary.json) · [Tiêu chí gốc](149-bang-tong-hop-thuc-nghiem-raids-2027.md#bảng-2--10-kho-mã-cve-mở-thật-6-python--4-java-bản-vulnerable-vs-fixed)

| Hệ thống | Chỉ báo trước vá | Báo cả hai | Chỉ báo sau vá | Không báo ở cả hai | Chỉ báo trước vá, đúng CWE |
| --- | ---: | ---: | ---: | ---: | ---: |
| Semgrep | 0/10 | 5/10 | 0/10 | 5/10 | 0/10 |
| ReAct | 1/10 | 0/10 | 0/10 | 9/10 | 0/10 |
| Aegis tự trị | 1/10 | 6/10 | 0/10 | 3/10 | 1/10 |

Aegis khoanh vùng 7/10 bản trước vá theo tiêu chí rộng. Chỉ 1/10 cặp có cảnh báo đạt tiêu chí ở bản trước vá và hết cảnh báo đạt tiêu chí ở bản sau vá. Tính theo vị trí và đúng CWE, Aegis trúng 3/10 bản trước vá, với 1/10 cặp chỉ báo trước vá. Đây là cỡ mẫu thăm dò. Cảnh báo gần vị trí sửa cần người rà soát xác nhận cùng nguyên nhân gốc trước khi gán TP hoặc FP.

## Câu hỏi và thiết kế thực nghiệm

**Với cùng ngân sách rà soát, xếp hạng theo chất lượng bằng chứng có giúp đưa nhiều cảnh báo đúng vào nhóm được xem và giảm số cảnh báo về lỗi đã vá không?** Nghiên cứu IRIS đã kết hợp LLM với phân tích tĩnh và dùng ngữ cảnh để lọc báo nhầm. Phần cần kiểm chứng ở Aegis là tác động của cách cấp ngân sách rà soát trên các cặp phiên bản của dự án thật. [IRIS tại ICLR 2025](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf)

1. Giữ danh sách ứng viên cố định. So sánh thứ tự hiện tại với thứ tự dựa trên chất lượng bằng chứng, chẳng hạn khả năng đối chiếu giá trị thực sự được truyền vào lời gọi và mức đầy đủ của chuỗi truyền dữ liệu. Chạy cùng mô hình và cùng ngân sách. Dùng `k = 20, 40, 80` để đo độ nhạy theo số cảnh báo được xem.
2. Tách tập phát triển và tập đánh giá theo dự án. Chốt tiêu chí khớp nguyên nhân gốc, các cấu hình và cách xử lý ca chưa đủ bằng chứng trước khi chấm. Dùng thông tin bản vá và nhãn chuẩn ở bước chấm độc lập. Giữ cặp của cùng một dự án trong cùng một tập.
3. Đo tỷ lệ CVE có cảnh báo đúng trong `k` mục đầu, tỷ lệ cặp chỉ báo lỗi mục tiêu ở bản trước vá, số cảnh báo cần duyệt, số ca chưa kết luận, thời gian và số token. Với mỗi ca bỏ sót, ghi nhận nó mất từ lúc tạo ứng viên, nằm ngoài ngân sách, hay bị phân loại sai sau khi được xem. [Phân tích mất lỗi đã có](135-hien-trang-he-thong-va-luan-diem.md)

Cặp trước và sau bản vá phù hợp để trình diễn cách đối chiếu bằng chứng. Ca Langflow phù hợp để trình diễn quy mô cảnh báo và giới hạn ngân sách. OWASP Benchmark có nhãn sẵn để kiểm tra hồi quy trên các trường hợp có kiểm soát. [Nghiên cứu tình huống Langflow](157-case-study-langflow.md) · [OWASP Benchmark](https://owasp.org/projects/benchmark/)
