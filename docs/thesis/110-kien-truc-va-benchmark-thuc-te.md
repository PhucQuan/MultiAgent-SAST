# Kiến trúc và kết quả benchmark sau rà soát

Ngày chạy: 13/11/2026. Bản này ghi một phép đo trên máy hiện tại, không khẳng định hệ thống đã hoàn thiện hoặc vượt công cụ khác.

## 1. Sơ đồ hệ thống

![Sơ đồ kiến trúc Aegis-SAST](so-do-kien-truc-aegis.svg)

[Mở sơ đồ SVG](so-do-kien-truc-aegis.svg) • [Thiết kế chi tiết](108-thiet-ke-he-thong-aegis-agentgg-shannon-benchmark.md) • [Tiến độ triển khai](109-trien-khai-snapshot-va-tich-hop-engine.md)

Sơ đồ là **kiến trúc mục tiêu**. Aegis Core, adapter Semgrep/AgentGG/Shannon, API, graph AI và validator SQL đã có trong code, nhưng chưa chứng minh mọi kết nối hoạt động thực tế. Snapshot hiện là tùy chọn và chưa bất biến tuyệt đối; Shannon/AgentGG chưa được kiểm thử thật cùng model trong phép đo này. Skill là hướng dẫn cho tác tử, không tự chạy thành bộ quét.

## 2. Bộ dữ liệu và cấu hình

- Bộ `D:\BenchmarkPython\testcode`: Semgrep báo đã quét 1.230 tệp Python; scorer đọc 1.230 dòng ca từ CSV. Trong 10 họ lỗi mà lần chấm này hỗ trợ có 677 ca; các họ còn lại không được coi là đã đánh giá đầy đủ.
- Quy trình chạy thật: Semgrep OSS **1.168.0** với thư mục luật `rules/semgrep-oss-full`, sau đó `TaintBridge` của Aegis tạo finding và trạng thái, rồi `scripts/score_owasp_benchmark.py` chấm theo CSV. **Không gọi AI, AgentGG hay Shannon.** Đây là Semgrep + bridge, không phải phép đo riêng Aegis Core hay phép so sánh độc lập giữa các công cụ.
- Semgrep trả 4.177 kết quả thô, JSON ghi **0 lỗi** và 1.230 đường dẫn đã quét. Quét Semgrep mất 99,32 giây; thời gian này không bao gồm đầy đủ bridge và chấm điểm. Mã thoát Semgrep của lần chạy ban đầu không được script cũ lưu lại, nên không thể xác minh độc lập mã thoát từ artifact; kết quả cần hiểu cùng giới hạn này.
- Ground truth: `D:\BenchmarkPython\expectedresults-0.1.csv`, SHA-256 `0c5ae0f9a8cdcb49549c459a25651cc058c7b17d621fc064ade2bd942dad80b8`.
- Semgrep JSON gốc: `reports/benchmark/owasp_moi_20261113/owasp_run_20261113_143856/semgrep_raw.json`, SHA-256 `7754efecf60e2b9beebab015cdc45fe2f99e65ed79adc054f87f5f027d5379ee`.
- Hash tập dữ liệu tại thời điểm rà soát: `c9ca576e9d5830f3fc77b95d2db59cd06eee32d2b3349a3817d029da6ce2abdf`; hash 719 tệp trong `rules/semgrep-oss-full`: `90c7529e239014b82362428d531a192b5c4be6c9aa27d718d02acce64d642c2e`. Cách tính: sắp đường dẫn tương đối, nối mỗi đường dẫn UTF-8 + ký tự NUL + SHA-256 dạng bytes của nội dung, rồi SHA-256 toàn bộ chuỗi. Không chứng minh snapshot bất biến trong lúc chạy.

## 3. Kết quả trước và sau sửa bridge

Trước sửa, bridge có thể đặt `suppressed` chỉ vì thấy tên sanitizer/guard hoặc không thấy nguồn không tin cậy trong trace. Cách này chưa chứng minh được tính an toàn. Đã sửa để các trường hợp đó chuyển sang `needs-review`; sau đó chạy lại bridge và scorer trên **chính Semgrep JSON gốc**, không quét lại bằng Semgrep.

| Cách chấm | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Trước sửa: giữ tất cả finding | 130 | 640 | 110 | 0,1688 | 0,5417 | 0,2574 |
| Trước sửa: chỉ finding còn hiển thị | 119 | 584 | 121 | 0,1693 | 0,4958 | 0,2524 |
| Sau sửa: chỉ finding còn hiển thị | 130 | 640 | 110 | 0,1688 | 0,5417 | 0,2574 |

Theo scorer của dự án và tập họ lỗi được chọn, 11 ca dương tính trước đó không còn được tính là phát hiện trong chế độ hiển thị; sau sửa, các ca này được giữ lại. Đổi lại, 56 trường hợp được scorer tính là FP trước đó bị ẩn nay xuất hiện trở lại. Đây là đánh đổi giữa giảm nguy cơ giấu lỗi thật và tăng khối lượng kiểm duyệt, **không phải bằng chứng rằng precision đã cải thiện**. Chế độ `high-confidence` vẫn bỏ nhiều cảnh báo cần xem: sau sửa TP 111, FP 224, FN 129; không dùng nó như mặc định để kết luận an toàn.

Riêng SQL, scorer ghi trước sửa ở chế độ giữ tất cả TP 5, FP 0, FN 0, còn sau lọc đã mất 2 TP; sau sửa chế độ hiển thị giữ lại 5 TP đó. Phạm vi SQL chỉ có **16 ca trong CSV**, trong đó 5 ca dương tính: không đủ để kết luận validator SQL hoặc Aegis tổng quát đạt 100%.

Scorer đếm theo cặp **ca–họ lỗi**. Với một họ, cảnh báo trên ca thuộc họ khác được tính là `unexpected` và cộng vào FP; một ca có thể góp vào nhiều họ. Nhãn của một ca benchmark không nhất thiết chứng minh tuyệt đối không có mọi loại lỗ hổng khác, nên cần rà riêng các trường hợp `unexpected` trước khi khẳng định từng FP. Các con số không phải số dự án thực độc lập.

Đầu ra trên máy:

- [Chấm trước sửa](../../reports/benchmark/owasp_moi_20261113/owasp_run_20261113_143856/score/owasp_score_summary.md).
- [Chấm sau sửa trên cùng Semgrep JSON](../../reports/benchmark/owasp_sau_sua_20261113/owasp_run_20261113_144238/score/owasp_score_summary.md).

Thư mục `reports/` hiện bị Git bỏ qua; không giả định các artifact này đã được commit hoặc người khác tự nhận được chúng.

## 4. Kiểm tra nhỏ cho đồ thị Python

Đã chạy `python scripts/benchmark_python_graph_ablation.py --output-dir reports/benchmark/python_graph_moi_20261113` trên **6 ca tổng hợp**: 2 dương tính và 4 âm tính. Ba cấu hình lần lượt cho F1 là 0,500 (linear), 0,667 (graph không có summary), 1,000 (graph có summary). Bộ ca này được tạo để kiểm tra hành vi một số nhánh, không phải benchmark đại diện; không được dùng F1 1,000 để khẳng định chất lượng tổng thể.

## 5. Cải thiện đã thực hiện và việc còn lại

- Bridge giữ lại cảnh báo khi chỉ có dấu hiệu sanitizer hoặc không tìm thấy nguồn trong trace; nội dung giải thích nói rõ chưa chứng minh an toàn.
- Script chạy benchmark mới từ chối chấm nếu Semgrep lỗi, hết thời gian, JSON lỗi hoặc danh sách lỗi không rỗng; không còn ghi cứng số tệp đã quét. Tùy chọn `--semgrep-json` cho phép so sánh có kiểm soát trên cùng kết quả gốc, nhưng không chứng minh mã thoát của lần quét tạo ra tệp.
- Cần benchmark độc lập Semgrep với quy tắc ánh xạ công bằng; cần bộ nhãn phù hợp cho Python SQL và chạy ba cấu hình AI trên cùng cảnh báo; cần đo chi phí, kiểm thử AgentGG/Shannon thực tế và hoàn thiện hiển thị web.
- Việc dọn thư mục `.pytest_cache` đã bị hệ thống phê duyệt tự động chặn với lý do `blocked by policy`; không có tệp nào bị xóa trong bước đó. Tài liệu, mã, môi trường và kết quả cũ được giữ nguyên.
