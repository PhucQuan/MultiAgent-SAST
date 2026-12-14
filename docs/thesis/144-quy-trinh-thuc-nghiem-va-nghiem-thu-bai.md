# Quy trình thực nghiệm và nghiệm thu bài

Ngày 14/12/2026. Đọc cùng tài liệu 143. Mục đích là tạo phép đo có thể kiểm tra lại; không lấy điểm đẹp làm điều kiện chọn mẫu hoặc dừng chỉnh sửa trên tập thi.

## 1. Trạng thái và ưu tiên

| Việc | Trạng thái | Đầu ra nghiệm thu |
|---|---|---|
| Đọc hiện trạng và đóng góp | Đã đối chiếu tài liệu 00/04/141/142 | Tài liệu 143 cho người viết |
| Khảo sát định lượng lại mẫu 100 ca | Đã tính từ các dòng gốc | Cascade tốt hơn S1 ở 2 ca, kém hơn 0 ca; McNemar chính xác hai phía p=0,5, giả định các ca độc lập |
| Theo dõi lượt chấm S1 | Đã thêm log giai đoạn và `--limit` chỉ cho dev | Biết đang phát hiện tĩnh, dựng tuyến, dựng bằng chứng hay gọi mô hình |
| Benchmark S1 bản hiện tại | Chưa có lượt đầy đủ hoàn tất | summary/findings/cấu hình và trạng thái không lỗi |
| Benchmark tự trị toàn phiên | Chưa có số liệu đầu cuối mới | Finding mới có nhãn độc lập và log toàn phiên |
| MCP CVE thực | Mới kiểm thử transport giả lập | Kết nối server thật; kiểm tra giao thức/session và schema tool; lưu nguồn advisory |
| Thuật toán chọn theo nghĩa vụ bằng chứng | Chưa hoàn thiện | Hồ sơ trạng thái nghĩa vụ và phép đối chứng cùng ngân sách |

Lớp MCP hiện có chỉ là JSON-RPC HTTP cơ bản; chưa mặc nhiên tương thích mọi MCP server (khởi tạo phiên, phiên bản giao thức, Streamable HTTP/SSE và schema tham số khác nhau). Không ghi vào bài rằng đã nghiên cứu CVE trực tiếp qua MCP thành công khi chưa có log server thật. Kết quả tra theo tên package hiện chỉ là gợi ý; cần phân giải phiên bản và reachability để khẳng định ứng dụng bị ảnh hưởng.

## 2. Lệnh kiểm tra và chạy dev

Chạy từ gốc kho trên PowerShell. Môi trường mô hình lấy từ cấu hình cục bộ; không đưa khóa vào bài hoặc log.

```powershell
pytest tests_v3/test_autonomous.py tests_v3/test_skills.py tests_v3/test_mcp.py tests_v3/test_aegis_v3.py tests_v3/test_research_ablation.py -q
python scripts/run_trace_e2e.py dev --limit 20 --triage multiagent --routes-per-cwe --workers 2 --output-dir D:/aegis_work/benchmark_dev_multiagent_20261214
python scripts/run_trace_e2e.py dev --triage s1 --routes-per-cwe --project-skills --workers 2 --output-dir D:/aegis_work/benchmark_dev_s1_locked
python scripts/run_trace_e2e.py dev --triage multiagent --routes-per-cwe --project-skills --workers 2 --output-dir D:/aegis_work/benchmark_dev_multiagent_locked
python scripts/eval_investigator.py dev 30
```

Lượt `--limit 6` chỉ thử đường chạy: sáu ca đầu có thể thiếu ca thật nên không dùng để ước lượng recall hoặc viết kết quả chính. Giới hạn này giảm số ca triage, không giới hạn bước detector và dựng chỉ mục trên toàn benchmark. Chọn mẫu cân bằng khi thiết kế thí nghiệm chính, công bố quy tắc lấy mẫu trước khi chạy.

`eval_investigator.py` hiện lấy S1 lưu sẵn từ đường dẫn cố định. Phải kiểm tra nguồn finding, phiên bản prompt/model và tập dữ liệu trước khi xem kết quả là đối chứng bản hiện tại. Không gộp S1 cũ với Investigator mới thành phép so sánh kiểm soát nếu ngân sách và cấu hình không đồng nhất.

Nếu lượt chấm im lặng, kiểm tra dòng giai đoạn cuối trước khi chẩn đoán. Thời gian CPU cao không phải bằng chứng lỗi mạng. Khi hủy lượt, ghi trạng thái interrupted; thiếu summary không được tính như điểm bằng 0 hay kết quả thành công.

## 3. Hồ sơ khóa cấu hình

Trước chạy giữ kín, lưu: commit và diff chưa commit (hiện workspace có thay đổi); hash prompt, luật và skill; tên/phiên bản model, endpoint không chứa token; temperature, max_tokens, retry, worker; giới hạn toàn phiên và mỗi finding; danh sách repo/commit và hash dữ liệu; quy tắc loại tệp; tiêu chí matching; seed; danh sách ca loại và lý do. Commit HEAD đơn lẻ chưa mô tả được workspace đang sửa.

Mỗi lượt có thư mục riêng chứa `summary.json`, `findings.json`, lỗi, chi phí và metadata. Kiểm tra tổng số ca hoàn tất bằng số ca dự kiến. Nếu sử dụng cache, ghi rõ tỷ lệ cache; không dùng thời gian cache-hit để so chi phí thực tế với lượt gọi model mới.

Không chạy lại tập test cũ để gọi là tập giữ kín mới. Tập CVE mới chia theo repo; tất cả phiên bản của cùng repo thuộc một phía. Dữ liệu advisory hoặc bản vá mà tác tử được đọc phải được ghi thành một điều kiện thí nghiệm riêng.

## 4. Tiêu chí chấm thủ công CVE và finding mới

Người rà nhận hồ sơ gồm commit, file/dòng, source, sink, đường gọi, guard, ảnh hưởng, trích dẫn và đầu ra công cụ. Ghi các cột: finding_id, repo_commit, reviewer, nhãn TP/FP/chưa đủ bằng chứng, lý do, ref, trạng thái tái hiện. Hai người rà độc lập các ca tranh cãi, sau đó phân xử và lưu bất đồng.

Một finding chỉ được tính là phát hiện CVE khi đáp ứng quy tắc khớp đã khóa và được xác nhận đúng nguyên nhân gốc. Không mặc nhiên đếm cảnh báo cùng CWE trên cùng file là trúng. CVE chưa có bản vá thực hoặc nhãn không rõ phải được báo trạng thái dữ liệu không hợp lệ trước khi chấm, tránh loại sau khi thấy kết quả xấu.

Với lỗi mới, báo nghi vấn được xác minh hoặc chưa xác minh. CVE mới đòi hỏi quy trình công bố và định danh bên ngoài; một nhãn confirmed của hệ thống không cấp CVE.

## 5. Lịch làm việc tương đối cho nhóm

| Mốc | Phần kỹ thuật/thực nghiệm | Phần người viết có thể làm song song |
|---|---|---|
| Ngày 1–2 | Chạy dev nhỏ, chẩn đoán chi phí, khóa hồ sơ cấu hình; rà tập CVE | Viết bài toán, phạm vi và phương pháp hiện có |
| Ngày 3–5 | Chạy A0–A4 cùng điều kiện; rà FP/FN và chi phí | Viết thiết lập; khảo sát công trình liên quan và bảng so sánh |
| Ngày 6–8 | Khóa mã và đo repo giữ kín; phân loại mất lỗi; thống kê cặp | Điền bảng kết quả từ JSON, viết ca thành công và thất bại |
| Ngày 9–10 | Tái lập, rà license, kiểm tra nguồn số liệu | Viết tóm tắt/kết luận, kiểm tra trích dẫn, mẫu và ẩn danh |

Đây là ước lượng lập kế hoạch, phụ thuộc thời gian detector, endpoint và số repo. Nếu không đủ bằng chứng cho RQ3, thu hẹp tiêu đề và bài vào triage có bằng chứng; không giữ tuyên bố tự trị đầu cuối chỉ để có tên bài mạnh.
