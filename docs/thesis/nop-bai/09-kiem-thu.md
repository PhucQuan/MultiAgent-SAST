# Kiểm thử phần mềm (hạn 07/12)

## 1. Kế hoạch kiểm thử
- **Mục đích:** bảo đảm lượt quét không sập, không lộ dữ liệu, kết luận của LLM luôn có bằng chứng, và số liệu chấm điểm không bị rò rỉ nhãn.
- **Phạm vi:** toàn bộ thư mục `aegis/` (quét, theo dõi dữ liệu, sinh vai trò hàm, lọc bằng LLM, báo cáo, máy chủ web).
- **Mức kiểm thử:**
  - Kiểm thử đơn vị: từng hàm (ví dụ đọc JSON, kiểm tra trích dẫn).
  - Kiểm thử tích hợp: cả đường quét, từ thư mục mã tới báo cáo SARIF.
  - Kiểm thử giao diện lập trình web: gọi các đường dẫn API.
- **Cách làm:** LLM được thay bằng bản giả có kịch bản sẵn để test chạy nhanh và cho kết quả giống nhau mỗi lần. Chất lượng thật của LLM không kiểm bằng test đơn vị mà đo bằng benchmark (tài liệu 129).
- **Công cụ:** pytest, pytest-cov. Lệnh: `python -m pytest tests_v3 -q --cov=aegis`.
- **Tiêu chí đạt:** 100% test đạt, độ phủ từ 80% trở lên.
- **Lịch:** chạy tự động trong CI mỗi lần đẩy mã (chưa có lịch sử chạy trên GitHub).

## 2. Kết quả chạy
- **71 test, 71 đạt, 0 lỗi.** (28/11/2026)
- **Độ phủ mã: 86%** (3.037 dòng, 437 dòng chưa chạm tới). Chỗ phủ thấp: `spec/taint_labeler.py` 48%, `spec/verifier.py` 64%, `pipeline.py` 70%.
- Số test theo tệp: `test_aegis_v3.py` 37, `test_integration.py` 11, `test_trace.py` 16, `test_web.py` 5, `test_skills.py` 2.

## 3. Test case theo chức năng (gồm ca lỗi)
| Chức năng | Ca bình thường | Ca lỗi hoặc biên |
|---|---|---|
| Đọc JSON từ LLM | `test_extract_json_fenced`, `test_ask_json_unwraps_list` | `test_extract_json_prefers_outermost_list`, `test_salvage_label_from_truncated_answer_but_not_from_thinking` (trả lời bị cắt) |
| Quét thư mục | `test_pipeline_end_to_end_with_reports` | `test_scan_reports_missing_directory_clearly` (thư mục không có), `test_semgrep_empty_output_gives_actionable_error` |
| Theo dõi dữ liệu Python | `test_flow_route_with_alias_and_taint`, `test_taint_crosses_files_through_parameters` | `test_constant_argument_is_not_tainted`, `test_untainted_parameter_stays_untainted_across_call`, `test_max_hops_limits_search` |
| Đề cử tuyến Java | `test_java_routes_find_sources_sinks_and_weak_algorithms`, `test_pipeline_java_routes_rule_verdicts_and_llm_for_flow` | `test_java_algorithm_resolved_from_project_properties` |
| Kiểm tra đường đi | `test_verify_accepts_real_cross_file_path` | `test_verify_rejects_invented_paths` (đường đi bịa) |
| Sinh vai trò hàm | `test_synthesize_grounds_ids_and_verifies_roles` | `test_shared_helpers_skip_framework_entry_points` |
| Bằng chứng | `test_evidence_has_slice_sanitizer_callers`, `test_backward_slice_keeps_relevant_lines_and_guard` | `test_evidence_refuses_paths_outside_project` (tệp ngoài dự án) |
| Chính sách lọc | `test_s0_s1_and_policy_downgrades` | `test_ref_grounding_accepts_subrange_rejects_outside` (trích dẫn ngoài bằng chứng) |
| Lỗi hệ thống | `test_pipeline_fail_open_and_fp_suppression_in_sarif` | `test_llm_errors_redact_api_keys`, `test_llm_client_does_not_cache_truncated_answers`, `test_llm_answer_survives_cache_write_failure` |
| Tranh luận, tầng bậc | `test_court_transcript_and_abstain` | `test_cascade_only_escalates_uncertain_cases` |
| Chấm benchmark | `test_metrics_and_split`, `test_eval_runner_end_to_end` | `test_benchmark_route_selection_does_not_read_expected_cwe` (không rò nhãn) |
| Web | `test_pages_and_evaluation`, `test_dashboard_contract_scan_without_llm` | `test_rejects_bad_input`, `test_snippet_blocks_path_escape` (chặn đọc ngoài thư mục) |

## 4. Danh sách lỗi (defect) và trạng thái
| # | Lỗi | Phát hiện bằng | Trạng thái |
|---|---|---|---|
| D1 | Bộ chấm cũ chọn tuyến theo đáp án CWE nên điểm F1 0,872 bị thổi phồng | rà soát mã khi nghi ngờ điểm cao | **Đã sửa**, rút lại số cũ; có test chống tái phát (`test_benchmark_route_selection_does_not_read_expected_cwe`) |
| D2 | Cảnh báo chưa được triage (giữ theo fail-open) bị tính là "phát hiện" khi đánh giá CVE | xem số liệu quá cao | **Đã sửa**, tách riêng số đã triage và số gồm chưa triage |
| D3 | Sắp xếp tuyến lỗi `NoneType` khi cảnh báo không có điểm tuyến | chạy thử CVE | **Đã sửa** |
| D4 | Việc chạy nền chết khi đóng phiên làm việc | log bị cắt giữa chừng | **Đã sửa**, chạy bằng Task Scheduler |
| D5 | Tải mã CVE lỗi trên Windows (tên thư mục `aux`, ký tự `:`, đường dẫn dài) | tải 4 CVE thất bại | **Đã xử lý**: bật `core.longpaths`, thay bằng CVE kế tiếp |
| D6 | Dùng bộ kiểm tra đường đi làm bộ lọc cứng làm recall rơi còn 0,346 | chấm trên tập dev | **Đã xử lý**: không dùng trong cấu hình chuẩn |
| D7 | 4 CVE Python lỗi do máy chủ LLM trả lỗi "Invalid model name" thoáng qua | log lượt chạy | **Còn mở**: chưa chạy lại |
| D8 | Đề cử tuyến Java chưa gắn vào lệnh `aegis scan` và web | rà mã khi viết SDD | **Đã sửa** (28/11): gắn vào `Pipeline`, có test. Còn việc: đo đầy đủ đường này (mẫu 100 ca dev cho F1 0,717, thấp hơn script vì giữ mọi tuyến của ca) |
| D9 | Java báo sai nhiều ở các loại cần luồng dữ liệu (56% đến 75%) vì chỉ theo dõi trong một phương thức | scorecard OWASP | **Còn mở** |
| D10 | Mỗi dự án thật có trung vị 273 cảnh báo nhưng chỉ triage 80, nhiều lỗi thật không được xem xét | đánh giá CVE | **Còn mở** |
| D11 | Tập test Python từng được dùng để dò lỗi D1 nên không còn hoàn toàn độc lập | nhìn lại quy trình | **Ghi nhận** (không sửa được), nêu trong báo cáo |
| D12 | 46 cảnh báo ruff | ruff | **Đã sửa**, còn 0 |
| D14 | ESLint: 4 lỗi `set-state-in-effect` và 51 cảnh báo biến không dùng trong bảng điều khiển | ESLint | **Còn mở**, mức thấp |
| D15 | Máy chủ web cố định ngôn ngữ Python nên bảng điều khiển chưa quét được Java | vẽ bản đồ mã bằng Floorplan | **Còn mở** |
| D16 | Không endpoint nào của máy chủ web kiểm tra người gọi (17 endpoint) | Floorplan Health | **Còn mở**, chấp nhận được khi chạy cục bộ; cần xác thực nếu mở ra mạng |
| D17 | Trang Integrations của bảng điều khiển còn lệnh mẫu gọi gói cũ `aegis_sast` đã gỡ | đọc mã khi mô tả tệp | **Còn mở** |
| D13 | Chưa có lịch sử chạy CI trên GitHub | chưa đẩy lần chạy | **Còn mở**, hạn 07/12 |
