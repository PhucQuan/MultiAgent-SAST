# Kế hoạch kiểm thử, bộ test case, mã nguồn test tự động, báo cáo độ phủ, danh sách defect

## 1. Kế hoạch kiểm thử

| Mục | Nội dung |
|---|---|
| Mục đích | Bảo đảm lượt quét không sập và không làm mất cảnh báo; kết luận của LLM luôn có bằng chứng; chạy thử mã không thoát khỏi môi trường cách ly; số liệu chấm điểm không bị rò rỉ nhãn; API và giao diện giữ đúng trạng thái |
| Phạm vi | Lõi phân tích `aegis/` (phát hiện, truy vết, bằng chứng, thẩm định, chính sách, ý kiến thứ hai, kiểm chứng bằng thực thi, sửa lỗi, CI), máy chủ web và API, giao diện Next.js (kiểm tra kiểu và bản dựng) |
| Ngoài phạm vi kiểm thử tự động | Chất lượng thật của LLM (đo bằng benchmark ở Chương 6 của báo cáo cuối); khả dụng với người dùng (hạng mục thực nghiệm người dùng) |
| Mức kiểm thử | Đơn vị; tích hợp (API với FastAPI TestClient và SQLite); đầu cuối (Semgrep thật trên kho mẫu); hồi quy cho từng lỗi đã sửa |
| Kỹ thuật | LLM được thay bằng bản giả có kịch bản sẵn để kết quả lặp lại được; Docker được thay bằng bộ chạy cục bộ khi kiểm thử harness; mỗi chức năng có ít nhất một ca lỗi hoặc ca an toàn |
| Công cụ | pytest, pytest-cov; Ruff; ESLint, `tsc`, `next build` cho giao diện |
| Lệnh | `python -m pytest tests_v3 -q -p no:cacheprovider --cov=aegis --cov-report=term` |
| Tiêu chí đạt | Theo bản cam kết: ≥ 70 ca đạt, độ phủ ≥ 80%; không có ca lỗi trên CI trước khi gộp |
| Môi trường | Máy phát triển Windows 11, Python 3.12; CI Ubuntu với Python 3.10 và 3.12 |
| Lịch | Chạy trên máy trước mỗi commit; chạy tự động trên CI mỗi lần đẩy mã (hạng mục pipeline) |

## 2. Kết quả chạy

Lượt chạy ngày 26/12/2026 (Windows 11, Python 3.12, máy có Docker; tệp gốc [pytest-cov.txt](minh-chung/do-lai-2026-12-26/pytest-cov.txt)):

| Chỉ số | Kết quả | Cam kết |
|---|---|---|
| Số ca kiểm thử | 270 | ≥ 70 |
| Đạt | 268 | |
| Bỏ qua | 1 (thiếu báo cáo mẫu của công cụ ngoài) | |
| Lỗi | 1 (defect D25, đã sửa; chạy lại ca đó: đạt) | 0 |
| Thời gian | 1.016,65 giây (khoảng 17 phút) | |
| Độ phủ câu lệnh | 78% (8.399 trên 10.720 câu lệnh) | ≥ 80%: chưa đạt |

Độ phủ theo mô-đun:

| Mô-đun | Số câu lệnh | Độ phủ | Ghi chú |
|---|---|---|---|
| `web` (máy chủ, API) | 2.650 | 78,7% | |
| `autonomous` (điều tra đa tác tử) | 1.346 | 89,8% | |
| `trace` (truy vết) | 1.210 | 89,1% | |
| `triage` (thẩm định, chính sách, ý kiến thứ hai) | 968 | 88,9% | |
| `poc` (kiểm chứng bằng thực thi) | 950 | 29,5% | Harness chạy trong tiến trình con hoặc container riêng nên pytest-cov không ghi được dòng đã chạy; hành vi của harness được kiểm qua 46 ca trong `test_poc.py`, `test_poc_request.py`, `test_dismissal_audit.py` |
| `db` | 441 | 81,4% | |
| `variant` | 422 | 83,4% | |
| `detect` | 334 | 78,1% | |
| `eval` | 324 | 69,8% | |
| `pipeline.py` | 286 | 78,0% | |
| `evidence` | 197 | 90,4% | |
| `remediate` (sửa lỗi) | 190 | 56,3% | Thấp; nhánh gọi LLM thật và đẩy lên kho từ xa chưa có ca kiểm thử |
| Các mô-đun còn lại (15 mô-đun) | 1.402 | 0% đến 100% | Thấp nhất: `witness` 41,8%; `__main__` (điểm vào dòng lệnh, 2 câu lệnh) 0% |

Độ phủ chung 78% thấp hơn mốc 80% chủ yếu vì mô-đun `poc` (đo không được do chạy ngoài tiến trình) và `remediate`. Nếu không tính `poc`, độ phủ là 83,1% (8.119 trên 9.770 câu lệnh).

Các lượt trước (để so sánh):

| Ngày | Số ca | Kết quả | Độ phủ |
|---|---|---|---|
| 28/11/2026 | 71 | 71 đạt | 86% trên 3.037 câu lệnh |
| 10/12/2026 | 91 | 90 đạt, 1 bỏ qua | 79,16% trên 5.575 câu lệnh |
| 18/12/2026 | 136 | 135 đạt, 1 bỏ qua | 81,2% trên 7.786 câu lệnh |

Độ phủ chung thay đổi theo cả số câu lệnh được đo, vì mã mới được thêm vào giữa các lượt.

## 3. Bộ test case

Mã nguồn test tự động: thư mục [`tests_v3/`](https://github.com/PhucQuan/MultiAgent-SAST/tree/main/tests_v3).

Số ca theo tệp: `test_aegis_v3.py` 39, `test_poc_request.py` 35, `test_web.py` 26, `test_lifecycle.py` 24, `test_trace.py` 21, `test_second_opinion.py` 20, `test_autonomous.py` 18, `test_review_evaluation.py` 15, `test_integration.py` 11, `test_remediate_ci.py` 9, `test_variant.py` 7, `test_poc.py` 7, `test_verify.py` 5, `test_research_ablation.py` 5, `test_bandit.py` 5, `test_stats.py` 4, `test_semgrep_filter.py` 4, `test_dismissal_audit.py` 4, `test_batch_triage.py` 4, `test_skills.py` 3, `test_obligations.py` 3, `test_mcp.py` 1. Tổng 270 ca trong 22 tệp.

Test case theo chức năng (ca bình thường và ca lỗi hoặc biên):

| Chức năng | Ca bình thường | Ca lỗi, biên hoặc an toàn |
|---|---|---|
| Nhận đầu vào | `test_upload_zip_scans_and_streams_log` | `test_scan_reports_missing_directory_clearly`, `test_upload_rejects_unsafe_or_invalid_archives` |
| Bộ phát hiện | `test_parse_maps_cwe_severity_and_relativises_path`, `test_polyglot_all_languages_and_test_exclusion` | `test_semgrep_empty_output_gives_actionable_error`, `test_detector_skips_gracefully_when_not_installed` |
| Gộp cảnh báo | `test_same_sink_from_three_engines_becomes_one_finding` | `test_different_weaknesses_on_one_line_stay_separate` |
| Truy vết Python | `test_taint_crosses_files_through_parameters` | `test_untainted_parameter_stays_untainted_across_call`, `test_max_hops_limits_search` |
| Truy vết Java | `test_java_routes_find_sources_sinks_and_weak_algorithms` | `test_java_algorithm_resolved_from_project_properties` |
| Kiểm tra đường đi | `test_verify_accepts_real_cross_file_path` | `test_verify_rejects_invented_paths` |
| Sinh vai trò hàm | `test_synthesize_grounds_ids_and_verifies_roles` | `test_shared_helpers_skip_framework_entry_points` |
| Bằng chứng | `test_evidence_has_slice_sanitizer_callers` | `test_evidence_refuses_paths_outside_project` |
| Chính sách thẩm định | `test_s0_s1_and_policy_downgrades` | `test_ref_grounding_accepts_subrange_rejects_outside` |
| Đọc phản hồi LLM | `test_extract_json_fenced` | `test_salvage_label_from_truncated_answer_but_not_from_thinking`, `test_llm_client_does_not_cache_truncated_answers` |
| Lỗi hệ thống | `test_pipeline_fail_open_and_fp_suppression_in_sarif` | `test_llm_errors_redact_api_keys`, `test_llm_answer_survives_cache_write_failure` |
| Ý kiến thứ hai | `test_third_agent_settles_a_disagreement` | `test_second_reviewer_never_sees_the_first_answer_but_sees_callers`, `test_failed_call_or_already_decided_finding_is_never_dismissed` |
| Kiểm chứng bằng thực thi | `test_sql_injection_confirmed_and_bound_parameter_not`, `test_handler_reading_the_request` | `test_missing_entry_is_inconclusive_not_safe`, `test_shell_true_respects_quoting` |
| Kiểm chứng quyết định loại | `test_insufficient_and_name_only_dismissals_are_overturned` | `test_sufficient_dismissals_are_kept`, `test_non_dismissals_are_untouched` |
| Vòng đời cảnh báo, quality gate | `test_reviewer_decision_wins_over_machine`, `test_reviewer_decision_reaches_counts_gate_sarif_and_history` | `test_gate_never_calls_undecided_or_partial_a_pass` |
| Định danh cảnh báo | `test_fingerprint_survives_line_shifts_and_separates_identical_lines` | |
| Đăng nhập, phân quyền | `test_sign_in_and_roles` | `test_every_route_has_a_minimum_role`, `test_local_paths_are_admin_only_when_sign_in_is_required` |
| Sửa lỗi, nhánh Git | `test_commit_on_uploaded_copy_without_git_and_refuse_push_without_remote` | |
| Tích hợp CI | `test_ci_workflow_template_and_webhook_hmac` | `test_webhook_needs_a_secret_and_ignores_irrelevant_events` |
| Web, API | `test_pages_and_evaluation`, `test_dashboard_contract_scan_without_llm` | `test_rejects_bad_input`, `test_snippet_blocks_path_escape` |
| Chấm benchmark | `test_metrics_and_split`, `test_cohen_kappa_and_wilson_known_values` | `test_benchmark_route_selection_does_not_read_expected_cwe` |

Truy vết yêu cầu: cột "Kiểm tra bằng" trong bảng FR và NFR của tài liệu SRS/SDD nối mỗi yêu cầu với ca kiểm thử tương ứng.

## 4. Danh sách defect và trạng thái

| # | Defect | Phát hiện bằng | Trạng thái |
|---|---|---|---|
| D1 | Bộ chấm cũ chọn tuyến theo đáp án CWE nên điểm F1 0,872 bị thổi phồng | Rà mã khi nghi ngờ điểm cao | Đã sửa, rút lại số cũ; có ca chống tái phát `test_benchmark_route_selection_does_not_read_expected_cwe` |
| D2 | Cảnh báo chưa thẩm định (giữ theo fail-open) bị tính là "phát hiện" khi đánh giá CVE | Số liệu cao bất thường | Đã sửa: tách số đã thẩm định và số gồm cả chưa thẩm định |
| D3 | Sắp xếp tuyến lỗi `NoneType` khi cảnh báo không có điểm tuyến | Chạy thử CVE | Đã sửa |
| D4 | Tiến trình chạy nền dừng khi đóng phiên làm việc | Log bị cắt giữa chừng | Đã sửa: chạy bằng Task Scheduler |
| D5 | Tải mã CVE lỗi trên Windows (thư mục `aux`, ký tự `:`, đường dẫn dài) | 4 CVE tải thất bại | Đã xử lý: bật `core.longpaths`, thay bằng CVE kế tiếp |
| D6 | Dùng bộ kiểm tra đường đi làm bộ lọc cứng làm recall còn 0,346 | Chấm trên tập dev | Đã xử lý: không dùng trong cấu hình chuẩn |
| D7 | 4 CVE Python lỗi vì máy chủ LLM trả "Invalid model name" thoáng qua | Log lượt chạy | Còn mở: chưa chạy lại |
| D8 | Đề cử tuyến Java chưa gắn vào `aegis scan` và web | Rà mã khi viết SDD | Đã sửa: gắn vào lõi, có test |
| D9 | Java báo sai nhiều ở các loại cần luồng dữ liệu vì chỉ truy vết trong một phương thức | Scorecard OWASP | Còn mở, ghi là giới hạn |
| D10 | Dự án thật có nhiều cảnh báo nhưng ngân sách thẩm định có hạn, nhiều cảnh báo không được xem | Đánh giá CVE | Còn mở, ghi là giới hạn |
| D11 | Tập test Python từng được xem khi dò lỗi D1 nên không còn hoàn toàn độc lập | Nhìn lại quy trình | Ghi nhận, không sửa được; nêu trong báo cáo |
| D12 | 46 lỗi Ruff | Ruff | Đã sửa, còn 0 |
| D13 | Chưa có lịch sử chạy CI | Rà hồ sơ | Đã có: 28 lần chạy, 7 lần gần nhất đạt |
| D14 | ESLint: 4 lỗi `set-state-in-effect` | ESLint | Đã sửa: còn 0 lỗi, 35 cảnh báo mức thấp |
| D15 | Máy chủ web cố định ngôn ngữ Python nên giao diện chưa quét được Java | Vẽ bản đồ mã | Đã sửa (commit `2642621`) |
| D16 | Không endpoint nào kiểm tra người gọi | Rà bảo mật API | Đã sửa (commit `6d3ad07`): đăng nhập, vai trò tối thiểu cho mọi đường dẫn; ca `test_every_route_has_a_minimum_role` |
| D17 | Trang tích hợp của giao diện còn lệnh mẫu gọi gói cũ `aegis_sast` | Đọc mã | Đã sửa: không còn tham chiếu |
| D18 | Chức năng sửa lỗi bằng AI luôn rơi về mẫu đơn giản vì gọi sai tên phương thức của trình gọi LLM | Theo dõi log khi sửa lỗi trên dự án thật | Đã sửa (commit `0f6069a`) |
| D19 | Một số cảnh báo đa ngôn ngữ không lưu được vì nhãn mức độ viết hoa và tên bộ phát hiện chưa khớp ràng buộc dữ liệu | Quét toàn phần một dự án nhiều ngôn ngữ | Đã sửa, kiểm bằng quét tích hợp |
| D20 | Khung trợ lý vỡ bảng Markdown; vùng tô dòng mã khó đọc | Kiểm tra trực quan trên trình duyệt | Đã sửa |
| D21 | Job test trên CI lỗi vì máy chạy của GitHub chưa đặt tên Git nên ca tạo commit tự động thất bại | Lịch sử CI (lần 8 đến 21) | Đã sửa (commit `d323b59`) |
| D22 | Harness chạy thử gọi vào phần mã đăng ký route thay vì hàm xử lý của FastAPI, nên payload không tới hàm thật | Quét dự án Trust-Agent | Đã sửa: 30/30 route FastAPI của Trust-Agent nay vào đúng hàm xử lý; có ca kiểm thử |
| D23 | Harness nhận nhầm mô hình dữ liệu có tên kết thúc bằng "Request" là đối tượng request của khung web | Quét lại Trust-Agent | Đã sửa: chỉ nhận đúng tên kiểu request của khung web |
| D24 | Trên dự án thật, phụ thuộc bị thay bằng đối tượng giả làm hàm xử lý ném lỗi trước khi tới sink | Quét lại Trust-Agent (29/30 route dừng giữa chừng) | Còn mở: cần ảnh Docker có phụ thuộc thật của dự án |
| D25 | Ca `test_scan_depth_changes_evidence_and_missing_engines_are_reported` lỗi trên máy có Docker: bước PoC chạy thật, xác nhận tuyến RCE của dự án mẫu và đổi trạng thái cảnh báo, trong khi ca này chỉ cần đo độ sâu phân tích. Trên CI (không có Docker) ca vẫn đạt | Lượt chạy toàn bộ ngày 26/12 | Đã sửa: tắt PoC trong ca này như ca kế bên; chạy lại ca đó: đạt |
