# Đặc tả yêu cầu và thiết kế: SRS và SDD (hạn 01/12)

Mọi sơ đồ và bảng dưới đây vẽ theo mã nguồn hiện tại (thư mục `aegis/`), không dùng sơ đồ mẫu.

# Phần A. SRS: đặc tả yêu cầu

## A1. Bài toán
Công cụ quét mã nguồn tìm lỗ hổng thường báo rất nhiều cảnh báo sai, nên người xem mệt và bỏ qua. Aegis-SAST quét mã Python và Java, rồi dùng mô hình ngôn ngữ (LLM) để loại cảnh báo sai. LLM chỉ được loại một cảnh báo khi chỉ ra được đoạn mã thật làm bằng chứng.

## A2. Người dùng
- **Lập trình viên, người kiểm thử bảo mật:** chạy quét, xem cảnh báo, đánh dấu đúng hoặc sai.
- **Người làm nghiên cứu:** chạy chấm điểm trên benchmark và CVE để đo hiệu quả.

## A3. Yêu cầu chức năng
| Mã | Yêu cầu | Kiểm tra bằng |
|---|---|---|
| FR1 | Nhận một thư mục mã nguồn; báo lỗi rõ nếu thư mục không tồn tại | `test_scan_reports_missing_directory_clearly` |
| FR2 | Chạy Semgrep để tìm cảnh báo; báo lỗi dễ hiểu khi Semgrep không trả kết quả | `test_semgrep_empty_output_gives_actionable_error` |
| FR3 | Đề cử tuyến dữ liệu từ nơi nhập vào tới điểm nguy hiểm (Python liên tệp; Java trong một phương thức), cả hai chạy trong `Pipeline` | `test_taint_crosses_files_through_parameters`, `test_java_routes_find_sources_sinks_and_weak_algorithms`, `test_pipeline_java_routes_rule_verdicts_and_llm_for_flow` |
| FR4 | Tự sinh vai trò bảo mật của hàm tiện ích trong dự án (nguồn, làm sạch, chuyển tiếp, điểm nguy hiểm, trung tính) và kiểm chứng trong mã | `test_synthesize_grounds_ids_and_verifies_roles` |
| FR5 | Đóng gói bằng chứng cho mỗi cảnh báo (đoạn mã, đường gọi, hàm làm sạch) | `test_evidence_has_slice_sanitizer_callers` |
| FR6 | LLM gán nhãn: đúng, sai, hoặc không đủ bằng chứng (giữ lại) | `test_s0_s1_and_policy_downgrades` |
| FR7 | Chỉ chấp nhận kết luận "sai" khi trích dẫn đúng vị trí nằm trong bằng chứng | `test_ref_grounding_accepts_subrange_rejects_outside` |
| FR8 | Khi LLM lỗi thì giữ lại cảnh báo (fail-open) | `test_pipeline_fail_open_and_fp_suppression_in_sarif` |
| FR9 | Chế độ product không bao giờ loại cảnh báo mức High và Critical | `test_s0_s1_and_policy_downgrades` |
| FR10 | Xuất báo cáo JSON, Markdown, SARIF | `test_pipeline_end_to_end_with_reports` |
| FR11 | Web: bắt đầu quét, xem trạng thái, xem kết quả, xem đoạn mã, tải SARIF và Markdown, đánh dấu cảnh báo | `test_dashboard_contract_scan_without_llm` |
| FR12 | Chấm benchmark có tách tập dev và test, tính Precision, Recall, F1, khoảng tin cậy | `test_metrics_and_split`, `test_eval_runner_end_to_end` |
| FR13 | Tranh luận nhiều tác tử (prosecutor, defender, judge) cho ca khó, tùy chọn | `test_court_transcript_and_abstain` |

## A4. Yêu cầu phi chức năng
| Mã | Yêu cầu | Cách đạt hoặc đo |
|---|---|---|
| NFR1 | An toàn: không đọc tệp ngoài thư mục dự án | `test_snippet_blocks_path_escape`, `test_evidence_refuses_paths_outside_project` |
| NFR2 | Không lộ khóa API trong thông báo lỗi | `test_llm_errors_redact_api_keys` |
| NFR3 | Không rò rỉ nhãn khi chấm: việc chọn tuyến không đọc đáp án | `test_benchmark_route_selection_does_not_read_expected_cwe` |
| NFR4 | Chịu lỗi: LLM lỗi hoặc trả lời bị cắt dở không làm hỏng lượt quét và không bị lưu vào cache | `test_llm_client_does_not_cache_truncated_answers` |
| NFR5 | Hiệu năng: quét một dự án mất 15 đến 40 phút khi triage 80 cảnh báo (số đo từ lượt chạy CVE) | log lượt chạy |
| NFR6 | Độ chính xác: ngưỡng ghi trong file mục tiêu và metric | tài liệu 129 |
| NFR7 | Chạy trên Windows (đã kiểm tra), Python 3.10 trở lên; Linux sẽ được CI kiểm tra | `requirements-dev.txt`, CI |

## A5. Giới hạn đã biết
- Đề cử tuyến Java đã gắn vào `Pipeline` (`aegis scan --language java --trace-routes`). Điểm Java F1 0,840 đo bằng script `scripts/run_java_benchmark.py`, còn đường `Pipeline` giữ mọi tuyến của mỗi ca nên chưa đo đầy đủ (mẫu 100 ca dev cho F1 0,717).
- Java chỉ theo dõi dữ liệu trong một phương thức.

# Phần B. SDD: thiết kế

## B1. Kiến trúc tổng thể
```mermaid
flowchart LR
    A[Thư mục mã nguồn] --> B[Detect: Semgrep]
    A --> C[Trace: đề cử tuyến Python và Java]
    A --> D[Skills: sinh vai trò hàm tiện ích]
    B --> E[Gộp và loại trùng cảnh báo]
    C --> E
    D --> F[Evidence: đóng gói bằng chứng]
    E --> F
    F --> G[Triage: LLM theo chiến lược S0 đến S5]
    G --> H[Policy: kiểm tra trích dẫn, bảo vệ High và Critical]
    H --> I[Report: JSON, Markdown, SARIF]
    I --> J[Web: FastAPI và Next.js]
```

## B2. Các module (thư mục `aegis/`)
| Module | Việc làm |
|---|---|
| `detect/` | Chạy Semgrep, đọc SARIF |
| `trace/` | Đồ thị gọi hàm và theo dõi dữ liệu Python liên tệp (`surface.py`, `routes.py`); đề cử tuyến Java và luật kiểm tra thuật toán, cookie (`java_routes.py`); kiểm tra đường đi (`verify.py`) |
| `skills/` | Sinh vai trò bảo mật cho hàm tiện ích rồi kiểm chứng trong mã (`synth.py`) |
| `evidence/` | Cắt đoạn mã liên quan, tìm hàm làm sạch và nơi gọi |
| `triage/` | Các chiến lược lọc (`simple`, `cascade`, `court`, `agent_tools`, `pathgate`) và `policy.py` |
| `llm/` | Gọi LLM, ghi cache, che khóa API |
| `report.py` | Xuất báo cáo |
| `web/` | Máy chủ FastAPI và dịch vụ quét |
| `eval/` | Chấm OWASP Benchmark |
| `pipeline.py` | Nối các bước (lớp `Pipeline` và `Config`) |

## B3. Dữ liệu
Hệ thống không dùng cơ sở dữ liệu. Dữ liệu là các đối tượng định nghĩa trong `aegis/ir/models.py` và lưu thành tệp JSON.

| Đối tượng | Trường chính |
|---|---|
| `Finding` | `id` (băm từ engine, luật, tệp, dòng), `engine`, `rule_id`, `cwe`, `severity`, `file`, `line`, `message`, `origin` |
| `Evidence` | `kind` (code_slice, call_path, sanitizer...), `ref` (ví dụ `app.py:12-20`), `content` |
| `EvidencePack` | `finding_id`, danh sách `Evidence` |
| `Verdict` | `finding_id`, `label` (true_positive, false_positive, abstain), `confidence`, `reasoning`, `cited_refs`, `strategy`, `policy_events`, số token và số lần gọi LLM |

Kết quả mỗi lần quét lưu ở thư mục làm việc: báo cáo JSON, Markdown, SARIF.

## B4. Luồng xử lý chính: một lượt quét
```mermaid
sequenceDiagram
    participant U as Người dùng
    participant W as Web hoặc CLI
    participant P as Pipeline
    participant S as Semgrep
    participant L as LLM
    U->>W: Gửi thư mục cần quét
    W->>P: run(thư mục)
    P->>S: Quét, lấy cảnh báo
    P->>P: Đề cử tuyến, loại trùng
    P->>P: Đóng gói bằng chứng cho từng cảnh báo
    loop mỗi cảnh báo, chạy song song
        P->>L: Hỏi có phải cảnh báo sai không
        L-->>P: Nhãn, lý do, vị trí trích dẫn
        P->>P: Policy kiểm tra trích dẫn có trong bằng chứng
    end
    P-->>W: Danh sách cảnh báo kèm nhãn
    W-->>U: Hiển thị, tải SARIF hoặc Markdown
```
Quy tắc trong `policy.py`: nếu LLM kết luận "sai" mà không trích dẫn được vị trí có trong bằng chứng thì hạ xuống "không đủ bằng chứng" và giữ lại cảnh báo. Ở chế độ product, mức High và Critical không bao giờ bị loại.

## B5. Sơ đồ API (máy chủ FastAPI, `aegis/web/server.py`)
| Phương thức | Đường dẫn | Việc làm |
|---|---|---|
| GET | `/api/v1/status` | Trạng thái máy chủ |
| POST | `/api/v1/scan` | Bắt đầu quét một thư mục |
| GET | `/api/v1/scan/{sid}/status` | Trạng thái lượt quét |
| GET | `/api/v1/scan/{sid}/results` | Kết quả |
| GET | `/api/v1/scan/{sid}/export/sarif` | Xuất SARIF |
| GET | `/api/v1/scan/{sid}/export/markdown` | Xuất Markdown |
| GET | `/api/v1/scan/{sid}/export/patch` | Gợi ý bản vá |
| POST | `/api/v1/findings/{fingerprint}/disposition` | Đánh dấu một cảnh báo |
| GET | `/api/scans`, `/api/scans/{sid}` | Danh sách và chi tiết lượt quét (cho bảng điều khiển) |
| GET | `/api/scans/{sid}/download/{fmt}` | Tải báo cáo |
| GET | `/api/evaluation` | Số liệu đánh giá hiển thị trên bảng điều khiển |
| GET | `/`, `/api/info` | Trang gọn, thông tin phiên bản |

Bảng điều khiển Next.js (`apps/findings-dashboard`) gọi các đường dẫn trên.
