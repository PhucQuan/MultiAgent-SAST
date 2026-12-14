# Patch-Delta Variant Analysis đa ngôn ngữ (Python / Java / PHP) và định vị đóng góp khoa học

Ngày 14/12/2026. Tài liệu này tổng hợp các công trình nghiên cứu SAST/Variant Analysis gần đây cùng kinh nghiệm công cụ mã nguồn mở thực tế (như Tabby, LLMDFA, IRIS, RepoAudit, PatchCon, JITVul), đồng thời ghi nhận phần hiện thực vừa bổ sung cho Aegis-SAST.

## 1. Tổng hợp ý tưởng từ bài báo và công cụ thực tế

| Công trình / Công cụ | Tư tưởng cốt lõi | Hạn chế cần khắc phục | Aegis kế thừa và kết hợp ra sao |
|---|---|---|---|
| **Tabby** (`wh1t3p1g`, Java CPG) | Dựng đồ thị lời gọi & taint cho Java; truy ngược từ sink (deserialization, JNDI, SpEL, file, SQL) về điểm vào web | Phụ thuộc biên dịch JAR/WAR và cơ sở dữ liệu Neo4j nặng | Học cơ chế **truy ngược từ sink về điểm vào (backward call-chain)** và danh mục sink/entry thực tế của Java (Spring/Servlet) |
| **LLMDFA** (NeurIPS 2024) | Phân tích luồng dữ liệu **không cần biên dịch** dựa trên AST/Tree-sitter và tóm tắt hàm | Chi phí gọi LLM lớn khi quét toàn kho | Dùng bộ trích xuất bề mặt **không cần biên dịch** (`MultiSurface`) cho Java (`tree-sitter-java`) và PHP (phân tích cấu trúc theo khối) |
| **IRIS** (ICLR 2025) | Kết hợp LLM suy diễn đặc tả taint với bộ phân tích tĩnh toàn kho (CWE-Bench-Java) | Phụ thuộc CodeQL DB; bỏ sót cạnh dữ liệu qua wrapper/trạng thái | Tách rõ **neo tĩnh xác định** và phần **LLM mở rộng đặc trưng tùy chọn** (`--enrich`), tránh phụ thuộc hoàn toàn vào LLM |
| **RepoAudit** (ICML 2025) | Audit theo nhu cầu trên toàn kho có bộ nhớ và bộ kiểm chứng | Giới hạn độ sâu chuỗi gọi và ngân sách | Giữ ngân sách hữu hạn (`max_depth=6`) và tái sử dụng KnowledgeGraph dùng chung cho các tác tử |
| **PatchCon / JITVul / VLoc Bench** (2025–2026) | Học/đánh giá từ **cặp trước–sau bản vá**; chỉ phát hiện được bản lỗi mà không phân biệt được bản đã vá là chưa đạt | Nhiều bộ dò báo nhầm cả vị trí đã vá hoặc bỏ sót bản vá thiếu (incomplete fix) | Trích xuất **`PatchDelta` (sink + guard mới thêm)** từ unified diff, phân biệt 3 trạng thái: `unpatched_variant`, `incomplete_guard_variant`, `guarded` |
| **VulnHunter / DeepAudit** (2025–2026) | Tư duy attacker-first từ điểm vào web kết hợp tác tử tự trị | Dễ sinh báo cáo ảo giác nếu không kiểm soát trích dẫn | Giữ chính sách **grounded citation** của Aegis: LLM muốn bác bỏ ứng viên (`false_positive`) bắt buộc phải trích đúng `file:start-end` trong gói bằng chứng |

## 2. Kiến trúc vừa triển khai trong Aegis-SAST

```mermaid
flowchart LR
    DIFF[Patch Diff or Advisory Seed] --> EXT[PatchDelta and VariantSignature Extractor]
    EXT -. optional LLM .-> ENR[Regex-Validated Signature Enrichment]
    REPO[Python / Java / PHP Repository] --> SURF[Python Surface + MultiSurface Java/PHP]
    SURF --> KG[Shared KnowledgeGraph]
    EXT --> SWEEP[Compilation-Free Variant Sweeper]
    ENR --> SWEEP
    SURF --> SWEEP
    SWEEP --> GUARD[Call-Chain Guard Completeness Check]
    GUARD --> ACTIVE[unpatched_variant / incomplete_guard_variant]
    GUARD --> SUPP[guarded / patched]
    ACTIVE -. optional LLM .-> VER[Grounded Citation Verifier]
    VER --> DOSSIER[Researcher Dossier JSON + Markdown]
```

### Các mô-đun mới và cập nhật

1. **`aegis/trace/multi_surface.py` (`MultiSurface`)**:
   - **Java:** phân tích bằng `tree-sitter-java` (không cần biên dịch Maven/Gradle), trích xuất lớp, phương thức, annotation điểm vào (`@GetMapping`, `@PostMapping`, `@RequestMapping`, `@Path`, `doGet`/`doPost`), danh mục sink thực tế (`Runtime.exec`, `ProcessBuilder`, `ObjectInputStream.readObject`, `InitialContext.lookup`, `SpelExpressionParser`, `DocumentBuilder.parse`, `Files.*`, `executeQuery`, `openConnection`...) và lời gọi liên tệp.
   - **PHP:** bộ phân tích cấu trúc theo khối dấu ngoặc (không cần cài thêm binary ngoài), nhận diện `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`/`$_FILES`, Controller, top-level `<script>`, lời gọi hàm/phương thức liên tệp và sink thực tế (`unserialize`, `eval`, `system`/`exec`/`shell_exec`, `include`/`require`, `file_get_contents`/`move_uploaded_file`, `mysqli_query`/`PDO::query`/`DB::raw`, `curl_exec`, `simplexml_load_string`).
   - Hỗ trợ `backward_paths_to_entry(func_id, max_depth=6)` truy ngược từ hàm chứa sink về điểm vào web.
2. **`aegis/variant/` (`models.py`, `extractor.py`, `matcher.py`, `engine.py`)**:
   - Trích xuất `PatchDelta` và `VariantSignature` xác định từ unified diff (hỗ trợ CWE-22, CWE-502, CWE-89, CWE-78, CWE-917, CWE-918, CWE-611).
   - Đánh giá guard trên **toàn bộ chuỗi gọi** (`entry -> ... -> sink_func`), nhận diện:
     - `unpatched_variant`: thiếu hoàn toàn guard của bản vá.
     - `incomplete_guard_variant`: dùng guard yếu có thể vượt qua (vd `replace("../", "")`) hoặc chỉ có một phần guard (vd gọi `.normalize()` nhưng quên `.startsWith(baseDir)`).
     - `guarded`: đã có đủ guard tương đương bản vá (dùng để kiểm chứng phân biệt trước/sau vá).
   - Tách rõ `is_seed_file=True` (vị trí gốc của bản vá) với `is_seed_file=False` (biến thể ở tệp anh em mới).
3. **Tích hợp KnowledgeGraph và CLI**:
   - `aegis/autonomous/kg_build.py`: nạp thêm nút `FUNC`, `SINK`, cạnh `CALLS`, `HAS_SINK`, `REACHES` cho cả Java và PHP vào `KnowledgeGraph`.
   - `aegis/cli.py`: thêm lệnh `aegis variant <repo> --patch <fix.diff> | --seed <seed.json> [--language auto|python|java|php] [--enrich] [--verify]`.

## 3. Tách bạch 4 khía cạnh cho khóa luận

### 3.1. Hiện trạng triển khai (Current Implementation)
- Đã có bộ trích xuất bề mặt và đồ thị lời gọi ngược không cần biên dịch cho **Python, Java và PHP**.
- Đã có pipeline **Patch-Delta Variant Analysis** chạy được cả chế độ **thuần tĩnh (0 token)** lẫn chế độ **lai có LLM (`--enrich`, `--verify`)** với chính sách trích dẫn mã có căn cứ.
- Đã xuất hồ sơ nghiên cứu (`variant_report.json`, `variant_report.md`) và có bộ kiểm thử tự động trong `tests_v3/test_variant.py` (7 ca kiểm thử cho Java, PHP, Python, KG, CLI và grounding policy).

### 3.2. Khoảng trống kỹ thuật còn lại (Engineering Gaps)
- **Phân giải lời gọi động:** Java reflection/interface dispatch và PHP dynamic dispatch (`$obj->$method()`, magic methods `__wakeup`/`__destruct` trong chuỗi POP gadget) chưa được giải đầy đủ bằng phân tích tĩnh thuần.
- **Kiểm chứng guard theo ngữ nghĩa luồng điều khiển:** bộ kiểm tra hiện tại kiểm tra sự hiện diện của các guard trong chuỗi gọi; chưa chứng minh bằng phân tích đường đi rằng biến đi vào guard chính là biến đi vào sink và nhánh từ chối có thoát trước sink.
- **Đánh giá trên tập CVE thực cỡ lớn:** chưa chạy phép đo định lượng trên một bộ benchmark công khai gồm hàng chục cặp CVE Java/PHP thực tế có tệp anh em (như CWE-Bench-Java hoặc tập CVE PHP có bản vá công khai).

### 3.3. Đóng góp nghiên cứu có thể bảo vệ (Research Contribution)
Thay vì tuyên bố chung chung "AI tự tìm zero-day", đóng góp khoa học rõ ràng và đo được của Aegis là:
> **Phân tích biến thể dẫn đường bởi sai khác bản vá (Patch-Delta-Guided Variant Analysis) đa ngôn ngữ không cần biên dịch, kết hợp kiểm tra tính đầy đủ của guard trên chuỗi gọi ngược và xác minh LLM có trích dẫn.**

Giao thức thực nghiệm đề xuất để chứng minh đóng góp (không rò rỉ nhãn):
1. **Phân biệt trước/sau bản vá (Before/After Patch Discrimination — kiểu JITVul):** trên tập N bản vá CVE Java/PHP/Python, đo tỷ lệ phiên bản trước vá bị báo `unpatched_variant` và phiên bản sau vá chuyển đúng sang `guarded`.
2. **Phát hiện bản vá thiếu (Incomplete-Guard Detection):** tạo các biến thể phản thực (bỏ `startsWith`, thay bằng `replace("../", "")`, bỏ `allowed_classes => false`) và đo độ chính xác phân loại `incomplete_guard_variant`.
3. **Săn biến thể trên tệp anh em (Sibling Variant Recall):** tách riêng vị trí gốc (`is_seed_file=True`) khỏi vị trí mới (`is_seed_file=False`), đo số biến thể thật tìm thêm được ngoài tệp vá và chi phí token/thời gian trên mỗi biến thể thật so với baseline Semgrep/ReAct thuần.

### 3.4. Giá trị trình diễn (Demo Value)
Người nghiên cứu bảo mật chỉ cần đưa một tệp `git diff` của CVE vừa công bố vào kho mã mục tiêu:

```powershell
# Quét biến thể thuần tĩnh (0 chi phí LLM) từ bản vá CVE trên kho Java/PHP/Python
aegis variant D:\repos\target-app --patch D:\patches\cve-fix.diff -o D:\out\variant

# Bật mở rộng đặc trưng và xác minh có trích dẫn bằng LLM
aegis variant D:\repos\target-app --patch D:\patches\cve-fix.diff --enrich --verify -o D:\out\variant-llm
```

Kết quả trả ra `variant_report.md` và `variant_report.json` xếp hạng sẵn các endpoint anh em chưa vá hoặc vá thiếu kèm chuỗi gọi từ controller tới sink.
