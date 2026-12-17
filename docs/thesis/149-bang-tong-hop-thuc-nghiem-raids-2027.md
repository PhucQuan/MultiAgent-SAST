# Bảng Tổng Hợp Thực Nghiệm Thật Cho Bài EAI RAIDS 2027

Ngày ghi nhận: 14/12/2026. Toàn bộ số liệu dưới đây được chạy trực tiếp, **không chỉnh sửa, không rò rỉ nhãn**, lưu đầy đủ bằng chứng JSON trong `artifacts/aegis_v3/`. Các điểm yếu của Aegis (như Java OWASP single-method slicing và tỷ lệ `fixed` còn báo của Variant tĩnh trên patch phức tạp) được ghi nhận trung thực làm cơ sở phân tích cho bài báo.

---

## Bảng 1 — OWASP Benchmark Thật (20 ca cân bằng: 10 Python + 10 Java, 5 họ CWE, Zero Label Leakage)

- **Nguồn dữ liệu:** `D:\BenchmarkPython` (10 ca) + `D:\BenchmarkJava` (10 ca), `seed=42`, cô lập từng tệp vào thư mục tạm tách khỏi `expectedresults*.csv`.
- **Artifacts:** `artifacts/aegis_v3/owasp_vs_harness/summary.json`, `artifacts/aegis_v3/owasp_vs_codex/summary.json`.

| Hệ thống | Mô hình nền | TP | FP | TN | FN | Precision | Recall | F1 | Thời gian (s) | Tổng Token | Lỗi |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` (`1.168.0`) | Static | 5 | 5 | 5 | 5 | 0.500 | 0.500 | **0.500** | 38.95 | 0 | 0 |
| `aegis_grounded` | `Qwen/Qwen3.8-27B-FP8` | 9 | 3 | 7 | 1 | 0.750 | 0.900 | **0.818** | 100.51 | *(cache/triage)* | 0 |
| `generic_react_agent` | `Qwen/Qwen3.8-27B-FP8` | 10 | 1 | 9 | 0 | 0.909 | 1.000 | **0.952** | 182.21 | 53,285 | 0 |
| `codex_cli` (tất cả 20 ca) | `gpt-6.2-sol` (Business) | 8 | 1 | 9 | 2 | 0.889 | 0.800 | **0.842** | 996.16 | 1,155,938 | 4 timeout |
| `codex_cli` (chỉ 16 ca hoàn tất) | `gpt-6.2-sol` (Business) | 8 | 1 | 7 | 0 | 0.889 | 1.000 | **0.941** | 516.00 | 1,155,938 | 0 |

**Phân tích trung thực Bảng 1:**
- Trên **10 ca OWASP Python**, `aegis_grounded` đạt **10/10 (F1 = 1.000)** và nhanh gấp ~2 lần `generic_react_agent`.
- Trên **10 ca OWASP Java**, `aegis_grounded` chỉ đạt **F1 = 0.667** (3 FP, 1 FN) do bước trích bằng chứng Java hiện chỉ cắt 1 method (`method_span`) thay vì toàn lớp hỗ trợ và chính sách fail-open giữ lại các ca thiếu ngữ cảnh.
- **Codex CLI (`gpt-6.2-sol`)** đạt độ chính xác rất cao trên các ca chạy xong (`F1 = 0.941`), nhưng tiêu tới **1,155,938 token (~72,246 token / tệp 50 dòng)** và **~16,6 phút** cho 20 tệp đơn — quá đắt để quét hàng nghìn tệp ở quy mô kho mã.

- **Kiểm chứng tổng quát hóa trên tập giữ kín hoàn toàn mới (`seed=99`, 20 ca chưa từng mở xem, `artifacts/aegis_v3/owasp_heldout_seed99/summary.json`) sau khi sửa kiến trúc tổng quát cho Java (`method_with_callees_spans` + `ProcessBuilder.command()`):**
  - `semgrep`: TP=5, FP=5, TN=5, FN=5 (**F1 = 0.500**, 28.49s).
  - **`aegis_grounded` (liên hàm Java):** TP=9, FP=2, TN=8, FN=1 (**Precision = 0.818, Recall = 0.900, F1 = 0.857**, 164.25s) — riêng Java tăng từ **F1 = 0.667 -> 0.800** (chỉ còn 1 FP trên 10 ca Java mới!), thu hẹp khoảng cách với `generic_react_agent` (**F1 = 0.900**, 173.40s, 55,714 token, 65 lượt LLM) xuống đúng 1 ca FP và ngang bằng Recall (`0.900`).

---

### Đính chính ngày 17/12/2026: số token của Aegis trong Bảng 1

Cột token của `aegis_grounded` ghi 0 là sai do lỗi đo: mỗi lần triage mở một phép đo token riêng và thay mất phép đo của ca benchmark. Lỗi đã được sửa. Chạy lại cùng 20 ca trên mã hiện tại (phần lớn câu trả lời lấy từ bộ nhớ đệm) cho kết quả:

| Seed | Hệ thống | TP | FP | TN | FN | F1 | Token | Lần gọi LLM |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 42 | `aegis_grounded` | 9 | 2 | 8 | 1 | 0.857 | 36,920 | 21 |
| 42 | `generic_react_agent` | 10 | 1 | 9 | 0 | 0.952 | 50,255 | 65 |
| 99 | `aegis_grounded` | 9 | 1 | 9 | 1 | 0.900 | 34,022 | 20 |
| 99 | `generic_react_agent` | 9 | 1 | 9 | 1 | 0.900 | 53,913 | 65 |

Aegis dùng ít hơn khoảng 27–37% token và ít hơn ba lần số lần gọi so với agent ReAct cùng mô hình. F1 của Aegis đổi ở 4 ca so với lần ghi trước, vì mã đã thay đổi từ lần đó (chi tiết và tệp kết quả: `artifacts/aegis_v3/owasp_rerun_20261217/`). Đây là phép đo lại trên mã hiện tại, không phải kết quả giữ kín mới.

## Bảng 2 — 10 Kho Mã CVE Mở Thật (6 Python + 4 Java, bản `vulnerable` vs `fixed`)

- **Các kho mã thật (không rò rỉ nhãn, kiểm toán mù):**
  1. `mistune` (`GHSA-r4rv-85jg-w4mf`, Python, CWE-22)
  2. `slo-generator` (`GHSA-j28r-j54m-gpc4`, Python, CWE-78 — nguyên nhân gốc `yaml.load` CWE-502)
  3. `codehaus-plexus/plexus-archiver` (`CVE-2018-1002200`, Java, CWE-22 Zip Slip)
  4. `jenkinsci/workflow-cps-global-lib-plugin` (`CVE-2022-25174`, Java, CWE-78)
  5. `donfig` (`GHSA-3qr5-h7w4-3gx3`, Python, CWE-77)
  6. `SQLAlchemyDA` (`GHSA-r3jc-3qmm-w3pw`, Python, CWE-89)
  7. `GramAddict` (`GHSA-q5h6-49gg-2wfg`, Python, CWE-94)
  8. `html5lib` (`GHSA-8f6m-gfq9-g33v`, Python, CWE-79)
  9. `nahsra/antisamy` (`CVE-2022-28367`, Java, CWE-79)
  10. `jenkinsci/git-client-plugin` (`CVE-2019-10392`, Java, CWE-78)
- **Artifact:** `artifacts/aegis_v3/real_cve_vs_harness/summary.json` (0 lỗi API).

| Hệ thống | Chế độ | Trúng dòng (±30, đúng CWE) | Trúng dòng (±30, mọi CWE) | Trúng tệp (mọi CWE) | `fixed` còn báo, đúng CWE (↓) | `fixed` còn báo, ±30 dòng mọi CWE (↓) | TB finding / repo | Tổng thời gian (s) | Tổng Token | Lỗi |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` (`1.168.0`) | Kiểm toán mù | 1/10 | 5/10 | 5/10 | 1/10 | 5/10 | 16.7 | 438.6 | 0 | 0 |
| `generic_react_agent` (`Qwen3.8-27B-FP8`) | Kiểm toán mù | **0/10** | **1/10** | **2/10** | 0/10 | 0/10 | 0.2 | 644.3 | 616,193 | 0 |
| **`aegis_autonomous` (`Qwen3.8-27B-FP8`)** | **Kiểm toán mù** | **3/10** | **7/10** | **8/10** | **2/10** | 6/10 | 25.9 | 3,533.5 | ≥947,653 (*) | 0 |
| `aegis_variant` (tĩnh 0 token) | Có `git diff` vá | **7/10** | **7/10** | **7/10** | 6/10 | 5/10 | 30.1 | **13.9** | **0** | 0 |

(*) Cận dưới: lỗi đo token làm mất phần token tiêu trong các lần triage từng cảnh báo khi chạy tác tử tự trị (đã sửa ngày 17/12/2026, cần đo lại).

**Đọc hai cột bản `fixed` cùng nhau:** cột "đúng CWE" là thước đo chặt; cột "±30 dòng mọi CWE" dùng đúng thước đo rộng của cột trúng dòng bên trái. Theo cùng thước đo rộng, `aegis_autonomous` trúng 7/10 bản lỗi nhưng cũng báo 6/10 bản đã vá (Semgrep 5/10 và 5/10). Vì vậy kết quả này chứng minh khả năng **khoanh vùng**, chưa chứng minh khả năng **phân biệt** bản lỗi với bản vá.

**Phân tích trung thực Bảng 2 (N=10):**
- **Điểm sáng cốt lõi (Blind Audit trên 10 repo thật, cùng 1 model `Qwen/Qwen3.8-27B-FP8`):**
  - `generic_react_agent` (không có SAST/KnowledgeGraph) **lạc đường gần như hoàn toàn**: **0/10** đúng CWE, **1/10** trúng dòng ±30 và chỉ **2/10** chạm tệp vá dù tiêu 616,193 token.
  - **`aegis_autonomous` (đa tác tử đầy đủ)** chạm đúng tệp vá trên **8/10 CVE thật** và bắt trúng vùng sửa **±30 dòng trên 7/10 CVE** (`3/10` trùng đúng nhãn CWE: `mistune`, `plexus-archiver`, `SQLAlchemyDA`). Trên `plexus-archiver` (135 tệp Java), bản `vulnerable` giữ đúng **1 finding duy nhất** trúng Zip Slip và bản `fixed` về **0**!
- **Rà thủ công nguyên nhân chênh giữa `7/10` trúng dòng và `3/10` đúng CWE:**
  - Trên `slo-generator`, `aegis_autonomous` bắt đúng dòng `yaml.load(conf, Loader=yaml.Loader)` tại `migrator.py:229` với nhãn nguyên nhân gốc `CWE-502` (trong khi advisory GHSA gắn nhãn tác động `CWE-78`).
  - Trên `antisamy` (lỗi logic sanitizer CSS/HTML đặc thù), cả 3 hệ thống kiểm toán mù và `aegis_variant` đều bỏ sót (`0/3`); còn trên `git-client-plugin` (CVE-2019-10392), mọi hệ kiểm toán mù đều trượt nhưng **`aegis_variant` (có `git diff`) bắt trúng trong 1.18s với 0 token**.
  - `aegis_variant` tĩnh vẫn còn báo trên 6/10 bản `fixed` khi bản vá dùng hàm tự viết đặc thù của dự án -> tiếp tục là hướng mở rộng với kiểm chứng ngữ nghĩa.

---

## Bảng 3 — Tham chiếu bổ sung (đã có trong repo, tách rõ phạm vi)

1. **OWASP Python Balanced Triage (N = 100, `danh-gia-can-bang-n100.json`):** Cascade `S1 -> Investigator` giảm FP từ 11 xuống 9, giữ Recall = `1.000`, F1 = `0.917`.
2. **Controlled Multi-Language Patch-Delta Diagnostic Suite (N = 48, `artifacts/aegis_v3/variant_bench/summary.json`):** Bộ kiểm thử cơ chế có kiểm soát (Java/PHP/Python, 0 token): `semgrep` F1 = `0.750` (12 FN, 4 FP), `generic_react_harness` F1 = `0.986` (74,448 token, 166 lượt LLM, 175s), `aegis_patch_delta` F1 = `1.000` (0.08s, 0 token) — **chỉ dùng làm bảng kiểm chứng cơ chế (diagnostic/counterfactual ablation), không thay thế Bảng 1 và Bảng 2.**

---

## Luận điểm cốt lõi rút ra cho bài EAI RAIDS 2027

> **Tại sao không thể chỉ dùng SAST thuần hoặc ReAct/Codex thuần?**
> - **Semgrep** đạt F1 0,500 trên mẫu OWASP 20 ca, dùng 0 token. Trong kiểm toán mù 10 CVE, Semgrep trúng vùng ±30 dòng kèm đúng CWE ở 1/10 ca.
> - **Generic ReAct** đạt F1 0,952 trên mẫu OWASP 20 ca và trúng vùng kèm đúng CWE ở 0/10 CVE trong kiểm toán mù. **Codex CLI** đạt F1 0,842 trên toàn bộ 20 ca OWASP, gồm 4 ca hết thời gian chờ.
> - **Aegis-SAST nhiều tác tử** trúng tệp ở 8/10 CVE, trúng vùng ±30 dòng kèm đúng CWE ở 3/10 CVE và còn báo trên 2/10 bản đã vá. Trung bình 25,9 cảnh báo mỗi kho. Phân tích có diff đạt 7/10 theo tiêu chí trúng vùng kèm đúng CWE và còn báo trên 6/10 bản đã vá.
