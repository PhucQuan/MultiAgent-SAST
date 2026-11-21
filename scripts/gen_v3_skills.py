"""Sinh bộ skill v3 vào skills/ (chạy lại an toàn, ghi đè)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "skills"

YAML = """interface:
  display_name: "{name}"
  short_description: "{short}"
  default_prompt: "{prompt}"

policy:
  allow_implicit_invocation: true
"""

SKILLS = {
    "aegis-v3-spec-agent": ("Aegis Spec Agent", "LLM-inferred taint specs verified by tests",
                            "Use $aegis-v3-spec-agent to infer and verify source/sink/sanitizer specs for a framework.", """---
name: aegis-v3-spec-agent
description: Sinh và kiểm chứng taint spec (source/sink/sanitizer theo CWE) bằng LLM cho framework Semgrep/CodeQL chưa hỗ trợ (FastAPI, NestJS...). Use when recall của scanner thấp trên một framework, hoặc khi cần rule mới có bằng chứng kiểm chứng.
---

# Aegis Spec Agent (hướng SemTaint)

Code: `aegis/spec/`. Đọc `references/spec-protocol.md` trước khi chạy.

## Quy trình
1. `call_edges.ambiguous_edges`: static trước; chỉ call edge mơ hồ mới gửi LLM.
2. `taint_labeler.label`: LLM phân loại API ứng viên theo CWE. Symbol không có thật trong project bị loại (grounding).
3. `verifier.verify`: sinh test dương/âm; spec chỉ được nhận khi bắt dương và bỏ âm.
4. `emitter.to_semgrep_rule` / `to_codeql_mad`: xuất artifact chạy được.

## Quy tắc
- Không bao giờ nhận spec chưa kiểm chứng vào pipeline.
- Báo cáo tỉ lệ spec được nhận và recall trước/sau khi nạp spec.
- Chạy: `aegis scan <path> --spec CWE-78 CWE-89`.
""", {"spec-protocol.md": """# Spec protocol
- Đầu vào: danh sách symbol thật từ project (`collect_api_symbols`), CWE, ngôn ngữ.
- Đầu ra bắt buộc JSON `{"sources":[],"sinks":[],"sanitizers":[]}`; mọi phần tử phải thuộc danh sách đầu vào.
- Kiểm chứng: test dương (source tới sink) phải có finding, test âm (qua sanitizer/hằng số) không có.
- Metric: accepted/requested, recall delta, FP delta, token/spec.
- Rủi ro: spec quá rộng gây FP; luôn đo FP delta trên tập dev trước khi bật.
"""}),
    "aegis-v3-hunt-agent": ("Aegis Hunt Agent", "Hypothesis to CodeQL query with compile-fix loop",
                            "Use $aegis-v3-hunt-agent to hunt for vulnerabilities the base scanners missed.", """---
name: aegis-v3-hunt-agent
description: Agent sinh giả thuyết lỗ hổng, tự viết query CodeQL, sửa lỗi biên dịch, chạy và thu candidate mà engine gốc bỏ sót. Use when cần tăng recall ngoài rule có sẵn, hoặc nghiên cứu LLM-written queries.
---

# Aegis Hunt Agent (hướng QRS)

Code: `aegis/hunt/agent.py`, backend `aegis/detect/codeql.py` (QueryBackend).

## Quy trình
hypothesis, query `.ql`, `compile`, nếu lỗi thì sửa (tối đa `max_fix`), `run`, ra candidate (`origin=hunt`).

## Rào chắn
- Query rỗng hoặc trả quá `max_results` kết quả bị loại (quá rộng gần như là nhiễu).
- Mọi candidate vẫn phải đi qua Court như finding thường.
- Báo cáo: compile success rate, fix rounds, TP/FP của candidate hunt.
- Giấy phép CodeQL: nghiên cứu/OSS; thương mại cần phương án Semgrep. Chạy: `aegis scan <path> --hunt`.
""", {}),
    "aegis-v3-court-triage": ("Aegis Court Triage", "Prosecutor/Defense/Judge triage with abstain",
                              "Use $aegis-v3-court-triage to adjudicate findings with evidence-grounded debate.", """---
name: aegis-v3-court-triage
description: Triage finding bằng tòa án giả lập (Prosecutor/Defense/Judge, rebuttal) với evidence có ref kiểm chứng, policy bằng code và abstain theo ngưỡng. Use khi cần giảm false positive mà giữ recall, hoặc so sánh debate với single-agent.
---

# Aegis Court Triage (hướng VulTrial)

Code: `aegis/triage/`. Đọc `references/court-protocol.md`.

## Chiến lược (cùng Evidence Pack)
S0 không lọc, S1 single-LLM, S2 agent+tool, S3 Court, S4 Court+abstain(tau).

## Bất biến
- Kết luận false_positive PHẢI trích `ref` có trong Evidence Pack, nếu không thì ABSTAIN (`policy.py`, bằng code).
- LLM hỏng hoặc JSON sai thì ABSTAIN (fail-open), không bao giờ suppress.
- `--mode product`: High/Critical không bị suppress. `--mode research`: cho phép, để đo recall-loss thật.
- Playbook AgentGG (`aegis/knowledge/agentgg.py`) được thêm vào evidence như `doc` (tắt bằng `--no-playbook`).
""", {"court-protocol.md": """# Court protocol
1. Prosecutor: chứng minh khai thác được, trích ref.
2. Defense: chỉ ra sanitizer/guard/hằng số THỰC SỰ có trong evidence; không có thì nói rõ.
3. Rebuttal x `rounds`.
4. Judge: chỉ thấy lập luận + evidence; false_positive chỉ khi Defense nêu cơ chế cụ thể có ref.
5. Policy: grounded? đạt tau? severity guard? rồi mới ra label cuối.
Chống sycophancy: kết luận dựa trên ref kiểm chứng được, không dựa trên việc bên nào nói thuyết phục hơn.
"""}),
    "aegis-v3-supplychain": ("Aegis Supply-Chain Reachability", "SBOM + CVE reachability to cut SCA noise",
                             "Use $aegis-v3-supplychain to report only reachable dependency vulnerabilities.", """---
name: aegis-v3-supplychain
description: SBOM + reachability: chỉ báo CVE của dependency khi hàm lỗi thực sự được gọi từ code ứng dụng; kèm RAG TF-IDF cho CWE/CVE/doc. Use khi cần giảm nhiễu SCA.
---

# Aegis Supply-Chain Reachability

Code: `aegis/context/sca.py`. `parse_sbom` (requirements.txt, package.json), rồi `sca_findings(root, advisories)` trả (reachable, dropped_unreachable).
- Advisory cần `symbols` (hàm lỗi, vd `yaml.load`).
- Metric: tỉ lệ advisory bị loại vì không reachable, và không mất CVE khai thác được.
""", {}),
    "aegis-v3-witness": ("Aegis Witness (Shannon/PoC)", "Dynamic exploit confirmation lane",
                         "Use $aegis-v3-witness to promote findings confirmed by a real exploit.", """---
name: aegis-v3-witness
description: Lane xác nhận động: đọc báo cáo Shannon (pentester AI, AGPL) và nâng finding tĩnh đã có exploit thật lên TRUE_POSITIVE. Use khi có app đang chạy và cần bằng chứng PoC.
---

# Aegis Witness (Shannon)

Code: `aegis/witness/shannon.py`. Shannon là AGPL-3.0 nên chỉ chạy như tiến trình riêng (`npx @keygraph/shannon start --url <url> --repo <path>`, cần Docker + Node 22) rồi đọc báo cáo Markdown.
- `parse_report` lấy exploit đã xác nhận; `match_findings` ghép theo họ CWE + token đường dẫn.
- Dùng: `aegis scan <path> --shannon-report report.md`.
- Không dùng trong benchmark tĩnh. Không chép prompt/code Shannon vào repo.
""", {}),
    "aegis-v3-eval": ("Aegis v3 Evaluation", "Fair benchmark of S0-S4 strategies",
                      "Use $aegis-v3-eval to run the OWASP benchmark and report P/R/F1, FP-reduction, recall-loss, cost.", """---
name: aegis-v3-eval
description: Chạy benchmark công bằng S0-S4 trên OWASP Benchmark Python và báo P/R/F1, FP-reduction, recall-loss, abstain, token. Use khi cần số liệu cho khóa luận.
---

# Aegis v3 Evaluation

Code: `aegis/eval/`. Chạy: `aegis bench owasp-python --root D:/BenchmarkPython --sarif <semgrep.sarif> --strategies S0 S1 S3 S4 --split test`.
- Split dev/test theo hash tên test (xác định). Tinh chỉnh (tau, prompt) CHỈ trên `dev`; báo cáo cuối CHỈ trên `test`.
- Finding chỉ tính khi CWE khớp test case; recall có mẫu số là mọi lỗ hổng thật (kể cả detector bỏ sót).
- Luôn báo cả recall-loss và chi phí token cạnh FP-reduction.
- `--limit N` là mẫu phân tầng để chạy thử; số liệu chính phải chạy toàn split.
""", {}),
}

for slug, (name, short, prompt, skill_md, refs) in SKILLS.items():
    d = ROOT / slug
    (d / "agents").mkdir(parents=True, exist_ok=True)
    (d / "references").mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(skill_md, encoding="utf-8")
    (d / "agents" / "openai.yaml").write_text(YAML.format(name=name, short=short, prompt=prompt), encoding="utf-8")
    for fn, body in refs.items():
        (d / "references" / fn).write_text(body, encoding="utf-8")

readme = ROOT / "README.md"
text = readme.read_text(encoding="utf-8")
line = ("- `aegis-v3-spec-agent`, `aegis-v3-hunt-agent`, `aegis-v3-court-triage`, `aegis-v3-supplychain`, "
        "`aegis-v3-witness`, `aegis-v3-eval`: pipeline v3 (package `aegis/`)\n")
if "aegis-v3-spec-agent" not in text:
    text = text.replace("\n## Suggested Use Order", line + "\n## Suggested Use Order", 1)
    readme.write_text(text, encoding="utf-8")
print("ok", len(SKILLS))
