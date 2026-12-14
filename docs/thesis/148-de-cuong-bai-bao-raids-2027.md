# EAI RAIDS 2027 Short Paper Blueprint (6–11 Pages, Springer LNICST, Double-Blind)

- **Target Venue:** EAI RAIDS 2027 — *Responsible Artificial Intelligence and Data Science* (https://raids.eai-conferences.org/2027/call-for-papers/)
- **Deadline:** January 1, 2027 | **Format:** Springer LNICST, English, double-blind PDF, 6–11 pages (Short Paper).
- **Responsible AI Fit:** Trustworthy / Verifiable AI for Cybersecurity — preventing LLM hallucination in security triage (grounded fail-open citation enforcement), diagnosing failure stages on real CVEs (loss-stage auditability), and distinguishing patched vs. unpatched vs. incomplete-fix variants across Python, Java, and PHP.

---

## Proposed Title (English)

> **Evidence-Grounded Multi-Agent Code Auditing and Patch-Delta Variant Analysis for Trustworthy Vulnerability Discovery**

---

## Abstract Outline (~180 words)

- **Problem:** LLM-assisted SAST tools reduce alert fatigue, yet suffer from three trustworthiness failures: (1) hallucinated rationales/citations that falsely suppress real vulnerabilities, (2) opaque loss of real CVEs across pipeline stages, and (3) inability to distinguish patched code or incomplete fixes when hunting vulnerability variants across languages (Python, Java, PHP).
- **Method:** We present **Aegis-SAST** (anonymized in submission as *ToolX*), a hybrid neuro-symbolic auditing framework combining:
  1. **Grounded Fail-Open Evidence Policy & Selective Cascade Triage:** An LLM verdict can suppress a finding *only* by citing verified line-range slices present in the deterministic evidence pack; ungrounded or low-confidence cases fail open to human review or tool-augmented investigation.
  2. **Patch-Delta-Guided Cross-Language Variant Analysis:** Compilation-free AST/structural surface extraction for Python, Java, and PHP extracts sink patterns and required/weak guard deltas from security patches, tracing backward call chains from sinks to web entry points to separate `unpatched_variant`, `incomplete_guard_variant`, and `guarded` code.
  3. **Loss-Stage Accountability for CVE Evaluation:** Explicitly attributes missed CVEs to detector blind spots, triage budget caps, or suppression errors rather than conflating all failures into a single recall number.
- **Results (verified as of 2026-12-14):**
  - On a 100-case balanced OWASP Python triage benchmark, cascading single-LLM triage with tool-augmented investigation reduces false positives from 11 to 9 (Precision 0.847, Recall 1.000, F1 0.917, avg. 2 tool calls).
  - On a 48-case controlled multi-language (Java/PHP/Python) patch-delta variant suite, Aegis achieves F1 = 1.000 (12/12 before-patch recall, 12/12 after-patch specificity, 12/12 incomplete-guard recall, 12/12 cross-file sibling reachability) in 1.24s at zero LLM token cost, outperforming sink-only (F1 = 0.815, 12 FP on patched code) and naive any-guard baselines (F1 = 0.875, 8 FN on incomplete fixes).
- **Honest Scope:** We explicitly report controlled-suite limitations, remaining dynamic-dispatch gaps, and the need for larger held-out real-world CVE benchmarks.

---

## Section-by-Section Structure (8–10 pages target)

1. **Introduction (1.2 pages)**
   - Why source-code auditing & variant analysis matter (high-impact Java/PHP/Python source-researched flaws: deserialization, expression/JNDI injection, path traversal, incomplete sibling fixes).
   - Responsible AI gap in LLM-SAST: hallucinated suppression = silent security regression (FN); opaque multi-agent pipelines = un-auditable decisions.
   - Summary of 3 concrete, verifiable contributions (no overclaiming "autonomous zero-day solver").
2. **Related Work (1.0 page)**
   - Neuro-symbolic SAST & repo-level LLM auditing: **IRIS** (ICLR 2025), **RepoAudit** (ICML 2025), **LLMDFA** (NeurIPS 2024), **VulAgent** (ACL Findings 2026).
   - Graph-based Java/PHP auditing & patch-aware variant analysis: **Tabby** (Java CPG backward chains), **PatchCon / JITVul / VLoc Bench** (before/after-patch discrimination).
   - Positioning table: what Aegis adopts vs. what Aegis contributes (grounded fail-open policy + compilation-free Python/Java/PHP patch-delta guard completeness).
3. **Methodology (2.5 pages)**
   - **3.1 Grounded Evidence Policy & Fail-Open Cascade Triage** (`aegis/triage/policy.py`, `aegis/triage/strategies/court.py`, `aegis/autonomous/investigator.py`).
     - Formal citation check: `cited_refs ⊆ evidence_pack.refs()` with valid line bounds; anti-self-validation rule; High/Critical fail-open invariant.
   - **3.2 Compilation-Free Multi-Language Surface & Backward Call Chains** (`aegis/trace/surface.py`, `aegis/trace/multi_surface.py`).
     - Python AST + Java `tree-sitter-java` + PHP brace-aware structural parser -> unified `KnowledgeGraph` (`FUNC`, `CALLS`, `SINK`, `REACHES`).
   - **3.3 Patch-Delta Variant Analysis with Guard-Completeness Verification** (`aegis/variant/`).
     - Extracting `PatchDelta` (`sink_patterns`, `required_guards`, `guard_mode ∈ {any, all}`, `weak_guards`).
     - Classifying `unpatched_variant`, `incomplete_guard_variant`, `guarded`, and separating `is_seed_file` vs. new sibling endpoints.
4. **Experimental Setup & Reproducibility (1.0 page)**
   - **RQ1 (Triage Precision vs. Recall Safety):** Balanced 100-case OWASP Python triage (`S1`, `Agent`, `Cascade S1 -> Agent`) + paired policy ablation (`scripts/run_trace_e2e.py`).
   - **RQ2 (Patch-Delta Variant Discrimination):** 48-case controlled multi-language suite (`scripts/eval_variant_bench.py`, 12 families × 4 variants across Java, PHP, Python).
   - **RQ3 (Real-World CVE Loss-Stage Audit):** `scripts/run_cve_eval.py` tracking `no_candidate`, `over_budget`, `suppressed`, `kept`, and `api_error` separately.
   - Reproducibility artifacts: locked code/prompt hashes, SHA-256 skill fingerprints, deterministic 0-token variant mode.
5. **Results & Analysis (2.0 pages)**
   - **Table 1 — Balanced OWASP Python Triage (N=100, verified artifact `danh-gia-can-bang-n100.json`):**

     | Configuration | Precision | Recall | F1 | FP | Avg. Tools / LLM Calls |
     |---|---:|---:|---:|---:|---:|
     | Single-LLM (`S1`) | 0.820 | 1.000 | 0.901 | 11 | 0 / 1.0 |
     | Investigator Agent | 0.806 | 1.000 | 0.893 | 12 | 2.0 / 3.0 |
     | **Cascade (`S1 -> Agent`)** | **0.847** | **1.000** | **0.917** | **9** | 2.0 / 3.0 (escalated) |

   - **Table 2 — Controlled Multi-Language Patch-Delta Variant Suite (N=48: 4 Java, 4 PHP, 4 Python families, verified artifact `artifacts/aegis_v3/variant_bench/summary.json`, LLM = `Qwen/Qwen3.8-27B-FP8`, 0 API errors):**

     | Method | TP | FP | TN | FN | Precision | Recall | F1 | Time (s) | Total Tokens | LLM Calls | Tool Calls |
     |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
     | Traditional SAST (`Semgrep 1.168.0`) | 24 | 4 | 8 | 12 | 0.857 | 0.667 | 0.750 | 32.99 | 0 | 0 | 0 |
     | Sink-Only Baseline | 33 | 12 | 0 | 3 | 0.733 | 0.917 | 0.815 | 0.02 | 0 | 0 | 0 |
     | Any-Guard Baseline | 28 | 0 | 12 | 8 | 1.000 | 0.778 | 0.875 | 0.04 | 0 | 0 | 0 |
     | Generic ReAct Agent Harness | 36 | 1 | 11 | 0 | 0.973 | 1.000 | 0.986 | 174.98 | 74,448 | 166 | 118 |
     | **Aegis Patch-Delta (0-token static)** | **36** | **0** | **12** | **0** | **1.000** | **1.000** | **1.000** | **0.08** | **0** | **0** | **0** |
     | **Aegis Patch-Delta + Grounded Verify** | **36** | **0** | **12** | **0** | **1.000** | **1.000** | **1.000** | **105.47** | **37,086** | **36** | **0** |

     *Error analysis & efficiency takeaway:*
     - **Semgrep (F1 = 0.750):** misses 12/36 vulnerable variants (Java CWE-22/917/918, PHP CWE-22) and flags 4/12 properly patched cases (FP) because generic static rules are unaware of the patch delta.
     - **Generic ReAct Harness (F1 = 0.986):** achieves strong recall (1.000, 1 FP on `py-cwe918-ssrf` after-patch), but consumes **166 LLM calls, 118 tool calls, 74,448 tokens, and 174.98s** even on 1–2 file repositories.
     - **Aegis Patch-Delta:** achieves **F1 = 1.000** in **0.08s with 0 tokens** (static mode), and when enabling grounded LLM verification, cuts **LLM calls by 4.6× (166 -> 36)**, **prompt tokens by 4.0× (55,416 -> 13,836)**, **total tokens by 2.0×**, and **exploration tool calls by 100% (118 -> 0)** relative to the generic ReAct harness.

   - **Table 3 — Real CVE Loss-Stage Audit (to be finalized after running `scripts/run_cve_eval.py` v2 and manual verification).**
6. **Threats to Validity & Responsible Disclosure (0.8 pages)**
   - Controlled variant suite ≠ in-the-wild zero-day benchmark; report clearly.
   - Dynamic dispatch (Java reflection, PHP POP magic methods) and path-sensitive guard semantics remain future work.
   - Potential LLM training-data contamination on public CVEs; mitigated via before/after patch pairs and loss-stage transparency.
   - Defensive scope: static analysis and remediation only; no automated exploit generation.
7. **Conclusion (0.4 pages)**

---

## Action Checklist Before January 1, 2027 (18 Days Remaining)

1. **Days 1–4:** Run `scripts/run_trace_e2e.py` (paired policy ablation on held-out/fresh split) and finalize `scripts/run_cve_eval.py` v2 with manual review of valid CVE pairs.
2. **Days 5–7:** Expand `scripts/eval_variant_bench.py` with 5–10 real-world open-source Java/PHP CVE commits (before/after git checkout) to complement the 48-case controlled suite.
3. **Days 8–14:** Draft the 8–10 page English manuscript in Springer LNICST LaTeX template (double-blind, anonymize repo/author names).
4. **Days 15–18:** Internal review, reproducibility check (clean artifact archive), and submit via EAI Confy+ before 01/01/2027.
