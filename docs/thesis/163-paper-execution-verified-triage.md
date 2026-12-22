# Execution-Verified Triage for Precision-Oriented Static Vulnerability Detection: From a Deterministic Layer to Model-Independent Confirmation

**Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh**
Faculty of Information Technology, Ho Chi Minh City University of Technology and Education (HCMUTE), Ho Chi Minh City, Vietnam
Advisor: Lê Vĩnh Thịnh

> Draft manuscript (Markdown). This supersedes the earlier draft in that it aligns the paper with the system actually
> being built: a precision-oriented taint detector whose false-positive control is split into a deterministic triage
> stage and a model-independent *execution* stage. All numbers below are measured; results from the OWASP
> BenchmarkPython suite and from the execution-verification benchmark are reported separately and never conflated.

## Abstract

Static application security testing (SAST) tools are widely deployed, yet their adoption is repeatedly undermined by high false-positive rates that erode developer trust. We study Aegis-SAST, a taint-based vulnerability detector for Python, and ask two questions: (i) can a deterministic triage stage reduce false positives without sacrificing recall, and (ii) how should a large language model (LLM) be used so that it *reduces* false positives without discarding true positives? On the OWASP BenchmarkPython suite (1230 cases, 452 real vulnerabilities), a deterministic triage layer raises precision on four target families from 0.895 to 1.000 by removing all ten raw false positives while losing no true positive, lifting F1 from 0.867 to 0.914, reproduced bit-identically across four runs. A controlled ablation shows that, as a drop-in filter, an LLM multi-agent overlay does **not** beat the deterministic stage: it removes four of ten false positives but discards five true positives (F1 0.856). We treat this negative result as the motivation for the paper's second contribution: an *execution-verification* stage that re-confirms, by running the code in a sandbox, exactly the kind of true positives an LLM wrongly dismisses. On a 45-case dismissal benchmark and three real CVEs (mistune CWE-22, glances CWE-78, guardrails CWE-95), the execution oracle labels every vulnerable/fixed tree correctly (6/6 on the CVEs) and never overturns a safe case. On the glances CVE a 27B model wrongly dismisses the real vulnerability *even when the sanitiser source is retrieved into its prompt*, and only execution recovers it. We conclude that precision-oriented SAST is best served by a deterministic triage layer for auditable precision, plus a model-independent execution stage that makes LLM-based false-positive removal safe.

**Index Terms**—static application security testing, taint analysis, false-positive reduction, OWASP Benchmark, dynamic verification, large language models.

## I. Introduction

Static analysis is a cornerstone of secure software engineering, but its practical value is bounded less by how many vulnerabilities a tool finds than by how many spurious alarms it forces developers to triage. Empirical studies show that developers abandon static analysis tools primarily because of false positives and poor result presentation [1], and that managing this signal-to-noise ratio is the central engineering problem in industrial deployments [2], [3].

The appeal of a large language model (LLM) is that it can *read* the code around a finding and dismiss alarms a human would dismiss. The risk is symmetric: a model that confidently dismisses a real vulnerability silently converts a true positive into a missed bug, which is strictly worse than a false positive. This paper makes that risk concrete and then neutralises it.

We make three contributions:

1. A **deterministic triage layer** that eliminates all false positives on four OWASP BenchmarkPython families at no recall cost, with bit-identical reproducibility (Section V-A).
2. A **controlled negative result**: an LLM multi-agent overlay, used as a drop-in filter, lowers F1 relative to the deterministic stage because it discards true positives (Section V-B). We report this rather than tuning until it wins.
3. An **execution-verification stage** that answers the negative result. It re-runs the code in a locked-down sandbox and overturns a dismissal only when a crafted input provably reaches the sink past the code the model relied on. On real CVEs it recovers a true positive that an LLM dismisses even with the sanitiser in context (Section VI).

## II. Related Work

**LLMs for triage and program analysis.** LLM pipelines have been proposed for many software-engineering tasks [10]. Our ablation contributes a controlled data point: on a standard benchmark an LLM overlay did not outperform a deterministic rule-based stage. Our execution stage is closest in spirit to recent work that proposes *verifying* a model's security judgement rather than trusting it; we differ by confirming dismissals through concrete sandboxed execution with a canary, not through further model reasoning.

**False positives and industrial static analysis.** FindBugs popularised lightweight bug-pattern detection [11]; Google's Tricorder and the lessons drawn from it framed false-positive management as a first-class product requirement [2], [3]. Koc et al. [12] trained a classifier to filter false-positive reports; we differ by using a deterministic, reproducible stage rather than a learned classifier, trading adaptivity for auditability, and by adding an execution check on top.

**Benchmarking static analyzers.** Comparative studies repeatedly find wide variance in tool effectiveness and stress standardized evaluation [13], [14], [1], [15]. The OWASP Benchmark provides a labelled suite and a transparent scoring rule; we adopt the Python suite and report per-category scores.

## III. System Under Test

Aegis-SAST comprises a mandatory detection stage, a mandatory deterministic triage stage, and two optional model-assisted stages.

**Detection.** An inter-procedural taint analysis identifies tainted sources (e.g. request parameters), tracks their flow through assignments, and raises a finding when a tainted value reaches a security-sensitive sink (e.g. a subprocess call). Detection runs **multiple engines in parallel** and merges their findings, de-duplicated by (file, line, CWE): Semgrep rule packs, Bandit as a second Python engine, a tree-sitter route analysis, and a polyglot scanner for secrets and infrastructure files. Running a second engine widens coverage at the detection layer without inflating the count, because every finding passes through the same downstream triage and verification. A missing engine is skipped gracefully and the scan is recorded as partial.

**Deterministic triage.** A post-processor assigns each raw finding a discrete confidence state from a fixed set of rules applied to the finding and its taint trace. It introduces no randomness and makes no network or model calls, so identical input yields identical output; a precision gain it produces is auditable and reproducible. A false-positive decision must cite evidence; an ungrounded dismissal is downgraded to "needs review" rather than dropped.

**Optional LLM overlay.** A multi-agent stage re-examines findings and may suppress or confirm them. One agent proposes a verdict; an adversarial verifier agent is instructed to find counter-evidence (a guard, a sanitiser, a constant). This is the stage our ablation scrutinises.

**Optional execution verification.** The contribution of this paper's second half. For a finding the overlay has dismissed as a false positive, a witness harness runs the enclosing function in a sandbox with payload variants carrying a canary. If a payload reaches the sink intact *and* the specific code the dismissal cited actually executed, the dismissal is overturned and the finding is restored as a true positive. The decision is one-directional and model-independent: execution can only *restore* a wrongly dismissed finding, never invent one.

## IV. Methodology

**OWASP evaluation.** We evaluate detection and triage on the OWASP BenchmarkPython suite (1230 cases, 452 real vulnerabilities across 14 categories), scored with the standard per-category methodology. Four families are the primary target because they require inter-procedural taint reasoning (Table I); two further families extend the analysis to six. All configurations are scored with the same per-category scorer.

TABLE I. SCORED FAMILIES IN OWASP BENCHMARKPYTHON.

| Family | CWE | Cases | Vulnerable |
|---|---|---|---|
| Command injection | 78 | 20 | 13 |
| Path traversal | 22 | 168 | 65 |
| SQL injection | 89 | 16 | 5 |
| Insecure deserialization | 502 | 54 | 18 |
| Code injection | 94 | 53 | 20 |
| Open redirect | 601 | 34 | 13 |

**Baselines.** Two open-source scanners on the identical suite: Bandit (PyCQA), which produced 568 findings in the corpus, and Bearer v1.51.1, which produced 140, both scored under the same per-category rule. Published OWASP scorecards for Java tools are included only as cross-methodology context, since they run on the Java benchmark.

**Execution-verification evaluation.** Because the OWASP suite's dismissals are not where the execution stage is most informative, we evaluate it on two additional, purpose-built sets: (a) a 45-case *dismissal benchmark* of hand-written handlers (25 vulnerable, 20 safe) with sanitisers of four strengths (insufficient, subtle, name-only, sufficient), the ground truth held in a manifest so names do not leak it; and (b) three real CVEs, each as its vulnerable tree (the parent of the fix commit) and fixed tree (the fix commit): mistune GHSA-r4rv-85jg-w4mf (CWE-22), glances GHSA-73wf-9vmv-5pv9 (CWE-78), guardrails GHSA-w392-75q8-vr67 (CWE-95). Each library is driven by a short harness that calls its public API with the attacker-controlled value; execution always uses a Docker sandbox with the network off, a read-only root and a non-root user. The model used throughout is Qwen3 27B at temperature 0.

## V. Results on OWASP BenchmarkPython

### A. Deterministic triage removes false positives at no recall cost

On the four target families the raw core detector attains F1 0.867 (precision 0.895, recall 0.842). The deterministic triage layer removes all ten false positives without discarding a single true positive, so precision rises to 1.000 while recall is unchanged at 0.842 and F1 improves to 0.914. A high-confidence mode retains perfect precision at recall 0.723. On the broader six-family setting the layer reduces false positives from 37 to 11 with the true-positive count untouched. Because the layer is deterministic, the gain is fully reproducible; we verified bit-identical output across four independent runs.

Against the Python baselines on the same suite, the gap is driven by recall: Bandit detects 5 of 101 target positives (F1 0.089) and Bearer 1 (F1 0.019), as expected since both are predominantly pattern-based and do not perform the inter-procedural taint propagation these families require. The comparison quantifies, on a shared labelled suite, the value of taint-based reasoning. (Note: this is Bandit used *alone* as a standalone precision tool; Section III uses Bandit differently, as one parallel engine whose extra findings are subsequently triaged and verified.)

### B. The LLM overlay, as a drop-in filter, does not help

TABLE III. ABLATION OF THE OPTIONAL LLM OVERLAY AGAINST THE DETERMINISTIC TRIAGE (VISIBLE MODE).

| Configuration | Scope | TP | FP | FN | F1 |
|---|---|---|---|---|---|
| Deterministic triage | 4-fam | 85 | 0 | 16 | 0.914 |
| LLM multi-agent | 4-fam | 80 | 6 | 21 | 0.856 |
| LLM multi-agent (high-conf.) | 4-fam | 77 | 4 | 24 | 0.846 |
| Deterministic triage | 6-fam | 107 | 11 | 27 | 0.849 |
| LLM qwen3-coder | 6-fam | 107 | 37 | 27 | 0.770 |

On the four target families the overlay removes only four of ten raw false positives but simultaneously discards five true positives, so F1 settles at 0.856, below the 0.914 of the deterministic layer. A more recent Qwen3-Coder overlay on the six-family setting left the visible output unchanged relative to the raw detector. We find no evidence that the overlay, as configured, improves precision-oriented detection beyond the deterministic stage, and it does so at the cost of reproducibility and runtime. We report this as an honest negative result.

The failure mode matters for the rest of the paper: the overlay's damage is the five discarded true positives, i.e. real vulnerabilities the model confidently dismissed. Section VI attacks exactly this failure.

### C. Cross-methodology context

On the OWASP Benchmark Score (TPR − FPR), the triage configuration attains 0.842 on the four target families and 0.797 on six. For reference, the best published Java tool, FindSecBugs, reaches 0.438, SonarQube 0.323, and six commercial tools average 0.301, all on the Java benchmark; these are shown only as methodological context across a language boundary.

## VI. Execution-Verified Dismissal

### A. Principle

A model dismissal is a claim: "this cited guard makes the sink safe." The execution stage tests that claim directly. It runs the enclosing function in the sandbox with payload variants; a payload is accepted only when it reaches the sink in a still-dangerous form (checked by a fixed, auditable set of probes) *and* run-time tracing confirms the cited guard lines actually executed first. If so, the dismissal is overturned. The model never decides confirmation — it only proposes inputs — so the stage cannot talk a safe sink into a vulnerability.

### B. The oracle is correct and does not overturn safe cases

On the 45-case dismissal benchmark the execution oracle alone confirms all 25 vulnerable cases and overturns none of the 20 safe cases. Used as a safety net behind the overlay, it is model-independent: when the model is shown no sanitiser source (no retrieval), it wrongly dismisses two true positives, and the execution stage restores both with no wrong overturns; when the model is given the sanitiser source (retrieval), it answers all 45 correctly and the execution stage changes nothing. On this synthetic set, then, retrieval alone is enough — which is itself a finding: the synthetic sanitisers are too short and too obvious. The real test is real code.

### C. A real CVE the model dismisses even with the sanitiser in context

On the three real CVEs the oracle labels all six trees correctly: it confirms each vulnerable tree and confirms none of the fixed trees (mistune: path escapes the document directory; glances: the marker becomes the program of a new process; guardrails: `eval` executes the marker, while the fixed `literal_eval` rejects it).

The decisive case is glances. Its vulnerable tree sanitises shell operators out of string values but only at the top level, missing values nested inside a list (the process argv). A 27B model **dismisses this real CVE in both configurations** — without retrieval, and *with* the sanitiser source retrieved verbatim into its prompt — and retrieval even raises its confidence from 0.6 to 0.7. Its stated reasoning is correct about what the code does ("the sanitiser replaces every shell operator ... with a docstring stating it prevents command injection") and wrong about the conclusion. The execution stage overturns the dismissal to a true positive at confidence 0.95, with run-time tracing confirming that all three cited guard ranges executed before the payload reached the sink. This is precisely the failure mode of Section V-B, observed on real code and then repaired.

For the two cases where the model answered correctly (mistune, guardrails), we additionally hand-wrote a plausible wrong dismissal of each vulnerable tree; execution overturned both, confirming the mechanism works on real code independently of whether the model happened to err.

### D. Detection-layer coverage

Running Bandit in parallel with Semgrep widens detection without inflating counts. On the glances vulnerable tree, Semgrep reports 136 findings and Bandit 32; after de-duplication the findings unique to Bandit include command injection (CWE-78), SQL injection (CWE-89), bind-all-interfaces (CWE-605) and hard-coded credentials (CWE-259). These extra candidates then pass through the same triage and execution stages, so added recall at detection does not cost precision at output.

### E. An agentic payload loop, and an honest limitation

The execution oracle uses a fixed per-CWE payload list, so a sink shape it has not seen (glances splits the command line itself instead of calling a shell) needs a new payload and a new probe, both written by hand. To remove this manual step we built a feedback loop: when the fixed list does not confirm, the model is shown the value actually observed at the sink and proposes new payloads, which the sandbox runs and scores, iterating until confirmation or budget exhaustion — the model again only proposes, never confirms. With a model that returns a payload, the loop re-confirms the ablated glances case on its own. However, on the public Qwen3 endpoint used for our experiments the payload-generation role is unreliable: the model either refuses ("I can't help craft payloads designed to achieve command execution") or stalls in an unbounded reasoning trace and returns an empty completion. This is a model-level safety guardrail, not a flaw in the loop; it argues for separating the *judgement* role (which a general model performs well) from the *payload-generation* role (which needs a locally run or security-tuned model), while the execution oracle remains model-independent either way.

## VII. Threats to Validity

The deterministic triage rules were developed with knowledge of the OWASP family structure; their perfect precision on the four target families should be read together with the weaker six-family generalisation, the more conservative indicator. The execution evaluation is small (45 synthetic cases, 3 CVEs, one model, one run) and yields no rates; it supports the existence claim — that real CVEs exist which retrieval does not save and execution does — with reproducible evidence, not a frequency. The Java scorecards are cross-language context only. Bandit appears in two distinct roles (weak standalone baseline vs. parallel detection engine) and the two must not be conflated.

## VIII. Conclusion

Pairing a taint-based Python detector with a deterministic confidence-triage layer eliminates all false positives on the four OWASP BenchmarkPython target families while preserving recall (F1 0.867 → 0.914), reproducibly. A controlled ablation shows that an LLM overlay used as a drop-in filter does not improve on that stage, because it discards true positives. We resolve this with a model-independent execution-verification stage that re-confirms wrongly dismissed findings by running the code; on a real CVE it recovers a true positive that a 27B model dismisses even with the sanitiser in its prompt. The practical recipe for precision-oriented SAST is therefore: deterministic, auditable triage for precision; parallel engines for detection coverage; and execution verification to make LLM-based false-positive removal safe. Future work includes integrating the execution stage directly into the OWASP overlay to recover its five dropped true positives, enlarging the real-CVE set (especially sanitisers in dependency packages, where retrieval is weakest), and running the payload-generation loop with a model not blocked from that role.

## References

See the earlier manuscript's bibliography [1]–[15]; the execution-verification sections draw additionally on the project's internal reports (docs/thesis/160–162) and the reproducible benchmarks under `benchmarks/dismissal_audit/`.
