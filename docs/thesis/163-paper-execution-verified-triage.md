# Verify by Execution: Recovering the True Positives Discarded by Multi-Agent LLM Triage in Taint-Based SAST

**Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh**
Faculty of Information Technology, Ho Chi Minh City University of Technology and Education (HCMUTE), Ho Chi Minh City, Vietnam
Advisor: Lê Vĩnh Thịnh

> Manuscript draft (Markdown). Every number below is measured. Results from the OWASP BenchmarkPython suite and from
> the execution-verification study are reported in separate sections and are never averaged or combined.

## Abstract

Static application security testing (SAST) is held back less by what it misses than by the false alarms it raises, which drive developers to abandon the tools. Large language models (LLMs) promise relief: a model can read the code around an alert and dismiss it the way a reviewer would. But this introduces an asymmetric hazard—when a model dismisses a *real* vulnerability it silently turns a true positive into a missed bug, which is worse than the false positive it was meant to remove. We quantify this hazard and then remove it. First, on the OWASP BenchmarkPython suite (1230 cases, 452 vulnerabilities) we show that a *deterministic* triage layer on top of a taint detector lifts precision on four taint-dependent families from 0.895 to 1.000—eliminating all ten false positives with no loss of recall—and does so with bit-identical reproducibility across four runs. Second, in a controlled ablation we show that a *multi-agent LLM* overlay, used as a drop-in filter, is a net regression: it removes four of ten false positives but discards five true positives (F1 0.856 vs. 0.914). This motivates our main contribution: an **execution-grounded verification** stage that reinstates a dismissed finding only when a sandboxed run drives attacker input to the sink *past the exact code the model trusted*. On a 45-case dismissal benchmark the oracle is perfect (25/25 vulnerable confirmed, 0/20 safe overturned); on three real CVEs it is correct on all six vulnerable/fixed trees. The decisive case is a real command-injection CVE in *glances* that a 27B model dismisses **even when the sanitiser's own source code is placed in its prompt**—and that only execution recovers. We argue that precision-oriented SAST should pair a deterministic, auditable triage layer with a model-independent execution stage that makes LLM-based filtering safe to deploy.

**Keywords**—static application security testing; taint analysis; false-positive reduction; LLM agents; dynamic verification; OWASP Benchmark.

## 1. Introduction

Static analysis is foundational to secure software engineering, yet its field value is governed by signal-to-noise rather than raw detection power. Developers abandon static analyzers chiefly because of false positives and poor result presentation [1], and industrial deployments treat false-positive management as the central engineering problem [2], [3]. The arrival of capable LLMs invites an obvious move: let a model read the surrounding code and suppress alerts that a human would suppress.

That move carries a hazard that the literature on false-positive *filtering* tends to understate. A false positive wastes a reviewer's minute; a wrongly *dismissed* true positive removes a real vulnerability from the report entirely and is never reviewed at all. Filtering and missing are not symmetric, and any LLM filter must be judged on the true positives it destroys, not only on the false positives it removes.

This paper takes that asymmetry as its organizing principle. We study Aegis-SAST, a taint-based detector for Python, under three questions:

- **Q1.** Can a deterministic post-detection stage reduce false positives without costing recall?
- **Q2.** Does a multi-agent LLM overlay, used as a drop-in filter, improve on that deterministic stage?
- **Q3.** If the overlay discards true positives, can we recover them *soundly*—without trusting the model that discarded them?

Our answers, and contributions, are:

1. **A deterministic triage layer** that attains perfect precision on four OWASP BenchmarkPython families at no recall cost, with bit-identical reproducibility (Section 5.1). *(Q1: yes.)*
2. **A controlled negative result.** The multi-agent LLM overlay, as a drop-in filter, lowers F1 because it discards true positives; we report this instead of tuning the overlay until it wins (Section 5.2). *(Q2: no.)*
3. **Execution-grounded verification.** We move the dismissal decision from *LLM-as-adjudicator* [4], [5] and from *LLM+symbolic* verification [6], [7] to *verify-by-concrete-execution*. A model dismissal is treated as a falsifiable claim and tested by running the code: a dismissal is overturned only when a sandboxed payload reaches the sink in a still-dangerous form *and* run-time tracing proves the cited guard actually executed. The decision is one-directional and model-independent—execution can only *restore* a wrongly dismissed finding, never fabricate one (Section 5.3–5.4). Unlike symbolic approaches, this needs no tractable path model, which matters for dynamically typed Python. *(Q3: yes.)*

**Key result.** On the real CVE `GHSA-73wf-9vmv-5pv9` in *glances*, a 27B model dismisses a genuine command-injection vulnerability in both configurations we tried—including the configuration where the sanitiser's full source is retrieved into the prompt, which *raises* the model's confidence from 0.6 to 0.7—and only the execution stage recovers it. This is the Q2 failure mode, observed on real code and then repaired by the Q3 mechanism.

## 2. Background and Related Work

**False positives in industrial static analysis.** The developer-facing cost of false positives is well established: FindBugs popularised lightweight bug-pattern detection [11], and Tricorder and the lessons drawn from it elevated false-positive management from a nuisance to a product requirement [2], [3]. Early machine-learning filters, e.g. Koc et al. [12], learn to classify an analyzer's error reports. These establish *why* filtering matters; our work addresses *how to filter without missing*.

**LLM-as-adjudicator.** The dominant 2025–2026 line treats an LLM as the adjudicator of each alert. ZeroFalse [4] enriches a static alert with flow traces and CWE knowledge and has the model decide true/false positive, reporting a 62.5% alert reduction with deterministic prompts and audit trails. LLM4PFA [5] casts path-feasibility reasoning as an LLM-agent task. Both improve precision, but the decision authority remains the model: when the model is confidently wrong about a *real* vulnerability, the alert is removed and never reviewed. Our position is that this residual risk—the wrongly dismissed true positive—is the metric that matters, and we show in Section 5.4 a real CVE that this exact design discards even when the sanitiser's source is placed in the prompt.

**Neuro-symbolic verification (LLM + SMT).** A second line hedges the model's judgement with a constraint solver. AdaTaint [6] infers sources/sinks with an LLM and prunes infeasible flows with counterfactual path validation; Claris [7] pairs a constraint-building agent with a Z3 agent that discharges path conditions, improving precision from 70.0% (LLM-only) to 90.3% with the solver. These are the closest in spirit to us—both *refuse to trust the model alone*—but they verify **symbolically** over an abstracted path model. Two consequences follow. First, symbolic execution on a dynamically typed, reflection-heavy, runtime-rich language like Python suffers acute path-explosion and modelling gaps; the cited systems target C/IoT and firmware for exactly this reason. Second, a satisfiable path condition establishes *reachability of a path*, not that attacker input *actually reaches the sink in a dangerous form* through the concrete library and sanitiser code. Our oracle sidesteps both: it runs the real code in a sandbox and confirms a dismissal reversal only on an observed, probe-checked sink hit—soundness by concrete witness rather than by abstraction.

**Our position in one line.** Prior LLM work moves the false-positive problem from *too many alerts* to *a model you must trust*; we move it to *a sandbox you can audit*. The deterministic triage layer is deliberately placed first so the clear-cut cases never reach either the model or the comparatively expensive sandbox, reserving both for genuinely ambiguous dismissals.

*Table 0. Where the dismissal authority lives, and what it costs.*

| System | Dismissal decided by | Soundness of dismissal | Target language |
|---|---|---|---|
| ZeroFalse [4], LLM4PFA [5] | LLM adjudication | model judgement (no external check) | Java / C |
| AdaTaint [6], Claris [7] | LLM + SMT (Z3) over a path model | symbolic feasibility of a path | C / IoT firmware |
| **This work** | deterministic rules, then **concrete execution** | observed sink hit in a sandbox | Python |

The distinction in column three is the crux: a satisfiable path condition says a path *could* execute; an observed, probe-checked sink hit says attacker input *did* reach the sink dangerously. Only the latter can safely overturn a dismissal of a real vulnerability.

**Benchmarking.** Comparative studies report wide tool-to-tool variance and stress standardized evaluation [13], [14], [15]. We adopt the OWASP Benchmark's labelled suite and transparent per-category scoring, and keep its numbers strictly separate from the execution study (Section 4). We do not claim to beat ZeroFalse or AdaTaint head-to-head—their datasets and languages differ—but position against them on the *dismissal-safety* axis they leave open.

## 3. Approach

Aegis-SAST is a four-stage pipeline: multi-engine detection, a mandatory deterministic triage, an optional multi-agent LLM overlay, and an optional execution-grounded verification stage.

### 3.1 Multi-engine detection

An inter-procedural taint analysis identifies tainted sources (e.g. request parameters), follows their flow, and raises a finding when a tainted value reaches a security-sensitive sink. Detection runs **several engines in parallel** and merges their findings, de-duplicated by (file, line, CWE): Semgrep rule packs, Bandit as a second Python engine, a tree-sitter route analysis, and a polyglot scanner for secrets and infrastructure. Because every candidate flows through the *same* downstream triage and verification, adding an engine widens recall at detection without widening the output noise. A missing engine is skipped and the run is marked partial.

### 3.2 Deterministic triage

A post-processor assigns each finding a discrete confidence state from a fixed rule set applied to the finding and its taint trace. It is randomness-free and makes no network or model call, so identical input yields identical output. Any false-positive decision must cite supporting evidence; an ungrounded dismissal is downgraded to "needs review" rather than dropped. Determinism is a feature, not a limitation: a precision gain it produces is reproducible and can be audited line by line.

### 3.3 Multi-agent LLM overlay

An optional stage re-examines findings with two roles: a *triager* that proposes a verdict and an adversarial *verifier* instructed to find counter-evidence—a guard, a sanitiser, a constant—before a finding may be dismissed. This is the standard "skeptic" design intended to cut false positives, and it is exactly the stage our ablation scrutinises.

### 3.4 Execution-grounded verification

A dismissal asserts a property: *the cited guard makes this sink safe*. We test it. For a finding the overlay dismissed, a witness harness executes the enclosing function in a locked-down sandbox (Docker; network off, read-only root, non-root user) with a family of payload variants, each carrying a unique canary. Audit hooks observe the sink. A dismissal is overturned only if two conditions hold simultaneously:

1. a payload reaches the sink in a still-dangerous form, judged by a fixed, auditable set of *probes* (e.g. the canary survives unquoted, becomes a path outside the base directory, or becomes the program of a new process); and
2. run-time tracing confirms that the specific guard lines the model cited actually executed before the payload reached the sink.

The model never decides confirmation—in the base system it proposes nothing at all; the payloads are fixed per CWE. The stage is therefore **sound by construction**: it can only *restore* a finding the overlay wrongly removed, never invent one, because confirmation requires a concrete, observed sink hit. This directly targets the Q2 hazard: the true positives the overlay discards are precisely the dismissals this stage can overturn.

## 4. Experimental Setup

**OWASP study.** Detection and triage are evaluated on OWASP BenchmarkPython (1230 cases, 452 vulnerabilities, 14 categories) with the standard per-category scorer. Four families are primary because they require inter-procedural taint reasoning; two more extend to six (Table 1).

*Table 1. Scored families in OWASP BenchmarkPython.*

| Family | CWE | Cases | Vulnerable |
|---|---|---:|---:|
| Command injection | 78 | 20 | 13 |
| Path traversal | 22 | 168 | 65 |
| SQL injection | 89 | 16 | 5 |
| Insecure deserialization | 502 | 54 | 18 |
| Code injection | 94 | 53 | 20 |
| Open redirect | 601 | 34 | 13 |

**Baselines.** Two open-source scanners on the identical suite under the same scorer: Bandit (568 findings in the corpus) and Bearer v1.51.1 (140). Published OWASP Java scorecards appear only as cross-methodology context.

**Execution study.** The execution stage is evaluated where it is informative—on dismissals—using two purpose-built sets. (a) A **dismissal benchmark** of 45 hand-written handlers (25 vulnerable, 20 safe) spanning sanitisers of four strengths (insufficient, subtle, name-only, sufficient); ground truth is held in a manifest so handler names do not leak labels. (b) **Three real CVEs**, each as a vulnerable tree (parent of the fix commit) and a fixed tree (the fix commit): mistune `GHSA-r4rv-85jg-w4mf` (CWE-22), glances `GHSA-73wf-9vmv-5pv9` (CWE-78), guardrails `GHSA-w392-75q8-vr67` (CWE-95). Each library is exercised through a few-line harness calling its public API with the attacker-controlled value; execution always uses the Docker sandbox described in Section 3.4.

**Model and hardware.** The overlay and the execution study use Qwen3 27B at temperature 0, served over an OpenAI-compatible endpoint. Scans run on a commodity 16 GB machine; Semgrep is capped to two workers and a per-file memory limit to fit it.

## 5. Results

### 5.1 Deterministic triage removes false positives at no recall cost

On the four target families the raw detector attains F1 0.867 (precision 0.895, recall 0.842). The deterministic layer removes all ten false positives without discarding a single true positive: precision rises to 1.000, recall is unchanged at 0.842, and F1 improves to 0.914. A high-confidence mode keeps perfect precision at recall 0.723. On six families it cuts false positives from 37 to 11 with the true-positive count untouched. The gain is **bit-identical across four independent runs**.

The two Python baselines fail on the same suite for a structural reason: Bandit detects 5 of 101 target positives (F1 0.089) and Bearer 1 (F1 0.019). Both are pattern-based and lack the inter-procedural taint propagation these families require—so this is evidence for taint-based reasoning, not a slight against the tools. We stress that this is Bandit used *alone* as a standalone detector; in our pipeline (Section 3.1) Bandit plays a different role, as one parallel engine whose extra candidates are subsequently triaged and verified.

### 5.2 The multi-agent overlay, as a drop-in filter, is a net regression

*Table 2. Overlay vs. deterministic triage (visible mode). The deterministic stage wins every column within each scope.*

| Configuration | Scope | TP | FP | FN | F1 |
|---|---|---:|---:|---:|---:|
| Deterministic triage | 4-family | 85 | 0 | 16 | **0.914** |
| Multi-agent LLM | 4-family | 80 | 6 | 21 | 0.856 |
| Multi-agent LLM (high-conf.) | 4-family | 77 | 4 | 24 | 0.846 |
| Deterministic triage | 6-family | 107 | 11 | 27 | **0.849** |
| Multi-agent LLM (Qwen3-Coder) | 6-family | 107 | 37 | 27 | 0.770 |

On four families the overlay removes only four of ten false positives while discarding five true positives, landing at F1 0.856 versus 0.914. A Qwen3-Coder overlay on six families left the visible output unchanged from the raw detector. We find no evidence that the overlay, as configured, beats the deterministic stage, and it forfeits reproducibility and runtime to boot. We report this as an honest negative result.

The damage that matters is the **five discarded true positives**: real vulnerabilities the model confidently removed. Everything after this section is about getting them back soundly.

### 5.3 The execution oracle is correct and never overturns a safe case

On the 45-case dismissal benchmark the oracle alone confirms all 25 vulnerable cases and overturns none of the 20 safe cases. Behind the overlay it behaves as a model-independent safety net: with no sanitiser shown to the model, the model wrongly dismisses two true positives and the oracle restores both with zero wrong overturns; with the sanitiser retrieved, the model answers all 45 correctly and the oracle changes nothing. That retrieval alone suffices here is itself informative—the synthetic sanitisers are too short and too legible. The real test is real code.

### 5.4 A real CVE the model dismisses even with the sanitiser in its prompt

On the three CVEs the oracle is correct on all six trees: it confirms each vulnerable tree and confirms none of the fixed trees. (mistune: the path escapes the document directory; glances: the canary becomes the program of a new process; guardrails: `eval` executes the canary, while the patched `literal_eval` rejects it.)

The decisive case is **glances**. Its vulnerable sanitiser strips shell operators from string values but only at the top level, missing values nested inside a list—the process argv the attacker controls. A 27B model **dismisses this real CVE in both configurations**: without retrieval, and with the sanitiser source retrieved verbatim—where retrieval *raises* its confidence from 0.6 to 0.7. Its reasoning is accurate about what the code does ("the sanitiser replaces every shell operator … with a docstring stating it prevents command injection") and wrong about the conclusion. The execution stage overturns the dismissal to a true positive at confidence 0.95, with tracing confirming that all three cited guard ranges executed before the payload reached the sink. For mistune and guardrails, where the model answered correctly, we additionally hand-wrote a plausible wrong dismissal of each vulnerable tree; execution overturned both—evidence that the mechanism works on real code independently of whether the model happened to err.

### 5.5 Parallel engines widen detection without widening noise

On the glances vulnerable tree, Semgrep reports 136 findings and Bandit 32; after de-duplication the findings *unique* to Bandit include command injection (CWE-78), SQL injection (CWE-89), bind-all-interfaces (CWE-605) and hard-coded credentials (CWE-259). These pass through the same triage and execution stages, so recall added at detection does not cost precision at output—the property that lets us treat extra engines as free coverage.

### 5.6 Toward self-extending payloads, and an honest limitation

The oracle uses a fixed per-CWE payload list, so a sink shape it has not seen—glances splits the command line itself rather than invoking a shell—requires a new payload and probe, both hand-written. To remove this manual step we built a feedback loop: when the fixed list fails, the model is shown the value *actually observed* at the sink and proposes new payloads, which the sandbox runs and scores, iterating until confirmation or budget exhaustion; the model still only proposes, never confirms. With a model that returns a payload, the loop re-confirms the ablated glances case unaided. **However**, on the public Qwen3 endpoint the payload-generation role is unreliable: the model either refuses ("I can't help craft payloads designed to achieve command execution") or runs away in an unbounded reasoning trace and returns an empty completion. This is a model-level safety guardrail, not a flaw in the loop. It argues for separating the *judgement* role (which a general model does well) from the *payload-generation* role (which needs a locally run or security-tuned model)—while the execution oracle stays model-independent regardless.

## 6. Discussion

The results compose into a design recipe for precision-oriented SAST. Use a **deterministic, auditable** stage for the precision you must be able to defend and reproduce. Use **LLM agents** for the judgement they are good at, but never as the final authority on a dismissal, because their confident errors are the most expensive kind. Close the loop with **execution**, which converts a model's unverifiable claim ("this guard is enough") into a checkable one. Crucially, the three stages are complementary, not competing: the deterministic stage buys reproducible precision, the overlay offers breadth of judgement, and execution makes that breadth safe by catching the overlay's worst mistakes. The glances case shows why reading—even reading the exact sanitiser—can be insufficient, and execution necessary.

## 7. Threats to Validity

*Construct / internal.* The deterministic rules were developed with knowledge of the OWASP family structure; their perfect four-family precision should be read against the more conservative six-family generalisation. *External.* The execution study is small—45 synthetic cases, 3 CVEs, one model, one run—and yields no rates; it supports an **existence** claim (real CVEs exist that retrieval does not save and execution does), backed by reproducible evidence, not a frequency. *Methodological.* The Java scorecards are cross-language context only and are not comparable head-to-head. *Terminological.* Bandit appears in two distinct roles—weak standalone baseline (Section 5.1) and parallel engine (Section 5.5)—that must not be conflated.

## 8. Responsible Research

All CVEs studied are public, already patched, and used only as vulnerable/fixed source trees; we release no new exploit. Every dynamic run is confined to a sandbox with the network disabled, a read-only filesystem and a non-root user, and the harness blocks the sink's real effect while recording that it was reached. We report the model's safety refusal (Section 5.6) as observed and did not attempt to circumvent it.

## 9. Conclusion

A deterministic triage layer gives a taint-based Python detector perfect, reproducible precision on four OWASP BenchmarkPython families at no recall cost. A multi-agent LLM overlay, used as a drop-in filter, does not improve on it—it discards true positives. We close that gap with execution-grounded verification, a sound, model-independent stage that reinstates wrongly dismissed findings by running the code; on a real CVE it recovers a true positive a 27B model discards even with the sanitiser in its prompt. The practical recipe follows: deterministic triage for auditable precision, parallel engines for detection coverage, and execution to make LLM-assisted filtering safe. Future work integrates the execution stage directly into the overlay to recover its five dropped true positives, enlarges the CVE set toward sanitisers hidden in dependency packages (where retrieval is weakest), and runs the payload-generation loop with a model not blocked from that role.

## Reproducibility and Artifacts

The deterministic triage and OWASP scoring are reproducible; the four bit-identical runs are the headline evidence. The execution study ships as runnable benchmarks: the 45-case dismissal suite and its manifest under `benchmarks/dismissal_audit/`, the real-CVE and counterfactual runners (`real_cves.py`, `real_counterfactual.py`, `real_agentic.py`), and the recorded outputs under `artifacts/dismissal_audit/`. Internal reports (project docs 160–162) give the step-by-step derivation.

## References

[1] B. Johnson, Y. Song, E. Murphy-Hill, R. Bowdidge. "Why don't software developers use static analysis tools to find bugs?" *ICSE*, 2013.
[2] C. Sadowski, J. Van Gogh, C. Jaspan, E. Soderberg, C. Winter. "Tricorder: Building a program analysis ecosystem." *ICSE*, 2015.
[3] C. Sadowski, E. Aftandilian, A. Eagle, L. Miller-Cushon, C. Jaspan. "Lessons from building static analysis tools at Google." *Commun. ACM* 61(4), 2018.
[4] M. Iranmanesh, S. Moradi Sabet, S. Marefat, A. Javidi Ghasr, A. Wilson, I. Sharafaldin, M. A. Tayebi. "ZeroFalse: Improving Precision in Static Analysis with LLMs." arXiv:2510.02534, 2025.
[5] X. Du, K. Yu, C. Wang, Y. Zou, et al. "Minimizing False Positives in Static Bug Detection via LLM-Enhanced Path Feasibility Analysis (LLM4PFA)." arXiv:2506.10322, 2025.
[6] S. Lin. "LLM-Driven Adaptive Source–Sink Identification and False Positive Mitigation for Static Analysis (AdaTaint)." arXiv:2511.04023, 2025.
[7] "When Firmware Analysis Gets Taint Wrong: LLM-Guided Taint Analysis of IoT Source Code (Claris)." arXiv:2612.14384, 2026.
[10] A. Fan et al. "Large language models for software engineering: Survey and open problems." *ICSE-FoSE*, 2023.
[11] D. Hovemeyer, W. Pugh. "Finding bugs is easy." *ACM SIGPLAN Notices* 39(12), 2004.
[12] U. Koc, P. Saadatpanah, J. S. Foster, A. A. Porter. "Learning a classifier for false positive error reports emitted by static code analysis tools." *MAPL*, 2017.
[13] S. Lipp, S. Banescu, A. Pretschner. "An empirical study on the effectiveness of static C code analyzers for vulnerability detection." *ISSTA*, 2022.
[14] N. Imtiaz, S. Thorn, L. Williams. "A comparative study of vulnerability reporting by software composition analysis tools." *ESEM*, 2021.
[15] OWASP Foundation. "OWASP Benchmark Project." https://owasp.org/www-project-benchmark/ (accessed 2026).
