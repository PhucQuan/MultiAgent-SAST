# Verify by Execution: Recovering True Positives Wrongly Dismissed by LLM-Agent Triage in Taint-Based SAST

**Trần Hoàng Phúc Quân, Phạm Thị Vân Ánh**
Faculty of Information Technology, Ho Chi Minh City University of Technology and Education (HCMUTE), Ho Chi Minh City, Vietnam
Advisor: Lê Vĩnh Thịnh

> Manuscript draft (Markdown). Every quantitative claim below is taken directly from a measured run whose artifact
> is on file; the OWASP study and the execution-verification study are reported separately and never averaged.

## Abstract

Static application security testing (SAST) is limited less by what it misses than by the false alarms it raises, which erode developer trust. We evaluate Aegis-SAST, a Python SAST pipeline that runs several detection engines in sequence and adds an optional LLM-agent triage layer, on a clean, leakage-free held-out split of the OWASP BenchmarkPython suite, with every number produced by the same pipeline. Running two detection engines in sequence (Semgrep and Bandit) lifts the detector's recall from 0.323 to 0.497 and its $F_1$ from 0.361 to 0.502; a grounded single-LLM triager on that multi-engine pool then raises precision from 0.506 to 0.599 ($F_1$ 0.502→0.543) while removing 31.4% of false positives *with zero loss of recall* (F1 gain +0.042, 95% bootstrap CI [+0.031, +0.054]; exact McNemar $p < 10^{-14}$). We also report a cautionary negative result: a three-role multi-agent "court" does **not** improve on the single LLM—it removes fewer false positives (14.1%), abstains more, ends at a significantly lower F1 (−0.024, 95% CI [−0.034, −0.015]), and costs roughly eleven times the tokens—so agent complexity is not self-justifying. The deeper hazard is asymmetric: even when aggregate recall is preserved, an LLM can silently dismiss a *specific* real vulnerability, turning a true positive into a missed bug. We demonstrate this in a controlled study where the model wrongly dismisses 2 of 36 real vulnerabilities, and on a real command-injection CVE in *glances* that the model dismisses **even when the vulnerable sanitiser's own source is placed in its prompt**. Our main contribution is an **execution-grounded verification** stage that overturns a dismissal only when a sandboxed run drives attacker input to the sink past the exact code the model trusted. The oracle is perfect on a 63-case benchmark (36/36 vulnerable confirmed, 0/27 safe overturned), recovers both dismissed true positives, and confirms the *glances* vulnerability that reading could not. We argue that LLM-assisted triage becomes safe to deploy only when paired with a model-independent execution check.

**Keywords**—static application security testing; taint analysis; false-positive reduction; LLM agents; dynamic verification; OWASP Benchmark.

## 1. Introduction

The field value of a static analyzer is governed by signal-to-noise. Developers abandon static-analysis tools chiefly because of false positives and poor result presentation [1], and industrial deployments treat false-positive management as the central engineering problem [2], [3]. LLMs offer an appealing remedy: a model reads the code around an alert and suppresses the alerts a human reviewer would.

This remedy hides an asymmetric hazard that the false-positive-*filtering* literature understates. A false positive wastes a reviewer's minute; a wrongly *dismissed* true positive removes a real vulnerability from the report, and it is never reviewed again. The two are not symmetric, and an LLM filter must be judged on the true positives it destroys, not only on the false positives it removes.

We study Aegis-SAST, a Python SAST pipeline (parallel detection engines plus an optional LLM-agent triage layer), under three questions:

- **Q1.** On a clean, leakage-free benchmark, does LLM triage reduce false positives without costing recall?
- **Q2.** Does a *multi-agent* triager improve on a single LLM?
- **Q3.** When the triager wrongly dismisses a real vulnerability, can we recover it without trusting the model that discarded it, and without ever removing a finding ourselves?

Our answers, each backed by a measured artifact, are:

1. **Q1: yes.** Parallel multi-engine detection (Semgrep + Bandit) lifts the detector's recall 0.323→0.497 and F1 0.361→0.502; a grounded single-LLM triager on that pool lifts precision 0.506→0.599 and F1 0.502→0.543, removing 31.4% of false positives with *zero* recall loss; the F1 gain is +0.042 (95% CI [+0.031, +0.054]) (Section 5.1).
2. **Q2: no.** A three-role multi-agent court removes fewer false positives (14.1% vs. 31.4%), abstains more, costs ~11× the tokens, and ends at a lower F1 (0.519 vs. 0.543; difference −0.024, 95% CI [−0.034, −0.015], McNemar $p = 4.6\times10^{-7}$). We report this instead of tuning the court until it wins (Section 5.2).
3. **Q3: yes.** We move the dismissal decision off the model—away from *LLM-as-adjudicator* [4], [5] and *LLM+symbolic* verification [6], [7]—and onto *concrete execution*. A dismissal is overturned only when a sandboxed payload reaches the sink in a still-dangerous form *and* run-time tracing proves the cited guard executed. The decision is one-directional and model-independent: execution can only *restore* a wrongly dismissed finding, never fabricate one (Sections 5.3–5.4).

**Key result.** On the real CVE `GHSA-73wf-9vmv-5pv9` in *glances*, the model dismisses a genuine command-injection vulnerability in both configurations we tried—including the one where the vulnerable sanitiser's full source is retrieved into the prompt, which *raises* the model's confidence from 0.6 to 0.7. Only the execution stage recovers it. This is the Q3 hazard on real code, repaired by the Q3 mechanism.

## 2. Background and Related Work

**False positives in industrial static analysis.** The developer-facing cost of false positives is well established: FindBugs popularised lightweight bug-pattern detection [8], and Tricorder and the lessons drawn from it elevated false-positive management to a product requirement [2], [3]. Learned filters, e.g. Koc et al. [9], classify an analyzer's error reports. These establish *why* filtering matters; our work addresses *how to filter without missing*.

**LLM-as-adjudicator.** The dominant 2025–2026 line makes an LLM the adjudicator of each alert. ZeroFalse [4] enriches an alert with flow traces and CWE knowledge and has the model decide true/false positive; LLM4PFA [5] casts path-feasibility reasoning as an LLM-agent task. Both improve precision, but decision authority remains with the model: when the model is confidently wrong about a *real* vulnerability, the alert is removed and never reviewed. We make that residual risk the object of study and then remove it.

**Neuro-symbolic verification (LLM + SMT).** A second line hedges the model with a solver. AdaTaint [6] infers sources/sinks with an LLM and prunes infeasible flows; Claris [7] pairs a constraint-building agent with a Z3 agent, improving precision over an LLM-only variant. Both *refuse to trust the model alone*, which we share, but they verify **symbolically** over an abstracted path model. Two consequences follow. First, symbolic execution on dynamically typed, reflection-heavy Python suffers acute path-explosion and modelling gaps; the cited systems target C/IoT and firmware for this reason. Second, a satisfiable path condition establishes that a path *could* execute, not that attacker input *actually reaches the sink in a dangerous form* through the concrete library and sanitiser code. Our oracle runs the real code and confirms a reversal only on an observed, probe-checked sink hit.

**Our position.** Prior LLM work moves the problem from *too many alerts* to *a model you must trust*; we move it to *a sandbox you can audit*.

*Table 0. Where the dismissal authority lives.*

| System | Dismissal decided by | Soundness of dismissal | Target language |
|---|---|---|---|
| ZeroFalse [4], LLM4PFA [5] | LLM adjudication | model judgement (no external check) | Java / C |
| AdaTaint [6], Claris [7] | LLM + SMT (Z3) over a path model | symbolic feasibility of a path | C / IoT firmware |
| **This work** | LLM triage, then **concrete execution** | observed sink hit in a sandbox | Python |

**Benchmarking.** Comparative studies report wide tool-to-tool variance and stress standardized evaluation [10], [11], [12]. We use OWASP BenchmarkPython with transparent per-category scoring and a deterministic, answer-independent dev/test split, and keep its numbers strictly separate from the execution study. We do not claim to beat ZeroFalse or AdaTaint head-to-head—their datasets, languages and models differ—but position against them on the *dismissal-safety* axis they leave open.

## 3. Approach

Aegis-SAST is a pipeline of multi-engine detection, an optional LLM-agent triage overlay (single or multi-agent), and an optional execution-grounded verification stage.

### 3.1 Multi-engine detection

Detection runs several engines in sequence and merges their findings, de-duplicated by (file, line, CWE): Semgrep rule packs (pattern and taint-mode rules), Bandit as a second Python engine, an inter-procedural source-to-sink route analysis for Python built on Python's own abstract syntax tree (`ast`) module, and a polyglot secrets/IaC scanner. A finding is raised when a source of user input reaches a security-sensitive sink, or when a rule matches a dangerous API use. Because every candidate flows through the *same* downstream triage and verification, an added engine widens recall without widening the output noise; a missing engine is skipped and the run marked partial.

**Which detector produced which numbers.** The OWASP results in Section 5 use only the Semgrep and Bandit engines—the detector set the benchmark harness exercises. The route analysis and the polyglot scanner are part of the product but not of Table 1.

### 3.2 LLM-agent triage overlay

The overlay re-examines each finding with its enclosing function and sink as grounded evidence. Two configurations are studied: a **single grounded triager** (one model call per finding) and a **multi-agent court**—a triager proposing a verdict and an adversarial verifier instructed to find counter-evidence (a guard, a sanitiser, a constant) before any dismissal. An ungrounded dismissal is downgraded to "needs review" rather than dropped.

### 3.3 Execution-grounded verification

A dismissal asserts a property: *the cited guard makes this sink safe*. We test it. For a dismissed finding, a witness harness executes the enclosing function in a locked-down sandbox (Docker; `--network none`, read-only root, non-root user, dropped capabilities) with a family of payload variants, each carrying a unique canary. PEP 578 audit hooks observe the sink. A dismissal is overturned only if both hold:

1. a payload reaches the sink in a still-dangerous form, judged by a fixed, auditable set of *probes* (the canary survives unquoted, becomes a path outside the base directory, or becomes the program of a new process); and
2. run-time tracing confirms that the specific guard lines the model cited actually executed before the payload reached the sink.

The model never decides confirmation—payloads are fixed per CWE—so the stage is **one-directional**: it can *restore* a wrongly removed finding but can never remove or invent one, because confirmation requires a concrete, observed sink hit. Its trustworthiness rests on the probes: a reversal is only as reliable as the fixed probe that judged the value at the sink dangerous, and a dismissal the harness cannot execute keeps the model's verdict. A technical subtlety the harness handles: when a target program splits a command line itself (on `|` or `&&`) and spawns each part, an inert process stub records the sink event without executing it, so sanitisers that are incomplete at the argv level are still exposed.

## 4. Experimental Setup

**OWASP study.** Detection and triage use OWASP BenchmarkPython (1230 cases) through the product pipeline's detector set (Semgrep rule packs and Bandit, run one after another). Findings are scored against `expectedresults-0.1.csv` under the standard convention (a finding counts only if its CWE matches the case). The dev/test split is by a hash of the test name—independent of the ground-truth label—so triage never sees which split a case is in. We report the **held-out test split** (316 scored findings). The model is Qwen3 27B (`Qwen/Qwen3.8-27B-FP8`) at temperature 0.

**Metric definitions.** A finding is *kept* unless the triager labels it a false positive; an abstention ("needs review") keeps it. Precision is computed over kept findings. Recall's denominator is every real vulnerability in the split, including the 162 the detector never reported, so triage can only lower recall, never raise it. *Recall loss* is the fraction of the detector's true positives that triage suppresses; *FP removed* is the fraction of the detector's false positives it suppresses.

**Statistical procedure.** For every metric we report a 95% percentile interval from a paired bootstrap over benchmark cases (10,000 resamples, seed 0). The resampling unit is a case: each of the 316 scored findings plus each of the 162 real vulnerabilities the detector missed, 478 units in total, so the recall denominator is resampled too. All strategies are evaluated on the same resample, which gives intervals for their *differences*. We also run an exact McNemar test on per-finding correctness (kept for a real vulnerability, suppressed for a false one). These intervals capture variation over benchmark cases only. They do not capture run-to-run variation of the LLM, which we did not measure.

**Execution study.** The execution stage is evaluated where it is informative—on dismissals—using two purpose-built sets. (a) A **dismissal benchmark** of 63 handlers (36 vulnerable, 27 safe) spanning sanitisers of four strengths (insufficient, subtle, name-only, sufficient); ground truth is held in a manifest so handler names do not leak labels. (b) **Three real CVEs**, each as a vulnerable tree (parent of the fix) and a fixed tree (the fix): mistune `GHSA-r4rv-85jg-w4mf` (CWE-22), glances `GHSA-73wf-9vmv-5pv9` (CWE-78), guardrails `GHSA-w392-75q8-vr67` (CWE-95), each exercised through a few-line harness. Execution always uses the Docker sandbox of Section 3.3.

**Hardware.** Scans run on a commodity 16 GB machine; Semgrep is capped to two workers and a per-file memory limit.

## 5. Results

### 5.1 Multi-engine detection and single-LLM triage, measured in one pipeline

Every row below is produced by the same pipeline the product tool runs—two detection engines in sequence (Semgrep and Bandit), then the triage overlay—so detection and triage numbers compose rather than coming from separate harnesses.

First, detection. Adding Bandit as a second engine recovers 56 true vulnerabilities on the held-out split (all CWE-330, weak randomness) that the Semgrep pack never flagged, lifting detector recall from 0.323 to 0.497 and $F_1$ from 0.361 to 0.502; on the full 1230-case suite it recovers 77, lifting recall from 0.341 to 0.511 and $F_1$ from 0.382 to 0.516. Because every candidate flows through the same triage and verification, this added recall carries no output-noise penalty.

*Table 1. Clean held-out OWASP BenchmarkPython (test split, 316 scored findings, Semgrep+Bandit detection, Qwen3 27B, temperature 0). Brackets: 95% paired-bootstrap intervals over benchmark cases. Recall loss is zero for both LLM configurations.*

| Strategy | Precision | Recall | F1 | FP removed | Recall loss | Abstain | Tokens/finding | LLM calls |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Detector only (S0) | 0.506 [0.451, 0.562] | 0.497 [0.443, 0.552] | 0.502 [0.453, 0.547] | — | — | — | 0 | 0 |
| **Single-LLM triage (S1)** | **0.599** [0.541, 0.657] | 0.497 [0.443, 0.552] | **0.543** [0.494, 0.591] | **0.314** [0.242, 0.389] | **0.000** | 0.256 | 2,938 | 320 |
| Multi-agent court (S3) | 0.544 [0.486, 0.601] | 0.497 [0.443, 0.552] | 0.519 [0.471, 0.567] | 0.141 [0.087, 0.199] | 0.000 | 0.373 | 33,346 | 1,580 |

The intervals for single strategies overlap, as is expected with 316 findings. The paired comparison below is the right test, because all strategies judge the same findings.

*Table 2. Paired differences on the same findings (95% paired-bootstrap intervals). McNemar: b = findings only the first strategy classifies correctly, c = findings only the second does; exact two-sided p.*

| Comparison | ΔPrecision | ΔF1 | ΔFP removed | McNemar b / c | p |
|---|---:|---:|---:|---:|---:|
| S1 − S0 | +0.093 [+0.069, +0.120] | +0.042 [+0.031, +0.054] | +0.314 [+0.242, +0.389] | 0 / 49 | 3.6×10⁻¹⁵ |
| S3 − S0 | +0.038 [+0.023, +0.055] | +0.018 [+0.011, +0.026] | +0.141 [+0.087, +0.199] | 0 / 22 | 4.8×10⁻⁷ |
| S3 − S1 | −0.055 [−0.078, −0.034] | −0.024 [−0.034, −0.015] | −0.173 [−0.241, −0.110] | 29 / 2 | 4.6×10⁻⁷ |

On the multi-engine pool the grounded single-LLM triager lifts precision from 0.506 to 0.599 and $F_1$ from 0.502 to 0.543, removing 31.4% of false positives while leaving recall exactly unchanged (recall loss 0.000). The gain is not a sampling artefact: on the same findings the F1 difference is +0.042 (95% CI [+0.031, +0.054]), and the triager is right where the detector alone is wrong on 49 findings and never the reverse (exact McNemar $p = 3.6\times10^{-15}$). These are honest gains in the regime real taint detectors operate in on this adversarial suite—not the near-perfect precision sometimes reported on cleaner corpora—and, crucially, they cost no recall.

### 5.2 A multi-agent court does not beat a single LLM

The three-role court (Table 1, S3) is a net regression *relative to the single LLM*, and the gap is statistically significant (Table 2): its F1 is lower by 0.024 (95% CI [−0.034, −0.015]), and on per-finding correctness the single LLM is right and the court wrong on 29 findings, the reverse on only 2 (exact McNemar $p = 4.6\times10^{-7}$). The court removes only 14.1% of false positives (vs. 31.4%), abstains on 37.3% of findings (vs. 25.6%), consumes ~11× the tokens (33,346 vs. 2,938 per finding) across 1,580 vs. 320 calls, and ends at lower F1 (0.519 vs. 0.543). The adversarial verifier makes the pipeline *more* conservative—it abstains rather than commit—so the extra agents buy cost and hesitation, not precision. We report this as an honest negative result: on this task, agent complexity is not self-justifying.

Neither LLM configuration loses recall *in aggregate*. That is reassuring but not sufficient, because aggregate recall hides the failure that matters most—dismissing one specific real vulnerability. The rest of the paper is about that failure and its repair.

### 5.3 LLM triage does wrongly dismiss real vulnerabilities, and the oracle is never wrong

On the 63-case dismissal benchmark the execution oracle alone confirms all 36 vulnerable cases and overturns none of the 27 safe cases—perfect, and model-free. Behind the triager it acts as a model-independent safety net. With no sanitiser retrieved, the model wrongly dismisses **2 of 36** true positives; execution restores **both**, with zero wrong overturns of safe cases (55.8 s of sandbox time total). With the sanitiser retrieved, the model answers all 63 correctly and the oracle changes nothing. That retrieval alone suffices here is itself informative—the synthetic sanitisers are short and legible. The real test is real code.

### 5.4 A real CVE the model dismisses even with the sanitiser in its prompt

We drive seven published CVEs, each as its vulnerable release and its patched release, through the oracle alone (no model). It is correct on all fourteen trees—every vulnerable tree confirmed, every patched tree abstained (Table 3)—across four CWE families and seven projects. Each library is exercised through a short driver that feeds attacker-controlled input to the public API the way a request would; the driver is identical on both trees, so only the library code differs. Execution always uses the Docker sandbox (network off, read-only, non-root).

*Table 3. Execution oracle on seven CVE pairs (Docker runner, no model). "confirmed" means a payload reached the sink with its dangerous part intact; every other status abstains and leaves the verdict unchanged.*

| Project | CWE | Vulnerable tree | Patched tree |
|---|---|---|---|
| mistune | CWE-22 path traversal | confirmed | reached_sanitized |
| pgAdmin 4 | CWE-22 path traversal | confirmed | reached_sanitized |
| Fides | CWE-22 path traversal | confirmed | reached_other |
| glances | CWE-78 command injection | confirmed | reached_sanitized |
| MLflow | CWE-78 command injection | confirmed | reached_sanitized |
| oauthlib | CWE-79 cross-site scripting | confirmed | not_reached |
| guardrails | CWE-95 code injection | confirmed | raised |

The model-in-the-loop study (configurations A–D) uses the Qwen3 27B model on three of these—mistune, glances, guardrails—for which we have recorded dismissals; the endpoint for a full seven-case model run was not available at the time of writing.

The decisive case is **glances**. Its vulnerable sanitiser strips shell operators from string values but only at the top level, missing values nested inside a list—the process argv the attacker controls. The model **dismisses this real CVE in both configurations**: without retrieval, and with the sanitiser source retrieved verbatim—where retrieval *raises* its confidence from 0.6 to 0.7. Its description of the code is accurate ("the sanitiser replaces every shell operator … with a docstring stating it prevents command injection"); its conclusion is wrong. Execution overturns the dismissal to a true positive at confidence 0.95, with tracing confirming all three cited guard ranges executed before the payload reached the sink. For mistune and guardrails, where the model answered correctly, we hand-wrote a plausible wrong dismissal of each vulnerable tree; execution overturned both—evidence that the mechanism works on real code regardless of whether the model happened to err.

### 5.5 Combining engines widens detection without widening noise

The benefit of combining engines is already visible in the headline OWASP numbers (Section 5.1): Bandit recovers 56 CWE-330 vulnerabilities Semgrep missed on the held-out split, lifting detector recall 0.323→0.497. The two engines are complementary on real code too: on the glances vulnerable tree Semgrep reports 136 findings and Bandit 32, and the findings *unique* to Bandit include command injection (CWE-78), SQL injection (CWE-89), bind-all-interfaces (CWE-605) and hard-coded credentials (CWE-259). Because every candidate passes through the same triage and execution stages, recall added at detection does not cost precision at output—extra engines are effectively free coverage.

### 5.6 Toward self-extending payloads, and an honest limitation

The oracle uses a fixed per-CWE payload list, so a sink shape it has not seen—glances splits the command line itself rather than invoking a shell—needs a new payload and probe, both hand-written. To remove this manual step we built a feedback loop: when the fixed list fails, the model is shown the value *actually observed* at the sink and proposes new payloads, which the sandbox runs and scores, iterating until confirmation or budget exhaustion; the model still only proposes, never confirms. With a model that returns a payload, the loop re-confirms an ablated glances case unaided. **However**, on the public Qwen3 endpoint the payload-generation role is unreliable: the model either refuses ("I can't help craft payloads designed to achieve command execution") or runs away in an unbounded reasoning trace and returns an empty completion. This is a model-level safety guardrail, not a flaw in the loop; it argues for separating the *judgement* role (which a general model does adequately) from the *payload-generation* role (which needs a locally run or security-tuned model). The execution oracle stays model-independent regardless.

## 6. Discussion

The results compose into a design recipe for precision-oriented SAST. Use **LLM triage** for the modest, recall-safe precision gain it reliably delivers, but keep it **simple**: on our data a single grounded call beats a multi-agent court at a tenth of the cost. Never let the model be the final authority on a dismissal, because its confident errors on real sanitisers are the most expensive kind—and reading the sanitiser, as the glances case shows, does not prevent them. Close the loop with **execution**, which converts a model's unverifiable claim ("this guard is enough") into a checkable one and can only ever help. The stages are complementary: triage trims obvious noise cheaply; execution catches the dismissals that would otherwise silently drop a real bug.

## 7. Threats to Validity

*Construct/internal.* OWASP BenchmarkPython is synthetic; its absolute precision is low for all configurations because the suite is adversarial for pattern-and-taint detectors, so we report *relative* gains and keep recall fixed. *External.* The execution study is small—63 synthetic cases, 3 CVEs, one model, one run—and yields no rates; it supports an **existence** claim (real CVEs exist that retrieval does not save and execution does), not a frequency. *Data contamination.* The CVEs are public and pre-date the model's cutoff, so the model may have seen them; this strengthens rather than weakens our point, since the model still dismissed glances. *Reproducibility.* The detector and scoring are deterministic; LLM results are single-run at temperature 0 and will vary with the endpoint. The bootstrap intervals of Tables 1–2 cover variation over benchmark cases, not this run-to-run variation; repeated runs and a second model are needed to bound it. *Terminological.* Bandit appears as both a weak standalone concept and a parallel engine; these roles must not be conflated.

## 8. Responsible Research

All CVEs are public, already patched, and used only as vulnerable/fixed source trees; we release no new exploit. Every dynamic run is confined to a sandbox with the network disabled, a read-only filesystem and a non-root user, and the harness blocks the sink's real effect while recording that it was reached. We report the model's safety refusal (Section 5.6) as observed and did not attempt to circumvent it.

## 9. Conclusion

On a clean held-out OWASP BenchmarkPython split, parallel multi-engine detection lifts recall (0.323→0.497) and a grounded single-LLM triager then reduces false positives with no recall loss (F1 0.502→0.543), while a multi-agent court is significantly worse than the single LLM. But aggregate recall hides the decisive risk: an LLM can silently dismiss a specific real vulnerability—2 of 36 in a controlled study, and a real CVE in *glances* even with the sanitiser in its prompt. We close that gap with execution-grounded verification, a one-directional, model-independent stage that reinstates wrongly dismissed findings by running the code; it is perfect on a 63-case oracle benchmark and recovers the vulnerabilities the model discards. LLM-assisted triage is safe to deploy only behind such a check. Future work integrates the stage directly into the overlay, enlarges the CVE set toward sanitisers hidden in dependency packages (where retrieval is weakest), and runs the payload-generation loop with a model not blocked from that role.

## Reproducibility and Artifacts

Table 1 is reproduced by `aegis bench owasp-python --with-bandit --strategies S0 S1 S3 --split test` given the cached Semgrep SARIF (`artifacts/aegis_v3/owasp_multiengine_heldout_test/`); the detector baseline is deterministic. The intervals and McNemar tests of Tables 1–2 are recomputed from the saved verdicts, without any model call, by `python -m aegis.eval.stats artifacts/aegis_v3/owasp_multiengine_heldout_test --expected <BenchmarkPython>/expectedresults-0.1.csv --split test --pairs S0_none:S1_single S0_none:S3_court S1_single:S3_court`, which writes `ci.json` and `ci.md` next to the verdicts. The execution study ships as runnable benchmarks: the 63-case dismissal suite and manifest under `benchmarks/dismissal_audit/`, the real-CVE and counterfactual runners (`real_cves.py`, `real_counterfactual.py`, `real_agentic.py`), and recorded outputs under `artifacts/dismissal_audit/`.

## References

[1] B. Johnson, Y. Song, E. Murphy-Hill, R. Bowdidge. "Why don't software developers use static analysis tools to find bugs?" *ICSE*, 2013.
[2] C. Sadowski, J. Van Gogh, C. Jaspan, E. Soderberg, C. Winter. "Tricorder: Building a program analysis ecosystem." *ICSE*, 2015.
[3] C. Sadowski, E. Aftandilian, A. Eagle, L. Miller-Cushon, C. Jaspan. "Lessons from building static analysis tools at Google." *Commun. ACM* 61(4), 2018.
[4] M. Iranmanesh, S. Moradi Sabet, S. Marefat, A. Javidi Ghasr, A. Wilson, I. Sharafaldin, M. A. Tayebi. "ZeroFalse: Improving Precision in Static Analysis with LLMs." arXiv:2510.02534, 2025.
[5] X. Du, K. Yu, C. Wang, Y. Zou, et al. "Minimizing False Positives in Static Bug Detection via LLM-Enhanced Path Feasibility Analysis (LLM4PFA)." arXiv:2506.10322, 2025.
[6] S. Lin. "LLM-Driven Adaptive Source–Sink Identification and False Positive Mitigation for Static Analysis (AdaTaint)." arXiv:2511.04023, 2025.
[7] "When Firmware Analysis Gets Taint Wrong: LLM-Guided Taint Analysis of IoT Source Code (Claris)." arXiv:2612.14384, 2026.
[8] D. Hovemeyer, W. Pugh. "Finding bugs is easy." *ACM SIGPLAN Notices* 39(12), 2004.
[9] U. Koc, P. Saadatpanah, J. S. Foster, A. A. Porter. "Learning a classifier for false positive error reports emitted by static code analysis tools." *MAPL*, 2017.
[10] S. Lipp, S. Banescu, A. Pretschner. "An empirical study on the effectiveness of static C code analyzers for vulnerability detection." *ISSTA*, 2022.
[11] N. Imtiaz, S. Thorn, L. Williams. "A comparative study of vulnerability reporting by software composition analysis tools." *ESEM*, 2021.
[12] OWASP Foundation. "OWASP Benchmark Project." https://owasp.org/www-project-benchmark/ (accessed 2026).
