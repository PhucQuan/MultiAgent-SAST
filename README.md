# Aegis-SAST

Static application security testing for Python and Java that uses a language model to triage findings, and only lets it dismiss a finding when it can cite the code that proves it safe.

Aegis runs Semgrep and Bandit in parallel plus its own source-to-sink route analysis, packs the relevant code for each candidate into an evidence pack, and asks the model for a verdict. A false-positive verdict without a grounded citation is turned into "needs review" instead of being dropped. The same core powers a CLI, a CI gate, a web dashboard and an autonomous multi-agent audit mode.

Developed as an undergraduate thesis project at HCMC University of Technology and Education (HCMUTE), 2026.

![Security overview](docs/images/dashboard-overview.png)

## Contents

- [How it works](#how-it-works)
- [Results](#results)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [Repository layout](#repository-layout)
- [Development](#development)
- [Limitations](#limitations)
- [Documentation](#documentation)

## How it works

```mermaid
flowchart LR
    SRC[Source code] --> SG[Semgrep rules]
    SRC --> TR[Route analysis<br/>Python: cross-file call graph<br/>Java: method + callees]
    SRC --> PS[Secrets and IaC checks]
    SG --> M[Merge and deduplicate]
    TR --> M
    PS --> M
    M --> C[Constant-argument check<br/>no model, proof = definition lines]
    C -- dismissed --> OUT
    C --> T{Tier}
    T -- source traced --> RV[Route verifier agent<br/>reads the call chain, tries to disprove]
    T -- vulnerability --> LLM[Model triage]
    T -- sink only --> H[Hotspot<br/>LOW, separate tab]
    RV --> P[Policy: FP kept only<br/>with grounded citations]
    LLM --> P
    P --> POC[Optional PoC witness<br/>canary payload in a sandbox]
    POC --> OUT[JSON, Markdown, SARIF, dashboard]
    H --> OUT
```

1. **Candidate detection.** Semgrep rule packs per language and, for Python, Bandit as a second engine running in parallel; plus route proposals from a tree-sitter call graph (cross-file for Python, method with callees for Java), plus a polyglot scanner for hard-coded secrets and infrastructure files. Findings from every engine are de-duplicated by (file, line, CWE) and go through the same triage and verification.
2. **Constant-argument check.** Before any model call, a sink whose arguments are all literals or module/class constants (including the receiver for path and file sinks) is dismissed. The proof is the definition lines, so the reviewer can check it in seconds. Bound SQL parameters are recognised.
3. **Tiers.** A finding is a *vulnerability* when a source-to-sink route was traced, or when the weakness needs no source (weak hash, hard-coded secret). A pattern that only matched a sink is a *hotspot*: shown as LOW in its own tab and not counted as actionable.
4. **Evidence packs.** Each candidate carries the source, sink, the functions on the route, the callees of the sink line (two levels) and the definitions of names used on it, with file and line references.
5. **Grounded triage.** Traced routes go to a verifier agent with code-reading tools whose prompt is to *disprove* the finding; it may only say TP when it can name the source line, the sink line and the missing guard. Other candidates go to single-call triage. The policy layer checks every citation against the evidence pack. An FP verdict with missing or invalid citations, low confidence, or (in product mode) High/Critical severity becomes ABSTAIN, so the finding stays visible.
6. **Execution-audited dismissals (opt-in, Python).** A false-positive verdict that relies on a guard is checked by running the code: the function is called with payload variants for the CWE (e.g. `....//`, absolute paths, `&&`, decimal IPs) and, if one still reaches the sink with its dangerous part intact, the dismissal is overturned with the run as evidence. Benchmark: [benchmarks/dismissal_audit](benchmarks/dismissal_audit).
7. **PoC witness (on by default when Docker is available, Python).** Each scan calls the entry function of each traced route with a canary payload inside a container with no network, a read-only file system and 512 MB of memory. Audit hooks and recording mocks watch the sink. A payload that reaches the sink with its metacharacters intact marks the finding confirmed with the run as evidence; any other outcome leaves the verdict alone, because a miss in a mocked run does not prove the code safe. `AEGIS_POC=local` is a light mode for your own code only.
8. **Budget and coverage.** The first `AEGIS_MAX_AI_FINDINGS` candidates (default 80, traced routes first) get per-finding triage or the verifier agent. Every remaining candidate is still read by the model in batches (`AEGIS_BATCH_SIZE`, default 8 per call), each with its own code context and the same citation check. Only candidates beyond `AEGIS_MAX_BATCH_FINDINGS` stay "needs review" unread, and the scan says so.

The autonomous mode adds a planner agent that decides the next step from a typed knowledge graph (recon, graph build, hybrid scan, pattern hunt, dependency check, explorer, investigators) and stops when its objectives are covered. Each step is visible as a process graph in the dashboard:

![Autonomous agent process graph](docs/images/agent-process-graph.png)

## Results

All numbers below come from runs stored in this repository. Each row links to the raw output.

**OWASP Benchmark, held-out test split** (cases split once into dev and test by hashing the case name; tuning used only dev; labels were read only for scoring). Source: [docs/thesis/129](docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md).

| Benchmark | Cases | Precision | Recall | F1 (95% bootstrap CI) | OWASP score |
|---|---:|---:|---:|---:|---:|
| Python | 887 | 0.859 | 0.981 | 0.916 (0.89–0.94) | +88.9% |
| Java | 1,931 | 0.741 | 0.971 | 0.840 (0.82–0.86) | +60.2% |

A rerun with the locked configuration differed by at most two cases (the model is not fully deterministic).

**Same model, different harness** (20 balanced OWASP cases, 10 Python + 10 Java, rerun on 17 Dec 2026). Source: [artifacts/aegis_v3/owasp_rerun_20261217](artifacts/aegis_v3/owasp_rerun_20261217), [docs/thesis/149](docs/thesis/149-bang-tong-hop-thuc-nghiem-raids-2027.md).

| Seed | System | F1 | Tokens | LLM calls |
|---|---|---:|---:|---:|
| 42 | Aegis (grounded triage) | 0.857 | 36,920 | 21 |
| 42 | Generic ReAct agent | 0.952 | 50,255 | 65 |
| 99 | Aegis (grounded triage) | 0.900 | 34,022 | 20 |
| 99 | Generic ReAct agent | 0.900 | 53,913 | 65 |

Aegis reaches similar accuracy with 27–37% fewer tokens and a third of the model calls. On these 20 cases the generic agent is slightly more accurate on seed 42.

**Real CVEs, blind audit** (10 open-source repositories, 6 Python and 4 Java, vulnerable and fixed versions). Source: [artifacts/aegis_v3/real_cve_vs_harness](artifacts/aegis_v3/real_cve_vs_harness).

| System | Hit fix location (±30 lines, any CWE) | Hit fixed file | Still reports on fixed version (±30 lines) | Tokens |
|---|---:|---:|---:|---:|
| Semgrep 1.168 | 5/10 | 5/10 | 5/10 | 0 |
| Generic ReAct agent | 1/10 | 2/10 | 0/10 | 616,193 |
| Aegis autonomous | 7/10 | 8/10 | 6/10 | ≥ 947,653 |
| Aegis variant (given the fix diff) | 7/10 | 7/10 | 5/10 | 0 |

This shows Aegis can localise real vulnerabilities much better than a tool-less agent. It does not yet show that it can tell a vulnerable version from a fixed one.

To reproduce, see [docs/HUONG-DAN-CHAM-BENCHMARK.md](docs/HUONG-DAN-CHAM-BENCHMARK.md) and `scripts/run_trace_e2e.py`, `scripts/run_java_benchmark.py`, `scripts/eval_owasp_vs_codex.py`, `scripts/eval_real_cve_vs_codex.py`.

## Quick start

Requirements: Python 3.10+, Semgrep and Bandit (installed with the Python requirements), Node.js 20+ for the dashboard. A model server is optional; without one Aegis runs as a static scanner.

```bash
git clone https://github.com/PhucQuan/MultiAgent-SAST.git
cd MultiAgent-SAST
python -m venv .venv
. .venv/bin/activate            # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
cp .env.example .env.local      # then set the model server, key and model name
python -m aegis scan examples/cross_file_rce --strategy S0 -o out
```

With Docker (backend, dashboard and PostgreSQL):

```bash
docker compose up --build       # dashboard on http://localhost:3000
docker compose logs backend     # the administrator access key is printed once, on the first start
```

## Usage

### Web dashboard

```bash
python -m aegis serve --port 8000
npm --prefix apps/findings-dashboard install
npm --prefix apps/findings-dashboard run dev -- --port 3000
```

On Windows, `scripts\chay_web.cmd` starts both. From the dashboard you can scan a local folder, a Git URL, a ZIP upload or a code snippet. You can then follow each scan as a process graph, review findings with their data-flow route and evidence, export SARIF, Markdown or JSON, and start an autonomous audit.

### CLI

```bash
# static scan only
python -m aegis scan path/to/project --strategy S0 -o out

# with route analysis and grounded model triage
python -m aegis scan path/to/project --strategy S1 --trace-routes -o out

# hunt for variants of a known fix
python -m aegis variant path/to/project --patch fix.diff --verify -o out
```

Output goes to `out/`: `aegis-report.json`, `aegis-report.md`, `aegis.sarif` and `scan-summary.json`.

### Quality gate and access

Each repository has a quality gate (Settings): by default a scan fails when it adds a confirmed or likely vulnerability of High severity or above. Findings nobody has decided on give `review`, and a partial scan gives `incomplete`; neither counts as a pass. A pipeline reads the result with a `scan:read` token from Team & Access:

```bash
curl -H "Authorization: Bearer $AEGIS_TOKEN" http://localhost:8000/api/v1/scan/$SCAN_ID/gate
```

Roles are viewer, developer, analyst and admin. Only analysts and admins can close findings, and every decision is kept in the history. `python -m aegis serve --new-admin-key` issues a new administrator key.

### CI gate from the command line

`--fail-on {low,medium,high,critical}` makes the scan exit with code 1 when a kept finding reaches that severity. A partial scan (a detector failed, or every model call failed) exits with code 3 unless `--allow-partial` is set. The repository's own pipeline is in [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Configuration

Settings are read from the environment or from `.env.local` (ignored by Git).

| Variable | Purpose | Default |
|---|---|---|
| `OPENAI_COMPATIBLE_BASE_URL` | Model server, OpenAI-compatible, ending in `/v1` | none (static mode) |
| `OPENAI_COMPATIBLE_API_KEY` | Key for the model server | none |
| `OPENAI_COMPATIBLE_MODEL` | Model name | none |
| `AEGIS_WORK` | Working directory for scans, uploads and the model cache | current directory (`.aegis_cache`) |
| `AEGIS_MAX_AI_FINDINGS` | Candidates sent to the model per scan | 80 |
| `AEGIS_TRIAGE_WORKERS` | Parallel triage requests in the web server | 6 |
| `AEGIS_MAX_ZIP_MB` / `AEGIS_MAX_UNPACKED_MB` / `AEGIS_MAX_FILES` | Upload limits | 1024 / 4096 / 200000 |
| `AEGIS_DATABASE_URL` | SQLAlchemy URL (PostgreSQL in Docker) | SQLite |
| `AEGIS_ALLOWED_ORIGINS` | CORS origins for the API | localhost:3000, 3100 |
| `AEGIS_SEMGREP_JOBS` / `AEGIS_SEMGREP_MAX_MEMORY` | Semgrep workers and per-file memory cap in MB (0 = no cap) | 2 / 1500 |
| `AEGIS_MAX_ROUTE_VERIFIER` | Traced routes reviewed by the verifier agent per scan | 40 |
| `AEGIS_POC` | PoC witness: `auto` (Docker if it answers, else skipped), `off`, `docker`, or `local` (light mode, local folders only) | auto |
| `AEGIS_MAX_DISMISSAL_AUDIT` | Dismissed findings re-checked by execution per scan (needs `AEGIS_POC`) | 30 |
| `AEGIS_MAX_BATCH_FINDINGS` / `AEGIS_BATCH_SIZE` | Candidates past the per-finding budget reviewed in batches / per call | 4000 / 8 |
| `AEGIS_POC_IMAGE` / `AEGIS_MAX_POC` | Sandbox image (build with [docker/poc.Dockerfile](docker/poc.Dockerfile)) / routes run per scan | python:3.12-slim / 15 |
| `AEGIS_WEBHOOK_SECRET` | HMAC secret for Git webhooks; without it webhooks are refused | none |
| `AEGIS_AUTH` | `required` or `off` | required unless listening on localhost only |
| `AEGIS_SECOND_OPINION` / `AEGIS_MAX_SECOND_OPINION` | Independent second review of open findings / findings reviewed per scan | on / 400 |
| `AEGIS_SEMGREP_TIMEOUT` | Semgrep limit in seconds | 600 plus half a second per file, at most 3600 |

## Repository layout

| Path | Contents |
|---|---|
| `aegis/detect/` | Semgrep, Bandit (Python) and polyglot detectors; CodeQL backend for the opt-in Hunt agent |
| `aegis/trace/` | Route analysis for Python and Java |
| `aegis/evidence/`, `aegis/triage/` | Evidence packs, model triage and the citation policy |
| `aegis/autonomous/` | Planner, knowledge graph, explorer and investigator agents |
| `aegis/variant/` | Patch-delta variant analysis (Python, Java, PHP) |
| `aegis/remediate/`, `aegis/ci/` | Patch generation with verification, Git and CI integration |
| `aegis/web/` | FastAPI server and job runner |
| `apps/findings-dashboard/` | Next.js dashboard |
| `rules/` | Semgrep rule packs (`semgrep-oss-full` for Python, `polyglot-semgrep` for other languages and IaC) |
| `tests_v3/` | Unit and integration tests |
| `scripts/` | Benchmark, evaluation and helper scripts |
| `artifacts/aegis_v3/` | Stored outputs of the evaluations above |
| `docs/thesis/` | Thesis documents (Vietnamese) |

Code of earlier versions was removed from `main`; it is kept under the tag `legacy-truoc-don-dep`.

## Development

```bash
python -m pytest tests_v3 -q                       # 137 tests
ruff check aegis tests_v3 scripts
cd apps/findings-dashboard && npx tsc --noEmit && npx eslint src
```

## Limitations

- **Sign-in is off when the server listens on localhost only.** Anyone using that machine has full access. Listening on any other address, or setting `AEGIS_AUTH=required`, turns sign-in on. Access keys are the only method: there is no SSO, password or two-factor sign-in. Serve the dashboard over HTTPS outside a trusted network.
- The second opinion comes from the same model as the first pass, so the two can share a blind spot. It lowers false positives; it does not raise recall, which the detectors limit.
- Route analysis is cross-file only for Python. Java analysis follows a method and its direct callees, and false positives remain high for SQL injection and path traversal.
- OWASP Benchmark is generated code with repetitive structure. Results on real CVEs are much lower, so benchmark scores should not be read as real-world accuracy.
- Model verdicts are not fully deterministic. Every run records the model name and a prompt fingerprint.
- The PoC witness covers Python entry functions only. It calls the function directly, not over HTTP, so it shows that input reaches the sink, not that an unauthenticated request can. Without the project's dependencies in the sandbox image, third-party code is mocked and some routes end as inconclusive.
- Large repositories cost model calls: every candidate is reviewed, but past the per-finding budget several share one call, so those verdicts get less context than the first `AEGIS_MAX_AI_FINDINGS`.

## Documentation

The thesis documents are in Vietnamese:

- System design and features: [docs/thesis/150](docs/thesis/150-thiet-ke-he-thong-va-chuc-nang-aegis-sast.md)
- Evaluation summary: [docs/thesis/129](docs/thesis/129-tong-ket-nghiem-thu-giam-false-positive.md), [docs/thesis/149](docs/thesis/149-bang-tong-hop-thuc-nghiem-raids-2027.md)
- Product review and roadmap: [docs/thesis/155](docs/thesis/155-danh-gia-va-thiet-ke-hoan-thien-san-pham.md)

## Authors

Trần Hoàng Phúc Quân and Phạm Thị Vân Ánh, Faculty of Information Technology, HCMUTE. Advisor: Dr. Lê Vĩnh Thịnh.

## License

[MIT](LICENSE)
