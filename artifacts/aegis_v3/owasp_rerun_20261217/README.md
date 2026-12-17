# OWASP 20-case re-run with real token counts (17/12/2026)

Why: the earlier OWASP tables recorded 0 tokens and 0 LLM calls for `aegis_grounded`. Each triage call opened its own
token scope and replaced the benchmark's per-case scope, so the benchmark never saw the usage. The bug is fixed
(`begin_scope(nested=True)`), and these runs report the real numbers.

| Seed | System | TP | FP | TN | FN | F1 | Tokens | LLM calls |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 42 | aegis_grounded | 9 | 2 | 8 | 1 | 0.857 | 36,920 | 21 |
| 42 | generic_react_agent | 10 | 1 | 9 | 0 | 0.952 | 50,255 | 65 |
| 99 | aegis_grounded | 9 | 1 | 9 | 1 | 0.900 | 34,022 | 20 |
| 99 | generic_react_agent | 9 | 1 | 9 | 1 | 0.900 | 53,913 | 65 |

Differences from the recorded artifacts (`owasp_vs_harness`, `owasp_heldout_seed99`), same case lists:

- seed 42: `python_BenchmarkTest00296` (CWE-643, vulnerable) TP -> FN; `java_BenchmarkTest02301` FP -> TN; `java_BenchmarkTest01928` FN -> TP.
- seed 99: `java_BenchmarkTest01404` FP -> TN.

The changed cases were re-queried because their evidence prompt differs from the cached one, i.e. the code changed
since the recorded runs. Treat these as a re-measurement of the current code, not as a new held-out result.
Time columns are not comparable to the recorded runs because most answers were served from the cache.
