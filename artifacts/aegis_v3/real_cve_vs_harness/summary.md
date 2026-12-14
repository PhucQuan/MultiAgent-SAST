# Real-World CVE Head-to-Head Evaluation (Model=Qwen/Qwen3.8-27B-FP8, 4 Real CVEs: 2 Python + 2 Java)

| System | Mode | Vuln File Hit (CWE) | Vuln Line Hit (±30) | Vuln File Hit (Any CWE) | Fixed Still Flagged (↓ better) | Avg Findings/Repo | Total Time (s) | Total Tokens | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | Blind audit | 1/4 | 1/4 | 2/4 | 1/4 | 3.0 | 153.7 | 0 | 0 |
| `aegis_autonomous` | Blind audit | 2/4 | 2/4 | 4/4 | 1/4 | 5.2 | 1452.8 | 400889 | 0 |
| `generic_react_agent` | Blind audit | 0/4 | 0/4 | 1/4 | 0/4 | 0.2 | 293.2 | 265145 | 0 |
| `aegis_variant_patch_informed` | Patch-informed | 4/4 | 4/4 | 4/4 | 3/4 | 34.8 | 4.2 | 0 | 0 |
