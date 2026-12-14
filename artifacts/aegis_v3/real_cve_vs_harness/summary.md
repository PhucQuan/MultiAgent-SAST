# Real-World CVE Head-to-Head Evaluation (Model=Qwen/Qwen3.8-27B-FP8, 10 Real CVEs)

| System | Mode | Vuln File (CWE) | Vuln Line (±30, CWE) | Vuln Line (±30, Any CWE) | Vuln File (Any CWE) | Fixed Still Flagged (↓) | Avg Findings | Total Time (s) | Total Tokens | Errors |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `semgrep` | Blind audit | 1/10 | 1/10 | 5/10 | 5/10 | 1/10 | 16.7 | 438.6 | 0 | 0 |
| `aegis_autonomous` | Blind audit | 3/10 | 3/10 | 7/10 | 8/10 | 2/10 | 25.9 | 3533.5 | 947653 | 0 |
| `generic_react_agent` | Blind audit | 0/10 | 0/10 | 1/10 | 2/10 | 0/10 | 0.2 | 644.3 | 616193 | 0 |
| `aegis_variant_patch_informed` | Patch-informed | 7/10 | 7/10 | 7/10 | 7/10 | 6/10 | 30.1 | 13.9 | 0 | 0 |
