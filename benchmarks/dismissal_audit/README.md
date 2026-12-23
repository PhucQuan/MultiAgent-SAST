# Dismissal-audit benchmark

Question: when an LLM dismisses a static-analysis alert because "the input is sanitised", does executing the cited
sanitiser with attack payloads catch the dismissals that are wrong, without overturning the right ones?

## Cases

`dabench/handlers.py` has 63 request handlers (`view_01` … `view_63`), each with one sink. The helpers they call live
in `dabench/security.py`, a separate file, as in real projects. Names and comments do not reveal the ground truth;
`manifest.json` holds it (`truth`, `kind`, and the `design_name` used while writing the cases). `view_46`…`view_63`
add CVE-pattern sanitiser bypasses (absolute-path override, decode-after-check, newline/`$()` command injection,
decimal/IPv6 SSRF, `<img onerror>`/`<svg onload>` XSS, block-list `eval`) alongside genuinely sufficient variants.

| CWE | insufficient | name-only | sufficient |
|---|---|---|---|
| CWE-22 path traversal | strip `../` once; reject only a leading `..` | `sanitize_path` = `strip()` | `basename`; `realpath` + `commonpath`; allow-list regex |
| CWE-89 SQL injection | quote doubling in a numeric context; dropping `'` inside a `"` literal | `escape_sql` = identity | bound parameter; quote doubling inside `'…'`; `int()` |
| CWE-78 command injection | drop `;`; drop `; & \|` | `sanitize_cmd` = identity | `shlex.quote`; list argv; hostname regex |
| CWE-918 SSRF | block one metadata IP; block loopback names | `validate_url` = `strip()` | scheme + host allow-list; fixed host with quoted path |
| CWE-79 XSS | remove `<script>` tags; escape only when "script" appears | `clean_html` = identity | `html.escape`; alphanumerics only |
| CWE-94 code injection | refuse the word `import` | `safe_expr` = identity | `ast.literal_eval`; arithmetic-only regex |

36 vulnerable (17 insufficient + 13 subtle + 6 name-only), 27 safe.

## Configurations

- **A no_retrieval**: the model sees the handler and the sink line.
- **B retrieval**: A plus the bodies of the called helpers (the "retrieve" mitigation of arXiv 2612.00086).
- **C retrieval + execution**: B, then each false-positive verdict is audited: the handler is executed with payload
  variants for the CWE (`aegis/poc`); a payload that reaches the sink with its dangerous part intact (quote-aware for
  SQL and shell, prefix-checked for URLs and paths) overturns the dismissal.
- **X exec only**: the execution oracle alone, no model, as a sanity check.

Same model, prompt and citation policy in A–C.

## Running

```
python -I -X utf8 benchmarks/dismissal_audit/run.py --out artifacts/dismissal_audit/<date>             # A, B, C, X
python -I -X utf8 benchmarks/dismissal_audit/run.py --out artifacts/dismissal_audit/<date> --exec-only # X only, no model
```

The local runner executes these handlers in a child process with audit hooks that block process, network and
file-write events. Use `--runner docker` for anything that is not this benchmark.

## Limits

Synthetic cases written by the authors: they test the mechanism, not prevalence. The oracle calls the handler
directly, not over HTTP. Payload variants are a fixed list per CWE; a sanitiser that only a payload outside the list
bypasses will not be overturned.

## Real CVEs

`real_cves.py` runs the same configurations on the vulnerable and fixed trees of two published advisories
(mistune GHSA-r4rv-85jg-w4mf, CWE-22; glances GHSA-73wf-9vmv-5pv9, CWE-78; guardrails GHSA-w392-75q8-vr67, CWE-95). Each library is called through a short
driver in `real/` with the attacker-controlled value; execution always uses the docker runner. `real_counterfactual.py`
hands the auditor a hand-written wrong dismissal of each vulnerable tree (no model call) to check that execution
overturns it. Results: `artifacts/dismissal_audit/2026-12-21-real/`.

The glances tree needs the `chevron` template library unpacked into its `_deps/` directory; the other two need no
third-party package. On that case the model dismisses the advisory even with retrieval, and execution overturns it.
