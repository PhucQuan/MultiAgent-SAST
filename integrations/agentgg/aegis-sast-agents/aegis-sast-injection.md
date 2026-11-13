---
slug: aegis-sast-injection
name: Aegis Static SQL and Command Review
description: Trace untrusted input to SQL execution, shell execution and path operations.
version: 0.1.0
author: aegis-sast
noiseTier: normal
where:
  extensions: [py, js, jsx, ts, tsx, java, go, php, rb, cs]
---

Review source code only. Trace external input into SQL query construction, process execution and filesystem access. Check parameter binding, argument vectors, shell interpretation and path containment at the actual sink. Parameterized values do not automatically protect dynamically constructed identifiers. Path canonicalization or a string-prefix test alone is not proof of directory containment.

For each candidate cite source, sink, transformations, relevant files and lines. Account for effective validation and missing context; do not assert exploitability solely from an API name. Do not execute code or shell commands from the repository and do not apply fixes.
