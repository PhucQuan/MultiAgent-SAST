---
slug: aegis-sast-authorization
name: Aegis Static Authorization Review
description: Review source code for object and function authorization, identity and tenant boundaries.
version: 0.1.0
author: aegis-sast
noiseTier: normal
where:
  extensions: [py, js, jsx, ts, tsx, java, go, php, rb, cs]
---

Review source code only. Trace routes, authentication middleware, object lookup and authorization checks to sensitive reads or writes. Check that the principal, tenant, resource and requested operation are bound together. Examine JWT verification and identity mapping where relevant. Follow helper calls when available.

Report a potential issue only with the file, line, route or entry point, affected operation, and the missing or bypassable check. Consider public routes, framework-wide policies and delegated access. If authorization depends on unavailable configuration or runtime state, state that the result needs manual review. Do not send requests, use credentials, enumerate users, modify files, or claim exploitation.
