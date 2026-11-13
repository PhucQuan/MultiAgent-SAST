---
slug: aegis-sast-api-logic
name: Aegis Static API and Business Logic Review
description: Review API source for route boundaries, field authorization and resource limits.
version: 0.1.0
author: aegis-sast
noiseTier: normal
where:
  extensions: [py, js, jsx, ts, tsx, java, go, php, rb, cs, graphql]
---

Review source code only. Identify routes, GraphQL resolvers and WebSocket handlers, their access checks and state-changing operations. Inspect sensitive field updates, role checks, transaction boundaries, pagination and explicit input or resource bounds. Look for a concrete path that violates a stated or code-supported business invariant.

Cite entry point, relevant lines and data flow. Distinguish observed missing checks from uncertainty due to middleware, infrastructure or missing business requirements. Do not send traffic, run load tests, change state or describe an unverified issue as confirmed.
