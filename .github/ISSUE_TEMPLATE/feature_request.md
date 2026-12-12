---
name: Feature Request
about: Propose a new capability, provider adapter, or improvement for Duru.ai
title: "[Feature]: "
labels: ["enhancement"]
assignees: []
---

## Problem Statement
Describe the problem or workflow gap this proposal addresses.

## Proposed Solution
Describe the proposed design and which layer(s) in `src/duru/` would be involved (`core`, `data`, `execution`, `governance`, `integrations`, `intelligence`, `interfaces`, `operations`, `providers`).

## Architectural & Policy Alignment
- [ ] Preserves zero external Python runtime dependencies (`dependencies = []`, Python 3.11+ stdlib only)
- [ ] Preserves `allow_paid = false` by default
- [ ] Preserves loopback-only (`127.0.0.1`) local service boundaries and `WorkspaceToolGateway` enforcement
- [ ] Does not introduce circular dependencies or violate `duru.core` zero-import boundaries

## Alternatives Considered
Any alternative approaches or trade-offs you considered.

## Additional Context
References, mockups, or links to relevant roadmap phases.
