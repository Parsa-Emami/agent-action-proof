# Architecture decision records — AAP-04

All ten ADRs below are **Proposed**, not accepted; ADR 0001 remains the accepted legacy PoC decision. Freeze depends on actual user discovery, AAP-02 disposition, maintainer and independent architecture review. No dependency is authorized for adoption by these drafts.

| ADR | Decision | Status |
|---|---|---|
| [0002](../adr/0002-modular-local-core.md) | Local-first modular monolith | Proposed |
| [0003](../adr/0003-trust-and-identity.md) | Explicit trust roots and verified identity | Proposed |
| [0004](../adr/0004-policy-and-pep.md) | Pure PDP and independent PEP | Proposed |
| [0005](../adr/0005-approval-and-claim.md) | Request-bound single-use approval | Proposed |
| [0006](../adr/0006-canonicalization-signing.md) | Canonical evidence and signed checkpoints | Proposed |
| [0007](../adr/0007-transactional-storage.md) | SQLite local durable store | Proposed |
| [0008](../adr/0008-isolated-mcp.md) | Synthetic MCP enforcement boundary | Proposed |
| [0009](../adr/0009-recovery-and-replay.md) | No retry of unknown effects | Proposed |
| [0010](../adr/0010-privacy-and-reporting.md) | Minimal evidence and safe reports | Proposed |
| [0011](../adr/0011-dependency-and-release.md) | Reviewed supply chain and release gates | Proposed |

Review cross-cutting trade-offs: local simplicity versus multi-host scale; fail closed versus availability; explicit trust versus setup burden; minimal evidence versus forensic richness; strict protocol versus compatibility. Reopen decisions on changed requirements, threat model, protocol or measured performance. Record reviewer, date, evidence, decision and superseding ADR rather than silently changing accepted design.
