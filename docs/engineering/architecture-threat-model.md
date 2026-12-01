# Architecture threat model — STRIDE and agentic risks

Status: design review only, not a penetration test or risk acceptance. Scope is synthetic local gateway, offline verifier, evidence, local store, build and report boundary. Actors include untrusted agent/client, malicious input producer, unauthorized approver, compromised dependency, concurrent worker and dishonest trusted observer. Operator/OS compromise and unobserved real actions are residual limits, not solved by signing. Assets and flows are in [architecture](architecture-v2.md).

STRIDE: S spoofing, T tampering, R repudiation, I information disclosure, D denial of service, E elevation of privilege. Severity is qualitative design impact: critical = unauthorized action or broad trust/integrity failure; high = material integrity, confidentiality, availability or assurance failure. Likelihood and residual severity are unmeasured; all risks open until evidence. No risk accepted implicitly. Owner is implementing phase and maintainer; reassess after control tests and independent review.

| ID | STRIDE | Boundary | Scenario | Initial impact | Proposed control | Phase / test |
|---|---|---|---|---|---|---|
| T01 | S | TB02 | Forged trust configuration or issuer | critical | Validate configured roots outside input, role/audience separation; no remote discovery | AAP-07 / AT-03 |
| T02 | S | TB03 | Self-asserted actor or delegated scope | critical | Verify issuer subject audience expiry and delegation intersection | AAP-07 / AT-03 |
| T03 | S | TB04 | Forged approver or self-approval | critical | Independent human issuer, distinct actor and approver, explicit scope | AAP-08 / AT-04 |
| T04 | T | TB01 | Ambiguous JSON or mutation during read | high | Bounded regular-file reader, duplicate rejection, strict types | AAP-05 / AT-01 |
| T05 | T | TB05 | Policy/request substitution after decision | critical | Immutable digest binding and recheck at linearization | AAP-08 / AT-04 |
| T06 | T | TB06 | Replay or double consumption across workers | critical | Unique grant and dispatch claims in durable transaction | AAP-08 / AT-05 |
| T07 | T | TB08 | Altered event, receipt or checkpoint | critical | Domain-separated digests, signatures, ordered chain, trusted anchor | AAP-12 / AT-09 |
| T08 | R | TB08 | Missing tail or fabricated completeness | high | Externally expected scope and terminal signed checkpoint, no clean on missing | AAP-11 / AT-08 |
| T09 | R | TB07 | Effect uncertain after crash | high | Durable dispatch intent, no automatic retry, explicit unknown result | AAP-11 / AT-23 |
| T10 | I | TB09 | Tokens or private fields exposed in report | high | Allowlisted structured codes, no raw input or secrets, redaction tests | AAP-19 / AT-19 |
| T11 | I | TB06 | Local database or backup leakage | high | Private directory, minimal evidence, bounded retention, explicit backup policy | AAP-22 / AT-19 |
| T12 | D | TB01 | Oversized or deeply nested input | high | Bound read, depth, count and execution budget; fail closed | AAP-05 / AT-17 |
| T13 | D | TB06 | Database busy, disk full or corrupted | high | Bounded lock timeout, rollback and operational error; no dispatch | AAP-11 / AT-23 |
| T14 | E | TB03 | Prompt injection requests unauthorized action | critical | Model output never grants privilege; PEP enforces exact verified policy | AAP-09 / AT-06 |
| T15 | E | TB07 | Unregistered tool or tool-definition drift | critical | Immutable registry, tool version/schema digest, reject drift | AAP-09 / AT-06 |
| T16 | E | TB05 | Conflicting rules or permissive fallback | critical | Deny precedence and fail closed; exact scope | AAP-06 / AT-02 |
| T17 | I | TB03 | Token passthrough or confused deputy | critical | Audience validation and credential isolation, no forwarding | AAP-09 / AT-03 |
| T18 | T | TB10 | Compromised upstream dependencies or release | critical | Review locks, advisory scan, signed SBOM and provenance | AAP-23 / AT-21 |
| T19 | I | TB08 | Low-entropy argument digest reveals guesses | high | No real arguments in public fixtures; private evidence policy; review before operational use | AAP-22 / AT-19 |
| T20 | E | TB04 | Approval UI misrepresents actual effect | high | Trusted display of normalized request and target; bind approval to digest; user review | AAP-08 / AT-04 |
| T21 | T | TB06 | Clock rollback or stale revocation snapshot | high | Trusted explicit time, freshness limit, rollback guard, fail closed | AAP-08 / AT-05 |
| T22 | D | TB07 | Adapter hang or runaway resource use | high | Inert adapter limits, timeout, outcome unknown, no retry | AAP-09 / AT-23 |
| T23 | R | TB08 | Trusted observer or signer lies | high | Independent observer and scope; disclose provenance is not truth; external acceptance | AAP-27 / AT-24 |
| T24 | E | TB07 | Unexpected multi-agent delegation or escalation | critical | No implicit inherited privileges, verified scope intersection; deny untrusted delegation | AAP-07 / AT-03 |
| T25 | T | TB08 | Canonicalization discrepancy across implementations | high | RFC 8785 restricted profile, golden vectors, reject invalid Unicode | AAP-12 / AT-18 |
| T26 | I | TB09 | Active content or report injection | high | Safe text/JSON output and escaping, no executable report content | AAP-19 / AT-16 |
| T27 | D | TB03 | Agent loops or excess concurrency | high | Per-client bounded request and concurrency budgets; no autonomous scheduling | AAP-09 / AT-17 |
| T28 | T | TB06 | Restore stale database permits consumed grant reuse | critical | Epoch/checkpoint recovery reconciliation; quarantine restores; no dispatch until reconciled | AAP-11 / AT-23 |
| T29 | S | TB08 | Cross-purpose signature or key confusion | critical | Purpose-specific keys, type/domain separation, trust binding | AAP-12 / AT-09 |
| T30 | E | TB09 | Verifier accidentally triggers a tool | critical | Offline composition excludes gateway/store writes and adapter imports | AAP-13 / AT-10 |

## AI-agent-specific mapping

Use [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) as design taxonomy, not certification. Goal/instruction manipulation -> T14/T16; tool misuse -> T14/T15/T30; identity/privilege abuse -> T01/T02/T17/T24; agentic supply chain -> T18; unexpected code execution -> T15/T30 (no executable tool in MVP); memory/context poisoning -> T04/T05/T25; insecure inter-agent communication -> T17/T24; cascading failure -> T09/T13/T22/T27; human-agent trust exploitation -> T03/T20; rogue agent behavior -> T14/T27. Controls limit effects at trust boundaries rather than attempting to identify every malicious prompt. No actual attack tooling or live exploitation is required for synthetic acceptance.

## Review and closure

Machine-readable [register](../../spec/aap04/threat-register.json). For each risk record exact test/run, observed outcome, residual likelihood/impact and reviewer decision before closing. Any unresolved exploitable critical/high risk blocks stable; unknown cannot be recorded as mitigated. Review each boundary and update whenever protocol, schema, provider, state store or adapter changes. Discovery and comparison gaps remain open; no independent security review conducted here. Sources: [Microsoft STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats), OWASP above.
