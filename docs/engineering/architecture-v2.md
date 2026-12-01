# AAP-04 — Proposed architecture

Baseline [e1340e8](https://github.com/Parsa-Emami/agent-action-proof/commit/e1340e8874ff78e9574ed8eb0200b422ce6b2e36); PR #12 merged with all checks green. Requirements are a draft: three real discovery sessions, remaining AAP-02 scope disposition and freeze approval are open. These are proposed design decisions, not implemented production controls. Existing legacy CLI remains unchanged.

## System context and containers

```mermaid
flowchart LR
  B[Untrusted evidence file] --> P[Bounded parser]
  T[Operator trust config and time] --> V[Offline verifier]
  P --> V
  V --> R[Safe report]
  A[Untrusted agent] --> G[Local synthetic PEP]
  H[Independent approver] --> G
  G --> D[Pure PDP]
  G --> S[Transactional local store]
  G --> I[Inert adapter]
  I --> O[Receipt observer]
  O --> S
  S --> E[Evidence export]
  E --> B
```

Two compositions: offline verify is read-only, no network or adapter imports, and never calls tools; synthetic gateway is opt-in, same-host and inert, with independent identity/approval verification and transaction boundary. Optional local UI/API is not a mandatory service. No production credentials, shell tool, arbitrary HTTP, external database or live effect in MVP. AAP is not an identity provider, general agent orchestrator or proof that every real-world action was observed.

## Module dependency model

| Module | Responsibility | Allowed dependencies |
|---|---|---|
| M01 contracts | Bounded parser, version negotiation, schema validation | none |
| M02 domain | Immutable request, policy, event and verdict types | M01 |
| M03 canonical | Canonical bytes and domain-separated digests | M02 |
| M04 trust | Configured trust roots, identity/delegation and proof verification | M02, M03 |
| M05 policy | Pure exact-match policy decision point | M02 |
| M06 approval | Grant checks and single-use authorization intent | M02, M03, M04, M05 |
| M07 persistence | Transactional repository implementing domain ports | M02 |
| M08 evidence | Lifecycle, sequence, coverage and integrity verification | M02, M03, M04 |
| M09 verification | Offline orchestration and replay; no dispatch dependency | M01, M02, M04, M05, M06, M08 |
| M10 gateway | Policy enforcement point; claim before inert dispatch | M01, M02, M04, M05, M06, M07, M08, M11 |
| M11 adapters | Explicit inert tool registry and normalized receipts | M02 |
| M12 reporting | Stable safe rendering and local metrics | M02 |
| M13 cli | Composition root; verify and synthetic demo are distinct | M09, M10, M12, M07 |
| M14 optional_interfaces | Future loopback UI/API, no independent dispatch | M09, M12 |
| M15 release_governance | Build, SBOM, provenance, compatibility and review | none |

Dependencies are directed and acyclic; domain ports are explicit, implementation composition is at CLI boundary. Approval evaluation is pure and does not own storage or dispatch. Evidence verification does not import persistence or gateway. CLI composition must select offline or synthetic mode, with lazy separate imports; optional interfaces cannot bypass PEP. No global mutable authorization state, network discovery, plugin autoload or hidden time dependencies. Proposed package aap/ with named modules, tests per boundary, existing check.py compatibility until reviewed migration. AAP-05 enforces import rules and package-aware dependency checks.

## Trust boundaries

| ID | Flow | Required boundary control |
|---|---|---|
| TB01 | Untrusted bundle -> bounded parser | No I/O beyond explicit local regular file; no embedded URLs or trust changes |
| TB02 | Operator trust configuration -> verifier | Separate read-only root, audience, scope and clock; filesystem ownership checked |
| TB03 | Agent/client -> gateway | Treat model text, metadata and arguments as untrusted; authenticate outside model |
| TB04 | Human approver -> approval verifier | Separate issuer, role and exact canonical request confirmation |
| TB05 | PDP -> PEP | Immutable decision bound to request/policy/actor; no implicit allow |
| TB06 | Gateway -> local state store | Transactional uniqueness, restricted file permissions, no untrusted SQL |
| TB07 | PEP -> inert adapter | Single committed dispatch claim; allowlisted exact tool and schema; no external side effects |
| TB08 | Observer -> evidence verifier | Independent signer, receipt binding, scope and chain verification |
| TB09 | Verifier -> report consumer | Redacted structured output, no raw input or execution |
| TB10 | Source/build -> installed package | Pinned reviews, signatures, provenance, reproducible evidence |

Assets: policy snapshot, principal context, approval grant, dispatch reservation, sequence/checkpoint, private proof artifacts, trust configuration, signing keys, reports and build provenance. Assumptions: operator owns local test environment, trusted roots/time and filesystem permissions are independently configured, OS and cryptographic provider not compromised. A malicious trusted signer, incomplete source capture outside expected scope, or compromised host can invalidate assurance; do not promise nonrepudiation or exactly-once external effect. Separate privileged signing process and read-only verifier; verifier never needs private signing keys.

See [identity and gateway](identity-approval-gateway.md), [evidence](evidence-integrity.md), [persistence](persistence-recovery.md), [threat model](architecture-threat-model.md), [ADR index](architecture-decisions.md), [acceptance](architecture-acceptance.md). Machine-readable [model](../../spec/aap04/architecture.json) is the traceability source. Sources: [STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats), [OWASP agentic risks](https://genai.owasp.org/top-10-for-agentic-applications-2026/). No current controls are represented as deployed merely because they appear in this diagram.

AAP-08 composition clarification: CLI imports M07 lazily only for explicit local store initialization, refresh and consumption. Offline verification M09 remains independent of persistence. This is a proposed design amendment, not dispatch capability.

AAP-09 design amendment: M10 gateway imports M03 for canonical argument and registry binding. The profile is a single local prebound session, all calls require approval, and the adapter has only in-memory synthetic counters. Offline M09 remains isolated.
