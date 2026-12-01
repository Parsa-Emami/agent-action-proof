# AAP-03 — Product requirements document

Version: 0.1-draft | Date: 2026-12-01 | Baseline: [71a4843](https://github.com/Parsa-Emami/agent-action-proof/commit/71a484308386c694109b75e024a431fb8f30c601) | Status: proposed, not frozen; user discovery and remaining competitor evidence review are open.

## Purpose and evidence

AgentActionProof (AAP) is a local-first tool for determining whether recorded AI-agent tool actions satisfy a versioned policy, verified actor context, any required human approval, and a correlated observation of effects. It reports the limitations of the evidence. It does not prove that all real-world activity was observed, that a human understood a request, or that a trusted observer is truthful. The existing Python CLI is a PoC, not a production authorization engine.

Inputs: [AAP-01 audit](repository-audit.md), [product research](product-research.md), [AAP-02 comparison](competitive-analysis.md), [native execution record](../../research/aap02/native-observed-46626011743.json). Native OPA 12/12, Promptfoo control 16/16 and target 7/16 (nine expected gaps), ContextForge five smoke controls passed. These different workloads are not comparative security scores. Scoped non-admin authorization, native approval/replay/completeness trials and full transitive license/advisory review remain open. No third-party runtime dependency is adopted. Proceed with draft requirements without claiming the prior research gate fully closed.

## Users and jobs

| Persona | Primary job | Success evidence |
|---|---|---|
| AI platform developer | Add a safe policy gate to a local tool integration | deterministic allowed/denied decisions and inert invocation counts |
| AppSec engineer | Investigate excessive scope, stale approvals and replay | explicit identity, policy, request and approval correlation |
| Auditor/security reviewer | Reconstruct a scoped action lifecycle | verified provenance, complete/incomplete distinction, redacted report |
| Maintainer | Reproduce failures without production access | versioned synthetic fixture and offline replay |

Hypotheses H1–H4 remain unvalidated: existing logs are difficult to correlate; offline replay improves triage; portable evidence improves integration; CLI-first is sufficient. [Discovery protocol](user-discovery.md) specifies evidence and freeze criteria.

## Scope and release slices

MVP (internal, synthetic only): strict contracts, default-deny policy, verified identity/approval context, scoped single-use reservation, isolated inert gateway, ordered evidence and explicit incomplete/error verdicts, resource limits and local reports. No production enforcement claim; cryptographic evidence, signed release and independent acceptance are not waived.

V1.0.0 adds verified signed checkpoints, deterministic offline replay, one supported synthetic adapter, risk explanations, installable CLI/SDK, documented compatibility, privacy and resource hardening, reproducible benchmark, signed release assets and independent acceptance. API/UI and extra adapters are optional subject to evidence and ADR; no mandatory model provider, SaaS, account, paid credentials, external DB or cloud. No production execution by default. No general SIEM, identity provider, general-purpose agent orchestrator, compliance certification, model red-team suite or universal injection detector.

## Normative requirements

The [machine-readable requirements register](../../spec/aap03/requirements.json) contains 16 functional and 10 nonfunctional requirements with priority, scope, implementing phases, baseline cases, audit IDs and acceptance IDs. MUST requirements block the applicable milestone; SHOULD requires documented justification if omitted; COULD is optional and needs approval. The [acceptance register](../../spec/aap03/acceptance.json) defines 26 criteria; all product implementation criteria remain planned. Existing AAP-02 baseline tests remain immutable unless an observed change is deliberately recorded. The [domain and lifecycle](domain-lifecycle.md) and [contract](contract-v1.md) refine semantics, not shipped behavior.

## Measures and risks

| Measure | Proposed acceptance |
|---|---|
| Safety | zero unauthorized inert adapter invocations; no automatic retry of uncertain effects |
| Correctness | all mandatory normative tests pass; no false clean on invalid or incomplete evidence |
| Determinism | repeat same version, inputs, trust configuration and explicit reference time; stable canonical report |
| Performance | 10,000-event corpus; publish p50/p95, throughput, peak memory and environment; budgets after baseline, not measured yet |
| Adoption | three consenting candidate-user sessions before specification freeze; independent clean-install/demo acceptance at AAP-27 |
| Supply chain | exact reviewed locks, advisory dispositions, signed and verified artifacts; no unresolved exploitable high/critical findings at stable |

Risk register: forged evidence (AAP-07/12), approval mutation/replay (08/11), incomplete event capture (11/12), ambiguous canonicalization (04/06/12), dependency compromise (23), privacy leakage (11/19/22), premature operational use (09/15/26), unvalidated demand (03/27). Preserve offline defaults and fail-closed behavior. Performance, usability and risk severity are hypotheses until measured. No claim of regulatory compliance.

## Decision and freeze

Recommended: Python stdlib first; third-party evaluator, storage and crypto choices require AAP-04 ADRs, license/security review and measured justification. Do not implement custom crypto. This draft may be reviewed and committed while discovery is open; do not mark AAP-03 accepted, freeze contracts, or treat subsequent architecture as approved until three real sessions, decision log and remaining AAP-02 scope disposition are reviewed. AAP-04 should resolve canonicalization/trust/transaction design and review limits before implementation.
