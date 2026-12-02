# Engineering roadmap — AAP-01 to AAP-30

The original [research roadmap](../../ROADMAP.md) remains the high-level R01–R18 lifecycle. This execution plan refines it; it does not erase any gate. AAP-01 was accepted through PR #9 (2a3686c); AAP-02 native trials are green and merged; full comparative scope and transitive review remain open. AAP-03 draft specification is merged but discovery and freeze remain blocked; AAP-04 proposed architecture is merged but review is open; AAP-05 experimental foundation is merged; AAP-06 experimental policy assessment is merged; AAP-07 experimental identity verification merged; AAP-08 experimental approval submitted. See the acceptance ledger for current evidence. Optional features require evidence and a written deferment decision, not a fake implementation.

| Phase | Deliverable | Dependencies (AAP-) | Original mapping | Output | Acceptance |
|---|---|---|---|---|---|
| AAP-01 | Full Repository Audit, Product Research & Engineering Roadmap | — | R01/R04 | Audit, research, 30-phase plan, risks and evidence ledger | All 33 baseline paths accounted for; sources and gaps recorded; docs PR required checks green |
| AAP-02 | Competitive Analysis | 01 | R02 | Version-pinned comparison and reproducible scenario | Run reference tools; capture versions, licenses, outputs, limitations and comparison |
| AAP-03 | Product Specification | 02 | R03/R04 | User discovery and normative contracts | Three real candidate-user sessions, traceable requirements, schema and verdict/exit semantics |
| AAP-04 | Architecture & Threat Modeling | 03 | R05 | ADRs, trust boundaries and threat/control map | Review spoofing, replay, missing evidence, privacy, failure handling and dependency choices |
| AAP-05 | Engineering Foundation | 04 | R07/R08 | Package boundaries and bounded input handling | Clean install plan, strict input limits, package-aware dependency guard; no behavior regression |
| AAP-06 | Policy Evaluation Engine | 05 | R07 | Versioned schema and deterministic deny-by-default evaluation | Wrong types, unknown tools/fields, duplicates, incomplete evidence and policy conflicts tested |
| AAP-07 | Identity & Authorization | 06 | R07 | Actor, delegation and action scopes | Verified provenance; spoofed, expired or mismatched identities/scopes denied |
| AAP-08 | Human Approval Engine | 07 | R07 | Request-bound approval lifecycle | Expiry, revocation, wrong target/args, concurrent reuse and restart; no unauthorized effects |
| AAP-09 | MCP Security Gateway | 08 | R07 | Local controlled gateway and synthetic no-op tools | Pin protocol; enforce authorization independently of model; fail closed on errors |
| AAP-10 | Agent Adapters | 09 | R10 | One reproducible reference adapter | No paid keys; synthetic contract and isolation tests; optional real integrations separately reviewed |
| AAP-11 | Evidence & Audit Engine | 09,10 | R07 | Correlated redacted lifecycle and persistence | Sequence, completeness, crash recovery, no raw secrets in reports |
| AAP-12 | Cryptographic Integrity | 11 | R11 | Canonical manifests and verified signatures/checkpoints | Tampering, truncation, key trust, wrong signer and rotation tests; vetted algorithms |
| AAP-13 | Offline Replay Engine | 12 | R07/R08 | Replay recorded decisions without effects | Same policy/version reproducibility; mismatches and incomplete inputs flagged |
| AAP-14 | Risk Assessment Engine | 13 | R11 | Explainable risk categories | Versioned rules, no invented scores, calibrated severity examples |
| AAP-15 | Security Simulation | 14 | R11 | Synthetic negative and fault scenarios | Unauthorized actions stay blocked; no real credentials, networks or destructive tools |
| AAP-16 | CLI & SDK | 13,15 | R08 | Installable CLI and library | Versioned interfaces, output/exit compatibility, clean env tests and upgrade guidance |
| AAP-17 | REST API | 16 | R08/R09 | Optional local API if justified | Loopback default, auth/limits, contract tests; ADR with rationale if deferred |
| AAP-18 | Web Dashboard | 17 | R09 | Optional evidence triage workspace | Pilot proves utility; accessible local UI, no secrets or unsafe actions; otherwise approved deferment |
| AAP-19 | Advanced Reporting | 16,18 | R08/R14 | Machine/human-readable reports | Stable schemas, safe rendering, redaction and explicit limitations |
| AAP-20 | Observability | 19 | R12 | Local metrics and diagnostics | No mandatory telemetry; sensitive values excluded; measured error and latency visibility |
| AAP-21 | Performance Engineering | 20 | R12 | Representative benchmark corpus | Publish actual p50/p95, throughput, memory, environment and regression budgets |
| AAP-22 | Security Hardening | 21 | R11 | Boundary, concurrency and fault hardening | Adversarial tests, verified findings disposition; no exploitable critical/high unresolved |
| AAP-23 | Supply Chain Security | 22 | R11/R15 | Dependency and release controls | Lockfile scanning, action compatibility, tag policy, prerelease support, signed SBOM/provenance verification |
| AAP-24 | Integrated Regression | 23 | R07/R11 | Clean-checkout end-to-end acceptance | All mandatory scenarios, failure/recovery, deterministic replay, green required checks |
| AAP-25 | Developer Experience | 24 | R14 | Versioned docs and reproducible examples | Fresh reader can install, run and interpret output; contribution and threat docs current |
| AAP-26 | Deployment & Portability | 25 | R14/R16 | Supported platform and packaging matrix | Clean install on declared platforms, offline core, reproducible artifacts; optional Docker reviewed |
| AAP-27 | Independent Acceptance | 26 | R13 | External user acceptance records | Independent testers reproduce demo and findings; real feedback/defects recorded, no simulated approval |
| AAP-28 | Public Beta | 27 | R15 | Verified v0.x beta release | Green CI, active rules, signed assets verified, prerelease flags, known limitations |
| AAP-29 | Release Candidate | 28 | R15/R16 | v1.0.0-rc release | Repeat full acceptance on exact candidate; resolve beta blockers; verify install and rollback |
| AAP-30 | Stable Release & Final Acceptance | 29 | R16/R17/R18 | v1.0.0 and maintenance policy | Exact accepted revision, verified signed release assets, independent evidence, published support and triage policy |

## Delivery gates

- G1 (01–04): evidence-based requirements, discovery, reviewed scope and architecture.
- G2 (05–10): bounded, strictly typed, deny-by-default engine and isolated synthetic gateway. No live tool effects.
- G3 (11–16): trustworthy evidence, deterministic offline replay and installable CLI.
- G4 (17–21): optional interfaces with documented decisions, reports and measured performance.
- G5 (22–26): security, dependency and full regression acceptance, reproducible installation.
- G6 (27–30): independent acceptance, signed and verified beta/RC/stable artifacts, compatibility and support.

For every phase: branch from current main; identify mapped requirements, dependency reviews and threat impact; implement actual behavior; run unit/CLI/integration/regression checks as applicable plus dependency guard and git diff --check; update documentation, changelog and phase ledger; link exact commit and hosted checks; land by PR under active rules. If checks fail, investigate; never disable required checks or force push main. A planned feature or green unrelated commit is not acceptance. Re-evaluate risks before advancing. Security fixes and release blockers may be expedited with documented rationale.

## Requirements traceability

| Requirement | Phases | Evidence |
|---|---|---|
| Local self-hosted core, Apache-2.0, no mandatory paid services | 05,10,16,26 | Clean offline installation and license inventory |
| Strict contract and default deny | 05,06,09 | Schema and negative fixtures |
| Authenticated principal and bound approval | 07,08,09 | Identity, expiry, mutation and concurrency tests |
| Evidence integrity and privacy | 11,12,13,19 | Redacted export, signatures, completeness checks |
| Synthetic safety and isolation | 09,10,15,22 | No-op adapters, zero unintended side effects |
| Stable CLI and optional interfaces | 16–19,25,26 | Contract and portability tests |
| Measured reliability and performance | 20,21,24 | Raw benchmark corpus and regression logs |
| Secure release and independent evidence | 23,27–30 | Verified attestations, user records, release URLs |

R17/R18 continue after V1: triage feedback, schedule dependency reviews and publish supported versions/security response policy. No stable release if independent evidence is unavailable.

## Historical phase: AAP-02

Continue the version-pinned native trials in the [comparison](competitive-analysis.md) and [reference runbook](reference-runbook.md); the local 16-case baseline is recorded. Produce runnable synthetic fixtures, commands, observed outputs, comparison table, licensing notes and scope recommendation. No product dependencies are authorized merely by inclusion in the candidate list.

## AAP-03: draft specification

Review the [draft PRD](product-requirements.md), [domain lifecycle](domain-lifecycle.md), [versioned contract](contract-v1.md), and [user discovery protocol](user-discovery.md). No specification freeze until three real sessions and remaining AAP-02 scope disposition. AAP-04 proposed design is available for review.

## AAP-04: proposed architecture

Review [architecture](architecture-v2.md), [threat register](architecture-threat-model.md), [ADRs](architecture-decisions.md) and [acceptance gates](architecture-acceptance.md). AAP-05 foundation depends on reviewed architecture and unresolved discovery/comparative scope disposition; no runtime controls are accepted by design tests.

## AAP-05: experimental foundation

See [experimental runtime foundation](runtime-foundation.md). Package and bounded inspection are implemented without live authorization or release. Review remains open; AAP-06 full schema and policy evaluator are not implemented.

## AAP-06: experimental policy assessment

See [policy engine](policy-engine.md) for the fixed-profile contract validator and deterministic claim assessment. AAP-07 identity and trust proof verification remains unavailable.

## AAP-07: experimental identity verification

See [identity engine](identity-engine.md) for the local trust configuration, restricted cryptographic profile and identity verification. AAP-08 approval and AAP-09 dispatch are not implemented; independent review remains open.

## Current phase: AAP-08

See [approval engine](approval-engine.md) for signed grant verification and atomic local consumption. AAP-09 must not treat consumption as dispatch permission; issuance, external rollback reconciliation and independent review remain open.

## AAP-09: synthetic gateway

See [synthetic MCP gateway](mcp-gateway.md). AAP-08 merged; AAP-09 merged; independent review and full interoperability remain open. AAP-10 adapter integration remains planned.

## AAP-10: synthetic adapters

See [agent adapters](agent-adapters.md). AAP-11 evidence journal and independent observation remain planned.

## Current phase: AAP-11

See [local evidence journal](evidence-journal.md); independent signed checkpoints and external scope remain AAP-12/13 gates.

## AAP-12A integration

See [cryptographic evidence](cryptographic-evidence.md). External authority, independent observer and backup restore gate remain open.

## AAP-13 offline replay

See [offline replay](offline-replay.md). AAP-14 advisory risk assessment is submitted; unresolved acceptance is not implicitly closed.

## AAP-14 advisory risk assessment

See [risk model](risk-engine.md). Fixed risk rules are experimental; independent acceptance and calibration remain open. AAP-15 synthetic adversarial simulation is submitted.

## AAP-15 synthetic security regression

See [simulation runner](security-simulation.md). AAP-14 merged as 173619d; AAP-15 CI pending, independent review remains open.

## AAP-16 public SDK and packaging

AAP-15 merged cfb5985. See [public SDK](public-sdk.md); proposed API v1, clean installation acceptance and independent review remain gated. AAP-17 optional interface requires separate review.

## AAP-17 opt-in local verification service

AAP-16 merged 0766143. See [local API](local-api.md). HTTP interface is read-only, IPv4 loopback and operator-preconfigured only. Independent API review remains open.

## AAP-18 local evidence workspace

AAP-17 merged 993e5be. See [dashboard](dashboard.md); opt-in only, no tool execution or policy mutation.

## AAP-19 unified audit reporting

AAP-18 merged 3988dff. See [audit reporting](audit-reporting.md); advisory only, independent review remains open.

## AAP-20 local observability

AAP-19 merged b794bd5. See [observability](observability.md). No external telemetry transmission; independent production review remains open.

## AAP-21 performance engineering

AAP-20 merged 872241b after 239 tests. See [performance](performance.md). Preserve all security checks and fail-closed boundaries. Independent representative-host and long-duration acceptance remain open.

## AAP-22 defense in depth

See [security hardening](security-hardening.md). Independent review, durable anchor service, full OS sandbox and real integration remain open.

## AAP-26 deployment and portability

See [deployment and portability](deployment-portability.md). AAP-25 merged 043c649. Candidate platform matrix and packaging checks are submitted; full non-Linux runtime and independent acceptance remain open.

## AAP-27 independent acceptance preparation

See [internal assessment and independent acceptance](independent-acceptance.md). Independent review and real user evidence are mandatory external gates; internal CI cannot close them. Public beta remains gated.

## AAP-27A — independent closure and beta readiness

See [beta readiness](beta-readiness27a.md). No AAP-28 release until authentic external review and exact-candidate evidence pass.

## AAP-28 public beta engineering

See [public beta release engineering](public-beta28.md). Candidate draft preflight submitted; no beta publication before authentic exact-main acceptance.

## AAP-28A final beta acceptance

See [final beta acceptance](final-beta28a.md). Draft readback and coverage gap controls submitted; no release before the external gates.

## AAP-29 release candidate engineering

See [release candidate engineering](release-candidate29.md). Real beta acceptance remains mandatory.

## AAP-30 stable release engineering

See [stable release](stable-release30.md). All external acceptance requirements remain mandatory; implementation of a gate is not its acceptance.
