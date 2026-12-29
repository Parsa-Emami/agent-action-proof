# Changelog

## Unreleased

- Align CodeQL init, analysis and SARIF upload at 4.39.7. Pin both artifact downloads to 8.0.2 and update the exact workflow allowlist.

- Bind beta and stable preflight to the exact wheel and source archive from the Linux installation test. Require a complete three-platform evidence report, integer QA counts and explicit JSON booleans on the beta, RC and stable checklists.

- Verify that the candidate wheel and source distribution match the exact artifacts installed by the Linux portability job. Reject incomplete reports and unexpected files before the acceptance step.

- Correct distribution NOTICE and exact metadata verification; consolidate pinned CI actions for final review and record remaining external acceptance blockers.

- Add AAP-30 stable package format, read-only signed stable preflight, published prerelease artifact verification, promotion-aware regression checks and maintenance checklist. No stable publication.

- Prepare AAP-29 RC format, source-pinned public contracts, offline package transition and signed feedback gate; no RC publication.

- Add AAP-28A coverage gap inventory and minimum floors, remote draft readback, and fail-closed negative tests. No beta publication.

- Prepare AAP-28 exact-main beta preflight, candidate packaging support, attested asset verification and opt-in draft prerelease workflow. No beta promotion or publication.

- Add AAP-27A source branch coverage workflow, two-hour synthetic soak, operator-pinned dual-signature reviewer enrollment and candidate evidence gate; real independent acceptance remains open.

- Add AAP-27 bounded coverage and soak evidence, deterministic parser/adapter properties, duplicate-key rejection in SDK Result and an exact-candidate external review signature validator. Independent acceptance remains blocked.

- Add AAP-26 deployment and portability matrix, fresh offline wheel/sdist installation probes, source-bound matrix acceptance, rollback guidance and explicit fail-closed non-Linux runtime boundary. Advance development candidate to 0.1.0.dev26.

- Add AAP-25 developer guides, offline synthetic profile demo, executable documentation regression tests, support guidance and traceable user acceptance protocol; real user discovery and independent acceptance remain open.

- Add an offline proof of concept, synthetic fixtures and tests.
- Add repository policies and a draft-release pipeline.
- Document the AAP-01 repository audit, source-backed product research, phased engineering roadmap and acceptance evidence ledger; no runtime changes.
- Add AAP-02 candidate comparison, 16-case baseline corpus and runner, regression tests, Rego reference policy and tests, Promptfoo evaluation export, and isolated gateway trial protocol. Native tool execution remains pending.
- Add isolated AAP-02A native reference jobs, synthetic MCP fixture, Promptfoo comparison verifier and exact-tag license review; acceptance pending.
- Record observed second native run and add AAP-02B upstream npm override reconstruction, pinned base image digests, stronger disposable gateway configuration, safe readiness diagnostics and regression tests; closure pending native evidence.
- Record successful AAP-02B native recovery and add AAP-03 draft PRD, 26 traceable requirements and acceptance criteria, domain lifecycle, versioned schemas, synthetic examples, discovery protocol and draft integrity tests; freeze remains blocked.
- Add AAP-04 proposed modular architecture, 10 trust boundaries, 30 STRIDE risks, 10 ADRs, identity/approval/gateway, evidence integrity, transaction/recovery design and 13 traceable gates with structural tests; no runtime change.
- Add AAP-05 experimental Python package, bounded Linux descriptor reader, strict JSON parsing and limits, versioned config, immutable claimed models, injected inspection and safe diagnostics, static module guard and regression tests; reserved controls remain unavailable.
- Add AAP-06 fixed-profile evidence/report validation, immutable policy claims, deterministic policy assessment, exact matching, deny precedence, conservative approval merge, version binding checks, golden/property/negative tests and all-16 legacy scenario replay; no dispatch capability.
- Add AAP-07 experimental separate trust configuration, request-bound Ed25519 identity chains, issuer-mediated delegated scopes, local revocation and key validity, policy integration and real signature regression tests; JWT/OAuth and dispatch remain unavailable.
- Add AAP-08 signed request-bound approval, separate human trust, durable atomic consumption, monotonic snapshot refresh, idempotency, concurrent process and fault regression tests; no dispatch.
- Add AAP-09 pinned synthetic MCP stdio profile, fixed tool registry and argument binding, atomic dispatch claim shared with approval ledger, preliminary receipts and gateway tests; no real tools or network listener.
- Add AAP-10 fixed adapter registry, versioned offline provider call profiles, shared one-shot MCP client lifecycle, owned stdio child, normalized preliminary receipts and cross-adapter security regression.
- Add AAP-11 append-only local journal, atomic claim and receipt stages, correlation and chain inspection, legacy gap detection and bounded audit export; independent signatures and external scope remain pending.
- Integrate AAP-12 candidate canonicalization, signed manifest/checkpoint and external anchor verification on actual AAP-11 baseline.
- Add AAP-13 anchored offline replay, independent expected scope and historical archive pins, deterministic lifecycle reconstruction and security regression.
- Add AAP-14 advisory risk assessment, fixed dimension taxonomy, monotonic max aggregation, explicit unknown confidence, verified historical context and deterministic CLI/tests.
- Add AAP-15 fixed synthetic scenario registry, isolated bounded development runner, threat coverage report, adversarial and guard-mutation tests, and automatic CI regression.
- Add AAP-16 typed read-only SDK, versioned report CLI and stdlib-only wheel/sdist build and offline installation acceptance.
- Add AAP-17 experimental loopback verification API, strict job selection, scoped credentials, bounded HTTP and worker execution, OpenAPI draft and security regression.
- Add AAP-18 local browser workspace, scoped job discovery, redacted signed journal projection, risk heatmap and unverified simulation report viewer.
- Add AAP-19 unified audit findings, fixed remediation catalog, deterministic exports, content manifest, report comparison and scoped API/dashboard view.
- Add AAP-20 opt-in bounded process-local telemetry, fixed metrics, ephemeral traces, structured logs, Prometheus text export, operational alerts and separately scoped local dashboard.
- Add AAP-21 bounded performance harness, same-runner pinned baseline, 10,000-event signed journal benchmark, resource gates and scoped optimizations.
- Add AAP-22 private config checks, SQLite protections, pinned journal-prefix checks, typed proof coherence, worker resource limits and privacy hardening.
- Add AAP-23 dependency governance, bounded distribution inspection, CycloneDX/SPDX, source-bound manifests and separated candidate/release attestation gates.
- Add AAP-24 evidence-backed regression acceptance, cross-interface parity and actual journal-to-signed-replay integration.
