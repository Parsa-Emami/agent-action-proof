# AgentActionProof

Audit recorded AI agent tool decisions against a declared allowlist and approval policy.

**Status** Local proof of concept. See the [roadmap](ROADMAP.md) for product acceptance criteria and release status.

## Overview

AI platform teams need to verify that observed tool decisions respect least privilege and human approval. AgentActionProof provides bounded local policy, identity, approval, evidence and replay assessments with an experimental synthetic gateway. It is not a production authorization service.

**Developer documentation:** [Start here](docs/guides/index.md) · [Installation and quickstart](docs/guides/quickstart.md) · [Interfaces](docs/guides/interfaces.md) · [Integration tutorials](docs/guides/integrations.md) · [Security and operations](docs/guides/operations.md).

## Quickstart

Requires Python 3.11 or later. Use a system Python installation. The core uses only its standard library and reads local files.


```sh
git clone https://github.com/Parsa-Emami/agent-action-proof.git
cd agent-action-proof
python3 check.py examples/pass.json
python3 check.py examples/finding.json
python3 -m unittest discover -s tests -v
```

The second command deliberately exits with status 1 and reports `execution_outside_policy`.

- [CLI contract and examples](docs/cli.md)
- [Architecture](docs/architecture.md) and [threat model](docs/threat-model.md)
- [Project rules](RULES.md), [roadmap](ROADMAP.md), and [contributing](CONTRIBUTING.md)
- [Security reporting](SECURITY.md) and [license](LICENSE)
- [Published documentation](https://parsa-emami.github.io/agent-action-proof/)

## Engineering execution

The product remains a local proof of concept. See the [repository audit](docs/engineering/repository-audit.md), [product research](docs/engineering/product-research.md), [30-phase engineering roadmap](docs/engineering/engineering-roadmap.md) and [acceptance ledger](docs/engineering/acceptance-ledger.md). Planned features are not shipped capabilities.

AAP-02 research: [competitive analysis](docs/engineering/competitive-analysis.md), [reproduction runbook](docs/engineering/reference-runbook.md), and `python3 scripts/compare_baseline.py` for the synthetic legacy baseline. Native OPA, Promptfoo and ContextForge smoke trials passed; full comparative scope remains open.

[AAP-02A native trials](docs/engineering/native-reference-acceptance.md) are optional research experiments; see the acceptance ledger for status.

AAP-03: [draft product requirements](docs/engineering/product-requirements.md), [domain lifecycle](docs/engineering/domain-lifecycle.md), [versioned contracts](docs/engineering/contract-v1.md), and [user discovery](docs/engineering/user-discovery.md). These are draft specifications, not implemented capabilities.

AAP-04: [proposed architecture](docs/engineering/architecture-v2.md), [threat model](docs/engineering/architecture-threat-model.md), [ADRs](docs/engineering/architecture-decisions.md) and [acceptance gates](docs/engineering/architecture-acceptance.md). Design only; review and implementation pending.

AAP-05: [experimental runtime foundation](docs/engineering/runtime-foundation.md). Run `python3 -m aap inspect --input spec/aap03/examples/evidence-incomplete.json` on Linux; exit 3 means parsed but unverified, not a security verdict. Legacy CLI remains unchanged.

AAP-06: [strict contracts and policy assessment](docs/engineering/policy-engine.md). Experimental claim evaluation only; no dispatch authorization.

AAP-07: [experimental identity verification](docs/engineering/identity-engine.md), with a separate local trust file and Ed25519 proof chain. Identity verification requires a maintained system OpenSSL; no dispatch authorization.

AAP-08: [experimental human approval and single-use consumption](docs/engineering/approval-engine.md). Local explicit SQLite store, separate approval trust, no dispatch.

AAP-09: [experimental synthetic MCP gateway](docs/engineering/mcp-gateway.md). Pinned 2025-11-25 stdio subset; independently signed prebound requests, atomic claims and inert tools only. No external effects.

AAP-10: [synthetic agent adapters](docs/engineering/agent-adapters.md). Local and owned MCP stdio integration, offline OpenAI/Anthropic/LangChain input profiles, shared gateway and no external effects.

AAP-11: [local execution evidence journal](docs/engineering/evidence-journal.md), transactional claim and receipt evidence, unsigned local checkpoint and conservative completeness assessment.

AAP-12A: [integrated signed evidence candidate](docs/engineering/cryptographic-evidence.md). External anchor required; no independent effect proof.

AAP-13: [offline historical replay](docs/engineering/offline-replay.md). Independent scope and archived proofs required; no dispatch or clean security verdict.

AAP-14: [explainable offline risk assessment](docs/engineering/risk-engine.md), deterministic advisory scoring derived from fresh anchored replay; no dispatch authorization.

AAP-15: [synthetic security regression](docs/engineering/security-simulation.md). Run python3 -m aap simulate --list in a trusted source checkout.

AAP-16: [public Python SDK and package](docs/engineering/public-sdk.md), versioned advisory reports and offline package acceptance. Source checkout simulation remains development-only.

AAP-17: [opt-in local verification API](docs/engineering/local-api.md), operator-configured jobs, scoped bearer credentials and no dispatch. Do not expose to the Internet.

AAP-18: [local evidence workspace](docs/engineering/dashboard.md). Opt in with `aap serve-api --config /absolute/private/api.json --dashboard`; open `http://127.0.0.1:8765/dashboard` locally.

AAP-19: [unified audit reporting](docs/engineering/audit-reporting.md). Use `aap report risk ... --format audit-json` or `markdown`, `html`, `sarif`, `manifest`. Reports are advisory and not signed attestations.

AAP-20: [local observability](docs/engineering/observability.md). Opt in with `aap --telemetry-format json report inspect --input evidence.json` (stderr only), or `aap serve-api --config /absolute/private/api.json --telemetry`. No external exporter.

AAP-21: [performance engineering](docs/engineering/performance.md). CI compares a fixed AAP-20 baseline with the candidate on the same runner; synthetic 10,000-event SQLite and signed in-memory evidence workload. No security limit or cryptographic check is relaxed.

AAP-22: [security hardening](docs/engineering/security-hardening.md). API configuration requires owner-only files in a private directory. Linux verification workers enforce kernel resource limits. Optional `--journal-anchor` checks a previously independently verified nonempty journal prefix before synthetic dispatch; it is not a complete rollback-resistant system.

AAP-23: [software supply-chain governance](docs/engineering/supply-chain.md). CI verifies wheel/sdist, scoped CycloneDX and SPDX SBOMs, source-bound integrity manifests and exact action allowlist. Only main candidates can request development build attestations. No stable release is authorized by this development version.

AAP-24: [system acceptance](docs/engineering/system-acceptance.md). CI records actual per-test outcomes, maps all 26 original criteria, retains synthetic and performance evidence, and explicitly separates bounded regression from independent production acceptance.

AAP-25: [developer documentation](docs/guides/index.md), runnable synthetic profile demo, documentation regression tests and a consent-based user acceptance protocol. Real participant evidence and independent production acceptance remain open.

AAP-26: [deployment and portability](docs/engineering/deployment-portability.md). Cross-platform package and format checks do not imply full non-Linux runtime support; production certification remains open.

AAP-27: [internal assessment and independent acceptance](docs/engineering/independent-acceptance.md). Bounded coverage, deterministic mutation tests and repeated inspection checks; independent reviewer trust and real user evidence remain open.

AAP-27A: [extended assessment and beta readiness](docs/engineering/beta-readiness27a.md). External authority and real user evidence are required; no beta release authorized.

AAP-28: [public beta release engineering](docs/engineering/public-beta28.md). Draft prerelease preparation is gated; current version remains development-only.

AAP-28A: [final beta acceptance](docs/engineering/final-beta28a.md). Source coverage gap evidence and verified remote draft readback; real external acceptance remains required.

AAP-29: [release candidate engineering](docs/engineering/release-candidate29.md). Contract freeze and synthetic package transition; actual beta feedback and independent RC acceptance remain open.

AAP-30: [stable release engineering](docs/engineering/stable-release30.md) and [maintainer release checklist](docs/guides/release-checklist.md). Public source is available; stable publication and production certification remain gated.

Final release remediation: [AAP-30A](docs/engineering/final-release30a.md). [Independent reviewer and volunteer testing invitation](https://github.com/Parsa-Emami/agent-action-proof/issues/42). No stable certification claimed.
