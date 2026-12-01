# AAP-01 — Repository audit

Date: 2026-12-01. Scope: source and repository configuration at [374aaca](https://github.com/Parsa-Emami/agent-action-proof/commit/374aaca0760b533b0b77f81909025f07cddf1885); read-only GitHub API inspection. This is an engineering baseline, not a penetration-test report or certification.

## Evidence inventory

The recursive tree was not truncated: 33 tracked files. Reviewed groups below account for all 33 files. Existing source and workflows remain unchanged in this phase.

| Group | Files | Assessment |
|---|---|---|
| Runtime (2) | check.py, engine.py | Local JSON CLI; detects observed execution outside a tool allowlist |
| Tests (1) | tests/test_engine.py | Two evaluator tests and three CLI tests; insufficient adversarial coverage |
| Fixtures (2) | examples/pass.json, examples/finding.json | Synthetic success and unapproved execution |
| Tooling (3) | scripts/benchmark.py, scripts/check_dependencies.py, scripts/release.py | Single-fixture timing; import/pin guard; source archive, SBOM, checksums |
| Workflows (4) | .github/workflows/ci.yml, codeql.yml, release.yml, scorecard.yml | Pinned actions; release job not exercised |
| Repository configuration (5) | .github/ISSUE_TEMPLATE/bug.md, feature.md, .github/dependabot.yml, pull_request_template.md, rulesets/main.json | Contribution intake and branch policy |
| Public governance (9) | .gitignore, CHANGELOG.md, CODE_OF_CONDUCT.md, CONTRIBUTING.md, LICENSE, NOTICE, README.md, ROADMAP.md, RULES.md | Apache-2.0, pre-stable scope, synthetic data boundary |
| Security (1) | SECURITY.md | Private reporting instructions; main-only support |
| Docs (6) | docs/.nojekyll, adr/0001-local-evidence.md, architecture.md, cli.md, index.html, threat-model.md | Offline PoC documentation; no product contracts yet |

## Hosted evidence at baseline

- [CI](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46245858739), [CodeQL](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46245858711), [Scorecard](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46314001228), [Pages deployment](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46245858140): completed successfully on the audited SHA. This establishes historical hosted outcomes, not a fresh local execution or absence of security findings.
- [Protect main](https://github.com/Parsa-Emami/agent-action-proof/rules/28073890): active, deletion/non-fast-forward blocked, linear history, PR required, squash/rebase, strict required Local tests and Dependency and secret checks; zero required approvals, thread resolution required. Live rules additionally require extra approval for unattributed changes; reconcile exported rule in AAP-23.
- Five open dependency PRs: #4 (CodeQL analyze), #5 (attest), #6 (checkout), #7 (CodeQL init), #8 (upload-sarif). No open non-PR issues and no releases at review time. [CodeQL #4](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46245916564) and [#7](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46245929734) failed; root cause not established here. Do not merge independent action upgrades blindly.
- No runtime package manifest; dependency guard rejects new manifests and imports outside stdlib/root modules until a scanner is introduced. It is not a complete advisory scanner. Scorecard success is not a verified score or security certification. No release artifact, external acceptance, or benchmark measurement verified in this review.

## Findings and closure register

Priority P0 blocks the applicable release gate; P1 must be resolved or explicitly risk-accepted before stable. Observations describe missing product controls, not proven compromise.

| ID | Priority | Evidence / consequence | Closure phase and acceptance |
|---|---|---|---|
| AUD-01 | P0 | check.py accepts unversioned JSON; no strict schema | AAP-05/06: reject unknown versions, wrong shapes, duplicate keys, non-finite numbers and unknown fields |
| AUD-02 | P0 | engine.py validates only two decision booleans; rule principals may be strings and membership becomes substring matching; empty mapping for decisions can silently pass | AAP-06: typed lists, strict boolean rules, bounded collections; malformed evidence never yields clean pass |
| AUD-03 | P0 | principal is self-asserted | AAP-07: independently verified actor/delegation context and scope; forged identity denied |
| AUD-04 | P0 | approved is a boolean, no approver proof | AAP-08: authenticated approver, expiry, revocation and verification |
| AUD-05 | P0 | no action arguments, target, tool version or digest binding | AAP-08/09: approval matches canonical request and effect; mutation denied |
| AUD-06 | P0 | no replay prevention or atomic consumption | AAP-08/11: concurrent reuse and restart tests prove single-use semantics |
| AUD-07 | P0 | report only contains decision index and code; evidence origin and completeness unknown | AAP-11/12: verified event lifecycle, sequence/gap handling, redaction, trusted signed checkpoints |
| AUD-08 | P1 | evaluator is retrospective; no enforcement or controlled adapter | AAP-09/10: deny-by-default no-op gateway; zero unauthorized adapter invocations |
| AUD-09 | P1 | five tests, no strict schema or lifecycle/approval/concurrency cases | AAP-06–24: boundary, property, integration, restart, fault and end-to-end suites |
| AUD-10 | P1 | benchmark.py times one tiny fixture, median only | AAP-21: corpus, p50/p95, throughput, memory, hardware and raw results |
| AUD-11 | P1 | CodeQL dependency PR failures | AAP-23: inspect logs; align init/analyze/upload pins; test each compatible upgrade; retain checks |
| AUD-12 | P1 | release.py accepts stable-only regex; workflow lacks prerelease mode | AAP-23/28/29: valid beta/rc tags, prerelease flags, artifact verification |
| AUD-13 | P0 | stat then read is not a bounded atomic read; special files and changing files not addressed | AAP-05/22: regular-file boundary, bounded read, strict decode, explicit limits and timeout |
| AUD-14 | P0 | missing and empty evidence are not distinguished from complete clean evidence | AAP-06/11: explicit incomplete/invalid status, coverage expectations; no false assurance |
| AUD-15 | P1 | no package, API, supported version matrix or signed release demonstration | AAP-16/23/26/28: clean installation, compatibility and reproducibility |
| AUD-16 | P1 | release job accepts any ancestor of main; no product phase gate | AAP-23/28: exact accepted revision, protected tags or equivalent trusted publication controls |
| AUD-17 | P1 | no recorded independent testing, user interviews or representative benchmark | AAP-03/21/27: real evidence; never synthesize participant outcomes |
| AUD-18 | P1 | static docs and threat model describe only PoC; gitignore does not cover future local evidence stores | AAP-04/11/25: versioned docs, data retention, external data directories and sanitized exports |
| AUD-19 | P1 | dependency guard only recognizes root first-party modules and a limited manifest list | AAP-05/23: package-aware inventory and real lockfile advisory scanning before dependencies land |

## Reproduction and limitations

From a clean checkout of the audited revision, run:

    python3 -m unittest discover -s tests -v
    python3 check.py examples/pass.json
    python3 check.py examples/finding.json
    python3 scripts/check_dependencies.py
    python3 scripts/benchmark.py

Expected legacy CLI exit codes: 0, 1 and 2 for clean, finding and invalid input respectively. These commands are reproducibility instructions; the audit inspected source and hosted CI metadata, not a newly executed local checkout. Use only synthetic data. Re-test all findings during their assigned phase. Record actual run URLs, environment, commit and results in the phase evidence ledger; never equate a planned test to a passing test.
