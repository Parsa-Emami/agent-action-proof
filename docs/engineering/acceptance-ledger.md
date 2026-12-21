# Engineering acceptance ledger

Use this file as the durable phase status index. Evidence means observed execution, not intent.

| Phase | State | Evidence | Remaining |
|---|---|---|---|
| AAP-01 | Accepted | [PR #9](https://github.com/Parsa-Emami/agent-action-proof/pull/9), head 9d179715, [merged 2a3686c](https://github.com/Parsa-Emami/agent-action-proof/commit/2a3686c578029f8bb04f18e64100fa62134dcb10); [CI](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46617140395) and [CodeQL](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46617140387) passed | None for documentation phase |
| AAP-02 | Partial; native smoke/evaluation verified | [Comparison](competitive-analysis.md), [runbook](reference-runbook.md), [observed baseline](../../research/aap02/baseline-observed.json): 16 actual CLI trials, 7 matches, 9 gaps | PR #10 merged as 3141535 after CI/CodeQL success; Native trials passed via PR #11; full ContextForge scenario and transitive review remain open |
| AAP-02A | Native trials merged; full comparative acceptance pending | [Native execution plan and exact source review](native-reference-acceptance.md) | Remaining gateway scenarios and transitive review |
| AAP-02B | Recovery verified and merged; comparative scope open | [PR #11](https://github.com/Parsa-Emami/agent-action-proof/pull/11) merged 71a4843; [native run](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46626011743), [structured evidence](../../research/aap02/native-observed-46626011743.json): all three jobs green | Remaining non-admin/approval/replay/completeness scenarios and full transitive review |
| AAP-03 | Draft specification merged; freeze blocked | [PRD](product-requirements.md), [domain](domain-lifecycle.md), [contract](contract-v1.md), [discovery](user-discovery.md), 26 requirements/criteria | [PR #12](https://github.com/Parsa-Emami/agent-action-proof/pull/12) merged e1340e8 after all checks green; three real sessions, requirements review, remaining AAP-02 disposition and maintainer freeze approval |
| AAP-04 | Proposed architecture merged; review blocked | [Architecture](architecture-v2.md), [threats](architecture-threat-model.md), [ADRs](architecture-decisions.md), [gates](architecture-acceptance.md) | [PR #13](https://github.com/Parsa-Emami/agent-action-proof/pull/13) merged e70c794 after green CI/CodeQL; discovery and AAP-02 disposition, architecture review and freeze approval |
| AAP-05 | Experimental foundation merged; review open | [Runtime foundation](runtime-foundation.md), package, parser/reader, import guard and regression tests | [PR #14](https://github.com/Parsa-Emami/agent-action-proof/pull/14) merged 54bd780 after 42 tests and all checks green; architecture/discovery gate, complete schema, hard OS resource isolation and portability remain open |
| AAP-06 | Experimental policy assessment merged; review open | [Policy engine](policy-engine.md), strict fixed-profile contracts, tests and 16-case replay | [PR #15](https://github.com/Parsa-Emami/agent-action-proof/pull/15) merged 815b3fd after 56 tests and all checks green; independent review and remaining security gates open |
| AAP-07 | Experimental identity implementation merged; review open | [Identity engine](identity-engine.md), real signature tests and policy integration | [PR #16](https://github.com/Parsa-Emami/agent-action-proof/pull/16) merged 23b1fdb after 72 tests and green checks; independent review, provider security/portability, revocation rollback and JWT/OAuth adapter disposition; approval/effects remain unavailable |
| AAP-08 | Experimental approval and local consumption merged; review open | [Approval engine](approval-engine.md), signed proof, SQLite transaction and concurrency/fault tests | [PR #17](https://github.com/Parsa-Emami/agent-action-proof/pull/17) merged 6dc1e9c after 90 tests and green checks; independent review, real human issuance and external restore reconciliation, gateway and evidence journal remain open |
| AAP-09 | Synthetic MCP gateway merged; review open | [Gateway](mcp-gateway.md), pinned profile, atomic claim, inert adapter and tests | [PR #18](https://github.com/Parsa-Emami/agent-action-proof/pull/18) merged 6d47eab after 108 tests and green checks; full MCP interoperability, async cancellation, external restore reconciliation and signed receipts remain open |
| AAP-10 | Synthetic adapters merged; review open | [Agent adapters](agent-adapters.md), five fixed profiles, owned MCP child and cross-profile tests | PR #19 merged 3a7a7e8 after 122 tests and three platform contract jobs; actual SDK/platform interoperability, async cancellation, independent review and signed receipts remain open |
| AAP-11 | Local journal merged; review open | [Evidence journal](evidence-journal.md), transactional claim and receipt, local consistency tests | PR #20 merged 2ffbc2b; independent signatures, external scope and restore reconciliation, full audit coverage |
| AAP-12/12A | Signed evidence candidate merged; review open | [Cryptographic evidence](cryptographic-evidence.md), actual SQLite restore test | PR #21 merged 10c1e6e; independent observer, full JCS acceptance, live restore fencing and external authority remain open |
| AAP-13 | Offline replay merged; review open | [Replay](offline-replay.md), 164 tests and all CI checks green | Historical archive authority, independent scope service, complete original corpus replay, independent review |
| AAP-14 | Advisory risk candidate merged; review open | [Risk model](risk-engine.md), deterministic golden and integration tests | PR #22 merged 173619d after 180 tests and green checks; calibration and independent review; no live policy changes |
| AAP-15 | Synthetic regression merged; review open | [Simulation](security-simulation.md), scenario registry and mutation oracles | PR #23 merged cfb5985, 189 tests and 26 scenarios green; independent review and live rollback coverage remain open |
| AAP-16 | Public SDK and packaging merged; review open | [SDK](public-sdk.md), contract and clean installation checks | PR #24 merged 0766143 after 196 tests and package acceptance; independent packaging review and stable API acceptance remain open |
| AAP-17 | Local API merged; review open | [Local API](local-api.md), scoped jobs and loopback security tests | PR #25 merged 993e5be after 211 tests and package acceptance; independent API review and conformance remain open |
| AAP-18 | Local dashboard merged; review open | [Workspace](dashboard.md), scoped jobs and signed trace projection | PR #26 merged 3988dff after 219 tests, browser and package acceptance; independent review remains open |
| AAP-19 | Audit reporting merged; review open | [Audit reporting](audit-reporting.md) | PR #27 merged b794bd5 after 229 tests; independent report/schema review remains open |
| AAP-20 | Local observability merged; review open | [Observability](observability.md) | Hosted acceptance and independent review remain open |
| AAP-21 | Performance candidate submitted | [Performance](performance.md) | Same-runner benchmark and independent scalability acceptance remain open |
| AAP-22–30 | Planned | None | See phase-specific acceptance in engineering roadmap |

For each later phase record date, baseline SHA, PR URL, accepted commit SHA, affected paths, requirements/finding IDs, exact verification commands and environment, pass/fail/skipped results, hosted run links, outstanding issues and risk acceptance rationale. Independent acceptance must identify consented external testing evidence without exposing personal information. Keep a phase pending while mandatory evidence is missing. Do not count historical CI as validation of new changes.

## AAP-01 scope decision

Documentation-only audit and research phase. No runtime, schema, workflow, settings, credentials, dependency, tag or release changes. Existing behavior and R01–R18 obligations preserved. Source inspection and official documentation research completed; fresh local execution, competitor runs, interviews, vulnerability certification and release artifact verification were not performed. These are explicitly tracked in later phases.

AAP-11 PR #20 merged as 2ffbc2b after all checks passed. AAP-12A integrated candidate; hosted checks, independent observer, external restore and provider acceptance remain open.

AAP-13 candidate: [offline replay](offline-replay.md). Historical archive authority, complete legacy replay, independent review and hosted acceptance remain open; no external effect verification.

AAP-12A/13 PR #21 merged 10c1e6e; all checks passed on final head 24ba05c (164 tests, three platform format jobs). AAP-14 submitted on that baseline; new checks pending.

AAP-21 merged cb455ed after 243 tests and performance/browser gates. AAP-22 hardening candidate submitted; production acceptance remains open.

AAP-22 merged 206dfd0 after 252 tests; AAP-23 supply-chain candidate submitted. Stable release and independent transitive/advisory review remain blocked.

AAP-23 merged 409fe46; SBOM contract recovery merged 632b1d3. AAP-24 records bounded test evidence, not independent acceptance. See system-acceptance.md.

AAP-25 candidate: [developer guides](../guides/index.md), [traceability matrix](../../spec/aap25/dx-matrix.json), runnable synthetic demo and documentation tests. CI, merge and real participant discovery are not asserted by this candidate record.

AAP-25: PR [#34](https://github.com/Parsa-Emami/agent-action-proof/pull/34) merged as 043c649 after [CI](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46832397603) and CodeQL success. Real user discovery remains open.

AAP-26 candidate: [deployment and portability](deployment-portability.md), [matrix](../../spec/aap26/platform-matrix.json), package probes and fail-closed acceptance. Hosted matrix results and merge pending; independent production acceptance remains open.

AAP-26 recovery: version mismatch fixed on the portability branch after [271 passing tests and successful platform jobs](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46834445199); recovery CI and merge must be independently confirmed.

AAP-27 candidate: [assessment protocol](independent-acceptance.md), [open status](../../spec/aap27/assessment-status.json), bounded coverage/soak, SDK ambiguity fix and signed external review validator. No real participant or independent reviewer evidence claimed.

AAP-26 merged as 3d633bd after successful recovery CI. AAP-27A candidate: [beta readiness](beta-readiness27a.md) and [status](../../spec/aap27a/status.json); external review, three actual user sessions and final exact-main evidence remain open.

AAP-27 merged as 6076f52 after CI and CodeQL success. AAP-28 candidate: [public beta release engineering](public-beta28.md), [release policy](../../spec/aap28/release-policy.json). Version promotion, independent acceptance, exact-main evidence and beta publication remain blocked.

AAP-27A merged as 6281e0c after CI and CodeQL passed. AAP-28A candidate: [final beta acceptance](final-beta28a.md); exact-main coverage/soak, authentic external review, dependency disposition and beta release remain open.

AAP-28 merged as 12d8117 after CI and CodeQL success. AAP-29 [candidate engineering](release-candidate29.md) submitted; actual beta feedback, exact-main evidence and RC publication remain open.

AAP-28A merged as d8eb13b after CI and CodeQL passed. AAP-30 [stable release engineering](stable-release30.md) submitted. Actual beta/RC, independent review and stable release remain open.

AAP-29 merged as ba1b3ec; exact main CI and candidate attestations passed. AAP-30A [blocker closure](final-release30a.md) fixes observed guide failure and distribution notice/metadata defects, consolidates dependency candidates and opens voluntary external review #42. Independent evidence remains open.
