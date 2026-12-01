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
| AAP-06 | Experimental policy assessment submitted; acceptance pending | [Policy engine](policy-engine.md), strict fixed-profile contracts, tests and 16-case replay | Hosted checks, merge, independent review; trust, approval, integrity and effect gates remain open |
| AAP-07–30 | Planned | None | See phase-specific acceptance in engineering roadmap |

For each later phase record date, baseline SHA, PR URL, accepted commit SHA, affected paths, requirements/finding IDs, exact verification commands and environment, pass/fail/skipped results, hosted run links, outstanding issues and risk acceptance rationale. Independent acceptance must identify consented external testing evidence without exposing personal information. Keep a phase pending while mandatory evidence is missing. Do not count historical CI as validation of new changes.

## AAP-01 scope decision

Documentation-only audit and research phase. No runtime, schema, workflow, settings, credentials, dependency, tag or release changes. Existing behavior and R01–R18 obligations preserved. Source inspection and official documentation research completed; fresh local execution, competitor runs, interviews, vulnerability certification and release artifact verification were not performed. These are explicitly tracked in later phases.
