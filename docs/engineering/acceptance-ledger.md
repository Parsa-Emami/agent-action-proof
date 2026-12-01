# Engineering acceptance ledger

Use this file as the durable phase status index. Evidence means observed execution, not intent.

| Phase | State | Evidence | Remaining |
|---|---|---|---|
| AAP-01 | Accepted | [PR #9](https://github.com/Parsa-Emami/agent-action-proof/pull/9), head 9d179715, [merged 2a3686c](https://github.com/Parsa-Emami/agent-action-proof/commit/2a3686c578029f8bb04f18e64100fa62134dcb10); [CI](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46617140395) and [CodeQL](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46617140387) passed | None for documentation phase |
| AAP-02 | Partial; native OPA and Promptfoo evaluation observed | [Comparison](competitive-analysis.md), [runbook](reference-runbook.md), [observed baseline](../../research/aap02/baseline-observed.json): 16 actual CLI trials, 7 matches, 9 gaps | PR #10 merged as 3141535 after CI/CodeQL success; ContextForge native scenarios, dependency gates and transitive review pending |
| AAP-02A | Native trial implementation submitted; acceptance pending | [Native execution plan and exact source review](native-reference-acceptance.md) | Native workflow results, remaining gateway scenarios, transitive review, final matrix and merge |
| AAP-02B | Blocker recovery submitted; rerun pending | [Recovery and observed evidence](reference-blocker-recovery.md); OPA 12/12, Promptfoo control 16/16 and target 7/16 | Verify dependency gate, ContextForge readiness and native scenarios, full transitive review and final acceptance |
| AAP-03–30 | Planned | None | See phase-specific acceptance in engineering roadmap |

For each later phase record date, baseline SHA, PR URL, accepted commit SHA, affected paths, requirements/finding IDs, exact verification commands and environment, pass/fail/skipped results, hosted run links, outstanding issues and risk acceptance rationale. Independent acceptance must identify consented external testing evidence without exposing personal information. Keep a phase pending while mandatory evidence is missing. Do not count historical CI as validation of new changes.

## AAP-01 scope decision

Documentation-only audit and research phase. No runtime, schema, workflow, settings, credentials, dependency, tag or release changes. Existing behavior and R01–R18 obligations preserved. Source inspection and official documentation research completed; fresh local execution, competitor runs, interviews, vulnerability certification and release artifact verification were not performed. These are explicitly tracked in later phases.
