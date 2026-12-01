# Engineering acceptance ledger

Use this file as the durable phase status index. Evidence means observed execution, not intent.

| Phase | State | Evidence | Remaining |
|---|---|---|---|
| AAP-01 | Submitted deliverables; acceptance pending | [Repository audit](repository-audit.md), [Product research](product-research.md), [Engineering roadmap](engineering-roadmap.md); audited main 374aaca; historical hosted runs linked in audit | Record the PR head, required checks and merged SHA after verification |
| AAP-02 | Planned | None | Execute comparative workflow and document actual results |
| AAP-03–30 | Planned | None | See phase-specific acceptance in engineering roadmap |

For each later phase record date, baseline SHA, PR URL, accepted commit SHA, affected paths, requirements/finding IDs, exact verification commands and environment, pass/fail/skipped results, hosted run links, outstanding issues and risk acceptance rationale. Independent acceptance must identify consented external testing evidence without exposing personal information. Keep a phase pending while mandatory evidence is missing. Do not count historical CI as validation of new changes.

## AAP-01 scope decision

Documentation-only audit and research phase. No runtime, schema, workflow, settings, credentials, dependency, tag or release changes. Existing behavior and R01–R18 obligations preserved. Source inspection and official documentation research completed; fresh local execution, competitor runs, interviews, vulnerability certification and release artifact verification were not performed. These are explicitly tracked in later phases.
