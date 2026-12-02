# Contributor and user acceptance guide

Read [CONTRIBUTING](../../CONTRIBUTING.md), [engineering rules](../../RULES.md), [code of conduct](../../CODE_OF_CONDUCT.md) and [security policy](../../SECURITY.md). Use a feature branch, synthetic inputs, no secrets, and an explicit acceptance criterion. Record actual commands and results in the PR. Do not add runtime dependencies without review.

```sh
python3 -m unittest discover -s tests -p test_developer_experience.py -v
```

The documentation regression test executes fixed example commands, checks return codes and output, compares documented references to source contracts and checks local Markdown links. The existing full CI suite must still pass.

## User acceptance protocol

Recruit at least three independent consenting candidates (platform developer, application security engineer, audit reviewer), following the [discovery protocol](../engineering/user-discovery.md). Give each a fresh checkout and the quickstart, without coaching initially. Ask each to install or identify the runtime requirements, distinguish exit 3 from success, compare two adapter inputs, explain the trust/approval boundary, and explain why uncertain dispatch is not retryable. For suitable Linux participants, ask them to run the synthetic lifecycle tutorial.

Record only anonymized participant code, broad role, consent confirmation, date, tasks attempted, independently observed outcomes, measured time if collected, friction, objections, follow-up and requirement decision IDs. Keep private notes and consent outside Git; allow withdrawal. Mark tasks not attempted or inconclusive explicitly; no simulated persona or automated test counts as a participant. Review results with the maintainer and record real evidence in the [discovery ledger](../../spec/aap03/discovery-ledger.json). Three sessions are qualitative evidence, not production certification.

Current status: no new real sessions have been observed in this change. User discovery and independent production acceptance remain open.
