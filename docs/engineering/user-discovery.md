# AAP-03 user discovery and specification freeze

Status: NOT STARTED. Zero real participant sessions have been performed or verified. This is a recruitment/interview/task protocol, not fabricated research. The maintainer must obtain participation and consent; do not scrape or send unsolicited bulk outreach. Do not publish names, contact details, employers, private tool traces or raw notes.

## Recruitment and consent

Recruit at least three distinct consenting candidate users, ideally one AI platform engineer, one application security engineer and one security/audit reviewer. Avoid treating the project author or a simulated persona as independent evidence. Explain purpose, voluntary participation, duration (30–45 minutes), anonymized summaries, retention/deletion and ability to withdraw. Obtain consent before notes or recording; recording is unnecessary. Store raw consent/notes privately outside Git. Public evidence uses anonymous participant codes and aggregate or sanitized paraphrases. No secrets or employer data.

Invitation template: "I am evaluating an open-source local tool for auditing AI-agent tool actions against policy and approval evidence. Would you be willing to spend 30–45 minutes discussing your current workflow and trying a synthetic example? Participation is voluntary; no employer data or credentials are needed. Only anonymized findings would be published with your consent."

## Interview and task

1. Ask for a recent generalized workflow (no private details): how are tool decisions, permissions, approval and effect captured? Who investigates failures?
2. What evidence is missing or difficult to correlate? How often does this occur and what is the impact? What alternatives work?
3. Present the problem before product features; ask whether H1–H4 fit, what is unnecessary, and what would block use.
4. Give a synthetic read and write-without-approval fixture from the existing CLI, explain PoC limits, ask participant to run or interpret output; observe completion/errors and whether they can distinguish lack of evidence from clean. No real gateway/tools.
5. Show draft incomplete report and ask them to identify missing proof, whether it is safe to infer a clean outcome, and what additional evidence is needed.
6. Ask participant to rank policy, identity, approval binding, replay prevention, completeness, portability, CLI, UI, report; record reasons and dissent. Ask deployment/retention/accessibility requirements and willingness to revisit.
7. Close by confirming permitted anonymized summary and withdrawal path.

## Evidence and decision

Record participant code, broad role, consent confirmation (not signature), session date, task attempted, observed outcome, sanitized problem statement, ranked needs, objections, requirement IDs, decisions and follow-up. Record actual elapsed task time only if measured. No invention of statistics; three sessions are qualitative discovery, not market validation.

| Hypothesis | Signal sought | State |
|---|---|---|
| H1 correlation is hard | actual workaround and missing evidence | untested |
| H2 replay helps triage | participant explains or performs task with replay concept | untested |
| H3 portable evidence helps | concrete integration constraints | untested |
| H4 CLI-first sufficient | actual task completion and interface needs | untested |

Use [discovery ledger](../../spec/aap03/discovery-ledger.json); record only consented anonymized summaries and decision IDs. Preserve dissent. Freeze requires three real sessions, documented requirement changes or justified nonchanges, reviewed open AAP-02 comparator/dependency scope, maintainer approval of PRD and versioned contract, and green required checks. AAP-27 independent acceptance is separate. No session can be inferred from successful automated tests.
