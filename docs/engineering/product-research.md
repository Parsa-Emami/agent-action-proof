# AAP-01 — Product research and scope

Date: 2026-12-01. Research is desk-based. User demand, comparative performance and product-market fit remain hypotheses; no interviews or competitor execution have been performed.

## Problem and intended users

AI platform teams need to establish whether a particular tool action was allowed for the authenticated actor, under the policy in force, with any required human approval, and whether the observed effect corresponds to the authorized request. Raw conversation logs or model explanations are not authoritative. Security reviewers need compact, redacted, reproducible evidence, and developers need a CI-compatible failure signal.

| Persona | Job to be done | Proposed evidence |
|---|---|---|
| AI platform engineer | Detect drift before shipping a tool integration | Synthetic fixtures, policy revisions, deterministic CLI verdicts |
| Application security engineer | Inspect excessive access and approval bypass | Actor/action binding, denial reasons, approval provenance |
| Security auditor | Reconstruct recorded action lifecycle | Ordered events, integrity verification, completeness limitations |
| Developer/maintainer | Reproduce an incident offline | Versioned fixture, policy snapshot, replay without side effects |

Core use cases: allowed read; denied unknown tool; scope mismatch; write requiring human approval; expired/revoked/mismatched approval; duplicate execution; missing evidence; policy revision mismatch; corrupted bundle. A clean report must mean the declared evidence satisfies the selected policy, not that unobserved actions did not occur.

## Source-backed rationale

References consulted 2026-12-01 (living documents may change; pin exact revisions in AAP-02/04):

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/): ASI02 tool misuse and ASI03 identity/privilege abuse motivate scoped policy checks; ASI09/10 motivate meaningful approval and audit. This is a threat taxonomy, not a compliance certification.
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html): evaluate sensitive operations by actual effect, require human approval where appropriate, and enforce scope at execution.
- [MCP authorization, 2025-11-25 revision](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/authorization.mdx): transport authorization and audience validation inform adapter boundaries; prohibit token passthrough. Revalidate the supported protocol version before implementation; the cited revision is not asserted to be latest.
- [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) and [NIST AI 600-1](https://doi.org/10.6028/NIST.AI.600-1): organize risk identification, measurement and management; trace controls to evidence rather than claim conformance.
- [OPA documentation](https://www.openpolicyagent.org/docs), [decision logs](https://www.openpolicyagent.org/docs/management-decision-logs): general policy evaluation and masking of sensitive decision data. An independent policy adapter may reduce duplication; decision logging alone is not proof of real-world effect.

## Product boundaries

V1 mandatory: local/offline verification, strict versioned contracts, policy evaluation, authenticated or explicitly unverified provenance, scoped single-use approval model, controlled synthetic gateway, deterministic replay, verifiable redacted evidence export, installable CLI/SDK and reproducible release. Optional: OPA integration, localhost API/UI and extra adapters only after evidence of need and review. No mandatory cloud, commercial model, accounts, paid credentials or proprietary APIs. The product is not an identity provider, SIEM replacement, universal prompt-injection detector, compliance certification service, production agent orchestrator, or autonomous exploitation tool. No real tool execution in fixtures or default demos; any later operational integration must be opt-in, authorized, isolated and separately reviewed under RULES.md.

## Hypotheses and discovery

H1: reviewers cannot correlate policy, actor, approval and effect reliably using existing logs. H2: local replay reduces triage effort. H3: framework-neutral evidence makes integration practical. H4: a CLI is sufficient for initial adoption. Validate with at least three consenting candidate users before freezing the product specification; collect anonymized notes on their current workaround, one concrete example, missing evidence, deployment limits and usability. Ask each to rank the proposed scenarios and perform a synthetic task; record dissent and revise scope. Do not collect employer/customer data. No interviews completed.

## Comparative plan (AAP-02)

Candidates: OPA/Rego, Promptfoo, and one maintained MCP policy gateway. Use exact versions/licenses and a shared synthetic scenario: actor requests read/write; policy changes; approval absent, expired, or bound to another request; decision records exported and replayed offline. Compare installation, policy expressivity, identity/approval binding, effect correlation, masking, replay, offline operation, integration effort and limitations. Use observable outputs; label unsupported and not tested separately. The differentiation hypothesis is portable approval-to-effect evidence, not claimed superiority or feature absence in competitors.

## Success measures (proposed, not measured)

- All normative fixtures yield expected verdicts; zero unauthorized synthetic side effects; invalid or incomplete input cannot be reported as clean.
- Identical input/policy/version yields equivalent canonical verdict and stable ordering; timestamps and signing metadata handled explicitly.
- Independent users reproduce the demo from a clean install; record observed usability and errors.
- Benchmark targets proposed for AAP-21: 10,000 events, report p50/p95 and peak memory on named reference hardware; set enforceable budgets only after baseline measurements.
- No unresolved exploitable critical/high issues at stable release; documented risk dispositions for lower severity, signed artifacts and explicit supported versions.

## Architecture hypotheses

Retain Python 3.11+ and standard-library offline core first. Consider OPA as a replaceable policy evaluator, not a mandatory dependency; defer Go sidecars unless measured need. Evaluate Pydantic, Typer, FastAPI, SQLite, React/TypeScript, OpenTelemetry and vetted signing libraries only through ADR, licensing, reproducibility and dependency-scanning gates. Prefer SQLite for an optional local store; PostgreSQL only after multi-user need. Never implement bespoke cryptographic algorithms. Existing ADR 0001 remains authoritative for current PoC. Final architecture belongs to AAP-04; a versioned specification belongs to AAP-03.
