# AAP-02 — Competitive analysis and differentiation

Reviewed 2026-12-01 against AAP-01 accepted revision 2a3686c578029f8bb04f18e64100fa62134dcb10. Sources are official living documentation and release listings; feature statements are documented, not execution-verified. Exact versions are recorded in [candidate inventory](../../research/aap02/candidates.json). No third-party package was installed, vendored or added to the mandatory runtime.

## Reference products

| Candidate | Pinned trial version | Primary role | License at repository level | Dependencies and trade-offs |
|---|---|---|---|---|
| OPA | 1.23.0 (2026-11-26) | Declarative policy decision point | Apache-2.0 | Standalone Go-built binary; external evaluator boundary, policy/data lifecycle, decision log masking |
| Promptfoo | 0.126.0 (2026-11-18) | Evaluation and agent behavior regression | MIT (package metadata) | Node ecosystem; optional providers, traces and network-backed red-team features; deterministic echo avoids model calls |
| IBM ContextForge | 1.1.2 (2026-11-25) | MCP gateway, registry and runtime enforcement | Apache-2.0 | Python service, auth configuration, persistence and optional cache/container stack; operational complexity |

Sources: [OPA releases](https://github.com/open-policy-agent/opa/releases), [Rego](https://www.openpolicyagent.org/docs/policy-language), [PDP/PEP](https://www.openpolicyagent.org/docs/deploy), [decision logs and masking](https://www.openpolicyagent.org/docs/management-decision-logs); [Promptfoo releases](https://github.com/promptfoo/promptfoo/releases), [agent evaluations](https://www.promptfoo.dev/docs/red-team/agents/), [trace support](https://www.promptfoo.dev/docs/tracing/), [echo provider](https://www.promptfoo.dev/docs/providers/echo/), [telemetry controls](https://www.promptfoo.dev/docs/configuration/telemetry/); [ContextForge releases](https://github.com/IBM/mcp-context-forge/releases), [security](https://ibm.github.io/mcp-context-forge/latest/architecture/security-features/), [RBAC](https://ibm.github.io/mcp-context-forge/latest/manage/rbac/), [plugin lifecycle](https://ibm.github.io/mcp-context-forge/latest/using/plugins/).

## Capability matrix

D = documented upstream capability; C = potentially configurable/custom integration, not demonstrated; U = unverified (not a claim of absence); P = planned AAP feature; L = limited existing prototype. No comparative performance scores are asserted.

| Capability | OPA | Promptfoo | ContextForge | AAP now / target |
|---|---|---|---|---|
| Policy evaluation | D, Rego | C, assertions | D, RBAC/scopes | L / P versioned decisions |
| Enforce tool execution | C, separate PEP | C, target integration | D, gateway | U / P isolated PEP |
| Actor/scope binding | C, supplied inputs | C, recorded trace | D, auth/RBAC | L self-asserted / P trusted context |
| Human approval bound to exact request | C, policy inputs | C, assertions | U for exact binding; release documents virtual-server OAuth approval | U / P |
| Atomic single-use approval across restarts | U | U | U | U / P |
| Decision/event recording | D, decision logs | D, traces | D, security/audit logs | L / P lifecycle |
| Redaction | D, masking | D/C, privacy controls and configuration | D/C, filtering hooks | L / P safe export |
| Detect missing evidence | C | C | U | U / P |
| Offline deterministic replay of bound evidence | C, local evaluation | C, recorded-output eval | U | L / P |
| Cryptographically verifiable end-to-end evidence bundle | U | U | U | U / P |
| No required paid model for synthetic test | D local CLI | D echo provider | C local isolated deployment | D existing CLI / P |
| External native execution in this review | Not run | Not run | Not run | 16 CLI cases run |

OPA answers a policy question; it cannot by itself prove that an actual effect matched an approved request. Promptfoo is complementary for test/trace assertions; echo evaluation of recorded output does not execute a real agent. ContextForge is an established gateway with access control and auditing; do not assume its approval model or evidence export lacks a feature without testing. AAP should interoperate rather than recreate all three products.

## Comparative scenarios and observed baseline

The [corpus](../../research/aap02/scenarios.json) defines 16 synthetic audit cases and separates the frozen legacy observation from proposed target behavior. [Recorded report](../../research/aap02/baseline-observed.json) reflects actual execution of verbatim check.py and engine.py from the accepted revision using Python 3.13.5 on Linux x86_64. Seven target outcomes matched and nine did not. The corpus intentionally includes extra observation flags; these are research inputs, not validated credentials or a normative schema. No real agent or tool was invoked.

| Gap | Cases | Required closure |
|---|---|---|
| Approval lifecycle, binding and reuse | C06 C07 C08 C14 | AAP-08: authenticated approval, request binding, expiry/revocation, atomic single use |
| Actor provenance | C09 | AAP-07: verified actor context |
| Evidence completeness and revision | C10 C15 | AAP-11: coverage and policy snapshot binding |
| Strict schema | C11 C16 | AAP-06: reject malformed policy and decision collection |

The seven matching cases do not imply production security; C05 simply accepts a synthetic approval observation. Re-run after each closure phase; update frozen baseline expectations with actual evidence, never weaken target expectations silently.

## Differentiation and architecture recommendation

Mandatory product: offline evidence verifier, explicit incomplete/invalid states, versioned policy snapshot, trusted actor context, approval-to-request and result correlation, redacted bundle and deterministic replay. Cryptographic verification and atomic replay prevention need independent design and acceptance. AAP is not a model red-team platform, general-purpose PDP, or broad production MCP gateway. Its value hypothesis is portable, verifiable approval-to-effect evidence across adapters. Validate with three real users in AAP-03 and independent acceptance in AAP-27.

Keep Python stdlib for the core and reference harness. OPA is a candidate optional adapter (not mandatory); use Rego for policy experiments and an independent PEP for enforcement. Promptfoo is a development-time integration, not a required dependency. ContextForge is a candidate external gateway integration, not a fork or mandatory service. Defer FastAPI, Pydantic, Typer, React, Go sidecars, external DB and signing dependencies to evidence-backed ADRs, required license reviews, locked dependency inventory and advisory scanning. No custom cryptography. Preserve Apache-2.0 for original code and verify license/NOTICE obligations at pinned versions before redistribution.

## Remaining acceptance

Native OPA, Promptfoo and ContextForge execution is not verified. Environment: no installed executables, no Docker, outbound GitHub DNS lookup failed; no packages fetched. Do not mark AAP-02 fully accepted until the [reference runbook](reference-runbook.md) has observed tool versions, native outputs, failure cases, artifact integrity and license/dependency review. The local baseline and comparison artifacts can land independently without changing runtime behavior.

## AAP-02A follow-up

See [native execution and acceptance](native-reference-acceptance.md). Native results remain pending; documented capabilities are not promoted to observed results.

## Observed native follow-up (AAP-02B)

[Run 46623396899](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46623396899) confirmed OPA strict policy check and 12/12 native Rego tests, and Promptfoo echo control 16/16 plus target 7/16 with exactly nine expected gaps. Promptfoo dependency inventory remained invalid; ContextForge did not reach readiness and no gateway control was observed. This supersedes the initial not-run states, without implying native approval enforcement. See [blocker recovery](reference-blocker-recovery.md) and [observed evidence](../../research/aap02/native-observed-46623396899.json).

## Verified recovery (AAP-03 baseline)

[Native run 46626011743](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46626011743) and [PR #11](https://github.com/Parsa-Emami/agent-action-proof/pull/11) are green and merged as 71a4843. [Observed evidence](../../research/aap02/native-observed-46626011743.json) records OPA 12/12, Promptfoo control 16/16 and target 7/16 with nine gaps and passing inventory gate, and five ContextForge smoke controls with invocation deltas. Scoped non-admin, approval lifecycle, revision and audit completeness remain untested; full transitive license/advisory review remains open. No claim of comparative superiority or final acceptance.
