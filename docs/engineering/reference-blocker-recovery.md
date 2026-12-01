# AAP-02B — Blocker recovery and comparative closure

Baseline PR #11 head 3c6b2a3; [second native run](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46623396899). [Structured observed evidence](../../research/aap02/native-observed-46623396899.json) records verified job log facts, not guessed outcomes.

| Gate | Observed second run | Recovery |
|---|---|---|
| OPA | strict check and 12/12 Rego tests pass | retain exact binary SHA-256 and policy |
| Promptfoo | control 16/16 and target 7/16 matches, nine expected gaps; dependency inventory gate failed | restore exact-tag upstream npm overrides in research root, resolve root-only $ references from exact upstream metadata; capture manifest/lock/inventory/audit; continue to require npm ls success |
| ContextForge | PyPI wheel installation progressed to readiness, but gateway never ready | upstream config unconditionally requires strong independent JWT and auth encryption secrets, and conditional passwords; provide all disposable secrets; check container exit and bounded readiness; retain only fixed-category diagnostics |
| Product CI and CodeQL | passed | rerun on new commit |

Sources: [Promptfoo 0.126.0 package metadata](https://github.com/promptfoo/promptfoo/blob/0.126.0/package.json) (verified blob 97769be981cad8ee99ba4d505f9336d54c1be315); [ContextForge v1.1.2 configuration](https://github.com/IBM/mcp-context-forge/blob/v1.1.2/mcpgateway/config.py#L1817-L1905) (verified blob d25c0f46640d1c393621cf26b0acf1e50a38e70d). The missing settings are a source-supported startup hypothesis, not a proven cause of the previous timeout because raw gateway startup logs were not collected. No weakened authentication, SSRF controls or secret-strength validation. No broad arbitrary overrides beyond upstream metadata. Recovery still requires hosted verification; root overrides do not guarantee a valid transitive tree. The prior observed Node and Python base image manifest digests are pinned to avoid tag drift; dependency resolution still requires a reviewed frozen lock and full transitive inventory before adoption.

## Observed comparison and remaining gates

OPA demonstrates a deterministic policy evaluator, not effect verification. Promptfoo demonstrates recorded-output assertion and evaluation; the successful echo results are not runtime security enforcement. ContextForge remains unverified at the gateway scenario level. Its source documentation does not prove the comparative claims. Record native trial outputs and review actual inventory, license obligations, advisories, and any incompatible dependency or unsupported scenario before marking AAP-02 accepted. Explicitly separate native, custom integration, and not-tested capabilities. AAP-03 is blocked for final acceptance until these gates are closed or a documented justified scope decision is approved. Do not claim independent user discovery has occurred.

The new regression tests validate manifest reconstruction and diagnostic redaction behavior without external packages. The workflow keeps product CI unchanged; final merge must satisfy required checks and must not be confused with full competitive acceptance.
