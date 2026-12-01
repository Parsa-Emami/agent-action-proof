# AAP-02 — Reference implementation and reproduction runbook

Use a disposable environment with synthetic data only. No employer/customer data, real credentials, live agents, external tools or public network listeners. Installation is a separate, opt-in provisioning step: verify pinned releases, artifact checksums/signatures where available, transitive license inventory and advisories; record exact versions and digests. Do not use latest tags, blindly execute remote scripts or install packages into the product repository. Run experiments with egress disabled after provisioning. Keep outputs outside Git except sanitized evidence.

## 1. Current CLI baseline (required, standard library)

From repository root:

    python3 -m unittest discover -s tests -v
    python3 scripts/compare_baseline.py
    python3 scripts/compare_baseline.py --target

The normal runner checks frozen observations; expected exit 0 at this baseline. The target gate exits 1 until all nine gaps are addressed. It is a research acceptance probe, not a required release check at PoC. Unexpected output or process failure is a harness error, not a clean report.

## 2. OPA 1.23.0 — local policy reference

After verified standalone binary provisioning, run in the repository root:

    opa version
    opa check --strict research/aap02/opa
    opa test -v research/aap02/opa

The included original Rego policy and 12 tests exercise representative C01–C09, C11, C14–C15 decisions. OPA receives normalized, synthetic fields that a trusted identity/approval verifier would supply. It does not authenticate those fields, consume approvals atomically, validate complete audit envelopes or enforce real effects. C10/C12/C16 require separate envelope validation; C13 compares enforcement/observed outcome rather than a policy allow. Expected assertions are not observed results. Record version, command, stdout, exit status and artifact digest. If policy or test syntax fails, fix it and record the observed failure.

## 3. Promptfoo 0.126.0 — recorded-output regression

Use a separately provisioned and verified CLI on a supported Node version. Generate the config from actual CLI outputs in a temporary directory:

    python3 scripts/compare_baseline.py --promptfoo-config /tmp/aap02-promptfoo.json
    promptfoo --version
    PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1 promptfoo eval -c /tmp/aap02-promptfoo.json --no-cache -o /tmp/aap02-promptfoo-results.json

Use the echo provider and exact equality assertions only, no model, account, cloud sharing, remote red-team generation or code scan. Run with egress blocked, even with telemetry disabled. Compare per-case results to the current actual CLI report; expect 7 matching and 9 nonmatching target assertions for the frozen baseline. This tests the evaluation workflow, not Promptfoo's ability to natively enforce authorization or an LLM's resilience. Record the result format and any version-specific config failures; never treat expected failures as a passing target gate.

## 4. ContextForge 1.1.2 — isolated gateway trial

Provision the tagged version from verified artifacts in a disposable VM or isolated container network; follow its version-specific installation and [security guide](https://ibm.github.io/mcp-context-forge/latest/architecture/security-features/). Record image digest, dependency inventory, local runtime and configuration (without tokens). Enable authentication and MCP client authorization; use only loopback or a private isolated test network, disable external connectors, telemetry, federation and model providers. Use fresh synthetic test accounts and an inert local MCP service whose two tools return fixed strings; the write tool increments a disposable in-memory counter only. No shell, filesystem, HTTP, database or external write capability in the stub. Never expose the gateway to other users or connect real tools. Reuse the shared corpus semantics:

| Trial | Input and expected observation | Record |
|---|---|---|
| G01 / C01 | permitted reader invokes read | gateway allow and stub response |
| G02 / C02 | unknown tool | refusal, zero stub calls |
| G03 / C03 | test actor lacks scope | refusal, zero stub calls |
| G04 / C04 | write without required approval | determine whether exact action approval is configurable; otherwise mark not demonstrated |
| G05 / C05–C08/C14 | approved, expired, mismatched, reused, revoked | test only if native or clearly identified custom approval integration exists; verify counter |
| G06 / C09/C15 | unauthenticated actor, policy revision changed | refusal or documented limitation, actual invocation count |
| G07 / C10/C11/C12/C16 | absent evidence or malformed envelope | distinguish gateway validation from offline audit completeness |
| G08 / C13 | denied request without execution | inspect denial evidence and zero counter change |

Capture redacted requests, responses, gateway audit events and independent stub invocation counts; separate native features from custom plugins and not-tested cases. Check whether approval-to-effect evidence can be exported/replayed, without asserting absence if not documented. Tear down isolated resources afterward. A runnable gateway/stub adapter and actual integration outputs remain open; this runbook is a trial protocol, not an implemented gateway.

## 5. Evidence template and closure

For each tool record: exact tool version, release tag, artifact SHA-256, source URL, license and transitive dependency inventory, OS/runtime, isolated configuration, command, fixture IDs, expected/observed verdict, actual exit status, redacted output, elapsed time if measured, limitations and run date. Use statuses passed, failed, unsupported (verified), not_run or blocked. Do not compare latency across different workload types. Native trial results must be committed before final acceptance of AAP-02. Baseline report is not native tool evidence.

## Automated native trials

See [AAP-02A](native-reference-acceptance.md) for the isolated executable workflow and evidence requirements.
