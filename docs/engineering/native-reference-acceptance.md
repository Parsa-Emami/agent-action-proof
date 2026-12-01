# AAP-02A — Native execution and acceptance

Baseline: [AAP-02 merged](https://github.com/Parsa-Emami/agent-action-proof/commit/314153520518060e2f0291d94628f6c3e19dd843) via [PR #10](https://github.com/Parsa-Emami/agent-action-proof/pull/10). CI and CodeQL passed on its PR head. This change adds isolated native trials, not new product dependencies.

## Exact source review (2026-12-01)

| Tool | Pinned release | Verified root license | Dependency evidence |
|---|---|---|---|
| OPA | [v1.23.0](https://github.com/open-policy-agent/opa/releases/tag/v1.23.0) | [Apache-2.0](https://github.com/open-policy-agent/opa/blob/v1.23.0/LICENSE), blob 8f71f43fee3f78649d238238cbde51e6d7055c82 | [go.mod](https://github.com/open-policy-agent/opa/blob/v1.23.0/go.mod), blob fb975fb31649d21d9f179a47203079ea62534fbd; binary build modules collected by trial |
| Promptfoo | [0.126.0](https://github.com/promptfoo/promptfoo/releases/tag/0.126.0) | [package metadata](https://github.com/promptfoo/promptfoo/blob/0.126.0/package.json), MIT, blob 97769be981cad8ee99ba4d505f9336d54c1be315; Node >=22.22.0; 74 direct dependencies | Exact direct version; generated npm lock, inventory and advisory report |
| ContextForge | [v1.1.2](https://github.com/IBM/mcp-context-forge/releases/tag/v1.1.2) | [Apache-2.0](https://github.com/IBM/mcp-context-forge/blob/v1.1.2/LICENSE), blob 261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64 | [pyproject.toml](https://github.com/IBM/mcp-context-forge/blob/v1.1.2/pyproject.toml), blob 9f7bcf85bc8a64c6bdfa0f5d521cb2451907fa90; image digest and installed Python inventory |

OPA static binary SHA-256 5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a verified from upstream release API metadata; verify downloaded bytes at execution. Exact-tag source files checked against observed Git blob IDs. OCI tags resolved to immutable digests at provisioning; npm transitive lock captured, not pre-reviewed. Full transitive license review, OS package inventory and advisory dispositions remain open. No upstream code redistributed.

## Native workflow

[Workflow](../../.github/workflows/reference-trials.yml): separate jobs, same-repository PR only or manual dispatch, read-only token, pinned actions, no secrets passed, evidence uploaded on failure. Normal CI remains unchanged. [Runner](../../scripts/run_native_reference.sh) requires disposable Linux VM or hosted runner, Git, curl, Go, Python, Docker and sudo network namespaces. Provisioning requires internet; native execution uses isolated network namespaces/containers. No real agents, tools, customer data, or production credentials.

| Trial | Expected, not observed | Evidence |
|---|---|---|
| OPA | Strict check and 12/12 Rego tests | Version, binary digest, output, exit status and build modules |
| Promptfoo | Control 16/16, target 7/16 with nine known gaps | Version, generated lock, inventory, advisory report, raw eval JSON and per-case verification |
| ContextForge | Five native MCP/RPC smoke controls | Actual HTTP statuses and independent stub counter deltas; image digest and Python inventory |

ContextForge uses an internal network, no exposed ports, generated disposable credentials, auth and SSRF protections enabled with only the stub IP allowed. The two inert tools return fixed strings and increment in-memory counters. Admin positive control does not prove scoped RBAC, approval binding, replay protection, policy revision or evidence completeness. Those scenarios remain open. Promptfoo echo is evaluation of recorded outcomes, not enforcement. OPA is a PDP, not an effect verifier. Native tool errors must not be promoted to successful acceptance.

Sources: [ContextForge container docs](https://ibm.github.io/mcp-context-forge/deployment/container/), [API usage](https://ibm.github.io/mcp-context-forge/latest/manage/api-usage/), [exact-tag environment](https://github.com/IBM/mcp-context-forge/blob/v1.1.2/.env.example), [Promptfoo offline controls](https://www.promptfoo.dev/docs/faq/).

## Acceptance

Run locally using `bash scripts/run_native_reference.sh opa /tmp/aap-opa` (replace tool and dedicated scratch directory for each). Or inspect workflow artifacts retained for 14 days. Record the exact run URL, actual output, exit and dependency review in the ledger; revise the comparative matrix only after inspecting those results. AAP-02A remains partial until native results, full scenario coverage or explicit justified limitations, transitive reviews and final merge are verified. No release or branch protection changes.

## First observed execution and recovery (2026-12-01)

[Native run 46623073128](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46623073128) on 9ee4ffa: [OPA job](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46623073128/job/142557584258) completed successfully; actual version 1.23.0, Go 1.27.4, Rego v1, strict check succeeded, PASS: 12/12. Uploaded evidence archive SHA-256 eee142c923cd377ab3d9b90016edfd7dece7ae727e982d12773f9a083d4de39f. [ContextForge job](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46623073128/job/142557584173) failed before gateway startup: GHCR returned manifest unknown for the exact tag. No gateway result may be inferred. Recovery retains 1.1.2 via the [published PyPI wheel](https://pypi.org/project/mcp-contextforge-gateway/1.1.2/), verified SHA-256 a50eb1a6da12fed2132692c206fb4fef2cca461289efcc9dd4c60439f11eb531, Python >=3.12; no upstream provenance attestation reported by PyPI. Provision inside a disposable Python 3.12 container, record base image digest, local image ID and installed inventory, then execute in the same internal network. No version downgrade or product dependency change. Recovery acceptance remains pending actual rerun results. Promptfoo was still running at evidence capture.

Promptfoo first-run result: [job 142557583768](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46623073128/job/142557583768) failed at npm inventory (ELSPROBLEMS: invalid gcp-metadata@9.2.3); no native eval result was obtained. Separate install and inventory steps, capture the nonzero inventory exit and errors, continue the isolated eval where possible, and fail the final job if the dependency tree remains invalid. Do not alter the dependency tree silently; resolve incompatibility with an explicit reviewed lock and upstream constraints before acceptance. Baseline CI, CodeQL and dependency/secret checks on the first trial commit completed successfully.

## AAP-02B

See [blocker recovery and observed evidence](reference-blocker-recovery.md) for second-run results, source-backed recovery and remaining gates.

## Verified recovery

[Run 46626011743](https://github.com/Parsa-Emami/agent-action-proof/actions/runs/46626011743) completed successfully for all three native jobs and PR #11 merged as 71a4843. See [structured observed evidence](../../research/aap02/native-observed-46626011743.json). Native smoke/evaluation acceptance is verified; the remaining scenario and transitive review gates are not waived.
