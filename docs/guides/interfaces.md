# Interface reference

## CLI

All commands use explicitly selected local paths. The legacy checker is documented separately in [CLI contract](../cli.md).

```sh
python3 -m aap --help
python3 -m aap report --help
python3 -m aap report inspect --help
python3 -m aap list-adapters
```

The seven report operations accept --format json, text, audit-json, markdown, html, sarif or manifest. Each operation uses the following required flags; inspect and policy also accept --config.

| Operation | Required flags |
|---|---|
| inspect | --input |
| policy | --input, --expected-revision, --expected-digest |
| identity | --input, --trust, --proof, --request-id, --reference-time |
| approval | --input, --trust, --approval-trust, --proof, --grant, --request-id, --reference-time |
| evidence | --snapshot, --attestation, --evidence-trust, --anchor |
| replay, risk | --bundle, --scope, --attestation, --evidence-trust, --anchor |

SDK report exit codes: 1 findings/rejection; 2 invalid input; 3 incomplete/advisory; 4 operational error. Zero is not a valid SDK assessment result. Other CLI commands retain their own exit semantics. Use command-specific --help for evaluate-policy, verify-identity, verify-approval, consume-approval, init-approval-store, refresh-approval-store, mcp-stdio, run-agent, export-journal, reconcile-journal, verify-evidence, replay, assess-risk, dashboard-trace, report-simulation, compare-reports, verify-report-manifest, simulate and serve-api. Do not retry a claimed dispatch after uncertainty.

## Python SDK API 1

```sh
python3 -m examples.sdk_inspect
```

This example intentionally exits 3. The [source](../../examples/sdk_inspect.py) calls inspect(Path(...)), prints its advisory text and preserves the exit code.

| Function | Signature arguments |
|---|---|
| inspect | path; optional config |
| policy | path; expected_revision, expected_digest, optional config |
| identity | path; trust, proof, request_id, reference_time |
| approval | path; trust, approval_trust, proof, grant, request_id, reference_time |
| evidence | snapshot; attestation, evidence_trust, anchor |
| replay, risk | ReplayFiles(bundle, scope, attestation, evidence_trust, anchor) |

All arguments after the first are keyword-only except ReplayFiles construction. Result exposes exit_code, status, dispatch_authorized (always false), to_dict, to_json, to_text and to_audit. Treat direct Python callers as trusted code, not a sandbox. See [SDK contract](../engineering/public-sdk.md) and [result schema](../../spec/aap16/sdk-result.schema.json).

## Local HTTP API

Use the [OpenAPI contract](../../spec/aap17/openapi.json) as the route inventory. GET /v1/health and /v1/readiness require scoped bearer authentication. POST /v1/policy, /v1/identity, /v1/approval, /v1/evidence, /v1/replay and /v1/risk select a preconfigured job using an exact JSON object with a single job field. POST /v1/audit selects an authorized job for unified reporting. The dashboard is opt-in. No arbitrary input paths, remote deployment or dispatch endpoints. HTTP 200 is an advisory response, not authorization; inspect the nested result. 401/403 indicate authentication/grant failures, 422 invalid evidence, 429 quotas, 503 operational failure/busy and 504 timeout. Follow the [API protocol](../engineering/local-api.md) and [operations guide](operations.md). Never place tokens in shell history.
