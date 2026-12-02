# Agent integration and synthetic tutorials

All profiles are offline format normalizers, not official provider SDKs or live integrations. Never send real credentials, provider response envelopes, personal data or production tools. The gateway is the only synthetic dispatch path; normalizing a call grants no authority.

```sh
python3 -m examples.aap25_demo --profile mcp
python3 -m examples.aap25_demo --profile openai
python3 -m examples.aap25_demo --profile anthropic
python3 -m examples.aap25_demo --profile langchain
python3 -m examples.aap25_demo --profile local
```

Each profile example normalizes the same fixed synthetic read request and reports no dispatch. Choose a profile to compare shape and behavior. The source [demo](../../examples/aap25_demo.py) has no network calls, signing keys, store mutation or tool invocation.

| Profile | Accepted call subset | Fixture |
|---|---|---|
| MCP | name, arguments; pinned stdio revision 2025-11-25 | [MCP](../../spec/aap10/examples/mcp.json) |
| OpenAI | type=function_call, call_id, name, arguments JSON string | [OpenAI](../../spec/aap10/examples/openai.json) |
| Anthropic | type=tool_use, id, name, input object | [Anthropic](../../spec/aap10/examples/anthropic.json) |
| LangChain | type=tool_call, id, name, args object | [LangChain](../../spec/aap10/examples/langchain.json) |
| Local | name, arguments | [Local](../../spec/aap10/examples/local.json) |

Every input has the aap-agent-call/1 envelope and adapter_version 1. IDs are untrusted metadata. The [adapter contract](../engineering/agent-adapters.md) defines rejection cases.

## End-to-end tutorial with real synthetic enforcement

In a trusted checkout, execute the existing signed fixture tests to see a complete synthetic lifecycle, rather than improvising credentials or policy.

```sh
python3 -m unittest discover -s tests -p test_system_acceptance.py -k test_live_gateway_to_signed_replay_and_risk
python3 -m unittest discover -s tests -p test_system_acceptance.py -k test_cli_and_api_match_sdk_for_all_six_operations
```

The first creates ephemeral test keys and private SQLite state, claims one approved synthetic action, exports the journal, signs the evidence, verifies replay and risk, then rejects tampering. The second compares six real SDK, CLI and loopback API outcomes. Tests clean up ephemeral fixtures. Inspect the [test source](../../tests/test_system_acceptance.py) and [MCP setup contract](../engineering/mcp-gateway.md) before assembling a signed fixture manually. A successful local receipt is not independently verified effect evidence. A pending/unknown outcome must never be automatically retried.
