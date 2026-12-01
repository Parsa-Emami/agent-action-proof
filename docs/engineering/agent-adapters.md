# AAP-10 — Synthetic agent integration framework

Baseline [6d47eab](https://github.com/Parsa-Emami/agent-action-proof/commit/6d47eabf59aa90e5d715472fab20346fb2638ede), PR #18 merged after 108 tests and all checks green. Five fixed input profiles, one enforcement path. No provider SDK, live account, API key, HTTP, arbitrary plugin, shell or real tool. The OpenAI, Anthropic and LangChain adapters are **offline single-call format normalizers**, not tested provider integrations or official SDK compatibility claims.

## Contracts and boundaries

aap-agent-call/1 envelope: exactly schema_version, adapter, adapter_version ("1"), call. Operator selects adapter independently; mismatch rejects. Local/MCP accept name and arguments; OpenAI Responses subset accepts type=function_call, call_id, name, arguments JSON string; Anthropic Messages subset accepts type=tool_use, id, name, input object; LangChain ToolCall subset accepts type=tool_call, id, name, args object. Provider call IDs are bounded untrusted metadata, never identity or request binding; not retained or returned. Full provider response envelopes, streaming, parallel calls, extras, tokens, arbitrary URLs, unknown tool names and target changes rejected. Only exact synthetic arguments accepted. Inner OpenAI JSON uses same bounded strict parser and rejects duplicate keys. Versioned examples under spec/aap10/examples. Registry capabilities are fixed, no dynamic discovery.

Sources for profile inspiration: [OpenAI function calling](https://platform.openai.com/docs/guides/function-calling), [Anthropic tool use](https://docs.anthropic.com/en/docs/agents-and-tools/tool-use/overview), [LangChain messages](https://docs.langchain.com/oss/python/langchain/messages), [MCP 2025-11-25](https://modelcontextprotocol.io/specification/2025-11-25). These are intentionally smaller AAP profiles, not full vendor schemas.

All normalized calls pass through the same MCP handshake, bound tools/list and tools/call, existing signed identity/policy/approval and atomic claim. The normalized input cannot set trust paths, request ID, store, policy, credentials or runtime command. Local/provider profiles use in-process gateway transport; MCP profile starts only the repository-owned Python mcp-stdio child with fixed arguments, sanitized environment, no shell, absolute operator file paths and trusted checkout. CLI is composition root; architecture amendment permits M11->M01 and M13->M01/M02/M11 and the fixed subprocess import in CLI. Static guard is not a sandbox. No caller-supplied subprocess command or network destination. No adapter directly invokes inert tools. Trusted Python application code is outside untrusted wire boundary.

## Lifecycle, receipts and failure

Session new -> running -> closed, one attempt, no retries. Explicit cancellation checkpoints before handshake/call; no asynchronous interrupt once call sent. Owned subprocess transport uses select-based deadline (45s) and closes/kills child on timeout/failure; local calls use AAP-09 cooperative bounds. A blocked OS pipe, host compromise or child descendants are not covered by a hard sandbox. MCP handshake must match pinned revision and expected server/tool definition; response ID/type and exact success receipt checked. No protocol fallback. Only local trusted server is supported, not third-party endpoints.

aap-adapter-receipt/1: adapter, status, reason, receipt (fixed synthetic_read/synthetic_write or null), exit_code, external_effects=false, independently_verified=false. Exit 0 observed synthetic success (not security proof), 1 not dispatched by this session, 2 malformed input, 4 outcome unconfirmed. Any missing/invalid response after call is uncertain and cannot be retried automatically; SQLite claim remains authoritative for local duplicate prevention. Receipt is not a signed observer proof. Failures use fixed codes, no raw provider metadata or error text. AAP-11/12 add journal and independent verification. Cross-adapter idempotency relies on same trusted store and request, not provider ID.

## Usage

    python3 -m aap list-adapters
    python3 -m aap run-agent --adapter mcp --agent-call spec/aap10/examples/mcp.json --input evidence.json --trust-config trust.json --approval-trust human.json --proof identity.json --approval grant.json --request-id request-1 --store private/approvals.db

Prepare synthetic signed request and store as AAP-09. Run on Linux with procfs, Python 3.11+ and maintained system OpenSSL; provider format normalization is stdlib-only, but full runtime is not yet portable. Windows/macOS support, official SDK interoperability, asynchronous cancellation, OS isolation, external restore detection, issuance UX and independent acceptance remain open. No added Python dependencies.

Verification: unit discovery includes all five contracts, malformed/unknown inputs, nested injection, cross-profile replay, denied policy, cancellation checkpoint, lost response, actual CLI child session and SQLite receipt. Do not equate these tests with production readiness.

Additional regression: nonblocking owned pipe I/O with bounded deadline, actual unresponsive child termination, atomic one-shot session state under competing threads, strict boolean receipt validation. CI includes a separate adapter-format-only matrix on Ubuntu, Windows and macOS using runner-provided Python; only the Linux job covers crypto, SQLite, secure file reader and real gateway. Matrix status is acceptance evidence only after observed execution.
