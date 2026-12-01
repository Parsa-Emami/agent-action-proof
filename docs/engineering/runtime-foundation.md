# AAP-05 — Experimental engineering foundation

Baseline [e70c794](https://github.com/Parsa-Emami/agent-action-proof/commit/e70c794acc188037fd4ca078e23a7f1c8a7d1760); AAP-04 PR #13 merged after green checks. This implementation is an experimental foundation while user discovery, comparative scope and independent architecture review remain open. No architecture freeze or product security acceptance is implied.

## Run from a clean checkout

Python 3.11+ on Linux with O_PATH and procfs. No installation, external packages or network required.

    python3 -m aap --help
    python3 -m aap inspect --input spec/aap03/examples/evidence-incomplete.json
    python3 -m aap inspect --input spec/aap03/examples/evidence-incomplete.json --config examples/foundation-config.json
    python3 -m unittest discover -s tests -v
    python3 scripts/check_architecture.py
    python3 scripts/check_dependencies.py

The inspect command returns 3 for a parsed draft envelope, not a clean verdict. It checks JSON lexical/structural limits and version only, not complete JSON Schema or semantic validity. Its separate inspection output schema is aap-foundation-inspection/1; never treat it as the AAP-03 report schema. Exit 2 invalid input, 4 operational failure, no 0 for inspection. --help is conventional exit 0. Fixed code diagnostics only; no input, filenames or exceptions echoed. Explicit local config can only lower hard limits, is not trust configuration. Legacy check.py and engine.py remain byte-for-byte unchanged (including known PoC gaps). Do not use either interface for live authorization.

## Package and boundaries

15 architecture modules plus package entrypoints. Active: contracts, domain, verification, reporting, cli. Ten reserved modules expose availability metadata only (no executable security or adapter capability). Domain records are immutable claimed observations, not authenticated objects or schema validators. Inspector accepts typed injected reader/parser for tests; production CLI composes fixed implementations. Static architecture guard checks module inventory and direct imports against AAP-04 DAG, rejects common dynamic imports/execution and runtime network/process imports. This is a static design guard, not a sandbox or proof against malicious Python. Dependency guard now recognizes tracked first-party packages and still rejects new manifests/unreviewed imports/unpinned actions. Package is source-runnable; PEP 517 install/build metadata and reviewed build dependency inventory belong to AAP-16/23, not silently bypassed here.

## Secure file reader

Linux O_PATH + O_NOFOLLOW opens a descriptor without opening a special device for I/O. fstat rejects nonregular leaf files; reopen that exact descriptor via /proc/self/fd, verify identity, bound reads to max_bytes + 1, compare metadata and length before/after. Never read FIFO, device or leaf symlink. Explicit caller-selected local path only; parent directory symlinks are not banned, so caller must control parent path and trusted filesystem. No claim of atomic snapshot against malicious same-host writer, root, hostile mounts, or pseudo-regular files; procfs and ordinary local filesystem assumed, unsupported platforms fail closed. File read can block on unusual filesystems; no hard OS-level wall-time/CPU/memory sandbox in this phase. AAP-22/26 review storage trust, timeouts, portable reader and platform matrix. Descriptor cleanup in finally; no raw OS error in report.

## JSON and resource bounds

Hard ceilings: 2 MiB input, depth 32, 100000 traversed nodes (keys included), 10000 items per container, 16384 Unicode scalar characters per string. Byte/depth/token preflight before JSON decoding into object tree; post-parse shape traversal enforces remaining budgets. UTF-8 strict, duplicate fields including escaped equivalents rejected, no floats/nonfinite numbers, integers within +/- (2^53-1), unpaired surrogates rejected, object root, exact draft version. No external schema lookup, network, dynamic plugins, or dispatch. Size bound limits allocation; no measured peak memory or latency promise. Unknown evidence fields, cross-field rules, proof verification, canonicalization, and complete schema enforcement are intentionally AAP-06 onward. Config has strict field allowlist, exact version and lower-only integer limits. No secret storage or trust configuration.

## Phase evidence

Tests cover valid and malformed JSON, nesting/count/string/size limits, duplicate fields, numeric/Unicode boundaries, config, regular file/symlink/FIFO/device, concurrent mutation/growth, sanitized errors, immutable claimed records, injected dependencies, reserved modules, CLI and legacy regression, import violations. Hosted CI must verify exact PR revision; structural/reader tests do not certify product controls. All risks remain open until assigned acceptance evidence; AAP-05 addresses parts of AUD-01/13/19 but does not close entire findings or AT-01/17. No third-party dependency, tag, release, workflow or protection changes. AAP-06 implements strict schema and deterministic policy semantics after review.
