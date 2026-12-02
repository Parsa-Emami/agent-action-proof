# AAP-16 — Public advisory SDK and Python packaging

Baseline cfb5985, PR #23 merged with 189 tests, 26 synthetic scenarios and all checks green.

## Public API

Use aap.sdk API_VERSION 1. Seven read-only operations inspect, policy, identity, approval, evidence, replay, risk. Typed immutable Result and ReplayFiles; ExitCode enumeration. Each operation uses the existing bounded local-file and crypto verifier, never accepts precomputed verdict or mutable store. Result.to_dict returns a fresh copy, to_json is deterministic and to_text prints an escaped, human-readable report. aap-sdk-result/1 envelope preserves original operation report. Exit 1 findings/rejected; 2 invalid; 3 incomplete/advisory; 4 operational failure; 0 reserved for non-assessment operations and existing synthetic/demo management. A valid identity is not authorization; no SDK assessment returns 0 or authorizes dispatch. Public API is a proposed versioned compatibility contract, not a stable V1 production release. Type hints for public facade are PEP 561-marked, nested legacy reports retain dictionary shape. No SDK exception messages or raw input paths echoed. Direct Python callers are trusted application code, not a sandbox.

New CLI: aap report inspect|policy|identity|approval|evidence|replay|risk; use --help for operation-specific parameters and --format json|text (default json). aap --version identifies package and SDK API. Legacy commands and their original JSON/exit semantics remain unchanged. Source-only simulation interface remains aap simulate; no installed simulation or arbitrary test execution. No REST API. Existing MCP synthetic and local mutation commands are not SDK methods. Explicit trusted operator paths and reference time remain necessary; external evidence uses current clock; replay/risk use trusted historical scope. No external effects verified.

## Packaging

PEP 517 in-tree, standard-library-only fixed build backend, no third-party build or runtime dependencies. pyproject metadata and explicit file allowlist, deterministic ZIP/tar timestamps, SHA-256 RECORD, Apache-2.0 license, py.typed, console entry point. Pure Python wheel tag indicates packaging format, not full OS support. Linux/procfs and maintained system OpenSSL remain runtime requirements. Backend is narrowly scoped to this project and current version; independent build security/conformance review and public release provenance remain AAP-23/28–30 gates. No PyPI publication. Wheel excludes development tests and simulation runner; source distribution is a minimal buildable package, not the full repository. Checkout-only commands fail closed in installed package. Editable installs are not implemented.

CI builds wheel and sdist twice, checks equal bytes and RECORD hashes, installs each in its own fresh venv from outside checkout with no package index or dependencies, verifies metadata and actual installed console entry point, tests source-only simulation rejection. Uses system pip bundled with venv (no new downloads). No OS sandbox. See https://peps.python.org/pep-0517/ and https://packaging.python.org/en/latest/specifications/binary-distribution-format/ and https://packaging.python.org/en/latest/specifications/source-distribution-format/.

    python3 scripts/package_acceptance.py
    python3 -m aap report inspect --input spec/aap03/examples/evidence-incomplete.json --format text

## Compatibility and deprecation

Keep legacy commands and SDK v1 shapes during 0.x where feasible. New optional fields documented; breaking changes require new contract version, migration example, release note and tests. Announce planned deprecation at least one minor release before removal except documented security fixes requiring immediate fail-closed changes. No timeline guarantee before V1. No independent compatibility review, full JSON Schema conformance, full multi-OS runtime or production acceptance claimed. AAP-15 live rollback fencing and independent trust authority remain open.

The package acceptance suite additionally runs six signed/pinned SDK operations from each independently installed distribution, checks the input files remain unchanged, and rejects dispatch module imports. Fresh synthetic observer signatures are used for current-time evidence validation; fixed historical fixtures remain used for replay. Validated packages and SHA256SUMS are retained as CI artifacts for 14 days; this is not a release or attestation. The source-only Python simulation interface is security_simulation.run (fixed registry); it remains deliberately outside the installed read-only SDK. Public Result construction rejects inconsistent exit/status and authorization claims; it does not authenticate arbitrary caller-created reports.
