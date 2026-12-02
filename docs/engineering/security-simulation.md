# AAP-15 — Synthetic security regression

Baseline 173619d, PR #22 merged after 180 tests and all checks passed. The development-only simulation runner is separate from runtime authorization, uses fixed repository-owned unittest cases and never accepts external targets, credentials, paths, tool definitions, arbitrary commands or user-selected Python names. It requires a trusted source checkout with tests and Linux/OpenSSL; not an installed production service.

## Scenario registry and execution

The fixed registry in security_simulation.py is mirrored by spec/aap15/scenarios.json (aap-synthetic-scenarios/1). Each row has stable ID, category, exact repository test, phase IDs, threat IDs and assertion oracle. Selection is a fixed ID or all scenarios. Every selected case runs a fresh child process, isolated Python startup, sanitized environment, private temporary directory, no shell, no stdin, maximum 45 seconds per case and 180 seconds per run. On timeout, the worker process group is terminated. This is process separation, not an OS security sandbox or network enforcement. Tests use synthetic documents and generated temporary keys only. No real network destinations. A trusted checkout and maintained crypto provider are prerequisites.

    python3 -m aap simulate --list
    python3 -m aap simulate --scenario S01
    python3 -m aap simulate

The parent captures only fixed status, never raw traceback, input, random key, identifier or path. A scenario passes only if its one selected unittest executes without error, skip or failed assertion. Results are sorted in fixed registry order; timings and random material are excluded. Execution itself includes randomized ephemeral keys and scheduling, so deterministic reporting is conditional on the same observed results. Exit 0 means all selected assertions passed, 1 a regression assertion failed, 2 invalid selection, 4 incomplete or operational error. Never an authorization verdict.

## Adversarial coverage and interpretation

Scenarios exercise identity, delegation, scope, approval forgery/replay, conflicting rules, audience and token boundary, synthetic prompt/argument validation, registry drift, signed evidence tampering/truncation, real SQLite backup restore against an external pin, concurrent processes, faults, bounded frames, rate limits, risk recomputation and read-only replay. Existing tests are reused explicitly; running them twice is not new independent coverage. The coverage matrix identifies exercised T01–T30 register IDs only where applicable; it does not close any risks or measure residual risk.

Zero-effect oracles directly assert zero inert adapter invocations and zero consumed grants for selected denied/fault/resource scenarios. Positive replay and concurrency tests instead assert one authorized synthetic claim and no additional effect. Offline rollback detection does not fence the live restored gateway. Tests of simulated failures after claim preserve pending/unknown and forbid retry, not guarantee no prior effect. No universal zero-unauthorized-effect claim. Prompt injection is strict synthetic argument-boundary testing, not an LLM red-team evaluation.

Three isolated in-memory mutants intentionally replace a single registry or signature-validation guard only inside synthetic unit tests. Each has a baseline negative control and must be detected by a zero-effect oracle; an inert read counter confirms the mutant is non-equivalent. Mutant-only counter increments are expected and excluded from unmodified-product zero-effect oracles. No production control is disabled; no general source mutation framework or full mutation score. Seeded 64 invalid calls across eight fresh synthetic sessions check denial, nonleakage and zero effects. Bounded resource tests do not measure hard OS CPU/memory exhaustion. Risk integration invokes the real AAP-14 assessor on independently pinned signed synthetic histories; it is advisory and does not drive execution.

## CI and open acceptance

The protected Local tests job runs full unittest discovery and the scenario runner separately, then whitespace checks. No workflow permissions or dependency changes. Scenario coverage, assertion success and mutation detection are not independent penetration testing. Remaining external observer/anchor service, live rollback fencing, real SDK integration, async cancellation, host sandbox, complete threat coverage, independent review and risk calibration remain open. No production security certification.
