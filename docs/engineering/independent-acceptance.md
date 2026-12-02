# AAP-27 — Internal assessment and independent acceptance boundary

R13 requires external users to repeat the demo and confirm findings; AT-24 and AT-25 require independent security and actual discovery. This candidate delivers automated assessment preparation, not independent acceptance. The public discovery ledger remains unchanged: no real sessions or independent reviews are asserted.

## Internal security assessment

The regression suite includes seeded parser and canonicalization properties, malformed input cases, adapter target mutation tests and rejection of ambiguous JSON in caller-created SDK results. Review found that Result used the default JSON duplicate-key behavior before checking nested authorization flags. The constructor now rejects duplicate keys rather than accepting the last value. Trusted callers are still outside the security sandbox; no claim of an exploitable production vulnerability is made. The AAP-26 performance version mismatch is tracked separately.

Run the existing integrated tests, the fixed synthetic security simulation, the platform matrix, and the following additional CI steps:

```sh
python3 scripts/assessment_coverage.py --output dist/qa27/coverage.json
python3 scripts/assessment_soak.py --output dist/qa27/soak.json
python3 scripts/independent_acceptance.py --output dist/qa27/independent.json
```

Coverage measures executable lines and conditional Python bytecode edges for selected tests in the current thread. It reports uncovered lines per module and raw totals. It excludes subprocesses, other threads and non-Python assets; it is not full source-level branch coverage or an independent audit. No arbitrary percentage is set as a release criterion. The soak repeats 10,000 read-only inspections, verifies deterministic advisory results, input immutability, bounded telemetry and peak RSS; it is not a multi-hour workload or production load test. The original synthetic gateway fault and recovery tests remain in the full suite. All outputs remain bound to the checkout commit and production_certified=false.

## Independent review work packet

- Review all 30 entries in the [threat register](../../spec/aap04/threat-register.json) and corresponding trust boundaries in [architecture](architecture-v2.md). Inspect actual control implementation and associated tests; record residuals rather than changing design status based on CI.
- Review canonicalization, root ownership, signature verification, identity and approval binding, SQLite claim and recovery, API authentication and worker isolation, SDK result semantics, report privacy, packaging and attestations. Reproduce negative tests on owned synthetic fixtures only.
- Recruit at least three distinct consenting independent users, using the [user acceptance guide](../guides/contribute.md). Have each perform clean installation, passing and finding fixtures, advisory interpretation and synthetic lifecycle. Record measured results and dissent, not simulated approval. Keep private evidence and consent outside Git.
- Maintain a defect log with fixed IDs, severity, reproduction, exact revision, repair, retest and residual assessment. No unresolved critical or high defect may be accepted by the review gate.

An external reviewer may produce an exact-candidate JSON document with schema aap-independent-review/1, source_commit, review_domains (cryptography, trust_boundaries, api_sdk, recovery, supply_chain all reviewed), threats keyed by every register ID (mitigated_with_evidence or reviewed_residual_accepted), participants (anonymous code Pnnn, consent true, all five named tasks passed), defects (Dnnn, severity, status), and boolean reviewer_attests_independence and reviewer_attests_real_consented_sessions. The reviewer must retain supporting evidence separately. Sign the exact bytes with Ed25519 over the ASCII domain AAP/independent-review/1 followed by a zero byte and the raw JSON. Supply raw 64-byte signature and independently authenticated raw 32-byte public key using --review, --signature and --reviewer-public-key. Never publish private notes or signing keys.

The tool validates structure, candidate binding and signature; a key supplied by the caller does not establish the reviewer's independence, authenticity of user research or approval authority. Consequently even a valid signature yields signed_review_verified_operator_trust_required, not independent acceptance. The --require-independent mode fails closed until an externally governed trust/approval process is established. This is intentional; do not bypass it or manufacture evidence for release. Public beta eligibility remains blocked.

## Remaining work

Independent full source review, full source branch coverage, multi-hour soak, user discovery, reviewer identity/trust governance and explicit maintainer-approved residual risk remain open. Review the [assessment status](../../spec/aap27/assessment-status.json), [system acceptance](system-acceptance.md), [deployment scope](deployment-portability.md) and [security hardening](security-hardening.md).

Recovery: the first AAP-27 run passed 278 of 279 tests but ChromeDriver session initialization timed out. Retry only a timed-out browser initialization once, terminate its isolated process group and retain every browser assertion. No test skip or required gate relaxation. A fresh successful CI run is required.

The second AAP-27 recovery run passed integrated tests and performance, but CPython 3.12 delivered no opcode events to the bounded coverage tracer. Enable opcode tracing on the active frame before installing the global trace function, then restore its flag on exit. The positive branch-hit requirement is preserved. Exact revision CI must confirm recovery.
