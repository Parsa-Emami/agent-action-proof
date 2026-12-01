# AAP-06 — Strict contract and deterministic policy assessment

Baseline 54bd780; PR #14 merged after 42 tests and all checks passed. Experimental implementation; discovery, architecture approval and AAP-02 scope review remain open.

## Runtime contract

The two checked-in AAP-03 schemas are embedded in contracts.py and equality-tested against their sources. The validator implements all keywords actually used by those two schemas (local refs, strict types, bounds, pattern, required/unknown properties, arrays, uniqueness, const/enum, conditional/allOf and UTC date validation). It is a fixed-profile validator, not a general JSON Schema 2020-12 implementation or certified standards conformance; arbitrary schemas and remote references are unsupported. AAP-05 parser limits and stricter integer/Unicode profile remain. No new dependency. Invalid input is rejected before policy assessment. Semantic validation adds unique record IDs/sequences, actor uniqueness, declared scope membership, approval interval and sequence bounds. Missing observations, proof authenticity, event lifecycle, full cross-reference and integrity verification remain AAP-07–13; do not mistake structural checks for evidence verification.

## Evaluation

PolicyContext is constructed from bounded bytes and separately supplied expected policy revision and digest. Immutable rule/request claims; exact actor, tool, version, operation and target; no wildcard/substrings; default deny; deny precedence; conflicting allow/deny reported; any matching allow requiring approval makes approval required; conflicting approval requirements flagged. Revision/digest/audience mismatch denies the claim. Digest equality is a string binding check only: canonical digest recomputation and verified trust configuration remain future phases. Input scope audience is also an unverified claim, not a trusted identity context. No identity/approval booleans accepted by schema; no dispatch functionality, no authorization token, no effect claims. Direct Python callers must use PolicyContext.from_bytes; the typed model is not a trust boundary.

    python3 -m aap evaluate-policy --input spec/aap03/examples/evidence-incomplete.json --expected-revision r1 --expected-digest sha256:1111111111111111111111111111111111111111111111111111111111111111

Output schema aap-policy-assessment/1, exit 3 for all evaluated claims, including deny; 2 invalid input, 4 operational failure (same fixed error envelope as inspect). Decisions use sorted request ordinal, fixed reason, count, approval flag, conflict and dispatch_authorized false. No identifiers, raw input, digest or exception text in report. No ok/verified output. inspect retains AAP-05 lexical-only behavior; check.py and engine.py remain unchanged.

## Testing and replay

    python3 -m unittest discover -s tests -v
    python3 scripts/compare_policy.py
    python3 scripts/check_dependencies.py

Golden vectors, strict contract equality, negative structural/semantic mutations, conditional report rules, all permutations of deny/allow rules, 200 seeded exact-match property trials, redaction, missing evidence and CLI integration. These are deterministic generative/input mutation tests, not Hypothesis or code-mutation testing. Full standards validator comparison, independent review, resource sandbox and multi-platform testing remain open.

The replay script converts all 16 synthetic AAP-02 legacy scenarios into claimed request/policy envelopes (or rejects malformed legacy shape). It intentionally does not import self-asserted approval/identity/execution flags as trusted evidence. C11/C12/C16 are rejected; C15 denies revision mismatch; C10 has missing request; C02/C03/C13 no match; C04/C05/C06/C07/C08/C14 require approval; C01/C09 match claims only. These expected intermediate outcomes are asserted by tests, not end-to-end security verdicts. C09 cannot establish identity; lifecycle and actual effects are unverified. Legacy corpus and baseline expectations are preserved; do not count partial policy results as closed audit findings.

AAP-06 acceptance remains partial until exact hosted CI and merge, independent specification/architecture review and future trust/approval/evidence gates. No release or repository protection changes.
