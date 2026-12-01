# Draft v1 evidence and report contract

Status: 1.0-draft, not implemented; JSON Schema draft 2020-12. Existing check.py accepts the legacy unversioned PoC contract and MUST NOT be presented as a v1 verifier. No compatibility migration is automatic. AAP-04 reviews semantics; AAP-05/06 implement bounded parsing and validation, AAP-07–13 provenance, lifecycle and replay.

Schemas: [evidence](../../spec/aap03/evidence.schema.json), [report](../../spec/aap03/report.schema.json). [Example](../../spec/aap03/examples/evidence-incomplete.json) is intentionally incomplete; placeholder hashes and nonexistent proof are NOT verified. [Expected report](../../spec/aap03/examples/report-incomplete.json) is a design example, not an observed product output.

## Parsing and semantic rules

Strict UTF-8 JSON object, reject duplicate keys, invalid Unicode (including unpaired surrogates), non-finite numbers, unknown properties, unsupported versions, and non-integer numbers in this profile. Proposed limits: 2 MiB regular file read with bounded stream (not stat/read race), max nesting 32, max 1000 requests/approvals, max 10000 events and proof references, max 1000 rules, identifier length 128. Validate UTC timestamps (real calendar/time, no offset or fraction in draft). Reject oversized input before allocating unbounded structures; operational limits and special-file handling are reviewed in AAP-04/05. JSON Schema shape validation alone cannot establish cross-field equality, uniqueness across objects, valid calendar dates, completeness, cryptographic integrity or authenticity.

Canonicalization proposal: RFC 8785 JSON Canonicalization Scheme with integers only within +/- (2^53-1), Unicode scalar strings, no implicit normalization, duplicate keys rejected. Use vetted conforming implementation and golden cross-language vectors; algorithm and domain-separated hash preimages are AAP-04 ADR gate, not currently implemented. Hash format sha256: followed by 64 lowercase hex digits. Proposed preimages: policy object without its digest; request object without request_digest and containing policy_digest; event object without event_digest including previous_digest. Define genesis sentinel and signature/checkpoint domain separation before implementation. Proof references resolve through separate local trust config, not network. Independently configured trust anchors, expected source/scope/audience and reference time must agree with envelope. Input reference_time is a claim, not authoritative. Missing proof/scope cannot become verified by asserting flags. Policy rule exact match, no implicit wildcard; deny takes precedence; unknown tool or no matching allow denies. Verified approval must bind canonical request and policy, actor, audience, authorized distinct human approver and freshness; atomic reservation and consumption required. Event ordering and state transitions follow domain lifecycle. Never include raw arguments, tokens or credentials in this public evidence profile; digest privacy limitations reviewed before real integration.

## CLI and status

Proposed command: aap verify --input evidence.json --trust-config local-trust.json --reference-time UTC_TIMESTAMP. Paths are explicit local files. No network, no tool effects. Output JSON only to stdout; sanitized diagnostics to stderr. No raw input echoed. CLI and SDK share semantics.

| Status | Exit | Meaning |
|---|---|---|
| invalid_input | 2 | Malformed/unsupported input; no evaluation, no findings |
| findings | 1 | At least one established policy/integrity violation; coverage may be incomplete |
| incomplete | 3 | No established violation, but insufficient verified evidence, scope or terminal outcome |
| ok | 0 | Verified complete in declared trusted scope and no findings; not a universal security claim |
| operational_error | 4 | Verifier could not reliably finish due to local operational fault; no authoritative verdict |

Precedence: structural invalid -> invalid_input; fatal operational failure that makes evaluation unreliable -> operational_error; otherwise established findings -> findings even if coverage incomplete; otherwise incomplete/unverified -> incomplete; only verified complete -> ok. Do not report partial results as authoritative after fatal operational failure. Report findings sorted by request_id (missing first), code and event IDs; arrays deduplicated and sorted when order is not meaningful. Event order is preserved. No implicit current time or non-deterministic fields in canonical report. Limits/coverage/assurance are separate; status 1 does not certify completeness. Invalid/operational status does not need bundle_id if unavailable. Scope completeness is bounded by separately trusted expectation/checkpoint, not proof that no unobserved action happened.

Proposed finding codes: execution_outside_policy, actor_provenance_invalid, approval_missing, approval_binding_mismatch, approval_expired, approval_revoked, approval_reused, policy_revision_mismatch, event_integrity_invalid, illegal_transition, duplicate_dispatch. Limitations use codes such as missing_trusted_checkpoint, missing_terminal_event, unverified_proof, outcome_unknown. AAP-04/06 will finalize registry, severity and status cross-field constraints. Do not interpret a structural example as a valid signature or a runtime-tested contract.

## Verification

Run python3 -m unittest discover -s tests -v for draft document integrity and example shape checks. The dependency-free test helper intentionally supports only schema constructs used in these fixtures and is NOT a production JSON Schema validator. Full standards-conformant schema validation, semantic tests, canonical golden vectors, mutation tests and CLI behavior belong to implementation gates. The draft schemas and requirements remain subject to actual user discovery and architecture review.
