# Domain model and lifecycle (AAP-03 draft)

## Entities and trust

| Entity | Identity and responsibility |
|---|---|
| Actor / delegation | principal identifier and separately verified issuer, audience, expiry, delegated scope |
| Policy snapshot / rule | immutable revision and canonical digest; exact actor, tool/version, operation, target; deny wins |
| Action request | unique request ID plus actor, operation, target, arguments digest, policy digest, audience; canonical request digest |
| Approval grant | unique approval ID, authenticated human approver, exact request/actor/policy/audience binding, issuance/expiry, proof |
| Decision | allow/deny plus policy revision, reason, evidence and approval requirement |
| Reservation | durable unique approval consumption/dispatch intent; atomic transition with action claim |
| Event / receipt | ordered, correlated lifecycle event; independently authenticated observer receipt for claimed effect |
| Scope / checkpoint | independently trusted expected request IDs and sequence bounds, source identity, audience and signed checkpoint |
| Report | stable findings, coverage, assurance, limitations and status; not a permission token |

Input identifiers, digests and proof references are assertions until verified. Trust roots and expected audience/scope are supplied separately from evidence; an input may not register its own trusted key or set the verification clock. A proof reference resolves to a bounded artifact in a caller-selected local trust context, never a remote URL. Unresolved or unverified proof cannot authorize dispatch or establish clean evidence. The observer may still lie; a signature proves provenance/integrity, not truth. Redaction must preserve permitted binding digests without raw secrets; digest of low-entropy data may disclose guesses, so review privacy boundary before using actual arguments.

## Action transitions

| From | Event | To | Invariant |
|---|---|---|---|
| absent | requested | requested | unique ID and canonical request |
| requested | evaluated_deny | denied | no reservation or dispatch |
| requested | evaluated_allow | evaluated | policy and actor validated |
| evaluated | approval_required | waiting | approval required by policy |
| waiting | approval_rejected | denied | no dispatch |
| waiting | approval_reserved | reserved | matching verified grant; atomic single-use claim |
| evaluated (no approval) or reserved | dispatch_started | dispatching | atomic unique dispatch intent; approval if required consumed before adapter call |
| dispatching | effect_succeeded / effect_failed / effect_unknown | observed | authenticated receipt or explicit unknown; never infer success |
| denied / observed | closed | closed | terminal; unknown remains incomplete |
 
Approval lifecycle: issued -> reserved -> consumed; issued -> revoked or expired; reservation that cannot safely be completed -> invalidated, never reusable. Revocation or expiry before dispatch denies; after committed consumption it cannot retroactively undo an effect. AAP-04 must define the linearization point, transaction isolation and revocation race semantics. Record approval_consumed before dispatch_started for required approval; if interrupted, evidence is incomplete and cannot authorize a second attempt. No auto retry after uncertain effect. Idempotency is a separate request key and durable adapter contract, not deduced from a hash.

Evidence ordering: one strictly increasing contiguous sequence in declared scope, unique event IDs, previous digest chain, trusted signed terminal checkpoint and required request lifecycle events. A request can be denied safely and audited clean only if the evidence is verified and complete; denial itself is not a violation. Executed unauthorized action is a finding even if other evidence is missing. Illegal transitions, contradictory receipts, duplicate dispatch or missing required events are findings or incomplete according to the contract; malformed structural input is invalid. Never report clean with empty evidence, untrusted scope, missing terminal events or missing verification.

## Trust boundary work for AAP-04

Define verified identity and approval issuers, separation of duties, proof format, key rotation/revocation, canonical byte representation, event hashing and signed checkpoint protocol, external scope expectation, storage/atomicity, clock uncertainty, crash recovery, data retention, and adapter isolation. Keep policy decision and enforcement points separate. No real tool dispatch in MVP. Treat all stated design as draft, not a guarantee of runtime behavior.
