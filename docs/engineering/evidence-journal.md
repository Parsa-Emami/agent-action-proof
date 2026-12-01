# AAP-11 — Local execution evidence journal

Baseline 3a7a7e8 (PR #19 merged, 122 tests and all checks green). Experimental synthetic scope only. M07 depends on M08 pure journal validation; offline verification still does not import persistence. No independent observer, signed checkpoint or production evidence guarantee.

## Event contract and atomicity

aap-local-journal/1 export includes ordered events and assessment. Each event has sequence (global contiguous integer), attempt (random 128-bit correlation for one attempt), correlation (request digest; pseudonymous, not anonymous), kind, fixed detail, occurred_at (UTC), previous_digest and event_digest. SHA-256 domain AAP/v1/journal-event, ASCII canonical profile, genesis zero digest. Per-attempt order plus global chain model causal precedence; no claim of distributed clock ordering.

Taxonomy: adapter_ingress (fixed adapter profile), identity_verified, policy_evaluated, approval_verified, approval_consumed, dispatch_claimed, dispatch_receipt, attempt_denied, attempt_replayed. Successful validation stages are recorded only after the combined identity/policy/approval validator succeeds; they are not independent observations. Rejected validation logs a generic denial, not invented stage results. Only attempts reaching the transactional claim path are recorded; malformed protocol/arguments, discovery, preclaim configuration mismatch, failed DB transactions, cancellation before call and standalone offline verification are not covered. Adapter ingress identifies the gateway-facing profile, not a verified client identity or client-side observation. No raw inputs, token, identities, approval IDs or tool arguments exported; request digest can still be linkable or vulnerable to guessing. Keep exports private.

Journal and journal_claims tables are additive, created within existing SQLite transaction; prior history never backfilled. Triggers reject normal UPDATE/DELETE, not privileged DB modification. Successful claim, consumption and all preceding journal stages commit together before adapter invocation; append failure rolls back. Receipt and terminal state commit together. Replay and rejection paths append distinct attempt records when the store is available. Global cap 10000 events; each pending claim reserves its terminal receipt slot; fail closed at cap, no rotation or deletion. AAP-12/22 must design archival and resource policy. No external restore detection.

## Audit and recovery

python3 -m aap export-journal --store private/approvals.db

Read transaction exports a consistent snapshot, compares row digest/sequence, hash links, duplicates, causal stage order, claim mapping and receipt state. locally_consistent is only local structural consistency; empty, legacy unobserved, pending and unknown outcomes are incomplete. Invalid event or inconsistent claim produces invalid; CLI suppresses event bodies for invalid report. Exit 3 for locally consistent/incomplete, 1 invalid, 4 operational error. No exit 0 security verdict. Unsigned checkpoint sequence/head digest supports future externally authenticated anchoring but cannot establish truncation/replacement detection by itself. Pending claims are reconciled as incomplete, never re-executed or guessed successful; unknown remains terminal. No automatic repair or external restore reconciliation. Legacy consumed rows counted as unobserved (including standalone AAP-08 consumption). Local owner and ordinary trusted filesystem assumed. AAP-12 independent signatures, full canonicalization and external anchor required; AAP-13 offline replay and independent expected scope remain open.

Tests: actual gateway journal, append-only triggers, missing/duplicate/tampered events, atomic rollback, pending/unknown outcomes, competing attempts, denied proof, legacy history and CLI. Review and production acceptance remain open.


## Additional recovery and consistency controls

Preclaim and receipt transactions inspect existing local journal structure before creating new claims or recording terminal receipts. INSERT OR REPLACE conflicts are explicitly rejected, including on connections without recursive triggers. Bounded export checks duplicate JSON fields, row length and orphan mappings; read transaction uses query_only. Corruption fails closed but privileged attackers can still rewrite tables, triggers and all local hashes.

After stopping **all** gateway processes using the store, the operator may explicitly run:

    python3 -m aap reconcile-journal --store private/approvals.db --confirm-quiescent

This action atomically converts journal-backed pending claims into terminal unknown outcomes and appends corresponding receipts, never executes tools or reopens grants. It is idempotent. Operator confirmation is not an OS process lock; concurrent live workers must be stopped first. Older unjournaled claims remain unobserved. No automatic external checkpoint reconciliation or claim of recovered success. Tests cover SQL replacement, corrupt journal, reserved terminal capacity and quiescent reconciliation.
