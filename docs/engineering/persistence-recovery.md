# Persistence, transactions, concurrency and recovery

## Storage design

Proposed single-host SQLite via Python stdlib, local private directory (not network filesystem); offline verifier never requires a writable DB. Initial synthetic gateway schema design only: policy_snapshots(digest PK, revision, canonical_blob); grants(approval_id PK, bound_request_digest, state, expiry, revocation_epoch); requests(request_id PK, request_digest, policy_digest, state); dispatch_claims(request_id PK, approval_id UNIQUE nullable, claim_id UNIQUE, committed_at, outcome); events(scope_id, sequence PK composite, event_id UNIQUE, request_id FK, previous_digest, digest, canonical_blob); checkpoints(scope_id, sequence, digest, proof_ref); metadata(schema_version, store_epoch, revocation_epoch). Enforce foreign keys per connection and explicit state constraints, unique claims and idempotency by request ID plus canonical digest. Same request ID with different digest is conflict, not retry. No secrets in DB or logs. Use parameterized SQL, restrictive permissions, schema migrations backed up and tested; no manual deletion of consumed grants within active replay horizon.

SQLite WAL + synchronous FULL candidate; verify effective settings, local filesystem semantics, crash behavior and durability on supported platforms; no guarantee against storage/OS failure. Bounded busy timeout, single-writer transactions and no network/adapter call inside transaction. SQLite docs: [transactions](https://sqlite.org/lang_transaction.html), [WAL](https://sqlite.org/wal.html), [synchronous](https://www.sqlite.org/pragma.html#pragma_synchronous). Multi-host/distributed execution out of scope; PostgreSQL only after reviewed scaling requirement.

## Linearization protocol

1. Validate immutable normalized request, current policy, identity and grant outside transaction.
2. BEGIN IMMEDIATE; reread current policy/revocation epoch and authoritative time, check binding and state, reject expired/revoked/stale/duplicate; no dispatch on SQLITE_BUSY or write failure.
3. In same transaction atomically record request, unique dispatch claim, consumed approval (if required), decision and ordered approval/dispatch intent events. Advance event sequence and digest atomically. Commit is the authorization linearization point; rollback means no dispatch.
4. Only the worker that committed the unique claim may invoke the inert adapter; no worker may reclaim a committed pending claim after crash. Record a terminal observer receipt in a second transaction. If missing or failed to persist, mark outcome unknown/incomplete; never infer success.
5. Revocation serialized before claim blocks it; after commit cannot cancel already-authorized claim retroactively. Check freshness at commit authorization boundary; bound delay before dispatch, and if stale before invocation mark unexecuted/unknown and consume grant rather than reuse. Never promise exactly-once effects across storage and adapter. At-most-one dispatch attempt under assumed honest process/local durable store; independent receipt needed for outcome.

## Failure matrix

| Fault | State | Required recovery |
|---|---|---|
| Before commit / rollback | No committed claim | no dispatch; fresh explicit request permitted under current policy |
| Crash after commit before adapter | committed, outcome uncertain | quarantine claim, no retry, incomplete |
| Crash during/after adapter before receipt | committed, outcome uncertain | reconcile authenticated observer receipt, never retry automatically |
| Receipt conflicts or is missing | incomplete or finding | preserve evidence and investigation |
| DB locked/full/corrupt | operational error | fail closed, no dispatch; bounded recovery |
| Backup restore or rollback | potentially stale grant state | quarantine all dispatch, reconcile trusted external checkpoint/store epoch, do not resume until review |
| Clock rollback/stale revocation | unverifiable freshness | deny online, incomplete offline |
| Process cancellation/timeout | possible effect | mark unknown; no automatic retry |

Fault injection and concurrent worker tests must demonstrate exactly one successful reservation per grant, durable consumption on restart, no duplicate adapter invocation, no clean incomplete report and safe recovery from disk/full/lock/restore. AAP-04 design only; implementation and real crash tests AAP-08/11/22.
