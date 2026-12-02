import json
import os
import sqlite3
import stat
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .domain import ApprovalAssessment, ApprovalReason
from .evidence import event, inspect_journal, GENESIS, MAX_EVENTS, ADAPTERS, VERSION as JOURNAL_VERSION

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-08"
VERSION = 1


def wall_time():
    return datetime.now(timezone.utc)


def stamp(value):
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("clock must be timezone aware")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _metadata(identity, human):
    revocations = [
        sorted(getattr(config, name))
        for config in (identity, human)
        for name in ("revoked_keys", "revoked_proofs", "revoked_subjects")
    ]
    return (stamp(identity.revocation_as_of), stamp(human.revocation_as_of),
            json.dumps(revocations, separators=(",", ":")))


def _safe_path(path, existing):
    path = Path(path).absolute()
    parent = path.parent.lstat()
    if path.parent.resolve(strict=True) != path.parent:
        raise OSError("canonical private directory required")
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise OSError("private directory required")
    if existing:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise OSError("private regular store required")
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(path) + suffix)
        try:
            info = sidecar.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise OSError("unsafe sidecar")
    return path


def _connect(path):
    connection = sqlite3.connect(Path(path).absolute().as_uri()+"?mode=rw", uri=True, timeout=2, isolation_level=None)
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        if connection.execute("PRAGMA trusted_schema").fetchone() != (0,):
            raise sqlite3.DatabaseError("trusted schema unavailable")
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1024*1024)
        connection.execute("PRAGMA busy_timeout=2000")
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA recursive_triggers=ON")
        if connection.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
            raise sqlite3.DatabaseError("unexpected journal mode")
        connection.execute("PRAGMA synchronous=FULL")
        if connection.execute("PRAGMA synchronous").fetchone()[0] != 2:
            raise sqlite3.DatabaseError("unexpected synchronization mode")
        if connection.execute("PRAGMA user_version").fetchone()[0] != VERSION:
            raise sqlite3.DatabaseError("unsupported store")
        return connection
    except BaseException:
        connection.close()
        raise


def _fresh(identity, human, now):
    return all(c.revocation_as_of <= now < c.revocation_expires_at for c in (identity, human))


def initialize(path, fingerprint, identity, human, clock=wall_time):
    try:
        now = clock()
        if not _fresh(identity, human, now):
            return ApprovalAssessment(ApprovalReason.STALE)
        path = _safe_path(path, False)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path, timeout=2, isolation_level=None)) as connection:
            if connection.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise sqlite3.DatabaseError("WAL unavailable")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("CREATE TABLE meta (id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL, actor_as_of TEXT NOT NULL, human_as_of TEXT NOT NULL, revocations TEXT NOT NULL, last_time TEXT NOT NULL)")
            connection.execute("CREATE TABLE consumed (approval_id TEXT PRIMARY KEY NOT NULL, request_id TEXT UNIQUE NOT NULL, request_digest TEXT NOT NULL, proof_digest TEXT NOT NULL, consumed_at TEXT NOT NULL, state TEXT NOT NULL CHECK(state='consumed_no_dispatch'))")
            connection.execute("INSERT INTO meta VALUES (1,?,?,?,?,?)",
                               (fingerprint, *_metadata(identity, human), stamp(now)))
            connection.execute("PRAGMA user_version=1")
            connection.commit()
        return ApprovalAssessment(ApprovalReason.READY)
    except (OSError, sqlite3.Error, ValueError):
        return ApprovalAssessment(ApprovalReason.STORE)


def refresh(path, fingerprint, identity, human, clock=wall_time):
    try:
        with closing(_connect(_safe_path(path, True))) as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute("SELECT fingerprint,actor_as_of,human_as_of,revocations,last_time FROM meta WHERE id=1").fetchone()
            now = clock()
            current = stamp(now)
            if previous is None:
                return ApprovalAssessment(ApprovalReason.STORE)
            if current < previous[4]:
                return ApprovalAssessment(ApprovalReason.CLOCK)
            if not _fresh(identity, human, now):
                return ApprovalAssessment(ApprovalReason.STALE)
            actor, approver, revocations = _metadata(identity, human)
            if fingerprint != previous[0]:
                if actor <= previous[1] or approver <= previous[2]:
                    return ApprovalAssessment(ApprovalReason.SNAPSHOT)
                old_sets = json.loads(previous[3])
                new_sets = json.loads(revocations)
                if len(old_sets) != 6 or not all(set(old) <= set(new) for old, new in zip(old_sets, new_sets)):
                    return ApprovalAssessment(ApprovalReason.SNAPSHOT)
            connection.execute("UPDATE meta SET fingerprint=?,actor_as_of=?,human_as_of=?,revocations=?,last_time=? WHERE id=1",
                               (fingerprint, actor, approver, revocations, current))
            connection.commit()
            return ApprovalAssessment(ApprovalReason.READY)
    except (OSError, sqlite3.Error, ValueError):
        return ApprovalAssessment(ApprovalReason.STORE)


def consume(path, fingerprint, claim, validate, clock=wall_time, before_commit=None, *, dispatch=False, adapter="direct", journal_pin=None):
    if dispatch and adapter not in ADAPTERS:
        return ApprovalAssessment(ApprovalReason.STORE)
    try:
        with closing(_connect(_safe_path(path, True))) as connection:
            connection.execute("BEGIN IMMEDIATE")
            meta = connection.execute("SELECT fingerprint,last_time FROM meta WHERE id=1").fetchone()
            if meta is None:
                return ApprovalAssessment(ApprovalReason.STORE)
            if meta[0] != fingerprint:
                return ApprovalAssessment(ApprovalReason.SNAPSHOT)
            start = clock()
            if stamp(start) < meta[1]:
                return ApprovalAssessment(ApprovalReason.CLOCK)
            if dispatch or journal_pin is not None:
                _journal_setup(connection)
                report = _journal_snapshot(connection)
                if report["assessment"]["status"] == "invalid":
                    return ApprovalAssessment(ApprovalReason.STORE)
                if journal_pin is not None and not _pin_matches(report, journal_pin):
                    return ApprovalAssessment(ApprovalReason.SNAPSHOT)
            assessment = validate(start)
            if assessment.reason is not ApprovalReason.VERIFIED or assessment.valid_until is None:
                if dispatch:
                    _journal_setup(connection)
                    _journal_budget(connection, 2)
                    _attempt(connection, claim[2], adapter, "attempt_denied", stamp(start))
                    connection.commit()
                return assessment
            end = clock()
            if end < start or stamp(end) < meta[1]:
                return ApprovalAssessment(ApprovalReason.CLOCK)
            if end >= assessment.valid_until:
                return ApprovalAssessment(ApprovalReason.TIME)
            approval_id, request_id, request_digest, proof_digest = claim
            prior = connection.execute("SELECT approval_id,request_id,request_digest,proof_digest FROM consumed WHERE approval_id=?",
                                       (approval_id,)).fetchone()
            if prior is not None:
                reason = ApprovalReason.ALREADY_CONSUMED if prior == claim else ApprovalReason.REPLAY
            elif connection.execute("SELECT 1 FROM consumed WHERE request_id=?", (request_id,)).fetchone():
                reason = ApprovalReason.REQUEST_CONFLICT
            else:
                connection.execute("INSERT INTO consumed VALUES (?,?,?,?,?,'consumed_no_dispatch')",
                                   (*claim, stamp(end)))
                reason = ApprovalReason.CONSUMED
                if dispatch:
                    connection.execute("CREATE TABLE IF NOT EXISTS synthetic_dispatch (request_id TEXT PRIMARY KEY REFERENCES consumed(request_id), state TEXT NOT NULL CHECK(state IN (\'pending\',\'succeeded\',\'unknown\')), receipt TEXT)")
                    connection.execute("INSERT INTO synthetic_dispatch VALUES (?,\'pending\',NULL)", (request_id,))
                    _journal_setup(connection)
                    _journal_budget(connection, 7)
                    attempt = _attempt(connection, request_digest, adapter, None, stamp(end))
                    connection.execute("INSERT INTO journal_claims VALUES (?,?)", (request_id, attempt))
                    reason = ApprovalReason.DISPATCH_CLAIMED
            if dispatch and reason is not ApprovalReason.DISPATCH_CLAIMED:
                _journal_setup(connection)
                _journal_budget(connection, 2)
                _attempt(connection, request_digest, adapter, "attempt_replayed", stamp(end))
            connection.execute("UPDATE meta SET last_time=? WHERE id=1", (stamp(end),))
            if before_commit is not None:
                before_commit()
            final = clock()
            if final < end:
                return ApprovalAssessment(ApprovalReason.CLOCK)
            if final >= assessment.valid_until:
                return ApprovalAssessment(ApprovalReason.TIME)
            connection.execute("UPDATE meta SET last_time=? WHERE id=1", (stamp(final),))
            connection.commit()
            return ApprovalAssessment(reason, assessment.valid_until if reason is ApprovalReason.DISPATCH_CLAIMED else None)
    except (OSError, sqlite3.Error, ValueError):
        return ApprovalAssessment(ApprovalReason.STORE)


def claim_dispatch(path, fingerprint, claim, validate, clock=wall_time, before_commit=None, *, adapter="direct", journal_pin=None):
    return consume(path, fingerprint, claim, validate, clock, before_commit, dispatch=True, adapter=adapter, journal_pin=journal_pin)


def finish_dispatch(path, request_id, state, receipt, *, journal_pin=None):
    if state not in {"succeeded", "unknown"} or receipt not in {"synthetic_read", "synthetic_write", "outcome_unknown"}:
        return False
    if (state == "unknown") != (receipt == "outcome_unknown"):
        return False
    try:
        with closing(_connect(_safe_path(path, True))) as connection:
            connection.execute("BEGIN IMMEDIATE")
            _journal_setup(connection)
            report = _journal_snapshot(connection)
            if report["assessment"]["status"] == "invalid" or (journal_pin is not None and not _pin_matches(report,journal_pin)):
                return False
            row = connection.execute("SELECT j.attempt,c.request_digest FROM journal_claims j JOIN consumed c ON c.request_id=j.request_id WHERE j.request_id=?", (request_id,)).fetchone()
            if row is None:
                return False
            updated = connection.execute(
                "UPDATE synthetic_dispatch SET state=?,receipt=? WHERE request_id=? AND state='pending'",
                (state, receipt, request_id))
            if updated.rowcount != 1:
                return False
            _append(connection, row[0], row[1], "dispatch_receipt", receipt, stamp(wall_time()))
            connection.commit()
            return True
    except (OSError, sqlite3.Error, ValueError):
        return False


def _journal_setup(connection):
    connection.execute("CREATE TABLE IF NOT EXISTS journal (sequence INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL UNIQUE)")
    connection.execute("CREATE TABLE IF NOT EXISTS journal_claims (request_id TEXT PRIMARY KEY REFERENCES consumed(request_id), attempt TEXT NOT NULL UNIQUE)")
    connection.execute("CREATE TRIGGER IF NOT EXISTS journal_no_replace BEFORE INSERT ON journal WHEN EXISTS(SELECT 1 FROM journal WHERE sequence=NEW.sequence OR digest=NEW.digest) BEGIN SELECT RAISE(ABORT,'append_only'); END")
    connection.execute("CREATE TRIGGER IF NOT EXISTS journal_claims_no_replace BEFORE INSERT ON journal_claims WHEN EXISTS(SELECT 1 FROM journal_claims WHERE request_id=NEW.request_id OR attempt=NEW.attempt) BEGIN SELECT RAISE(ABORT,'append_only'); END")
    for table in ("journal", "journal_claims"):
        for operation in ("UPDATE", "DELETE"):
            connection.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_no_{operation.lower()} BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'append_only'); END")


def _journal_budget(connection, required):
    count = connection.execute("SELECT count(*) FROM journal").fetchone()[0]
    has_dispatch = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='synthetic_dispatch'").fetchone()
    pending = connection.execute("SELECT count(*) FROM journal_claims j JOIN synthetic_dispatch d ON d.request_id=j.request_id WHERE d.state='pending'").fetchone()[0] if has_dispatch else 0
    if count + pending + required > MAX_EVENTS:
        raise ValueError("journal capacity")


def _append(connection, attempt, correlation, kind, detail, occurred_at):
    prior = connection.execute("SELECT sequence,digest FROM journal ORDER BY sequence DESC LIMIT 1").fetchone()
    sequence, previous = (prior[0] + 1, prior[1]) if prior else (1, GENESIS)
    if sequence > MAX_EVENTS:
        raise ValueError("journal capacity")
    item = event(sequence, attempt, correlation, kind, detail, occurred_at, previous)
    connection.execute("INSERT INTO journal VALUES (?,?,?)",
                       (sequence, json.dumps(item, sort_keys=True, separators=(",", ":")), item["event_digest"]))


def _attempt(connection, correlation, adapter, denial, occurred_at):
    attempt = uuid.uuid4().hex
    _append(connection, attempt, correlation, "adapter_ingress", adapter, occurred_at)
    if denial:
        _append(connection, attempt, correlation, denial, "rejected", occurred_at)
    else:
        for kind, detail in (("identity_verified", "verified"), ("policy_evaluated", "approval_required"),
                             ("approval_verified", "verified"), ("approval_consumed", "consumed"),
                             ("dispatch_claimed", "pending")):
            _append(connection, attempt, correlation, kind, detail, occurred_at)
    return attempt


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate journal field")
        result[key] = value
    return result


def _pin_matches(report, pin):
    if (type(pin) is not tuple or len(pin)!=2 or type(pin[0]) is not int
            or not 1 <= pin[0] <= MAX_EVENTS or type(pin[1]) is not str):
        return False
    events = report["events"]
    return len(events) >= pin[0] and events[pin[0]-1]["event_digest"] == pin[1]


def _journal_snapshot(connection):
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    events = []
    claims = {}
    legacy = connection.execute("SELECT count(*) FROM consumed").fetchone()[0]
    if ("journal" in tables) != ("journal_claims" in tables):
        raise ValueError("partial journal schema")
    if "synthetic_dispatch" in tables and "journal" not in tables:
        raise ValueError("missing dispatch journal")
    if "journal" in tables:
        if connection.execute("SELECT 1 FROM journal WHERE length(body)>4096 LIMIT 1").fetchone():
            raise ValueError("oversized journal row")
        for sequence, body, stored_digest in connection.execute("SELECT sequence,body,digest FROM journal ORDER BY sequence LIMIT ?", (MAX_EVENTS + 1,)):
            item = json.loads(body, object_pairs_hook=_unique_fields)
            if type(item) is not dict or item.get("sequence") != sequence or item.get("event_digest") != stored_digest:
                raise ValueError("journal row mismatch")
            events.append(item)
        mapped = connection.execute("SELECT count(*) FROM journal_claims").fetchone()[0]
        if mapped > MAX_EVENTS:
            raise ValueError("claim capacity")
        if "synthetic_dispatch" in tables:
            claims = {row[0]: tuple(row[1:]) for row in connection.execute(
                "SELECT j.attempt,c.request_digest,d.state,d.receipt FROM journal_claims j JOIN consumed c ON c.request_id=j.request_id JOIN synthetic_dispatch d ON d.request_id=j.request_id")}
        if "synthetic_dispatch" in tables and connection.execute("SELECT count(*) FROM synthetic_dispatch").fetchone()[0] != mapped:
            raise ValueError("unmapped dispatch state")
        if mapped != len(claims):
            raise ValueError("orphaned claim mapping")
        legacy -= len(claims)
    if legacy < 0:
        raise ValueError("invalid legacy count")
    result = inspect_journal(events, claims, legacy)
    return {"schema_version": JOURNAL_VERSION, "events": events, "assessment": result,
            "legacy_unobserved_count": legacy}


def export_journal(path):
    with closing(_connect(_safe_path(path, True))) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")
        result = _journal_snapshot(connection)
        connection.rollback()
        return result


def reconcile_journal(path, *, confirmed_quiescent=False):
    if confirmed_quiescent is not True:
        raise ValueError("operator quiescence confirmation required")
    with closing(_connect(_safe_path(path, True))) as connection:
        connection.execute("BEGIN IMMEDIATE")
        report = _journal_snapshot(connection)
        if report["assessment"]["status"] == "invalid":
            raise ValueError("invalid journal")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"journal_claims", "synthetic_dispatch"} <= tables:
            return 0
        pending = connection.execute(
            "SELECT d.request_id,j.attempt,c.request_digest FROM synthetic_dispatch d JOIN journal_claims j ON j.request_id=d.request_id JOIN consumed c ON c.request_id=d.request_id WHERE d.state='pending' ORDER BY j.attempt").fetchall()
        for request_id, attempt, correlation in pending:
            changed = connection.execute("UPDATE synthetic_dispatch SET state='unknown',receipt='outcome_unknown' WHERE request_id=? AND state='pending'", (request_id,))
            if changed.rowcount != 1:
                raise ValueError("reconciliation conflict")
            _append(connection, attempt, correlation, "dispatch_receipt", "outcome_unknown", stamp(wall_time()))
        connection.commit()
        return len(pending)
