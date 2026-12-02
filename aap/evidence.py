import re
from datetime import datetime
from .canonical import digest, jcs_bytes, evidence_bytes, evidence_digest, verify_ed25519, CryptoUnavailable

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-11"
VERSION = "aap-local-journal/1"
GENESIS = "sha256:" + "0" * 64
MAX_EVENTS = 10000
ADAPTERS = frozenset({"local", "mcp", "openai", "anthropic", "langchain", "direct"})
KINDS = {
    "adapter_ingress": ADAPTERS,
    "identity_verified": {"verified"},
    "policy_evaluated": {"approval_required"},
    "approval_verified": {"verified"},
    "approval_consumed": {"consumed"},
    "dispatch_claimed": {"pending"},
    "dispatch_receipt": {"synthetic_read", "synthetic_write", "outcome_unknown"},
    "attempt_denied": {"rejected"},
    "attempt_replayed": {"rejected"},
}
FIELDS = {"sequence", "attempt", "correlation", "kind", "detail", "occurred_at",
          "previous_digest", "event_digest"}


def event(sequence, attempt, correlation, kind, detail, occurred_at, previous):
    payload = dict(sequence=sequence, attempt=attempt, correlation=correlation,
                   kind=kind, detail=detail, occurred_at=occurred_at, previous_digest=previous)
    return {**payload, "event_digest": digest("journal-event", payload)}


def inspect_journal(events, claims, legacy_count=0):
    issues = set()
    attempts = {}
    previous = GENESIS
    seen = set()
    if len(events) > MAX_EVENTS:
        return {"status": "invalid", "issues": ["event_limit"], "independently_verified": False}
    for index, item in enumerate(events, 1):
        if type(item) is not dict or set(item) != FIELDS:
            issues.add("invalid_event")
            continue
        try:
            valid = (type(item["sequence"]) is int and item["sequence"] == index
                     and type(item["attempt"]) is str and re.fullmatch("[a-f0-9]{32}", item["attempt"])
                     and type(item["correlation"]) is str and re.fullmatch("sha256:[a-f0-9]{64}", item["correlation"])
                     and item["kind"] in KINDS and item["detail"] in KINDS[item["kind"]]
                     and type(item["occurred_at"]) is str
                     and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}\+00:00", item["occurred_at"])
                     and datetime.fromisoformat(item["occurred_at"]).utcoffset() is not None
                     and type(item["event_digest"]) is str and re.fullmatch("sha256:[a-f0-9]{64}", item["event_digest"])
                     and type(item["previous_digest"]) is str and re.fullmatch("sha256:[a-f0-9]{64}", item["previous_digest"]))
            if not valid:
                issues.add("invalid_event")
                continue
            if item["previous_digest"] != previous:
                issues.add("chain_gap")
            payload = {k: v for k, v in item.items() if k != "event_digest"}
            if digest("journal-event", payload) != item["event_digest"]:
                issues.add("digest_mismatch")
            if item["event_digest"] in seen:
                issues.add("duplicate_event")
            seen.add(item["event_digest"])
            previous = item["event_digest"]
            attempts.setdefault(item["attempt"], []).append(item)
        except (ValueError, TypeError, KeyError, OverflowError):
            issues.add("invalid_event")
    incomplete = set()
    if not events:
        incomplete.add("empty_journal")
    if legacy_count:
        incomplete.add("legacy_history_unobserved")
    claimed = set()
    for attempt, rows in attempts.items():
        kinds = [row["kind"] for row in rows]
        if len({row["correlation"] for row in rows}) != 1:
            issues.add("correlation_mismatch")
        if len(set(kinds)) != len(kinds):
            issues.add("duplicate_stage")
        prefix = ["adapter_ingress"]
        success = prefix + ["identity_verified", "policy_evaluated", "approval_verified",
                            "approval_consumed", "dispatch_claimed"]
        if kinds == prefix + ["attempt_denied"] or kinds == prefix + ["attempt_replayed"]:
            continue
        if kinds == success or kinds == success + ["dispatch_receipt"]:
            claimed.add(attempt)
            if attempt not in claims:
                issues.add("claim_missing")
                continue
            correlation, state, receipt = claims[attempt]
            if correlation != rows[0]["correlation"]:
                issues.add("claim_binding_mismatch")
            if state == "pending" and kinds == success and receipt is None:
                incomplete.add("pending_outcome")
            elif (state in {"succeeded", "unknown"} and kinds == success + ["dispatch_receipt"]
                  and rows[-1]["detail"] == receipt
                  and ((state == "unknown") == (receipt == "outcome_unknown"))):
                if state == "unknown":
                    incomplete.add("unknown_outcome")
            else:
                issues.add("receipt_mismatch")
        else:
            issues.add("invalid_lifecycle")
    if set(claims) != claimed:
        issues.add("journal_claim_mismatch")
    return {"status": "invalid" if issues else "incomplete" if incomplete else "locally_consistent",
            "issues": sorted(issues | incomplete), "independently_verified": False,
            "event_count": len(events),
            "checkpoint": {"sequence": len(events), "digest": previous, "signed": False}}


ATTESTATION_VERSION = "aap-evidence-attestation/1"
MANIFEST_VERSION = "aap-evidence-manifest/1"
CHECKPOINT_VERSION = "aap-signed-checkpoint/1"
TRUST_VERSION_12 = "aap-evidence-trust/1"
ANCHOR_VERSION = "aap-external-anchor/1"
MAX_CHECKPOINTS = 64


class AttestationError(ValueError):
    pass


def _require(condition, reason):
    if not condition:
        raise AttestationError(reason)


def _exact(value, fields):
    _require(type(value) is dict and set(value) == set(fields), "invalid_contract")


def _hex(value, length):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def _hash(value):
    return type(value) is str and value.startswith("sha256:") and _hex(value[7:], 64)


def _identifier(value):
    return type(value) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value) is not None


def _timestamp(value):
    _require(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is not None, "invalid_time")
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        raise AttestationError("invalid_time") from None


def _count(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def _assess_events(events, legacy_count):
    claims = {}
    correlations = set()
    for row in events:
        _require(type(row) is dict and set(row) == FIELDS, "invalid_event")
        attempt, kind, correlation = row["attempt"], row["kind"], row["correlation"]
        _require(_hex(attempt, 32) and _hash(correlation) and type(kind) is str, "invalid_event")
        if kind == "dispatch_claimed":
            _require(attempt not in claims and correlation not in correlations, "duplicate_claim")
            correlations.add(correlation)
            claims[attempt] = (correlation, "pending", None)
        elif kind == "dispatch_receipt":
            _require(attempt in claims and claims[attempt][1] == "pending", "unexpected_receipt")
            receipt = row["detail"]
            _require(type(receipt) is str and receipt in ("synthetic_read", "synthetic_write", "outcome_unknown"), "invalid_receipt")
            claims[attempt] = (correlation, "unknown" if receipt == "outcome_unknown" else "succeeded", receipt)
    assessment = inspect_journal(events, claims, legacy_count)
    _require(assessment["status"] != "invalid", "invalid_journal")
    return assessment


def _events(snapshot):
    _exact(snapshot, ("schema_version", "events", "assessment", "legacy_unobserved_count"))
    _require(snapshot["schema_version"] == VERSION and type(snapshot["events"]) is list and len(snapshot["events"]) <= MAX_EVENTS, "invalid_snapshot")
    events = snapshot["events"]
    _require(_count(snapshot["legacy_unobserved_count"], 2**53-1), "invalid_snapshot")
    assessment = _assess_events(events, snapshot["legacy_unobserved_count"])
    _require(jcs_bytes(snapshot["assessment"]) == jcs_bytes(assessment), "snapshot_assessment_mismatch")
    return events, assessment


def _prefix(events, count):
    _require(_count(count, len(events)), "truncated_journal")
    return events[count-1]["event_digest"] if count else GENESIS


def manifest_payload(snapshot, journal_id, key_id, issued_at):
    events, assessment = _events(snapshot)
    _require(_identifier(journal_id) and _identifier(key_id), "invalid_identifier")
    _timestamp(issued_at)
    return dict(schema_version=MANIFEST_VERSION, algorithm="Ed25519", purpose="manifest",
                journal_id=journal_id, key_id=key_id, issued_at=issued_at, sequence=len(events),
                head=_prefix(events, len(events)), events_digest=evidence_digest("event-list", events),
                legacy_unobserved_count=snapshot["legacy_unobserved_count"], local_status=assessment["status"])


def checkpoint_payload(manifest, journal_id, key_id, issued_at, index, previous):
    _exact(manifest, ("payload", "signature"))
    p = manifest["payload"]
    _manifest_shape(p)
    _require(_hex(manifest["signature"], 128), "invalid_signature")
    _require(p["journal_id"] == journal_id and _identifier(key_id) and type(index) is int and 1 <= index <= MAX_CHECKPOINTS and _hash(previous), "invalid_checkpoint")
    _require(_timestamp(issued_at) >= _timestamp(p["issued_at"]), "invalid_time")
    return dict(schema_version=CHECKPOINT_VERSION, algorithm="Ed25519", purpose="checkpoint",
                journal_id=journal_id, key_id=key_id, issued_at=issued_at, index=index,
                sequence=p["sequence"], head=p["head"], previous_checkpoint_digest=previous,
                manifest_digest=evidence_digest("manifest-envelope", manifest))


def _manifest_shape(p):
    _exact(p, ("schema_version", "algorithm", "purpose", "journal_id", "key_id", "issued_at",
               "sequence", "head", "events_digest", "legacy_unobserved_count", "local_status"))
    _require(p["schema_version"] == MANIFEST_VERSION and p["algorithm"] == "Ed25519" and p["purpose"] == "manifest" and _identifier(p["journal_id"]) and _identifier(p["key_id"]) and _count(p["sequence"], MAX_EVENTS) and _hash(p["head"]) and _hash(p["events_digest"]) and _count(p["legacy_unobserved_count"], 2**53-1) and p["local_status"] in ("locally_consistent", "incomplete"), "invalid_manifest")
    _timestamp(p["issued_at"])


def _checkpoint_shape(p):
    _exact(p, ("schema_version", "algorithm", "purpose", "journal_id", "key_id", "issued_at",
               "index", "sequence", "head", "previous_checkpoint_digest", "manifest_digest"))
    _require(p["schema_version"] == CHECKPOINT_VERSION and p["algorithm"] == "Ed25519" and p["purpose"] == "checkpoint" and _identifier(p["journal_id"]) and _identifier(p["key_id"]) and type(p["index"]) is int and 1 <= p["index"] <= MAX_CHECKPOINTS and _count(p["sequence"], MAX_EVENTS) and all(_hash(p[k]) for k in ("head", "previous_checkpoint_digest", "manifest_digest")), "invalid_checkpoint")
    _timestamp(p["issued_at"])


def _trust(config, reference_time):
    _exact(config, ("schema_version", "journal_id", "as_of", "expires_at", "keys", "revoked_key_ids"))
    _require(config["schema_version"] == TRUST_VERSION_12 and _identifier(config["journal_id"]), "invalid_trust")
    now = _timestamp(reference_time)
    start, end = _timestamp(config["as_of"]), _timestamp(config["expires_at"])
    _require(start <= now < end and 0 < (end-start).total_seconds() <= 300, "stale_trust")
    _require(type(config["keys"]) is list and 2 <= len(config["keys"]) <= 64 and type(config["revoked_key_ids"]) is list and len(config["revoked_key_ids"]) <= 1000, "invalid_trust")
    revoked = config["revoked_key_ids"]
    _require(all(_identifier(k) for k in revoked) and len(set(revoked)) == len(revoked), "invalid_trust")
    keys, materials = {}, set()
    for key in config["keys"]:
        _exact(key, ("key_id", "role", "algorithm", "public_key", "not_before", "expires_at"))
        _require(_identifier(key["key_id"]) and key["role"] in ("manifest", "checkpoint") and key["algorithm"] == "Ed25519" and _hex(key["public_key"], 64), "invalid_trust_key")
        _require(key["key_id"] not in keys and key["public_key"] not in materials and _timestamp(key["not_before"]) < _timestamp(key["expires_at"]), "invalid_trust_key")
        keys[key["key_id"]] = key
        materials.add(key["public_key"])
    _require({k["role"] for k in keys.values()} == {"manifest", "checkpoint"}, "invalid_trust")
    return now, keys, set(revoked)


def _verify_envelope(envelope, purpose, now, keys, revoked):
    _exact(envelope, ("payload", "signature"))
    p = envelope["payload"]
    (_manifest_shape if purpose == "manifest" else _checkpoint_shape)(p)
    key = keys.get(p["key_id"])
    _require(key is not None and key["role"] == purpose and p["key_id"] not in revoked, "untrusted_signer")
    issued = _timestamp(p["issued_at"])
    _require(_timestamp(key["not_before"]) <= issued < _timestamp(key["expires_at"]) and issued <= now, "signer_time_invalid")
    _require(_hex(envelope["signature"], 128), "invalid_signature")
    _require(verify_ed25519(bytes.fromhex(key["public_key"]), evidence_bytes(purpose, p), bytes.fromhex(envelope["signature"])), "invalid_signature")
    return p


def verify_attestation(snapshot, attestation, trust, anchor, reference_time):
    try:
        events, assessment = _events(snapshot)
        now, keys, revoked = _trust(trust, reference_time)
        _exact(anchor, ("schema_version", "journal_id", "index", "sequence", "head", "checkpoint_digest"))
        _require(anchor["schema_version"] == ANCHOR_VERSION and anchor["journal_id"] == trust["journal_id"] and type(anchor["index"]) is int and 1 <= anchor["index"] <= MAX_CHECKPOINTS and _count(anchor["sequence"], MAX_EVENTS) and _hash(anchor["head"]) and _hash(anchor["checkpoint_digest"]), "invalid_anchor")
        _exact(attestation, ("schema_version", "chain"))
        chain = attestation["chain"]
        _require(attestation["schema_version"] == ATTESTATION_VERSION and type(chain) is list and len(chain) == anchor["index"], "anchor_chain_length_mismatch")
        previous, last_sequence, last_time = GENESIS, -1, None
        _require(len(events) == anchor["sequence"] and _prefix(events, len(events)) == anchor["head"], "anchor_journal_mismatch")
        for index, pair in enumerate(chain, 1):
            _exact(pair, ("manifest", "checkpoint"))
            m = _verify_envelope(pair["manifest"], "manifest", now, keys, revoked)
            c = _verify_envelope(pair["checkpoint"], "checkpoint", now, keys, revoked)
            issued = _timestamp(c["issued_at"])
            _require(m["journal_id"] == c["journal_id"] == anchor["journal_id"] and c["index"] == index and c["previous_checkpoint_digest"] == previous and c["manifest_digest"] == evidence_digest("manifest-envelope", pair["manifest"]), "checkpoint_binding_mismatch")
            _require(c["sequence"] == m["sequence"] and c["head"] == m["head"] and c["sequence"] > last_sequence and _prefix(events, c["sequence"]) == c["head"] and m["events_digest"] == evidence_digest("event-list", events[:c["sequence"]]), "prefix_mismatch")
            prefix_assessment = (assessment if c["sequence"] == len(events)
                                 and m["legacy_unobserved_count"] == snapshot["legacy_unobserved_count"]
                                 else _assess_events(events[:c["sequence"]], m["legacy_unobserved_count"]))
            _require(prefix_assessment["status"] == m["local_status"], "manifest_assessment_mismatch")
            manifest_time = _timestamp(m["issued_at"])
            _require(issued >= manifest_time and (last_time is None or manifest_time >= last_time), "checkpoint_time_order")
            _require(all(datetime.fromisoformat(row["occurred_at"]) <= manifest_time for row in events[:c["sequence"]]), "event_after_manifest")
            previous = evidence_digest("checkpoint-envelope", pair["checkpoint"])
            last_sequence, last_time = c["sequence"], issued
        _require(previous == anchor["checkpoint_digest"] and last_sequence == len(events), "anchor_checkpoint_mismatch")
        _require(m["legacy_unobserved_count"] == snapshot["legacy_unobserved_count"] and m["local_status"] == assessment["status"], "manifest_assessment_mismatch")
        return {"schema_version": "aap-crypto-assessment/1", "status": "anchored_snapshot" if assessment["status"] == "locally_consistent" else "anchored_incomplete", "reason": "valid_signatures_and_anchor", "snapshot_integrity_verified": True, "independent_effects_verified": False, "dispatch_authorized": False, "sequence": last_sequence}
    except CryptoUnavailable:
        return _attestation_failure("operational_error", "crypto_provider_unavailable")
    except AttestationError as exc:
        return _attestation_failure("invalid", str(exc))
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return _attestation_failure("invalid", "invalid_contract")


def _attestation_failure(status, reason):
    return {"schema_version": "aap-crypto-assessment/1", "status": status, "reason": reason,
            "snapshot_integrity_verified": False, "independent_effects_verified": False, "dispatch_authorized": False}
