import re
from datetime import datetime
from .canonical import digest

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
