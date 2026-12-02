from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .contracts import (
    DEFAULT_LIMITS, ErrorCode, FoundationError, Limits,
    parse_config, parse_evidence, read_regular_file,
)
from .domain import (Inspection, InspectionStatus, PolicyContext, TrustConfig,
                     parse_identity_chain, utc, IdentityAssessment, IdentityReason)
from .trust import verify as verify_identity
from .policy import evaluate


class Reader(Protocol):
    def __call__(self, path: Path, limits: Limits) -> bytes: ...


class Parser(Protocol):
    def __call__(self, raw: bytes, limits: Limits) -> dict: ...


OPERATIONAL_CODES = frozenset({
    ErrorCode.INPUT_IO, ErrorCode.INPUT_CHANGED, ErrorCode.UNSUPPORTED_PLATFORM,
    ErrorCode.INTERNAL_ERROR,
})


@dataclass(frozen=True, slots=True)
class Inspector:
    reader: Reader = read_regular_file
    parser: Parser = parse_evidence

    def inspect(self, path: Path, config_path: Path | None = None) -> Inspection:
        try:
            limits = DEFAULT_LIMITS
            if config_path is not None:
                raw_config = self.reader(config_path, Limits(max_bytes=16_384))
                limits = parse_config(raw_config)
            self.parser(self.reader(path, limits), limits)
        except FoundationError as exc:
            status = (InspectionStatus.OPERATIONAL_ERROR if exc.code in OPERATIONAL_CODES
                      else InspectionStatus.INVALID_INPUT)
            return Inspection(status, exc.code)
        except Exception:
            return Inspection(InspectionStatus.OPERATIONAL_ERROR, ErrorCode.INTERNAL_ERROR)
        return Inspection(InspectionStatus.PARSED_UNVERIFIED, ErrorCode.FOUNDATION_ONLY)


def create_inspector() -> Inspector:
    return Inspector()


def assess_file(path: Path, expected_revision: str, expected_digest: str,
                config_path: Path | None = None):
    try:
        limits = DEFAULT_LIMITS
        if config_path is not None:
            limits = parse_config(read_regular_file(config_path, Limits(max_bytes=16_384)))
        context = PolicyContext.from_bytes(read_regular_file(path, limits), expected_revision,
                                           expected_digest, limits)
        return evaluate(context), None
    except FoundationError as exc:
        status = (InspectionStatus.OPERATIONAL_ERROR if exc.code in OPERATIONAL_CODES
                  else InspectionStatus.INVALID_INPUT)
        return None, Inspection(status, exc.code)
    except Exception:
        return None, Inspection(InspectionStatus.OPERATIONAL_ERROR, ErrorCode.INTERNAL_ERROR)


def assess_identity_file(path: Path, trust_path: Path, proof_path: Path, request_id: str,
                         reference_time: str):
    try:
        config = TrustConfig.from_bytes(read_regular_file(trust_path, Limits(max_bytes=131_072)))
        chain = parse_identity_chain(read_regular_file(proof_path, Limits(max_bytes=131_072)))
        now = utc(reference_time)
        context = PolicyContext.from_bytes(read_regular_file(path), config.policy_revision,
                                           config.policy_digest)
        request = next((r for r in context.requests if r.request_id == request_id), None)
        if request is None:
            return IdentityAssessment(IdentityReason.REQUEST_NOT_FOUND), None
        result = verify_identity(context, request, config, chain, now)
        if not result.identity_verified:
            return result, None
        decision = evaluate(context).decisions[context.requests.index(request)]
        return IdentityAssessment(result.reason, decision.policy_match, decision.approval_required), None
    except FoundationError as exc:
        status = (InspectionStatus.OPERATIONAL_ERROR if exc.code in OPERATIONAL_CODES
                  else InspectionStatus.INVALID_INPUT)
        return None, Inspection(status, exc.code)
    except Exception:
        return None, Inspection(InspectionStatus.OPERATIONAL_ERROR, ErrorCode.INTERNAL_ERROR)


def load_approval_inputs(path, trust_path, human_path, proof_path, grant_path):
    from .approval import ApprovalInputs, snapshot
    actor = read_regular_file(trust_path, Limits(max_bytes=131_072))
    human = read_regular_file(human_path, Limits(max_bytes=131_072))
    inputs = ApprovalInputs.from_bytes(
        read_regular_file(path), actor, human,
        read_regular_file(proof_path, Limits(max_bytes=131_072)),
        read_regular_file(grant_path, Limits(max_bytes=16_384)))
    return inputs, snapshot(actor, human)


def load_approval_configs(trust_path, human_path):
    from .approval import snapshot, compatible
    actor = read_regular_file(trust_path, Limits(max_bytes=131_072))
    human = read_regular_file(human_path, Limits(max_bytes=131_072))
    identity = TrustConfig.from_bytes(actor)
    approver = TrustConfig.from_bytes(human, purpose="approval")
    if not compatible(identity, approver):
        raise FoundationError(ErrorCode.INVALID_CONFIG)
    return snapshot(actor, human), identity, approver


def approval_error(exc):
    status = (InspectionStatus.OPERATIONAL_ERROR if not isinstance(exc, FoundationError)
              or exc.code in OPERATIONAL_CODES else InspectionStatus.INVALID_INPUT)
    code = exc.code if isinstance(exc, FoundationError) else ErrorCode.INTERNAL_ERROR
    return Inspection(status, code)


def assess_approval_at(inputs, request_id, reference_time):
    return inputs.assess(request_id, utc(reference_time))


def verify_evidence_files(snapshot_path, attestation_path, trust_path, anchor_path, snapshot=None):
    from datetime import datetime, timezone
    from .contracts import parse_object
    from .evidence import verify_attestation
    def read(path):
        return parse_object(read_regular_file(path))
    if snapshot is None:
        snapshot = read(snapshot_path)
    return verify_attestation(snapshot, read(attestation_path), read(trust_path), read(anchor_path),
                              datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))


REPLAY_VERSION = "aap-offline-replay/1"
SCOPE_VERSION = "aap-expected-replay-scope/1"
MAX_REPLAY_ATTEMPTS = 32


def replay_report(status, findings=(), limitations=(), attempts=(), integrity=False):
    return {"schema_version": "aap-replay-report/1", "status": status,
            "exit_code": {"invalid_input": 2, "operational_error": 4, "findings": 1,
                          "incomplete": 3, "replayed_consistent": 3}[status],
            "snapshot_integrity_verified": integrity,
            "independent_effects_verified": False, "dispatch_authorized": False,
            "findings": sorted(set(findings)), "limitations": sorted(set(limitations)),
            "attempts": list(attempts)}


def _shape(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError("invalid replay contract")


def _replay_hex(value, length):
    import re
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def _replay_digest(value):
    return type(value) is str and value.startswith("sha256:") and _replay_hex(value[7:], 64)


def _indexed(items, keys):
    if type(items) is not list or len(items) > MAX_REPLAY_ATTEMPTS:
        raise ValueError("replay attempt limit")
    result = {}
    for item in items:
        _shape(item, keys)
        attempt = item["attempt"]
        if not _replay_hex(attempt, 32) or attempt in result:
            raise ValueError("invalid or duplicate attempt")
        result[attempt] = item
    return result


def _historical(material, correlation, now, facts=None):
    import json
    from .domain import ApprovalReason, parse_identity_chain, parse_approval
    from .approval import ApprovalInputs
    from .canonical import digest
    _shape(material, ("request_id", "bundle", "identity_trust", "approval_trust",
                      "identity_proof", "approval_proof", "arguments"))
    request_id = material["request_id"]
    if type(request_id) is not str:
        raise ValueError("invalid request identifier")

    def raw(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

    identity = TrustConfig.from_bytes(raw(material["identity_trust"]))
    context = PolicyContext.from_bytes(raw(material["bundle"]), identity.policy_revision, identity.policy_digest)
    request = next((r for r in context.requests if r.request_id == request_id), None)
    if request is None or request.request_digest != correlation:
        return "archive_binding_mismatch", None, None, None
    proof = material["identity_proof"]
    if proof is None:
        return "identity_proof_missing", None, None, None
    chain = parse_identity_chain(raw(proof))
    result = verify_identity(context, request, identity, chain, now)
    if result.reason is IdentityReason.PROVIDER:
        return "provider_unavailable", None, None, None
    if not result.identity_verified:
        return "identity_rejected", None, None, None
    decision = evaluate(context).decisions[context.requests.index(request)]
    if not decision.policy_match or not decision.approval_required:
        return "policy_rejected", None, None, None
    expected_receipt = {"read-record": ("read", "synthetic_read"),
                        "write-record": ("write", "synthetic_write")}.get(request.tool_id)
    if (expected_receipt is None or request.tool_version != "1"
            or request.operation != expected_receipt[0] or request.target_id != "synthetic-record"
            or material["arguments"] != {"target": "synthetic-record"}
            or request.arguments_digest != digest("arguments", material["arguments"])):
        return "tool_binding_rejected", None, None, None
    if material["approval_proof"] is None or material["approval_trust"] is None:
        return "approval_proof_missing", None, None, None
    inputs = ApprovalInputs(context, identity, TrustConfig.from_bytes(raw(material["approval_trust"]), purpose="approval"),
                            chain, parse_approval(raw(material["approval_proof"])))
    assessment = inputs.assess(request_id, now)
    if assessment.reason is ApprovalReason.PROVIDER:
        return "provider_unavailable", None, None, None
    if assessment.reason is not ApprovalReason.VERIFIED:
        return "approval_rejected", None, None, None
    if facts is not None:
        facts.update(operation=request.operation, delegation_depth=len(chain))
    return "historical_match", inputs.grant.approval_id, request_id, expected_receipt[1]


def replay_bundle(bundle, scope, attestation, trust, anchor, *, _risk_context=None):
    from datetime import datetime
    from .canonical import evidence_digest
    from .evidence import verify_attestation
    try:
        _shape(bundle, ("schema_version", "snapshot", "archives"))
        _shape(scope, ("schema_version", "journal_id", "checkpoint_digest", "reference_time", "expected_attempts"))
        if bundle["schema_version"] != REPLAY_VERSION or scope["schema_version"] != SCOPE_VERSION:
            raise ValueError("unsupported replay version")
        if (type(anchor) is not dict or scope["journal_id"] != anchor.get("journal_id")
                or not _replay_digest(scope["checkpoint_digest"])
                or scope["checkpoint_digest"] != anchor.get("checkpoint_digest")):
            raise ValueError("scope anchor mismatch")
        expected = _indexed(scope["expected_attempts"], ("attempt", "correlation", "archive_digest"))
        archives = _indexed(bundle["archives"], ("attempt", "material"))
        for entry in expected.values():
            if not _replay_digest(entry["correlation"]) or (entry["archive_digest"] is not None
                    and not _replay_digest(entry["archive_digest"])):
                raise ValueError("invalid expected scope")
        utc(scope["reference_time"])
        integrity = verify_attestation(bundle["snapshot"], attestation, trust, anchor, scope["reference_time"])
        if not integrity["snapshot_integrity_verified"]:
            return replay_report("operational_error" if integrity["status"] == "operational_error" else "invalid_input",
                                 limitations=("attestation_not_verified",))
        attempts = {}
        for row in bundle["snapshot"]["events"]:
            attempts.setdefault(row["attempt"], []).append(row)
        if len(attempts) > MAX_REPLAY_ATTEMPTS:
            return replay_report("incomplete", limitations=("replay_attempt_limit",), integrity=True)
        findings, limitations, results = [], [], []
        if integrity["status"] != "anchored_snapshot":
            limitations.append("journal_incomplete")
        if not expected:
            limitations.append("empty_expected_scope")
        if expected.keys() - attempts.keys():
            limitations.append("expected_attempt_missing")
        if attempts.keys() - expected.keys():
            findings.append("unexpected_attempt")
        if archives.keys() - expected.keys():
            findings.append("unexpected_archive")
        consumed_grants, consumed_requests = set(), set()
        uncertain_history = bool(bundle["snapshot"]["legacy_unobserved_count"] or expected.keys() - attempts.keys())
        for ordinal, (attempt, rows) in enumerate(attempts.items(), 1):
            kinds = [row["kind"] for row in rows]
            claimed = "dispatch_claimed" in kinds
            recorded = ("claimed" if claimed else "replayed" if "attempt_replayed" in kinds else "denied")
            outcome = rows[-1]["detail"] if kinds[-1] == "dispatch_receipt" else "pending" if claimed else "not_claimed"
            local_findings, local_limits = [], []
            observed = "not_evaluated"
            facts = {}
            entry, archive = expected.get(attempt), archives.get(attempt)
            if any(datetime.fromisoformat(a["occurred_at"]) > datetime.fromisoformat(b["occurred_at"])
                   for a, b in zip(rows, rows[1:])):
                local_findings.append("causal_time_reversal")
            if entry is None or entry["correlation"] != rows[0]["correlation"]:
                local_findings.append("scope_correlation_mismatch")
            elif archive is None or entry["archive_digest"] is None:
                local_limits.append("historical_material_missing")
            elif evidence_digest("replay-material", archive["material"]) != entry["archive_digest"]:
                local_findings.append("archive_digest_mismatch")
            else:
                try:
                    now = datetime.fromisoformat(next((r["occurred_at"] for r in rows
                                      if r["kind"] == "dispatch_claimed"), rows[0]["occurred_at"]))
                    observed, grant_id, request_id, receipt = _historical(
                        archive["material"], rows[0]["correlation"], now, facts)
                    if observed == "provider_unavailable":
                        return replay_report("operational_error", limitations=("crypto_provider_unavailable",), integrity=True)
                    if observed.endswith("_missing"):
                        local_limits.append(observed)
                    elif observed == "archive_binding_mismatch":
                        local_findings.append(observed)
                    elif claimed and observed != "historical_match":
                        local_findings.append("recorded_claim_contradicted")
                    elif observed == "historical_match":
                        duplicate = grant_id in consumed_grants or request_id in consumed_requests
                        if claimed:
                            if duplicate:
                                local_findings.append("duplicate_consumption")
                            consumed_grants.add(grant_id)
                            consumed_requests.add(request_id)
                            if outcome not in ("pending", "outcome_unknown", receipt):
                                local_findings.append("receipt_operation_mismatch")
                        elif recorded == "replayed" and not duplicate:
                            if uncertain_history:
                                local_limits.append("replay_predecessor_unobserved")
                            else:
                                local_findings.append("replay_predecessor_missing")
                        elif recorded == "denied":
                            local_findings.append("recorded_denial_differs")
                    elif recorded == "replayed":
                        local_limits.append("replay_reason_unconfirmed")
                except (FoundationError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
                    observed = "historical_material_invalid"
                    local_limits.append(observed)
            if claimed and observed != "historical_match":
                uncertain_history = True
            if outcome in ("pending", "outcome_unknown"):
                local_limits.append("execution_outcome_unconfirmed")
            findings.extend(local_findings)
            limitations.extend(local_limits)
            if _risk_context is not None:
                _risk_context.append(facts if observed == "historical_match" else {})
            results.append({"ordinal": ordinal, "recorded": recorded, "reconstructed": observed,
                            "outcome": outcome, "findings": sorted(set(local_findings)),
                            "limitations": sorted(set(local_limits))})
        status = "findings" if findings else "incomplete" if limitations else "replayed_consistent"
        return replay_report(status, findings, limitations, results, integrity=True)
    except (FoundationError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        return replay_report("invalid_input", limitations=("invalid_replay_contract",))


def replay_files(bundle_path, scope_path, attestation_path, trust_path, anchor_path):
    from .contracts import parse_object
    try:
        documents = [parse_object(read_regular_file(path)) for path in
                     (bundle_path, scope_path, attestation_path, trust_path, anchor_path)]
        return replay_bundle(*documents)
    except FoundationError as exc:
        return replay_report("operational_error" if exc.code in OPERATIONAL_CODES else "invalid_input",
                             limitations=("replay_input_unavailable",))
    except Exception:
        return replay_report("operational_error", limitations=("replay_internal_error",))


RISK_VERSION = "aap-risk-assessment/1"
RISK_MODEL = "aap-risk-rules/1"


def _risk_catalog():
    return {
        "verified_identity": ("identity", 5, "Historical identity proof passed the configured verifier."),
        "identity_rejected": ("identity", 85, "Historical identity proof was rejected."),
        "synthetic_capability": ("capability", 5, "Only the fixed synthetic tool capability was reconstructed."),
        "tool_binding_rejected": ("capability", 90, "Exact tool, version, target or argument binding was rejected."),
        "read_operation": ("operation", 10, "Verified synthetic read operation."),
        "write_operation": ("operation", 40, "Verified synthetic mutation has higher inherent exposure than read."),
        "synthetic_target": ("target", 5, "Request targets only the fixed synthetic record."),
        "direct_identity": ("delegation", 5, "Verified identity chain has one link."),
        "delegated_identity": ("delegation", 25, "Verified chain has one delegation hop."),
        "extended_delegation": ("delegation", 45, "Verified chain has multiple delegation hops."),
        "approval_verified": ("approval", 5, "Bound historical approval passed verification."),
        "approval_rejected": ("approval", 90, "Historical approval proof was rejected."),
        "policy_rejected": ("authorization", 85, "Historical policy did not permit this approval-required path."),
        "historical_match": ("authorization", 5, "Historical checks matched under the archived inputs."),
        "anchored_integrity": ("evidence", 10, "Snapshot signatures and independent pin matched; effects are not independently proven."),
        "recorded_claim_contradicted": ("authorization", 100, "A recorded claim contradicts historical authorization checks."),
        "duplicate_consumption": ("approval", 100, "Multiple recorded claims reuse a grant or request identifier."),
        "receipt_operation_mismatch": ("evidence", 95, "Recorded receipt does not match the reconstructed operation."),
        "scope_correlation_mismatch": ("evidence", 95, "Attempt is not bound to the independently expected correlation."),
        "archive_digest_mismatch": ("evidence", 100, "Historical archive differs from its independent digest."),
        "archive_binding_mismatch": ("evidence", 95, "Archived request is not bound to the recorded correlation."),
        "unexpected_attempt": ("coverage", 90, "Journal includes an attempt outside the expected scope."),
        "unexpected_archive": ("coverage", 85, "Archive includes an attempt outside the expected scope."),
        "causal_time_reversal": ("evidence", 85, "Recorded times reverse within an attempt."),
        "recorded_denial_differs": ("authorization", 75, "Recorded denial differs from current historical reconstruction; cause is not established."),
        "replay_predecessor_missing": ("replay", 85, "Recorded replay has no reconstructed predecessor."),
        "replay_observed": ("replay", 50, "A recorded repeated attempt merits review even when no new claim occurred."),
        "denial_observed": ("authorization", 30, "Recorded denial did not claim dispatch."),
        "journal_incomplete": ("coverage", 70, "Journal is locally incomplete."),
        "empty_expected_scope": ("coverage", 70, "No independently expected attempts were specified."),
        "expected_attempt_missing": ("coverage", 75, "Expected attempt is missing."),
        "replay_attempt_limit": ("coverage", 70, "Attempt count exceeds the supported historical replay bound."),
        "historical_material_missing": ("coverage", 70, "Historical archive is unavailable or not independently pinned."),
        "historical_material_invalid": ("coverage", 75, "Historical material could not be interpreted."),
        "identity_proof_missing": ("identity", 75, "Historical identity proof is absent."),
        "approval_proof_missing": ("approval", 80, "Historical approval proof or trust snapshot is absent."),
        "execution_outcome_unconfirmed": ("evidence", 80, "Recorded execution outcome is pending or unknown."),
        "replay_predecessor_unobserved": ("replay", 70, "History is incomplete, so a replay predecessor cannot be established."),
        "replay_reason_unconfirmed": ("replay", 70, "Historical reason for a replay rejection is unconfirmed."),
        "context_unavailable": ("coverage", 70, "Verified operation, target or delegation context is unavailable."),
        "unknown_replay_signal": ("coverage", 85, "Replay emitted an unrecognized signal; model review is required."),
    }


def _risk_severity(score):
    if score is None:
        return "unassessed"
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "moderate"
    if score >= 20:
        return "low"
    return "minimal"


def _risk_factors(codes):
    catalog = _risk_catalog()
    normalized = {code if code in catalog else "unknown_replay_signal" for code in codes}
    return [{"code": code, "dimension": catalog[code][0], "score": catalog[code][1],
             "explanation": catalog[code][2]} for code in sorted(normalized)]


def _risk_summary(codes):
    factors = _risk_factors(codes)
    dimensions = {name: None for name in ("identity", "capability", "operation", "target",
                   "delegation", "approval", "evidence", "replay", "authorization", "coverage")}
    for factor in factors:
        name = factor["dimension"]
        dimensions[name] = max(dimensions[name] or 0, factor["score"])
    score = max((factor["score"] for factor in factors), default=None)
    return {"score": score, "severity": _risk_severity(score), "dimensions": dimensions, "factors": factors}


def _risk_from_replay(report, contexts):
    result = {"schema_version": RISK_VERSION, "model_version": RISK_MODEL,
              "source_status": report["status"], "exit_code": report["exit_code"],
              "snapshot_integrity_verified": report["snapshot_integrity_verified"],
              "independent_effects_verified": False, "dispatch_authorized": False,
              "score_is_probability": False, "attempts": [],
              "limitations": ["external_effects_not_independently_verified",
                              "heuristic_not_calibrated", "capture_coverage_not_proven"]}
    if report["status"] in ("invalid_input", "operational_error") or not report["snapshot_integrity_verified"]:
        result.update(status="not_assessed", confidence="unavailable", score=None, severity="unassessed",
                      dimensions=_risk_summary([])["dimensions"], factors=[],
                      review_priority="urgent" if report["status"] == "invalid_input" else "high",
                      limitations=result["limitations"] + ["verified_replay_unavailable"])
        return result
    if len(contexts) != len(report["attempts"]):
        return _risk_from_replay(replay_report("operational_error"), [])
    codes = {"anchored_integrity", *report["findings"], *report["limitations"]}
    for row, context in zip(report["attempts"], contexts):
        local = {"anchored_integrity", *row["findings"], *row["limitations"]}
        observed = row["reconstructed"]
        if observed == "historical_match":
            operation, depth = context.get("operation"), context.get("delegation_depth")
            if operation in ("read", "write") and type(depth) is int and 1 <= depth <= 8:
                local.update(("verified_identity", "synthetic_capability", "synthetic_target",
                              "approval_verified", "historical_match", operation + "_operation",
                              "direct_identity" if depth == 1 else "delegated_identity" if depth == 2 else "extended_delegation"))
            else:
                local.add("context_unavailable")
        elif observed != "not_evaluated":
            local.add(observed)
        else:
            local.add("context_unavailable")
        if row["recorded"] == "replayed":
            local.add("replay_observed")
        elif row["recorded"] == "denied":
            local.add("denial_observed")
        if row["outcome"] in ("pending", "outcome_unknown"):
            local.add("execution_outcome_unconfirmed")
        summary = _risk_summary(local)
        result["attempts"].append({"ordinal": row["ordinal"], **summary})
        codes.update(local)
    if not report["attempts"]:
        codes.add("context_unavailable")
    summary = _risk_summary(codes)
    unknown = any(f["code"] == "unknown_replay_signal" for f in summary["factors"])
    result["limitations"].extend(code for code in report["limitations"] if code in _risk_catalog())
    if unknown:
        result["limitations"].append("risk_model_signal_unknown")
    result["limitations"] = sorted(set(result["limitations"]))
    limited = bool(report["limitations"] or unknown or "context_unavailable" in codes
                   or report["findings"] or report["status"] != "replayed_consistent"
                   or any(not ctx for ctx in contexts))
    result.update(summary)
    result.update(status="assessed_limited" if limited else "assessed",
                  confidence="limited" if limited else "bounded_historical",
                  review_priority="urgent" if summary["score"] >= 90 else "high" if summary["score"] >= 70 else "routine")
    return result


def risk_bundle(bundle, scope, attestation, trust, anchor):
    contexts = []
    report = replay_bundle(bundle, scope, attestation, trust, anchor, _risk_context=contexts)
    return _risk_from_replay(report, contexts)


def risk_files(bundle_path, scope_path, attestation_path, trust_path, anchor_path):
    from .contracts import parse_object
    try:
        documents = [parse_object(read_regular_file(path)) for path in
                     (bundle_path, scope_path, attestation_path, trust_path, anchor_path)]
        return risk_bundle(*documents)
    except FoundationError as exc:
        return _risk_from_replay(replay_report("operational_error" if exc.code in OPERATIONAL_CODES else "invalid_input"), [])
    except Exception:
        return _risk_from_replay(replay_report("operational_error"), [])


def dashboard_trace_files(bundle_path, scope_path, attestation_path, trust_path, anchor_path):
    from .contracts import parse_object
    result = {"schema_version": "aap-dashboard-trace/1", "status": "unavailable",
              "exit_code": 4, "snapshot_integrity_verified": False,
              "independent_effects_verified": False, "dispatch_authorized": False,
              "event_count": 0, "events": [], "checkpoints": [], "truncated": False}
    try:
        docs = [parse_object(read_regular_file(path)) for path in
                (bundle_path, scope_path, attestation_path, trust_path, anchor_path)]
        replay = replay_bundle(*docs)
        result.update(status=replay["status"], exit_code=replay["exit_code"],
                      snapshot_integrity_verified=replay["snapshot_integrity_verified"])
        if not replay["snapshot_integrity_verified"]:
            return result
        rows = docs[0]["snapshot"]["events"]
        ordinals, predecessors = {}, {}
        for row in rows[:256]:
            attempt = row["attempt"]
            ordinal = ordinals.setdefault(attempt, len(ordinals) + 1)
            result["events"].append({"sequence": row["sequence"], "attempt": ordinal,
                                     "kind": row["kind"], "detail": row["detail"],
                                     "predecessor": predecessors.get(attempt)})
            predecessors[attempt] = row["sequence"]
        result["event_count"] = len(rows)
        result["truncated"] = len(rows) > 256
        result["checkpoints"] = [{"index": pair["checkpoint"]["payload"]["index"],
                                  "sequence": pair["checkpoint"]["payload"]["sequence"]}
                                 for pair in docs[2]["chain"]]
        return result
    except Exception:
        return {"schema_version": "aap-dashboard-trace/1", "status": "unavailable",
                "exit_code": 4, "snapshot_integrity_verified": False,
                "independent_effects_verified": False, "dispatch_authorized": False,
                "event_count": 0, "events": [], "checkpoints": [], "truncated": False}
