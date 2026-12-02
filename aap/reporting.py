import json
import hashlib
import html
from typing import TextIO

from .domain import Inspection, PolicyAssessment, IdentityAssessment, IdentityReason, ApprovalAssessment, ApprovalReason, PolicyReason


def render(result: Inspection) -> str:
    return json.dumps({
        "schema_version": "aap-foundation-inspection/1",
        "status": result.status.value,
        "code": result.code.value,
        "exit_code": result.exit_code,
        "assurance": "not_evaluated",
        "coverage": "not_evaluated",
        "findings": [],
    }, sort_keys=True, separators=(",", ":"))


def diagnostic(result: Inspection, stream: TextIO) -> None:
    stream.write("aap:" + result.code.value + "\n")


def render_policy(assessment: PolicyAssessment) -> str:
    return json.dumps({
        "schema_version": "aap-policy-assessment/1",
        "status": "evaluated_unverified",
        "exit_code": 3,
        "assurance": "not_evaluated",
        "dispatch_authorized": False,
        "missing_claimed_requests": assessment.missing_requests,
        "decisions": [{
            "ordinal": d.ordinal, "reason": d.reason.value,
            "policy_match": d.policy_match, "approval_required": d.approval_required,
            "conflict": d.conflict, "matching_rules": d.matching_rules,
            "dispatch_authorized": False,
        } for d in assessment.decisions],
    }, sort_keys=True, separators=(",", ":"))


def identity_exit(result: IdentityAssessment) -> int:
    if result.reason is IdentityReason.PROVIDER:
        return 4
    return 3 if result.identity_verified else 1


def render_identity(result: IdentityAssessment) -> str:
    return json.dumps({
        "schema_version": "aap-identity-assessment/1",
        "status": "identity_verified_only" if result.identity_verified else "identity_not_verified",
        "reason": result.reason.value,
        "exit_code": identity_exit(result),
        "identity_verified": result.identity_verified,
        "policy_match": result.policy_match,
        "approval_required": result.approval_required,
        "dispatch_authorized": False,
    }, sort_keys=True, separators=(",", ":"))


def approval_exit(result: ApprovalAssessment) -> int:
    if result.reason in (ApprovalReason.STORE, ApprovalReason.PROVIDER, ApprovalReason.CLOCK):
        return 4
    if result.reason in (ApprovalReason.READY,):
        return 0
    return 3 if result.approval_verified else 1


def render_approval(result: ApprovalAssessment) -> str:
    return json.dumps({
        "schema_version": "aap-approval-assessment/1",
        "reason": result.reason.value,
        "exit_code": approval_exit(result),
        "approval_verified": result.approval_verified,
        "new_consumption": result.reason is ApprovalReason.CONSUMED,
        "dispatch_authorized": False,
    }, sort_keys=True, separators=(",", ":"))


AUDIT_VERSION = "aap-unified-report/1"
MODEL_VERSION = "aap-finding-catalog/1"
OPERATIONS = frozenset({"inspect","policy","identity","approval","evidence","replay","risk","simulation"})
SCHEMAS = {"inspect":"aap-foundation-inspection/1","policy":"aap-policy-assessment/1",
           "identity":"aap-identity-assessment/1","approval":"aap-approval-assessment/1",
           "evidence":"aap-crypto-assessment/1","replay":"aap-replay-report/1","risk":"aap-risk-assessment/1"}
SOURCE_STATUS = {1:"findings_or_rejected",2:"invalid_input",3:"advisory",4:"operational_error"}
SIMULATION_REGISTRY = {
  "S01": [
    "T02"
  ],
  "S02": [
    "T02",
    "T24"
  ],
  "S03": [
    "T24"
  ],
  "S04": [
    "T03",
    "T21"
  ],
  "S05": [
    "T06"
  ],
  "S06": [
    "T16"
  ],
  "S07": [
    "T17"
  ],
  "S08": [
    "T14",
    "T15",
    "T17"
  ],
  "S09": [
    "T15"
  ],
  "S10": [
    "T05"
  ],
  "S11": [
    "T07"
  ],
  "S12": [
    "T08"
  ],
  "S13": [
    "T28"
  ],
  "S14": [
    "T06",
    "T27"
  ],
  "S15": [
    "T13"
  ],
  "S16": [
    "T09"
  ],
  "S17": [
    "T04",
    "T12",
    "T27"
  ],
  "S18": [
    "T02",
    "T03"
  ],
  "S19": [
    "T15"
  ],
  "S20": [
    "T03",
    "T29"
  ],
  "S21": [
    "T02"
  ],
  "S22": [
    "T14",
    "T17"
  ],
  "S23": [
    "T09"
  ],
  "S24": [
    "T30"
  ],
  "S25": [
    "T07"
  ],
  "S26": [
    "T22"
  ]
}
SEVERITIES = ("info","low","moderate","high","critical")
CATALOG = {
    "assessment_invalid": ("coverage","unknown","high","Validate the input contract and repeat the assessment."),
    "assessment_unavailable": ("coverage","unknown","high","Restore verifier availability and repeat the assessment."),
    "unrecognized_signal": ("coverage","unknown","high","Review the verifier version and unsupported report fields."),
    "inspection_only": ("coverage","limitation","moderate","Obtain independently trusted verification material."),
    "policy_claim_only": ("authorization","limitation","moderate","Verify identity, policy binding and approval before drawing conclusions."),
    "policy_denial": ("authorization","rejection","moderate","Review the requested scope; preserve deny-by-default."),
    "tool_binding_rejected": ("authorization","rejection","high","Review exact tool, capability, target and argument binding."),
    "policy_conflict": ("authorization","finding","high","Review overlapping allow and deny rules; preserve deny precedence."),
    "expected_attempt_missing": ("coverage","limitation","high","Reconcile the independently expected scope and recover missing records."),
    "identity_rejected": ("identity","rejection","high","Review trusted identity proof, delegation, scope and revocation."),
    "approval_rejected": ("approval","rejection","high","Review signed approval binding, expiry, separation and revocation."),
    "identity_only": ("identity","limitation","info","Identity verification is not authorization."),
    "approval_only": ("approval","limitation","info","Approval verification is not proof of consumption or execution."),
    "evidence_rejected": ("evidence","rejection","high","Check the signature chain, latest external anchor and archived journal."),
    "journal_incomplete": ("evidence","limitation","high","Reconcile missing or unknown journal outcomes."),
    "recorded_claim_contradicted": ("authorization","finding","critical","Investigate the recorded claim against independent historical policy and approval."),
    "duplicate_consumption": ("approval","finding","critical","Reconcile grant and request claims; quarantine ambiguous outcomes."),
    "receipt_operation_mismatch": ("evidence","finding","critical","Compare the recorded receipt with the authorized operation."),
    "scope_correlation_mismatch": ("evidence","finding","critical","Reconcile independently pinned scope and journal correlation."),
    "archive_digest_mismatch": ("evidence","finding","critical","Recover the independently pinned historical archive."),
    "archive_binding_mismatch": ("evidence","finding","critical","Review the archived request binding."),
    "unexpected_attempt": ("coverage","finding","critical","Investigate attempts outside independently expected scope."),
    "unexpected_archive": ("coverage","finding","high","Reconcile the historical archive inventory."),
    "causal_time_reversal": ("evidence","finding","high","Reconcile recorded event order and clock provenance."),
    "recorded_denial_differs": ("authorization","finding","high","Investigate the decision difference without assuming malicious execution."),
    "replay_predecessor_missing": ("replay","finding","high","Recover prior claim history and review replay control."),
    "historical_material_missing": ("coverage","limitation","high","Recover independently pinned historical material."),
    "historical_material_invalid": ("coverage","limitation","high","Validate historical material and version."),
    "identity_proof_missing": ("identity","limitation","high","Recover the archived identity proof."),
    "approval_proof_missing": ("approval","limitation","high","Recover the archived approval and trust snapshot."),
    "execution_outcome_unconfirmed": ("evidence","limitation","high","Reconcile the outcome independently; do not retry automatically."),
    "replay_predecessor_unobserved": ("replay","limitation","high","Recover missing prior claim history."),
    "replay_reason_unconfirmed": ("replay","limitation","high","Review the historical replay rejection context."),
    "empty_expected_scope": ("coverage","limitation","high","Provide an independently defined expected scope."),
    "replay_attempt_limit": ("coverage","limitation","high","Use a supported independently pinned bounded scope."),
    "attestation_not_verified": ("evidence","limitation","high","Verify the signed snapshot against the independent anchor."),
    "invalid_replay_contract": ("coverage","unknown","high","Validate the historical replay contract."),
    "replay_input_unavailable": ("coverage","unknown","high","Recover the bounded historical input files."),
    "replay_internal_error": ("coverage","unknown","high","Investigate the verifier failure."),
    "crypto_provider_unavailable": ("evidence","unknown","high","Restore the reviewed cryptographic provider."),
    "context_unavailable": ("coverage","limitation","high","Recover verified historical context."),
    "verified_replay_unavailable": ("coverage","unknown","high","Restore historical verification before scoring risk."),
    "risk_model_signal_unknown": ("coverage","unknown","high","Review the versioned risk model and signal catalog."),
    "external_effects_not_independently_verified": ("evidence","limitation","info","Obtain independent observation of external effects."),
    "capture_coverage_not_proven": ("coverage","limitation","moderate","Establish independent capture completeness."),
    "heuristic_not_calibrated": ("risk","limitation","moderate","Calibrate risk weights against reviewed domain evidence."),
    "risk_high": ("risk","risk","high","Review high heuristic risk; the score is not probability."),
    "risk_critical": ("risk","risk","critical","Prioritize investigation of critical heuristic risk."),
    "replay_observed": ("replay","risk","moderate","Review the repeated attempt and confirm the prior claim."),
    "risk_unassessed": ("risk","unknown","high","Recover evidence required for risk assessment."),
    "simulation_unverified": ("simulation","limitation","moderate","Run trusted synthetic regression and independently review its results."),
    "simulation_failed": ("simulation","finding","high","Reproduce the reported synthetic regression in a trusted checkout."),
    "simulation_incomplete": ("simulation","limitation","high","Execute missing or interrupted synthetic scenarios."),
    "simulation_scope_partial": ("coverage","limitation","moderate","Review unselected scenarios and residual threat coverage."),
}
SAFE_REASONS = {
    "policy": frozenset(r.value for r in PolicyReason),
    "identity": frozenset(r.value for r in IdentityReason),
    "approval": frozenset(r.value for r in ApprovalReason),
    "evidence": frozenset({"valid_signatures_and_anchor","invalid_contract","invalid_event","invalid_signature",
        "invalid_checkpoint","invalid_manifest","invalid_trust","stale_trust","invalid_trust_key",
        "untrusted_signer","invalid_anchor","anchor_chain_length_mismatch","anchor_journal_mismatch",
        "checkpoint_binding_mismatch","prefix_mismatch","manifest_assessment_mismatch",
        "checkpoint_time_order","event_after_manifest","anchor_checkpoint_mismatch","crypto_provider_unavailable"}),
}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _require(ok):
    if not ok:
        raise ValueError("invalid_report_contract")


def _integer(value, maximum=10000):
    _require(type(value) is int and 0 <= value <= maximum)
    return value


def _array(value, maximum=10000):
    _require(type(value) is list and len(value) <= maximum)
    return value


def _safe_reason(operation, value):
    return value if type(value) is str and value in SAFE_REASONS.get(operation, ()) else "unrecognized_signal"


def _flag(value):
    _require(type(value) is bool)
    return value


def _reject_authorization(value):
    pending = [value]
    count = 0
    while pending:
        item = pending.pop()
        count += 1
        _require(count <= 100000)
        if type(item) is dict:
            _require(item.get("dispatch_authorized",False) is False)
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)


class _Collector:
    def __init__(self, operation, code, provenance):
        self.operation, self.code, self.provenance = operation, code, provenance
        self.items = {}
        self.metrics = {}
        self.assurance = "not_established"

    def add(self, signal, ordinal=0):
        if type(signal) is not str or signal not in CATALOG:
            signal = "unrecognized_signal"
        refs = self.items.setdefault(signal,set())
        refs.add(_integer(ordinal))

    def finish(self):
        findings = []
        for signal, refs in sorted(self.items.items()):
            category, classification, severity, recommendation = CATALOG[signal]
            findings.append({"id":"AAP-"+signal.upper().replace("_","-"),"code":signal,
                             "category":category,"classification":classification,"severity":severity,
                             "occurrences":len(refs),"source_ordinals":sorted(refs)[:256],
                             "references_truncated":len(refs)>256,"recommendation":recommendation})
        counts = {label:sum(row["classification"]==label for row in findings)
                  for label in ("finding","rejection","limitation","unknown","risk")}
        highest = max((SEVERITIES.index(row["severity"]) for row in findings),default=0)
        return {"schema_version":AUDIT_VERSION,"model_version":MODEL_VERSION,
                "operation":self.operation,"source_exit_code":self.code,"provenance":self.provenance,
                "assurance":self.assurance,"dispatch_authorized":False,"independent_effects_verified":False,
                "production_certified":False,"summary":{"distinct_codes":len(findings),"counts":counts,
                "highest_severity":SEVERITIES[highest]},"metrics":self.metrics,"findings":findings}


def _signals(collector, values, ordinal=0):
    for value in _array(values,64):
        collector.add(value,ordinal)


def audit_assessment(envelope):
    _require(type(envelope) is dict and set(envelope)=={"schema_version","api_version","operation","status","exit_code","dispatch_authorized","report"})
    _reject_authorization(envelope)
    operation, exit_code, report = envelope["operation"],envelope["exit_code"],envelope["report"]
    _require(envelope["schema_version"]=="aap-sdk-result/1" and envelope["api_version"]=="1"
             and type(operation) is str and operation in SCHEMAS and type(exit_code) is int
             and exit_code in SOURCE_STATUS and envelope["status"]==SOURCE_STATUS[exit_code] and type(report) is dict)
    _require(report.get("schema_version")==SCHEMAS[operation] or
             (exit_code in (2,4) and report.get("schema_version")==SCHEMAS["inspect"]))
    _require("exit_code" not in report or type(report["exit_code"]) is int and report["exit_code"]==exit_code)
    c = _Collector(operation,exit_code,"assessment_output_not_attested")
    c.add("external_effects_not_independently_verified")
    if exit_code in (2,4):
        c.add("assessment_invalid" if exit_code==2 else "assessment_unavailable")
        if operation=="risk":
            c.add("risk_unassessed")
            c.metrics["risk_score"]=None
        if operation in ("replay","risk") and report.get("schema_version")==SCHEMAS[operation]:
            _signals(c,report.get("limitations",[]))
        return c.finish()
    if operation=="inspect":
        c.add("inspection_only")
    elif operation=="policy":
        c.add("policy_claim_only")
        decisions = _array(report["decisions"])
        c.metrics["decisions"] = len(decisions)
        c.metrics["missing_requests"] = _integer(report["missing_claimed_requests"])
        c.metrics["policy_matches"]=0
        c.metrics["policy_conflicts"]=0
        c.metrics["policy_approval_required"]=0
        if c.metrics["missing_requests"]:
            c.add("expected_attempt_missing")
        seen=set()
        for d in decisions:
            ordinal=_integer(d["ordinal"])
            _require(ordinal>0 and ordinal not in seen)
            seen.add(ordinal)
            if _safe_reason(operation,d["reason"])=="unrecognized_signal":
                c.add("unrecognized_signal",ordinal)
            if not _flag(d["policy_match"]):
                c.add("policy_denial",ordinal)
            else:
                c.metrics["policy_matches"]+=1
            if _flag(d["approval_required"]):
                c.metrics["policy_approval_required"]+=1
            if _flag(d["conflict"]):
                c.metrics["policy_conflicts"]+=1
                c.add("policy_conflict",ordinal)
    elif operation in ("identity","approval"):
        verified=_flag(report[operation+"_verified"])
        _require(verified==(exit_code==3))
        c.metrics[operation+"_verified"]=verified
        reason=_safe_reason(operation,report["reason"])
        c.metrics["reason"]=reason
        if reason=="unrecognized_signal":
            c.add(reason)
        c.add(operation+"_only" if verified else operation+"_rejected")
        c.assurance="bounded_assessment" if verified and reason!="unrecognized_signal" else "not_established"
    elif operation=="evidence":
        verified=_flag(report["snapshot_integrity_verified"])
        _require(verified==(exit_code==3))
        c.metrics["snapshot_integrity_verified"]=verified
        if verified:
            _require(report["status"] in ("anchored_snapshot","anchored_incomplete"))
            c.metrics["sequence"]=_integer(report["sequence"])
            c.assurance="anchored_snapshot_only"
            if report["status"]=="anchored_incomplete":
                c.add("journal_incomplete")
        else:
            c.add("evidence_rejected")
        c.metrics["reason"]=_safe_reason(operation,report["reason"])
        if c.metrics["reason"]=="unrecognized_signal":
            c.add("unrecognized_signal")
    elif operation in ("replay","risk"):
        verified=_flag(report["snapshot_integrity_verified"])
        c.metrics["snapshot_integrity_verified"]=verified
        c.assurance="anchored_snapshot_only" if verified else "not_established"
        if operation=="replay":
            attempts=_array(report["attempts"],32)
            c.metrics["attempts"]=len(attempts)
            local=set()
            seen=set()
            for row in attempts:
                ordinal=_integer(row["ordinal"],32)
                _require(ordinal>0 and ordinal not in seen)
                seen.add(ordinal)
                for key in ("findings","limitations"):
                    for signal in _array(row[key],64):
                        _require(type(signal) is str)
                        local.add(signal)
                        c.add(signal,ordinal)
            for key in ("findings","limitations"):
                for signal in _array(report[key],64):
                    _require(type(signal) is str)
                    if signal not in local:
                        c.add(signal)
            if report["status"]!="replayed_consistent" and not c.items.keys()-{"external_effects_not_independently_verified"}:
                c.add("unrecognized_signal")
        else:
            score=report["score"]
            if score is None:
                c.add("risk_unassessed")
            else:
                _integer(score,100)
                if score>=90:
                    c.add("risk_critical")
                elif score>=70:
                    c.add("risk_high")
            c.metrics["risk_score"]=score
            confidence=report["confidence"]
            _require(confidence in ("unavailable","limited","bounded_historical"))
            c.metrics["confidence"]=confidence
            global_limits=_array(report["limitations"],64)
            benign={"verified_identity","synthetic_capability","read_operation","write_operation","synthetic_target",
                    "direct_identity","delegated_identity","extended_delegation","approval_verified","historical_match",
                    "anchored_integrity","denial_observed"}
            aliases={"policy_rejected":"policy_denial",
                     "unknown_replay_signal":"unrecognized_signal"}
            local=set()
            seen=set()
            for attempt in _array(report["attempts"],32):
                ordinal=_integer(attempt["ordinal"],32)
                _require(ordinal>0 and ordinal not in seen)
                seen.add(ordinal)
                for factor in _array(attempt["factors"],64):
                    signal=factor["code"]
                    _require(type(signal) is str)
                    if signal not in benign:
                        signal=aliases.get(signal,signal)
                        local.add(signal)
                        c.add(signal,ordinal)
            for row in _array(report["factors"],64):
                signal=row["code"]
                _require(type(signal) is str)
                if signal not in benign:
                    signal=aliases.get(signal,signal)
                    if signal not in local:
                        c.add(signal)
            for signal in global_limits:
                if type(signal) is not str or signal not in local:
                    c.add(signal)
    if exit_code==1 and not any(CATALOG[s][1] in ("finding","rejection","risk") for s in c.items):
        c.add("unrecognized_signal")
    return c.finish()


def audit_simulation(document):
    _require(type(document) is dict and document.get("schema_version")=="aap-security-regression/1"
             and document.get("registry_version")=="aap-synthetic-scenarios/1"
             and document.get("synthetic_only") is True and document.get("dispatch_authorized") is False
             and document.get("production_certified") is False)
    _reject_authorization(document)
    c=_Collector("simulation",3,"simulation_import_unverified")
    c.add("simulation_unverified")
    seen=set()
    coverage=set()
    counts={key:0 for key in ("passed","failed","error","not_executed","timeout")}
    for row in _array(document["scenarios"],26):
        identifier,status=row["id"],row["status"]
        _require(type(identifier) is str and identifier in SIMULATION_REGISTRY and identifier not in seen
                 and type(status) is str and status in counts and row["threat_ids"]==SIMULATION_REGISTRY[identifier]
                 and row["oracle_satisfied"] is (status=="passed"))
        seen.add(identifier)
        counts[status]+=1
        if status=="passed":
            coverage.update(SIMULATION_REGISTRY[identifier])
        else:
            c.add("simulation_failed" if status=="failed" else "simulation_incomplete",int(identifier[1:]))
    _require(seen and type(document["selected_count"]) is int and document["selected_count"]==len(seen)
             and document["counts"]==counts and all(type(v) is int for v in document["counts"].values())
             and document["threats_exercised"]==sorted(coverage))
    expected_status="regression_failed" if counts["failed"] else "incomplete" if counts["passed"]!=len(seen) else "scenarios_passed"
    _require(document["status"]==expected_status and type(document["exit_code"]) is int
             and document["exit_code"]=={"regression_failed":1,"incomplete":4,"scenarios_passed":0}[expected_status])
    c.code=document["exit_code"]
    if len(seen)<26:
        c.add("simulation_scope_partial")
    c.metrics={"reported_scenarios":len(seen),"reported_passed":counts["passed"],
               "reported_threat_ids":sorted(coverage),"threat_inventory":30}
    return c.finish()


def report_manifest(report):
    validate_audit(report)
    raw=_json(report).encode("ascii")
    return {"schema_version":"aap-report-manifest/1","algorithm":"sha256",
            "canonicalization":"aap-ascii-sorted-json/1","report_digest":"sha256:"+hashlib.sha256(
                b"AAP/report/v1\x00"+raw).hexdigest(),"canonical_bytes":len(raw),"signed":False}


def export_audit(report, format="audit-json"):
    validate_audit(report)
    if format=="audit-json":
        return _json(report)
    if format=="manifest":
        return _json(report_manifest(report))
    if format=="sarif":
        results=[{"ruleId":r["id"],"kind":"fail" if r["classification"]=="finding" and report["provenance"]!="simulation_import_unverified" else "review",
                  "level":("error" if r["severity"] in ("high","critical") else "warning" if r["severity"]=="moderate" else "note")
                  if r["classification"]=="finding" and report["provenance"]!="simulation_import_unverified" else "none",
                  "message":{"text":r["recommendation"]},"properties":{"classification":r["classification"],
                  "severity":r["severity"],"sourceOrdinals":r["source_ordinals"],"occurrences":r["occurrences"]}}
                 for r in report["findings"]]
        return _json({"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
                      "runs":[{"tool":{"driver":{"name":"Agent Action Proof","rules":[{"id":r["id"],
                       "shortDescription":{"text":r["code"]}} for r in report["findings"]]}},
                      "results":results,"properties":{"advisoryOnly":True,"productionCertified":False,
                      "provenance":report["provenance"],"assurance":report["assurance"]}}]})
    lines=["# AAP security assessment", "", "Advisory only; no dispatch or production certification.",
           "", "Operation: "+report["operation"], "Assurance: "+report["assurance"],
           "Provenance: "+report["provenance"], "Highest severity: "+report["summary"]["highest_severity"],
           "Distinct codes: "+str(report["summary"]["distinct_codes"]), "",
           "## Technical findings and limitations",""]
    for row in report["findings"]:
        lines.append("- "+row["id"]+" | "+row["classification"]+" | "+row["severity"]+
                     " | "+str(row["occurrences"])+" | "+row["recommendation"])
    lines.extend(["","## Technical metrics","",_json(report["metrics"]),"",
                  "Report digest: "+report_manifest(report)["report_digest"]])
    if format=="markdown":
        return "\n".join(lines)
    if format=="html":
        return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; base-uri 'none'; form-action 'none'\">"
                "<title>AAP security assessment</title></head><body><h1>AAP security assessment</h1><pre>"+
                html.escape("\n".join(lines[2:]))+"</pre></body></html>")
    raise ValueError("unsupported_report_format")


def compare_audits(before, after):
    def index(report):
        validate_audit(report)
        _require(type(report) is dict and report.get("schema_version")==AUDIT_VERSION
                 and report.get("model_version")==MODEL_VERSION and report.get("dispatch_authorized") is False
                 and report.get("production_certified") is False and report.get("operation") in OPERATIONS)
        _reject_authorization(report)
        result={}
        for row in _array(report["findings"],len(CATALOG)):
            signal=row["code"]
            _require(type(signal) is str and signal in CATALOG and signal not in result)
            _require((row["category"],row["classification"],row["severity"],row["recommendation"])==CATALOG[signal])
            result[signal]=_integer(row["occurrences"],10001)
            _require(result[signal]>0)
        return result
    left,right=index(before),index(after)
    _require(before["operation"]==after["operation"])
    return {"schema_version":"aap-report-diff/1","provenance":"unverified_report_comparison",
            "dispatch_authorized":False,"production_certified":False,"operation":before["operation"],
            "added":sorted(right.keys()-left.keys()),"removed":sorted(left.keys()-right.keys()),
            "changed":[{"code":key,"before":left[key],"after":right[key]} for key in sorted(left.keys()&right.keys()) if left[key]!=right[key]],
            "scope_equivalence_proven":False}



def validate_audit(report):
    _require(type(report) is dict and set(report)=={"schema_version","model_version","operation",
             "source_exit_code","provenance","assurance","dispatch_authorized","independent_effects_verified",
             "production_certified","summary","metrics","findings"})
    _require(report["schema_version"]==AUDIT_VERSION and report["model_version"]==MODEL_VERSION
             and type(report["operation"]) is str and report["operation"] in OPERATIONS
             and type(report["source_exit_code"]) is int and report["source_exit_code"] in ((0,1,4) if report["operation"]=="simulation" else SOURCE_STATUS)
             and report["provenance"]==("simulation_import_unverified" if report["operation"]=="simulation"
                                        else "assessment_output_not_attested")
             and report["assurance"] in ("not_established","bounded_assessment","anchored_snapshot_only")
             and all(report[key] is False for key in ("dispatch_authorized","independent_effects_verified","production_certified")))
    metrics=report["metrics"]
    allowed={"decisions","missing_requests","identity_verified","approval_verified","snapshot_integrity_verified",
             "sequence","attempts","risk_score","confidence","reason","policy_matches","policy_conflicts","policy_approval_required","reported_scenarios","reported_passed",
             "reported_threat_ids","threat_inventory"}
    _require(type(metrics) is dict and set(metrics)<=allowed)
    for key,value in metrics.items():
        if key.endswith("_verified"):
            _flag(value)
        elif key=="reason":
            _require(type(value) is str and (value=="unrecognized_signal" or value in SAFE_REASONS.get(report["operation"],())))
        elif key=="confidence":
            _require(value in ("unavailable","limited","bounded_historical"))
        elif key=="reported_threat_ids":
            _require(type(value) is list and len(value)<=30 and all(type(x) is str and x in
                     {"T"+str(i).zfill(2) for i in range(1,31)} for x in value) and value==sorted(set(value)))
        elif key=="risk_score":
            if value is not None:
                _integer(value,100)
        else:
            _integer(value)
    counts={label:0 for label in ("finding","rejection","limitation","unknown","risk")}
    codes=[]
    highest=0
    for row in _array(report["findings"],len(CATALOG)):
        _require(type(row) is dict and set(row)=={"id","code","category","classification","severity",
                 "occurrences","source_ordinals","references_truncated","recommendation"})
        signal=row["code"]
        _require(type(signal) is str and signal in CATALOG and signal not in codes)
        codes.append(signal)
        _require(row["id"]=="AAP-"+signal.upper().replace("_","-") and
                 (row["category"],row["classification"],row["severity"],row["recommendation"])==CATALOG[signal])
        refs=_array(row["source_ordinals"],256)
        for ref in refs:
            _integer(ref)
        _require(refs==sorted(set(refs)))
        n=_integer(row["occurrences"],10001)
        _require(n>0 and len(refs)==min(n,256) and row["references_truncated"] is (n>256))
        counts[row["classification"]]+=1
        highest=max(highest,SEVERITIES.index(row["severity"]))
    _require(codes==sorted(codes))
    _require(_json(report["summary"])==_json({"distinct_codes":len(codes),"counts":counts,
                                     "highest_severity":SEVERITIES[highest]}))


def verify_report_manifest(report, manifest, expected_digest):
    actual=report_manifest(report)
    return {"schema_version":"aap-report-integrity-check/1","content_matches":manifest==actual
            and type(expected_digest) is str and actual["report_digest"]==expected_digest,
            "independent_provenance_verified":False,"dispatch_authorized":False}


def render_operational(collector):
    from .telemetry import VERSION
    result = collector.snapshot()
    if result["schema_version"] != VERSION or result["dispatch_authorized"] is not False:
        raise ValueError("invalid_telemetry")
    return result
