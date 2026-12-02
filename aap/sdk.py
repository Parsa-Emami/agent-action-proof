import json
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Literal

from .telemetry import Collector, collect, instrument, assessment_outcome
from .reporting import render, render_policy, render_identity, render_approval, audit_assessment, export_audit
from .verification import (create_inspector, assess_file, assess_identity_file,
                           load_approval_inputs, assess_approval_at, approval_error,
                           verify_evidence_files, replay_files, risk_files)

API_VERSION = "1"
SCHEMA_VERSION = "aap-sdk-result/1"
Operation = Literal["inspect", "policy", "identity", "approval", "evidence", "replay", "risk"]
_OPERATIONS = frozenset({"inspect", "policy", "identity", "approval", "evidence", "replay", "risk"})


class ExitCode(IntEnum):
    COMPLETED = 0
    FINDINGS = 1
    INVALID_INPUT = 2
    INCOMPLETE_OR_ADVISORY = 3
    OPERATIONAL_ERROR = 4


_STATUS = {ExitCode.FINDINGS: "findings_or_rejected",
           ExitCode.INVALID_INPUT: "invalid_input",
           ExitCode.INCOMPLETE_OR_ADVISORY: "advisory",
           ExitCode.OPERATIONAL_ERROR: "operational_error"}


@dataclass(frozen=True, slots=True)
class Result:
    operation: Operation
    exit_code: ExitCode
    status: str
    _payload: str

    def __post_init__(self):
        if self.operation not in _OPERATIONS or type(self.exit_code) is not ExitCode or self.exit_code not in _STATUS:
            raise ValueError("invalid advisory result")
        if self.status != _STATUS[self.exit_code] or type(self._payload) is not str:
            raise ValueError("invalid advisory result")
        def unique(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise ValueError("ambiguous advisory result")
                result[name] = value
            return result
        report = json.loads(self._payload, object_pairs_hook=unique)
        if type(report) is not dict:
            raise ValueError("invalid advisory result")
        pending=[report]
        count=0
        while pending:
            item=pending.pop()
            count+=1
            if count>100000:
                raise ValueError("advisory result limit")
            if type(item) is dict:
                if item.get("dispatch_authorized",False) is not False:
                    raise ValueError("invalid advisory result")
                pending.extend(item.values())
            elif type(item) is list:
                pending.extend(item)
        if "exit_code" in report and (type(report["exit_code"]) is not int or report["exit_code"] != int(self.exit_code)):
            raise ValueError("inconsistent advisory result")
        json.dumps(report, allow_nan=False)

    @property
    def dispatch_authorized(self) -> Literal[False]:
        return False

    def to_dict(self) -> dict:
        return {"schema_version": SCHEMA_VERSION, "api_version": API_VERSION,
                "operation": self.operation, "status": self.status,
                "exit_code": int(self.exit_code), "dispatch_authorized": False,
                "report": json.loads(self._payload)}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)

    @instrument("report_export", lambda value: "completed")
    def to_audit(self, format: str = "audit-json") -> str:
        return export_audit(audit_assessment(self.to_dict()), format)

    def to_text(self) -> str:
        return ("AAP advisory report\nOperation: " + self.operation + "\nStatus: " + self.status
                + "\nExit code: " + str(int(self.exit_code))
                + "\nDispatch authorized: no\n"
                + json.dumps(json.loads(self._payload), sort_keys=True, indent=2, ensure_ascii=True))


@dataclass(frozen=True, slots=True)
class ReplayFiles:
    bundle: Path
    scope: Path
    attestation: Path
    evidence_trust: Path
    anchor: Path


def _result(operation, report, code=None):
    code = ExitCode(report["exit_code"] if code is None else code)
    if code is ExitCode.COMPLETED:
        raise ValueError("offline assessment cannot authorize a clean outcome")
    status = _STATUS[code]
    if report.get("dispatch_authorized", False) is not False:
        raise ValueError("unexpected authorization")
    return Result(operation, code, status, json.dumps(report, sort_keys=True,
                                                     separators=(",", ":"), allow_nan=False))


def _error(operation, exc):
    return _result(operation, json.loads(render(approval_error(exc))))


@instrument("inspect", assessment_outcome)
def inspect(path: Path, *, config: Path | None = None) -> Result:
    try:
        return _result("inspect", json.loads(render(create_inspector().inspect(path, config))))
    except Exception as exc:
        return _error("inspect", exc)


@instrument("policy", assessment_outcome)
def policy(path: Path, *, expected_revision: str, expected_digest: str,
           config: Path | None = None) -> Result:
    try:
        result, error = assess_file(path, expected_revision, expected_digest, config)
        return _result("policy", json.loads(render(error) if error else render_policy(result)))
    except Exception as exc:
        return _error("policy", exc)


@instrument("identity", assessment_outcome)
def identity(path: Path, *, trust: Path, proof: Path, request_id: str,
             reference_time: str) -> Result:
    try:
        result, error = assess_identity_file(path, trust, proof, request_id, reference_time)
        return _result("identity", json.loads(render(error) if error else render_identity(result)))
    except Exception as exc:
        return _error("identity", exc)


@instrument("approval", assessment_outcome)
def approval(path: Path, *, trust: Path, approval_trust: Path, proof: Path,
             grant: Path, request_id: str, reference_time: str) -> Result:
    try:
        inputs, _ = load_approval_inputs(path, trust, approval_trust, proof, grant)
        return _result("approval", json.loads(render_approval(assess_approval_at(inputs, request_id, reference_time))))
    except Exception as exc:
        return _error("approval", exc)


@instrument("evidence", assessment_outcome)
def evidence(snapshot: Path, *, attestation: Path, evidence_trust: Path, anchor: Path) -> Result:
    try:
        report = verify_evidence_files(snapshot, attestation, evidence_trust, anchor)
        return _result("evidence", report, 3 if report["snapshot_integrity_verified"]
                       else 4 if report["status"] == "operational_error" else 1)
    except Exception as exc:
        return _error("evidence", exc)


@instrument("replay", assessment_outcome)
def replay(files: ReplayFiles) -> Result:
    try:
        return _result("replay", replay_files(files.bundle, files.scope, files.attestation,
                                              files.evidence_trust, files.anchor))
    except Exception as exc:
        return _error("replay", exc)


@instrument("risk", assessment_outcome)
def risk(files: ReplayFiles) -> Result:
    try:
        return _result("risk", risk_files(files.bundle, files.scope, files.attestation,
                                          files.evidence_trust, files.anchor))
    except Exception as exc:
        return _error("risk", exc)


__all__ = ["Collector", "collect", "API_VERSION", "ExitCode", "Result", "ReplayFiles", "inspect", "policy",
           "identity", "approval", "evidence", "replay", "risk"]
