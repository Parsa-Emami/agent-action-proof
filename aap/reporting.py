import json
from typing import TextIO

from .domain import Inspection, PolicyAssessment, IdentityAssessment, IdentityReason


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
