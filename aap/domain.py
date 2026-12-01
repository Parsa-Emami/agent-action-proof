from dataclasses import dataclass
from enum import Enum

from .contracts import ErrorCode, Limits, validate_binding, validate_contract, validate_semantics


class InspectionStatus(str, Enum):
    PARSED_UNVERIFIED = "parsed_unverified"
    INVALID_INPUT = "invalid_input"
    OPERATIONAL_ERROR = "operational_error"


@dataclass(frozen=True, slots=True)
class Inspection:
    status: InspectionStatus
    code: ErrorCode

    def __post_init__(self):
        if not isinstance(self.status, InspectionStatus) or not isinstance(self.code, ErrorCode):
            raise TypeError("expected typed inspection fields")
        if (self.status is InspectionStatus.PARSED_UNVERIFIED) != (self.code is ErrorCode.FOUNDATION_ONLY):
            raise ValueError("inconsistent inspection")

    @property
    def exit_code(self) -> int:
        return {
            InspectionStatus.PARSED_UNVERIFIED: 3,
            InspectionStatus.INVALID_INPUT: 2,
            InspectionStatus.OPERATIONAL_ERROR: 4,
        }[self.status]


@dataclass(frozen=True, slots=True)
class ClaimedAction:
    request_id: str
    actor_id: str
    tool_id: str
    tool_version: str
    operation: str
    target_id: str
    request_digest: str
    policy_digest: str


@dataclass(frozen=True, slots=True)
class ClaimedApproval:
    approval_id: str
    request_id: str
    actor_id: str
    approver_id: str
    request_digest: str
    policy_digest: str


@dataclass(frozen=True, slots=True)
class ClaimedEvent:
    event_id: str
    request_id: str
    sequence: int
    event_type: str
    event_digest: str


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    effect: str
    actor_ids: tuple[str, ...]
    tool_id: str
    tool_version: str
    operation: str
    target_id: str
    approval_required: bool


@dataclass(frozen=True, slots=True)
class PolicyClaim:
    policy_id: str
    revision: str
    digest: str
    rules: tuple[Rule, ...]


@dataclass(frozen=True, slots=True)
class RequestClaim:
    request_id: str
    actor_id: str
    tool_id: str
    tool_version: str
    operation: str
    target_id: str
    arguments_digest: str
    policy_digest: str
    audience: str
    request_digest: str


@dataclass(frozen=True, slots=True)
class PolicyContext:
    policy: PolicyClaim
    requests: tuple[RequestClaim, ...]
    expected_revision: str
    expected_digest: str
    audience: str
    missing_requests: int

    @classmethod
    def from_bytes(cls, raw: bytes, expected_revision: str, expected_digest: str,
                   limits: Limits = Limits()):
        validate_binding(expected_revision, "revision")
        validate_binding(expected_digest, "digest")
        data = validate_contract(raw, "evidence", limits)
        validate_semantics(data)
        policy = data["policy"]
        rules = tuple(Rule(**{**row, "actor_ids": tuple(row["actor_ids"])}) for row in policy["rules"])
        requests = tuple(sorted((RequestClaim(**row) for row in data["requests"]), key=lambda r: r.request_id))
        return cls(PolicyClaim(policy["policy_id"], policy["revision"], policy["digest"], rules),
                   requests, expected_revision, expected_digest, data["scope"]["audience"],
                   len(set(data["scope"]["expected_request_ids"]) - {r.request_id for r in requests}))


class PolicyReason(str, Enum):
    REVISION_MISMATCH = "policy_revision_mismatch"
    DIGEST_MISMATCH = "policy_digest_mismatch"
    AUDIENCE_MISMATCH = "audience_mismatch"
    EXPLICIT_DENY = "explicit_deny"
    NO_MATCH = "no_matching_allow"
    APPROVAL_REQUIRED = "approval_required"
    CLAIM_MATCH = "claimed_policy_match"


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    ordinal: int
    reason: PolicyReason
    approval_required: bool
    conflict: bool
    matching_rules: int

    @property
    def policy_match(self) -> bool:
        return self.reason in (PolicyReason.CLAIM_MATCH, PolicyReason.APPROVAL_REQUIRED)

    @property
    def dispatch_authorized(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class PolicyAssessment:
    decisions: tuple[PolicyDecision, ...]
    missing_requests: int
