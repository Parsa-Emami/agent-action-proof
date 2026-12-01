from dataclasses import dataclass
from enum import Enum

from .contracts import ErrorCode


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
