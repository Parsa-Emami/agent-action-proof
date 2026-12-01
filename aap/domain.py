from dataclasses import dataclass
from datetime import datetime, timezone
import re
from enum import Enum

from .contracts import ErrorCode, Limits, validate_binding, validate_contract, validate_semantics, parse_object, FoundationError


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


IDENTITY_VERSION = "aap-identity-proof/1"
TRUST_VERSION = "aap-trust-config/1"
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
HEX_KEY = re.compile(r"[0-9a-f]{64}")
HEX_SIGNATURE = re.compile(r"[0-9a-f]{128}")
DIGEST_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
SCOPE_FIELDS = ("tool_id", "tool_version", "operation", "target_id")


def _invalid():
    raise FoundationError(ErrorCode.SCHEMA_VIOLATION)


def _fields(value, expected):
    if type(value) is not dict or set(value) != set(expected):
        _invalid()


def _match(value, pattern):
    if type(value) is not str or pattern.fullmatch(value) is None:
        _invalid()
    return value


def _id(value):
    return _match(value, IDENTIFIER)


def _digest(value):
    return _match(value, DIGEST_PATTERN)


def utc(value):
    _match(value, TIMESTAMP)
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        _invalid()


def _list(value, maximum, minimum=0):
    if type(value) is not list or not minimum <= len(value) <= maximum:
        _invalid()
    return value


def _ids(value, maximum=128, minimum=0):
    result = tuple(_id(item) for item in _list(value, maximum, minimum))
    if len(set(result)) != len(result):
        _invalid()
    return frozenset(result)


@dataclass(frozen=True, slots=True, order=True)
class ActionScope:
    tool_id: str
    tool_version: str
    operation: str
    target_id: str

    @classmethod
    def from_mapping(cls, value):
        _fields(value, SCOPE_FIELDS)
        return cls(*(_id(value[key]) for key in SCOPE_FIELDS))

    @classmethod
    def from_request(cls, request):
        return cls(*(getattr(request, key) for key in SCOPE_FIELDS))


def _scopes(value):
    result = tuple(ActionScope.from_mapping(item) for item in _list(value, 64, 1))
    if len(set(result)) != len(result):
        _invalid()
    return frozenset(result)


@dataclass(frozen=True, slots=True)
class TrustKey:
    issuer: str
    key_id: str
    public_key: bytes
    not_before: datetime
    expires_at: datetime
    root_subjects: frozenset[str]
    scopes: frozenset[ActionScope]


@dataclass(frozen=True, slots=True)
class TrustConfig:
    audience: str
    policy_revision: str
    policy_digest: str
    revocation_as_of: datetime
    revocation_expires_at: datetime
    keys: tuple[TrustKey, ...]
    revoked_keys: frozenset[str]
    revoked_proofs: frozenset[str]
    revoked_subjects: frozenset[str]
    purpose: str = "identity"

    @classmethod
    def from_bytes(cls, raw, *, purpose="identity"):
        value = parse_object(raw, Limits(max_bytes=131_072, max_nodes=16_000))
        _fields(value, ("schema_version", "audience", "policy_revision", "policy_digest",
                        "revocation_as_of", "revocation_expires_at", "keys",
                        "revoked_keys", "revoked_proofs", "revoked_subjects"))
        versions = {"identity": TRUST_VERSION, "approval": "aap-approval-trust/1"}
        if purpose not in versions or value["schema_version"] != versions[purpose]:
            _invalid()
        keys = []
        for row in _list(value["keys"], 32, 1):
            _fields(row, ("issuer", "key_id", "algorithm", "purpose", "public_key",
                          "not_before", "expires_at", "root_subjects", "scopes"))
            if row["algorithm"] != "Ed25519" or row["purpose"] != purpose:
                _invalid()
            start, end = utc(row["not_before"]), utc(row["expires_at"])
            if start >= end:
                _invalid()
            keys.append(TrustKey(_id(row["issuer"]), _id(row["key_id"]),
                                 bytes.fromhex(_match(row["public_key"], HEX_KEY)), start, end,
                                 _ids(row["root_subjects"], minimum=1), _scopes(row["scopes"])))
        if len({k.key_id for k in keys}) != len(keys) or len({k.public_key for k in keys}) != len(keys):
            _invalid()
        as_of, expires = utc(value["revocation_as_of"]), utc(value["revocation_expires_at"])
        if not 0 < (expires - as_of).total_seconds() <= 300:
            _invalid()
        return cls(_id(value["audience"]), _id(value["policy_revision"]), _digest(value["policy_digest"]),
                   as_of, expires, tuple(keys), _ids(value["revoked_keys"], 1000),
                   _ids(value["revoked_proofs"], 1000), _ids(value["revoked_subjects"], 1000), purpose)


@dataclass(frozen=True, slots=True)
class IdentityLink:
    proof_id: str
    issuer: str
    key_id: str
    subject: str
    audience: str
    request_digest: str
    policy_digest: str
    parent_digest: str | None
    issued_at: datetime
    expires_at: datetime
    scopes: frozenset[ActionScope]
    may_delegate: bool
    payload_json: str
    signature: bytes


def parse_identity_chain(raw):
    import json
    value = parse_object(raw, Limits(max_bytes=131_072, max_nodes=16_000))
    _fields(value, ("schema_version", "chain"))
    if value["schema_version"] != IDENTITY_VERSION:
        _invalid()
    result = []
    for envelope in _list(value["chain"], 8, 1):
        _fields(envelope, ("payload", "signature"))
        p = envelope["payload"]
        _fields(p, ("schema_version", "algorithm", "purpose", "proof_id", "issuer",
                    "key_id", "subject", "audience", "request_digest", "policy_digest",
                    "parent_digest", "issued_at", "expires_at", "scopes", "may_delegate"))
        if (p["schema_version"] != IDENTITY_VERSION or p["algorithm"] != "Ed25519"
                or p["purpose"] != "identity" or type(p["may_delegate"]) is not bool):
            _invalid()
        issued, expires = utc(p["issued_at"]), utc(p["expires_at"])
        if not 0 < (expires - issued).total_seconds() <= 3600:
            _invalid()
        result.append(IdentityLink(
            _id(p["proof_id"]), _id(p["issuer"]), _id(p["key_id"]), _id(p["subject"]),
            _id(p["audience"]), _digest(p["request_digest"]), _digest(p["policy_digest"]),
            None if p["parent_digest"] is None else _digest(p["parent_digest"]),
            issued, expires, _scopes(p["scopes"]), p["may_delegate"],
            json.dumps(p, sort_keys=True, separators=(",", ":")),
            bytes.fromhex(_match(envelope["signature"], HEX_SIGNATURE))))
    if len({p.proof_id for p in result}) != len(result) or len({p.subject for p in result}) != len(result):
        _invalid()
    return tuple(result)


class IdentityReason(str, Enum):
    VERIFIED = "identity_verified"
    REQUEST_NOT_FOUND = "request_not_found"
    POLICY_BINDING = "policy_binding_mismatch"
    REQUEST_BINDING = "request_binding_mismatch"
    AUDIENCE = "audience_mismatch"
    STALE_REVOCATION = "stale_revocation_snapshot"
    KEY = "untrusted_key"
    REVOKED = "identity_revoked"
    TIME = "identity_time_invalid"
    SIGNATURE = "identity_signature_invalid"
    DELEGATION = "delegation_invalid"
    SCOPE = "scope_denied"
    SUBJECT = "subject_mismatch"
    PROVIDER = "crypto_provider_unavailable"


@dataclass(frozen=True, slots=True)
class IdentityAssessment:
    reason: IdentityReason
    policy_match: bool = False
    approval_required: bool = False

    @property
    def identity_verified(self):
        return self.reason is IdentityReason.VERIFIED

    @property
    def dispatch_authorized(self):
        return False


APPROVAL_VERSION = "aap-human-approval/1"


@dataclass(frozen=True, slots=True)
class ApprovalProof:
    approval_id: str
    issuer: str
    key_id: str
    approver_id: str
    actor_id: str
    request_id: str
    request_digest: str
    policy_digest: str
    audience: str
    issued_at: datetime
    expires_at: datetime
    payload_json: str
    signature: bytes


def parse_approval(raw):
    import json
    envelope = parse_object(raw, Limits(max_bytes=16_384, max_nodes=128, max_depth=4))
    _fields(envelope, ("payload", "signature"))
    p = envelope["payload"]
    _fields(p, ("schema_version", "algorithm", "purpose", "approval_id", "issuer", "key_id",
                "approver_id", "actor_id", "request_id", "request_digest", "policy_digest",
                "audience", "issued_at", "expires_at"))
    if p["schema_version"] != APPROVAL_VERSION or p["algorithm"] != "Ed25519" or p["purpose"] != "approval":
        _invalid()
    start, end = utc(p["issued_at"]), utc(p["expires_at"])
    if not 0 < (end - start).total_seconds() <= 900:
        _invalid()
    return ApprovalProof(_id(p["approval_id"]), _id(p["issuer"]), _id(p["key_id"]),
                         _id(p["approver_id"]), _id(p["actor_id"]), _id(p["request_id"]),
                         _digest(p["request_digest"]), _digest(p["policy_digest"]), _id(p["audience"]),
                         start, end, json.dumps(p, sort_keys=True, separators=(",", ":")),
                         bytes.fromhex(_match(envelope["signature"], HEX_SIGNATURE)))


class ApprovalReason(str, Enum):
    VERIFIED = "approval_verified"
    CONSUMED = "approval_consumed_no_dispatch"
    ALREADY_CONSUMED = "approval_already_consumed"
    REPLAY = "approval_replay"
    REQUEST_CONFLICT = "request_conflict"
    REQUEST_NOT_FOUND = "request_not_found"
    IDENTITY = "identity_not_verified"
    POLICY = "policy_denied_or_approval_not_required"
    CONFIG = "approval_trust_mismatch"
    BINDING = "approval_binding_mismatch"
    SEPARATION = "separation_of_duties"
    KEY = "untrusted_approval_key"
    SCOPE = "approver_scope_denied"
    TIME = "approval_time_invalid"
    REVOKED = "approval_revoked"
    STALE = "stale_revocation_snapshot"
    SIGNATURE = "approval_signature_invalid"
    PROVIDER = "crypto_provider_unavailable"
    STORE = "approval_store_unavailable"
    SNAPSHOT = "store_snapshot_mismatch"
    CLOCK = "clock_rollback"
    READY = "approval_store_ready"
    DISPATCH_CLAIMED = "synthetic_dispatch_claimed"


@dataclass(frozen=True, slots=True)
class ApprovalAssessment:
    reason: ApprovalReason
    valid_until: datetime | None = None

    @property
    def approval_verified(self):
        return self.reason in (ApprovalReason.VERIFIED, ApprovalReason.CONSUMED,
                               ApprovalReason.ALREADY_CONSUMED)

    @property
    def dispatch_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class AgentCall:
    adapter: str
    tool: str

    def arguments(self):
        return {"target": "synthetic-record"}


@dataclass(frozen=True, slots=True)
class AdapterReceipt:
    adapter: str
    status: str
    reason: str
    receipt: str | None = None

    @property
    def exit_code(self):
        return {"observed_synthetic_success": 0, "not_dispatched": 1,
                "invalid_input": 2, "outcome_unconfirmed": 4}[self.status]
