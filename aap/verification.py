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
