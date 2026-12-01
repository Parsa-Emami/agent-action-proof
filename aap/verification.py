from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .contracts import (
    DEFAULT_LIMITS, ErrorCode, FoundationError, Limits,
    parse_config, parse_evidence, read_regular_file,
)
from .domain import Inspection, InspectionStatus, PolicyContext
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
