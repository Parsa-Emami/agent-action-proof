import json
import os
import stat
from dataclasses import dataclass, fields
from enum import Enum
from pathlib import Path


class ErrorCode(str, Enum):
    INVALID_ARGUMENT = "invalid_argument"
    INVALID_CONFIG = "invalid_config"
    UNSUPPORTED_PLATFORM = "unsupported_platform"
    INPUT_IO = "input_io"
    INPUT_NOT_REGULAR = "input_not_regular"
    INPUT_CHANGED = "input_changed"
    INPUT_TOO_LARGE = "input_too_large"
    INVALID_ENCODING = "invalid_encoding"
    INVALID_JSON = "invalid_json"
    DUPLICATE_KEY = "duplicate_key"
    INVALID_NUMBER = "invalid_number"
    INVALID_UNICODE = "invalid_unicode"
    RESOURCE_LIMIT = "resource_limit"
    INVALID_ROOT = "invalid_root"
    UNSUPPORTED_VERSION = "unsupported_version"
    FOUNDATION_ONLY = "foundation_only"
    INTERNAL_ERROR = "internal_error"


class FoundationError(Exception):
    def __init__(self, code: ErrorCode):
        if not isinstance(code, ErrorCode):
            raise TypeError("expected fixed error code")
        self.code = code
        super().__init__(code.value)


@dataclass(frozen=True, slots=True)
class Limits:
    max_bytes: int = 2 * 1024 * 1024
    max_depth: int = 32
    max_nodes: int = 100_000
    max_container_items: int = 10_000
    max_string_chars: int = 16_384

    def __post_init__(self):
        ceilings = {
            "max_bytes": 2 * 1024 * 1024, "max_depth": 32,
            "max_nodes": 100_000, "max_container_items": 10_000,
            "max_string_chars": 16_384,
        }
        for name, ceiling in ceilings.items():
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise FoundationError(ErrorCode.INVALID_CONFIG)


DEFAULT_LIMITS = Limits()
EVIDENCE_VERSION = "1.0-draft"
CONFIG_VERSION = "aap-foundation-config/1"


def read_regular_file(path: Path, limits: Limits = DEFAULT_LIMITS) -> bytes:
    if not hasattr(os, "O_PATH") or not hasattr(os, "O_NOFOLLOW") or not os.path.isdir("/proc/self/fd"):
        raise FoundationError(ErrorCode.UNSUPPORTED_PLATFORM)
    anchor = reader = None
    try:
        anchor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        initial = os.fstat(anchor)
        if not stat.S_ISREG(initial.st_mode):
            raise FoundationError(ErrorCode.INPUT_NOT_REGULAR)
        if initial.st_size > limits.max_bytes:
            raise FoundationError(ErrorCode.INPUT_TOO_LARGE)
        reader = os.open(f"/proc/self/fd/{anchor}", os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
        opened = os.fstat(reader)
        if not stat.S_ISREG(opened.st_mode) or (initial.st_dev, initial.st_ino) != (opened.st_dev, opened.st_ino):
            raise FoundationError(ErrorCode.INPUT_CHANGED)
        chunks = bytearray()
        while len(chunks) <= limits.max_bytes:
            remaining = limits.max_bytes + 1 - len(chunks)
            chunk = os.read(reader, min(65_536, remaining))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > limits.max_bytes:
            raise FoundationError(ErrorCode.INPUT_TOO_LARGE)
        final = os.fstat(reader)
        signature = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if signature(initial) != signature(final) or len(chunks) != final.st_size:
            raise FoundationError(ErrorCode.INPUT_CHANGED)
        return bytes(chunks)
    except OSError:
        raise FoundationError(ErrorCode.INPUT_IO) from None
    finally:
        if reader is not None:
            os.close(reader)
        if anchor is not None:
            os.close(anchor)


def _preflight(text: str, limits: Limits) -> None:
    depth = 0
    in_string = escaped = False
    tokens = 0
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
            tokens += 1
        elif char in "[{":
            depth += 1
            tokens += 1
            if depth > limits.max_depth:
                raise FoundationError(ErrorCode.RESOURCE_LIMIT)
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise FoundationError(ErrorCode.INVALID_JSON)
        elif char in ",:":
            tokens += 1
        if tokens > limits.max_nodes * 3:
            raise FoundationError(ErrorCode.RESOURCE_LIMIT)


def _integer(value: str) -> int:
    if len(value.lstrip("-")) > 16:
        raise FoundationError(ErrorCode.INVALID_NUMBER)
    result = int(value)
    if abs(result) > 2**53 - 1:
        raise FoundationError(ErrorCode.INVALID_NUMBER)
    return result


def _reject_number(_value: str):
    raise FoundationError(ErrorCode.INVALID_NUMBER)


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise FoundationError(ErrorCode.DUPLICATE_KEY)
        result[key] = value
    return result


def _bounded_tree(value, limits: Limits) -> None:
    stack = [value]
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > limits.max_nodes:
            raise FoundationError(ErrorCode.RESOURCE_LIMIT)
        if isinstance(item, str):
            if len(item) > limits.max_string_chars:
                raise FoundationError(ErrorCode.RESOURCE_LIMIT)
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                raise FoundationError(ErrorCode.INVALID_UNICODE)
        elif isinstance(item, dict):
            if len(item) > limits.max_container_items:
                raise FoundationError(ErrorCode.RESOURCE_LIMIT)
            for key, child in item.items():
                stack.append(key)
                stack.append(child)
        elif isinstance(item, list):
            if len(item) > limits.max_container_items:
                raise FoundationError(ErrorCode.RESOURCE_LIMIT)
            stack.extend(item)


def parse_object(raw: bytes, limits: Limits = DEFAULT_LIMITS) -> dict:
    if not isinstance(raw, bytes):
        raise FoundationError(ErrorCode.INVALID_ARGUMENT)
    if len(raw) > limits.max_bytes:
        raise FoundationError(ErrorCode.INPUT_TOO_LARGE)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise FoundationError(ErrorCode.INVALID_ENCODING) from None
    _preflight(text, limits)
    try:
        data = json.loads(text, object_pairs_hook=_unique, parse_int=_integer,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except FoundationError:
        raise
    except (ValueError, RecursionError):
        raise FoundationError(ErrorCode.INVALID_JSON) from None
    if not isinstance(data, dict):
        raise FoundationError(ErrorCode.INVALID_ROOT)
    _bounded_tree(data, limits)
    return data


def parse_evidence(raw: bytes, limits: Limits = DEFAULT_LIMITS) -> dict:
    data = parse_object(raw, limits)
    if data.get("schema_version") != EVIDENCE_VERSION:
        raise FoundationError(ErrorCode.UNSUPPORTED_VERSION)
    return data


def parse_config(raw: bytes) -> Limits:
    data = parse_object(raw, Limits(max_bytes=16_384, max_depth=4, max_nodes=64,
                                   max_container_items=16, max_string_chars=128))
    if set(data) != {"schema_version", "limits"} or data["schema_version"] != CONFIG_VERSION:
        raise FoundationError(ErrorCode.INVALID_CONFIG)
    values = data["limits"]
    allowed = {field.name for field in fields(Limits)}
    if type(values) is not dict or set(values) - allowed:
        raise FoundationError(ErrorCode.INVALID_CONFIG)
    return Limits(**values)
