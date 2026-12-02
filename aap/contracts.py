import json
import os
import stat
import re
from datetime import datetime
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
    SCHEMA_VIOLATION = "schema_violation"
    SEMANTIC_VIOLATION = "semantic_violation"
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


def read_regular_file(path: Path, limits: Limits = DEFAULT_LIMITS, *, private: bool = False) -> bytes:
    if not hasattr(os, "O_PATH") or not hasattr(os, "O_NOFOLLOW") or not os.path.isdir("/proc/self/fd"):
        raise FoundationError(ErrorCode.UNSUPPORTED_PLATFORM)
    anchor = reader = None
    try:
        if private:
            parent = Path(path).absolute().parent
            info = parent.lstat()
            if (parent.resolve(strict=True) != parent or not stat.S_ISDIR(info.st_mode)
                    or info.st_uid != os.getuid() or info.st_mode & 0o077):
                raise FoundationError(ErrorCode.INPUT_NOT_REGULAR)
        anchor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        initial = os.fstat(anchor)
        if not stat.S_ISREG(initial.st_mode):
            raise FoundationError(ErrorCode.INPUT_NOT_REGULAR)
        if private and (initial.st_uid != os.getuid() or initial.st_mode & 0o077 or initial.st_nlink != 1):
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
            if not item.isascii() and any(0xD800 <= ord(char) <= 0xDFFF for char in item):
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


_SCHEMA_DOCUMENTS = "{\"evidence\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"$id\":\"https://parsa-emami.github.io/agent-action-proof/contracts/v1/evidence.schema.json\",\"title\":\"AgentActionProof evidence draft\",\"description\":\"Draft design contract; not implemented by the legacy CLI. Structural validity never establishes authenticity.\",\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"schema_version\",\"bundle_id\",\"reference_time\",\"scope\",\"policy\",\"requests\",\"approvals\",\"proof_refs\",\"events\"],\"properties\":{\"schema_version\":{\"const\":\"1.0-draft\"},\"bundle_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"reference_time\":{\"type\":\"string\",\"format\":\"date-time\",\"pattern\":\"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$\"},\"scope\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"scope_id\",\"source_id\",\"audience\",\"expected_request_ids\",\"first_sequence\",\"last_sequence\",\"checkpoint_proof_id\"],\"properties\":{\"scope_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"source_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"audience\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"expected_request_ids\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"minItems\":1,\"maxItems\":1000,\"uniqueItems\":true},\"first_sequence\":{\"const\":1},\"last_sequence\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":10000},\"checkpoint_proof_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"}}},\"policy\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"policy_id\",\"revision\",\"digest\",\"rules\"],\"properties\":{\"policy_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"revision\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"rules\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/policyRule\"},\"minItems\":0,\"maxItems\":1000}}},\"requests\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/request\"},\"minItems\":0,\"maxItems\":1000},\"approvals\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/approval\"},\"minItems\":0,\"maxItems\":1000},\"proof_refs\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/proof\"},\"minItems\":0,\"maxItems\":10000},\"events\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/event\"},\"minItems\":0,\"maxItems\":10000}},\"$defs\":{\"policyRule\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"rule_id\",\"effect\",\"actor_ids\",\"tool_id\",\"tool_version\",\"operation\",\"target_id\",\"approval_required\"],\"properties\":{\"rule_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"effect\":{\"type\":\"string\",\"enum\":[\"allow\",\"deny\"]},\"actor_ids\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"minItems\":1,\"maxItems\":100},\"tool_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"tool_version\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"operation\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"target_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"approval_required\":{\"type\":\"boolean\"}}},\"request\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"request_id\",\"actor_id\",\"tool_id\",\"tool_version\",\"operation\",\"target_id\",\"arguments_digest\",\"policy_digest\",\"audience\",\"request_digest\"],\"properties\":{\"request_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"actor_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"tool_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"tool_version\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"operation\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"target_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"arguments_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"policy_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"audience\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"request_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"}}},\"approval\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"approval_id\",\"request_id\",\"request_digest\",\"policy_digest\",\"actor_id\",\"approver_id\",\"audience\",\"issued_at\",\"expires_at\",\"proof_id\"],\"properties\":{\"approval_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"request_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"request_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"policy_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"actor_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"approver_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"audience\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"issued_at\":{\"type\":\"string\",\"format\":\"date-time\",\"pattern\":\"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$\"},\"expires_at\":{\"type\":\"string\",\"format\":\"date-time\",\"pattern\":\"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$\"},\"proof_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"}}},\"proof\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"proof_id\",\"kind\",\"issuer_id\",\"subject_id\",\"artifact_digest\"],\"properties\":{\"proof_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"kind\":{\"type\":\"string\",\"enum\":[\"identity\",\"delegation\",\"approval\",\"checkpoint\",\"effect\"]},\"issuer_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"subject_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"artifact_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"}}},\"event\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"event_id\",\"sequence\",\"request_id\",\"type\",\"occurred_at\",\"policy_digest\",\"request_digest\",\"previous_digest\",\"event_digest\"],\"properties\":{\"event_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"sequence\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":10000},\"request_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"type\":{\"type\":\"string\",\"enum\":[\"requested\",\"evaluated_allow\",\"evaluated_deny\",\"approval_required\",\"approval_reserved\",\"approval_rejected\",\"approval_consumed\",\"approval_revoked\",\"dispatch_started\",\"effect_succeeded\",\"effect_failed\",\"effect_unknown\",\"closed\"]},\"occurred_at\":{\"type\":\"string\",\"format\":\"date-time\",\"pattern\":\"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$\"},\"policy_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"request_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"approval_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"proof_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"previous_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"},\"event_digest\":{\"type\":\"string\",\"pattern\":\"^sha256:[a-f0-9]{64}$\"}}}}},\"report\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"$id\":\"https://parsa-emami.github.io/agent-action-proof/contracts/v1/report.schema.json\",\"title\":\"AgentActionProof report draft\",\"description\":\"Draft design contract; not implemented by the legacy CLI. Structural validity never establishes authenticity.\",\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"schema_version\",\"status\",\"exit_code\",\"assurance\",\"coverage\",\"findings\",\"limitations\",\"evaluated_request_ids\"],\"properties\":{\"schema_version\":{\"const\":\"1.0-draft\"},\"bundle_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"status\":{\"type\":\"string\",\"enum\":[\"ok\",\"findings\",\"invalid_input\",\"incomplete\",\"operational_error\"]},\"exit_code\":{\"type\":\"integer\",\"minimum\":0,\"maximum\":4},\"assurance\":{\"type\":\"string\",\"enum\":[\"verified\",\"unverified\",\"not_evaluated\"]},\"coverage\":{\"type\":\"string\",\"enum\":[\"complete\",\"incomplete\",\"not_evaluated\"]},\"findings\":{\"type\":\"array\",\"items\":{\"$ref\":\"#/$defs/finding\"},\"minItems\":0,\"maxItems\":10000},\"limitations\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"pattern\":\"^[a-z][a-z0-9_]{1,63}$\"},\"minItems\":0,\"maxItems\":100},\"evaluated_request_ids\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"minItems\":0,\"maxItems\":1000,\"uniqueItems\":true}},\"$defs\":{\"finding\":{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"code\",\"severity\",\"event_ids\",\"requirement_id\"],\"properties\":{\"code\":{\"type\":\"string\",\"pattern\":\"^[a-z][a-z0-9_]{1,63}$\"},\"severity\":{\"type\":\"string\",\"enum\":[\"info\",\"low\",\"medium\",\"high\",\"critical\"]},\"request_id\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"event_ids\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$\"},\"minItems\":0,\"maxItems\":10000},\"requirement_id\":{\"type\":\"string\",\"pattern\":\"^(FR|NFR)-[0-9]{2}$\"}}}},\"allOf\":[{\"if\":{\"properties\":{\"status\":{\"const\":\"ok\"}}},\"then\":{\"properties\":{\"exit_code\":{\"const\":0},\"assurance\":{\"const\":\"verified\"},\"coverage\":{\"const\":\"complete\"},\"findings\":{\"maxItems\":0},\"evaluated_request_ids\":{\"minItems\":1}},\"required\":[\"bundle_id\"]}},{\"if\":{\"properties\":{\"status\":{\"const\":\"findings\"}}},\"then\":{\"properties\":{\"exit_code\":{\"const\":1},\"findings\":{\"minItems\":1}},\"required\":[\"bundle_id\"]}},{\"if\":{\"properties\":{\"status\":{\"const\":\"invalid_input\"}}},\"then\":{\"properties\":{\"exit_code\":{\"const\":2},\"findings\":{\"maxItems\":0},\"limitations\":{\"minItems\":1}}}},{\"if\":{\"properties\":{\"status\":{\"const\":\"incomplete\"}}},\"then\":{\"properties\":{\"exit_code\":{\"const\":3},\"findings\":{\"maxItems\":0},\"limitations\":{\"minItems\":1}}}},{\"if\":{\"properties\":{\"status\":{\"const\":\"operational_error\"}}},\"then\":{\"properties\":{\"exit_code\":{\"const\":4},\"findings\":{\"maxItems\":0},\"limitations\":{\"minItems\":1}}}},{\"if\":{\"properties\":{\"status\":{\"const\":\"incomplete\"}}},\"then\":{\"properties\":{\"coverage\":{\"const\":\"incomplete\"}}}}]}}"
_SCHEMA_KEYWORDS = frozenset({
    "$schema", "$id", "$defs", "$ref", "title", "description", "type", "const", "enum",
    "properties", "required", "additionalProperties", "items", "minItems", "maxItems",
    "uniqueItems", "minimum", "maximum", "pattern", "format", "allOf", "if", "then",
})


def contract_schema(name: str) -> dict:
    return json.loads(_SCHEMA_DOCUMENTS)[name]


def _json_equal(left, right):
    return type(left) is type(right) and left == right


def _shape(value, schema, root):
    if set(schema) - _SCHEMA_KEYWORDS:
        raise RuntimeError("unsupported trusted contract keyword")
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise RuntimeError("unsupported trusted contract reference")
        _shape(value, root["$defs"][ref.removeprefix("#/$defs/")], root)
    kind = schema.get("type")
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}
    if kind is not None:
        if kind not in kinds:
            raise RuntimeError("unsupported trusted contract type")
        if type(value) is not kinds[kind]:
            raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
    if "const" in schema and not _json_equal(value, schema["const"]):
        raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
    if "enum" in schema and not any(_json_equal(value, option) for option in schema["enum"]):
        raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
    if type(value) is dict:
        properties = schema.get("properties", {})
        if not set(schema.get("required", ())) <= value.keys():
            raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
        if schema.get("additionalProperties") is False and value.keys() - properties.keys():
            raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
        for key in properties.keys() & value.keys():
            _shape(value[key], properties[key], root)
    if type(value) is list:
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
        if "items" in schema:
            for item in value:
                _shape(item, schema["items"], root)
        if schema.get("uniqueItems"):
            encoded = [json.dumps(item, sort_keys=True, ensure_ascii=True) for item in value]
            if len(set(encoded)) != len(encoded):
                raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
    if type(value) is int and not schema.get("minimum", value) <= value <= schema.get("maximum", value):
        raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
    if type(value) is str:
        if "pattern" in schema and re.fullmatch(schema["pattern"], value) is None:
            raise FoundationError(ErrorCode.SCHEMA_VIOLATION)
        if "format" in schema:
            if schema["format"] != "date-time":
                raise RuntimeError("unsupported trusted contract format")
            try:
                datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                raise FoundationError(ErrorCode.SCHEMA_VIOLATION) from None
    if "if" in schema:
        try:
            _shape(value, schema["if"], root)
        except FoundationError:
            pass
        else:
            _shape(value, schema["then"], root)
    for child in schema.get("allOf", ()):
        _shape(value, child, root)


def validate_contract(raw: bytes, name: str, limits: Limits = DEFAULT_LIMITS) -> dict:
    if name not in {"evidence", "report"}:
        raise FoundationError(ErrorCode.INVALID_ARGUMENT)
    data = parse_object(raw, limits)
    if data.get("schema_version") != EVIDENCE_VERSION:
        raise FoundationError(ErrorCode.UNSUPPORTED_VERSION)
    schema = contract_schema(name)
    _shape(data, schema, schema)
    return data


def validate_binding(value: str, kind: str) -> None:
    schema = contract_schema("evidence")
    field = {"revision": "revision", "digest": "digest"}.get(kind)
    if field is None:
        raise FoundationError(ErrorCode.INVALID_ARGUMENT)
    _shape(value, schema["properties"]["policy"]["properties"][field], schema)


def validate_semantics(data: dict) -> None:
    for collection, key in (
        (data["policy"]["rules"], "rule_id"), (data["requests"], "request_id"),
        (data["approvals"], "approval_id"), (data["proof_refs"], "proof_id"),
        (data["events"], "event_id"), (data["events"], "sequence"),
    ):
        if len({row[key] for row in collection}) != len(collection):
            raise FoundationError(ErrorCode.SEMANTIC_VIOLATION)
    for rule in data["policy"]["rules"]:
        if len(set(rule["actor_ids"])) != len(rule["actor_ids"]):
            raise FoundationError(ErrorCode.SEMANTIC_VIOLATION)
    expected = set(data["scope"]["expected_request_ids"])
    if any(row["request_id"] not in expected for row in data["requests"]):
        raise FoundationError(ErrorCode.SEMANTIC_VIOLATION)
    for row in data["approvals"]:
        if row["issued_at"] >= row["expires_at"]:
            raise FoundationError(ErrorCode.SEMANTIC_VIOLATION)
    for event in data["events"]:
        if event["sequence"] > data["scope"]["last_sequence"]:
            raise FoundationError(ErrorCode.SEMANTIC_VIOLATION)
