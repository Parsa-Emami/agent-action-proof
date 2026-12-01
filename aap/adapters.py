from dataclasses import dataclass
import re

from .contracts import Limits, parse_object, FoundationError, ErrorCode
from .domain import AgentCall

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-10"


@dataclass(frozen=True, slots=True)
class SyntheticTool:
    name: str
    version: str
    operation: str
    description: str
    receipt: str

    def definition(self):
        return {"name": self.name, "description": self.description,
                "inputSchema": {"type": "object", "properties": {"target": {"type": "string", "const": "synthetic-record"}},
                                "required": ["target"], "additionalProperties": False}}

    def accepts(self, args):
        return type(args) is dict and args == {"target": "synthetic-record"}


REGISTRY = (
    SyntheticTool("read-record", "1", "read", "Read a synthetic record (in-memory only).", "synthetic_read"),
    SyntheticTool("write-record", "1", "write", "Increment a synthetic write counter (in-memory only).", "synthetic_write"),
)


class InertAdapter:
    def __init__(self):
        self.read_count = 0
        self.write_count = 0

    def invoke(self, tool, args):
        if tool not in REGISTRY or not tool.accepts(args):
            raise ValueError("unsupported synthetic tool")
        if tool.operation == "read":
            self.read_count += 1
        else:
            self.write_count += 1
        return tool.receipt


AGENT_VERSION = "aap-agent-call/1"
ADAPTER_VERSION = "1"
CALL_LIMITS = Limits(max_bytes=16_384, max_depth=8, max_nodes=256,
                     max_container_items=64, max_string_chars=4096)


@dataclass(frozen=True, slots=True)
class AdapterCapability:
    name: str
    transport: str
    source_profile: str
    version: str = ADAPTER_VERSION


ADAPTER_REGISTRY = (
    AdapterCapability("local", "in_process", "aap-local/1"),
    AdapterCapability("mcp", "owned_stdio", "mcp-2025-11-25"),
    AdapterCapability("openai", "in_process", "responses-function-call/1"),
    AdapterCapability("anthropic", "in_process", "messages-tool-use/1"),
    AdapterCapability("langchain", "in_process", "tool-call/1"),
)


def capabilities():
    return tuple({"name": c.name, "version": c.version, "transport": c.transport,
                  "source_profile": c.source_profile, "network": False,
                  "credentials": False, "external_effects": False,
                  "requires_gateway": True, "requires_approval": True}
                 for c in ADAPTER_REGISTRY)


def _reject():
    raise FoundationError(ErrorCode.SCHEMA_VIOLATION)


def _fields(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        _reject()


def _call_id(value):
    if type(value) is not str or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", value) is None:
        _reject()


def normalize(raw, selected):
    value = parse_object(raw, CALL_LIMITS)
    _fields(value, ("schema_version", "adapter", "adapter_version", "call"))
    if (value["schema_version"] != AGENT_VERSION or value["adapter_version"] != ADAPTER_VERSION
            or value["adapter"] != selected or selected not in {c.name for c in ADAPTER_REGISTRY}):
        _reject()
    call = value["call"]
    if selected == "openai":
        _fields(call, ("type", "call_id", "name", "arguments"))
        if call["type"] != "function_call" or type(call["arguments"]) is not str:
            _reject()
        _call_id(call["call_id"])
        try:
            args = parse_object(call["arguments"].encode("utf-8"), CALL_LIMITS)
        except UnicodeError:
            _reject()
    elif selected == "anthropic":
        _fields(call, ("type", "id", "name", "input"))
        if call["type"] != "tool_use":
            _reject()
        _call_id(call["id"])
        args = call["input"]
    elif selected == "langchain":
        _fields(call, ("type", "id", "name", "args"))
        if call["type"] != "tool_call":
            _reject()
        _call_id(call["id"])
        args = call["args"]
    else:
        _fields(call, ("name", "arguments"))
        args = call["arguments"]
    name = call["name"]
    if type(name) is not str or not any(tool.name == name and tool.accepts(args) for tool in REGISTRY):
        _reject()
    return AgentCall(selected, name)
