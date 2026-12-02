import json
import os
import select
import time
from threading import Lock

from .adapters import REGISTRY, InertAdapter
from .canonical import digest
from .telemetry import instrument, gateway_outcome
from .contracts import Limits, FoundationError, parse_object
from .domain import ApprovalAssessment, ApprovalReason, AdapterReceipt
from .persistence import claim_dispatch, finish_dispatch, wall_time

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-09"
PROTOCOL_VERSION = "2025-11-25"
MAX_FRAME = 16_384
MAX_MESSAGES = 64
MAX_CALLS = 8
SESSION_SECONDS = 60
IDLE_SECONDS = 10
TOOL_SECONDS = 35
REGISTRY_DIGEST = "sha256:a0acac63d18873e013382f41fff9959573b9911c03d8274955decfb5ac9f0f9d"
FRAME_LIMITS = Limits(max_bytes=MAX_FRAME, max_depth=8, max_nodes=256,
                      max_container_items=64, max_string_chars=512)


def registry_payload():
    return {"tools": [{"version": t.version, "operation": t.operation, "receipt": t.receipt,
                       "definition": t.definition()} for t in REGISTRY]}


def registry_valid():
    return digest("registry", registry_payload()) == REGISTRY_DIGEST


def _response(identifier, result):
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def _error(identifier, code, message):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def _tool_error(reason):
    return {"isError": True, "content": [{"type": "text", "text": reason}]}


class Gateway:
    def __init__(self, inputs, fingerprint, store, request_id, *, clock=wall_time, monotonic=time.monotonic, source_adapter="mcp", journal_pin=None):
        self.source_adapter = source_adapter
        self.journal_pin = journal_pin
        self.inputs = inputs
        self.fingerprint = fingerprint
        self.store = store
        self.request_id = request_id
        self.clock = clock
        self.monotonic = monotonic
        self.started = monotonic()
        self.adapter = InertAdapter()
        self.phase = "new"
        self.messages = 0
        self.calls = 0
        self.ids = set()
        self.lock = Lock()

    def _bound(self):
        return next((r for r in self.inputs.context.requests if r.request_id == self.request_id), None)

    def _tool(self, name):
        request = self._bound()
        if request is None or not registry_valid():
            return None
        return next((t for t in REGISTRY if (t.name, t.version, t.operation, "synthetic-record") ==
                     (name, request.tool_version, request.operation, request.target_id)
                     and request.tool_id == name), None)

    def _assessment(self, now, deadline):
        if self.monotonic() >= deadline:
            return ApprovalAssessment(ApprovalReason.TIME)
        result = self.inputs.assess(self.request_id, now)
        if self.monotonic() >= deadline:
            return ApprovalAssessment(ApprovalReason.TIME)
        return result

    @instrument("gateway_call", gateway_outcome)
    def _call(self, params):
        if self.calls >= MAX_CALLS:
            return _tool_error("rate_limited")
        self.calls += 1
        if type(params) is not dict or set(params) != {"name", "arguments"} or type(params["name"]) is not str:
            return _tool_error("invalid_tool_parameters")
        tool = self._tool(params["name"])
        args = params["arguments"]
        if tool is None or not tool.accepts(args):
            return _tool_error("tool_or_arguments_denied")
        request = self._bound()
        if digest("arguments", args) != request.arguments_digest:
            return _tool_error("arguments_binding_mismatch")
        deadline = min(self.started + SESSION_SECONDS, self.monotonic() + TOOL_SECONDS)

        def before_commit():
            if self.monotonic() >= deadline:
                raise ValueError("deadline")

        result = claim_dispatch(self.store, self.fingerprint, self.inputs.claim(),
                                lambda now: self._assessment(now, deadline),
                                clock=self.clock, before_commit=before_commit, adapter=self.source_adapter, journal_pin=self.journal_pin)
        if result.reason is not ApprovalReason.DISPATCH_CLAIMED:
            return _tool_error(result.reason.value)
        try:
            if (self.monotonic() >= deadline or result.valid_until is None
                    or self.clock() >= result.valid_until or not registry_valid()):
                raise ValueError("dispatch deadline or registry")
            receipt = self.adapter.invoke(tool, args)
            if self.monotonic() >= deadline:
                raise ValueError("execution deadline")
        except Exception:
            finish_dispatch(self.store, request.request_id, "unknown", "outcome_unknown", **({"journal_pin":self.journal_pin} if self.journal_pin is not None else {}))
            return _tool_error("outcome_unknown")
        if not finish_dispatch(self.store, request.request_id, "succeeded", receipt, **({"journal_pin":self.journal_pin} if self.journal_pin is not None else {})):
            return _tool_error("outcome_unknown")
        return {"content": [{"type": "text", "text": receipt}], "isError": False}

    @instrument("gateway_frame", gateway_outcome)
    def handle(self, raw):
        if not self.lock.acquire(blocking=False):
            return _error(None, -32000, "session_busy")
        try:
            return self._handle(raw)
        finally:
            self.lock.release()

    def _handle(self, raw):
        self.messages += 1
        if self.messages > MAX_MESSAGES or self.monotonic() >= self.started + SESSION_SECONDS:
            self.phase = "closed"
            return _error(None, -32000, "session_limit")
        try:
            message = parse_object(raw, FRAME_LIMITS)
        except FoundationError:
            return _error(None, -32700, "invalid_frame")
        if set(message) - {"jsonrpc", "id", "method", "params"} or message.get("jsonrpc") != "2.0" or type(message.get("method")) is not str:
            return _error(None, -32600, "invalid_request")
        method = message["method"]
        params = message.get("params", {})
        if "id" not in message:
            if method == "notifications/initialized" and self.phase == "initializing" and type(params) is dict and params == {}:
                self.phase = "ready"
            return None
        identifier = message["id"]
        if type(identifier) not in (int, str) or identifier in self.ids:
            return _error(None, -32600, "invalid_request_id")
        self.ids.add(identifier)
        if method == "initialize":
            if self.phase != "new" or type(params) is not dict or set(params) != {"protocolVersion", "capabilities", "clientInfo"}:
                return _error(identifier, -32602, "invalid_initialize")
            info = params["clientInfo"]
            if (params["protocolVersion"] != PROTOCOL_VERSION or type(params["capabilities"]) is not dict
                    or type(info) is not dict or set(info) != {"name", "version"}
                    or any(type(v) is not str or not v for v in info.values())):
                return _error(identifier, -32602, "unsupported_profile")
            self.phase = "initializing"
            return _response(identifier, {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                                          "serverInfo": {"name": "agent-action-proof-synthetic", "version": "0.1.0.dev10"}})
        if method == "ping" and params == {} and self.phase in {"initializing", "ready"}:
            return _response(identifier, {})
        if self.phase != "ready":
            return _error(identifier, -32000, "not_initialized")
        if method == "tools/list" and params == {}:
            request = self._bound()
            tool = self._tool(request.tool_id) if request else None
            approved = self._assessment(self.clock(), min(self.started + SESSION_SECONDS, self.monotonic() + TOOL_SECONDS))
            return _response(identifier, {"tools": [tool.definition()] if tool and approved.approval_verified and digest("arguments", {"target": "synthetic-record"}) == request.arguments_digest else []})
        if method == "tools/call":
            return _response(identifier, self._call(params))
        return _error(identifier, -32601, "method_not_supported")


def serve(gateway, input_fd, output):
    buffer = bytearray()
    while gateway.phase != "closed":
        remaining = gateway.started + SESSION_SECONDS - gateway.monotonic()
        if remaining <= 0:
            return 4
        readable, _, _ = select.select([input_fd], [], [], min(IDLE_SECONDS, remaining))
        if not readable:
            return 4
        chunk = os.read(input_fd, 4096)
        if not chunk:
            return 0 if not buffer else 2
        buffer.extend(chunk)
        while b"\n" in buffer:
            line, _, tail = buffer.partition(b"\n")
            buffer = bytearray(tail)
            if len(line) > MAX_FRAME:
                return 2
            result = gateway.handle(bytes(line))
            if result is not None:
                output.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
                output.flush()
            if gateway.phase == "closed":
                return 4
        if len(buffer) > MAX_FRAME:
            return 2


class ClientFailure(Exception):
    pass


class LocalTransport:
    def __init__(self, gateway):
        self.gateway = gateway

    def exchange(self, message):
        return self.gateway.handle(json.dumps(message, separators=(",", ":")).encode())

    def close(self):
        self.gateway.phase = "closed"


class StdioTransport:
    def __init__(self, process, timeout=45):
        self.process = process
        self.deadline = time.monotonic() + min(timeout, 45)
        self.buffer = bytearray()
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)

    def _wait(self, readers, writers):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ClientFailure()
        readable, writable, _ = select.select(readers, writers, [], remaining)
        if not readable and not writable:
            raise ClientFailure()

    def exchange(self, message):
        data = json.dumps(message, separators=(",", ":")).encode() + b"\n"
        if len(data) > 4096:
            raise ClientFailure()
        fd = self.process.stdin.fileno()
        offset = 0
        while offset < len(data):
            self._wait([], [fd])
            try:
                count = os.write(fd, data[offset:])
            except BlockingIOError:
                continue
            if count <= 0:
                raise ClientFailure()
            offset += count
        if "id" not in message:
            return None
        fd = self.process.stdout.fileno()
        while b"\n" not in self.buffer:
            self._wait([fd], [])
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                raise ClientFailure()
            self.buffer.extend(chunk)
            if len(self.buffer) > MAX_FRAME:
                raise ClientFailure()
        line, _, tail = self.buffer.partition(b"\n")
        self.buffer = bytearray(tail)
        return parse_object(bytes(line), FRAME_LIMITS)

    def close(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=1)
        except Exception:
            self.process.kill()
            self.process.wait(timeout=2)
        finally:
            self.process.stdout.close()


def _request(transport, method, identifier, params):
    response = transport.exchange({"jsonrpc": "2.0", "id": identifier,
                                   "method": method, "params": params})
    if (type(response) is not dict or set(response) != {"jsonrpc", "id", "result"}
            or response["jsonrpc"] != "2.0" or type(response["id"]) is not int
            or response["id"] != identifier or type(response["result"]) is not dict):
        raise ClientFailure()
    return response["result"]


class AgentSession:
    def __init__(self, transport):
        self.transport = transport
        self.state = "new"
        self.lock = Lock()

    def run(self, call, cancelled=lambda: False):
        sent = False
        with self.lock:
            if self.state != "new":
                return AdapterReceipt(call.adapter, "not_dispatched", "session_closed")
            self.state = "running"
        try:
            if cancelled():
                return AdapterReceipt(call.adapter, "not_dispatched", "cancelled_before_call")
            initialized = _request(self.transport, "initialize", 1, {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                "clientInfo": {"name": "aap-adapter", "version": "1"}})
            if (initialized.get("protocolVersion") != PROTOCOL_VERSION
                    or initialized.get("capabilities") != {"tools": {}}
                    or initialized.get("serverInfo", {}).get("name") != "agent-action-proof-synthetic"):
                raise ClientFailure()
            self.transport.exchange({"jsonrpc": "2.0", "method": "notifications/initialized"})
            listed = _request(self.transport, "tools/list", 2, {})
            expected = next((t for t in REGISTRY if t.name == call.tool), None)
            if expected is None or listed != {"tools": [expected.definition()]}:
                return AdapterReceipt(call.adapter, "not_dispatched", "bound_tool_unavailable")
            if cancelled():
                return AdapterReceipt(call.adapter, "not_dispatched", "cancelled_before_call")
            sent = True
            response = _request(self.transport, "tools/call", 3, {
                "name": call.tool, "arguments": call.arguments()})
            if (response.get("isError") is False
                    and response == {"isError": False, "content": [{"type": "text", "text": expected.receipt}]}):
                return AdapterReceipt(call.adapter, "observed_synthetic_success", "gateway_receipt", expected.receipt)
            return AdapterReceipt(call.adapter, "outcome_unconfirmed", "gateway_did_not_confirm")
        except Exception:
            return AdapterReceipt(call.adapter, "outcome_unconfirmed" if sent else "not_dispatched",
                                  "transport_failure")
        finally:
            with self.lock:
                self.state = "closed"
            try:
                self.transport.close()
            except Exception:
                pass
