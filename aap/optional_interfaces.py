import hashlib
import hmac
import json
import os
import re
import signal
import selectors
import socketserver
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from .telemetry import Collector, collect, observe, assessment_outcome, http_outcome
from .contracts import Limits, parse_object, read_regular_file, FoundationError

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-20"
ASSETS = {"/dashboard": ("dashboard.html", "text/html; charset=utf-8"),
          "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
          "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8")}
DASHBOARD_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"
API_VERSION = "1"
CONFIG_VERSION = "aap-local-api-config/1"
MAX_HEADER = 8192
MAX_BODY = 1024
MAX_RESPONSE = 512 * 1024
READ_TIMEOUT = 5
WORK_TIMEOUT = 45
MAX_CONNECTIONS = 4
RATE_LIMIT = 30
TOKEN_LIMIT = 12
WINDOW = 60
OPERATIONS = {
    "policy": ("input", "expected-revision", "expected-digest"),
    "identity": ("input", "trust", "proof", "request-id", "reference-time"),
    "approval": ("input", "trust", "approval-trust", "proof", "grant", "request-id", "reference-time"),
    "evidence": ("snapshot", "attestation", "evidence-trust", "anchor"),
    "replay": ("bundle", "scope", "attestation", "evidence-trust", "anchor"),
    "risk": ("bundle", "scope", "attestation", "evidence-trust", "anchor"),
}
TEXT_FIELDS = frozenset({"expected-revision", "expected-digest", "request-id", "reference-time"})
SCHEMAS = {"policy": "aap-policy-assessment/1", "identity": "aap-identity-assessment/1",
           "approval": "aap-approval-assessment/1", "evidence": "aap-crypto-assessment/1",
           "replay": "aap-replay-report/1", "risk": "aap-risk-assessment/1"}
STATUS = {1: "findings_or_rejected", 2: "invalid_input", 3: "advisory", 4: "operational_error"}
REASONS = {200:"OK", 400:"Bad Request", 401:"Unauthorized", 403:"Forbidden",
           404:"Not Found", 405:"Method Not Allowed", 408:"Request Timeout",
           413:"Content Too Large", 415:"Unsupported Media Type", 422:"Unprocessable Content",
           429:"Too Many Requests", 431:"Request Header Fields Too Large",
           502:"Bad Gateway", 503:"Service Unavailable", 504:"Gateway Timeout"}


class ApiError(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class Job:
    identifier: str
    operation: str
    arguments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Credential:
    digest: str
    jobs: frozenset[str]
    telemetry: bool = False


@dataclass(frozen=True, slots=True)
class Configuration:
    jobs: tuple[Job, ...]
    credentials: tuple[Credential, ...]


def _require(condition):
    if not condition:
        raise ValueError("invalid_api_config")


def _id(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value) is not None


def load_configuration(path):
    raw = read_regular_file(path, Limits(max_bytes=131072, max_nodes=8192), private=True)
    document = parse_object(raw, Limits(max_bytes=131072, max_nodes=8192))
    _require(set(document) == {"schema_version", "jobs", "credentials"}
             and document["schema_version"] == CONFIG_VERSION)
    _require(type(document["jobs"]) is list and 1 <= len(document["jobs"]) <= 64)
    jobs = []
    identifiers = set()
    for row in document["jobs"]:
        _require(type(row) is dict and set(row) == {"id", "operation", "parameters"})
        identifier, operation, params = row["id"], row["operation"], row["parameters"]
        _require(_id(identifier) and identifier not in identifiers and type(operation) is str
                 and operation in OPERATIONS and type(params) is dict
                 and set(params) == set(OPERATIONS[operation]))
        arguments = []
        for key in OPERATIONS[operation]:
            value = params[key]
            _require(type(value) is str and 1 <= len(value) <= 4096
                     and all(32 <= ord(c) < 127 for c in value))
            if key in TEXT_FIELDS:
                _require(len(value) <= 256)
            else:
                _require(Path(value).is_absolute())
            arguments.append("--" + key + "=" + value)
        jobs.append(Job(identifier, operation, tuple(arguments)))
        identifiers.add(identifier)
    _require(type(document["credentials"]) is list and 1 <= len(document["credentials"]) <= 16)
    credentials, hashes = [], set()
    for row in document["credentials"]:
        _require(type(row) is dict and set(row) in ({"token_sha256", "jobs"}, {"token_sha256", "jobs", "telemetry"})
                 and type(row.get("telemetry",False)) is bool)
        digest, grants = row["token_sha256"], row["jobs"]
        _require(type(digest) is str and re.fullmatch("[a-f0-9]{64}", digest) is not None
                 and digest not in hashes and type(grants) is list and 1 <= len(grants) <= 64
                 and all(_id(g) and g in identifiers for g in grants) and len(set(grants)) == len(grants))
        credentials.append(Credential(digest, frozenset(grants), row.get("telemetry",False)))
        hashes.add(digest)
    return Configuration(tuple(jobs), tuple(credentials))


def _error(code):
    return {"schema_version":"aap-api-error/1", "error":code, "dispatch_authorized":False}


def _validate_response(raw, operation, returncode):
    if len(raw) > MAX_RESPONSE:
        raise ApiError(502, "invalid_worker_response")
    try:
        value = parse_object(raw, Limits(max_bytes=MAX_RESPONSE))
        if (set(value) != {"schema_version","api_version","operation","status","exit_code","dispatch_authorized","report"}
                or value["schema_version"] != "aap-sdk-result/1" or value["api_version"] != API_VERSION
                or value["operation"] != operation or type(value["exit_code"]) is not int
                or value["exit_code"] not in STATUS or returncode != value["exit_code"]
                or value["status"] != STATUS[returncode] or value["dispatch_authorized"] is not False
                or type(value["report"]) is not dict):
            raise ValueError()
        report = value["report"]
        schema = report.get("schema_version")
        if (schema != SCHEMAS[operation] and not
                (schema == "aap-foundation-inspection/1" and returncode in (2,4))):
            raise ValueError()
        pending = [report]
        while pending:
            item = pending.pop()
            if type(item) is dict:
                if item.get("dispatch_authorized", False) is not False:
                    raise ValueError()
                pending.extend(item.values())
            elif type(item) is list:
                pending.extend(item)
        if "exit_code" in report and (type(report["exit_code"]) is not int or report["exit_code"] != returncode):
            raise ValueError()
        return value
    except (FoundationError, TypeError, ValueError, KeyError):
        raise ApiError(502, "invalid_worker_response") from None


def _collect_worker(process):
    deadline = time.monotonic() + WORK_TIMEOUT
    data = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise ApiError(504, "verification_timeout")
                chunk = os.read(process.stdout.fileno(), min(65536, MAX_RESPONSE + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_RESPONSE:
                    raise ApiError(502, "response_limit")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ApiError(504, "verification_timeout")
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise ApiError(504, "verification_timeout") from None
        return bytes(data)
    finally:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
        process.stdout.close()


def execute_job(job, *, trace=False):
    root = Path(__file__).resolve().parents[1]
    process = subprocess.Popen(
        [sys.executable, "-E", "-s", "-B", "-m", "aap", "--internal-verification-worker", *(["dashboard-trace"] if trace else ["report", job.operation]), *job.arguments],
        cwd=root, env={"LANG":"C", "LC_ALL":"C", "PATH":"/usr/bin:/bin"},
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        start_new_session=True, close_fds=True)
    raw = _collect_worker(process)
    value = _validate_trace(raw, process.returncode) if trace else _validate_response(raw, job.operation, process.returncode)
    return {1:200, 2:422, 3:200, 4:503}[process.returncode], value


class LocalServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = False
    request_queue_size = 8

    def __init__(self, configuration, port=8765, *, dashboard=False, telemetry=False):
        if sys.platform != "linux" or type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("unsupported_api_platform_or_port")
        self.configuration = configuration
        self.telemetry = Collector() if telemetry else None
        self.dashboard = dashboard
        self.assets = {route: (read_regular_file(Path(__file__).with_name(name), Limits(max_bytes=131072)), mime)
                       for route, (name, mime) in ASSETS.items()} if dashboard else {}
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.lock = threading.Lock()
        self.global_window = deque()
        self.token_windows = {c.digest: deque() for c in configuration.credentials}
        super().__init__(("127.0.0.1", port), Handler)

    def _rate(self, window, limit):
        now = time.monotonic()
        while window and window[0] <= now - WINDOW:
            window.popleft()
        if len(window) >= limit:
            raise ApiError(429, "rate_limited")
        window.append(now)

    def authenticate(self, header):
        if not re.fullmatch(r"Bearer [a-f0-9]{64}", header):
            raise ApiError(401, "authentication_required")
        digest = hashlib.sha256(header[7:].encode("ascii")).hexdigest()
        matched = None
        for credential in self.configuration.credentials:
            if hmac.compare_digest(digest, credential.digest):
                matched = credential
        if matched is None:
            raise ApiError(401, "authentication_required")
        with self.lock:
            self._rate(self.token_windows[matched.digest], TOKEN_LIMIT)
        return matched

    def process_request(self, request, client_address):
        try:
            with self.lock:
                self._rate(self.global_window, RATE_LIMIT)
            if not self.slots.acquire(blocking=False):
                raise ApiError(503, "service_busy")
        except ApiError as exc:
            with collect(self.telemetry):
                observe("api_admission",lambda: exc.status,lambda value: "limited" if value in (429,503) else http_outcome(value))
            try:
                request.settimeout(0.2)
                _send(request, exc.status, _error(exc.code))
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        pass


def _send(connection, status, document):
    if isinstance(document, tuple):
        data, mime = document
        headers = ["HTTP/1.1 200 OK", "Content-Type: " + mime, "Content-Length: " + str(len(data)),
                   "Connection: close", "Cache-Control: no-store", "X-Content-Type-Options: nosniff",
                   "X-Frame-Options: DENY", "Referrer-Policy: no-referrer",
                   "Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()",
                   "Cross-Origin-Resource-Policy: same-origin", "Content-Security-Policy: " + DASHBOARD_CSP]
        connection.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + data)
        return
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")
    if len(data) > MAX_RESPONSE:
        status, data = 502, b'{"schema_version":"aap-api-error/1","error":"response_limit","dispatch_authorized":false}'
    headers = ["HTTP/1.1 " + str(status) + " " + REASONS[status],
               "Content-Type: application/json", "Content-Length: " + str(len(data)),
               "Connection: close", "Cache-Control: no-store", "Pragma: no-cache",
               "X-Content-Type-Options: nosniff", "X-Frame-Options: DENY",
               "Content-Security-Policy: default-src 'none'; frame-ancestors 'none'",
               "Referrer-Policy: no-referrer", "Cross-Origin-Resource-Policy: same-origin"]
    if status == 401:
        headers.append('WWW-Authenticate: Bearer realm="aap-local"')
    if status == 405:
        headers.append("Allow: GET, POST")
    if status == 429:
        headers.append("Retry-After: 60")
    connection.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + data)


class Handler(socketserver.BaseRequestHandler):
    def _receive(self, length, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ApiError(408, "request_timeout")
        self.request.settimeout(remaining)
        try:
            data = self.request.recv(length)
        except TimeoutError:
            raise ApiError(408, "request_timeout") from None
        if not data:
            raise ApiError(400, "incomplete_request")
        return data

    def _request(self):
        deadline = time.monotonic() + READ_TIMEOUT
        buffer = bytearray()
        while b"\r\n\r\n" not in buffer:
            if len(buffer) >= MAX_HEADER:
                raise ApiError(431, "header_limit")
            buffer.extend(self._receive(min(4096, MAX_HEADER-len(buffer)), deadline))
        header, body = bytes(buffer).split(b"\r\n\r\n", 1)
        try:
            lines = header.decode("ascii").split("\r\n")
            method, path, version = lines[0].split(" ")
            if version != "HTTP/1.1":
                raise ValueError()
            headers = {}
            for line in lines[1:]:
                name, value = line.split(":", 1)
                name = name.lower()
                if (not re.fullmatch("[a-z0-9-]{1,64}", name) or name in headers
                        or any(ord(c) < 32 or ord(c) > 126 for c in value)):
                    raise ValueError()
                headers[name] = value.strip(" ")
        except (ValueError, UnicodeError):
            raise ApiError(400, "invalid_http_request") from None
        allowed = {"host","authorization","content-type","content-length","accept",
                   "user-agent","accept-encoding","connection"}
        if self.server.dashboard:
            allowed.update({"origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
                            "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "accept-language",
                            "cache-control", "pragma", "upgrade-insecure-requests", "priority"})
            if headers.get("sec-fetch-site") not in (None, "none", "same-origin"):
                raise ApiError(403, "cross_origin_rejected")
            if "origin" in headers and headers["origin"] != "http://127.0.0.1:" + str(self.server.server_address[1]):
                raise ApiError(403, "cross_origin_rejected")
        if headers.get("connection","close").lower() not in ("close","keep-alive"):
            raise ApiError(400, "invalid_http_request")
        if set(headers) - allowed:
            raise ApiError(403, "unsupported_header")
        if headers.get("host") != "127.0.0.1:" + str(self.server.server_address[1]):
            raise ApiError(403, "invalid_host")
        if self.server.dashboard and method == "GET" and path in self.server.assets:
            if headers.get("content-length", "0") != "0" or body:
                raise ApiError(400, "unexpected_body")
            return 200, self.server.assets[path]
        credential = self.server.authenticate(headers.get("authorization", ""))
        if method not in ("GET", "POST"):
            raise ApiError(405, "method_not_allowed")
        if method == "GET":
            if headers.get("content-length", "0") != "0" or body:
                raise ApiError(400, "unexpected_body")
            if path in ("/v1/telemetry","/v1/telemetry/prometheus"):
                if self.server.telemetry is None:
                    raise ApiError(404,"route_not_found")
                if not credential.telemetry:
                    raise ApiError(403,"telemetry_not_authorized")
                if path.endswith("/prometheus"):
                    return 200,(self.server.telemetry.prometheus().encode("ascii"),"text/plain; version=0.0.4; charset=utf-8")
                from .reporting import render_operational
                return 200, render_operational(self.server.telemetry)
            if self.server.dashboard and path == "/v1/jobs":
                return 200, {"schema_version":"aap-dashboard-jobs/1", "dispatch_authorized":False,
                             "jobs":[{"id":j.identifier, "operation":j.operation} for j in self.server.configuration.jobs
                                     if j.identifier in credential.jobs]}
            if path not in ("/v1/health", "/v1/readiness"):
                raise ApiError(404, "route_not_found")
            return 200, {"schema_version":"aap-api-health/1", "status":"available",
                         "check":"configuration_loaded" if path.endswith("readiness") else "process_alive",
                         "verification_readiness_proven":False, "dispatch_authorized":False}
        operation = path.removeprefix("/v1/")
        audit = operation == "audit"
        trace = self.server.dashboard and operation == "trace"
        if path != "/v1/" + operation or (operation not in OPERATIONS and not trace and not audit):
            raise ApiError(404, "route_not_found")
        if headers.get("content-type") != "application/json":
            raise ApiError(415, "json_required")
        size = headers.get("content-length", "")
        if not re.fullmatch(r"[0-9]{1,6}", size):
            raise ApiError(400, "invalid_content_length")
        length = int(size)
        if length > MAX_BODY:
            raise ApiError(413, "body_limit")
        if len(body) > length:
            raise ApiError(400, "unexpected_body")
        while len(body) < length:
            body += self._receive(length-len(body), deadline)
        try:
            value = parse_object(body, Limits(max_bytes=MAX_BODY,max_nodes=16,max_depth=4))
            if set(value) != {"job"} or not _id(value["job"]):
                raise ValueError()
        except (FoundationError, ValueError):
            raise ApiError(400, "invalid_request") from None
        if value["job"] not in credential.jobs:
            raise ApiError(403, "job_not_authorized")
        job = next((j for j in self.server.configuration.jobs if j.identifier == value["job"]), None)
        if job is None or (not audit and job.operation != ("replay" if trace else operation)):
            raise ApiError(403, "job_not_authorized")
        if audit:
            return observe("audit",lambda: self._audit_job(job),lambda pair:http_outcome(pair[0]))
        return self._observed_job(job,trace=trace)

    def _audit_job(self, job):
        from .reporting import audit_assessment, report_manifest
        status, result = self._observed_job(job)
        report = audit_assessment(result)
        return status, {"schema_version":"aap-audit-response/1","dispatch_authorized":False,
                        "report":report,"manifest":report_manifest(report)}

    def _observed_job(self, job, *, trace=False):
        def run():
            try:
                return execute_job(job, trace=True) if trace else execute_job(job)
            except ApiError as exc:
                return exc.status,_error(exc.code)
        def classify(pair):
            status,value=pair
            if not trace and value.get("schema_version")=="aap-sdk-result/1":
                return assessment_outcome(value)
            if trace and value.get("schema_version")=="aap-dashboard-trace/1":
                return {1:"rejected",2:"invalid",3:"advisory",4:"error"}[value["exit_code"]]
            return http_outcome(status)
        result=observe("trace" if trace else job.operation,run,classify)
        if result[1].get("schema_version")=="aap-api-error/1":
            raise ApiError(result[0],result[1]["error"])
        return result

    def handle(self):
        with collect(self.server.telemetry):
            observe("api",self._respond,http_outcome)

    def _respond(self):
        try:
            status, document = self._request()
        except ApiError as exc:
            status, document = exc.status, _error(exc.code)
        except Exception:
            status, document = 503, _error("verification_unavailable")
        try:
            self.request.settimeout(2)
            _send(self.request, status, document)
        except OSError:
            pass
        return status


def serve_api(config_path, port=8765, *, dashboard=False, telemetry=False):
    try:
        configuration = load_configuration(config_path)
        with LocalServer(configuration, port, dashboard=dashboard, telemetry=telemetry) as server:
            print("aap:local_api_ready:" + str(server.server_address[1]), file=sys.stderr, flush=True)
            server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        return 0
    except Exception:
        print("aap:local_api_unavailable", file=sys.stderr)
        return 4
    return 0



def _validate_trace(raw, returncode):
    try:
        value = parse_object(raw, Limits(max_bytes=MAX_RESPONSE))
        if (set(value) != {"schema_version","status","exit_code","snapshot_integrity_verified",
                          "independent_effects_verified","dispatch_authorized","event_count","events","checkpoints","truncated"}
                or value["schema_version"] != "aap-dashboard-trace/1"
                or type(value["exit_code"]) is not int or value["exit_code"] != returncode or returncode not in STATUS
                or value["status"] not in ("findings","incomplete","replayed_consistent","invalid_input","operational_error","unavailable")
                or value["dispatch_authorized"] is not False or value["independent_effects_verified"] is not False
                or type(value["snapshot_integrity_verified"]) is not bool or type(value["truncated"]) is not bool
                or type(value["event_count"]) is not int or not 0 <= value["event_count"] <= 10000
                or type(value["events"]) is not list or len(value["events"]) != min(256,value["event_count"])
                or value["truncated"] != (value["event_count"] > 256)
                or type(value["checkpoints"]) is not list or len(value["checkpoints"]) > 64):
            raise ValueError()
        if value["status"] in ("invalid_input","unavailable") and value["snapshot_integrity_verified"]:
            raise ValueError()
        if not value["snapshot_integrity_verified"] and (value["events"] or value["checkpoints"]):
            raise ValueError()
        kinds = {"adapter_ingress": {"local","mcp","openai","anthropic","langchain","direct"},
                 "identity_verified":{"verified"}, "policy_evaluated":{"approval_required"},
                 "approval_verified":{"verified"}, "approval_consumed":{"consumed"},
                 "dispatch_claimed":{"pending"}, "dispatch_receipt":{"synthetic_read","synthetic_write","outcome_unknown"},
                 "attempt_denied":{"rejected"}, "attempt_replayed":{"rejected"}}
        prior = {}
        for index, row in enumerate(value["events"], 1):
            if (type(row) is not dict or set(row) != {"sequence","attempt","kind","detail","predecessor"}
                    or type(row["sequence"]) is not int or row["sequence"] != index
                    or type(row["attempt"]) is not int or not 1 <= row["attempt"] <= 256
                    or row["kind"] not in kinds or row["detail"] not in kinds[row["kind"]]
                    or (row["predecessor"] is not None and type(row["predecessor"]) is not int)
                    or row["predecessor"] != prior.get(row["attempt"])):
                raise ValueError()
            prior[row["attempt"]] = index
        previous = -1
        for index, row in enumerate(value["checkpoints"], 1):
            if (type(row) is not dict or set(row) != {"index","sequence"} or type(row["index"]) is not int
                    or row["index"] != index or type(row["sequence"]) is not int
                    or not previous < row["sequence"] <= value["event_count"]):
                raise ValueError()
            previous = row["sequence"]
        if value["snapshot_integrity_verified"] and previous != value["event_count"]:
            raise ValueError()
        return value
    except (FoundationError, ValueError, TypeError, KeyError):
        raise ApiError(502, "invalid_worker_response") from None
