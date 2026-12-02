import json
import re
import secrets
import threading
import time
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps

VERSION = "aap-local-telemetry/1"
OPERATIONS = ("inspect", "policy", "identity", "approval", "evidence", "replay", "risk",
              "gateway_frame", "gateway_call", "api", "api_admission", "audit", "trace", "report_export")
OUTCOMES = ("advisory", "verified", "matched", "mixed", "rejected", "invalid", "error",
            "timeout", "limited", "completed", "unknown")
BUCKETS_MS = (1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000, 15000, 45000)
MAX_DURATION_MS = 3600000
MAX_OBSERVATIONS = 1000000000
TRACE_LIMIT = 128
TRACE_TTL_SECONDS = 300
_FAILURE = frozenset({"error", "timeout"})
_CURRENT = ContextVar("aap_telemetry", default=None)
_PARENT = ContextVar("aap_telemetry_parent", default=None)


class Collector:
    def __init__(self, *, clock=time.monotonic_ns):
        self._clock = clock
        self._lock = threading.Lock()
        self._metrics = {}
        self._spans = deque(maxlen=TRACE_LIMIT)
        self._dropped = 0

    def _prune(self, now):
        cutoff = now - TRACE_TTL_SECONDS * 1000000000
        while self._spans and self._spans[0][0] <= cutoff:
            self._spans.popleft()

    def _record(self, operation, outcome, start, trace_id, span_id, parent_id):
        if (type(operation) is not str or operation not in OPERATIONS or type(outcome) is not str
                or outcome not in OUTCOMES or not _valid_id(trace_id,32) or not _valid_id(span_id,16)
                or (parent_id is not None and not _valid_id(parent_id,16))):
            return
        with self._lock:
            now = self._clock()
            self._prune(now)
            if type(start) is not int or type(now) is not int or now < start:
                self._dropped = min(MAX_OBSERVATIONS, self._dropped + 1)
                return
            duration = min(MAX_DURATION_MS, (now - start) // 1000000)
            row = self._metrics.setdefault(operation, {"count":0,"duration_ms_sum":0,
                    "buckets":[0]*(len(BUCKETS_MS)+1),"outcomes":{key:0 for key in OUTCOMES}})
            if row["count"] >= MAX_OBSERVATIONS:
                self._dropped = min(MAX_OBSERVATIONS, self._dropped + 1)
                return
            row["count"] += 1
            row["duration_ms_sum"] += duration
            row["outcomes"][outcome] += 1
            for index, upper in enumerate(BUCKETS_MS):
                if duration <= upper:
                    row["buckets"][index] += 1
            row["buckets"][-1] += 1
            self._spans.append((now, {"schema_version":"aap-telemetry-span/1",
                "trace_id":trace_id,"span_id":span_id,"parent_span_id":parent_id,
                "operation":operation,"outcome":outcome,"duration_ms":duration}))

    def snapshot(self, *, include_traces=True):
        with self._lock:
            self._prune(self._clock())
            rows = [{"operation":op,"count":r["count"],"duration_ms_sum":r["duration_ms_sum"],
                     "buckets":list(r["buckets"]),"outcomes":dict(r["outcomes"])}
                    for op,r in sorted(self._metrics.items())]
            spans = [dict(row) for _,row in self._spans] if include_traces else []
            dropped = self._dropped
        alerts = []
        for row in rows:
            outcomes = row["outcomes"]
            failures = sum(outcomes[key] for key in _FAILURE)
            row["failure_count"] = failures
            row["failure_rate_basis_points"] = failures * 10000 // row["count"]
            if failures >= 3 and failures * 5 >= row["count"]:
                alerts.append({"operation":row["operation"],"code":"elevated_operational_failures"})
            if outcomes["limited"] >= 3:
                alerts.append({"operation":row["operation"],"code":"repeated_resource_limits"})
            if row["operation"] in ("identity","approval","evidence") and outcomes["rejected"] >= 3:
                alerts.append({"operation":row["operation"],"code":"repeated_verification_rejections"})
            if row["operation"] == "gateway_call" and outcomes["unknown"]:
                alerts.append({"operation":row["operation"],"code":"synthetic_outcome_unconfirmed"})
        if dropped:
            alerts.append({"operation":"collector","code":"observations_dropped"})
        return {"schema_version":VERSION,"scope":"process_local","dispatch_authorized":False,
                "production_certified":False,"verification_readiness_proven":False,
                "retention":{"trace_limit":TRACE_LIMIT,"trace_ttl_seconds":TRACE_TTL_SECONDS,
                             "storage":"memory_only","counter_scope":"process_lifetime"},
                "bucket_bounds_ms":list(BUCKETS_MS),"metrics":rows,"traces":spans,
                "dropped_observations":dropped,"alerts":alerts,
                "health":"attention" if alerts else "observed" if rows else "not_observed"}

    def prometheus(self):
        data = self.snapshot(include_traces=False)
        lines = ["# HELP aap_operations_total Completed local observations by fixed outcome.",
                 "# TYPE aap_operations_total counter"]
        for row in data["metrics"]:
            for outcome, count in sorted(row["outcomes"].items()):
                lines.append('aap_operations_total{operation="%s",outcome="%s"} %d' %
                             (row["operation"],outcome,count))
        lines.extend(["# HELP aap_operation_duration_seconds Local observation duration in seconds.",
                      "# TYPE aap_operation_duration_seconds histogram"])
        for row in data["metrics"]:
            labels = 'operation="'+row["operation"]+'"'
            for index, upper in enumerate(BUCKETS_MS):
                lines.append('aap_operation_duration_seconds_bucket{%s,le="%s"} %d' %
                             (labels,_seconds(upper),row["buckets"][index]))
            lines.append('aap_operation_duration_seconds_bucket{%s,le="+Inf"} %d' % (labels,row["count"]))
            lines.append('aap_operation_duration_seconds_sum{%s} %s' % (labels,_seconds(row["duration_ms_sum"])))
            lines.append('aap_operation_duration_seconds_count{%s} %d' % (labels,row["count"]))
        lines.extend(["# HELP aap_telemetry_dropped_total Observations rejected by collector bounds.",
                      "# TYPE aap_telemetry_dropped_total counter",
                      "aap_telemetry_dropped_total "+str(data["dropped_observations"])])
        return "\n".join(lines)+"\n"

    def logs(self):
        return "".join(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n"
                       for row in self.snapshot()["traces"])


def _valid_id(value,length):
    return type(value) is str and re.fullmatch("[a-f0-9]{"+str(length)+"}",value) is not None and any(c!="0" for c in value)


def _seconds(ms):
    return str(ms//1000)+"."+str(ms%1000).zfill(3)


@contextmanager
def collect(collector):
    current = _CURRENT.set(collector)
    parent = _PARENT.set(None)
    try:
        yield collector
    finally:
        _PARENT.reset(parent)
        _CURRENT.reset(current)


def _id(size):
    value = secrets.token_hex(size)
    return value if int(value,16) else "0"*(size*2-1)+"1"


def observe(operation, function, classify):
    collector = _CURRENT.get()
    if collector is None or type(operation) is not str or operation not in OPERATIONS:
        return function()
    try:
        parent = _PARENT.get()
        trace_id = parent[0] if parent else _id(16)
        span_id = _id(8)
        start = collector._clock()
        token = _PARENT.set((trace_id,span_id))
    except Exception:
        return function()
    outcome = "error"
    try:
        result = function()
        try:
            candidate = classify(result)
            outcome = candidate if type(candidate) is str and candidate in OUTCOMES else "unknown"
        except Exception:
            outcome = "unknown"
        return result
    finally:
        _PARENT.reset(token)
        try:
            collector._record(operation,outcome,start,trace_id,span_id,parent[1] if parent else None)
        except Exception:
            pass


def instrument(operation, classify):
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            return observe(operation,lambda: function(*args,**kwargs),classify)
        return wrapped
    return decorate


def assessment_outcome(value):
    envelope = value if type(value) is dict else value.to_dict()
    code = envelope["exit_code"]
    if code == 1:
        return "rejected"
    if code == 2:
        return "invalid"
    if code == 4:
        return "error"
    if code != 3:
        return "unknown"
    operation, report = envelope["operation"], envelope["report"]
    if operation == "policy":
        rows = report["decisions"]
        if not rows or report["missing_claimed_requests"]:
            return "unknown"
        matches = sum(row["policy_match"] is True for row in rows)
        return "matched" if matches == len(rows) else "mixed" if matches else "rejected"
    field = {"identity":"identity_verified","approval":"approval_verified",
             "evidence":"snapshot_integrity_verified"}.get(operation)
    if field:
        return "verified" if report.get(field) is True else "unknown"
    return "advisory"


def http_outcome(status):
    if status in (408,504):
        return "timeout"
    if status == 429:
        return "limited"
    if status >= 500:
        return "error"
    if status in (401,403):
        return "rejected"
    if status >= 400:
        return "invalid"
    return "completed"


def gateway_outcome(result):
    if result is None:
        return "completed"
    if "error" in result:
        reason=result["error"].get("message")
        if reason in ("session_busy","session_limit"):
            return "limited"
        if reason in ("invalid_frame","invalid_request","invalid_request_id","invalid_initialize","unsupported_profile"):
            return "invalid"
        return "rejected"
    value = result.get("result",result)
    if value.get("isError") is False:
        return "completed"
    if value.get("isError") is True:
        content = value.get("content",[])
        reason = content[0].get("text") if content else None
        if reason == "outcome_unknown":
            return "unknown"
        if reason == "rate_limited":
            return "limited"
        if reason in ("approval_store_unavailable","crypto_provider_unavailable","clock_rollback"):
            return "error"
        if reason == "invalid_tool_parameters":
            return "invalid"
        return "rejected"
    return "completed"
