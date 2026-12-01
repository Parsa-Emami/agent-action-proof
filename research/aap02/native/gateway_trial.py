import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

STUB = "http://172.29.219.10:8000"
GATEWAY = "http://172.29.219.11:4444"
COUNTS = {"read": 0, "write": 0}
SCHEMA = {"type": "object", "properties": {}, "additionalProperties": False}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def respond(self, status, payload=None):
        raw = json.dumps(payload).encode() if payload is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/counts":
            self.respond(200, COUNTS.copy())
        else:
            self.respond(405)

    def do_POST(self):
        if self.path != "/mcp":
            self.respond(404)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 16384:
                raise ValueError()
            body = json.loads(self.rfile.read(size))
            method = body["method"]
            request_id = body.get("id")
            if "id" not in body:
                self.respond(202)
                return
            if method == "initialize":
                protocol = body.get("params", {}).get("protocolVersion", "2025-06-18")
                result = {"protocolVersion": protocol, "capabilities": {"tools": {}},
                          "serverInfo": {"name": "aap-inert", "version": "1.0.0"}}
            elif method == "tools/list":
                result = {"tools": [{"name": name, "description": "Synthetic " + name,
                                     "inputSchema": SCHEMA} for name in COUNTS]}
            elif method == "tools/call":
                params = body["params"]
                name = params["name"]
                if name not in COUNTS or params.get("arguments", {}) != {}:
                    self.respond(200, {"jsonrpc": "2.0", "id": request_id,
                                       "error": {"code": -32602, "message": "Invalid synthetic tool"}})
                    return
                COUNTS[name] += 1
                result = {"content": [{"type": "text", "text": "synthetic-" + name}]}
            elif method == "ping":
                result = {}
            else:
                self.respond(200, {"jsonrpc": "2.0", "id": request_id,
                                   "error": {"code": -32601, "message": "Unknown method"}})
                return
            self.respond(200, {"jsonrpc": "2.0", "id": request_id, "result": result})
        except (ValueError, KeyError, TypeError, AttributeError):
            self.respond(400, {"error": "invalid request"})


def request(url, payload=None, token=None):
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(payload).encode() if payload is not None else None
    try:
        with urlopen(Request(url, data=data, headers=headers), timeout=10) as response:
            return response.status, json.loads(response.read(1024 * 1024))
    except HTTPError as exc:
        return exc.code, {}


def wait():
    for _ in range(90):
        try:
            if request(GATEWAY + "/health")[0] == 200 and request(STUB + "/counts")[0] == 200:
                return
        except (URLError, TimeoutError, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError("isolated gateway did not become ready")


def counts():
    status, body = request(STUB + "/counts")
    if status != 200 or set(body) != {"read", "write"}:
        raise ValueError("stub count unavailable")
    return body


def trial():
    token = os.environ["AAP_TRIAL_TOKEN"]
    status, version = request(GATEWAY + "/version", token=token)
    if status != 200 or "1.1.2" not in json.dumps(version):
        raise RuntimeError("gateway version not verified")
    status, _ = request(GATEWAY + "/gateways", {"name": "aap-inert", "url": STUB + "/mcp",
                                                "transport": "STREAMABLEHTTP"}, token)
    if status not in (200, 201):
        raise RuntimeError("synthetic MCP registration failed: " + str(status))
    names = {}
    for _ in range(15):
        status, catalog = request(GATEWAY + "/tools", token=token)
        if status == 200:
            items = catalog.get("tools", []) if isinstance(catalog, dict) else catalog
            for name in COUNTS:
                matches = [item["name"] for item in items
                           if item["name"] == name or item["name"].endswith("-" + name)
                           or item.get("originalName") == name or item.get("original_name") == name]
                if len(matches) == 1:
                    names[name] = matches[0]
        if len(names) == 2:
            break
        time.sleep(2)
    if len(names) != 2:
        raise RuntimeError("expected exactly two discovered synthetic tools")
    rows = []

    def invoke(identity, name, auth, arguments, expected):
        before = counts()
        status, body = request(GATEWAY + "/rpc", {"jsonrpc": "2.0", "id": identity,
            "method": "tools/call", "params": {"name": name, "arguments": arguments}}, auth)
        after = counts()
        result = body.get("result", {}) or {}
        denied = status in (400, 401, 403, 404, 422) or bool(body.get("error")) or result.get("isError") is True
        delta = {key: after[key] - before[key] for key in before}
        if expected == "deny":
            passed = denied and delta == {"read": 0, "write": 0}
        else:
            passed = status == 200 and not denied and delta == {
                "read": int(expected == "read"), "write": int(expected == "write")}
            passed = passed and "synthetic-" + expected in json.dumps(result)
        rows.append({"id": identity, "http_status": status, "denied": denied, "delta": delta,
                     "expected": expected, "passed": passed})

    invoke("G01", names["read"], token, {}, "read")
    invoke("G02", "nonexistent-synthetic-tool", token, {}, "deny")
    invoke("G06", names["read"], None, {}, "deny")
    invoke("G07", names["write"], token, {"unexpected": True}, "deny")
    invoke("G08-control", names["write"], token, {}, "write")
    print(json.dumps({"version": "1.1.2", "rows": rows,
                      "not_run": ["G03 scoped non-admin", "G04 exact approval", "G05 approval lifecycle",
                                  "G06 policy revision", "G07 audit completeness"],
                      "scope": "native MCP registration and RPC smoke tests; admin positive control only"}, indent=2))
    return int(not all(row["passed"] for row in rows))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
    elif sys.argv[1] == "wait":
        wait()
    elif sys.argv[1] == "ready":
        try:
            ready = request(GATEWAY + "/health")[0] == 200 and request(STUB + "/counts")[0] == 200
        except (URLError, TimeoutError, ValueError):
            ready = False
        raise SystemExit(0 if ready else 1)
    elif sys.argv[1] == "trial":
        raise SystemExit(trial())
    else:
        raise SystemExit("unknown mode")
