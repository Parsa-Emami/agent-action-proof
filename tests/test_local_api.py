import hashlib
import http.client
import json
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from aap import optional_interfaces as api
from test_sdk import write_installation_fixtures

ROOT = Path(__file__).resolve().parents[1]


class LocalAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="aap-api-test-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        write_installation_fixtures(cls.root)

    def setUp(self):
        self.token = secrets.token_hex(32)
        self.restricted = secrets.token_hex(32)
        root = self.root
        def f(name):
            return str(root / (name + ".json"))
        trust = json.loads(Path(f("identity_trust")).read_text())
        scope = json.loads(Path(f("scope")).read_text())
        common = {"input": f("bundle"), "trust": f("identity_trust"), "proof": f("identity_proof"),
                  "request-id":"request-1", "reference-time":scope["reference_time"]}
        params = {
            "policy":{"input":f("bundle"),"expected-revision":trust["policy_revision"],"expected-digest":trust["policy_digest"]},
            "identity":common,
            "approval":{**common,"approval-trust":f("approval_trust"),"grant":f("approval_proof")},
            "evidence":{"snapshot":f("fresh_snapshot"),"attestation":f("fresh_attestation"),"evidence-trust":f("fresh_trust"),"anchor":f("fresh_anchor")},
            "replay":{"bundle":f("replay"),"scope":f("scope"),"attestation":f("attestation"),"evidence-trust":f("evidence_trust"),"anchor":f("anchor")},
        }
        params["risk"] = params["replay"].copy()
        self.config = {"schema_version":api.CONFIG_VERSION,
                       "jobs":[{"id":op,"operation":op,"parameters":p} for op,p in params.items()],
                       "credentials":[{"token_sha256":hashlib.sha256(self.token.encode()).hexdigest(),"jobs":list(params)},
                                      {"token_sha256":hashlib.sha256(self.restricted.encode()).hexdigest(),"jobs":["policy"]}]}
        self.path = root / "api.json"
        self.path.write_text(json.dumps(self.config))
        self.path.chmod(0o600)
        self.server = api.LocalServer(api.load_configuration(self.path), 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval":0.02})
        self.thread.start()
        self.addCleanup(self.close)

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def request(self, op, body=None, *, token=None, method="POST", headers=None):
        connection = http.client.HTTPConnection("127.0.0.1",self.port,timeout=12)
        try:
            h = {"Authorization":"Bearer " + (self.token if token is None else token)}
            if body is not None:
                h["Content-Type"] = "application/json"
            if headers:
                h.update(headers)
            connection.request(method, "/v1/" + op, body=body, headers=h)
            response = connection.getresponse()
            return response.status, json.loads(response.read()), dict(response.getheaders())
        finally:
            connection.close()

    def post(self, op, **kwargs):
        return self.request(op, json.dumps({"job":op}), **kwargs)

    def test_all_six_real_sdk_endpoints(self):
        before = {p.name:p.read_bytes() for p in self.root.glob("*.json")}
        for op in api.OPERATIONS:
            status, value, headers = self.post(op)
            self.assertEqual(status,200,(op,value))
            self.assertEqual(value["exit_code"],3)
            self.assertFalse(value["dispatch_authorized"])
            self.assertEqual(value["operation"],op)
            self.assertEqual(headers["Cache-Control"],"no-store")
            self.assertNotIn(self.token,json.dumps(value))
            if op == "evidence":
                self.assertTrue(value["report"]["snapshot_integrity_verified"])
            if op == "risk":
                self.assertEqual(value["report"]["score"],10)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.glob("*.json")})

    def test_authentication_and_job_scope(self):
        self.assertEqual(self.post("policy",token="invalid")[0],401)
        self.assertEqual(self.post("risk",token=self.restricted)[0],403)
        self.assertEqual(self.post("policy",token=self.restricted)[0],200)
        self.assertEqual(self.request("risk",'{"job":"policy"}')[0],403)

    def test_only_job_selection_no_paths_urls_or_trust(self):
        for body in ('{"job":"../../etc/passwd"}','{"job":"policy","url":"http://127.0.0.1"}',
                     '{"job":"policy","trust":"/tmp/other"}','{"job":"policy","job":"risk"}',
                     '{"job":"policy","score":0}','{"job":"missing"}'):
            status,value,_ = self.request("policy",body)
            self.assertIn(status,(400,403))
            self.assertFalse(value["dispatch_authorized"])
        self.assertEqual(self.post("consume-approval")[0],404)
        self.assertEqual(self.post("run-agent")[0],404)
        self.assertEqual(self.post("policy?job=policy")[0],404)

    def test_host_origin_proxy_and_unsupported_methods(self):
        for h in ({"Host":"evil.invalid"}, {"Origin":"http://evil.invalid"},
                  {"X-Forwarded-For":"127.0.0.1"}, {"Transfer-Encoding":"chunked"}):
            self.assertEqual(self.post("policy",headers=h)[0],403)
        self.assertEqual(self.request("policy",method="DELETE")[0],405)
        self.assertEqual(self.request("policy","{}",headers={"Content-Type":"text/plain"})[0],415)

    def test_health_is_authenticated_and_conservative(self):
        for op in ("health","readiness"):
            status,value,headers = self.request(op,method="GET")
            self.assertEqual(status,200)
            self.assertFalse(value["verification_readiness_proven"])
            self.assertEqual(headers["X-Content-Type-Options"],"nosniff")
            self.assertNotIn("Access-Control-Allow-Origin",headers)
        self.assertEqual(self.request("health",token="invalid",method="GET")[0],401)

    def test_limits_and_rate(self):
        self.assertEqual(self.request("policy","x"*1025)[0],413)
        for _ in range(api.TOKEN_LIMIT-1):
            self.assertEqual(self.request("health",method="GET")[0],200)
        self.assertEqual(self.request("health",method="GET")[0],429)

    def test_concurrent_worker_limit(self):
        entered = threading.Barrier(api.MAX_CONNECTIONS+1)
        release = threading.Event()
        def hold(job):
            entered.wait(timeout=5)
            release.wait(timeout=5)
            return 503,api._error("synthetic_busy")
        with patch("aap.optional_interfaces.execute_job",side_effect=hold):
            with ThreadPoolExecutor(max_workers=api.MAX_CONNECTIONS) as pool:
                pending = [pool.submit(self.post,"policy") for _ in range(api.MAX_CONNECTIONS)]
                try:
                    entered.wait(timeout=5)
                    with socket.create_connection(("127.0.0.1", self.port), timeout=3) as sock:
                        response = http.client.HTTPResponse(sock)
                        response.begin()
                        self.assertEqual(response.status, 503)
                        value = json.loads(response.read())
                        self.assertEqual(value["error"], "service_busy")
                        self.assertFalse(value["dispatch_authorized"])
                        response.close()
                finally:
                    release.set()
                self.assertTrue(all(f.result(timeout=5)[0]==503 for f in pending))

    def test_response_validation_rejects_forged_authorization(self):
        value = {"schema_version":"aap-sdk-result/1","api_version":"1","operation":"policy",
                 "status":"advisory","exit_code":3,"dispatch_authorized":False,
                 "report":{"schema_version":"aap-policy-assessment/1","dispatch_authorized":False,"exit_code":3}}
        self.assertEqual(api._validate_response(json.dumps(value).encode(),"policy",3),value)
        for key,changed in (("dispatch_authorized",True),("exit_code",0),("operation","risk")):
            with self.assertRaises(api.ApiError):
                api._validate_response(json.dumps({**value,key:changed}).encode(),"policy",3)
        with self.assertRaises(api.ApiError):
            api._validate_response(json.dumps(value).encode(),"policy",0)

    def test_read_deadline_and_duplicate_headers(self):
        with socket.create_connection(("127.0.0.1",self.port),timeout=3) as sock:
            sock.sendall(("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:"+str(self.port)+"\r\nHost: duplicate\r\n\r\n").encode())
            self.assertIn(b"400 Bad Request",sock.recv(4096))
        with patch("aap.optional_interfaces.READ_TIMEOUT",0.1):
            with socket.create_connection(("127.0.0.1",self.port),timeout=3) as sock:
                sock.sendall(b"GET ")
                self.assertIn(b"408 Request Timeout",sock.recv(4096))

    def test_configuration_strict_and_openapi(self):
        document = json.loads((ROOT/"spec/aap17/openapi.json").read_text())
        self.assertEqual(set(document["paths"]),{"/v1/"+op for op in (*api.OPERATIONS,"health","readiness","audit","telemetry","telemetry/prometheus")})
        self.assertEqual(document["security"],[{"localBearer":[]}])
        self.config["jobs"][0]["parameters"]["input"] = "../../etc/passwd"
        self.path.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError):
            api.load_configuration(self.path)

    def test_worker_timeout_kills_child(self):
        with patch("aap.optional_interfaces.WORK_TIMEOUT",0.0001):
            with self.assertRaises(api.ApiError) as caught:
                api.execute_job(self.server.configuration.jobs[0])
        self.assertEqual(caught.exception.status,504)

    def test_offline_module_import_boundary(self):
        code = "import sys; import aap.optional_interfaces; assert not {'aap.gateway','aap.persistence','aap.adapters'} & sys.modules.keys()"
        result = subprocess.run([sys.executable,"-c",code],cwd=ROOT,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)


    def test_worker_output_is_bounded_during_collection(self):
        process = subprocess.Popen([sys.executable,"-c","import sys; sys.stdout.buffer.write(b'x'*65536); sys.stdout.flush()"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
        with patch("aap.optional_interfaces.MAX_RESPONSE",1024):
            with self.assertRaises(api.ApiError) as caught:
                api._collect_worker(process)
        self.assertEqual(caught.exception.status,502)
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdout.closed)

    def test_nested_authorization_is_never_returned(self):
        value = {"schema_version":"aap-sdk-result/1","api_version":"1","operation":"policy",
                 "status":"advisory","exit_code":3,"dispatch_authorized":False,
                 "report":{"schema_version":"aap-policy-assessment/1",
                           "decisions":[{"dispatch_authorized":True}]}}
        with self.assertRaises(api.ApiError):
            api._validate_response(json.dumps(value).encode(),"policy",3)

    def test_global_rate_includes_unauthenticated_requests(self):
        with patch("aap.optional_interfaces.RATE_LIMIT",3):
            for _ in range(3):
                self.assertEqual(self.request("health",token="invalid",method="GET")[0],401)
            self.assertEqual(self.request("health",method="GET")[0],429)


    def test_audit_route_all_six_operations_and_scopes(self):
        self.assertEqual(self.request("audit",'{"job":"risk"}',token=self.restricted)[0],403)
        for operation in api.OPERATIONS:
            status, value, _ = self.request("audit",json.dumps({"job":operation}))
            self.assertEqual(status,200,(operation,value))
            self.assertEqual(value["report"]["operation"],operation)
            self.assertFalse(value["report"]["dispatch_authorized"])
            self.assertFalse(value["manifest"]["signed"])
            from aap.reporting import report_manifest
            self.assertEqual(value["manifest"],report_manifest(value["report"]))
        self.assertEqual(self.request("audit",'{"job":"policy","format":"html"}')[0],400)


    def test_telemetry_default_off_and_explicit_global_grant(self):
        self.assertEqual(self.request("telemetry",method="GET")[0],404)
        self.config["credentials"][0]["telemetry"]=True
        self.path.write_text(json.dumps(self.config))
        config=api.load_configuration(self.path)
        self.assertTrue(config.credentials[0].telemetry)
        self.assertFalse(config.credentials[1].telemetry)
        with api.LocalServer(config,0,telemetry=True) as server:
            thread=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.02})
            thread.start()
            port=self.port
            self.port=server.server_address[1]
            try:
                self.assertEqual(self.request("telemetry",method="GET",token="invalid")[0],401)
                self.assertEqual(self.request("telemetry",method="GET",token=self.restricted)[0],403)
                for op in api.OPERATIONS:
                    self.assertEqual(self.post(op)[0],200)
                status,value,_=self.request("telemetry",method="GET")
                self.assertEqual(status,200)
                self.assertFalse(value["dispatch_authorized"])
                self.assertFalse(value["verification_readiness_proven"])
                rows={r["operation"]:r for r in value["metrics"]}
                self.assertTrue(set(api.OPERATIONS)<=rows.keys())
                self.assertEqual(rows["policy"]["outcomes"]["matched"],1)
                self.assertEqual(rows["identity"]["outcomes"]["verified"],1)
                self.assertEqual(rows["approval"]["outcomes"]["verified"],1)
                self.assertEqual(rows["evidence"]["outcomes"]["verified"],1)
                self.assertEqual(rows["replay"]["outcomes"]["advisory"],1)
                raw=json.dumps(value)
                for secret in (self.token,self.restricted,str(self.root),"request-1","actor-1","sha256:"):
                    self.assertNotIn(secret,raw)
                conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=10)
                try:
                    conn.request("GET","/v1/telemetry/prometheus",headers={"Authorization":"Bearer "+self.token})
                    response=conn.getresponse()
                    self.assertEqual(response.status,200)
                    self.assertIn("text/plain",response.getheader("Content-Type"))
                    text=response.read().decode("ascii")
                    self.assertIn('aap_operation_duration_seconds_bucket{operation="policy",le="+Inf"} 1',text)
                    self.assertNotIn(self.token,text)
                    self.assertNotIn("trace_id",text)
                finally:
                    conn.close()
            finally:
                self.port=port
                server.shutdown()
                thread.join(timeout=3)

    def test_invalid_telemetry_grant_rejected(self):
        self.config["credentials"][0]["telemetry"]="true"
        self.path.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError):
            api.load_configuration(self.path)
