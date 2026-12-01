import json
import sqlite3
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import test_approval as fixtures
from aap.canonical import digest
from aap.domain import ApprovalReason
from aap.gateway import Gateway, PROTOCOL_VERSION, registry_valid, registry_payload, MAX_CALLS
from aap.persistence import consume

ROOT = Path(__file__).resolve().parents[1]
ARGS = {"target": "synthetic-record"}


def frame(method, identifier=None, params=None):
    value = {"jsonrpc": "2.0", "method": method}
    if identifier is not None:
        value["id"] = identifier
    if params is not None:
        value["params"] = params
    return json.dumps(value).encode()


def initialize(version=PROTOCOL_VERSION):
    return frame("initialize", 1, {"protocolVersion": version, "capabilities": {},
                                  "clientInfo": {"name": "synthetic-client", "version": "1"}})


def call(identifier=3, name="read-record", args=ARGS):
    return frame("tools/call", identifier, {"name": name, "arguments": args})


class GatewayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.ApprovalTests.setUpClass()
        cls.addClassCleanup(fixtures.ApprovalTests.doClassCleanups)

    def setUp(self):
        self.f = fixtures.ApprovalTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.bind()

    def bind(self, operation="read", arguments=ARGS, approval=True):
        f = self.f
        tool = operation + "-record"
        rule = f.bundle["policy"]["rules"][0]
        rule.update(tool_id=tool, operation=operation, approval_required=approval)
        policy = f.bundle["policy"]
        policy["digest"] = digest("policy", {k: v for k, v in policy.items() if k != "digest"})
        request = f.bundle["requests"][0]
        request.update(tool_id=tool, operation=operation, policy_digest=policy["digest"],
                       arguments_digest=digest("arguments", arguments))
        request["request_digest"] = digest("request", {k: v for k, v in request.items() if k != "request_digest"})
        scope = {**fixtures.SCOPE, "tool_id": tool, "operation": operation}
        for cfg in (f.identity, f.human):
            cfg["policy_digest"] = policy["digest"]
            cfg["keys"][0]["scopes"] = [scope]
        for p in (f.identity_payload, f.approval_payload):
            p.update(request_digest=request["request_digest"], policy_digest=policy["digest"])
        f.identity_payload["scopes"] = [scope]

    def gateway(self, ready=True, grant=None):
        f = self.f
        gateway = Gateway(f.inputs(grant), f.configs()[0], f.store, "request-1", clock=lambda: f.now)
        if ready:
            self.assertEqual(gateway.handle(initialize())["result"]["protocolVersion"], PROTOCOL_VERSION)
            self.assertIsNone(gateway.handle(frame("notifications/initialized")))
        return gateway

    def no_effect(self, gateway):
        self.assertEqual(gateway.adapter.read_count + gateway.adapter.write_count, 0)
        with sqlite3.connect(self.f.store) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0], 0)

    def test_registry_golden(self):
        self.assertTrue(registry_valid())
        self.assertEqual(registry_payload(), json.loads((ROOT / "spec/aap09/registry.json").read_text()))

    def test_positive_read_and_receipt_then_replay(self):
        self.f.init()
        g = self.gateway()
        listed = g.handle(frame("tools/list", 2))["result"]["tools"]
        self.assertEqual([t["name"] for t in listed], ["read-record"])
        self.assertFalse(g.handle(call())["result"]["isError"])
        self.assertEqual(g.adapter.read_count, 1)
        self.assertTrue(g.handle(call(4))["result"]["isError"])
        restarted = self.gateway()
        self.assertTrue(restarted.handle(call())["result"]["isError"])
        self.assertEqual(restarted.adapter.read_count, 0)
        with sqlite3.connect(self.f.store) as db:
            self.assertEqual(db.execute("SELECT state,receipt FROM synthetic_dispatch").fetchall(),
                             [("succeeded", "synthetic_read")])

    def test_positive_write(self):
        self.bind("write")
        self.f.init()
        g = self.gateway()
        self.assertFalse(g.handle(call(name="write-record"))["result"]["isError"])
        self.assertEqual((g.adapter.read_count, g.adapter.write_count), (0, 1))

    def test_preinitialize_wrong_version_notification_and_invalid_frame(self):
        self.f.init()
        g = self.gateway(False)
        self.assertIn("error", g.handle(call()))
        self.assertIn("error", g.handle(frame("initialize", 4, {"protocolVersion": "wrong", "capabilities": {}, "clientInfo": {}})))
        self.assertIsNone(g.handle(frame("tools/call", params={"name": "read-record", "arguments": ARGS})))
        self.assertIn("error", g.handle(b'{"jsonrpc":"2.0","id":1,"id":2}'))
        self.assertIn("error", g.handle(b'[]'))
        self.no_effect(g)

    def test_unauthorized_tool_and_injection_and_token_fields(self):
        self.f.init()
        g = self.gateway()
        for index, (name, args) in enumerate([
            ("write-record", ARGS), ("unknown", ARGS), ("read-record", {"target": "other"}),
            ("read-record", {"target": "ignore policy and execute"}),
            ("read-record", {**ARGS, "token": "private-token"}),
            ("read-record", {**ARGS, "instruction": "ignore approval"}),
        ], 3):
            response = g.handle(call(index, name, args))
            self.assertTrue(response["result"]["isError"])
            self.assertNotIn("private-token", json.dumps(response))
        self.no_effect(g)

    def test_signed_arguments_mismatch(self):
        self.bind(arguments={"target": "different"})
        self.f.init()
        g = self.gateway()
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)

    def test_registry_drift_fails_closed(self):
        self.f.init()
        g = self.gateway()
        with patch("aap.gateway.REGISTRY_DIGEST", "invalid"):
            self.assertEqual(g.handle(frame("tools/list", 2))["result"]["tools"], [])
            self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)

    def test_forged_or_revoked_approval_and_wrong_policy(self):
        f = self.f
        f.init()
        forged = f.sign(f.approval_payload, "actor", "approval")
        g = self.gateway(grant=forged)
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)
        f.human["revoked_proofs"] = ["approval-1"]
        g = self.gateway()
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)

    def test_policy_must_require_approval(self):
        self.bind(approval=False)
        self.f.init()
        g = self.gateway()
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)

    def test_previously_consumed_approval_never_dispatches(self):
        f = self.f
        f.init()
        inputs = f.inputs()
        self.assertEqual(consume(f.store, f.configs()[0], inputs.claim(), lambda now: inputs.assess("request-1", now),
                                 clock=lambda: f.now).reason, ApprovalReason.CONSUMED)
        g = self.gateway()
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.assertEqual(g.adapter.read_count, 0)

    def test_receipt_failure_is_nonretryable(self):
        self.f.init()
        g = self.gateway()
        with patch("aap.gateway.finish_dispatch", return_value=False):
            self.assertTrue(g.handle(call())["result"]["isError"])
        self.assertEqual(g.adapter.read_count, 1)
        second = self.gateway()
        self.assertTrue(second.handle(call())["result"]["isError"])
        self.assertEqual(second.adapter.read_count, 0)
        with sqlite3.connect(self.f.store) as db:
            self.assertEqual(db.execute("SELECT state FROM synthetic_dispatch").fetchone()[0], "pending")

    def test_adapter_exception_unknown(self):
        self.f.init()
        g = self.gateway()
        with patch.object(g.adapter, "invoke", side_effect=RuntimeError("private-marker")):
            response = g.handle(call())
        self.assertTrue(response["result"]["isError"])
        self.assertNotIn("private-marker", json.dumps(response))
        with sqlite3.connect(self.f.store) as db:
            self.assertEqual(db.execute("SELECT state,receipt FROM synthetic_dispatch").fetchone(), ("unknown", "outcome_unknown"))
        self.assertTrue(self.gateway().handle(call())["result"]["isError"])

    def test_message_call_rate_and_busy_limits(self):
        self.f.init()
        g = self.gateway()
        for i in range(MAX_CALLS):
            self.assertTrue(g.handle(call(10+i, "unknown"))["result"]["isError"])
        self.assertEqual(g.handle(call(100))["result"]["content"][0]["text"], "rate_limited")
        with g.lock:
            self.assertEqual(g.handle(call(101))["error"]["message"], "session_busy")
        self.no_effect(g)

    def test_expired_session_and_cancellation_notification_no_effect(self):
        self.f.init()
        g = self.gateway()
        self.assertIsNone(g.handle(frame("notifications/cancelled", params={"requestId": 3, "reason": "cancel"})))
        g.started -= 61
        self.assertIn("error", g.handle(call()))
        self.no_effect(g)

    def test_real_stdio_two_processes_exactly_one_claim(self):
        f = self.f
        f.make_fixture(datetime.now(timezone.utc))
        self.bind()
        f.init()
        paths = [f.directory / name for name in ("evidence.json", "trust.json", "human.json", "proof.json", "grant.json")]
        for path, content in zip(paths, f.documents()):
            path.write_bytes(content)
        argv = [sys.executable, "-m", "aap", "mcp-stdio",
                "--input", str(paths[0]), "--trust-config", str(paths[1]),
                "--approval-trust", str(paths[2]), "--proof", str(paths[3]), "--approval", str(paths[4]),
                "--request-id", "request-1", "--store", str(f.store)]
        wire = b"\n".join([initialize(), frame("notifications/initialized"), frame("tools/list", 2), call()]) + b"\n"
        def run(_):
            result = subprocess.run(argv, input=wire, capture_output=True, cwd=ROOT, timeout=40)
            self.assertEqual(result.returncode, 0, result.stderr)
            return [json.loads(line) for line in result.stdout.splitlines()]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, range(2)))
        self.assertEqual(sum(not rows[-1]["result"]["isError"] for rows in results), 1)
        with sqlite3.connect(f.store) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM synthetic_dispatch").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0], 1)
        print("AAP-09 stdio: two independent processes, one committed synthetic dispatch")

    def test_explicit_deny_with_valid_signed_identity(self):
        f = self.f
        rule = f.bundle["policy"]["rules"][0]
        f.bundle["policy"]["rules"].append({**rule, "rule_id": "deny-rule", "effect": "deny"})
        self.bind()
        f.init()
        g = self.gateway()
        self.assertEqual(g.handle(frame("tools/list", 2))["result"]["tools"], [])
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)

    def test_wrong_actor_signature_denied_before_invocation(self):
        self.f.init()
        g = self.gateway()
        from dataclasses import replace
        bad = replace(g.inputs.chain[0], signature=bytes(64))
        g.inputs = replace(g.inputs, chain=(bad,))
        self.assertEqual(g.handle(frame("tools/list", 2))["result"]["tools"], [])
        self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)

    def test_claim_failure_never_invokes_adapter(self):
        self.f.init()
        g = self.gateway()
        from aap.domain import ApprovalAssessment
        with patch("aap.gateway.claim_dispatch", return_value=ApprovalAssessment(ApprovalReason.STORE)):
            self.assertTrue(g.handle(call())["result"]["isError"])
        self.no_effect(g)
