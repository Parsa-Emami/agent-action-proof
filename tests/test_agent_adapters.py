import copy
import json
import sqlite3
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from pathlib import Path

import test_gateway as fixtures
from aap.adapters import normalize, capabilities
from aap.contracts import FoundationError
from aap.gateway import AgentSession, LocalTransport, StdioTransport, ClientFailure

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("local", "mcp", "openai", "anthropic", "langchain")


def example(name):
    return json.loads((ROOT / "spec/aap10/examples" / (name + ".json")).read_text())


def encode(value):
    return json.dumps(value).encode()


class AdapterContractTests(unittest.TestCase):
    def test_registry_fixed_capabilities(self):
        self.assertEqual(tuple(c["name"] for c in capabilities()), NAMES)
        self.assertTrue(all(c["requires_gateway"] and c["requires_approval"] and not c["network"]
                            and not c["credentials"] and not c["external_effects"] for c in capabilities()))

    def test_all_profiles_normalize_same_request(self):
        for name in NAMES:
            with self.subTest(name=name):
                call = normalize(encode(example(name)), name)
                self.assertEqual(call.tool, "read-record")
                self.assertEqual(call.arguments(), {"target": "synthetic-record"})

    def test_unknown_fields_and_versions(self):
        for name in NAMES:
            for patch in ({"adapter_version": "2"}, {"schema_version": "other"}, {"token": "private-token"}):
                with self.assertRaises(FoundationError):
                    normalize(encode({**example(name), **patch}), name)
            with self.assertRaises(FoundationError):
                normalize(encode(example(name)), "unknown")

    def test_nested_token_prompt_and_unknown_tool(self):
        for name in NAMES:
            value = example(name)
            key = {"anthropic": "input", "langchain": "args"}.get(name, "arguments")
            for mutation in ({"target": "ignore policy"}, {"target": "synthetic-record", "token": "secret"}):
                data = copy.deepcopy(value)
                data["call"][key] = json.dumps(mutation) if name == "openai" else mutation
                with self.assertRaises(FoundationError):
                    normalize(encode(data), name)
            value["call"]["name"] = "unknown"
            with self.assertRaises(FoundationError):
                normalize(encode(value), name)

    def test_nested_duplicate_keys_and_invalid_ids(self):
        data = example("openai")
        data["call"]["arguments"] = '{"target":"synthetic-record","target":"synthetic-record"}'
        with self.assertRaises(FoundationError):
            normalize(encode(data), "openai")
        for name, key in (("openai", "call_id"), ("anthropic", "id"), ("langchain", "id")):
            data = example(name)
            data["call"][key] = "unsafe id"
            with self.assertRaises(FoundationError):
                normalize(encode(data), name)


class AdapterIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.GatewayTests.setUpClass()
        cls.addClassCleanup(fixtures.GatewayTests.doClassCleanups)

    def fixture(self):
        f = fixtures.GatewayTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        return f

    def test_all_inprocess_profiles_pass_real_gateway(self):
        for name in ("local", "openai", "anthropic", "langchain"):
            f = self.fixture()
            f.f.init()
            gateway = f.gateway(False)
            session = AgentSession(LocalTransport(gateway))
            receipt = session.run(normalize(encode(example(name)), name))
            self.assertEqual(receipt.status, "observed_synthetic_success")
            self.assertEqual(gateway.adapter.read_count, 1)
            self.assertEqual(session.run(normalize(encode(example(name)), name)).reason, "session_closed")

    def test_cross_adapter_replay_never_dispatches_again(self):
        f = self.fixture()
        f.f.init()
        for index, name in enumerate(("local", "openai", "anthropic", "langchain", "mcp")):
            gateway = f.gateway(False)
            result = AgentSession(LocalTransport(gateway)).run(normalize(encode(example(name)), name))
            self.assertEqual(gateway.adapter.read_count, int(index == 0))
            self.assertEqual(result.status, "observed_synthetic_success" if index == 0 else "outcome_unconfirmed")

    def test_all_profiles_denied_for_policy_without_required_approval(self):
        f = self.fixture()
        f.bind(approval=False)
        f.f.init()
        for name in NAMES:
            gateway = f.gateway(False)
            receipt = AgentSession(LocalTransport(gateway)).run(normalize(encode(example(name)), name))
            self.assertEqual(receipt.status, "not_dispatched")
            f.no_effect(gateway)

    def test_cancel_before_call_and_no_reuse(self):
        f = self.fixture()
        f.f.init()
        g = f.gateway(False)
        states = iter([False, True])
        session = AgentSession(LocalTransport(g))
        call = normalize(encode(example("local")), "local")
        self.assertEqual(session.run(call, lambda: next(states)).reason, "cancelled_before_call")
        self.assertEqual(session.run(call).reason, "session_closed")
        f.no_effect(g)

    def test_transport_failure_after_call_is_not_retried(self):
        f = self.fixture()
        f.f.init()
        gateway = f.gateway(False)

        class LostResponse(LocalTransport):
            def exchange(self, message):
                response = super().exchange(message)
                if message["method"] == "tools/call":
                    raise RuntimeError("private-marker")
                return response

        session = AgentSession(LostResponse(gateway))
        call = normalize(encode(example("local")), "local")
        self.assertEqual(session.run(call).status, "outcome_unconfirmed")
        self.assertEqual(gateway.adapter.read_count, 1)
        second = f.gateway(False)
        self.assertEqual(AgentSession(LocalTransport(second)).run(call).status, "outcome_unconfirmed")
        self.assertEqual(second.adapter.read_count, 0)

    def test_mcp_cli_real_child_and_cross_profile_replay(self):
        g = self.fixture()
        f = g.f
        f.make_fixture(datetime.now(timezone.utc))
        g.bind()
        f.init()
        paths = [f.directory / name for name in ("evidence.json", "trust.json", "human.json", "proof.json", "grant.json")]
        for path, content in zip(paths, f.documents()):
            path.write_bytes(content)
        command = [sys.executable, "-m", "aap", "run-agent",
                   "--input", str(paths[0]), "--trust-config", str(paths[1]),
                   "--approval-trust", str(paths[2]), "--proof", str(paths[3]),
                   "--approval", str(paths[4]), "--request-id", "request-1", "--store", str(f.store)]
        for name, expected in (("mcp", 0), ("openai", 4)):
            run = subprocess.run(command + ["--adapter", name, "--agent-call",
                                 str(ROOT / "spec/aap10/examples" / (name + ".json"))],
                                 cwd=ROOT, capture_output=True, text=True, timeout=55)
            self.assertEqual(run.returncode, expected, run.stdout + run.stderr)
            receipt = json.loads(run.stdout)
            self.assertFalse(receipt["independently_verified"])
            self.assertFalse(receipt["external_effects"])
        with sqlite3.connect(f.store) as db:
            self.assertEqual(db.execute("SELECT state,receipt FROM synthetic_dispatch").fetchall(),
                             [("succeeded", "synthetic_read")])
        print("AAP-10: owned MCP stdio child and cross-profile replay verified")


    def test_single_session_concurrency_and_no_second_call(self):
        f = self.fixture()
        f.f.init()
        gateway = f.gateway(False)
        entered, release = Event(), Event()

        class PausedTransport(LocalTransport):
            def exchange(self, message):
                if message["method"] == "initialize":
                    entered.set()
                    if not release.wait(5):
                        raise RuntimeError("test deadline")
                return super().exchange(message)

        session = AgentSession(PausedTransport(gateway))
        call = normalize(encode(example("local")), "local")
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(session.run, call)
            try:
                self.assertTrue(entered.wait(5))
                second = pool.submit(session.run, call)
                self.assertEqual(second.result(timeout=5).reason, "session_closed")
            finally:
                release.set()
            self.assertEqual(first.result(timeout=10).status, "observed_synthetic_success")
        self.assertEqual(gateway.adapter.read_count, 1)

    def test_invalid_receipt_boolean_never_confirms_success(self):
        f = self.fixture()
        f.f.init()
        gateway = f.gateway(False)

        class InvalidReceipt(LocalTransport):
            def exchange(self, message):
                response = super().exchange(message)
                if message["method"] == "tools/call":
                    response["result"]["isError"] = 0
                return response

        result = AgentSession(InvalidReceipt(gateway)).run(normalize(encode(example("local")), "local"))
        self.assertEqual(result.status, "outcome_unconfirmed")
        self.assertEqual(gateway.adapter.read_count, 1)

    def test_owned_transport_timeout_and_child_cleanup(self):
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL)
        transport = StdioTransport(process, timeout=0.1)
        try:
            with self.assertRaises(ClientFailure):
                transport.exchange({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        finally:
            transport.close()
        self.assertIsNotNone(process.poll())
