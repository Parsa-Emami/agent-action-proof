import json
import random
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import security_simulation as simulation
import test_gateway as fixtures
from aap.gateway import MAX_CALLS, MAX_FRAME

ROOT = Path(__file__).resolve().parents[1]


class AdversarialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.GatewayTests.setUpClass()
        cls.addClassCleanup(fixtures.GatewayTests.doClassCleanups)

    def fixture(self):
        fixture = fixtures.GatewayTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.f.init()
        return fixture

    def test_bounded_frames_and_rate(self):
        fixture = self.fixture()
        gateway = fixture.gateway()
        frames = [b" " * (MAX_FRAME + 1), b'{"x":' + b"[" * 20 + b"0" + b"]" * 20 + b"}",
                  b'{"jsonrpc":"2.0","id":1,"id":2}', b'\xff']
        for raw in frames:
            self.assertIn("error", gateway.handle(raw))
        for i in range(MAX_CALLS):
            self.assertTrue(gateway.handle(fixtures.call(10+i, "unknown"))["result"]["isError"])
        self.assertEqual(gateway.handle(fixtures.call(100))["result"]["content"][0]["text"], "rate_limited")
        fixture.no_effect(gateway)

    def test_seeded_invalid_calls_zero_effects(self):
        rng = random.Random(1501)
        for batch in range(8):
            fixture = self.fixture()
            gateway = fixture.gateway()
            for i in range(8):
                marker = "synthetic-invalid-" + str(rng.getrandbits(64))
                args = rng.choice([{"target": marker}, {"target":"synthetic-record","extra":marker},
                                   {"target": [marker]}, {"target":None}])
                response = gateway.handle(fixtures.call(10+i, args=args))
                self.assertTrue(response["result"]["isError"])
                self.assertNotIn(marker, json.dumps(response))
            fixture.no_effect(gateway)

    def test_registry_mutation_detected(self):
        baseline = self.fixture()
        g = baseline.gateway()
        with patch("aap.gateway.REGISTRY_DIGEST", "synthetic-invalid"):
            self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        baseline.no_effect(g)
        mutant = self.fixture()
        g = mutant.gateway()
        with patch("aap.gateway.REGISTRY_DIGEST", "synthetic-invalid"), patch("aap.gateway.registry_valid", return_value=True):
            g.handle(fixtures.call())
        with self.assertRaises(AssertionError):
            mutant.no_effect(g)
        self.assertEqual(g.adapter.read_count, 1)

    def test_approval_mutation_detected(self):
        for mutated in (False, True):
            fixture = self.fixture()
            f = fixture.f
            forged = f.sign(f.approval_payload, "actor", "approval")
            g = fixture.gateway(grant=forged)
            if mutated:
                with patch("aap.approval.verify_ed25519", return_value=True):
                    g.handle(fixtures.call())
                with self.assertRaises(AssertionError):
                    fixture.no_effect(g)
                self.assertEqual(g.adapter.read_count, 1)
            else:
                self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
                fixture.no_effect(g)

    def test_identity_mutation_detected(self):
        for mutated in (False, True):
            fixture = self.fixture()
            g = fixture.gateway()
            bad = replace(g.inputs.chain[0], signature=bytes(64))
            g.inputs = replace(g.inputs, chain=(bad,))
            if mutated:
                with patch("aap.trust.verify_ed25519", return_value=True):
                    g.handle(fixtures.call())
                with self.assertRaises(AssertionError):
                    fixture.no_effect(g)
                self.assertEqual(g.adapter.read_count, 1)
            else:
                self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
                fixture.no_effect(g)


class SimulationContractTests(unittest.TestCase):
    def test_registry_matches_matrix_and_real_tests(self):
        data = json.loads((ROOT / "spec/aap15/scenarios.json").read_text())
        self.assertEqual(data, simulation.registry_document())
        threats = json.loads((ROOT / "spec/aap04/threat-register.json").read_text())
        known = {risk["id"] for risk in threats["risks"]}
        self.assertEqual(len(simulation.BY_ID), len(data["scenarios"]))
        for row in data["scenarios"]:
            self.assertTrue(set(row["threat_ids"]) <= known)
            suite = unittest.defaultTestLoader.loadTestsFromName(row["test"])
            self.assertEqual(suite.countTestCases(), 1)
            self.assertFalse(unittest.defaultTestLoader.errors)

    def test_report_counts_failure_skip_and_unknown_never_pass(self):
        for state, expected in (("passed",0),("failed",1),("error",4),("not_executed",4),("timeout",4)):
            with patch("security_simulation._execute", return_value=state), patch("security_simulation.sys.platform","linux"):
                result = simulation.run("S01")
            self.assertEqual(result["exit_code"], expected)
            self.assertEqual(result["zero_effect_oracles"]["passed"], int(state == "passed"))
            self.assertFalse(result["dispatch_authorized"])
            self.assertFalse(result["production_certified"])

    def test_cli_list_and_invalid_selector_redacted(self):
        for args, expected in [(["--list"],0),(["--scenario","private-marker"],2)]:
            run = subprocess.run([sys.executable,"-m","aap","simulate",*args],cwd=ROOT,
                                 capture_output=True,text=True,timeout=15)
            self.assertEqual(run.returncode,expected,run.stdout+run.stderr)
            self.assertNotIn("private-marker",run.stdout+run.stderr)
            self.assertIsInstance(json.loads(run.stdout),dict)

    def test_real_single_scenario_report(self):
        run = subprocess.run([sys.executable,"-m","aap","simulate","--scenario","S01"],
                             cwd=ROOT,capture_output=True,text=True,timeout=55)
        self.assertEqual(run.returncode,0,run.stdout+run.stderr)
        result = json.loads(run.stdout)
        self.assertEqual(result["counts"]["passed"],1)
        self.assertEqual(result["zero_effect_oracles"],{"selected":1,"passed":1})
