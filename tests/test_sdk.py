import copy
import json
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

import test_replay as fixtures
from aap import sdk

ROOT = Path(__file__).resolve().parents[1]


class SDKTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.ReplayTests.setUpClass()
        cls.addClassCleanup(fixtures.ReplayTests.doClassCleanups)

    def setUp(self):
        self.f = fixtures.ReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def write(self, name, value):
        path = self.f.f.directory / name
        path.write_text(json.dumps(value))
        return path

    def historical_paths(self):
        material = self.f.material()
        names = ("bundle", "identity_trust", "approval_trust", "identity_proof", "approval_proof")
        return [self.write(name + ".json", material[name]) for name in names], material

    def replay_paths(self):
        docs = self.f.build()
        paths = [self.write(f"replay-{i}.json", value) for i, value in enumerate(docs)]
        return sdk.ReplayFiles(*paths), docs

    def test_typed_inspection_immutable_and_redacted(self):
        path = ROOT / "spec/aap03/examples/evidence-incomplete.json"
        result = sdk.inspect(path)
        self.assertIs(result.exit_code, sdk.ExitCode.INCOMPLETE_OR_ADVISORY)
        self.assertFalse(result.dispatch_authorized)
        with self.assertRaises(FrozenInstanceError):
            result.status = "success"
        changed = result.to_dict()
        changed["report"]["status"] = "tampered"
        self.assertEqual(result.to_dict()["report"]["status"], "parsed_unverified")
        error = sdk.inspect(self.f.f.directory / "private-marker")
        self.assertEqual(error.exit_code, 4)
        self.assertNotIn("private-marker", error.to_json())

    def test_policy_identity_and_approval_real_signed(self):
        paths, material = self.historical_paths()
        p, t, h, proof, grant = paths
        identity = material["identity_trust"]
        result = sdk.policy(p, expected_revision=identity["policy_revision"],
                            expected_digest=identity["policy_digest"])
        self.assertEqual(result.exit_code, 3)
        self.assertTrue(result.to_dict()["report"]["decisions"][0]["policy_match"])
        result = sdk.identity(p, trust=t, proof=proof, request_id="request-1",
                              reference_time=fixtures.crypto.NOW)
        self.assertTrue(result.to_dict()["report"]["identity_verified"])
        result = sdk.approval(p, trust=t, approval_trust=h, proof=proof, grant=grant,
                              request_id="request-1", reference_time=fixtures.crypto.NOW)
        self.assertTrue(result.to_dict()["report"]["approval_verified"])
        self.assertFalse(result.dispatch_authorized)
        self.assertFalse(self.f.f.store.exists())

    def test_replay_risk_and_evidence_contract(self):
        paths, docs = self.replay_paths()
        result = sdk.replay(paths)
        self.assertEqual(result.to_dict()["report"]["status"], "replayed_consistent")
        self.assertEqual(sdk.risk(paths).to_dict()["report"]["score"], 10)
        snapshot = self.write("snapshot.json", docs[0]["snapshot"])
        from unittest.mock import patch
        from datetime import datetime
        with patch("aap.verification.verify_evidence_files", wraps=__import__("aap.verification", fromlist=["verify_evidence_files"]).verify_evidence_files):
            invalid = sdk.evidence(snapshot, attestation=paths.attestation,
                                   evidence_trust=paths.evidence_trust, anchor=paths.anchor)
        self.assertIn(invalid.exit_code, (1, 3))
        self.assertFalse(invalid.dispatch_authorized)
        docs[0]["snapshot"]["events"][-1]["detail"] = "synthetic_write"
        self.write("replay-0.json", docs[0])
        self.assertEqual(sdk.replay(paths).exit_code, 2)

    def test_cli_legacy_json_and_new_envelope_text(self):
        path = ROOT / "spec/aap03/examples/evidence-incomplete.json"
        def run(*argv):
            return subprocess.run([sys.executable, "-m", "aap", *argv], cwd=ROOT,
                                  capture_output=True, text=True, timeout=20)
        old = run("inspect", "--input", str(path))
        new = run("report", "inspect", "--input", str(path))
        text = run("report", "inspect", "--input", str(path), "--format", "text")
        self.assertEqual((old.returncode, new.returncode, text.returncode), (3,3,3))
        self.assertEqual(json.loads(old.stdout), json.loads(new.stdout)["report"])
        self.assertEqual(json.loads(new.stdout), sdk.inspect(path).to_dict())
        self.assertIn("Dispatch authorized: no", text.stdout)
        self.assertEqual(run("--version").returncode, 0)
        bad = run("report", "inspect", "--input", str(path), "--format", "private-marker")
        self.assertEqual(bad.returncode, 2)
        self.assertNotIn("private-marker", bad.stdout + bad.stderr)

    def test_sdk_no_runtime_imports_or_store(self):
        script = ("import sys; from aap.sdk import inspect; from pathlib import Path; "
                  "r=inspect(Path(sys.argv[1])); "
                  "assert not {'aap.persistence','aap.gateway','aap.adapters'} & sys.modules.keys(); "
                  "assert not r.dispatch_authorized; raise SystemExit(r.exit_code)")
        result = subprocess.run([sys.executable,"-c",script,str(ROOT / "spec/aap03/examples/evidence-incomplete.json")],
                                cwd=ROOT,capture_output=True,timeout=15)
        self.assertEqual(result.returncode,3,result.stderr)

    def test_schema_shape_and_version(self):
        schema = json.loads((ROOT / "spec/aap16/sdk-result.schema.json").read_text())
        result = sdk.inspect(ROOT / "spec/aap03/examples/evidence-incomplete.json").to_dict()
        self.assertEqual(set(result), set(schema["required"]))
        self.assertEqual(result["api_version"], sdk.API_VERSION)
        self.assertEqual(result["schema_version"], schema["properties"]["schema_version"]["const"])
