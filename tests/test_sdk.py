import copy
import json
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from pathlib import Path

import test_replay as fixtures
from aap import sdk
from aap.evidence import event, inspect_journal, GENESIS, manifest_payload, checkpoint_payload, ATTESTATION_VERSION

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
        snapshot, attestation, trust, anchor = [self.write("fresh-" + str(i) + ".json", doc) for i, doc in enumerate(fresh_evidence(self.f))]
        verified = sdk.evidence(snapshot, attestation=attestation, evidence_trust=trust, anchor=anchor)
        self.assertEqual(verified.exit_code, 3, verified.to_json())
        self.assertTrue(verified.to_dict()["report"]["snapshot_integrity_verified"])
        self.assertFalse(verified.dispatch_authorized)
        value = json.loads(snapshot.read_text())
        value["events"][-1]["detail"] = "synthetic_write"
        snapshot.write_text(json.dumps(value))
        self.assertEqual(sdk.evidence(snapshot, attestation=attestation, evidence_trust=trust, anchor=anchor).exit_code, 1)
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


    def test_public_result_rejects_inconsistent_authorization_and_exit(self):
        for code, status, payload in (
            (sdk.ExitCode.COMPLETED, "advisory", "{}"),
            (sdk.ExitCode.INCOMPLETE_OR_ADVISORY, "advisory", '{"dispatch_authorized":true}'),
            (sdk.ExitCode.INCOMPLETE_OR_ADVISORY, "advisory", '{"exit_code":0}'),
            (sdk.ExitCode.INCOMPLETE_OR_ADVISORY, "operational_error", "{}"),
            (sdk.ExitCode.INCOMPLETE_OR_ADVISORY, "advisory", "[]"),
        ):
            with self.assertRaises(ValueError):
                sdk.Result("inspect", code, status, payload)


def fresh_evidence(fixture):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    z = lambda value: value.strftime("%Y-%m-%dT%H:%M:%SZ")
    snapshot = fixture.c.snapshot()
    events = []
    previous = GENESIS
    for row in snapshot["events"]:
        item = event(row["sequence"], row["attempt"], row["correlation"], row["kind"],
                     row["detail"], (now-timedelta(seconds=2)).isoformat(timespec="microseconds"), previous)
        events.append(item)
        previous = item["event_digest"]
    snapshot["events"] = events
    snapshot["assessment"] = inspect_journal(events, {
        events[0]["attempt"]: (events[0]["correlation"], "succeeded", "synthetic_read")})
    trust = copy.deepcopy(fixture.c.trust)
    trust.update(as_of=z(now-timedelta(seconds=10)), expires_at=z(now+timedelta(seconds=280)))
    for key in trust["keys"]:
        key.update(not_before=z(now-timedelta(days=1)), expires_at=z(now+timedelta(days=1)))
    manifest = fixture.c.sign(manifest_payload(snapshot, "journal-1", "observer", z(now)), "manifest")
    checkpoint = fixture.c.sign(checkpoint_payload(manifest, "journal-1", "anchor", z(now), 1, GENESIS), "checkpoint")
    pair = {"manifest": manifest, "checkpoint": checkpoint}
    return snapshot, {"schema_version": ATTESTATION_VERSION, "chain": [pair]}, trust, fixture.c.anchor(pair)


def write_installation_fixtures(directory):
    fixtures.ReplayTests.setUpClass()
    f = fixtures.ReplayTests()
    try:
        f.setUp()
        docs = f.build()
        material = docs[0]["archives"][0]["material"]
        documents = {name: material[name] for name in
                     ("bundle", "identity_trust", "approval_trust", "identity_proof", "approval_proof")}
        documents.update({name: value for name, value in zip(
            ("replay", "scope", "attestation", "evidence_trust", "anchor"), docs)})
        documents.update({name: value for name, value in zip(
            ("fresh_snapshot", "fresh_attestation", "fresh_trust", "fresh_anchor"), fresh_evidence(f))})
        for name, document in documents.items():
            (directory / (name + ".json")).write_text(json.dumps(document))
    finally:
        f.doCleanups()
        fixtures.ReplayTests.doClassCleanups()
