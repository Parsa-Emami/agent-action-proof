import copy
import json
import random
import subprocess
import sys
import unittest
from pathlib import Path

import test_approval as approval
import test_crypto_evidence as crypto
from aap.canonical import digest, evidence_digest
from aap.evidence import event, inspect_journal, GENESIS, VERSION, ATTESTATION_VERSION
from aap.verification import replay_bundle

ROOT = Path(__file__).resolve().parents[1]
AT = "2026-12-01T10:00:00.000000+00:00"


class ReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        approval.ApprovalTests.setUpClass()
        cls.addClassCleanup(approval.ApprovalTests.doClassCleanups)
        crypto.EvidenceCryptoTests.setUpClass()
        cls.addClassCleanup(crypto.EvidenceCryptoTests.doClassCleanups)

    def setUp(self):
        self.f = approval.ApprovalTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.c = crypto.EvidenceCryptoTests()
        self.c.setUp()
        self.args = {"target": "synthetic-record"}
        request = self.f.bundle["requests"][0]
        request["arguments_digest"] = digest("arguments", self.args)
        request["request_digest"] = digest("request", {k:v for k,v in request.items() if k != "request_digest"})
        self.f.identity_payload["request_digest"] = request["request_digest"]
        self.f.approval_payload["request_digest"] = request["request_digest"]
        self.correlation = request["request_digest"]

    def material(self, grant=None):
        bundle, actor, human, proof, signed = map(json.loads, self.f.documents(grant))
        return dict(request_id="request-1", bundle=bundle, identity_trust=actor, approval_trust=human,
                    identity_proof=proof, approval_proof=signed, arguments=self.args)

    def build(self, materials=None, outcomes=None, legacy=0):
        materials = [self.material()] if materials is None else materials
        outcomes = ["synthetic_read"] * len(materials) if outcomes is None else outcomes
        events, claims, expected, archives = [], {}, [], []
        previous = GENESIS
        for i, (material, outcome) in enumerate(zip(materials, outcomes), 1):
            attempt = f"{i:032x}"
            correlation = material["bundle"]["requests"][0]["request_digest"]
            stages = [("adapter_ingress", "local")]
            if outcome in ("denied", "replayed"):
                stages += [("attempt_" + outcome, "rejected")]
            else:
                stages += [("identity_verified","verified"),("policy_evaluated","approval_required"),
                           ("approval_verified","verified"),("approval_consumed","consumed"),
                           ("dispatch_claimed","pending")]
                if outcome != "pending":
                    stages.append(("dispatch_receipt", outcome))
                claims[attempt] = (correlation, "pending" if outcome=="pending" else "unknown" if outcome=="outcome_unknown" else "succeeded",
                                   None if outcome=="pending" else outcome)
            for kind, detail in stages:
                row = event(len(events)+1, attempt, correlation, kind, detail, AT, previous)
                events.append(row)
                previous = row["event_digest"]
            expected.append(dict(attempt=attempt, correlation=correlation, archive_digest=evidence_digest("replay-material", material)))
            archives.append(dict(attempt=attempt, material=material))
        snapshot = dict(schema_version=VERSION, events=events, assessment=inspect_journal(events, claims, legacy), legacy_unobserved_count=legacy)
        pair = self.c.pair(snapshot, 1, GENESIS)
        anchor = self.c.anchor(pair)
        scope = dict(schema_version="aap-expected-replay-scope/1", journal_id="journal-1",
                     checkpoint_digest=anchor["checkpoint_digest"], reference_time=crypto.NOW, expected_attempts=expected)
        bundle = dict(schema_version="aap-offline-replay/1", snapshot=snapshot, archives=archives)
        return [bundle, scope, dict(schema_version=ATTESTATION_VERSION, chain=[pair]), self.c.trust, anchor]

    def test_valid_historical_reconstruction(self):
        report = replay_bundle(*self.build())
        self.assertEqual(report["status"], "replayed_consistent", report)
        self.assertEqual(report["attempts"][0]["reconstructed"], "historical_match")
        self.assertEqual(report["exit_code"], 3)
        self.assertFalse(report["dispatch_authorized"])
        self.assertFalse(report["independent_effects_verified"])
        self.assertNotIn("human-1", json.dumps(report))

    def test_deterministic_archive_order(self):
        inputs = self.build([self.material(),self.material()], ["synthetic_read","replayed"])
        expected = replay_bundle(*inputs)
        rng = random.Random(1301)
        for _ in range(10):
            rng.shuffle(inputs[0]["archives"])
            rng.shuffle(inputs[1]["expected_attempts"])
            self.assertEqual(replay_bundle(*inputs), expected)
        self.assertEqual(expected["status"], "replayed_consistent")

    def test_tamper_rejected_before_replay(self):
        inputs = self.build()
        inputs[0]["snapshot"]["events"][-1]["detail"] = "synthetic_write"
        report = replay_bundle(*inputs)
        self.assertEqual(report["status"], "invalid_input")
        self.assertEqual(report["attempts"], [])

    def test_missing_archive_and_scope(self):
        inputs = self.build()
        inputs[0]["archives"] = []
        self.assertEqual(replay_bundle(*inputs)["status"], "incomplete")
        inputs[1]["expected_attempts"] = []
        self.assertIn("unexpected_attempt", replay_bundle(*inputs)["findings"])

    def test_archive_substitution(self):
        inputs = self.build()
        inputs[0]["archives"][0]["material"]["identity_trust"]["audience"] = "other"
        self.assertIn("archive_digest_mismatch", replay_bundle(*inputs)["findings"])

    def test_expired_approval_contradicts_claim(self):
        grant = self.f.sign({**self.f.approval_payload, "expires_at": crypto.NOW}, "human", "approval")
        report = replay_bundle(*self.build([self.material(grant)]))
        self.assertIn("recorded_claim_contradicted", report["findings"])
        self.assertEqual(report["attempts"][0]["reconstructed"], "approval_rejected")

    def test_forged_identity_contradicts_claim(self):
        material = self.material()
        material["identity_proof"]["chain"][0]["signature"] = "0"*128
        report = replay_bundle(*self.build([material]))
        self.assertIn("recorded_claim_contradicted", report["findings"])
        self.assertEqual(report["attempts"][0]["reconstructed"], "identity_rejected")

    def test_revoked_and_wrong_binding(self):
        material = self.material()
        material["approval_trust"]["revoked_proofs"] = ["approval-1"]
        self.assertIn("recorded_claim_contradicted", replay_bundle(*self.build([material]))["findings"])
        grant = self.f.sign({**self.f.approval_payload,"request_id":"other"}, "human", "approval")
        self.assertIn("recorded_claim_contradicted", replay_bundle(*self.build([self.material(grant)]))["findings"])

    def test_receipt_operation_mismatch(self):
        report = replay_bundle(*self.build(outcomes=["synthetic_write"]))
        self.assertIn("receipt_operation_mismatch", report["findings"])

    def test_pending_unknown_and_missing_proof(self):
        for outcome in ("pending", "outcome_unknown"):
            self.assertEqual(replay_bundle(*self.build(outcomes=[outcome]))["status"], "incomplete")
        material = self.material()
        material["approval_proof"] = None
        self.assertIn("approval_proof_missing", replay_bundle(*self.build([material]))["limitations"])

    def test_replay_without_predecessor(self):
        self.assertIn("replay_predecessor_missing", replay_bundle(*self.build(outcomes=["replayed"]))["findings"])
        self.assertIn("replay_predecessor_unobserved", replay_bundle(*self.build(outcomes=["replayed"],legacy=1))["limitations"])

    def test_denial_disagreement_and_duplicate_scope(self):
        inputs = self.build(outcomes=["denied"])
        self.assertIn("recorded_denial_differs", replay_bundle(*inputs)["findings"])
        inputs[1]["expected_attempts"].append(copy.deepcopy(inputs[1]["expected_attempts"][0]))
        self.assertEqual(replay_bundle(*inputs)["status"],"invalid_input")

    def test_cli_uses_no_dispatch_modules_or_database(self):
        inputs = self.build()
        paths = [self.f.directory / f"replay-{i}.json" for i in range(5)]
        for path, document in zip(paths, inputs):
            path.write_text(json.dumps(document))
        args = ["replay", "--bundle", str(paths[0]), "--scope", str(paths[1]), "--attestation", str(paths[2]),
                "--evidence-trust", str(paths[3]), "--anchor", str(paths[4])]
        before = [p.read_bytes() for p in paths]
        script = ("import sys; from aap.cli import main; code=main(sys.argv[1:]); "
                  "assert not {'aap.persistence','aap.gateway','aap.adapters'} & sys.modules.keys(); "
                  "raise SystemExit(code)")
        result = subprocess.run([sys.executable,"-c",script,*args],cwd=ROOT,capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,3,result.stdout+result.stderr)
        self.assertEqual(json.loads(result.stdout),replay_bundle(*inputs))
        self.assertEqual(before,[p.read_bytes() for p in paths])
        self.assertFalse(self.f.store.exists())

    def test_aap02_legacy_replay_all_16_unverified(self):
        result = subprocess.run([sys.executable,"scripts/compare_policy.py"],cwd=ROOT,capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        rows = json.loads(result.stdout)["cases"]
        self.assertEqual([row["id"] for row in rows], [f"C{i:02}" for i in range(1,17)])
        self.assertTrue(all(row["dispatch_authorized"] is False for row in rows))
        self.assertEqual({r["id"] for r in rows if r["state"]=="invalid_input"},{"C11","C12","C16"})
        print("AAP-13 legacy corpus: 16 policy-only replays; no historical signed archives")
