import copy
import json
import random
import sqlite3
from contextlib import closing
from unittest.mock import patch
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


    def test_duplicate_grant_across_distinct_signed_requests(self):
        first = self.material()
        request = self.f.bundle["requests"][0]
        request["request_id"] = "request-2"
        request["request_digest"] = digest("request", {k:v for k,v in request.items() if k != "request_digest"})
        self.f.bundle["scope"]["expected_request_ids"] = ["request-2"]
        self.f.identity_payload["request_digest"] = request["request_digest"]
        self.f.approval_payload.update(request_id="request-2", request_digest=request["request_digest"])
        second = self.material()
        second["request_id"] = "request-2"
        report = replay_bundle(*self.build([first,second]))
        self.assertIn("duplicate_consumption", report["findings"])
        self.assertEqual([r["reconstructed"] for r in report["attempts"]], ["historical_match","historical_match"])

    def test_actual_sqlite_backup_restore_against_newest_external_anchor(self):
        from aap.persistence import claim_dispatch, finish_dispatch, export_journal
        self.f.init()
        inputs = self.f.inputs()
        result = claim_dispatch(self.f.store, self.f.configs()[0], inputs.claim(),
                                lambda now: inputs.assess("request-1", now), clock=lambda: self.f.now)
        self.assertEqual(result.reason.value, "synthetic_dispatch_claimed")
        before = export_journal(self.f.store)
        backup_path = self.f.directory / "backup.db"
        with closing(sqlite3.connect(self.f.store)) as source, closing(sqlite3.connect(backup_path)) as backup:
            source.backup(backup)
        with patch("aap.persistence.wall_time", return_value=self.f.now):
            self.assertTrue(finish_dispatch(self.f.store, "request-1", "succeeded", "synthetic_read"))
        after = export_journal(self.f.store)
        first = self.c.pair(before, 1, GENESIS)
        second = self.c.pair(after, 2, evidence_digest("checkpoint-envelope", first["checkpoint"]))
        chain = dict(schema_version=ATTESTATION_VERSION, chain=[first,second])
        anchor = self.c.anchor(second)
        self.assertTrue(crypto.verify_attestation(after, chain, self.c.trust, anchor, crypto.NOW)["snapshot_integrity_verified"])
        with closing(sqlite3.connect(backup_path)) as backup, closing(sqlite3.connect(self.f.store)) as restored:
            backup.backup(restored)
        restored = export_journal(self.f.store)
        self.assertEqual(restored, before)
        self.assertFalse(crypto.verify_attestation(restored, chain, self.c.trust, anchor, crypto.NOW)["snapshot_integrity_verified"])
        print("AAP-12A SQLite restore: older valid backup rejected against newest independent anchor")

    def test_signed_causal_time_reversal(self):
        inputs = self.build()
        snapshot = inputs[0]["snapshot"]
        rows = []
        previous = GENESIS
        for row in snapshot["events"]:
            stamp = "2026-12-01T09:59:59.000000+00:00" if row["kind"] == "dispatch_receipt" else row["occurred_at"]
            new = event(row["sequence"],row["attempt"],row["correlation"],row["kind"],row["detail"],stamp,previous)
            rows.append(new)
            previous = new["event_digest"]
        snapshot["events"] = rows
        snapshot["assessment"] = inspect_journal(rows,{rows[0]["attempt"]:(rows[0]["correlation"],"succeeded","synthetic_read")})
        pair = self.c.pair(snapshot,1,GENESIS)
        inputs[2] = dict(schema_version=ATTESTATION_VERSION,chain=[pair])
        inputs[4] = self.c.anchor(pair)
        inputs[1]["checkpoint_digest"] = inputs[4]["checkpoint_digest"]
        report = replay_bundle(*inputs)
        self.assertIn("causal_time_reversal",report["findings"])
        self.assertTrue(report["snapshot_integrity_verified"])
