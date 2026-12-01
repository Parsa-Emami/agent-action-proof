import copy
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aap.approval import ApprovalInputs, snapshot
from aap.canonical import canonical_bytes, digest
from aap.domain import ApprovalReason, TrustConfig
from aap.persistence import initialize, refresh, consume

ROOT = Path(__file__).resolve().parents[1]
OPENSSL = "/usr/bin/openssl"
NOW = datetime(2026, 12, 1, 10, tzinfo=timezone.utc)
SCOPE = {"tool_id": "read-record", "tool_version": "1", "operation": "read", "target_id": "synthetic-record"}


def utc_text(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


class ApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.keys.cleanup)
        cls.keydir = Path(cls.keys.name)
        for name in ("actor", "human"):
            subprocess.run([OPENSSL, "genpkey", "-algorithm", "Ed25519", "-out", str(cls.keydir / name)],
                           check=True, capture_output=True, timeout=5)
            subprocess.run([OPENSSL, "pkey", "-in", str(cls.keydir / name), "-pubout", "-outform", "DER",
                            "-out", str(cls.keydir / (name + ".der"))], check=True, capture_output=True, timeout=5)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.store = self.directory / "ledger.db"
        self.make_fixture(NOW)

    def make_fixture(self, now):
        self.now = now.replace(microsecond=0)
        self.bundle = json.loads((ROOT / "spec/aap03/examples/evidence-incomplete.json").read_text())
        self.bundle["events"] = []
        policy = self.bundle["policy"]
        policy["rules"][0]["approval_required"] = True
        policy["digest"] = digest("policy", {k: v for k, v in policy.items() if k != "digest"})
        request = self.bundle["requests"][0]
        request["policy_digest"] = policy["digest"]
        request["request_digest"] = digest("request", {k: v for k, v in request.items() if k != "request_digest"})
        self.identity = self.config("actor", "identity", "actor-1")
        self.human = self.config("human", "approval", "human-1")
        self.identity_payload = {
            "schema_version": "aap-identity-proof/1", "algorithm": "Ed25519", "purpose": "identity",
            "proof_id": "identity-1", "issuer": "actor-issuer", "key_id": "actor", "subject": "actor-1",
            "audience": "aap-local", "request_digest": request["request_digest"], "policy_digest": policy["digest"],
            "parent_digest": None, "issued_at": utc_text(self.now - timedelta(minutes=1)),
            "expires_at": utc_text(self.now + timedelta(minutes=5)), "scopes": [SCOPE], "may_delegate": False}
        self.approval_payload = {
            "schema_version": "aap-human-approval/1", "algorithm": "Ed25519", "purpose": "approval",
            "approval_id": "approval-1", "issuer": "human-issuer", "key_id": "human", "approver_id": "human-1",
            "actor_id": "actor-1", "request_id": "request-1", "request_digest": request["request_digest"],
            "policy_digest": policy["digest"], "audience": "aap-local",
            "issued_at": utc_text(self.now - timedelta(minutes=1)), "expires_at": utc_text(self.now + timedelta(minutes=5))}

    def config(self, name, purpose, subject):
        return {"schema_version": "aap-trust-config/1" if purpose == "identity" else "aap-approval-trust/1",
                "audience": "aap-local", "policy_revision": "r1", "policy_digest": self.bundle["policy"]["digest"],
                "revocation_as_of": utc_text(self.now - timedelta(minutes=1)),
                "revocation_expires_at": utc_text(self.now + timedelta(minutes=3)),
                "revoked_keys": [], "revoked_proofs": [], "revoked_subjects": [],
                "keys": [{"issuer": name + "-issuer", "key_id": name, "algorithm": "Ed25519", "purpose": purpose,
                          "public_key": (self.keydir / (name + ".der")).read_bytes()[-32:].hex(),
                          "not_before": utc_text(self.now - timedelta(days=1)),
                          "expires_at": utc_text(self.now + timedelta(days=1)), "root_subjects": [subject],
                          "scopes": [SCOPE]}]}

    def sign(self, payload, key, purpose):
        message = self.directory / "message"
        signature = self.directory / "signature"
        message.write_bytes(canonical_bytes(purpose, payload))
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", str(self.keydir / key), "-rawin",
                        "-in", str(message), "-out", str(signature)], check=True, capture_output=True, timeout=5)
        return {"payload": copy.deepcopy(payload), "signature": signature.read_bytes().hex()}

    def documents(self, grant=None):
        proof = {"schema_version": "aap-identity-proof/1", "chain": [self.sign(self.identity_payload, "actor", "identity")]}
        grant = grant if grant is not None else self.sign(self.approval_payload, "human", "approval")
        return tuple(encode(x) for x in (self.bundle, self.identity, self.human, proof, grant))

    def inputs(self, grant=None):
        return ApprovalInputs.from_bytes(*self.documents(grant))

    def configs(self):
        return (snapshot(encode(self.identity), encode(self.human)),
                TrustConfig.from_bytes(encode(self.identity)), TrustConfig.from_bytes(encode(self.human), purpose="approval"))

    def init(self):
        self.assertEqual(initialize(self.store, *self.configs(), clock=lambda: self.now).reason, ApprovalReason.READY)

    def use(self, inputs=None, **kwargs):
        inputs = inputs or self.inputs()
        return consume(self.store, self.configs()[0], inputs.claim(),
                       lambda now: inputs.assess("request-1", now), clock=lambda: self.now, **kwargs)

    def test_valid_and_policy_required(self):
        result = self.inputs().assess("request-1", self.now)
        self.assertEqual(result.reason, ApprovalReason.VERIFIED)
        self.assertFalse(result.dispatch_authorized)

    def test_forged_signature_and_tampering(self):
        forged = self.sign(self.approval_payload, "actor", "approval")
        self.assertEqual(self.inputs(forged).assess("request-1", self.now).reason, ApprovalReason.SIGNATURE)
        modified = self.sign(self.approval_payload, "human", "approval")
        modified["payload"]["approval_id"] = "other"
        self.assertEqual(self.inputs(modified).assess("request-1", self.now).reason, ApprovalReason.SIGNATURE)

    def test_binding_and_policy_change(self):
        for key, value in (("request_id", "other"), ("actor_id", "other"),
                           ("request_digest", "sha256:" + "0"*64), ("policy_digest", "sha256:" + "0"*64),
                           ("audience", "other")):
            grant = self.sign({**self.approval_payload, key: value}, "human", "approval")
            self.assertEqual(self.inputs(grant).assess("request-1", self.now).reason, ApprovalReason.BINDING)
        self.bundle["policy"]["rules"][0]["approval_required"] = False
        self.assertEqual(self.inputs().assess("request-1", self.now).reason, ApprovalReason.IDENTITY)

    def test_self_approval_and_cross_purpose_key(self):
        grant = self.sign({**self.approval_payload, "approver_id": "actor-1"}, "human", "approval")
        self.assertEqual(self.inputs(grant).assess("request-1", self.now).reason, ApprovalReason.SEPARATION)
        self.human["keys"][0]["public_key"] = self.identity["keys"][0]["public_key"]
        self.assertEqual(self.inputs().assess("request-1", self.now).reason, ApprovalReason.CONFIG)

    def test_expiry_and_revocation(self):
        grant = self.sign({**self.approval_payload, "expires_at": utc_text(self.now)}, "human", "approval")
        self.assertEqual(self.inputs(grant).assess("request-1", self.now).reason, ApprovalReason.TIME)
        for name, item in (("revoked_proofs", "approval-1"), ("revoked_keys", "human"),
                           ("revoked_subjects", "human-1")):
            self.human[name] = [item]
            self.assertEqual(self.inputs().assess("request-1", self.now).reason, ApprovalReason.REVOKED)
            self.human[name] = []

    def test_untrusted_approver_and_scope(self):
        grant = self.sign({**self.approval_payload, "approver_id": "other"}, "human", "approval")
        self.assertEqual(self.inputs(grant).assess("request-1", self.now).reason, ApprovalReason.KEY)
        self.human["keys"][0]["scopes"] = [{**SCOPE, "operation": "write"}]
        self.assertEqual(self.inputs().assess("request-1", self.now).reason, ApprovalReason.SCOPE)

    def test_atomic_single_use_restart_and_conflict(self):
        self.init()
        self.assertEqual(self.use().reason, ApprovalReason.CONSUMED)
        self.assertEqual(self.use().reason, ApprovalReason.ALREADY_CONSUMED)
        grant = self.sign({**self.approval_payload, "approval_id": "other"}, "human", "approval")
        self.assertEqual(self.use(self.inputs(grant)).reason, ApprovalReason.REQUEST_CONFLICT)
        with sqlite3.connect(self.store) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0], 1)
        self.assertEqual(initialize(self.store, *self.configs(), clock=lambda: self.now).reason, ApprovalReason.STORE)

    def test_fault_before_commit_rolls_back(self):
        self.init()
        def fault():
            raise OSError("synthetic fault")
        self.assertEqual(self.use(before_commit=fault).reason, ApprovalReason.STORE)
        with sqlite3.connect(self.store) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0], 0)
        self.assertEqual(self.use().reason, ApprovalReason.CONSUMED)

    def test_expiry_before_commit_rolls_back(self):
        self.init()
        inputs = self.inputs()
        times = iter([self.now, self.now, self.now + timedelta(minutes=3)])
        result = consume(self.store, self.configs()[0], inputs.claim(),
                         lambda now: inputs.assess("request-1", now), clock=lambda: next(times))
        self.assertEqual(result.reason, ApprovalReason.TIME)
        self.assertEqual(self.use().reason, ApprovalReason.CONSUMED)

    def test_refresh_blocks_old_snapshot_and_preserves_consumption(self):
        self.init()
        self.assertEqual(self.use().reason, ApprovalReason.CONSUMED)
        old = self.configs()
        for config in (self.identity, self.human):
            config["revocation_as_of"] = utc_text(self.now)
        self.assertEqual(refresh(self.store, *self.configs(), clock=lambda: self.now).reason, ApprovalReason.READY)
        inputs = self.inputs()
        self.assertEqual(consume(self.store, old[0], inputs.claim(), lambda now: inputs.assess("request-1", now),
                                 clock=lambda: self.now).reason, ApprovalReason.SNAPSHOT)
        self.assertEqual(refresh(self.store, *old, clock=lambda: self.now).reason, ApprovalReason.SNAPSHOT)
        self.assertEqual(self.use().reason, ApprovalReason.ALREADY_CONSUMED)

    def test_clock_rollback_and_missing_store(self):
        inputs = self.inputs()
        self.assertEqual(self.use(inputs).reason, ApprovalReason.STORE)
        self.assertFalse(self.store.exists())
        self.init()
        self.assertEqual(consume(self.store, self.configs()[0], inputs.claim(),
                                 lambda now: inputs.assess("request-1", now),
                                 clock=lambda: self.now - timedelta(seconds=1)).reason, ApprovalReason.CLOCK)

    def test_concurrent_threads_one_consumption(self):
        self.init()
        inputs = self.inputs()
        with ThreadPoolExecutor(max_workers=4) as pool:
            reasons = list(pool.map(lambda _: self.use(inputs).reason, range(4)))
        self.assertEqual(reasons.count(ApprovalReason.CONSUMED), 1)
        self.assertEqual(reasons.count(ApprovalReason.ALREADY_CONSUMED), 3)

    def test_concurrent_cli_processes(self):
        self.make_fixture(datetime.now(timezone.utc))
        paths = [self.directory / name for name in ("evidence.json","trust.json","human.json","proof.json","grant.json")]
        for path, document in zip(paths, self.documents()):
            path.write_bytes(document)
        shared = ["--trust-config", str(paths[1]), "--approval-trust", str(paths[2]), "--store", str(self.store)]
        command = [sys.executable, "-m", "aap"]
        result = subprocess.run(command + ["init-approval-store"] + shared, cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        args = command + ["consume-approval"] + shared + ["--input", str(paths[0]), "--proof", str(paths[3]),
                                                         "--approval", str(paths[4]), "--request-id", "request-1"]
        processes = [subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(4)]
        results = []
        for process in processes:
            stdout, stderr = process.communicate(timeout=20)
            self.assertEqual(process.returncode, 3, stdout + stderr)
            self.assertNotIn("human-1", stdout + stderr)
            results.append(json.loads(stdout))
        self.assertEqual(sum(row["new_consumption"] for row in results), 1)
        self.assertTrue(all(not row["dispatch_authorized"] for row in results))

    def test_aap02_approval_scenarios(self):
        corpus = json.loads((ROOT / "research/aap02/scenarios.json").read_text())
        cases = {row["id"]: row for row in corpus["cases"]}
        selected = ["C04", "C05", "C06", "C07", "C08", "C14"]
        self.assertTrue(all(case in cases for case in selected))
        self.init()
        verified = self.inputs().assess("request-1", self.now)
        self.assertEqual(verified.reason, ApprovalReason.VERIFIED)
        expired = self.sign({**self.approval_payload, "expires_at": utc_text(self.now)}, "human", "approval")
        self.assertEqual(self.inputs(expired).assess("request-1", self.now).reason, ApprovalReason.TIME)
        wrong = self.sign({**self.approval_payload, "request_id": "other"}, "human", "approval")
        self.assertEqual(self.inputs(wrong).assess("request-1", self.now).reason, ApprovalReason.BINDING)
        self.assertEqual(self.use().reason, ApprovalReason.CONSUMED)
        self.assertEqual(self.use().reason, ApprovalReason.ALREADY_CONSUMED)
        self.human["revoked_proofs"] = ["approval-1"]
        self.assertEqual(self.inputs().assess("request-1", self.now).reason, ApprovalReason.REVOKED)
        from aap.domain import parse_approval
        from aap.contracts import FoundationError
        with self.assertRaises(FoundationError):
            parse_approval(b'{}')
        print("AAP-08 reconstructed approval cases: C04 missing proof rejected; C05 verified; C06 expired; C07 wrong binding; C08 one consumption; C14 revoked")


    def test_actual_process_crash_before_commit_and_restart(self):
        self.make_fixture(datetime.now(timezone.utc))
        self.init()
        paths = [self.directory / name for name in ("evidence.json", "trust.json", "human.json", "proof.json", "grant.json")]
        for path, document in zip(paths, self.documents()):
            path.write_bytes(document)
        child = (
            "import os,sys; from pathlib import Path; "
            "from aap.verification import load_approval_inputs; "
            "from aap.persistence import consume; "
            "inputs,fingerprint=load_approval_inputs(*map(Path,sys.argv[1:6])); "
            "consume(Path(sys.argv[6]),fingerprint,inputs.claim(),"
            "lambda now: inputs.assess('request-1',now),before_commit=lambda: os._exit(73))"
        )
        crashed = subprocess.run([sys.executable, "-c", child, *map(str, paths), str(self.store)],
                                 cwd=ROOT, capture_output=True, timeout=15)
        self.assertEqual(crashed.returncode, 73, crashed.stderr)
        with sqlite3.connect(self.store) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0], 0)
        args = [sys.executable, "-m", "aap", "consume-approval",
                "--trust-config", str(paths[1]), "--approval-trust", str(paths[2]),
                "--store", str(self.store), "--input", str(paths[0]), "--proof", str(paths[3]),
                "--approval", str(paths[4]), "--request-id", "request-1"]
        for expected in (True, False):
            result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout)["new_consumption"], expected)

    def test_resigned_approval_id_for_different_request_is_replay(self):
        self.init()
        self.assertEqual(self.use().reason, ApprovalReason.CONSUMED)
        request = self.bundle["requests"][0]
        request["request_id"] = "request-2"
        request["request_digest"] = digest("request", {k: v for k, v in request.items() if k != "request_digest"})
        self.bundle["scope"]["expected_request_ids"] = ["request-2"]
        self.identity_payload["request_digest"] = request["request_digest"]
        self.approval_payload["request_id"] = "request-2"
        self.approval_payload["request_digest"] = request["request_digest"]
        inputs = self.inputs()
        self.assertEqual(inputs.assess("request-2", self.now).reason, ApprovalReason.VERIFIED)
        result = consume(self.store, self.configs()[0], inputs.claim(),
                         lambda now: inputs.assess("request-2", now), clock=lambda: self.now)
        self.assertEqual(result.reason, ApprovalReason.REPLAY)

    def test_revocation_cannot_be_removed_by_refresh(self):
        self.human["revoked_proofs"] = ["approval-1"]
        self.init()
        self.assertEqual(self.use().reason, ApprovalReason.REVOKED)
        for config in (self.identity, self.human):
            config["revocation_as_of"] = utc_text(self.now)
        self.human["revoked_proofs"] = []
        self.assertEqual(refresh(self.store, *self.configs(), clock=lambda: self.now).reason,
                         ApprovalReason.SNAPSHOT)

    def test_invalid_store_never_recreated_or_consumed(self):
        self.store.write_bytes(b"synthetic invalid database")
        self.store.chmod(0o600)
        before = self.store.read_bytes()
        self.assertEqual(self.use().reason, ApprovalReason.STORE)
        self.assertEqual(self.store.read_bytes(), before)
        self.store.unlink()
        self.store.symlink_to(self.directory / "missing")
        self.assertEqual(self.use().reason, ApprovalReason.STORE)
        self.assertFalse((self.directory / "missing").exists())
