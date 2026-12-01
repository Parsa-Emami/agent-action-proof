import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aap.canonical import canonical_bytes, digest, CryptoUnavailable
from aap.contracts import FoundationError
from aap.domain import PolicyContext, TrustConfig, parse_identity_chain, utc, IdentityReason
from aap.trust import verify
from aap.verification import assess_identity_file
from aap.reporting import render_identity

ROOT = Path(__file__).resolve().parents[1]
NOW = "2026-12-01T10:00:00Z"
SCOPE = {"tool_id": "read-record", "tool_version": "1", "operation": "read", "target_id": "synthetic-record"}
EXTRA = {**SCOPE, "operation": "write"}
OPENSSL = "/usr/bin/openssl"


def encoded(value):
    return json.dumps(value).encode()


class IdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.directory.cleanup)
        cls.path = Path(cls.directory.name)
        for name in ("first", "second"):
            subprocess.run([OPENSSL, "genpkey", "-algorithm", "Ed25519", "-out", str(cls.path / name)],
                           check=True, capture_output=True, timeout=5)
            subprocess.run([OPENSSL, "pkey", "-in", str(cls.path / name), "-pubout", "-outform", "DER",
                            "-out", str(cls.path / (name + ".der"))], check=True, capture_output=True, timeout=5)
        print("AAP-07 crypto provider:", subprocess.check_output([OPENSSL, "version"], text=True, timeout=5).strip())

    def setUp(self):
        self.bundle = json.loads((ROOT / "spec/aap03/examples/evidence-incomplete.json").read_text())
        policy = self.bundle["policy"]
        policy["digest"] = digest("policy", {k: v for k, v in policy.items() if k != "digest"})
        request = self.bundle["requests"][0]
        request["policy_digest"] = policy["digest"]
        request["request_digest"] = digest("request", {k: v for k, v in request.items() if k != "request_digest"})
        self.bundle["events"] = []
        self.config = {"schema_version": "aap-trust-config/1", "audience": "aap-local",
                       "policy_revision": "r1", "policy_digest": policy["digest"],
                       "revocation_as_of": "2026-12-01T09:59:00Z",
                       "revocation_expires_at": "2026-12-01T10:03:00Z",
                       "revoked_keys": [], "revoked_proofs": [], "revoked_subjects": [],
                       "keys": [self.key("first"), self.key("second")]}
        self.base = {"schema_version": "aap-identity-proof/1", "algorithm": "Ed25519", "purpose": "identity",
                     "proof_id": "proof-1", "issuer": "issuer-1", "key_id": "first", "subject": "actor-1",
                     "audience": "aap-local", "request_digest": request["request_digest"],
                     "policy_digest": policy["digest"], "parent_digest": None,
                     "issued_at": "2026-12-01T09:55:00Z", "expires_at": "2026-12-01T10:10:00Z",
                     "scopes": [SCOPE], "may_delegate": False}

    def key(self, name):
        return {"issuer": "issuer-1", "key_id": name, "algorithm": "Ed25519", "purpose": "identity",
                "public_key": (self.path / (name + ".der")).read_bytes()[-32:].hex(),
                "not_before": "2026-12-01T00:00:00Z", "expires_at": "2026-12-02T00:00:00Z",
                "root_subjects": ["actor-1", "parent"], "scopes": [SCOPE, EXTRA]}

    def sign(self, payload, key=None):
        key = key or payload["key_id"]
        message = self.path / "message"
        signature = self.path / "signature"
        message.write_bytes(canonical_bytes("identity", payload))
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", str(self.path / key), "-rawin",
                        "-in", str(message), "-out", str(signature)], check=True, capture_output=True, timeout=5)
        return {"payload": copy.deepcopy(payload), "signature": signature.read_bytes().hex()}

    def chain(self, *links):
        return {"schema_version": "aap-identity-proof/1", "chain": list(links)}

    def run_verify(self, proof=None, now=NOW):
        config = TrustConfig.from_bytes(encoded(self.config))
        context = PolicyContext.from_bytes(encoded(self.bundle), config.policy_revision, config.policy_digest)
        chain = parse_identity_chain(encoded(proof if proof is not None else self.chain(self.sign(self.base))))
        return verify(context, context.requests[0], config, chain, utc(now))

    def test_valid_signature_and_policy_binding(self):
        self.assertEqual(self.run_verify().reason, IdentityReason.VERIFIED)

    def test_forged_signature(self):
        link = self.sign(self.base, "second")
        self.assertEqual(self.run_verify(self.chain(link)).reason, IdentityReason.SIGNATURE)

    def test_modified_payload_rejected(self):
        link = self.sign(self.base)
        link["payload"]["may_delegate"] = True
        self.assertEqual(self.run_verify(self.chain(link)).reason, IdentityReason.SIGNATURE)

    def test_unknown_key_and_issuer(self):
        for patch_fields in ({"key_id": "unknown"}, {"issuer": "wrong"}):
            link = self.sign({**self.base, **patch_fields}, "first")
            self.assertEqual(self.run_verify(self.chain(link)).reason, IdentityReason.KEY)

    def test_wrong_audience_and_subject(self):
        for field, value, expected in (("audience", "other", IdentityReason.AUDIENCE),
                                        ("subject", "other", IdentityReason.SUBJECT)):
            self.assertEqual(self.run_verify(self.chain(self.sign({**self.base, field: value}))).reason, expected)

    def test_expiry_and_future_and_key_validity(self):
        for fields in ({"expires_at": NOW}, {"issued_at": "2026-12-01T10:01:00Z"}):
            self.assertEqual(self.run_verify(self.chain(self.sign({**self.base, **fields}))).reason, IdentityReason.TIME)
        self.config["keys"][0]["not_before"] = "2026-12-01T09:56:00Z"
        self.assertEqual(self.run_verify().reason, IdentityReason.TIME)

    def test_revocation_and_stale_snapshot(self):
        for field, value in (("revoked_keys", "first"), ("revoked_subjects", "actor-1"), ("revoked_proofs", "proof-1")):
            self.config[field] = [value]
            self.assertEqual(self.run_verify().reason, IdentityReason.REVOKED)
            self.config[field] = []
        self.assertEqual(self.run_verify(now="2026-12-01T10:03:00Z").reason, IdentityReason.STALE_REVOCATION)

    def test_policy_and_request_mutation(self):
        self.bundle["policy"]["rules"][0]["approval_required"] = True
        self.assertEqual(self.run_verify().reason, IdentityReason.POLICY_BINDING)
        self.bundle["policy"]["rules"][0]["approval_required"] = False
        self.bundle["requests"][0]["target_id"] = "other"
        self.assertEqual(self.run_verify().reason, IdentityReason.REQUEST_BINDING)

    def delegation(self, **changes):
        root = {**self.base, "subject": "parent", "may_delegate": True}
        leaf = {**self.base, "proof_id": "proof-2", "key_id": "second",
                "parent_digest": digest("identity", root), **changes}
        return self.chain(self.sign(root), self.sign(leaf))

    def test_delegation_and_key_rotation(self):
        self.assertEqual(self.run_verify(self.delegation()).reason, IdentityReason.VERIFIED)

    def test_scope_escalation_and_parent_substitution(self):
        self.assertEqual(self.run_verify(self.delegation(scopes=[SCOPE, EXTRA])).reason, IdentityReason.SCOPE)
        self.assertEqual(self.run_verify(self.delegation(parent_digest="sha256:" + "0"*64)).reason, IdentityReason.DELEGATION)

    def test_non_delegating_root_and_cycle(self):
        root = {**self.base, "subject": "parent"}
        leaf = {**self.base, "proof_id": "proof-2", "parent_digest": digest("identity", root)}
        self.assertEqual(self.run_verify(self.chain(self.sign(root), self.sign(leaf))).reason, IdentityReason.DELEGATION)
        leaf["subject"] = "parent"
        with self.assertRaises(FoundationError):
            parse_identity_chain(encoded(self.chain(self.sign(root), self.sign(leaf))))

    def test_wrong_algorithm_or_extra_field_rejected(self):
        for change in ({"algorithm": "none"}, {"purpose": "approval"}, {"actor_verified": True}):
            with self.assertRaises(FoundationError):
                parse_identity_chain(encoded(self.chain(self.sign({**self.base, **change}))))

    def test_missing_crypto_fail_closed(self):
        with patch("aap.trust.verify_ed25519", side_effect=CryptoUnavailable):
            self.assertEqual(self.run_verify().reason, IdentityReason.PROVIDER)

    def test_config_rejects_duplicate_key_material_and_unbounded_snapshot(self):
        self.config["keys"][1]["public_key"] = self.config["keys"][0]["public_key"]
        with self.assertRaises(FoundationError):
            TrustConfig.from_bytes(encoded(self.config))
        self.config["keys"][1] = self.key("second")
        self.config["revocation_expires_at"] = "2026-12-01T11:00:00Z"
        with self.assertRaises(FoundationError):
            TrustConfig.from_bytes(encoded(self.config))

    def test_integration_cli_no_dispatch_and_no_raw_identity(self):
        for name, value in (("bundle.json", self.bundle), ("trust.json", self.config),
                            ("proof.json", self.chain(self.sign(self.base)))):
            (self.path / name).write_bytes(encoded(value))
        result, error = assess_identity_file(self.path / "bundle.json", self.path / "trust.json",
                                             self.path / "proof.json", "request-1", NOW)
        self.assertIsNone(error)
        self.assertTrue(result.identity_verified)
        self.assertTrue(result.policy_match)
        self.assertFalse(result.dispatch_authorized)
        output = render_identity(result)
        self.assertNotIn("actor-1", output)
        process = subprocess.run([sys.executable, "-m", "aap", "verify-identity",
                                  "--input", str(self.path / "bundle.json"), "--trust-config", str(self.path / "trust.json"),
                                  "--proof", str(self.path / "proof.json"), "--request-id", "request-1",
                                  "--reference-time", NOW], cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(process.returncode, 3, process.stderr)
        self.assertEqual(json.loads(process.stdout), json.loads(output))

    def test_canonical_identity_domain_separation(self):
        self.assertEqual(canonical_bytes("identity", {"b": 1, "a": "x"}), b'AAP/v1/identity\x00{"a":"x","b":1}')
        self.assertNotEqual(digest("identity", {"a": 1}), digest("request", {"a": 1}))
