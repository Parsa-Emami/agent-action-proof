import copy
import json
import subprocess
import tempfile
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


class IndependentGateTests(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(ROOT / "scripts/independent_acceptance.py"))
        self.commit = "a" * 40
        self.threats = ["T01", "T02"]

    def record(self):
        return {"schema_version": "aap-independent-review/1", "source_commit": self.commit,
                "review_domains": {name: "reviewed" for name in self.module["REVIEW_DOMAINS"]},
                "threats": {name: "mitigated_with_evidence" for name in self.threats},
                "participants": [{"code": "P00" + str(i), "consent": True,
                    "tasks": {name: "passed" for name in self.module["TASKS"]}} for i in range(1, 4)],
                "defects": [], "reviewer_attests_independence": True,
                "reviewer_attests_real_consented_sessions": True}

    def test_reject_missing_sessions_threats_and_stale_revision(self):
        validate = self.module["validate_review"]
        baseline = self.record()
        validate(baseline, self.commit, self.threats)
        for name, value in (("source_commit", "b" * 40), ("participants", []),
                            ("threats", {}), ("reviewer_attests_independence", False),
                            ("reviewer_attests_real_consented_sessions", False)):
            with self.assertRaises(ValueError):
                validate({**baseline, name: value}, self.commit, self.threats)
        mutated = copy.deepcopy(baseline)
        mutated["participants"][1]["code"] = mutated["participants"][0]["code"]
        with self.assertRaises(ValueError):
            validate(mutated, self.commit, self.threats)

    def test_reject_open_high_severity_and_unconsented_tasks(self):
        validate = self.module["validate_review"]
        for status in ("open", "reviewed_residual_accepted"):
            row = {"id": "D001", "severity": "high", "status": status}
            with self.assertRaises(ValueError):
                validate({**self.record(), "defects": [row]}, self.commit, self.threats)
        data = self.record()
        data["participants"][0]["consent"] = False
        with self.assertRaises(ValueError):
            validate(data, self.commit, self.threats)

    def test_duplicate_json_and_invalid_signature_rejected(self):
        with self.assertRaises(ValueError):
            self.module["decode"](b'{"source_commit":"a","source_commit":"b"}')
        import json
        raw = json.dumps(self.record()).encode()
        with self.assertRaises(ValueError):
            self.module["verify_review"](raw, b"\0" * 63, b"\0" * 32, self.commit, self.threats)
        function = self.module["verify_review"]
        with patch.dict(function.__globals__, {"verify_ed25519": lambda *args: False}):
            with self.assertRaises(ValueError):
                function(raw, b"\0" * 64, b"\0" * 32, self.commit, self.threats)

    def test_real_ephemeral_signature_and_tampering(self):
        raw = json.dumps(self.record(), sort_keys=True).encode()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            key, public, message, signature = (work / name for name in ("key", "public", "message", "signature"))
            def openssl(*args):
                subprocess.run(["/usr/bin/openssl", *map(str, args)], check=True,
                               capture_output=True, timeout=10)
            openssl("genpkey", "-algorithm", "ED25519", "-out", key)
            openssl("pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public)
            message.write_bytes(b"AAP/independent-review/1\x00" + raw)
            openssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message, "-out", signature)
            verify = self.module["verify_review"]
            self.assertEqual(len(verify(raw, signature.read_bytes(), public.read_bytes()[-32:],
                                        self.commit, self.threats)), 64)
            with self.assertRaises(ValueError):
                verify(raw + b" ", signature.read_bytes(), public.read_bytes()[-32:],
                       self.commit, self.threats)
