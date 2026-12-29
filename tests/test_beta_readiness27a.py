import copy
import hashlib
import json
import runpy
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from aap import __version__
from scripts.portability_acceptance import TARGETS

ROOT = Path(__file__).resolve().parents[1]


class BetaReadinessTests(unittest.TestCase):
    def setUp(self):
        self.gate = runpy.run_path(str(ROOT / "scripts/beta_readiness27a.py"))
        self.commit = "a" * 40
        self.now = datetime(2026, 12, 2, tzinfo=timezone.utc)
        self.files = {"aap/sdk.py"}
        base = {"source_commit": self.commit, "production_certified": False}
        self.rows = {
            "acceptance.json": {**base, "schema_version": "aap-system-acceptance/1", "status": "bounded_regression_passed",
                                "test_count": 300, "synthetic_scenarios": 26, "zero_effect_oracles": 9,
                                "performance_workloads": 16, "package_content_verified": True},
            "portability.json": {**base, "schema_version": "aap-portability-acceptance/1", "status": "bounded_matrix_passed",
                                 "version": __version__,
                                 "platforms": {name: {"scope": scope, "sha256": "4" * 64}
                                               for name, scope in TARGETS.items()}},
            "source-coverage.json": {**base, "schema_version": "aap-source-coverage/1", "passed": True,
                                     "scope": "full_suite_parent_process_and_threads", "tool_version": "7.18.0",
                                     "tests_passed": 300, "files": sorted(self.files), "raw_sha256": "b" * 64,
                                     "subprocess_coverage_complete": False,
                                     "totals": {"num_statements": 10, "covered_lines": 9, "missing_lines": 1,
                                                "num_branches": 4, "covered_branches": 3, "missing_branches": 1}},
            "long-soak.json": {**base, "schema_version": "aap-long-soak/1", "passed": True, "smoke_only": False,
                               "scope": "local_read_only_mixed_synthetic", "requested_seconds": 7200,
                               "elapsed_seconds": 7201, "cycles": 7000, "inspection_operations": 140000,
                               "adapter_operations": 35000, "peak_rss_kib": 50000, "fixture_sha256": "c" * 64}}

        self.rows["portability.json"]["platforms"]["linux"]["installed_package_sha256"] = {
            "wheel": "5" * 64, "sdist": "6" * 64}

    def test_verified_aggregate_requires_installation_proof(self):
        validate = self.gate["verify_evidence"]
        for target, key, value in (
            ("linux", "installed_package_sha256", None),
            ("linux", "installed_package_sha256", {"wheel": "5" * 64}),
            ("linux", "installed_package_sha256", {"wheel": "5" * 64, "sdist": "bad"}),
            ("darwin", "installed_package_sha256", {}),
            ("darwin", "scope", "linux_runtime_candidate"),
            ("win32", "sha256", None),
        ):
            rows = copy.deepcopy(self.rows)
            rows["portability.json"]["platforms"][target][key] = value
            with self.subTest(target=target, key=key), self.assertRaises(ValueError):
                validate(self.encoded(rows), self.commit, self.files)

    def test_exact_boolean_checklist(self):
        accepted = self.gate["approved_checks"]
        expected = {"qa", "review"}
        self.assertTrue(accepted({"qa": True, "review": True}, expected))
        for value in [1, 1.0, "true", False, None]:
            self.assertFalse(accepted({"qa": True, "review": value}, expected))
        self.assertFalse(accepted({"qa": True}, expected))
        self.assertFalse(accepted({"qa": True, "review": True, "extra": True}, expected))

    def encoded(self, rows=None):
        return {name: json.dumps(row, sort_keys=True).encode() for name, row in (rows or self.rows).items()}

    def test_reject_missing_stale_and_short_evidence(self):
        validate = self.gate["verify_evidence"]
        self.assertEqual(len(validate(self.encoded(), self.commit, self.files)), 4)
        for name, key, value in (("portability.json", "version", "other"),
                                 ("source-coverage.json", "tests_passed", 300.0),
                                 ("acceptance.json", "synthetic_scenarios", 26.0),
                                 ("long-soak.json", "smoke_only", True),
                                 ("long-soak.json", "elapsed_seconds", 10),
                                 ("source-coverage.json", "tests_passed", 299),
                                 ("source-coverage.json", "files", []),
                                 ("acceptance.json", "source_commit", "d" * 40)):
            rows = copy.deepcopy(self.rows)
            rows[name][key] = value
            with self.assertRaises(ValueError):
                validate(self.encoded(rows), self.commit, self.files)
        raw = self.encoded()
        del raw["portability.json"]
        with self.assertRaises(ValueError):
            validate(raw, self.commit, self.files)

    def test_two_real_signers_and_trust_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            def openssl(*args):
                subprocess.run(["/usr/bin/openssl", *map(str, args)], check=True, capture_output=True, timeout=10)
            def key(name):
                private, public = path / (name + ".pem"), path / (name + ".der")
                openssl("genpkey", "-algorithm", "ED25519", "-out", private)
                openssl("pkey", "-in", private, "-pubout", "-outform", "DER", "-out", public)
                return private, public.read_bytes()[-32:]
            root_private, root = key("root")
            reviewer_private, reviewer = key("reviewer")
            def sign(document, domain, private):
                raw = json.dumps(document, sort_keys=True).encode()
                msg, sig = path / "message", path / "signature"
                msg.write_bytes(domain + b"\x00" + raw)
                openssl("pkeyutl", "-sign", "-inkey", private, "-rawin", "-in", msg, "-out", sig)
                return raw, sig.read_bytes()
            enrollment, es = sign({"schema_version": "aap-reviewer-enrollment/1", "source_commit": self.commit,
                                   "reviewer_public_key": reviewer.hex(), "not_before": "2026-12-01T00:00:00Z",
                                   "expires_at": "2026-12-04T00:00:00Z", "revoked": False, "independence_checked": True},
                                  b"AAP/reviewer-enrollment/1", root_private)
            legacy = self.gate["REVIEW"]
            review, rs = sign({"schema_version": "aap-independent-review/1", "source_commit": self.commit,
                               "review_domains": {k: "reviewed" for k in legacy["REVIEW_DOMAINS"]},
                               "threats": {"T01": "mitigated_with_evidence"},
                               "participants": [{"code": "P00" + str(i), "consent": True,
                                                 "tasks": {k: "passed" for k in legacy["TASKS"]}} for i in range(1, 4)],
                               "defects": [], "reviewer_attests_independence": True,
                               "reviewer_attests_real_consented_sessions": True}, b"AAP/independent-review/1", reviewer_private)
            evidence = self.encoded()
            digest = lambda raw: hashlib.sha256(raw).hexdigest()
            approval, aps = sign({"schema_version": "aap-beta-readiness/1", "source_commit": self.commit,
                                 "enrollment_sha256": digest(enrollment), "review_sha256": digest(review),
                                 "evidence_sha256": {k: digest(v) for k, v in evidence.items()},
                                 "checks": {k: True for k in self.gate["CHECKS"]},
                                 "known_defects": {"D": "fixed_retested"}, "expires_at": "2026-12-03T00:00:00Z"},
                                 b"AAP/beta-readiness/1", root_private)
            args = [self.commit, self.now, root, digest(root), enrollment, es, review, rs, approval, aps,
                    evidence, ["T01"], ["D"], self.files]
            verify = self.gate["verify"]
            report = verify(*args)
            self.assertEqual(report["status"], "eligible_for_manual_beta_review")
            self.assertFalse(report["publication_authorized"])
            for index, value in ((3, "0" * 64), (7, b"\0" * 64), (9, b"\0" * 64),
                                 (1, datetime(2026, 12, 5, tzinfo=timezone.utc)), (12, ["D", "E"])):
                changed = args[:]
                changed[index] = value
                with self.assertRaises(ValueError):
                    verify(*changed)

    def test_short_soak_is_not_long_acceptance(self):
        module = runpy.run_path(str(ROOT / "scripts/long_soak27a.py"))
        counter = [0.0]
        def sleep(seconds):
            counter[0] += seconds
        result = module["run"](2, clock=lambda: counter[0], sleep=sleep)
        self.assertEqual(result["elapsed_seconds"], 2)
        self.assertEqual(result["inspection_operations"], 40)
        self.assertTrue(result["passed"])

    def test_source_coverage_inventory_and_counts(self):
        mod = runpy.run_path(str(ROOT / "scripts/coverage27a.py"))
        summary = {"num_statements": 10, "covered_lines": 8, "missing_lines": 2,
                   "num_branches": 4, "covered_branches": 2, "missing_branches": 2}
        raw = json.dumps({"meta": {"branch_coverage": True, "version": "7.18.0"},
                          "files": {"aap/sdk.py": {"summary": summary}}, "totals": summary}).encode()
        tests = {"schema_version": "aap-qa-tests/1", "source_commit": self.commit, "passed": True,
                 "production_certified": False, "passed_tests": 300, "discovered": 300}
        self.assertTrue(mod["summarize"](raw, tests, self.commit, self.files)["passed"])
        with self.assertRaises(ValueError):
            mod["summarize"](raw, tests, self.commit, self.files | {"aap/other.py"})
