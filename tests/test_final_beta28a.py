import copy
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

from aap import release_governance as g
from scripts import beta_release28 as beta, coverage27a, coverage_gap28a as gaps

ROOT = Path(__file__).resolve().parents[1]


class FinalBetaTests(unittest.TestCase):
    def coverage_fixture(self):
        summary = {"num_statements": 10, "covered_lines": 8, "missing_lines": 2,
                   "num_branches": 4, "covered_branches": 3, "missing_branches": 1}
        row = {"summary": summary, "missing_lines": [10, 11], "missing_branches": [[8, -2]]}
        raw = json.dumps({"meta": {"branch_coverage": True, "version": "7.18.0"},
                          "files": {"aap/sdk.py": row}, "totals": summary}).encode()
        tests = {"source_commit": "a" * 40, "schema_version": "aap-qa-tests/1", "passed": True,
                 "production_certified": False, "passed_tests": 300, "discovered": 300}
        return raw, tests, {"aap/sdk.py"}

    def test_gap_inventory_and_floors(self):
        raw, tests, files = self.coverage_fixture()
        summary = coverage27a.summarize(raw, tests, "a" * 40, files)
        report = gaps.analyze(raw, tests, summary, "a" * 40, files)
        self.assertTrue(report["floors_passed"])
        self.assertEqual(report["line_percent"], 80)
        self.assertEqual(report["branch_percent"], 75)
        self.assertTrue(report["human_gap_review_required"])
        self.assertEqual(report["files"][0]["missing_branches"], [[8, -2]])
        for mutated in ({**summary, "raw_sha256": "0" * 64}, {**summary, "tests_passed": 301}):
            with self.assertRaises(ValueError):
                gaps.analyze(raw, tests, mutated, "a" * 40, files)
        data = json.loads(raw)
        data["files"]["aap/sdk.py"]["missing_lines"] = [10, 10]
        raw2 = json.dumps(data).encode()
        with self.assertRaises(ValueError):
            gaps.analyze(raw2, tests, coverage27a.summarize(raw2, tests, "a" * 40, files), "a" * 40, files)

    def test_coverage_below_floor_blocks(self):
        raw, tests, files = self.coverage_fixture()
        data = json.loads(raw)
        data["files"]["aap/sdk.py"]["summary"]["covered_branches"] = 2
        data["files"]["aap/sdk.py"]["summary"]["missing_branches"] = 2
        data["totals"] = data["files"]["aap/sdk.py"]["summary"]
        data["files"]["aap/sdk.py"]["missing_branches"].append([9, 11])
        raw = json.dumps(data).encode()
        self.assertFalse(gaps.analyze(raw, tests, coverage27a.summarize(raw, tests, "a" * 40, files),
                                      "a" * 40, files)["floors_passed"])

    def test_draft_metadata_fail_closed(self):
        value = {"tagName": beta.BETA_TAG, "isDraft": True, "isPrerelease": True,
                 "name": "AgentActionProof " + beta.BETA_TAG + " (Beta)", "body": "notes",
                 "assets": [{"name": "a.whl", "size": 4}]}
        for key, replacement in (("isDraft", False), ("isPrerelease", False), ("tagName", "v1.0.0"),
                                 ("body", "changed"), ("assets", []), ("assets", [{"name": "a.whl", "size": 5}])):
            with patch.object(beta, "command", return_value=json.dumps({**value, key: replacement})):
                with self.assertRaises(ValueError):
                    beta.draft_metadata(beta.BETA_TAG, {"a.whl"}, {"a.whl": 4}, "notes")
        with patch.object(beta, "command", return_value=json.dumps(value)):
            self.assertTrue(beta.draft_metadata(beta.BETA_TAG, {"a.whl"}, {"a.whl": 4}, "notes")["draft"])

    def test_remote_download_exact_bytes_and_no_mutations(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            names = set(g.names(beta.BETA_VERSION)) | set(g.DOCUMENTS) | {"integrity.json", "SHA256SUMS"}
            for name in names:
                (root / name).write_bytes(name.encode())
            hashes = {name: hashlib.sha256(name.encode()).hexdigest() for name in names}
            def download(*args):
                self.assertEqual(args[:3], ("gh", "release", "download"))
                target = Path(args[-1])
                for name in names:
                    (target / name).write_bytes(name.encode())
                return ""
            with patch.object(beta, "live_main"), patch.object(beta, "live_tag"), \
                 patch.object(beta, "draft_metadata", return_value={"draft": True}), \
                 patch.object(beta, "command", side_effect=download):
                self.assertTrue(beta.verify_remote_draft(beta.BETA_TAG, "a" * 40, root, hashes)["downloaded_asset_hashes_verified"])
                with self.assertRaises(ValueError):
                    beta.verify_remote_draft(beta.BETA_TAG, "a" * 40, root, {**hashes, "SHA256SUMS": "0" * 64})

    def test_duplicate_and_special_archive_members_rejected(self):
        stream = io.BytesIO()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(stream, "w") as archive:
                for _ in range(2):
                    entry = zipfile.ZipInfo("aap/file.py")
                    entry.external_attr = 0o100644 << 16
                    archive.writestr(entry, b"x")
        with self.assertRaises(ValueError):
            g._archive(stream.getvalue(), True)
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for _ in range(2):
                member = tarfile.TarInfo("aap/file.py")
                member.size = 1
                archive.addfile(member, io.BytesIO(b"x"))
        with self.assertRaises(ValueError):
            g._archive(stream.getvalue(), False)

    def test_bounded_artifact_read(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            file = root / "artifact"
            file.write_bytes(b"1234")
            self.assertEqual(g.read(file, 4), b"1234")
            with self.assertRaises(ValueError):
                g.read(file, 3)
            with self.assertRaises(ValueError):
                g.read(root)
            link = root / "link"
            link.symlink_to(file)
            with self.assertRaises(ValueError):
                g.read(link)

    def test_ruleset_review_regression(self):
        rules = json.loads((ROOT / ".github/rulesets/main.json").read_bytes())
        beta.validate_ruleset(rules)
        for key, value in (("dismiss_stale_reviews_on_push", False), ("required_review_thread_resolution", False),
                           ("allowed_merge_methods", ["merge"])):
            modified = copy.deepcopy(rules)
            next(row for row in modified["rules"] if row["type"] == "pull_request")["parameters"][key] = value
            with self.assertRaises(ValueError):
                beta.validate_ruleset(modified)
