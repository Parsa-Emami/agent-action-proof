import copy
import hashlib
import json
import runpy
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PortabilityAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(ROOT / "scripts/portability_acceptance.py"))
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.commit = "a" * 40
        self.version = "0.1.0.dev26"

    def report(self, target):
        return {"schema_version": "aap-portability-evidence/1", "source_commit": self.commit,
                "version": self.version, "platform": target, "python": "3.11.9",
                "scope": self.module["TARGETS"][target],
                "distributions": {kind: {"sha256": "b" * 64,
                    "checks": {name: "passed" for name in self.module["CHECKS"]},
                    "reader_exit": 3 if target == "linux" else 4} for kind in ("wheel", "sdist")},
                "reproducible_same_host": True, "cross_host_reproducibility": False,
                "full_nonlinux_runtime": False, "production_certified": False}

    def test_complete_exact_matrix(self):
        for target in self.module["TARGETS"]:
            path = self.directory / ("aap26-portability-" + target) / "report.json"
            path.parent.mkdir()
            path.write_text(json.dumps(self.report(target)))
        result = self.module["verify_reports"](self.directory, self.commit, self.version)
        self.assertEqual(set(result["platforms"]), {"linux", "darwin", "win32"})
        self.assertFalse(result["production_certified"])
        with self.assertRaises(ValueError):
            self.module["verify_reports"](self.directory, "c" * 40, self.version)
        path.unlink()
        with self.assertRaises(ValueError):
            self.module["verify_reports"](self.directory, self.commit, self.version)

    def test_retained_package_binding_and_strict_matrix(self):
        candidate = self.directory / "dist"
        matrix = self.directory / "matrix"
        candidate.mkdir()
        build = self.module["aap_build"]
        wheel = candidate / build.build_wheel(candidate)
        sdist = candidate / build.build_sdist(candidate)
        digests = {kind: hashlib.sha256(path.read_bytes()).hexdigest()
                   for kind, path in (("wheel", wheel), ("sdist", sdist))}
        for target in self.module["TARGETS"]:
            path = matrix / ("aap26-portability-" + target) / "report.json"
            path.parent.mkdir(parents=True)
            report = self.report(target)
            if target == "linux":
                for kind, digest in digests.items():
                    report["distributions"][kind]["sha256"] = digest
                original, linux = report, path
            path.write_text(json.dumps(report), encoding="utf-8")

        def verify():
            return self.module["verify_reports"](matrix, self.commit, self.version, candidate)

        self.assertEqual(verify()["platforms"]["linux"]["installed_package_sha256"], digests)
        for kind in digests:
            changed = copy.deepcopy(original)
            changed["distributions"][kind]["sha256"] = "0" * 64
            linux.write_text(json.dumps(changed), encoding="utf-8")
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                verify()
        linux.write_text(json.dumps(original), encoding="utf-8")
        extra = linux.parent / "orphan"
        extra.write_bytes(b"partial download")
        with self.assertRaises(ValueError):
            verify()
        extra.unlink()
        linux.write_text('{"version":"other",' + json.dumps(original)[1:], encoding="utf-8")
        with self.assertRaises(ValueError):
            verify()
        linux.write_text(json.dumps(original), encoding="utf-8")
        wheel.write_bytes(sdist.read_bytes())
        with self.assertRaises((ValueError, zipfile.BadZipFile)):
            verify()

    def test_reject_overclaims_and_incomplete_reports(self):
        validate = self.module["validate"]
        baseline = self.report("win32")
        validate(baseline, "win32", self.commit, self.version)
        for key, value in (("production_certified", True), ("full_nonlinux_runtime", True),
                           ("cross_host_reproducibility", True), ("python", "3.10.9"),
                           ("platform", "linux"), ("version", "0.0.0")):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    validate({**baseline, key: value}, "win32", self.commit, self.version)
        for change in ("missing", "failed", "incorrect_exit", "bad_hash"):
            data = copy.deepcopy(baseline)
            if change == "missing":
                del data["distributions"]["sdist"]
            elif change == "failed":
                data["distributions"]["wheel"]["checks"]["offline_install"] = "skipped"
            elif change == "incorrect_exit":
                data["distributions"]["wheel"]["reader_exit"] = 3
            else:
                data["distributions"]["wheel"]["sha256"] = "invalid"
            with self.assertRaises(ValueError):
                validate(data, "win32", self.commit, self.version)

    def test_contract_matches_support_policy(self):
        policy = json.loads((ROOT / "spec/aap26/platform-matrix.json").read_text())
        self.assertEqual(policy["targets"], self.module["TARGETS"])
        self.assertEqual(policy["minimum_python"], "3.11")
        self.assertFalse(policy["production_certified"])
        self.assertFalse(policy["docker_supported"])
