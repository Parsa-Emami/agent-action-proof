import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts" / "compare_baseline.py"
CORPUS = ROOT / "research" / "aap02" / "scenarios.json"


class ComparisonTests(unittest.TestCase):
    def invoke(self, *args):
        return subprocess.run([sys.executable, str(RUNNER), *args],
                              capture_output=True, text=True, timeout=60, check=False)

    def test_corpus_has_unique_ids_and_explicit_closure(self):
        cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
        self.assertEqual(len(cases), 16)
        self.assertEqual(len({case["id"] for case in cases}), len(cases))
        self.assertTrue(all(case["closure_phase"].startswith("AAP-") for case in cases))

    def test_baseline_report(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual((report["matches"], report["gaps"], report["baseline_changes"]), (7, 9, 0))
        self.assertEqual(len(report["cases"]), 16)

    def test_target_gate_exposes_known_gaps(self):
        result = self.invoke("--target")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["gaps"], 9)

    def test_promptfoo_export_uses_observed_results(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "promptfoo.json"
            result = self.invoke("--promptfoo-config", str(path))
            self.assertEqual(result.returncode, 0, result.stderr)
            config = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(config["providers"], ["echo"])
            report = json.loads(result.stdout)
            for case, row in zip(config["tests"], report["cases"], strict=True):
                self.assertEqual(case["description"], row["id"])
                self.assertEqual(case["vars"]["observed"], row["observed"])
                self.assertEqual(case["assert"][0]["value"], row["target"])
