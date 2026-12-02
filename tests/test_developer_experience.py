import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

from aap import sdk
from aap.adapters import capabilities

ROOT = Path(__file__).resolve().parents[1]
GUIDES = ROOT / "docs/guides"


class DeveloperExperienceTests(unittest.TestCase):
    def run_example(self, args, expected):
        command = "python3 " + " ".join(args)
        self.assertTrue(any(command in page.read_text(encoding="utf-8").splitlines()
                            for page in GUIDES.glob("*.md")), command)
        result = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, expected, (command, result.stderr, result.stdout))
        return result.stdout

    def test_quickstart_and_sdk(self):
        self.assertIn("SDK API 1", self.run_example(["-m", "aap", "--version"], 0))
        self.assertEqual(json.loads(self.run_example(["check.py", "examples/pass.json"], 0))["status"], "ok")
        finding = json.loads(self.run_example(["check.py", "examples/finding.json"], 1))
        self.assertEqual(finding["status"], "findings")
        report = json.loads(self.run_example(["-m", "aap", "report", "inspect", "--input",
                    "spec/aap03/examples/evidence-incomplete.json"], 3))
        self.assertIs(report["dispatch_authorized"], False)
        self.assertEqual(report["exit_code"], 3)
        self.assertIn("Dispatch authorized: no", self.run_example(["-m", "examples.sdk_inspect"], 3))

    def test_demo_profiles_are_inert(self):
        for profile in ("local", "mcp", "openai", "anthropic", "langchain"):
            with self.subTest(profile=profile):
                output = json.loads(self.run_example(["-m", "examples.aap25_demo", "--profile", profile], 0))
                self.assertEqual(output, {"profile": profile, "tool": "read-record", "arguments": {"target": "synthetic-record"},
                    "inspection_exit": 3, "dispatch_authorized": False, "synthetic_only": True, "external_effects": False})
        self.assertEqual(json.loads(self.run_example(["-m", "examples.aap25_demo"], 0))["profile"], "local")

    def test_help_and_advisory_reporting(self):
        for args in (["-m", "aap", "--help"], ["-m", "aap", "report", "--help"],
                     ["-m", "aap", "report", "inspect", "--help"]):
            self.assertIn("usage:", self.run_example(args, 0))
        self.run_example(["-m", "aap", "list-adapters"], 0)
        self.run_example(["-m", "aap", "simulate", "--list"], 0)
        report = json.loads(self.run_example(["-m", "aap", "report", "inspect", "--input",
                    "spec/aap03/examples/evidence-incomplete.json", "--format", "audit-json"], 3))
        self.assertIs(report["dispatch_authorized"], False)

    def test_links_and_contract_inventory(self):
        pages = sorted(GUIDES.glob("*.md"))
        self.assertEqual({page.name for page in pages}, {"index.md", "quickstart.md", "interfaces.md",
                         "integrations.md", "assurance.md", "operations.md", "contribute.md",
                         "release-checklist.md"})
        for page in pages:
            for target in re.findall(r"\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
                if "://" in target or target.startswith("#"):
                    continue
                dest = (page.parent / target.split("#", 1)[0]).resolve()
                self.assertTrue(dest.is_relative_to(ROOT) and dest.is_file(), (page, target))
        reference = (GUIDES / "interfaces.md").read_text()
        for name in ("inspect", "policy", "identity", "approval", "evidence", "replay", "risk"):
            self.assertTrue(callable(getattr(sdk, name)))
            self.assertIn(name, reference)
        routes = json.loads((ROOT / "spec/aap17/openapi.json").read_text())["paths"]
        for name in ("policy", "identity", "approval", "evidence", "replay", "risk", "audit"):
            self.assertIn("/v1/" + name, routes)
            self.assertIn("/v1/" + name, reference)
        integrations = (GUIDES / "integrations.md").read_text()
        for profile in capabilities():
            self.assertIn("--profile " + profile["name"], integrations)

    def test_traceability_does_not_claim_external_acceptance(self):
        matrix = json.loads((ROOT / "spec/aap25/dx-matrix.json").read_text())
        self.assertEqual([row["id"] for row in matrix["requirements"]], ["AAP-25-%02d" % i for i in range(1, 34)])
        self.assertIs(matrix["production_certified"], False)
        for row in matrix["requirements"]:
            self.assertTrue(row["evidence"])
            for path in row["evidence"]:
                self.assertTrue((ROOT / path).is_file(), path)
        self.assertEqual(matrix["requirements"][29]["status"], "external_evidence_pending")
        self.assertEqual(matrix["requirements"][32]["status"], "ci_and_merge_pending")
