import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aap_build
from aap import __version__
from aap import release_governance as governance
from scripts import beta_release28 as beta

ROOT = Path(__file__).resolve().parents[1]


class BetaReleaseTests(unittest.TestCase):
    def test_installed_distributions_match_verified_assets(self):
        from scripts.portability_acceptance import TARGETS
        for version in ("0.1.0b1", "1.0.0"):
            wheel, sdist = governance.names(version)
            assets = {wheel: "b"*64, sdist: "c"*64}
            platforms = {name: {"scope": scope, "sha256": "d"*64} for name, scope in TARGETS.items()}
            platforms["linux"]["installed_package_sha256"] = {"wheel": "b"*64, "sdist": "c"*64}
            report = {"schema_version": "aap-portability-acceptance/1", "source_commit": "a"*40,
                      "status": "bounded_matrix_passed", "platforms": platforms, "version": version,
                      "production_certified": False}
            raw = json.dumps(report).encode()
            beta.match_installations(raw, version, "a"*40, assets)
            with self.assertRaises(ValueError):
                beta.match_installations(raw, version, "e"*40, assets)
            for name in (wheel, sdist):
                with self.subTest(version=version, name=name), self.assertRaises(ValueError):
                    beta.match_installations(raw, version, "a"*40, {**assets, name: "e"*64})

    def test_only_reviewed_beta_version_and_tag(self):
        beta.check_version("0.1.0b1", "v0.1.0b1")
        self.assertTrue(governance.names("0.1.0b1")[0].endswith("0.1.0b1-py3-none-any.whl"))
        for version, tag in (("0.1.0.dev26", "v0.1.0.dev26"), ("0.1.0", "v0.1.0"),
                             ("0.1.0b2", "v0.1.0b2"), ("0.1.0b1", "v0.1.0")):
            with self.assertRaises(ValueError):
                beta.check_version(version, tag)

    def test_real_beta_package_build_and_reproducibility(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            root.mkdir()
            for name in sorted(governance.PACKAGE_FILES | {"README.md", "LICENSE", "NOTICE", "aap_build.py", "pyproject.toml"}):
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            for name in ("aap/__init__.py", "pyproject.toml"):
                path = root / name
                path.write_text(path.read_text().replace(__version__, "0.1.0b1"))
            first, second = Path(temp) / "first", Path(temp) / "second"
            first.mkdir()
            second.mkdir()
            with patch.object(aap_build, "ROOT", root):
                wheel = aap_build.build_wheel(first)
                sdist = aap_build.build_sdist(first)
                self.assertEqual(aap_build.build_wheel(second), wheel)
                self.assertEqual(aap_build.build_sdist(second), sdist)
            for name in (wheel, sdist):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
            self.assertEqual(set(governance.verify_packages((first / wheel).read_bytes(),
                             (first / sdist).read_bytes(), "0.1.0b1")["source_files"]), governance.PACKAGE_FILES)

    def test_run_provenance_rejects_pr_stale_or_failure(self):
        commit = "a" * 40
        run = {"id": 123, "path": beta.WORKFLOWS["ci"], "head_sha": commit, "head_branch": "main",
               "event": "push", "status": "completed", "conclusion": "success",
               "repository": {"full_name": beta.REPO}, "head_repository": {"full_name": beta.REPO}}
        beta.validate_run(run, 123, "ci", commit)
        for field, value in (("head_sha", "b" * 40), ("event", "pull_request"),
                             ("conclusion", "failure"), ("head_branch", "feature"),
                             ("path", beta.WORKFLOWS["assessment"]), ("id", 124),
                             ("head_repository", {"full_name": "other/other"})):
            with self.assertRaises(ValueError):
                beta.validate_run({**run, field: value}, 123, "ci", commit)

    def test_ruleset_and_dependency_gate_fail_closed(self):
        rule = json.loads((ROOT / ".github/rulesets/main.json").read_bytes())
        beta.validate_ruleset(rule)
        for field, value in (("enforcement", "disabled"), ("bypass_actors", [{}]), ("rules", [])):
            with self.assertRaises(ValueError):
                beta.validate_ruleset({**rule, field: value})
        changed = copy.deepcopy(rule)
        changed["rules"][-1]["parameters"]["strict_required_status_checks_policy"] = False
        with self.assertRaises(ValueError):
            beta.validate_ruleset(changed)
        with self.assertRaises(ValueError):
            beta.check_dependency_policy({"transitive_ci_review": "open", "advisory_status": "accepted"})

    def test_dev_candidate_cannot_reach_network_or_draft(self):
        with patch.object(beta.release, "source", return_value=("0.1.0.dev26", "a"*40, "b"*40, 0)), \
             patch.object(beta, "command") as command:
            with self.assertRaises(ValueError):
                beta.prepare(type("Args", (), {"tag": beta.BETA_TAG})())
            command.assert_not_called()
