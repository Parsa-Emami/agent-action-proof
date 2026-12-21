import hashlib
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import aap_build
from aap import __version__
from aap import release_governance as g
from scripts import stable_release30 as stable

ROOT = Path(__file__).resolve().parents[1]


class StableReleaseTests(unittest.TestCase):
    def test_stable_build_reproducibility(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, first, second = (root / x for x in ("source", "first", "second"))
            for directory in (source, first, second):
                directory.mkdir()
            for name in sorted(g.PACKAGE_FILES | {"README.md", "LICENSE", "NOTICE", "pyproject.toml", "aap_build.py"}):
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, path)
                if name in ("pyproject.toml", "aap/__init__.py"):
                    path.write_text(path.read_text().replace(__version__, stable.VERSION))
            with patch.object(aap_build, "ROOT", source):
                wheel, sdist = aap_build.build_wheel(first), aap_build.build_sdist(first)
                aap_build.build_wheel(second)
                aap_build.build_sdist(second)
            for name in (wheel, sdist):
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
            result = g.verify_packages((first / wheel).read_bytes(), (first / sdist).read_bytes(), stable.VERSION)
            self.assertEqual(set(result["source_files"]), g.PACKAGE_FILES)

    def test_published_prerelease_required(self):
        tag = stable.PRERELEASES[0]
        names = stable.expected_assets(tag[1:])
        value = {"tag_name": tag, "draft": False, "prerelease": True,
                 "published_at": "2026-12-02T00:00:00Z",
                 "assets": [{"name": name, "state": "uploaded", "size": 10} for name in names]}
        stable.validate_published(value, tag, names)
        for key, replacement in (("draft", True), ("prerelease", False), ("published_at", None),
                                 ("assets", []), ("tag_name", "v1.0.0")):
            with self.assertRaises(ValueError):
                stable.validate_published({**value, key: replacement}, tag, names)

    def test_stable_authority_binds_all_evidence(self):
        root = b"r" * 32
        pin = hashlib.sha256(root).hexdigest()
        commit = "a" * 40
        previous, evidence, assets = {"beta": "p"}, {"qa": "e"}, {"wheel": "h"}
        review = "b" * 64
        value = {"schema_version": "aap-stable-acceptance/1", "source_commit": commit,
                 "version": stable.VERSION, "prereleases": previous, "evidence_sha256": evidence,
                 "artifact_sha256": assets, "review_sha256": review,
                 "checks": {key: True for key in stable.CHECKS}, "expires_at": "2026-12-03T00:00:00Z"}
        now = datetime(2026, 12, 2, tzinfo=timezone.utc)
        with patch.object(stable.trust, "signed", return_value=value):
            stable.validate_approval(b"raw", b"sig", root, pin, now, commit, previous, evidence, assets, review)
            for bad in ("source_commit", "artifact_sha256", "prereleases", "checks", "expires_at"):
                changed = {**value, bad: "2026-12-01T00:00:00Z" if bad == "expires_at" else None}
                with patch.object(stable.trust, "signed", return_value=changed):
                    with self.assertRaises(ValueError):
                        stable.validate_approval(b"raw", b"sig", root, pin, now, commit, previous, evidence, assets, review)

    def test_development_version_cannot_start_release_preflight(self):
        with patch.object(stable.beta.release, "source", return_value=("0.1.0.dev26", "a"*40, "b"*40, 0)), \
             patch.object(stable.beta, "command") as cmd:
            with self.assertRaises(ValueError):
                stable.prepare(object())
            cmd.assert_not_called()
