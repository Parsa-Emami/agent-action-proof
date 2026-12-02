import io
import base64
import csv
import hashlib
import json
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import aap_build
from aap import release_governance as g

ROOT=Path(__file__).resolve().parents[1]


class SupplyChainTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.wheel=aap_build.build_wheel(self.root)
        self.sdist=aap_build.build_sdist(self.root)
        self.raw={name:(self.root/name).read_bytes() for name in (self.wheel,self.sdist)}
        self.release=runpy.run_path(str(ROOT/"scripts/release.py"))
        self.source=self.release["source"]()
        self.version=self.source[0]

    def test_real_packages_and_repeatable_boms(self):
        first=g.documents(*self.source,self.raw[self.wheel],self.raw[self.sdist])
        second=g.documents(*self.source,self.raw[self.wheel],self.raw[self.sdist])
        self.assertEqual(first,second)
        cdx=json.loads(first["sbom.cdx.json"])
        spdx=json.loads(first["sbom.spdx.json"])
        import uuid
        serial=uuid.UUID(cdx["serialNumber"])
        self.assertEqual(serial.version,5)
        self.assertEqual(serial.urn,cdx["serialNumber"])
        self.assertEqual(serial,uuid.uuid5(uuid.NAMESPACE_URL,"https://github.com/Parsa-Emami/agent-action-proof/sbom/"+self.source[1]+"/"+self.version))
        self.assertEqual(cdx["metadata"]["component"]["purl"],"pkg:pypi/agent-action-proof@"+self.version)
        self.assertEqual(cdx["dependencies"],[{"ref":cdx["metadata"]["component"]["bom-ref"],"dependsOn":[]}])
        self.assertEqual(spdx["documentDescribes"],["SPDXRef-Package"])
        self.assertEqual(spdx["packages"][0]["licenseDeclared"],"Apache-2.0")
        self.assertFalse(json.loads(first["build-materials.json"])["external_runtime_inventory_complete"])
        self.assertEqual(set(json.loads(first["build-materials.json"])["source_files"]),g.PACKAGE_FILES)

    def test_manifest_tampering_and_unexpected_files(self):
        self.release["generate"](self.root,*self.source)
        self.assertTrue(g.verify_directory(self.root,*self.source)["content_verified"])
        self.assertFalse(g.verify_directory(self.root,*self.source)["independent_provenance_verified"])
        for name in (self.wheel,"sbom.cdx.json","integrity.json","SHA256SUMS"):
            path=self.root/name
            raw=path.read_bytes()
            path.write_bytes(raw+b" ")
            try:
                with self.assertRaises((ValueError,zipfile.BadZipFile,tarfile.TarError)):
                    g.verify_directory(self.root,*self.source)
            finally:
                path.write_bytes(raw)
        with self.assertRaises(ValueError):
            g.verify_directory(self.root,self.version,"3"*40,*self.source[2:])
        (self.root/"extra").write_text("unexpected")
        with self.assertRaises(ValueError):
            g.verify_directory(self.root,*self.source)

    def test_archive_path_and_link_rejection(self):
        for name in ("../outside","/absolute","a/../b","a\\b"):
            self.assertFalse(g._safe_name(name))
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode="w:gz") as archive:
            entry=tarfile.TarInfo("allowed")
            entry.type=tarfile.SYMTYPE
            entry.linkname="../outside"
            archive.addfile(entry)
        with self.assertRaises(ValueError):
            g._archive(stream.getvalue(),False)
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,"w") as archive:
            entry=zipfile.ZipInfo("../outside")
            entry.external_attr=0o100644<<16
            archive.writestr(entry,b"x")
        with self.assertRaises(ValueError):
            g._archive(stream.getvalue(),True)

    def test_wheel_record_corruption_and_dependency_injection(self):
        with zipfile.ZipFile(io.BytesIO(self.raw[self.wheel])) as archive:
            members=[(item,archive.read(item)) for item in archive.infolist()]
        for suffix,addition in (("aap/cli.py",b"\n"),("/METADATA",b"Requires-Dist: bad-package\n")):
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,"w") as archive:
                for item,raw in members:
                    if item.filename.endswith(suffix):
                        raw+=addition
                    archive.writestr(item,raw)
            with self.assertRaises(ValueError):
                g.verify_packages(stream.getvalue(),self.raw[self.sdist],self.version)

    def test_notice_and_exact_metadata_with_recomputed_record(self):
        with zipfile.ZipFile(io.BytesIO(self.raw[self.wheel])) as archive:
            original = {name: archive.read(name) for name in archive.namelist()}
        dist = "agent_action_proof-" + self.version + ".dist-info/"
        self.assertEqual(original[dist + "licenses/NOTICE"], (ROOT / "NOTICE").read_bytes())
        with tarfile.open(fileobj=io.BytesIO(self.raw[self.sdist]), mode="r:gz") as archive:
            prefix = "agent_action_proof-" + self.version + "/"
            self.assertEqual(archive.extractfile(prefix + "NOTICE").read(), (ROOT / "NOTICE").read_bytes())
        for suffix, replacement in (("WHEEL", b"Wheel-Version: 1.0\nTag: py2-none-any\n"),
                                    ("licenses/NOTICE", b"altered"),
                                    ("METADATA", original[dist + "METADATA"].replace(b">=3.11", b">=3.0"))):
            files = dict(original)
            files[dist + suffix] = replacement
            record = io.StringIO()
            writer = csv.writer(record, lineterminator="\n")
            for name, raw in sorted(files.items()):
                if name != dist + "RECORD":
                    writer.writerow((name, "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="), len(raw)))
            writer.writerow((dist + "RECORD", "", ""))
            files[dist + "RECORD"] = record.getvalue().encode()
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w") as archive:
                for name, raw in files.items():
                    info = zipfile.ZipInfo(name)
                    info.external_attr = 0o100644 << 16
                    archive.writestr(info, raw)
            with self.assertRaises(ValueError):
                g.verify_packages(stream.getvalue(), self.raw[self.sdist], self.version)

    def test_attestation_cli_version_gate(self):
        check=runpy.run_path(str(ROOT/"scripts/check_gh_version.py"))["accepted"]
        for version in ("2.97.0","2.101.0","2.102.0-rc1","x"):
            self.assertFalse(check("gh version "+version+"\n"))
        self.assertTrue(check("gh version 2.102.0 (2026-10-01)\n"))
        self.assertTrue(check("gh version 2.103.1\n"))

    def test_stable_release_rejects_dev_and_malformed_tags(self):
        for tag in ("v0.1.0", "v0.1.0.dev26", "v0.1.0b1", "v1.0.0rc1", "v01.1.0"):
            run=subprocess.run([sys.executable,"-m","scripts.release","generate","--directory",str(self.root),
                                "--stable-tag",tag],cwd=ROOT,capture_output=True,timeout=15)
            self.assertNotEqual(run.returncode,0)
        self.assertEqual({p.name for p in self.root.iterdir()},{self.wheel,self.sdist})

    def test_policy_exact_reviewed_action_inventory(self):
        import re
        policy=json.loads((ROOT/"spec/aap23/dependency-policy.json").read_text())
        actions=set()
        for path in (ROOT/".github/workflows").glob("*.yml"):
            actions.update(re.findall(r"(?m)^\s*(?:-\s*)?uses:\s*([^\s]+)\s*$",path.read_text()))
        self.assertEqual(actions,set(policy["allowed_actions"]))
        self.assertEqual(policy["runtime_dependencies"],[])
        self.assertEqual(policy["build_dependencies"],[])


    def test_advisory_projection_fail_closed(self):
        project=runpy.run_path(str(ROOT/"scripts/advisory_monitor.py"))["project"]
        record={"ghsa_id":"GHSA-aaaa-bbbb-cccc","severity":"high","withdrawn_at":None,"summary":"untrusted text"}
        self.assertEqual(project([record]),[{"id":record["ghsa_id"],"severity":"high"}])
        self.assertEqual(project([{**record,"withdrawn_at":"2026-01-01"}]),[])
        with self.assertRaises(ValueError):
            project([record]*100)
        with self.assertRaises(ValueError):
            project([{**record,"ghsa_id":"bad"}])
