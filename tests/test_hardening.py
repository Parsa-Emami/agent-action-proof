import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from aap import sdk, telemetry
from aap.contracts import FoundationError, read_regular_file
from aap.domain import ApprovalReason
from aap.gateway import Gateway
from aap.persistence import _connect, export_journal
from aap.cli import _load_pin
import test_gateway as fixtures

ROOT=Path(__file__).resolve().parents[1]


class BoundaryTests(unittest.TestCase):
    def test_private_reader_permissions_links_and_directory(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name)
            path=root/"config.json"
            path.write_text("{}")
            path.chmod(0o644)
            with self.assertRaises(FoundationError):
                read_regular_file(path,private=True)
            path.chmod(0o600)
            self.assertEqual(read_regular_file(path,private=True),b"{}")
            link=root/"link"
            link.symlink_to(path)
            with self.assertRaises(FoundationError):
                read_regular_file(link,private=True)
            hard=root/"hard"
            os.link(path,hard)
            with self.assertRaises(FoundationError):
                read_regular_file(path,private=True)
            hard.unlink()
            root.chmod(0o755)
            try:
                with self.assertRaises(FoundationError):
                    read_regular_file(path,private=True)
            finally:
                root.chmod(0o700)

    def test_store_missing_not_recreated(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/"missing.db"
            with self.assertRaises(sqlite3.Error):
                _connect(path)
            self.assertFalse(path.exists())

    def test_worker_kernel_limits_and_no_new_privileges(self):
        code=("from aap.cli import _restrict_worker; import resource,json;"
              "_restrict_worker();"
              "print(json.dumps({'status':open('/proc/self/status').read(),"
              "'core':resource.getrlimit(resource.RLIMIT_CORE),"
              "'memory':resource.getrlimit(resource.RLIMIT_AS),"
              "'cpu':resource.getrlimit(resource.RLIMIT_CPU),"
              "'files':resource.getrlimit(resource.RLIMIT_NOFILE)}))")
        run=subprocess.run([sys.executable,"-c",code],cwd=ROOT,capture_output=True,text=True,timeout=10)
        self.assertEqual(run.returncode,0,run.stderr)
        data=json.loads(run.stdout)
        self.assertRegex(data["status"],r"NoNewPrivs:\s+1")
        self.assertEqual(data["core"],[0,0])
        self.assertLessEqual(data["memory"][1],512*1024*1024)
        self.assertLessEqual(data["cpu"][1],40)
        self.assertLessEqual(data["files"][1],64)
        denied=subprocess.run([sys.executable,"-m","aap","--internal-verification-worker","run-agent"],
                              cwd=ROOT,capture_output=True,timeout=10)
        self.assertEqual(denied.returncode,2)

    def test_telemetry_rejects_injected_identifiers(self):
        collector=telemetry.Collector()
        start=collector._clock()
        collector._record("api","completed",start,"private-marker","a"*16,None)
        collector._record("api","completed",start,"b"*32,"0"*16,None)
        collector._record("api","completed",start,"b"*32,"a"*16,"private-marker")
        self.assertEqual(collector.snapshot()["metrics"],[])
        self.assertNotIn("private-marker",collector.logs())

    def test_sdk_nested_authorization_rejected(self):
        with self.assertRaises(ValueError):
            sdk.Result("policy",sdk.ExitCode.INCOMPLETE_OR_ADVISORY,"advisory",
                       '{"nested":[{"dispatch_authorized":true}]}')

    def test_anchor_file_contract(self):
        with tempfile.TemporaryDirectory() as name:
            path=Path(name)/"anchor.json"
            anchor={"schema_version":"aap-external-anchor/1","journal_id":"synthetic","index":1,
                    "sequence":7,"head":"sha256:"+"1"*64,"checkpoint_digest":"sha256:"+"2"*64}
            path.write_text(json.dumps(anchor))
            path.chmod(0o600)
            self.assertEqual(_load_pin(path),(7,anchor["head"]))
            anchor["sequence"]=True
            path.write_text(json.dumps(anchor))
            with self.assertRaises(ValueError):
                _load_pin(path)


class ClaimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.GatewayTests.setUpClass()
        cls.addClassCleanup(fixtures.GatewayTests.doClassCleanups)

    def setUp(self):
        self.f=fixtures.GatewayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_typed_proof_divergence_rejected(self):
        f=self.f.f
        inputs=f.inputs()
        self.assertEqual(inputs.assess("request-1",f.now).reason,ApprovalReason.VERIFIED)
        bad=replace(inputs,grant=replace(inputs.grant,approval_id="other"))
        self.assertEqual(bad.assess("request-1",f.now).reason,ApprovalReason.SIGNATURE)
        bad=replace(inputs,chain=(replace(inputs.chain[0],proof_id="other"),))
        self.assertEqual(bad.assess("request-1",f.now).reason,ApprovalReason.IDENTITY)

    def test_independent_prefix_rejects_restored_store_before_effect(self):
        f=self.f.f
        f.init()
        backup=f.directory/"backup.db"
        with closing(sqlite3.connect(f.store)) as src, closing(sqlite3.connect(backup)) as dst:
            src.backup(dst)
        g=self.f.gateway()
        self.assertFalse(g.handle(fixtures.call())["result"]["isError"])
        report=export_journal(f.store)
        pin=(len(report["events"]),report["events"][-1]["event_digest"])
        g=self.f.gateway()
        g.journal_pin=pin
        self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        self.assertEqual(g.adapter.read_count,0)
        with closing(sqlite3.connect(backup)) as src, closing(sqlite3.connect(f.store)) as dst:
            src.backup(dst)
        g=self.f.gateway()
        g.journal_pin=pin
        answer=g.handle(fixtures.call())["result"]
        self.assertTrue(answer["isError"])
        self.assertEqual(answer["content"][0]["text"],ApprovalReason.SNAPSHOT.value)
        self.f.no_effect(g)
        with closing(_connect(f.store)) as db:
            self.assertEqual(db.execute("PRAGMA trusted_schema").fetchone(),(0,))
            self.assertEqual(db.execute("PRAGMA synchronous").fetchone(),(2,))

    def test_wrong_prefix_denies_and_preserves_existing_ledger(self):
        f=self.f.f
        f.init()
        g=self.f.gateway()
        self.assertFalse(g.handle(fixtures.call())["result"]["isError"])
        original=export_journal(f.store)
        g=self.f.gateway()
        g.journal_pin=(len(original["events"]),"sha256:"+"f"*64)
        self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        self.assertEqual(g.adapter.read_count,0)
        self.assertEqual(export_journal(f.store),original)
