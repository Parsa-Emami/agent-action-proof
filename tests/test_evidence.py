import copy
import json
import sqlite3
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import test_gateway as fixtures
from aap.evidence import inspect_journal
from aap.persistence import export_journal, reconcile_journal

ROOT = Path(__file__).resolve().parents[1]


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.GatewayTests.setUpClass()
        cls.addClassCleanup(fixtures.GatewayTests.doClassCleanups)

    def setUp(self):
        self.f = fixtures.GatewayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.f.init()
        self.store = self.f.f.store

    def invoke(self):
        g = self.f.gateway()
        return g, g.handle(fixtures.call())

    def test_success_correlated_atomic_journal(self):
        g, result = self.invoke()
        self.assertFalse(result["result"]["isError"])
        report = export_journal(self.store)
        self.assertEqual(report["assessment"]["status"], "locally_consistent")
        self.assertFalse(report["assessment"]["independently_verified"])
        events = report["events"]
        self.assertEqual([e["kind"] for e in events], ["adapter_ingress", "identity_verified",
                         "policy_evaluated", "approval_verified", "approval_consumed",
                         "dispatch_claimed", "dispatch_receipt"])
        self.assertEqual(len({e["attempt"] for e in events}), 1)
        self.assertEqual(len({e["correlation"] for e in events}), 1)
        self.assertNotIn("actor-1", json.dumps(report))
        self.assertNotIn("human-1", json.dumps(report))
        self.assertEqual(report["assessment"]["checkpoint"]["sequence"], 7)

    def test_append_only_triggers(self):
        self.invoke()
        with sqlite3.connect(self.store) as db:
            for sql in ("DELETE FROM journal", "UPDATE journal SET body='{}'",
                        "DELETE FROM journal_claims"):
                with self.assertRaises(sqlite3.DatabaseError):
                    db.execute(sql)

    def test_missing_duplicate_modified_event_detection(self):
        self.invoke()
        events = export_journal(self.store)["events"]
        claims = {events[0]["attempt"]: (events[0]["correlation"], "succeeded", "synthetic_read")}
        mutations = [events[:-1], events[:2]+events[3:], events[:2]+[events[1]]+events[2:]]
        modified = copy.deepcopy(events)
        modified[1]["detail"] = "rejected"
        mutations.append(modified)
        for rows in mutations:
            self.assertEqual(inspect_journal(rows, claims)["status"], "invalid")

    def test_empty_and_pending_incomplete(self):
        self.assertEqual(export_journal(self.store)["assessment"]["status"], "incomplete")
        g = self.f.gateway()
        with patch("aap.gateway.finish_dispatch", return_value=False):
            self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        report = export_journal(self.store)
        self.assertEqual(report["assessment"]["status"], "incomplete")
        self.assertIn("pending_outcome", report["assessment"]["issues"])
        second, response = self.invoke()
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(second.adapter.read_count, 0)

    def test_unknown_receipt_is_incomplete(self):
        g = self.f.gateway()
        with patch.object(g.adapter, "invoke", side_effect=RuntimeError("private-marker")):
            g.handle(fixtures.call())
        report = export_journal(self.store)
        self.assertIn("unknown_outcome", report["assessment"]["issues"])
        self.assertNotIn("private-marker", json.dumps(report))

    def test_append_failure_rolls_back_claim(self):
        g = self.f.gateway()
        with patch("aap.persistence._append", side_effect=ValueError("synthetic fault")):
            self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        self.f.no_effect(g)
        self.assertEqual(export_journal(self.store)["events"], [])

    def test_concurrent_attempts_one_claim(self):
        gateways = [self.f.gateway() for _ in range(2)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda g: g.handle(fixtures.call()), gateways))
        self.assertEqual(sum(not r["result"]["isError"] for r in results), 1)
        report = export_journal(self.store)
        self.assertEqual(report["assessment"]["status"], "locally_consistent")
        self.assertEqual(sum(e["kind"] == "dispatch_claimed" for e in report["events"]), 1)
        self.assertEqual(sum(e["kind"] == "attempt_replayed" for e in report["events"]), 1)

    def test_denied_signed_attempt_observed_without_claim(self):
        f = self.f.f
        forged = f.sign(f.approval_payload, "actor", "approval")
        g = self.f.gateway(grant=forged)
        self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        self.f.no_effect(g)
        self.assertEqual([e["kind"] for e in export_journal(self.store)["events"]],
                         ["adapter_ingress", "attempt_denied"])

    def test_legacy_consumption_is_not_fabricated(self):
        self.assertEqual(self.f.f.use().reason.value, "approval_consumed_no_dispatch")
        report = export_journal(self.store)
        self.assertEqual(report["legacy_unobserved_count"], 1)
        self.assertIn("legacy_history_unobserved", report["assessment"]["issues"])
        self.assertEqual(report["events"], [])

    def test_cli_export_read_only_and_no_clean_verdict(self):
        self.invoke()
        command = [sys.executable, "-m", "aap", "export-journal", "--store", str(self.store)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(json.loads(result.stdout), export_journal(self.store))


    def test_replace_cannot_overwrite_existing_event(self):
        self.invoke()
        with sqlite3.connect(self.store) as db:
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("INSERT OR REPLACE INTO journal VALUES (1,'{}','different')")
            with self.assertRaises(sqlite3.DatabaseError):
                db.execute("INSERT OR REPLACE INTO journal_claims VALUES ('request-1','other')")
        self.assertEqual(export_journal(self.store)["assessment"]["status"], "locally_consistent")

    def test_corrupted_chain_blocks_dispatch(self):
        g = self.f.gateway()
        with patch("aap.gateway.finish_dispatch", return_value=False):
            g.handle(fixtures.call())
        with sqlite3.connect(self.store) as db:
            db.execute("DROP TRIGGER journal_no_update")
            db.execute("UPDATE journal SET body=json_set(body,'$.detail','rejected') WHERE sequence=2")
        report = export_journal(self.store)
        self.assertEqual(report["assessment"]["status"], "invalid")
        second, result = self.invoke()
        self.assertTrue(result["result"]["isError"])
        self.assertEqual(second.adapter.read_count, 0)

    def test_quiescent_reconciliation_terminal_unknown(self):
        g = self.f.gateway()
        with patch("aap.gateway.finish_dispatch", return_value=False):
            g.handle(fixtures.call())
        with self.assertRaises(ValueError):
            reconcile_journal(self.store)
        self.assertEqual(reconcile_journal(self.store, confirmed_quiescent=True), 1)
        self.assertEqual(reconcile_journal(self.store, confirmed_quiescent=True), 0)
        report = export_journal(self.store)
        self.assertEqual(report["assessment"]["status"], "incomplete")
        self.assertIn("unknown_outcome", report["assessment"]["issues"])
        self.assertNotIn("pending_outcome", report["assessment"]["issues"])
        second, result = self.invoke()
        self.assertTrue(result["result"]["isError"])
        self.assertEqual(second.adapter.read_count, 0)

    def test_capacity_reserves_receipt_slot(self):
        g = self.f.gateway()
        with patch("aap.persistence.MAX_EVENTS", 6):
            self.assertTrue(g.handle(fixtures.call())["result"]["isError"])
        self.f.no_effect(g)
        self.assertEqual(export_journal(self.store)["events"], [])
