import copy
import unittest
from pathlib import Path
from aap import release_governance as g
from scripts import rc_compatibility29 as compat, rc_acceptance29 as gate

ROOT = Path(__file__).resolve().parents[1]


class RCTests(unittest.TestCase):
    def test_frozen_contract(self):
        compat.check_contracts()
        raw = (ROOT / "aap/sdk.py").read_bytes()
        self.assertNotEqual(compat.sdk_contract(raw), compat.sdk_contract(raw.replace(b'API_VERSION = "1"', b'API_VERSION = "2"')))

    def test_rc_names(self):
        self.assertEqual(g.names("1.0.0rc1")[0], "agent_action_proof-1.0.0rc1-py3-none-any.whl")
        for version in ("1.0.0rc0", "1.0.0rc01", "1.0.0-rc1"):
            with self.assertRaises(ValueError):
                g.names(version)

    def test_feedback_rejects_missing_duplicate_and_unresolved(self):
        commit = "a" * 40
        record = {"schema_version": "aap-rc-feedback/1", "source_commit": commit, "beta_tag": "v0.1.0b1",
                  "sessions": [{"code": "P00" + str(i), "consent": True, "outcome": "passed"} for i in range(1, 4)],
                  "defects": [{"id": "D001", "severity": "high", "disposition": "fixed_retested"}]}
        gate.validate_feedback(record, commit)
        for action in ("missing", "duplicate", "open", "stale"):
            row = copy.deepcopy(record)
            if action == "missing":
                row["sessions"].pop()
            elif action == "duplicate":
                row["sessions"][1] = row["sessions"][0]
            elif action == "open":
                row["defects"][0]["disposition"] = "reviewed_residual_accepted"
            else:
                row["source_commit"] = "b" * 40
            with self.assertRaises(ValueError):
                gate.validate_feedback(row, commit)
