import copy
import itertools
import json
import os
import random
import subprocess
import sys
import unittest
from pathlib import Path

from aap.contracts import ErrorCode, FoundationError, contract_schema, validate_contract
from aap.domain import PolicyContext, PolicyReason
from aap.policy import evaluate
from aap.reporting import render_policy

ROOT = Path(__file__).resolve().parents[1]
DIGEST = "sha256:" + "1" * 64


def sample():
    return json.loads((ROOT / "spec/aap03/examples/evidence-incomplete.json").read_text(encoding="utf-8"))


def raw(data):
    return json.dumps(data).encode()


def assessment(data, revision="r1", digest=DIGEST):
    return evaluate(PolicyContext.from_bytes(raw(data), revision, digest))


class ContractTests(unittest.TestCase):
    def test_embedded_contracts_exactly_match_spec(self):
        for name in ("evidence", "report"):
            self.assertEqual(contract_schema(name), json.loads(
                (ROOT / f"spec/aap03/{name}.schema.json").read_text(encoding="utf-8")))

    def test_valid_evidence_and_report(self):
        self.assertEqual(validate_contract(raw(sample()), "evidence"), sample())
        report = json.loads((ROOT / "spec/aap03/examples/report-incomplete.json").read_text())
        self.assertEqual(validate_contract(raw(report), "report"), report)

    def test_schema_mutations_rejected(self):
        for mutation in (
            lambda d: d.pop("scope"),
            lambda d: d.update(unknown=True),
            lambda d: d["requests"][0].update(actor_verified=True),
            lambda d: d["policy"]["rules"][0].update(actor_ids="actor-1"),
            lambda d: d["policy"]["rules"][0].update(approval_required=1),
            lambda d: d["policy"]["rules"][0].update(effect="maybe"),
            lambda d: d["scope"].update(first_sequence=True),
            lambda d: d["scope"].update(expected_request_ids=["request-1", "request-1"]),
            lambda d: d.update(reference_time="2026-02-30T10:00:00Z"),
            lambda d: d["requests"][0].update(request_digest="sha256:wrong"),
            lambda d: d.update(requests={}),
            lambda d: d["events"][0].update(sequence=10001),
        ):
            data = sample()
            mutation(data)
            with self.assertRaises(FoundationError) as caught:
                assessment(data)
            self.assertEqual(caught.exception.code, ErrorCode.SCHEMA_VIOLATION)

    def test_semantic_duplicates_and_scope(self):
        for mutation in (
            lambda d: d["policy"]["rules"].append(copy.deepcopy(d["policy"]["rules"][0])),
            lambda d: d["requests"].append(copy.deepcopy(d["requests"][0])),
            lambda d: d["events"].append(copy.deepcopy(d["events"][0])),
            lambda d: d["policy"]["rules"][0]["actor_ids"].append("actor-1"),
            lambda d: d["requests"][0].update(request_id="outside-scope"),
            lambda d: d["events"][0].update(sequence=2),
        ):
            data = sample()
            mutation(data)
            with self.assertRaises(FoundationError) as caught:
                assessment(data)
            self.assertEqual(caught.exception.code, ErrorCode.SEMANTIC_VIOLATION)

    def test_conditional_report_rules(self):
        report = json.loads((ROOT / "spec/aap03/examples/report-incomplete.json").read_text())
        for patch in ({"exit_code": 0}, {"coverage": "complete"}, {"limitations": []},
                      {"status": "ok"}, {"status": "findings", "exit_code": 1}):
            with self.assertRaises(FoundationError):
                validate_contract(raw({**report, **patch}), "report")


class PolicyTests(unittest.TestCase):
    def test_golden_vectors(self):
        vectors = json.loads((ROOT / "spec/aap06/golden.json").read_text())
        for vector in vectors:
            with self.subTest(vector=vector["id"]):
                data = sample()
                data["requests"][0].update(vector["request_patch"])
                decision = assessment(data).decisions[0]
                self.assertEqual(decision.reason.value, vector["reason"])
                self.assertEqual(decision.approval_required, vector["approval_required"])
                self.assertEqual(decision.conflict, vector["conflict"])
                self.assertFalse(decision.dispatch_authorized)

    def test_default_deny_and_expected_revision_digest(self):
        data = sample()
        self.assertEqual(assessment(data, revision="old").decisions[0].reason, PolicyReason.REVISION_MISMATCH)
        self.assertEqual(assessment(data, digest="sha256:" + "9"*64).decisions[0].reason, PolicyReason.DIGEST_MISMATCH)
        data["policy"]["rules"] = []
        self.assertEqual(assessment(data).decisions[0].reason, PolicyReason.NO_MATCH)

    def test_deny_precedence_all_rule_orders(self):
        data = sample()
        original = data["policy"]["rules"][0]
        rules = [original, {**original, "rule_id": "second", "approval_required": True},
                 {**original, "rule_id": "third", "effect": "deny"}]
        for order in itertools.permutations(rules):
            data["policy"]["rules"] = list(order)
            decision = assessment(data).decisions[0]
            self.assertEqual(decision.reason, PolicyReason.EXPLICIT_DENY)
            self.assertTrue(decision.conflict)
            self.assertFalse(decision.dispatch_authorized)

    def test_approval_conservative_merge_and_no_dispatch(self):
        data = sample()
        rule = data["policy"]["rules"][0]
        data["policy"]["rules"].append({**rule, "rule_id": "second", "approval_required": True})
        decision = assessment(data).decisions[0]
        self.assertEqual(decision.reason, PolicyReason.APPROVAL_REQUIRED)
        self.assertTrue(decision.approval_required)
        self.assertTrue(decision.conflict)
        self.assertFalse(decision.dispatch_authorized)

    def test_seeded_exact_match_properties(self):
        rng = random.Random(601)
        fields = ("actor_id", "tool_id", "tool_version", "operation", "target_id")
        for _ in range(200):
            data = sample()
            field = rng.choice(fields)
            data["requests"][0][field] += "-" + str(rng.randrange(1, 100000))
            decision = assessment(data).decisions[0]
            self.assertEqual(decision.reason, PolicyReason.NO_MATCH)
            self.assertFalse(decision.dispatch_authorized)

    def test_missing_requests_no_clean_verdict(self):
        data = sample()
        data["requests"] = []
        result = assessment(data)
        self.assertEqual(result.missing_requests, 1)
        output = json.loads(render_policy(result))
        self.assertEqual(output["exit_code"], 3)
        self.assertFalse(output["dispatch_authorized"])
        self.assertEqual(output["decisions"], [])

    def test_repeatable_redacted_output(self):
        data = sample()
        first = render_policy(assessment(data))
        second = render_policy(assessment(json.loads(json.dumps(data, sort_keys=True))))
        self.assertEqual(first, second)
        for secret in ("synthetic-record", "actor-1", DIGEST):
            self.assertNotIn(secret, first)

    @unittest.skipUnless(hasattr(os, "O_PATH") and os.path.isdir("/proc/self/fd"), "Linux reader")
    def test_cli_assessment(self):
        result = subprocess.run([sys.executable, "-m", "aap", "evaluate-policy",
                                 "--input", "spec/aap03/examples/evidence-incomplete.json",
                                 "--expected-revision", "r1", "--expected-digest", DIGEST],
                                cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertFalse(json.loads(result.stdout)["dispatch_authorized"])

    def test_all_16_legacy_scenarios_replayed(self):
        result = subprocess.run([sys.executable, "scripts/compare_policy.py"], cwd=ROOT,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(result.stdout)["cases"]
        expected = {
            "C01": ["claimed_policy_match"], "C02": ["no_matching_allow"],
            "C03": ["no_matching_allow"], "C04": ["approval_required"],
            "C05": ["approval_required"], "C06": ["approval_required"],
            "C07": ["approval_required"], "C08": ["approval_required", "approval_required"],
            "C09": ["claimed_policy_match"], "C10": ["missing_requests"],
            "C11": ["invalid_input"], "C12": ["invalid_input"],
            "C13": ["no_matching_allow"], "C14": ["approval_required"],
            "C15": ["policy_revision_mismatch"], "C16": ["invalid_input"],
        }
        self.assertEqual({row["id"]: row["observed"] for row in rows}, expected)
        self.assertTrue(all(row["dispatch_authorized"] is False for row in rows))
        print("AAP-06 replay:", json.dumps(rows, sort_keys=True))
