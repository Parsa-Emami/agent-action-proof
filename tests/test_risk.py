import copy
import json
import random
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import test_replay as fixtures
from aap.canonical import digest
from aap.verification import risk_bundle, _risk_summary, _risk_catalog, _risk_severity

ROOT = Path(__file__).resolve().parents[1]


class RiskModelTests(unittest.TestCase):
    def test_golden_vectors(self):
        data = json.loads((ROOT / "spec/aap14/golden-vectors.json").read_text())
        for row in data["vectors"]:
            result = _risk_summary(row["signals"])
            self.assertEqual((result["score"], result["severity"]), (row["score"], row["severity"]), row["id"])

    def test_boundaries(self):
        for value, label in [(None,"unassessed"),(0,"minimal"),(19,"minimal"),(20,"low"),
                             (39,"low"),(40,"moderate"),(69,"moderate"),(70,"high"),
                             (89,"high"),(90,"critical"),(100,"critical")]:
            self.assertEqual(_risk_severity(value), label)

    def test_monotonic_permutation_and_duplicate_invariance(self):
        rng = random.Random(1401)
        codes = list(_risk_catalog())
        for _ in range(250):
            left = rng.sample(codes, rng.randrange(1,len(codes)))
            right = left + rng.sample(codes, rng.randrange(1,len(codes)))
            first, second = _risk_summary(left), _risk_summary(right)
            self.assertLessEqual(first["score"], second["score"])
            self.assertLessEqual(second["score"], 100)
            rng.shuffle(right)
            self.assertEqual(second, _risk_summary(right + right))
        print("AAP-14 model: 250 monotonicity, permutation and duplicate-invariance trials")

    def test_all_explanations_bounded_and_unknown_fixed(self):
        result = _risk_summary(["private-marker"])
        self.assertNotIn("private-marker", json.dumps(result))
        self.assertEqual(result["factors"][0]["code"],"unknown_replay_signal")
        self.assertTrue(all(0 <= value[1] <= 100 and len(value[2]) < 200 for value in _risk_catalog().values()))


class RiskIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.ReplayTests.setUpClass()
        cls.addClassCleanup(fixtures.ReplayTests.doClassCleanups)

    def setUp(self):
        self.f = fixtures.ReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def assess(self, *args):
        report = risk_bundle(*self.f.build(*args))
        self.assertFalse(report["dispatch_authorized"])
        self.assertFalse(report["independent_effects_verified"])
        self.assertFalse(report["score_is_probability"])
        return report

    def test_real_signed_read_is_bounded_historical(self):
        result = self.assess()
        self.assertEqual((result["score"],result["severity"],result["confidence"]),(10,"minimal","bounded_historical"))
        self.assertEqual(result["exit_code"],3)
        self.assertNotIn("human-1",json.dumps(result))
        self.assertEqual(result["dimensions"]["target"],5)

    def test_signed_write_has_higher_inherent_risk(self):
        f = self.f.f
        rule = f.bundle["policy"]["rules"][0]
        rule.update(tool_id="write-record",operation="write")
        policy = f.bundle["policy"]
        policy["digest"] = digest("policy",{k:v for k,v in policy.items() if k!="digest"})
        request = f.bundle["requests"][0]
        request.update(tool_id="write-record",operation="write",policy_digest=policy["digest"])
        request["request_digest"] = digest("request",{k:v for k,v in request.items() if k!="request_digest"})
        scope = {"tool_id":"write-record","tool_version":"1","operation":"write","target_id":"synthetic-record"}
        for config in (f.identity,f.human):
            config["policy_digest"] = policy["digest"]
            config["keys"][0]["scopes"] = [scope]
        for payload in (f.identity_payload,f.approval_payload):
            payload.update(request_digest=request["request_digest"],policy_digest=policy["digest"])
        f.identity_payload["scopes"] = [scope]
        result = self.assess([self.f.material()],["synthetic_write"])
        self.assertEqual((result["score"],result["severity"]),(40,"moderate"),result)

    def test_verified_delegation_depth(self):
        f = self.f.f
        f.identity["keys"][0]["root_subjects"].append("parent")
        root = {**f.identity_payload,"subject":"parent","proof_id":"parent-proof","may_delegate":True}
        leaf = {**f.identity_payload,"parent_digest":digest("identity",root)}
        material = self.f.material()
        material["identity_proof"]["chain"] = [f.sign(root,"actor","identity"),f.sign(leaf,"actor","identity")]
        result = self.assess([material])
        self.assertEqual(result["dimensions"]["delegation"],25,result)
        self.assertEqual(result["score"],25)

    def test_missing_archive_unknown_not_zero(self):
        inputs = self.f.build()
        inputs[0]["archives"] = []
        result = risk_bundle(*inputs)
        self.assertGreaterEqual(result["score"],70)
        self.assertEqual(result["confidence"],"limited")
        self.assertIsNone(result["dimensions"]["operation"])

    def test_forged_identity_and_expired_approval_critical(self):
        material = self.f.material()
        material["identity_proof"]["chain"][0]["signature"]="0"*128
        result = self.assess([material])
        self.assertEqual(result["score"],100)
        self.assertEqual(result["dimensions"]["identity"],85)
        f = self.f.f
        grant = f.sign({**f.approval_payload,"expires_at":fixtures.crypto.NOW},"human","approval")
        result = self.assess([self.f.material(grant)])
        self.assertEqual(result["dimensions"]["approval"],90)
        self.assertEqual(result["score"],100)

    def test_replay_and_unknown_outcome(self):
        result = self.assess([self.f.material(),self.f.material()],["synthetic_read","replayed"])
        self.assertEqual(result["dimensions"]["replay"],50)
        result = self.assess([self.f.material()],["pending"])
        self.assertEqual(result["score"],80)
        self.assertEqual(result["confidence"],"limited")

    def test_tamper_and_provider_failure_not_assessed(self):
        inputs = self.f.build()
        modified = copy.deepcopy(inputs)
        modified[0]["snapshot"]["events"][-1]["detail"] = "synthetic_write"
        result = risk_bundle(*modified)
        self.assertIsNone(result["score"])
        self.assertEqual(result["review_priority"],"urgent")
        with patch("aap.evidence.verify_ed25519",side_effect=fixtures.crypto.CryptoUnavailable):
            result = risk_bundle(*inputs)
        self.assertIsNone(result["score"])
        self.assertEqual(result["exit_code"],4)

    def test_untrusted_score_and_archive_mutation_cannot_lower_risk(self):
        inputs = self.f.build()
        inputs[0]["score"] = 0
        self.assertIsNone(risk_bundle(*inputs)["score"])
        del inputs[0]["score"]
        inputs[0]["archives"][0]["material"]["arguments"] = {"target":"other"}
        result = risk_bundle(*inputs)
        self.assertEqual(result["score"],100)
        self.assertIn("archive_digest_mismatch",{r["code"] for r in result["factors"]})

    def test_cli_deterministic_and_no_dispatch_import(self):
        inputs = self.f.build()
        paths = [self.f.f.directory / f"risk-{i}.json" for i in range(5)]
        for path, document in zip(paths,inputs):
            path.write_text(json.dumps(document))
        before = [p.read_bytes() for p in paths]
        argv = ["assess-risk"]
        for flag,path in zip(("bundle","scope","attestation","evidence-trust","anchor"),paths):
            argv.extend(["--"+flag,str(path)])
        script = ("import sys; from aap.cli import main; code=main(sys.argv[1:]); "
                  "assert not {'aap.persistence','aap.gateway','aap.adapters'} & sys.modules.keys(); "
                  "raise SystemExit(code)")
        result = subprocess.run([sys.executable,"-c",script,*argv],cwd=ROOT,capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,3,result.stdout+result.stderr)
        self.assertEqual(json.loads(result.stdout),risk_bundle(*inputs))
        self.assertEqual(before,[p.read_bytes() for p in paths])
        self.assertFalse(self.f.f.store.exists())


    def test_explicit_policy_denial_and_invalid_target(self):
        f = self.f.f
        f.bundle["policy"]["rules"][0]["effect"] = "deny"
        policy = f.bundle["policy"]
        policy["digest"] = digest("policy", {k:v for k,v in policy.items() if k!="digest"})
        request = f.bundle["requests"][0]
        request["policy_digest"] = policy["digest"]
        request["request_digest"] = digest("request", {k:v for k,v in request.items() if k!="request_digest"})
        for config in (f.identity, f.human):
            config["policy_digest"] = policy["digest"]
        for payload in (f.identity_payload, f.approval_payload):
            payload.update(request_digest=request["request_digest"], policy_digest=policy["digest"])
        denied = self.assess([self.f.material()], ["denied"])
        self.assertEqual(denied["dimensions"]["authorization"],85,denied)
        self.assertEqual(denied["source_status"],"replayed_consistent")
        self.assertEqual(denied["confidence"],"limited")
        contradiction = self.assess([self.f.material()])
        self.assertEqual(contradiction["score"],100)

    def test_signed_argument_binding_and_duplicate_approval(self):
        material = self.f.material()
        material["arguments"] = {"target":"other"}
        result = self.assess([material])
        self.assertEqual(result["dimensions"]["capability"],90,result)
        self.assertEqual(result["score"],100)
        first = self.f.material()
        f = self.f.f
        request = f.bundle["requests"][0]
        request["request_id"] = "request-2"
        request["request_digest"] = digest("request",{k:v for k,v in request.items() if k!="request_digest"})
        f.bundle["scope"]["expected_request_ids"] = ["request-2"]
        f.identity_payload["request_digest"] = request["request_digest"]
        f.approval_payload.update(request_id="request-2",request_digest=request["request_digest"])
        second = self.f.material()
        second["request_id"] = "request-2"
        result = self.assess([first,second])
        self.assertEqual(result["dimensions"]["approval"],100,result)
        self.assertIn("duplicate_consumption",{r["code"] for r in result["factors"]})

    def test_report_contract_shape_and_missing_proof(self):
        schema = json.loads((ROOT / "spec/aap14/risk-report.schema.json").read_text())
        material = self.f.material()
        material["approval_proof"] = None
        report = self.assess([material])
        self.assertEqual(report["dimensions"]["approval"],80)
        self.assertIn("approval_proof_missing",report["limitations"])
        inputs = self.f.build()
        inputs[0]["schema_version"] = "unsupported"
        invalid = risk_bundle(*inputs)
        for candidate in (report, invalid, self.assess()):
            self.assertEqual(set(candidate),set(schema["required"]))
            self.assertEqual(set(candidate["dimensions"]),set(schema["$defs"]["dimensions"]["required"]))
            self.assertIn(candidate["status"],schema["properties"]["status"]["enum"])
            self.assertIn(candidate["confidence"],schema["properties"]["confidence"]["enum"])
