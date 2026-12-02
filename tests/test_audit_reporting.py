import copy
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

from aap import sdk, reporting
import test_sdk as fixtures
import security_simulation

ROOT=Path(__file__).resolve().parents[1]


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.SDKTests.setUpClass()
        cls.addClassCleanup(fixtures.SDKTests.doClassCleanups)

    def setUp(self):
        self.f=fixtures.SDKTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_all_seven_real_sdk_operations_golden(self):
        paths,material=self.f.historical_paths()
        p,t,h,proof,grant=paths
        trust=material["identity_trust"]
        reference=fixtures.fixtures.crypto.NOW
        snapshot,attestation,et,anchor=[self.f.write("audit-fresh-"+str(i)+".json",v) for i,v in enumerate(fixtures.fresh_evidence(self.f.f))]
        replay,_=self.f.replay_paths()
        results=[sdk.inspect(p),sdk.policy(p,expected_revision=trust["policy_revision"],expected_digest=trust["policy_digest"]),
                 sdk.identity(p,trust=t,proof=proof,request_id="request-1",reference_time=reference),
                 sdk.approval(p,trust=t,approval_trust=h,proof=proof,grant=grant,request_id="request-1",reference_time=reference),
                 sdk.evidence(snapshot,attestation=attestation,evidence_trust=et,anchor=anchor),
                 sdk.replay(replay),sdk.risk(replay)]
        golden=json.loads((ROOT/"spec/aap19/golden-vectors.json").read_text())["vectors"]
        schema=json.loads((ROOT/"spec/aap19/unified-report.schema.json").read_text())
        for result,vector in zip(results,golden):
            audit=json.loads(result.to_audit())
            self.assertEqual(result.exit_code,3,audit)
            self.assertEqual(set(audit),set(schema["required"]))
            self.assertEqual(audit["operation"],vector["operation"])
            self.assertEqual([r["code"] for r in audit["findings"]],vector["codes"],audit)
            self.assertEqual(audit["summary"]["highest_severity"],vector["highest"])
            self.assertFalse(audit["dispatch_authorized"])
            self.assertNotIn("request-1",result.to_audit())
            self.assertNotIn("human-1",result.to_audit())
        self.assertFalse(self.f.f.f.store.exists())

    def test_deduplication_traceability_and_regression_comparison(self):
        files,docs=self.f.replay_paths()
        baseline=json.loads(sdk.replay(files).to_audit())
        docs[0]["archives"]=[]
        self.f.write("replay-0.json",docs[0])
        current=json.loads(sdk.replay(files).to_audit())
        row=next(r for r in current["findings"] if r["code"]=="historical_material_missing")
        self.assertEqual(row["source_ordinals"],[1])
        self.assertEqual(row["occurrences"],1)
        diff=reporting.compare_audits(baseline,current)
        self.assertIn("historical_material_missing",diff["added"])
        self.assertFalse(diff["scope_equivalence_proven"])
        self.assertIn("historical_material_missing",reporting.compare_audits(current,baseline)["removed"])

    def test_untrusted_fields_and_report_injection(self):
        files,_=self.f.replay_paths()
        result=sdk.replay(files).to_dict()
        marker="<script>private-marker</script>"
        result["report"]["limitations"].append(marker)
        result["report"]["private_path"]=marker
        audit=reporting.audit_assessment(result)
        for format in ("audit-json","markdown","html","sarif","manifest"):
            content=reporting.export_audit(audit,format)
            self.assertNotIn("private-marker",content)
            self.assertNotIn("<script>",content)
        self.assertIn("unrecognized_signal",reporting.export_audit(audit))
        result["report"]["attempts"][0]["dispatch_authorized"]=True
        with self.assertRaises(ValueError):
            reporting.audit_assessment(result)
        audit["findings"][0]["recommendation"]=marker
        with self.assertRaises(ValueError):
            reporting.export_audit(audit,"markdown")

    def test_manifest_determinism_and_pinned_digest(self):
        report=json.loads(sdk.inspect(ROOT/"spec/aap03/examples/evidence-incomplete.json").to_audit())
        manifest=reporting.report_manifest(report)
        raw=reporting.export_audit(report).encode("ascii")
        self.assertEqual(manifest["report_digest"],"sha256:"+hashlib.sha256(b"AAP/report/v1\x00"+raw).hexdigest())
        self.assertFalse(manifest["signed"])
        self.assertTrue(reporting.verify_report_manifest(report,manifest,manifest["report_digest"])["content_matches"])
        modified=copy.deepcopy(report)
        modified["metrics"]["decisions"]=1
        self.assertFalse(reporting.verify_report_manifest(modified,manifest,manifest["report_digest"])["content_matches"])
        self.assertFalse(reporting.verify_report_manifest(modified,reporting.report_manifest(modified),manifest["report_digest"])["content_matches"])
        for format in ("audit-json","markdown","html","sarif","manifest"):
            self.assertEqual(reporting.export_audit(report,format),reporting.export_audit(dict(reversed(list(report.items()))),format))
        sarif=json.loads(reporting.export_audit(report,"sarif"))
        self.assertEqual(sarif["version"],"2.1.0")
        self.assertTrue(all("locations" not in r for r in sarif["runs"][0]["results"]))

    def test_simulation_real_run_and_forged_coverage(self):
        source=security_simulation.run("S01")
        self.assertEqual(source["exit_code"],0)
        registry=json.loads((ROOT/"spec/aap15/scenarios.json").read_text())
        self.assertEqual(reporting.SIMULATION_REGISTRY,{r["id"]:r["threat_ids"] for r in registry["scenarios"]})
        audit=reporting.audit_simulation(source)
        self.assertEqual(audit["metrics"]["reported_threat_ids"],["T02"])
        self.assertEqual(audit["provenance"],"simulation_import_unverified")
        self.assertEqual(audit["source_exit_code"],0)
        source["scenarios"][0]["threat_ids"].append("T30")
        with self.assertRaises(ValueError):
            reporting.audit_simulation(source)
        self.assertEqual(security_simulation.registry_document(),registry)
        external=security_simulation.registry_document()
        external["scenarios"][0]["threat_ids"].append("T30")
        self.assertEqual(security_simulation.registry_document(),registry)

    def test_invalid_and_unknown_are_not_clean(self):
        files,docs=self.f.replay_paths()
        docs[0]["schema_version"]="bad"
        self.f.write("replay-0.json",docs[0])
        report=json.loads(sdk.risk(files).to_audit())
        self.assertEqual(report["source_exit_code"],2)
        self.assertIsNone(report["metrics"]["risk_score"])
        self.assertGreater(report["summary"]["counts"]["unknown"],0)
        self.assertEqual(report["assurance"],"not_established")

    def test_cli_formats_and_manifest_verification(self):
        def run(*args):
            return subprocess.run([sys.executable,"-m","aap",*args],cwd=ROOT,capture_output=True,text=True,timeout=20)
        path=ROOT/"spec/aap03/examples/evidence-incomplete.json"
        outputs={}
        for format in ("audit-json","markdown","html","sarif","manifest"):
            result=run("report","inspect","--input",str(path),"--format",format)
            self.assertEqual(result.returncode,3,result.stdout+result.stderr)
            outputs[format]=result.stdout
        report=json.loads(outputs["audit-json"])
        manifest=json.loads(outputs["manifest"])
        rp=self.f.write("audit.json",report)
        mp=self.f.write("manifest.json",manifest)
        check=run("verify-report-manifest","--input",str(rp),"--manifest",str(mp),"--expected-digest",manifest["report_digest"])
        self.assertEqual(check.returncode,3,check.stdout)
        self.assertTrue(json.loads(check.stdout)["content_matches"])
        diff=run("compare-reports","--before",str(rp),"--after",str(rp))
        self.assertEqual(diff.returncode,3)
        self.assertEqual(json.loads(diff.stdout)["added"],[])


    def test_risk_trace_and_sarif_review_semantics(self):
        paths,docs=self.f.replay_paths()
        docs[0]["archives"]=[]
        self.f.write("replay-0.json",docs[0])
        report=json.loads(sdk.risk(paths).to_audit())
        row=next(r for r in report["findings"] if r["code"]=="historical_material_missing")
        self.assertEqual(row["source_ordinals"],[1])
        sarif=json.loads(reporting.export_audit(report,"sarif"))
        for row in sarif["runs"][0]["results"]:
            self.assertEqual(row["kind"],"review")
            self.assertEqual(row["level"],"none")

    def test_rejection_and_policy_metrics_not_security_success(self):
        paths,material=self.f.historical_paths()
        p,t,h,proof,grant=paths
        trust=material["identity_trust"]
        report=json.loads(sdk.policy(p,expected_revision="other",expected_digest=trust["policy_digest"]).to_audit())
        self.assertEqual(report["metrics"]["policy_matches"],0)
        self.assertEqual(report["summary"]["counts"]["rejection"],1)
        self.assertEqual(report["summary"]["counts"]["finding"],0)
        material["identity_proof"]["chain"][0]["signature"]="0"*128
        self.f.write("identity_proof.json",material["identity_proof"])
        identity=json.loads(sdk.identity(p,trust=t,proof=proof,request_id="request-1",reference_time=fixtures.fixtures.crypto.NOW).to_audit())
        self.assertEqual(identity["metrics"]["reason"],"identity_signature_invalid")
        self.assertFalse(identity["metrics"]["identity_verified"])
        self.assertEqual(identity["summary"]["counts"]["rejection"],1)
