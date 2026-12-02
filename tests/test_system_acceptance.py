import copy
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import test_replay as replay
import test_gateway as gateway
import test_local_api as api
from aap import sdk
from aap.canonical import evidence_digest
from aap.evidence import GENESIS, ATTESTATION_VERSION
from aap.persistence import export_journal

ROOT=Path(__file__).resolve().parents[1]


class AcceptanceContractTests(unittest.TestCase):
    def test_matrix_and_missing_failed_skipped_results(self):
        qa=runpy.run_path(str(ROOT/"scripts/qa_acceptance.py"))
        contract=qa["matrix"]()
        ids=sorted({t for row in contract["criteria"] for t in row["tests"]})
        ids+=["synthetic."+str(i) for i in range(contract["minimum_tests"]-len(ids))]
        observed={key:"passed" for key in ids}
        result=qa["assess"](ids,observed,contract)
        self.assertTrue(result["passed"])
        self.assertFalse(result["production_certified"])
        self.assertTrue(all(row["production_status"]=="open" for row in result["criteria"]))
        for status in ("skipped","failed","error","expected_failure","unexpected_success","started"):
            mutated=observed.copy()
            mutated[ids[0]]=status
            self.assertFalse(qa["assess"](ids,mutated,contract)["passed"])
        del observed[ids[0]]
        self.assertFalse(qa["assess"](ids,observed,contract)["passed"])
        with self.assertRaises(ValueError):
            qa["assess"](ids+[ids[0]],observed,contract)


class IntegratedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        replay.ReplayTests.setUpClass()
        cls.addClassCleanup(replay.ReplayTests.doClassCleanups)
        api.LocalAPITests.setUpClass()
        cls.addClassCleanup(api.LocalAPITests.doClassCleanups)

    def test_live_gateway_to_signed_replay_and_risk(self):
        from aap.gateway import Gateway
        f=replay.ReplayTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.f.init()
        material=f.material()
        g=Gateway(f.f.inputs(),f.f.configs()[0],f.f.store,"request-1",clock=lambda:f.f.now)
        g.handle(gateway.initialize())
        g.handle(gateway.frame("notifications/initialized"))
        with patch("aap.persistence.wall_time",return_value=f.f.now):
            answer=g.handle(gateway.call())
        self.assertFalse(answer["result"]["isError"],answer)
        self.assertEqual(g.adapter.read_count,1)
        snapshot=export_journal(f.f.store)
        self.assertEqual(len(snapshot["events"]),7)
        attempt=snapshot["events"][0]["attempt"]
        pair=f.c.pair(snapshot,1,GENESIS)
        anchor=f.c.anchor(pair)
        scope={"schema_version":"aap-expected-replay-scope/1","journal_id":"journal-1",
               "checkpoint_digest":anchor["checkpoint_digest"],"reference_time":replay.crypto.NOW,
               "expected_attempts":[{"attempt":attempt,"correlation":f.correlation,
                                     "archive_digest":evidence_digest("replay-material",material)}]}
        documents=[{"schema_version":"aap-offline-replay/1","snapshot":snapshot,
                    "archives":[{"attempt":attempt,"material":material}]},scope,
                   {"schema_version":ATTESTATION_VERSION,"chain":[pair]},f.c.trust,anchor]
        paths=[]
        for index,doc in enumerate(documents):
            path=f.f.directory/("integrated-"+str(index)+".json")
            path.write_text(json.dumps(doc))
            paths.append(path)
        files=sdk.ReplayFiles(*paths)
        before=export_journal(f.f.store)
        first=sdk.replay(files)
        self.assertEqual(first.to_dict()["report"]["status"],"replayed_consistent",first.to_json())
        self.assertEqual(first.to_json(),sdk.replay(files).to_json())
        risk=sdk.risk(files)
        self.assertEqual(risk.to_dict()["report"]["score"],10)
        self.assertFalse(json.loads(risk.to_audit())["dispatch_authorized"])
        self.assertEqual(export_journal(f.f.store),before)
        self.assertEqual(g.adapter.read_count,1)
        documents[0]["snapshot"]["events"][-1]["detail"]="synthetic_write"
        paths[0].write_text(json.dumps(documents[0]))
        self.assertEqual(sdk.replay(files).exit_code,2)
        self.assertFalse(sdk.risk(files).dispatch_authorized)
        self.assertEqual(export_journal(f.f.store),before)

    def test_cli_and_api_match_sdk_for_all_six_operations(self):
        fixture=api.LocalAPITests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        root=fixture.root
        before={p.name:p.read_bytes() for p in root.glob("*.json")}
        def path(name):
            return root/(name+".json")
        trust=json.loads(path("identity_trust").read_text())
        scope=json.loads(path("scope").read_text())
        common={"trust":path("identity_trust"),"proof":path("identity_proof"),
                "request_id":"request-1","reference_time":scope["reference_time"]}
        files=sdk.ReplayFiles(*(path(name) for name in ("replay","scope","attestation","evidence_trust","anchor")))
        expected={
            "policy":sdk.policy(path("bundle"),expected_revision=trust["policy_revision"],expected_digest=trust["policy_digest"]),
            "identity":sdk.identity(path("bundle"),**common),
            "approval":sdk.approval(path("bundle"),approval_trust=path("approval_trust"),grant=path("approval_proof"),**common),
            "evidence":sdk.evidence(path("fresh_snapshot"),attestation=path("fresh_attestation"),evidence_trust=path("fresh_trust"),anchor=path("fresh_anchor")),
            "replay":sdk.replay(files),"risk":sdk.risk(files)}
        for job in fixture.config["jobs"]:
            op=job["operation"]
            args=[sys.executable,"-m","aap","report",op]
            for key,value in job["parameters"].items():
                args.extend(["--"+key,value])
            result=subprocess.run(args,cwd=ROOT,capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,expected[op].exit_code)
            self.assertEqual(json.loads(result.stdout),expected[op].to_dict())
            status,value,_=fixture.post(op)
            self.assertEqual(status,200)
            self.assertEqual(value,expected[op].to_dict())
            self.assertFalse(value["dispatch_authorized"])
        self.assertEqual(before,{p.name:p.read_bytes() for p in root.glob("*.json")})
