import json
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from aap import telemetry as t
from aap import sdk
from aap.reporting import render_operational
import test_gateway as fixtures

ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/"spec/aap03/examples/evidence-incomplete.json"


class CollectorTests(unittest.TestCase):
    def test_opt_in_preserves_sdk_output_and_schema(self):
        original=sdk.inspect(FIXTURE)
        registry=t.Collector()
        with t.collect(registry):
            result=sdk.inspect(FIXTURE)
            result.to_audit()
        self.assertEqual(original.to_json(),result.to_json())
        self.assertEqual(original.exit_code,result.exit_code)
        report=render_operational(registry)
        schema=json.loads((ROOT/"spec/aap20/telemetry.schema.json").read_text())
        spec=json.loads((ROOT/"spec/aap20/telemetry-registry.json").read_text())
        self.assertEqual(set(report),set(schema["required"]))
        self.assertEqual(spec["operations"],list(t.OPERATIONS))
        self.assertEqual(spec["outcomes"],list(t.OUTCOMES))
        self.assertEqual(spec["buckets_ms"],list(t.BUCKETS_MS))
        self.assertFalse(report["dispatch_authorized"])
        self.assertFalse(report["verification_readiness_proven"])
        self.assertEqual({r["operation"] for r in report["metrics"]},{"inspect","report_export"})
        self.assertEqual(sum(r["count"] for r in report["metrics"]),2)
        sdk.inspect(FIXTURE)
        self.assertEqual(sum(r["count"] for r in registry.snapshot()["metrics"]),2)

    def test_fixed_labels_no_sensitive_values_or_injection(self):
        registry=t.Collector()
        marker="private-marker\nfake_metric 42"
        with t.collect(registry):
            self.assertEqual(t.observe("policy",lambda: marker,lambda x:x),marker)
            self.assertEqual(t.observe(marker,lambda: marker,lambda x:"completed"),marker)
            with self.assertRaisesRegex(RuntimeError,"private-marker"):
                t.observe("identity",lambda: (_ for _ in ()).throw(RuntimeError(marker)),lambda x:x)
        data=registry.snapshot()
        self.assertNotIn(marker,json.dumps(data))
        self.assertNotIn("private-marker",registry.logs()+registry.prometheus())
        self.assertEqual({r["operation"] for r in data["metrics"]},{"policy","identity"})
        self.assertEqual(next(r for r in data["metrics"] if r["operation"]=="policy")["outcomes"]["unknown"],1)
        self.assertEqual(next(r for r in data["metrics"] if r["operation"]=="identity")["outcomes"]["error"],1)
        for line in registry.logs().splitlines():
            span=json.loads(line)
            self.assertEqual(set(span),{"schema_version","trace_id","span_id","parent_span_id","operation","outcome","duration_ms"})

    def test_trace_parentage_ttl_and_capacity(self):
        now=[0]
        registry=t.Collector(clock=lambda:now[0])
        with t.collect(registry):
            t.observe("api",lambda:t.observe("policy",lambda:1,lambda x:"matched"),lambda x:"completed")
            spans=registry.snapshot()["traces"]
            self.assertEqual(spans[0]["trace_id"],spans[1]["trace_id"])
            self.assertEqual(spans[0]["parent_span_id"],spans[1]["span_id"])
            self.assertIsNone(spans[1]["parent_span_id"])
            for _ in range(150):
                t.observe("inspect",lambda:None,lambda x:"advisory")
        self.assertEqual(len(registry.snapshot()["traces"]),128)
        now[0]=301*1000000000
        data=registry.snapshot()
        self.assertEqual(data["traces"],[])
        self.assertEqual(sum(r["count"] for r in data["metrics"]),152)

    def test_histogram_boundaries_and_alert_rules(self):
        now=[0]
        registry=t.Collector(clock=lambda:now[0])
        def advance(ms):
            now[0]+=ms*1000000
            return None
        with t.collect(registry):
            for ms,outcome in ((1,"error"),(5,"error"),(50,"timeout"),(100000,"verified")):
                t.observe("identity",lambda:advance(ms),lambda x:outcome)
            for _ in range(3):
                t.observe("api_admission",lambda:None,lambda x:"limited")
                t.observe("approval",lambda:None,lambda x:"rejected")
        data=registry.snapshot()
        row=next(r for r in data["metrics"] if r["operation"]=="identity")
        self.assertEqual(row["count"],4)
        self.assertEqual(row["buckets"][:3],[1,2,2])
        self.assertEqual(row["buckets"][-1],4)
        self.assertEqual(row["duration_ms_sum"],100056)
        self.assertEqual(row["failure_rate_basis_points"],7500)
        self.assertEqual(data["health"],"attention")
        self.assertEqual({a["code"] for a in data["alerts"]},{"elevated_operational_failures","repeated_resource_limits","repeated_verification_rejections"})
        exposition=registry.prometheus()
        self.assertIn('aap_operation_duration_seconds_sum{operation="identity"} 100.056',exposition)
        self.assertIn('aap_operation_duration_seconds_bucket{operation="identity",le="+Inf"} 4',exposition)
        self.assertNotIn("trace_id",exposition)

    def test_concurrent_aggregation_and_context_isolation(self):
        registry=t.Collector()
        other=t.Collector()
        def work(_):
            with t.collect(registry):
                for _ in range(50):
                    t.observe("policy",lambda:True,lambda x:"matched")
                with t.collect(other):
                    t.observe("inspect",lambda:None,lambda x:"advisory")
        with ThreadPoolExecutor(max_workers=8) as executor:
            list(executor.map(work,range(8)))
        rows=registry.snapshot()["metrics"]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["count"],400)
        self.assertEqual(sum(rows[0]["outcomes"].values()),400)
        self.assertEqual(rows[0]["buckets"][-1],400)
        self.assertEqual(other.snapshot()["metrics"][0]["count"],8)

    def test_collection_failure_and_resource_caps_do_not_change_outcomes(self):
        registry=t.Collector()
        with t.collect(registry),patch.object(registry,"_record",side_effect=OSError("private")):
            self.assertEqual(t.observe("policy",lambda:42,lambda x:"matched"),42)
        with patch.object(t,"MAX_OBSERVATIONS",2),t.collect(registry):
            for _ in range(4):
                self.assertTrue(t.observe("policy",lambda:True,lambda x:"matched"))
            snapshot=registry.snapshot()
            self.assertEqual(snapshot["metrics"][0]["count"],2)
            self.assertEqual(snapshot["dropped_observations"],2)
            self.assertEqual(snapshot["metrics"][0]["buckets"][-1],2)
        with t.collect(registry),patch.object(t,"_id",side_effect=OSError()):
            self.assertEqual(t.observe("policy",lambda:7,lambda x:"matched"),7)

    def test_cli_stderr_exports_preserve_stdout_and_exit(self):
        command=[sys.executable,"-m","aap"]
        args=["report","inspect","--input",str(FIXTURE)]
        plain=subprocess.run(command+args,cwd=ROOT,capture_output=True,text=True,timeout=15)
        self.assertEqual(plain.returncode,3)
        self.assertEqual(plain.stderr,"")
        for format in ("json","jsonl","prometheus"):
            result=subprocess.run(command+["--telemetry-format",format]+args,cwd=ROOT,capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,plain.returncode)
            self.assertEqual(result.stdout,plain.stdout)
            self.assertNotIn(str(FIXTURE),result.stderr)
            if format=="json":
                self.assertEqual(json.loads(result.stderr)["metrics"][0]["operation"],"inspect")
            elif format=="jsonl":
                self.assertEqual(json.loads(result.stderr)["operation"],"inspect")
            else:
                self.assertIn("aap_operations_total",result.stderr)


class GatewayTelemetryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.GatewayTests.setUpClass()
        cls.addClassCleanup(fixtures.GatewayTests.doClassCleanups)

    def test_synthetic_dispatch_rejection_and_replay_observed_without_effect_change(self):
        f=fixtures.GatewayTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.f.init()
        collector=t.Collector()
        with t.collect(collector):
            gateway=f.gateway()
            self.assertTrue(gateway.handle(fixtures.call(3,args={"target":"private-marker"}))["result"]["isError"])
            f.no_effect(gateway)
            self.assertFalse(gateway.handle(fixtures.call(4))["result"]["isError"])
            self.assertTrue(gateway.handle(fixtures.call(5))["result"]["isError"])
        self.assertEqual(gateway.adapter.read_count,1)
        rows={r["operation"]:r for r in collector.snapshot()["metrics"]}
        self.assertEqual(rows["gateway_call"]["count"],3)
        self.assertEqual(rows["gateway_call"]["outcomes"]["rejected"],2)
        self.assertEqual(rows["gateway_call"]["outcomes"]["completed"],1)
        self.assertEqual(rows["gateway_frame"]["count"],5)
        self.assertNotIn("private-marker",collector.logs())
