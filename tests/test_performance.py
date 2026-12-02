import argparse
import copy
import json
import math
import os
import random
import resource
import sqlite3
import statistics
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARGS = None
if __name__ == "__main__" and "--benchmark" in sys.argv:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark", action="store_true")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    ARGS = parser.parse_args()
    ROOT = ARGS.root.resolve()
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from aap import sdk
from aap.contracts import parse_object, FoundationError, ErrorCode, Limits
from aap.domain import PolicyContext, PolicyDecision, PolicyAssessment, PolicyReason, utc
from aap.policy import evaluate
from aap.evidence import inspect_journal, verify_attestation, GENESIS, ATTESTATION_VERSION
from aap.persistence import _connect, _journal_setup, _journal_budget, _attempt, export_journal
import test_sdk as fixtures
import test_local_api as api_fixtures

SAMPLE = ROOT / "spec/aap03/examples/evidence-incomplete.json"
AT = "2026-12-01T09:59:00.000000+00:00"


def workload():
    data = json.loads(SAMPLE.read_text())
    policy = data["policy"]
    context = PolicyContext.from_bytes(json.dumps(data).encode(), policy["revision"], policy["digest"])
    rule, request = context.policy.rules[0], context.requests[0]
    rules = tuple(replace(rule, rule_id="rule-"+str(i), actor_ids=(request.actor_id,),
                          target_id=request.target_id if i%8==0 else "other-"+str(i),
                          effect="deny" if i%32==0 else "allow", approval_required=i%3==0)
                  for i in range(256))
    requests = tuple(replace(request, request_id="request-"+str(i)) for i in range(1000))
    return replace(context, policy=replace(context.policy,rules=rules), requests=requests)


def reference_policy(context):
    decisions = []
    for ordinal, request in enumerate(context.requests,1):
        policy = context.policy
        required, conflict, count = False,False,0
        if policy.revision != context.expected_revision:
            reason=PolicyReason.REVISION_MISMATCH
        elif policy.digest != context.expected_digest or request.policy_digest != policy.digest:
            reason=PolicyReason.DIGEST_MISMATCH
        elif request.audience != context.audience:
            reason=PolicyReason.AUDIENCE_MISMATCH
        else:
            matches=[r for r in policy.rules if request.actor_id in r.actor_ids and
                     (r.tool_id,r.tool_version,r.operation,r.target_id)==
                     (request.tool_id,request.tool_version,request.operation,request.target_id)]
            allows=[r for r in matches if r.effect=="allow"]
            denies=[r for r in matches if r.effect=="deny"]
            count=len(matches)
            conflict=bool(allows and denies) or len({r.approval_required for r in allows})>1
            required=bool(allows and any(r.approval_required for r in allows) and not denies)
            reason=(PolicyReason.EXPLICIT_DENY if denies else PolicyReason.NO_MATCH if not allows
                    else PolicyReason.APPROVAL_REQUIRED if required else PolicyReason.CLAIM_MATCH)
        decisions.append(PolicyDecision(ordinal,reason,required,conflict,count))
    return PolicyAssessment(tuple(decisions),context.missing_requests)


class PerformanceSecurityTests(unittest.TestCase):
    def test_policy_scope_memoization_equivalence(self):
        base=workload()
        rng=random.Random(2101)
        for _ in range(24):
            rules=tuple(replace(r,effect=rng.choice(("allow","deny")),approval_required=bool(rng.randrange(2)))
                        for r in base.policy.rules[:32])
            requests=tuple(replace(r,actor_id=rng.choice((r.actor_id,"other")),
                         target_id=rng.choice((r.target_id,"other-1")),
                         audience=rng.choice((r.audience,"other")),
                         policy_digest=rng.choice((r.policy_digest,"sha256:"+"0"*64)))
                         for r in base.requests[:64])
            current=replace(base,policy=replace(base.policy,rules=rules),requests=requests)
            self.assertEqual(evaluate(current),reference_policy(current))
        self.assertEqual(evaluate(base),reference_policy(base))
        self.assertEqual(evaluate(replace(base,expected_revision="other")),reference_policy(replace(base,expected_revision="other")))

    def test_parser_fast_path_preserves_rejection(self):
        for raw,code in ((b'{"x":"\\ud800"}',ErrorCode.INVALID_UNICODE),
                         (b'{"x":1,"x":2}',ErrorCode.DUPLICATE_KEY),
                         (b'{"x":1.5}',ErrorCode.INVALID_NUMBER),
                         (b'{"x":9007199254740992}',ErrorCode.INVALID_NUMBER),
                         (b'{"x":"\xff"}',ErrorCode.INVALID_ENCODING)):
            with self.assertRaises(FoundationError) as error:
                parse_object(raw)
            self.assertEqual(error.exception.code,code)
        self.assertEqual(parse_object('{"x":"سلام","ascii":"a"}'.encode()),{"x":"سلام","ascii":"a"})
        with self.assertRaises(FoundationError):
            parse_object(b'{"x":"abcd"}',Limits(max_string_chars=3))

    def test_performance_gate_rejects_regression_and_forged_percentiles(self):
        from runpy import run_path
        gate=run_path(str(ROOT/"scripts/performance_gate.py"))
        budget=gate["BUDGET_MS"]
        report={"schema_version":"aap-performance-report/1","synthetic_only":True,
                "production_certified":False,"version":"0.1.0.dev23","python":"test","sqlite":"test",
                "peak_rss_kib":1024,"journal_events":10000,"journal_tamper_rejected":True,
                "journal_limit_rejected":True,"oversized_file_rejected":True,
                "workloads":[{"name":name,"samples":1,"units_per_sample":1,"expected":"same",
                              "wall_ns":[1000000],"cpu_ns":[1000000],"p50_ns":1000000,
                              "p95_ns":1000000,"p99_ns":1000000} for name in budget]}
        candidate=copy.deepcopy(report)
        candidate["version"]=gate["CANDIDATE_VERSION"]
        self.assertTrue(gate["check"](report,candidate)["passed"])
        bad=copy.deepcopy(candidate)
        row=bad["workloads"][0]
        row.update(wall_ns=[1000000000],p50_ns=1000000000,p95_ns=1000000000,p99_ns=1000000000)
        self.assertFalse(gate["check"](report,bad)["passed"])
        bad=copy.deepcopy(candidate)
        bad["workloads"][0]["p95_ns"]=0
        with self.assertRaises(ValueError):
            gate["check"](report,bad)
        bad=copy.deepcopy(candidate)
        bad["journal_tamper_rejected"]=False
        self.assertFalse(gate["check"](report,bad)["passed"])
        bad=copy.deepcopy(candidate)
        bad["peak_rss_kib"]=513*1024
        self.assertFalse(gate["check"](report,bad)["passed"])
        bad=copy.deepcopy(candidate)
        bad["workloads"][0]["expected"]="different"
        self.assertFalse(gate["check"](report,bad)["passed"])

    def test_utc_strict_calendar(self):
        for value in ("2026-02-30T00:00:00Z","2026-01-01T24:00:00Z","2026-01-01T00:00:60Z",
                      "2026-01-01T00:00:00+00:00","2026-1-01T00:00:00Z"):
            with self.assertRaises(FoundationError):
                utc(value)
        self.assertEqual(utc("2024-02-29T23:59:59Z").isoformat(),"2024-02-29T23:59:59+00:00")


def cpu_ns():
    self_usage=resource.getrusage(resource.RUSAGE_SELF)
    child_usage=resource.getrusage(resource.RUSAGE_CHILDREN)
    return int((self_usage.ru_utime+self_usage.ru_stime+child_usage.ru_utime+child_usage.ru_stime)*1e9)


def percentile(values, percent):
    return sorted(values)[max(0,math.ceil(len(values)*percent/100)-1)]


def measure(name, fn, expected, samples=7, units=1):
    durations=[]
    cpu=[]
    for _ in range(samples):
        before_cpu=cpu_ns()
        start=time.perf_counter_ns()
        result=fn()
        durations.append(time.perf_counter_ns()-start)
        cpu.append(max(0,cpu_ns()-before_cpu))
        if result!=expected:
            raise AssertionError(name+" semantic mismatch: "+str(result))
    return {"name":name,"samples":samples,"units_per_sample":units,"expected":expected,
            "wall_ns":durations,"cpu_ns":cpu,"p50_ns":percentile(durations,50),
            "p95_ns":percentile(durations,95),"p99_ns":percentile(durations,99),
            "throughput_units_per_second":round(samples*units*1e9/max(1,sum(durations)),3)}


def benchmark():
    fixtures.SDKTests.setUpClass()
    f=fixtures.SDKTests()
    try:
        f.setUp()
        results=[]
        def add(name,fn,expected,samples=7,units=1):
            row=measure(name,fn,expected,samples,units)
            results.append(row)
            print(name, "p95_ns",row["p95_ns"],"expected",expected,flush=True)
        raw=json.dumps({"rows":[{"name":"synthetic","ordinal":i,"flag":True} for i in range(5000)]},separators=(",",":")).encode()
        add("strict_parse",lambda:len(parse_object(raw)["rows"]),5000,7,5000)
        context=workload()
        expected=reference_policy(context)
        def policy():
            result=evaluate(context)
            if result!=expected or any(d.dispatch_authorized for d in result.decisions):
                raise AssertionError("policy security regression")
            return len(result.decisions)
        add("policy_repeated_scope",policy,1000,9,1000)
        paths,material=f.historical_paths()
        p,t,h,proof,grant=paths
        reference=fixtures.fixtures.crypto.NOW
        add("identity",lambda:sdk.identity(p,trust=t,proof=proof,request_id="request-1",reference_time=reference).to_dict()["report"]["identity_verified"],True)
        add("approval",lambda:sdk.approval(p,trust=t,approval_trust=h,proof=proof,grant=grant,request_id="request-1",reference_time=reference).to_dict()["report"]["approval_verified"],True)
        replay,docs=f.replay_paths()
        add("replay",lambda:sdk.replay(replay).to_dict()["report"]["status"],"replayed_consistent")
        add("risk",lambda:sdk.risk(replay).to_dict()["report"]["score"],10)
        result=sdk.replay(replay)
        add("report_export",lambda:json.loads(result.to_audit())["operation"],"replay",30)
        add("telemetry_off",lambda:sum(sdk.inspect(SAMPLE).exit_code==3 for _ in range(100)),100,5,100)
        def observed():
            collector=sdk.Collector()
            with sdk.collect(collector):
                count=sum(sdk.inspect(SAMPLE).exit_code==3 for _ in range(100))
            if collector.snapshot()["metrics"][0]["count"]!=100:
                raise AssertionError("telemetry count")
            return count
        add("telemetry_on",observed,100,5,100)
        def concurrent():
            with ThreadPoolExecutor(max_workers=8) as pool:
                return sum(pool.map(lambda _:policy(),range(8)))
        add("concurrent_policy",concurrent,8000,3,8000)
        def soak():
            collector=sdk.Collector()
            with sdk.collect(collector):
                count=sum(sdk.inspect(SAMPLE).exit_code==3 for _ in range(1000))
            if len(collector.snapshot()["traces"])!=128:
                raise AssertionError("trace capacity")
            return count
        add("short_soak",soak,1000,1,1000)
        f.f.f.init()
        store=f.f.f.store
        def append():
            with closing(_connect(store)) as connection:
                connection.execute("BEGIN IMMEDIATE")
                _journal_setup(connection)
                connection.commit()
                for i in range(5000):
                    connection.execute("BEGIN IMMEDIATE")
                    _journal_budget(connection,2)
                    _attempt(connection,"sha256:"+format(i+1,"064x"),"local","attempt_denied",AT)
                    connection.commit()
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    _journal_budget(connection,2)
                except ValueError:
                    connection.rollback()
                else:
                    raise AssertionError("journal capacity bypass")
                self_check=connection.execute("PRAGMA integrity_check").fetchone()[0]
                if self_check!="ok":
                    raise AssertionError("database integrity")
            return 10000
        add("sqlite_append_10000",append,10000,1,10000)
        snapshot=export_journal(store)
        if snapshot["assessment"]["status"]!="locally_consistent" or len(snapshot["events"])!=10000:
            raise AssertionError("journal semantic mismatch")
        add("sqlite_export_10000",lambda:export_journal(store)["assessment"]["event_count"],10000,3,10000)
        add("journal_verify_10000",lambda:inspect_journal(snapshot["events"],{})["status"],"locally_consistent",3,10000)
        pair=f.f.c.pair(snapshot,1,GENESIS)
        chain={"schema_version":ATTESTATION_VERSION,"chain":[pair]}
        anchor=f.f.c.anchor(pair)
        def verify():
            value=verify_attestation(snapshot,chain,f.f.c.trust,anchor,reference)
            if not value["snapshot_integrity_verified"] or value["dispatch_authorized"] or value["independent_effects_verified"]:
                raise AssertionError("signed journal verification failed: "+str(value))
            return value["sequence"]
        add("signed_journal_10000",verify,10000,3,10000)
        corrupt=copy.deepcopy(snapshot)
        corrupt["events"][-1]["detail"]="synthetic_write"
        if verify_attestation(corrupt,chain,f.f.c.trust,anchor,reference)["snapshot_integrity_verified"]:
            raise AssertionError("tampering accepted")
        oversized=json.dumps(snapshot,separators=(",",":")).encode()
        try:
            parse_object(oversized)
        except FoundationError as exc:
            if exc.code is not ErrorCode.INPUT_TOO_LARGE:
                raise
        else:
            raise AssertionError("file byte ceiling bypass")
        api_fixtures.LocalAPITests.setUpClass()
        api=api_fixtures.LocalAPITests()
        try:
            api.setUp()
            add("loopback_api_policy",lambda:api.post("policy")[0],200,5)
        finally:
            api.doCleanups()
            api_fixtures.LocalAPITests.doClassCleanups()
        return {"schema_version":"aap-performance-report/1","synthetic_only":True,
                "production_certified":False,"version":__import__("aap").__version__,
                "python":sys.version.split()[0],"sqlite":sqlite3.sqlite_version,
                "peak_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                "journal_events":10000,"journal_json_bytes":len(oversized),
                "journal_tamper_rejected":True,"journal_limit_rejected":True,"oversized_file_rejected":True,
                "workloads":results}
    finally:
        f.doCleanups()
        fixtures.SDKTests.doClassCleanups()


if __name__=="__main__":
    if ARGS:
        value=benchmark()
        ARGS.output.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
    else:
        unittest.main()
