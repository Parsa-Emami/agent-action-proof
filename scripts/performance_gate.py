import json
import math
import sys
import tomllib
from pathlib import Path

CANDIDATE_VERSION = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())["project"]["version"]
REVIEWED_VERSIONS = {"0.1.0.dev26", "0.1.0b1", "1.0.0rc1", "1.0.0"}

BUDGET_MS = {
    "strict_parse":1000,"policy_repeated_scope":1500,"identity":1000,"approval":1500,
    "replay":2000,"risk":2000,"report_export":200,"telemetry_off":3000,"telemetry_on":4000,
    "concurrent_policy":5000,"short_soak":15000,"sqlite_append_10000":60000,
    "sqlite_export_10000":10000,"journal_verify_10000":10000,"signed_journal_10000":15000,
    "loopback_api_policy":5000,
}


def check(baseline,candidate):
    errors=[]
    for name,report in (("baseline",baseline),("candidate",candidate)):
        if (report["schema_version"]!="aap-performance-report/1" or report["synthetic_only"] is not True
                or report["production_certified"] is not False or report["journal_events"]!=10000
                or not all(report[key] is True for key in ("journal_tamper_rejected","journal_limit_rejected","oversized_file_rejected"))):
            errors.append(name+":semantic_boundary")
        if not 0<report["peak_rss_kib"]<=512*1024:
            errors.append(name+":memory_budget")
        names=[row["name"] for row in report["workloads"]]
        if len(names)!=len(set(names)) or set(names)!=set(BUDGET_MS):
            raise ValueError("unexpected workload inventory")
    if baseline["version"]!="0.1.0.dev23" or candidate["version"]!=CANDIDATE_VERSION or CANDIDATE_VERSION not in REVIEWED_VERSIONS:
        errors.append("version_mismatch")
    if (baseline["python"],baseline["sqlite"])!=(candidate["python"],candidate["sqlite"]):
        errors.append("environment_mismatch")
    left={row["name"]:row for row in baseline["workloads"]}
    right={row["name"]:row for row in candidate["workloads"]}
    comparisons=[]
    for name,absolute in BUDGET_MS.items():
        a,b=left[name],right[name]
        for row in (a,b):
            samples=row["samples"]
            if type(samples) is not int or samples<1 or len(row["wall_ns"])!=samples or len(row["cpu_ns"])!=samples:
                raise ValueError("invalid samples")
            if any(type(x) is not int or x<0 for x in row["wall_ns"]+row["cpu_ns"]):
                raise ValueError("invalid duration")
            for p in (50,95,99):
                if row["p"+str(p)+"_ns"]!=sorted(row["wall_ns"])[math.ceil(samples*p/100)-1]:
                    raise ValueError("invalid percentile")
        if (a["expected"],a["samples"],a["units_per_sample"])!=(b["expected"],b["samples"],b["units_per_sample"]):
            errors.append(name+":semantic_mismatch")
        tolerance=250 if absolute>=5000 else 20
        if b["p95_ns"]>absolute*1000000 or b["p95_ns"]>a["p95_ns"]*3+tolerance*1000000:
            errors.append(name+":latency_budget")
        comparisons.append({"name":name,"baseline_p95_ns":a["p95_ns"],"candidate_p95_ns":b["p95_ns"],
                            "candidate_to_baseline_ratio":round(b["p95_ns"]/max(1,a["p95_ns"]),4),
                            "absolute_budget_ms":absolute})
    return {"schema_version":"aap-performance-comparison/1","passed":not errors,
            "errors":errors,"baseline_peak_rss_kib":baseline["peak_rss_kib"],
            "candidate_peak_rss_kib":candidate["peak_rss_kib"],"workloads":comparisons,
            "production_certified":False}


if __name__=="__main__":
    if len(sys.argv)!=3:
        raise SystemExit(2)
    result=check(*(json.loads(Path(p).read_text()) for p in sys.argv[1:]))
    print(json.dumps(result,sort_keys=True,indent=2))
    raise SystemExit(0 if result["passed"] else 1)
