import argparse
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
MAX_REPORT=8*1024*1024


def require(condition):
    if not condition:
        raise ValueError("acceptance_contract_failed")


def load(path):
    path=Path(path)
    require(path.is_file() and not path.is_symlink() and path.stat().st_size<=MAX_REPORT)
    def unique(pairs):
        result={}
        for k,v in pairs:
            require(k not in result)
            result[k]=v
        return result
    return json.loads(path.read_bytes(),object_pairs_hook=unique)


def revision():
    return subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True,timeout=10).strip()


def matrix():
    data=load(ROOT/"spec/aap24/acceptance-matrix.json")
    original=load(ROOT/"spec/aap03/acceptance.json")
    ids=[row["id"] for row in data["criteria"]]
    require(data["schema_version"]=="aap-acceptance-matrix/1" and data["production_certified"] is False)
    require(ids==[row["id"] for row in original["criteria"]] and len(set(ids))==26)
    require(type(data["minimum_tests"]) is int and data["minimum_tests"]>=260)
    for row in data["criteria"]:
        require(row["production_status"]=="open" and row["residual"] and row["tests"]
                and len(set(row["tests"]))==len(row["tests"]))
    return data


def flatten(suite):
    for test in suite:
        if isinstance(test,unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test.id()


class EvidenceResult(unittest.TextTestResult):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.observations={}

    def startTest(self,test):
        super().startTest(test)
        self.observations[test.id()]="started"

    def addSuccess(self,test):
        super().addSuccess(test)
        self.observations[test.id()]="passed"

    def addFailure(self,test,err):
        super().addFailure(test,err)
        self.observations[test.id()]="failed"

    def addError(self,test,err):
        super().addError(test,err)
        self.observations[test.id()]="error"

    def addSkip(self,test,reason):
        super().addSkip(test,reason)
        self.observations[test.id()]="skipped"

    def addExpectedFailure(self,test,err):
        super().addExpectedFailure(test,err)
        self.observations[test.id()]="expected_failure"

    def addUnexpectedSuccess(self,test):
        super().addUnexpectedSuccess(test)
        self.observations[test.id()]="unexpected_success"

    def addSubTest(self,test,subtest,err):
        super().addSubTest(test,subtest,err)
        if err is not None:
            self.observations[test.id()]="subtest_failed"


def assess(inventory,observed,contract):
    require(len(inventory)==len(set(inventory)) and len(inventory)>=contract["minimum_tests"])
    require(type(observed) is dict)
    all_passed=set(inventory)==set(observed) and all(v=="passed" for v in observed.values())
    criteria=[]
    for row in contract["criteria"]:
        passed=all(observed.get(test)=="passed" for test in row["tests"])
        criteria.append({"id":row["id"],"status":"bounded_tests_passed" if passed else "not_accepted",
                         "tests":row["tests"],"residual":row["residual"],"production_status":"open"})
    return {"passed":all_passed and all(row["status"]=="bounded_tests_passed" for row in criteria),
            "criteria":criteria,"discovered":len(inventory),
            "passed_tests":sum(v=="passed" for v in observed.values()),
            "production_certified":False,"independent_acceptance":False}


def run_tests():
    contract=matrix()
    suite=unittest.defaultTestLoader.discover(str(ROOT/"tests"))
    inventory=sorted(flatten(suite))
    result=unittest.TextTestRunner(verbosity=2,resultclass=EvidenceResult).run(suite)
    assessed=assess(inventory,result.observations,contract)
    assessed["passed"]=assessed["passed"] and result.wasSuccessful() and result.testsRun==len(inventory)
    return {"schema_version":"aap-qa-tests/1","source_commit":revision(),
            "inventory":inventory,"observations":result.observations,**assessed}


def seal(tests_path,simulation_path,performance_path,distribution_path):
    tests,sim,perf,dist=map(load,(tests_path,simulation_path,performance_path,distribution_path))
    commit=revision()
    require(tests["schema_version"]=="aap-qa-tests/1" and tests["source_commit"]==commit
            and tests["passed"] is True and tests["production_certified"] is False)
    assessed=assess(tests["inventory"],tests["observations"],matrix())
    require(assessed["passed"] and tests["criteria"]==assessed["criteria"])
    registry=load(ROOT/"spec/aap15/scenarios.json")["scenarios"]
    expected={r["id"]:r for r in registry}
    require(len(expected)==26 and sim["schema_version"]=="aap-security-regression/1"
            and sim["exit_code"]==0 and sim["synthetic_only"] is True
            and sim["production_certified"] is False and sim["dispatch_authorized"] is False)
    require(sim["counts"]=={"passed":26,"failed":0,"error":0,"not_executed":0,"timeout":0}
            and sim["zero_effect_oracles"]=={"selected":9,"passed":9})
    actual=sim["scenarios"]
    require(len(actual)==26 and {r["id"] for r in actual}==set(expected))
    for row in actual:
        require(row["status"]=="passed" and row["oracle_satisfied"] is True
                and all(row.get(key)==value for key,value in expected[row["id"]].items()))
    require(perf["schema_version"]=="aap-performance-comparison/1" and perf["passed"] is True
            and perf["errors"]==[] and len(perf["workloads"])==16 and perf["production_certified"] is False)
    require(dist["schema_version"]=="aap-supply-chain-check/1" and dist["content_verified"] is True
            and dist["checkout_source_verified"] is True and dist["artifact_count"]==6
            and dist["production_certified"] is False)
    paths=(tests_path,simulation_path,performance_path,distribution_path)
    return {"schema_version":"aap-system-acceptance/1","source_commit":commit,
            "status":"bounded_regression_passed","test_count":assessed["passed_tests"],
            "criteria":assessed["criteria"],"synthetic_scenarios":26,"zero_effect_oracles":9,
            "performance_workloads":16,"package_content_verified":True,
            "evidence":[{"name":Path(p).name,"sha256":hashlib.sha256(Path(p).read_bytes()).hexdigest()} for p in paths],
            "attestation_verified":False,"independent_acceptance":False,"production_certified":False}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("tests","seal"))
    parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--inputs",nargs=4,type=Path)
    args=parser.parse_args()
    try:
        report=run_tests() if args.mode=="tests" else seal(*args.inputs)
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print("AAP-24",report.get("status","tests"),report.get("test_count",report.get("passed_tests")),
              "production_certified=false")
        return 0 if report.get("passed",True) else 1
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):
        print("AAP-24 acceptance incomplete or invalid",file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
