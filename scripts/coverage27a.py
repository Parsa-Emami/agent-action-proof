import argparse
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
METRICS = ("num_statements", "covered_lines", "missing_lines", "num_branches",
           "covered_branches", "missing_branches")


def require(condition):
    if not condition:
        raise ValueError("invalid_coverage_evidence")


def summarize(raw, tests, commit, expected_files):
    require(tests["source_commit"] == commit and tests["schema_version"] == "aap-qa-tests/1"
            and tests["passed"] is True and tests["production_certified"] is False
            and type(tests["passed_tests"]) is int and tests["passed_tests"] >= 279
            and tests["discovered"] == tests["passed_tests"])
    data = json.loads(raw)
    require(data["meta"]["branch_coverage"] is True and data["meta"]["version"] == "7.18.0")
    files = data["files"]
    require(set(files) == expected_files)
    totals = {key: 0 for key in METRICS}
    for name, row in files.items():
        metrics = row["summary"]
        for key in METRICS:
            require(type(metrics[key]) is int and metrics[key] >= 0)
            totals[key] += metrics[key]
        require(metrics["num_statements"] == metrics["covered_lines"] + metrics["missing_lines"]
                and metrics["num_branches"] == metrics["covered_branches"] + metrics["missing_branches"])
    require(all(data["totals"][key] == totals[key] for key in METRICS))
    require(0 < totals["covered_lines"] <= totals["num_statements"]
            and 0 < totals["covered_branches"] <= totals["num_branches"])
    return {"schema_version": "aap-source-coverage/1", "source_commit": commit,
            "tool_version": "7.18.0", "scope": "full_suite_parent_process_and_threads",
            "tests_passed": tests["passed_tests"], "files": sorted(files), "totals": totals,
            "raw_sha256": hashlib.sha256(raw).hexdigest(), "passed": True,
            "subprocess_coverage_complete": False, "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--coverage", type=Path, required=True)
    p.add_argument("--tests", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = summarize(args.coverage.read_bytes(), json.loads(args.tests.read_bytes()), commit,
                       {p.relative_to(ROOT).as_posix() for p in (ROOT / "aap").glob("*.py")})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report["totals"], sort_keys=True))


if __name__ == "__main__":
    main()
