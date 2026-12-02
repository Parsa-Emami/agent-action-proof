import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import coverage27a

LINE_FLOOR = 80
BRANCH_FLOOR = 70


def require(condition):
    if not condition:
        raise ValueError("invalid_coverage_gap_evidence")


def analyze(raw, tests, summary, commit, expected_files):
    verified = coverage27a.summarize(raw, tests, commit, expected_files)
    require(verified == summary)
    data = json.loads(raw)
    rows = []
    for name, row in sorted(data["files"].items()):
        metrics = row["summary"]
        lines = row["missing_lines"]
        branches = row["missing_branches"]
        require(type(lines) is list and len(lines) == metrics["missing_lines"]
                and all(type(n) is int and n > 0 for n in lines)
                and len(set(lines)) == len(lines))
        require(type(branches) is list and len(branches) == metrics["missing_branches"])
        require(all(type(arc) is list and len(arc) == 2 and all(type(n) is int and n != 0 for n in arc)
                    for arc in branches))
        require(len({tuple(arc) for arc in branches}) == len(branches))
        rows.append({"file": name, "missing_lines": sorted(lines),
                     "missing_branches": sorted(branches), "summary": {k: metrics[k] for k in coverage27a.METRICS}})
    totals = summary["totals"]
    line_ok = totals["covered_lines"] * 100 >= LINE_FLOOR * totals["num_statements"]
    branch_ok = totals["covered_branches"] * 100 >= BRANCH_FLOOR * totals["num_branches"]
    return {"schema_version": "aap-coverage-gap-review/1", "source_commit": commit,
            "raw_sha256": summary["raw_sha256"], "line_floor_percent": LINE_FLOOR,
            "branch_floor_percent": BRANCH_FLOOR, "floors_passed": line_ok and branch_ok,
            "line_percent": round(100 * totals["covered_lines"] / totals["num_statements"], 4),
            "branch_percent": round(100 * totals["covered_branches"] / totals["num_branches"], 4),
            "files": rows, "human_gap_review_required": True,
            "subprocess_coverage_complete": False, "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    for name in ("raw", "tests", "summary", "output"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = analyze(args.raw.read_bytes(), json.loads(args.tests.read_bytes()), json.loads(args.summary.read_bytes()),
                     commit, {p.relative_to(ROOT).as_posix() for p in (ROOT / "aap").glob("*.py")})
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "files"}, sort_keys=True))
    return 0 if report["floors_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
