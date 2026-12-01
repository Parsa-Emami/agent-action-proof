import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "research" / "aap02" / "scenarios.json"
EXIT_CODES = {"ok": 0, "findings": 1, "invalid_input": 2}


def run():
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))["cases"]
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        fixture = Path(directory) / "input.json"
        for case in cases:
            fixture.write_text(json.dumps(case["fixture"]), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "check.py"), str(fixture)],
                capture_output=True, text=True, timeout=10, check=False,
            )
            payload = json.loads(proc.stdout)
            status = payload["status"]
            if proc.returncode != EXIT_CODES.get(status) or not isinstance(payload["findings"], list):
                raise ValueError("inconsistent CLI contract")
            rows.append({
                "id": case["id"], "exit": proc.returncode, "observed": status,
                "baseline": case["baseline"], "target": case["target"],
                "gap": status != case["target"],
                "baseline_changed": status != case["baseline"],
            })
    return {
        "schema": "aap-comparison-run/1", "cases": rows,
        "matches": sum(not row["gap"] for row in rows),
        "gaps": sum(row["gap"] for row in rows),
        "baseline_changes": sum(row["baseline_changed"] for row in rows),
    }


def main():
    parser = argparse.ArgumentParser(description="Run synthetic AAP-02 evidence scenarios against the current CLI.")
    parser.add_argument("--target", action="store_true", help="Fail if any target capability remains unmet")
    parser.add_argument("--promptfoo-config", type=Path, help="Export deterministic echo evaluation of actual CLI results")
    args = parser.parse_args()
    report = run()
    if args.promptfoo_config:
        config = {
            "description": "AAP-02 recorded CLI output versus proposed target; gaps are expected",
            "providers": ["echo"],
            "prompts": ["{{observed}}"],
            "tests": [
                {"description": row["id"], "vars": {"observed": row["observed"]},
                 "assert": [{"type": "equals", "value": row["target"]}]}
                for row in report["cases"]
            ],
        }
        args.promptfoo_config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(report["gaps"] if args.target else report["baseline_changes"]))


if __name__ == "__main__":
    raise SystemExit(main())
