import argparse
import hashlib
import json
import resource
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aap import sdk


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--iterations", type=int, default=10000)
    args = parser.parse_args()
    if not 1000 <= args.iterations <= 100000:
        return 2
    fixture = ROOT / "spec/aap03/examples/evidence-incomplete.json"
    before = hashlib.sha256(fixture.read_bytes()).hexdigest()
    expected = sdk.inspect(fixture).to_json()
    collector = sdk.Collector()
    start = time.monotonic()
    with sdk.collect(collector):
        for _ in range(args.iterations):
            result = sdk.inspect(fixture)
            if result.exit_code != 3 or result.dispatch_authorized or result.to_json() != expected:
                return 1
            if time.monotonic() - start > 120:
                return 1
    elapsed = time.monotonic() - start
    snapshot = collector.snapshot()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    passed = (sum(row["count"] for row in snapshot["metrics"] if row["operation"] == "inspect") == args.iterations
              and len(snapshot["traces"]) <= 128 and 0 < rss <= 512 * 1024
              and hashlib.sha256(fixture.read_bytes()).hexdigest() == before)
    report = {"schema_version": "aap-bounded-soak/1",
              "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "iterations": args.iterations, "elapsed_seconds": round(elapsed, 6),
              "peak_rss_kib": rss, "passed": passed, "scope": "repeated_local_inspection",
              "production_certified": False}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
