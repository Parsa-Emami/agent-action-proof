import argparse
import hashlib
import json
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aap import sdk
from aap.adapters import normalize

MIN_SECONDS = 7200
PROFILES = ("local", "mcp", "openai", "anthropic", "langchain")


def run(seconds, *, clock=time.monotonic, sleep=time.sleep):
    if type(seconds) is not int or not 1 <= seconds <= 14400:
        raise ValueError("invalid_duration")
    path = ROOT / "spec/aap03/examples/evidence-incomplete.json"
    profiles = {name: (ROOT / "spec/aap10/examples" / (name + ".json")).read_bytes()
                for name in PROFILES}
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = sdk.inspect(path).to_json()
    collector = sdk.Collector()
    start = clock()
    cycles = 0
    with tempfile.TemporaryDirectory(prefix="aap27a-soak-") as temp:
        invalid = Path(temp) / "invalid.json"
        invalid.write_bytes(b'{"x":1,"x":2}')
        with sdk.collect(collector):
            while clock() - start < seconds:
                for _ in range(10):
                    result = sdk.inspect(path)
                    if result.exit_code != 3 or result.dispatch_authorized or result.to_json() != expected:
                        raise ValueError("advisory_drift")
                    if sdk.inspect(invalid).exit_code != 2:
                        raise ValueError("invalid_input_accepted")
                for name, raw in profiles.items():
                    if normalize(raw, name).tool != "read-record":
                        raise ValueError("adapter_drift")
                cycles += 1
                snapshot = collector.snapshot()
                rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                if (len(snapshot["traces"]) > 128 or not 0 < rss <= 512 * 1024
                        or sum(row["count"] for row in snapshot["metrics"] if row["operation"] == "inspect") != cycles * 20):
                    raise ValueError("resource_or_telemetry_bound")
                if cycles % 300 == 0:
                    print("soak elapsed", int(clock() - start), "cycles", cycles, flush=True)
                sleep(min(1, max(0, seconds - (clock() - start))))
    elapsed = clock() - start
    if hashlib.sha256(path.read_bytes()).hexdigest() != before or cycles < 1 or elapsed < seconds:
        raise ValueError("soak_incomplete")
    return {"elapsed_seconds": int(elapsed), "requested_seconds": seconds, "cycles": cycles,
            "inspection_operations": cycles * 20, "adapter_operations": cycles * 5,
            "peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "fixture_sha256": before, "passed": True, "scope": "local_read_only_mixed_synthetic",
            "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--seconds", type=int, default=MIN_SECONDS)
    p.add_argument("--smoke", action="store_true")
    args = p.parse_args()
    if not args.smoke and not MIN_SECONDS <= args.seconds <= 14400:
        return 2
    report = {"schema_version": "aap-long-soak/1",
              "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "smoke_only": args.smoke, **run(2 if args.smoke else args.seconds)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
