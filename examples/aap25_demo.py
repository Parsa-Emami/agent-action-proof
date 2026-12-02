import argparse
import json
from pathlib import Path

from aap.adapters import normalize
from aap.sdk import inspect

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ("local", "mcp", "openai", "anthropic", "langchain")


def main():
    parser = argparse.ArgumentParser(description="Offline synthetic documentation demo")
    parser.add_argument("--profile", choices=PROFILES, default="local")
    args = parser.parse_args()
    fixture = ROOT / "spec/aap03/examples/evidence-incomplete.json"
    result = inspect(fixture)
    call = normalize((ROOT / "spec/aap10/examples" / (args.profile + ".json")).read_bytes(), args.profile)
    if result.exit_code != 3 or result.dispatch_authorized or call.tool != "read-record" or call.arguments() != {"target": "synthetic-record"}:
        return 1
    print(json.dumps({"profile": args.profile, "tool": call.tool, "arguments": call.arguments(),
                      "inspection_exit": int(result.exit_code), "dispatch_authorized": False,
                      "synthetic_only": True, "external_effects": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
