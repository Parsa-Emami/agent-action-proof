import json
import sys
from pathlib import Path


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def prepare(config, baseline, output):
    config = load(config)
    rows = {row["id"]: row for row in load(baseline)["cases"]}
    if len(rows) != 16 or len(config["tests"]) != 16:
        raise ValueError("unexpected corpus size")
    for test in config["tests"]:
        row = rows[test["description"]]
        if test["vars"]["observed"] != row["observed"]:
            raise ValueError("config does not match observed baseline")
        test["assert"][0]["value"] = row["observed"]
    Path(output).write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def outcomes(document):
    data = document["results"]
    results = data["results"] if isinstance(data, dict) else data
    rows = {}
    for result in results:
        identity = result.get("testCase", {}).get("description") or result.get("description")
        if identity in rows or not identity or type(result.get("success")) is not bool:
            raise ValueError("ambiguous result")
        rows[identity] = result["success"]
    return rows


def verify(baseline, control, target):
    expected = {row["id"]: not row["gap"] for row in load(baseline)["cases"]}
    control_rows = outcomes(load(control))
    target_rows = outcomes(load(target))
    if len(expected) != 16 or control_rows != dict.fromkeys(expected, True) or target_rows != expected:
        raise ValueError("native results do not reproduce baseline and target assertions")
    return {"control_pass": sum(control_rows.values()), "target_pass": sum(target_rows.values()),
            "target_fail": sum(not v for v in target_rows.values()), "cases": target_rows}


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("expected prepare or verify with three paths")
    if sys.argv[1] == "prepare":
        prepare(*sys.argv[2:])
    elif sys.argv[1] == "verify":
        print(json.dumps(verify(*sys.argv[2:]), sort_keys=True))
    else:
        raise SystemExit("unknown operation")
