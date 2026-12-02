import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "coverage @ https://files.pythonhosted.org/packages/17/f6/f3064179ce394e3013e95d0c04b9c479893b0ae59cba2a3da35e82618065/coverage-7.18.0-py3-none-any.whl --hash=sha256:b4f867fe47373534b6caed43cbe3882a0f14766aa272e448a1cfc78595538185\n"


def main():
    if (ROOT / "spec/aap27a/coverage.lock").read_text() != LOCK:
        return 1
    query = {"package": {"name": "coverage", "ecosystem": "PyPI"}, "version": "7.18.0"}
    request = urllib.request.Request("https://api.osv.dev/v1/query",
                                    data=json.dumps(query).encode(),
                                    headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read(1048577)
    if len(raw) > 1048576:
        return 1
    value = json.loads(raw)
    if type(value) is not dict or set(value) - {"vulns"} or type(value.get("vulns", [])) is not list:
        return 1
    print(json.dumps({"package": "coverage", "version": "7.18.0",
                      "known_advisories": len(value.get("vulns", []))}))
    return 1 if value.get("vulns") else 0


if __name__ == "__main__":
    raise SystemExit(main())
