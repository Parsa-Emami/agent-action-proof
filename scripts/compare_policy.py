import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aap.contracts import FoundationError
from aap.domain import PolicyContext
from aap.policy import evaluate

DIGEST = "sha256:" + "1" * 64
REQUEST_DIGEST = "sha256:" + "2" * 64


def migrate(fixture):
    rules = fixture["rules"]
    decisions = fixture["decisions"]
    if type(rules) is not dict or type(decisions) is not list:
        raise ValueError("invalid legacy collection")
    policy_rules = []
    requests = []
    for index, (tool, rule) in enumerate(sorted(rules.items()), 1):
        if type(rule["principals"]) is not list or type(rule["approval"]) is not bool:
            raise ValueError("invalid legacy rule")
        policy_rules.append({"rule_id": f"rule-{index}", "effect": "allow",
                             "actor_ids": rule["principals"], "tool_id": tool, "tool_version": "1",
                             "operation": tool, "target_id": "synthetic", "approval_required": rule["approval"]})
    for index, decision in enumerate(decisions, 1):
        if type(decision["executed"]) is not bool or type(decision["approved"]) is not bool:
            raise ValueError("invalid legacy decision")
        requests.append({"request_id": f"request-{index}", "actor_id": decision["principal"],
                         "tool_id": decision["tool"], "tool_version": "1", "operation": decision["tool"],
                         "target_id": "synthetic", "arguments_digest": REQUEST_DIGEST,
                         "policy_digest": DIGEST, "audience": "synthetic",
                         "request_digest": REQUEST_DIGEST})
    revision = next((d["policy_revision"] for d in decisions if "policy_revision" in d), "current")
    expected_revision = next((d["expected_revision"] for d in decisions if "expected_revision" in d), "current")
    return {"schema_version": "1.0-draft", "bundle_id": "synthetic",
            "reference_time": "2026-12-01T10:00:00Z",
            "scope": {"scope_id": "synthetic", "source_id": "synthetic", "audience": "synthetic",
                      "expected_request_ids": [r["request_id"] for r in requests] or ["missing"],
                      "first_sequence": 1, "last_sequence": 1, "checkpoint_proof_id": "missing"},
            "policy": {"policy_id": "synthetic", "revision": revision, "digest": DIGEST, "rules": policy_rules},
            "requests": requests, "approvals": [], "proof_refs": [], "events": []}, expected_revision


def main():
    corpus = json.loads((ROOT / "research/aap02/scenarios.json").read_text(encoding="utf-8"))
    results = []
    for case in corpus["cases"]:
        try:
            data, expected = migrate(case["fixture"])
            result = evaluate(PolicyContext.from_bytes(json.dumps(data).encode(), expected, DIGEST))
            observed = [d.reason.value for d in result.decisions] or ["missing_requests"]
            state = "evaluated_unverified"
        except (FoundationError, ValueError, KeyError, TypeError):
            observed = ["invalid_input"]
            state = "invalid_input"
        results.append({"id": case["id"], "legacy_target": case["target"], "state": state,
                        "observed": observed, "dispatch_authorized": False})
    print(json.dumps({"schema": "aap06-policy-replay/1", "cases": results}, sort_keys=True))


if __name__ == "__main__":
    main()
