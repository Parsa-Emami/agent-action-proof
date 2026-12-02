import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import beta_readiness27a as trust
from scripts import beta_release28 as beta
from aap.canonical import CryptoUnavailable

RC_VERSION = "1.0.0rc1"
RC_TAG = "v" + RC_VERSION
CHECKS = {"published_beta_verified", "actual_beta_upgrade_and_rollback_verified",
          "public_contract_reviewed", "all_threats_reviewed", "independent_rc_acceptance",
          "exact_rc_ci_coverage_soak_and_attestations_verified", "support_policy_reviewed",
          "dependency_and_advisory_review_complete"}


def require(condition):
    if not condition:
        raise ValueError("rc_acceptance_blocked")


def validate_feedback(record, commit):
    require(set(record) == {"schema_version", "source_commit", "beta_tag", "sessions", "defects"}
            and record["schema_version"] == "aap-rc-feedback/1"
            and record["source_commit"] == commit and record["beta_tag"] == beta.BETA_TAG)
    sessions = record["sessions"]
    require(type(sessions) is list and 3 <= len(sessions) <= 100)
    codes = set()
    for row in sessions:
        require(set(row) == {"code", "consent", "outcome"}
                and type(row["code"]) is str and re.fullmatch(r"P[0-9]{3,6}", row["code"])
                and row["code"] not in codes and row["consent"] is True and row["outcome"] == "passed")
        codes.add(row["code"])
    defects = record["defects"]
    require(type(defects) is list and len(defects) <= 1000)
    ids = set()
    for row in defects:
        require(set(row) == {"id", "severity", "disposition"}
                and type(row["id"]) is str and re.fullmatch(r"D[0-9]{3,6}", row["id"])
                and row["id"] not in ids and row["severity"] in ("critical", "high", "medium", "low"))
        ids.add(row["id"])
        require(row["disposition"] == "fixed_retested" or
                (row["severity"] in ("medium", "low") and row["disposition"] == "reviewed_residual_accepted"))


def validate_approval(raw, signature, root, pin, commit, feedback, compatibility, now):
    require(trust.hex64(pin) and trust.sha(root) == pin)
    value = trust.signed(raw, signature, root, b"AAP/rc-acceptance/1")
    require(set(value) == {"schema_version", "source_commit", "feedback_sha256", "compatibility_sha256",
                          "checks", "expires_at"}
            and value["schema_version"] == "aap-rc-acceptance/1" and value["source_commit"] == commit
            and now < trust.instant(value["expires_at"])
            and value["feedback_sha256"] == trust.sha(feedback)
            and value["compatibility_sha256"] == trust.sha(compatibility)
            and value["checks"] == {name: True for name in CHECKS})
    validate_feedback(trust.REVIEW["decode"](feedback), commit)
    comp = trust.REVIEW["decode"](compatibility)
    require(comp["source_commit"] == commit and comp["schema_version"] == "aap-rc-compatibility/1"
            and comp["contract_match"] is True and comp["offline_package_transition_passed"] is True
            and comp["actual_published_beta_tested"] is False)
    return {"status": "authority_assertions_verified_manual_rc_review_required",
            "publication_authorized": False, "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--require-ready", action="store_true")
    for name in ("approval", "signature", "root-key", "feedback", "compatibility"):
        p.add_argument("--" + name, type=Path)
    p.add_argument("--root-pin")
    args = p.parse_args()
    version, commit, _, _ = beta.release.source()
    result = {"schema_version": "aap-rc-gate/1", "source_commit": commit,
              "status": "blocked_pending_beta_and_rc_acceptance", "publication_authorized": False,
              "production_certified": False}
    supplied = (args.approval, args.signature, args.root_key, args.feedback, args.compatibility, args.root_pin)
    if any(supplied):
        try:
            require(all(supplied) and version == RC_VERSION)
            beta.live_main(commit)
            require(not beta.release.git("status", "--porcelain", "--untracked-files=no"))
            beta.check_dependency_policy(json.loads((ROOT / "spec/aap23/dependency-policy.json").read_bytes()))
            beta.validate_ruleset(beta.api("rulesets/28073890"))
            published = beta.api("releases/tags/" + beta.BETA_TAG)
            require(published["draft"] is False and published["prerelease"] is True
                    and bool(published["published_at"]))
            read = trust.REVIEW["read"]
            result.update(validate_approval(read(args.approval), read(args.signature, 64), read(args.root_key, 32),
                          args.root_pin, commit, read(args.feedback), read(args.compatibility), datetime.now(timezone.utc)))
        except (ValueError, TypeError, KeyError, OSError, CryptoUnavailable, beta.subprocess.SubprocessError):
            result["status"] = "blocked_invalid_or_unverified_evidence"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    return 1 if args.require_ready or any(supplied) else 0


if __name__ == "__main__":
    raise SystemExit(main())
