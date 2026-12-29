import argparse
import hashlib
import json
import re
import runpy
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aap import __version__
from aap.canonical import CryptoUnavailable, verify_ed25519
from scripts.portability_acceptance import TARGETS

REVIEW = runpy.run_path(str(ROOT / "scripts/independent_acceptance.py"))
EVIDENCE = ("acceptance.json", "portability.json", "source-coverage.json", "long-soak.json")
CHECKS = {"main_ci_verified", "artifact_provenance_verified", "ruleset_verified",
          "coverage_gaps_reviewed", "external_evidence_reviewed", "dependency_review_complete"}


def require(condition):
    if not condition:
        raise ValueError("beta_readiness_blocked")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex64(value):
    return type(value) is str and re.fullmatch("[a-f0-9]{64}", value) is not None


def instant(value):
    require(type(value) is str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value))
    return datetime.fromisoformat(value[:-1] + "+00:00")


def signed(raw, sig, public, domain):
    require(len(public) == 32 and len(sig) == 64 and len(raw) <= 60000)
    require(verify_ed25519(public, domain + b"\x00" + raw, sig))
    return REVIEW["decode"](raw)


def approved_checks(value, expected):
    return (type(value) is dict and set(value) == expected
            and all(flag is True for flag in value.values()))


def installed_packages(report, commit, version):
    """Require the final three-platform report, including both Linux installs."""
    require(type(report) is dict and set(report) == {
        "schema_version", "source_commit", "version", "status", "platforms", "production_certified"})
    require(report["schema_version"] == "aap-portability-acceptance/1"
            and report["source_commit"] == commit and report["version"] == version
            and report["status"] == "bounded_matrix_passed" and report["production_certified"] is False)
    platforms = report["platforms"]
    require(type(platforms) is dict and set(platforms) == set(TARGETS))
    for name, scope in TARGETS.items():
        row = platforms[name]
        fields = {"scope", "sha256"}
        if name == "linux":
            fields.add("installed_package_sha256")
        require(type(row) is dict and set(row) == fields
                and row["scope"] == scope and hex64(row["sha256"]))
    packages = platforms["linux"]["installed_package_sha256"]
    require(type(packages) is dict and set(packages) == {"wheel", "sdist"}
            and all(hex64(digest) for digest in packages.values()))
    return packages


def verify_evidence(items, commit, expected_files):
    require(set(items) == set(EVIDENCE))
    data = {name: REVIEW["decode"](raw) for name, raw in items.items()}
    for row in data.values():
        require(type(row) is dict and row["source_commit"] == commit and row["production_certified"] is False)
    qa, ports, coverage, soak = (data[name] for name in EVIDENCE)
    require(qa["schema_version"] == "aap-system-acceptance/1" and qa["status"] == "bounded_regression_passed"
            and type(qa["test_count"]) is int and qa["test_count"] >= 279
            and all(type(qa[key]) is int and qa[key] == expected for key, expected in (
                ("synthetic_scenarios", 26), ("zero_effect_oracles", 9), ("performance_workloads", 16)))
            and qa["package_content_verified"] is True)
    installed_packages(ports, commit, __version__)
    require(coverage["schema_version"] == "aap-source-coverage/1" and coverage["passed"] is True
            and coverage["scope"] == "full_suite_parent_process_and_threads"
            and coverage["tool_version"] == "7.18.0" and type(coverage["tests_passed"]) is int
            and coverage["tests_passed"] == qa["test_count"]
            and coverage["files"] == sorted(expected_files) and hex64(coverage["raw_sha256"])
            and coverage["subprocess_coverage_complete"] is False)
    t = coverage["totals"]
    for total, hit, missing in (("num_statements", "covered_lines", "missing_lines"),
                                ("num_branches", "covered_branches", "missing_branches")):
        require(all(type(t[k]) is int for k in (total, hit, missing))
                and 0 < t[hit] <= t[total] and t[missing] == t[total] - t[hit])
    require(soak["schema_version"] == "aap-long-soak/1" and soak["passed"] is True
            and soak["smoke_only"] is False and soak["scope"] == "local_read_only_mixed_synthetic"
            and all(type(soak[k]) is int for k in ("requested_seconds", "elapsed_seconds", "cycles",
                                                  "inspection_operations", "adapter_operations", "peak_rss_kib"))
            and 7200 <= soak["requested_seconds"] <= 14400
            and soak["requested_seconds"] <= soak["elapsed_seconds"] <= soak["requested_seconds"] + 120
            and soak["cycles"] >= 1000 and soak["inspection_operations"] == 20 * soak["cycles"]
            and soak["adapter_operations"] == 5 * soak["cycles"] and 0 < soak["peak_rss_kib"] <= 512 * 1024
            and hex64(soak["fixture_sha256"]))
    return {name: sha(raw) for name, raw in items.items()}


def verify(commit, now, root_key, root_pin, enrollment, enrollment_sig, review, review_sig,
           approval, approval_sig, evidence, threats, known_defects, expected_files):
    require(hex64(root_pin) and sha(root_key) == root_pin)
    reg = signed(enrollment, enrollment_sig, root_key, b"AAP/reviewer-enrollment/1")
    require(set(reg) == {"schema_version", "source_commit", "reviewer_public_key", "not_before",
                         "expires_at", "revoked", "independence_checked"}
            and reg["schema_version"] == "aap-reviewer-enrollment/1" and reg["source_commit"] == commit
            and reg["revoked"] is False and reg["independence_checked"] is True
            and instant(reg["not_before"]) <= now < instant(reg["expires_at"])
            and hex64(reg["reviewer_public_key"]))
    reviewer = bytes.fromhex(reg["reviewer_public_key"])
    require(reviewer != root_key)
    review_hash = REVIEW["verify_review"](review, review_sig, reviewer, commit, threats)
    hashes = verify_evidence(evidence, commit, expected_files)
    accepted = signed(approval, approval_sig, root_key, b"AAP/beta-readiness/1")
    require(set(accepted) == {"schema_version", "source_commit", "enrollment_sha256", "review_sha256",
                              "evidence_sha256", "checks", "known_defects", "expires_at"}
            and accepted["schema_version"] == "aap-beta-readiness/1" and accepted["source_commit"] == commit
            and now < instant(accepted["expires_at"]) <= instant(reg["expires_at"])
            and accepted["enrollment_sha256"] == sha(enrollment) and accepted["review_sha256"] == review_hash
            and accepted["evidence_sha256"] == hashes
            and approved_checks(accepted["checks"], CHECKS)
            and accepted["known_defects"] == {name: "fixed_retested" for name in known_defects})
    return {"schema_version": "aap-beta-readiness-result/1", "source_commit": commit,
            "status": "eligible_for_manual_beta_review", "independent_review_signature_verified": True,
            "operator_pinned_authority": True, "review_sha256": review_hash,
            "evidence_sha256": hashes, "publication_authorized": False, "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--require-ready", action="store_true")
    for name in ("root-key", "enrollment", "enrollment-signature", "review", "review-signature",
                 "approval", "approval-signature", "evidence-directory"):
        p.add_argument("--" + name, type=Path)
    p.add_argument("--root-pin")
    args = p.parse_args()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = {"schema_version": "aap-beta-readiness-result/1", "source_commit": commit,
              "status": "blocked_missing_independent_evidence", "publication_authorized": False,
              "production_certified": False}
    supplied = [args.root_key, args.root_pin, args.enrollment, args.enrollment_signature,
                args.review, args.review_signature, args.approval, args.approval_signature, args.evidence_directory]
    if any(supplied):
        try:
            require(all(supplied))
            require(subprocess.check_output(["git", "rev-parse", "refs/remotes/origin/main"], cwd=ROOT, text=True).strip() == commit)
            require(not subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, text=True).strip())
            read = REVIEW["read"]
            threats = REVIEW["decode"](read(ROOT / "spec/aap04/threat-register.json"))["risks"]
            defects = REVIEW["decode"](read(ROOT / "spec/aap27a/status.json"))["known_defects"]
            report = verify(commit, datetime.now(timezone.utc), read(args.root_key, 32), args.root_pin,
                            read(args.enrollment), read(args.enrollment_signature, 64),
                            read(args.review), read(args.review_signature, 64),
                            read(args.approval), read(args.approval_signature, 64),
                            {name: read(args.evidence_directory / name, 2097152) for name in EVIDENCE},
                            [row["id"] for row in threats], defects,
                            {p.relative_to(ROOT).as_posix() for p in (ROOT / "aap").glob("*.py")})
        except (ValueError, TypeError, KeyError, OSError, CryptoUnavailable, subprocess.SubprocessError):
            report["status"] = "blocked_invalid_or_untrusted_evidence"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "eligible_for_manual_beta_review" or (not any(supplied) and not args.require_ready) else 1


if __name__ == "__main__":
    raise SystemExit(main())
