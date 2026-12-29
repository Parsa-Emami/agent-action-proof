import argparse
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aap import release_governance as g
from aap.canonical import CryptoUnavailable
from scripts import beta_release28 as beta, beta_readiness27a as trust, coverage_gap28a as gaps
from scripts import rc_compatibility29 as compat

VERSION = "1.0.0"
TAG = "v" + VERSION
PRERELEASES = ("v0.1.0b1", "v1.0.0rc1")
CHECKS = {"real_beta_and_rc_feedback_reviewed", "all_critical_high_defects_fixed_retested",
          "independent_security_and_architecture_review_complete", "all_threats_reviewed",
          "supply_chain_and_licenses_reviewed", "actual_prerelease_upgrade_rollback_verified",
          "exact_stable_performance_and_soak_reviewed", "support_and_documentation_reviewed",
          "coverage_gaps_reviewed", "maintainer_approved_manual_draft"}


def require(condition):
    if not condition:
        raise ValueError("stable_release_blocked")


def expected_assets(version):
    return set(g.names(version)) | set(g.DOCUMENTS) | {"integrity.json", "SHA256SUMS"}


def validate_published(value, tag, assets):
    require(tag in PRERELEASES and value["tag_name"] == tag
            and value["draft"] is False and value["prerelease"] is True
            and type(value["published_at"]) is str and bool(value["published_at"]))
    rows = value["assets"]
    require(type(rows) is list and len(rows) == len(assets)
            and {row["name"] for row in rows} == set(assets))
    require(all(row["state"] == "uploaded" and type(row["size"]) is int
                and 0 < row["size"] <= g.MAX_ARTIFACT for row in rows))


def previous_release(tag, directory):
    version = tag[1:]
    expected = expected_assets(version)
    first = beta.api("releases/tags/" + tag)
    validate_published(first, tag, expected)
    commit = beta.release.git("rev-parse", tag + "^{commit}")
    require(re.fullmatch("[a-f0-9]{40}", commit))
    beta.live_tag(tag, commit)
    tree = beta.release.git("rev-parse", commit + "^{tree}")
    epoch = int(beta.release.git("show", "-s", "--format=%ct", commit))
    directory.mkdir()
    beta.command("gh", "release", "download", tag, "--repo", beta.REPO,
                 "--pattern", "*", "--dir", str(directory))
    hashes = beta.verify_assets(directory, version, commit, tree, epoch)
    require(set(hashes) == expected)
    second = beta.api("releases/tags/" + tag)
    validate_published(second, tag, expected)
    require(first["id"] == second["id"] and first["assets"] == second["assets"])
    beta.live_tag(tag, commit)
    return {"source_commit": commit, "asset_sha256": hashes}


def validate_approval(raw, sig, root, pin, now, commit, prereleases, evidence, assets, review_hash):
    require(trust.hex64(pin) and trust.sha(root) == pin)
    value = trust.signed(raw, sig, root, b"AAP/stable-acceptance/1")
    require(set(value) == {"schema_version", "source_commit", "version", "prereleases",
                          "evidence_sha256", "artifact_sha256", "review_sha256", "checks", "expires_at"}
            and value["schema_version"] == "aap-stable-acceptance/1" and value["source_commit"] == commit
            and value["version"] == VERSION and now < trust.instant(value["expires_at"])
            and value["prereleases"] == prereleases and value["evidence_sha256"] == evidence
            and value["artifact_sha256"] == assets and value["review_sha256"] == review_hash
            and trust.approved_checks(value["checks"], CHECKS))


def prepare(args):
    version, commit, tree, epoch = beta.release.source()
    require(version == VERSION)
    require(not beta.release.git("status", "--porcelain", "--untracked-files=no"))
    require(beta.release.git("rev-parse", "refs/remotes/origin/main") == commit)
    beta.live_main(commit)
    beta.validate_ruleset(beta.api("rulesets/28073890"))
    beta.check_dependency_policy(json.loads((ROOT / "spec/aap23/dependency-policy.json").read_bytes()))
    require(beta.check_gh_version.accepted(beta.command("gh", "--version")))
    runs = {"ci": args.ci_run, "assessment": args.assessment_run, "codeql": args.codeql_run}
    require(len(set(runs.values())) == 3)
    for workflow, run in runs.items():
        beta.validate_run(beta.api("actions/runs/" + str(run)), run, workflow, commit)
    with tempfile.TemporaryDirectory(prefix="aap-stable30-") as tmp:
        work = Path(tmp)
        previous = {tag: previous_release(tag, work / tag) for tag in PRERELEASES}
        require(previous[PRERELEASES[0]]["source_commit"] != previous[PRERELEASES[1]]["source_commit"])
        qa, cov, soak, assets, rc = (work / name for name in ("qa", "coverage", "soak", "assets", "rc"))
        beta.download(args.ci_run, "aap24-acceptance-evidence", qa)
        beta.download(args.ci_run, "aap24-verified-python-distributions", assets)
        beta.download(args.ci_run, "aap27-assessment-evidence", rc)
        beta.download(args.assessment_run, "aap27a-source-coverage", cov)
        beta.download(args.assessment_run, "aap27a-long-soak", soak)
        items = {"acceptance.json": g.read(qa / "acceptance.json"),
                 "portability.json": g.read(qa / "portability.json"),
                 "source-coverage.json": g.read(cov / "source-coverage.json"),
                 "long-soak.json": g.read(soak / "long-soak.json")}
        decode = trust.REVIEW["decode"]
        summary = decode(items["source-coverage.json"])
        expected = {p.relative_to(ROOT).as_posix() for p in (ROOT / "aap").glob("*.py")}
        gap = gaps.analyze(g.read(cov / "raw.json"), decode(g.read(cov / "tests.json")), summary, commit, expected)
        require(gap["floors_passed"] and decode(g.read(cov / "coverage-gaps.json")) == gap)
        independent = beta.verify_review(args, items, commit)
        require(decode(items["acceptance.json"])["test_count"] >= 302)
        raw_compat = g.read(rc / "rc-compatibility.json")
        transition = decode(raw_compat)
        require(transition["schema_version"] == "aap-rc-compatibility/1" and transition["source_commit"] == commit
                and transition["baseline_commit"] == compat.BASELINE and transition["contract_match"] is True
                and transition["offline_package_transition_passed"] is True
                and transition["production_certified"] is False)
        evidence = {**independent["evidence_sha256"], "rc-compatibility.json": g.sha(raw_compat),
                    "coverage-gaps.json": g.sha(g.read(cov / "coverage-gaps.json"))}
        hashes = beta.verify_assets(assets, version, commit, tree, epoch)
        require(set(hashes) == expected_assets(version))
        beta.match_installations(items["portability.json"], version, commit, hashes)
        read = trust.REVIEW["read"]
        validate_approval(read(args.stable_approval), read(args.stable_signature, 64),
                          read(args.root_key, 32), args.root_pin, datetime.now(timezone.utc), commit,
                          previous, evidence, hashes, independent["review_sha256"])
        beta.live_main(commit)
        beta.validate_ruleset(beta.api("rulesets/28073890"))
        return {"schema_version": "aap-stable-preflight/1", "source_commit": commit, "version": version,
                "status": "verified_evidence_manual_draft_review_required", "runs": runs,
                "prereleases": previous, "evidence_sha256": evidence, "artifact_sha256": hashes,
                "publication_authorized": False, "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--require-ready", action="store_true")
    for name in ("ci-run", "assessment-run", "codeql-run"):
        p.add_argument("--" + name, type=int)
    for name in ("root-key", "enrollment", "enrollment-signature", "review", "review-signature",
                 "approval", "approval-signature", "stable-approval", "stable-signature"):
        p.add_argument("--" + name, type=Path)
    p.add_argument("--root-pin")
    args = p.parse_args()
    _, commit, _, _ = beta.release.source()
    result = {"schema_version": "aap-stable-preflight/1", "source_commit": commit,
              "status": "blocked_external_acceptance_required", "publication_authorized": False,
              "production_certified": False}
    supplied = [v for k, v in vars(args).items() if k not in ("output", "require_ready")]
    code = int(args.require_ready)
    if any(v is not None for v in supplied):
        try:
            require(all(v is not None for v in supplied))
            result = prepare(args)
            code = 0
        except (ValueError, TypeError, KeyError, OSError, CryptoUnavailable, subprocess.SubprocessError):
            result["status"] = "blocked_invalid_or_unverified_evidence"
            code = 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
