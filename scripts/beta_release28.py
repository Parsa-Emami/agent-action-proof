import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aap import release_governance as governance
from aap.canonical import CryptoUnavailable
from scripts import beta_readiness27a as readiness
from scripts import check_gh_version, coverage_gap28a, release

REPO = "Parsa-Emami/agent-action-proof"
BETA_VERSION = "0.1.0b1"
BETA_TAG = "v" + BETA_VERSION
WORKFLOWS = {"ci": ".github/workflows/ci.yml", "assessment": ".github/workflows/assessment27a.yml",
             "codeql": ".github/workflows/codeql.yml"}
REQUIRED_CHECKS = {"Local tests", "Dependency and secret checks"}


def require(condition):
    if not condition:
        raise ValueError("beta_release_blocked")


def command(*args):
    result = subprocess.run(args, cwd=ROOT, check=True, capture_output=True, text=True, timeout=180)
    require(len(result.stdout) <= 8 * 1024 * 1024)
    return result.stdout


def api(path):
    return json.loads(command("gh", "api", "repos/" + REPO + "/" + path))


def validate_run(value, run_id, workflow, commit):
    require(type(value) is dict and type(run_id) is int and run_id > 0 and value["id"] == run_id
            and value["path"].split("@", 1)[0] == WORKFLOWS[workflow]
            and value["head_sha"] == commit and value["head_branch"] == "main"
            and value["event"] in ("push", "workflow_dispatch")
            and value["status"] == "completed" and value["conclusion"] == "success"
            and value["repository"]["full_name"] == REPO
            and value["head_repository"]["full_name"] == REPO)


def validate_ruleset(value):
    require(value["name"] == "Protect main" and value["target"] == "branch"
            and value["enforcement"] == "active" and value["bypass_actors"] == []
            and value["conditions"]["ref_name"] == {"include": ["refs/heads/main"], "exclude": []})
    rules = {row["type"]: row for row in value["rules"]}
    require(len(rules) == len(value["rules"])
            and {"deletion", "non_fast_forward", "required_linear_history", "pull_request",
                 "required_status_checks"} <= set(rules))
    pr = rules["pull_request"]["parameters"]
    require(pr["dismiss_stale_reviews_on_push"] is True
            and pr["required_review_thread_resolution"] is True
            and set(pr["allowed_merge_methods"]) <= {"squash", "rebase"}
            and bool(pr["allowed_merge_methods"]))
    checks = rules["required_status_checks"]["parameters"]
    require(checks["strict_required_status_checks_policy"] is True
            and REQUIRED_CHECKS <= {row["context"] for row in checks["required_status_checks"]})


def check_dependency_policy(value):
    require(value["transitive_ci_review"] == "accepted" and value["advisory_status"] == "accepted")


def check_version(version, tag):
    require(version == BETA_VERSION and tag == BETA_TAG)


def download(run_id, name, directory):
    directory.mkdir()
    command("gh", "run", "download", str(run_id), "--repo", REPO,
            "--name", name, "--dir", str(directory))


def verify_assets(directory, version, commit, tree, epoch):
    result = governance.verify_directory(directory, version, commit, tree, epoch)
    require(result["content_verified"] is True)
    wheel, sdist = governance.names(version)
    release.verify_source(governance.read(directory / wheel), governance.read(directory / sdist), version, commit)
    for path in sorted(directory.iterdir()):
        command("gh", "attestation", "verify", str(path), "--repo", REPO,
                "--signer-workflow", REPO + "/.github/workflows/ci.yml", "--source-digest", commit,
                "--source-ref", "refs/heads/main", "--deny-self-hosted-runners")
    for name in (wheel, sdist):
        for predicate in ("https://cyclonedx.org/bom", "https://spdx.dev/Document/v2.3"):
            command("gh", "attestation", "verify", str(directory / name), "--repo", REPO,
                    "--signer-workflow", REPO + "/.github/workflows/ci.yml", "--source-digest", commit,
                    "--source-ref", "refs/heads/main", "--deny-self-hosted-runners", "--predicate-type", predicate)
    return {path.name: governance.sha(governance.read(path)) for path in sorted(directory.iterdir())}


def match_installations(raw, version, commit, hashes):
    """Bind the reviewed installation record to the exact attested packages."""
    installed = readiness.installed_packages(readiness.REVIEW["decode"](raw), commit, version)
    wheel, sdist = governance.names(version)
    require(installed == {"wheel": hashes.get(wheel), "sdist": hashes.get(sdist)})


def live_main(commit):
    require(api("branches/main")["commit"]["sha"] == commit)


def live_tag(tag, commit):
    obj = api("git/ref/tags/" + tag)["object"]
    if obj["type"] == "tag":
        obj = api("git/tags/" + obj["sha"])["object"]
    require(obj["type"] == "commit" and obj["sha"] == commit)


def verify_review(args, evidence, commit):
    read = readiness.REVIEW["read"]
    threats = readiness.REVIEW["decode"](read(ROOT / "spec/aap04/threat-register.json"))["risks"]
    defects = readiness.REVIEW["decode"](read(ROOT / "spec/aap27a/status.json"))["known_defects"]
    report = readiness.verify(commit, datetime.now(timezone.utc), read(args.root_key, 32), args.root_pin,
                              read(args.enrollment), read(args.enrollment_signature, 64),
                              read(args.review), read(args.review_signature, 64),
                              read(args.approval), read(args.approval_signature, 64),
                              evidence, [row["id"] for row in threats], defects,
                              {p.relative_to(ROOT).as_posix() for p in (ROOT / "aap").glob("*.py")})
    require(report["status"] == "eligible_for_manual_beta_review"
            and report["publication_authorized"] is False)
    return report


def draft_metadata(tag, expected_names, sizes, expected_notes):
    require(tag == BETA_TAG)
    value = json.loads(command("gh", "release", "view", tag, "--repo", REPO,
                               "--json", "tagName,isDraft,isPrerelease,name,body,assets"))
    require(value["tagName"] == tag and value["isDraft"] is True and value["isPrerelease"] is True
            and value["name"] == "AgentActionProof " + tag + " (Beta)"
            and value["body"].strip() == expected_notes.strip())
    rows = value["assets"]
    require(type(rows) is list and len(rows) == len(expected_names))
    require({row["name"] for row in rows} == set(expected_names))
    require(all(type(row["size"]) is int and row["size"] == sizes[row["name"]] for row in rows))
    return {"tag": tag, "draft": True, "prerelease": True,
            "asset_names": sorted(expected_names)}


def verify_remote_draft(tag, commit, assets, hashes):
    require(tag == BETA_TAG and set(hashes) == set(governance.names(BETA_VERSION)) |
            set(governance.DOCUMENTS) | {"integrity.json", "SHA256SUMS"})
    sizes = {name: len(governance.read(assets / name)) for name in hashes}
    notes = (ROOT / "docs/engineering/beta-release-notes.md").read_text(encoding="utf-8")
    live_main(commit)
    live_tag(tag, commit)
    first = draft_metadata(tag, hashes, sizes, notes)
    with tempfile.TemporaryDirectory(prefix="aap-beta-download-") as tmp:
        directory = Path(tmp)
        command("gh", "release", "download", tag, "--repo", REPO, "--pattern", "*", "--dir", str(directory))
        require({p.name for p in directory.iterdir()} == set(hashes))
        for name, digest in hashes.items():
            require(governance.sha(governance.read(directory / name)) == digest)
    require(draft_metadata(tag, hashes, sizes, notes) == first)
    live_main(commit)
    live_tag(tag, commit)
    return {**first, "downloaded_asset_hashes_verified": True, "asset_sha256": hashes,
            "publication_authorized": False}


def prepare(args):
    version, commit, tree, epoch = release.source()
    check_version(version, args.tag)
    require(not (args.create_draft and args.verify_draft))
    require(args.confirm_tag == args.tag if args.create_draft else args.confirm_tag is None)
    require(not release.git("status", "--porcelain", "--untracked-files=no"))
    require(release.git("rev-parse", "refs/remotes/origin/main") == commit)
    check_dependency_policy(json.loads((ROOT / "spec/aap23/dependency-policy.json").read_bytes()))
    require(check_gh_version.accepted(command("gh", "--version")))
    live_main(commit)
    validate_ruleset(api("rulesets/28073890"))
    runs = {"ci": args.ci_run, "assessment": args.assessment_run, "codeql": args.codeql_run}
    require(len(set(runs.values())) == 3)
    for workflow, run_id in runs.items():
        validate_run(api("actions/runs/" + str(run_id)), run_id, workflow, commit)
    with tempfile.TemporaryDirectory(prefix="aap-beta-") as tmp:
        work = Path(tmp)
        qa, cov, soak, assets = (work / name for name in ("qa", "coverage", "soak", "assets"))
        download(args.ci_run, "aap24-acceptance-evidence", qa)
        download(args.ci_run, "aap24-verified-python-distributions", assets)
        download(args.assessment_run, "aap27a-source-coverage", cov)
        download(args.assessment_run, "aap27a-long-soak", soak)
        evidence = {"acceptance.json": governance.read(qa / "acceptance.json"),
                    "portability.json": governance.read(qa / "portability.json"),
                    "source-coverage.json": governance.read(cov / "source-coverage.json"),
                    "long-soak.json": governance.read(soak / "long-soak.json")}
        cov_summary = readiness.REVIEW["decode"](evidence["source-coverage.json"])
        gap_report = coverage_gap28a.analyze(governance.read(cov / "raw.json"),
                     readiness.REVIEW["decode"](governance.read(cov / "tests.json")), cov_summary, commit,
                     {p.relative_to(ROOT).as_posix() for p in (ROOT / "aap").glob("*.py")})
        require(gap_report["floors_passed"]
                and readiness.REVIEW["decode"](governance.read(cov / "coverage-gaps.json")) == gap_report)
        review = verify_review(args, evidence, commit)
        hashes = verify_assets(assets, version, commit, tree, epoch)
        match_installations(evidence["portability.json"], version, commit, hashes)
        report = {"schema_version": "aap-beta-release-preflight/1", "source_commit": commit, "version": version,
                  "tag": args.tag, "status": "verified_manual_draft_candidate", "runs": runs,
                  "artifact_sha256": hashes, "review_sha256": review["review_sha256"],
                  "evidence_sha256": review["evidence_sha256"], "draft_created": False, "remote_draft_verified": False,
                  "coverage_floors_passed": True,
                  "publication_authorized": False, "production_certified": False}
        if args.create_draft:
            require(args.confirm_tag == args.tag)
            live_main(commit)
            live_tag(args.tag, commit)
            verify_review(args, evidence, commit)
            validate_ruleset(api("rulesets/28073890"))
            for path in assets.iterdir():
                require(governance.sha(governance.read(path)) == hashes[path.name])
            command("gh", "release", "create", args.tag, "--repo", REPO, "--verify-tag", "--draft",
                    "--prerelease", "--title", "AgentActionProof " + args.tag + " (Beta)",
                    "--notes-file", str(ROOT / "docs/engineering/beta-release-notes.md"),
                    *[str(assets / name) for name in sorted(hashes)])
            report["draft_created"] = True
        if args.create_draft or args.verify_draft:
            report["remote_draft"] = verify_remote_draft(args.tag, commit, assets, hashes)
            verify_review(args, evidence, commit)
            validate_ruleset(api("rulesets/28073890"))
            report["remote_draft_verified"] = True
            report["status"] = "verified_draft_prerelease"
        return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default=BETA_TAG)
    parser.add_argument("--output", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--create-draft", action="store_true")
    mode.add_argument("--verify-draft", action="store_true")
    parser.add_argument("--confirm-tag")
    for name in ("ci-run", "assessment-run", "codeql-run"):
        parser.add_argument("--" + name, type=int, required=True)
    for name in ("root-key", "enrollment", "enrollment-signature", "review", "review-signature",
                 "approval", "approval-signature"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--root-pin", required=True)
    args = parser.parse_args()
    try:
        require(not args.confirm_tag or args.create_draft)
        report = prepare(args)
        code = 0
    except (ValueError, TypeError, KeyError, OSError, CryptoUnavailable, subprocess.SubprocessError):
        report = {"schema_version": "aap-beta-release-preflight/1", "status": "blocked_or_unconfirmed",
                  "remote_draft_state": "unknown_check_manually" if args.create_draft or args.verify_draft else "not_checked",
                  "publication_authorized": False, "production_certified": False}
        code = 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
