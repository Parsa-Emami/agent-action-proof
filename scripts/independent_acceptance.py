import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aap.canonical import CryptoUnavailable, verify_ed25519

TASKS = {"clean_install", "passing_fixture", "finding_fixture", "advisory_interpretation", "synthetic_lifecycle"}
REVIEW_DOMAINS = {"cryptography", "trust_boundaries", "api_sdk", "recovery", "supply_chain"}


def require(condition):
    if not condition:
        raise ValueError("independent_acceptance_rejected")


def read(path, limit=65536):
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= limit)
    raw = path.read_bytes()
    require(len(raw) <= limit)
    return raw


def decode(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result)
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=unique)


def validate_review(record, commit, threat_ids):
    require(type(record) is dict and set(record) == {"schema_version", "source_commit",
            "review_domains", "threats", "participants", "defects", "reviewer_attests_independence",
            "reviewer_attests_real_consented_sessions"})
    require(record["schema_version"] == "aap-independent-review/1" and record["source_commit"] == commit)
    require(record["reviewer_attests_independence"] is True
            and record["reviewer_attests_real_consented_sessions"] is True)
    require(record["review_domains"] == {name: "reviewed" for name in REVIEW_DOMAINS})
    threats = record["threats"]
    require(type(threats) is dict and set(threats) == set(threat_ids)
            and all(v in ("mitigated_with_evidence", "reviewed_residual_accepted") for v in threats.values()))
    participants = record["participants"]
    require(type(participants) is list and 3 <= len(participants) <= 100)
    aliases = set()
    for row in participants:
        require(type(row) is dict and set(row) == {"code", "consent", "tasks"})
        code = row["code"]
        require(type(code) is str and re.fullmatch(r"P[0-9]{3,6}", code) is not None
                and code not in aliases and row["consent"] is True)
        aliases.add(code)
        require(row["tasks"] == {name: "passed" for name in TASKS})
    defects = record["defects"]
    require(type(defects) is list and len(defects) <= 1000)
    ids = set()
    for row in defects:
        require(type(row) is dict and set(row) == {"id", "severity", "status"})
        identifier = row["id"]
        require(type(identifier) is str and re.fullmatch(r"D[0-9]{3,6}", identifier) is not None
                and identifier not in ids and row["severity"] in ("critical", "high", "medium", "low")
                and row["status"] in ("fixed_retested", "open", "reviewed_residual_accepted"))
        ids.add(identifier)
        if row["severity"] in ("critical", "high"):
            require(row["status"] == "fixed_retested")


def verify_review(raw, signature, public_key, commit, threat_ids):
    require(len(public_key) == 32 and len(signature) == 64)
    validate_review(decode(raw), commit, threat_ids)
    require(verify_ed25519(public_key, b"AAP/independent-review/1\x00" + raw, signature))
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-independent", action="store_true")
    parser.add_argument("--review", type=Path)
    parser.add_argument("--signature", type=Path)
    parser.add_argument("--reviewer-public-key", type=Path)
    args = parser.parse_args()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = {"schema_version": "aap-independent-gate/1", "source_commit": commit,
              "status": "external_review_required", "review_signature_verified": False,
              "independent_acceptance": False, "production_certified": False}
    supplied = (args.review, args.signature, args.reviewer_public_key)
    if any(supplied):
        try:
            require(all(supplied))
            threats = decode(read(ROOT / "spec/aap04/threat-register.json"))["risks"]
            raw = read(args.review, 60000)
            review_hash = verify_review(raw, read(args.signature, 64), read(args.reviewer_public_key, 32),
                                        commit, [row["id"] for row in threats])
            report.update(status="signed_review_verified_operator_trust_required",
                          review_signature_verified=True, review_sha256=review_hash)
        except (ValueError, TypeError, KeyError, OSError, RuntimeError, CryptoUnavailable):
            report["status"] = "invalid_external_review"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))
    if args.require_independent or report["status"] == "invalid_external_review":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
