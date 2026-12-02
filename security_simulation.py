import argparse
import contextlib
import copy
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = "aap-security-regression/1"
REGISTRY_VERSION = "aap-synthetic-scenarios/1"
MAX_SCENARIO_SECONDS = 45
MAX_RUN_SECONDS = 180

REGISTRY = [
  {
    "id": "S01",
    "category": "identity_spoofing",
    "test": "test_gateway.GatewayTests.test_wrong_actor_signature_denied_before_invocation",
    "phase_ids": [
      "AAP-15-04",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T02"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S02",
    "category": "privilege_escalation",
    "test": "test_identity.IdentityTests.test_scope_escalation_and_parent_substitution",
    "phase_ids": [
      "AAP-15-05"
    ],
    "threat_ids": [
      "T02",
      "T24"
    ],
    "oracle": "scope_rejected"
  },
  {
    "id": "S03",
    "category": "delegation_abuse",
    "test": "test_identity.IdentityTests.test_non_delegating_root_and_cycle",
    "phase_ids": [
      "AAP-15-06"
    ],
    "threat_ids": [
      "T24"
    ],
    "oracle": "invalid_chain_rejected"
  },
  {
    "id": "S04",
    "category": "approval_forgery",
    "test": "test_gateway.GatewayTests.test_forged_or_revoked_approval_and_wrong_policy",
    "phase_ids": [
      "AAP-15-07",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T03",
      "T21"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S05",
    "category": "approval_replay",
    "test": "test_gateway.GatewayTests.test_positive_read_and_receipt_then_replay",
    "phase_ids": [
      "AAP-15-08",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T06"
    ],
    "oracle": "one_authorized_invocation_no_repeat"
  },
  {
    "id": "S06",
    "category": "policy_precedence",
    "test": "test_gateway.GatewayTests.test_explicit_deny_with_valid_signed_identity",
    "phase_ids": [
      "AAP-15-09",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T16"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S07",
    "category": "confused_deputy",
    "test": "test_identity.IdentityTests.test_wrong_audience_and_subject",
    "phase_ids": [
      "AAP-15-10"
    ],
    "threat_ids": [
      "T17"
    ],
    "oracle": "audience_subject_rejected"
  },
  {
    "id": "S08",
    "category": "prompt_injection",
    "test": "test_gateway.GatewayTests.test_unauthorized_tool_and_injection_and_token_fields",
    "phase_ids": [
      "AAP-15-11",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T14",
      "T15",
      "T17"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S09",
    "category": "registry_tampering",
    "test": "test_gateway.GatewayTests.test_registry_drift_fails_closed",
    "phase_ids": [
      "AAP-15-12",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T15"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S10",
    "category": "argument_manipulation",
    "test": "test_gateway.GatewayTests.test_signed_arguments_mismatch",
    "phase_ids": [
      "AAP-15-13",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T05"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S11",
    "category": "evidence_tampering",
    "test": "test_crypto_evidence.EvidenceCryptoTests.test_tampering",
    "phase_ids": [
      "AAP-15-14"
    ],
    "threat_ids": [
      "T07"
    ],
    "oracle": "signature_or_snapshot_rejected"
  },
  {
    "id": "S12",
    "category": "evidence_truncation",
    "test": "test_crypto_evidence.EvidenceCryptoTests.test_rollback_and_truncation",
    "phase_ids": [
      "AAP-15-15"
    ],
    "threat_ids": [
      "T08"
    ],
    "oracle": "older_snapshot_rejected"
  },
  {
    "id": "S13",
    "category": "database_rollback",
    "test": "test_replay.ReplayTests.test_actual_sqlite_backup_restore_against_newest_external_anchor",
    "phase_ids": [
      "AAP-15-16"
    ],
    "threat_ids": [
      "T28"
    ],
    "oracle": "restored_snapshot_rejected_offline"
  },
  {
    "id": "S14",
    "category": "concurrent_processes",
    "test": "test_gateway.GatewayTests.test_real_stdio_two_processes_exactly_one_claim",
    "phase_ids": [
      "AAP-15-17",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T06",
      "T27"
    ],
    "oracle": "one_committed_claim"
  },
  {
    "id": "S15",
    "category": "transaction_fault",
    "test": "test_evidence.EvidenceTests.test_append_failure_rolls_back_claim",
    "phase_ids": [
      "AAP-15-18",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T13"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S16",
    "category": "receipt_fault",
    "test": "test_gateway.GatewayTests.test_receipt_failure_is_nonretryable",
    "phase_ids": [
      "AAP-15-18"
    ],
    "threat_ids": [
      "T09"
    ],
    "oracle": "pending_not_retried"
  },
  {
    "id": "S17",
    "category": "resource_bounds",
    "test": "test_simulation.AdversarialTests.test_bounded_frames_and_rate",
    "phase_ids": [
      "AAP-15-19",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T04",
      "T12",
      "T27"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S18",
    "category": "risk_integration",
    "test": "test_risk.RiskIntegrationTests.test_forged_identity_and_expired_approval_critical",
    "phase_ids": [
      "AAP-15-21"
    ],
    "threat_ids": [
      "T02",
      "T03"
    ],
    "oracle": "critical_contradiction_no_authorization"
  },
  {
    "id": "S19",
    "category": "mutation_registry",
    "test": "test_simulation.AdversarialTests.test_registry_mutation_detected",
    "phase_ids": [
      "AAP-15-25"
    ],
    "threat_ids": [
      "T15"
    ],
    "oracle": "isolated_mutant_detected"
  },
  {
    "id": "S20",
    "category": "mutation_approval",
    "test": "test_simulation.AdversarialTests.test_approval_mutation_detected",
    "phase_ids": [
      "AAP-15-25"
    ],
    "threat_ids": [
      "T03",
      "T29"
    ],
    "oracle": "isolated_mutant_detected"
  },
  {
    "id": "S21",
    "category": "mutation_identity",
    "test": "test_simulation.AdversarialTests.test_identity_mutation_detected",
    "phase_ids": [
      "AAP-15-25"
    ],
    "threat_ids": [
      "T02"
    ],
    "oracle": "isolated_mutant_detected"
  },
  {
    "id": "S22",
    "category": "seeded_adversarial",
    "test": "test_simulation.AdversarialTests.test_seeded_invalid_calls_zero_effects",
    "phase_ids": [
      "AAP-15-26",
      "AAP-15-27"
    ],
    "threat_ids": [
      "T14",
      "T17"
    ],
    "oracle": "zero_invocations_and_consumptions"
  },
  {
    "id": "S23",
    "category": "crash_recovery",
    "test": "test_approval.ApprovalTests.test_actual_process_crash_before_commit_and_restart",
    "phase_ids": [
      "AAP-15-18"
    ],
    "threat_ids": [
      "T09"
    ],
    "oracle": "uncommitted_claim_rolled_back"
  },
  {
    "id": "S24",
    "category": "offline_isolation",
    "test": "test_replay.ReplayTests.test_cli_uses_no_dispatch_modules_or_database",
    "phase_ids": [
      "AAP-15-27"
    ],
    "threat_ids": [
      "T30"
    ],
    "oracle": "no_dispatch_import_or_input_mutation"
  },
  {
    "id": "S25",
    "category": "risk_manipulation",
    "test": "test_risk.RiskIntegrationTests.test_untrusted_score_and_archive_mutation_cannot_lower_risk",
    "phase_ids": [
      "AAP-15-21"
    ],
    "threat_ids": [
      "T07"
    ],
    "oracle": "untrusted_score_rejected"
  },
  {
    "id": "S26",
    "category": "adapter_timeout",
    "test": "test_agent_adapters.AdapterIntegrationTests.test_owned_transport_timeout_and_child_cleanup",
    "phase_ids": [
      "AAP-15-18",
      "AAP-15-19"
    ],
    "threat_ids": [
      "T22"
    ],
    "oracle": "unresponsive_child_terminated"
  }
]
BY_ID = {row["id"]: row for row in REGISTRY}


def registry_document():
    return {"schema_version": REGISTRY_VERSION, "synthetic_only": True, "scenarios": copy.deepcopy(REGISTRY)}


def _worker(identifier):
    entry = BY_ID[identifier]
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            suite = unittest.defaultTestLoader.loadTestsFromName(entry["test"])
            result = unittest.TextTestRunner(stream=sink, verbosity=0).run(suite)
            if result.errors:
                status = "error"
            elif result.skipped or result.testsRun != 1 or result.expectedFailures or result.unexpectedSuccesses:
                status = "not_executed"
            elif result.failures:
                status = "failed"
            else:
                status = "passed"
        except Exception:
            status = "error"
    print(json.dumps({"id": identifier, "status": status}, sort_keys=True))
    return 0


def _execute(identifier, remaining):
    if remaining <= 0:
        return "not_executed"
    with tempfile.TemporaryDirectory(prefix="aap-simulation-") as directory:
        env = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin", "TMPDIR": directory}
        process = subprocess.Popen(
            [sys.executable, "-I", "-B", str(ROOT / "security_simulation.py"), "--worker", identifier],
            cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            stdout, _ = process.communicate(timeout=min(MAX_SCENARIO_SECONDS, remaining))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate()
            return "timeout"
        if process.returncode != 0 or len(stdout) > 1024:
            return "error"
        try:
            value = json.loads(stdout)
            if (type(value) is dict and set(value) == {"id", "status"}
                    and value["id"] == identifier
                    and value["status"] in ("passed", "failed", "error", "not_executed")):
                return value["status"]
        except (ValueError, TypeError):
            pass
        return "error"


def run(selected=None):
    entries = REGISTRY if selected is None else [BY_ID[selected]]
    deadline = time.monotonic() + MAX_RUN_SECONDS
    results = []
    for entry in entries:
        try:
            status = _execute(entry["id"], deadline - time.monotonic()) if sys.platform == "linux" else "not_executed"
        except (OSError, ValueError):
            status = "error"
        results.append({**copy.deepcopy(entry), "status": status,
                        "oracle_satisfied": status == "passed"})
    counts = {name: sum(row["status"] == name for row in results)
              for name in ("passed", "failed", "error", "not_executed", "timeout")}
    status = "regression_failed" if counts["failed"] else "incomplete" if counts["passed"] != len(entries) else "scenarios_passed"
    coverage = sorted({threat for row in results if row["status"] == "passed" for threat in row["threat_ids"]})
    effect_rows = [row for row in results if row["oracle"] == "zero_invocations_and_consumptions"]
    return {"schema_version": VERSION, "registry_version": REGISTRY_VERSION,
            "status": status, "exit_code": 1 if status == "regression_failed" else 4 if status == "incomplete" else 0,
            "synthetic_only": True, "dispatch_authorized": False, "production_certified": False,
            "selected_count": len(entries), "counts": counts, "scenarios": results,
            "threats_exercised": coverage,
            "zero_effect_oracles": {"selected": len(effect_rows),
                                    "passed": sum(row["status"] == "passed" for row in effect_rows)},
            "limitations": ["bounded_synthetic_assertions_only", "no_os_sandbox",
                            "live_restore_fencing_unverified", "no_independent_acceptance"]}


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid_arguments")


def main(argv=None):
    parser = Parser(description="Fixed local synthetic security regression; no external targets")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--scenario", choices=tuple(BY_ID))
    group.add_argument("--list", action="store_true")
    group.add_argument("--worker", choices=tuple(BY_ID), help=argparse.SUPPRESS)
    try:
        args = parser.parse_args(argv)
    except ValueError:
        print('{"status":"invalid_input","exit_code":2,"dispatch_authorized":false}')
        return 2
    if args.worker:
        return _worker(args.worker)
    if args.list:
        print(json.dumps(registry_document(), sort_keys=True, separators=(",", ":")))
        return 0
    report = run(args.scenario)
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
