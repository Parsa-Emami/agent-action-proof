import argparse
import sys
import json
from pathlib import Path

from .reporting import diagnostic, render, render_policy, render_identity, identity_exit, render_approval, approval_exit
from .verification import create_inspector, assess_file, assess_identity_file, load_approval_inputs, load_approval_configs, approval_error, assess_approval_at


class CliError(Exception):
    pass


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise CliError()


def _main(argv: list[str] | None = None) -> int:
    parser = SafeParser(prog="aap", description="Experimental bounded input inspection; no security verdict.", epilog="Optional prefix: --telemetry-format json|jsonl|prometheus (stderr; report and local gateway operations). Serve API uses --telemetry.")
    from . import sdk
    parser.add_argument("--version", action="version", version="aap 0.1.0.dev22 (SDK API 1)")
    commands = parser.add_subparsers(dest="command", required=True)
    service = commands.add_parser("serve-api", help="Opt-in local read-only verification service")
    service.add_argument("--config", required=True, type=Path)
    service.add_argument("--port", type=int, default=8765)
    service.add_argument("--telemetry", action="store_true", help="Enable local process-memory telemetry")
    service.add_argument("--dashboard", action="store_true", help="Enable local read-only browser workspace")
    trace = commands.add_parser("dashboard-trace", help="Redacted signed journal projection")
    for flag in ("bundle", "scope", "attestation", "evidence-trust", "anchor"):
        trace.add_argument("--" + flag, required=True, type=Path)
    report = commands.add_parser("report", help="Versioned advisory SDK reports")
    operations = report.add_subparsers(dest="operation", required=True)
    for name in ("inspect", "policy", "identity", "approval", "evidence", "replay", "risk"):
        operation = operations.add_parser(name)
        operation.add_argument("--format", choices=("json", "text", "audit-json", "markdown", "html", "sarif", "manifest"), default="json")
        flags = {"inspect": ("input",), "policy": ("input",),
                 "identity": ("input", "trust", "proof"),
                 "approval": ("input", "trust", "approval-trust", "proof", "grant"),
                 "evidence": ("snapshot", "attestation", "evidence-trust", "anchor"),
                 "replay": ("bundle", "scope", "attestation", "evidence-trust", "anchor"),
                 "risk": ("bundle", "scope", "attestation", "evidence-trust", "anchor")}[name]
        for flag in flags:
            operation.add_argument("--" + flag, type=Path, required=True)
        if name in ("inspect", "policy"):
            operation.add_argument("--config", type=Path)
        if name == "policy":
            operation.add_argument("--expected-revision", required=True)
            operation.add_argument("--expected-digest", required=True)
        if name in ("identity", "approval"):
            operation.add_argument("--request-id", required=True)
            operation.add_argument("--reference-time", required=True)
    simreport = commands.add_parser("report-simulation", help="Import unverified synthetic report")
    simreport.add_argument("--input", required=True, type=Path)
    simreport.add_argument("--format", choices=("audit-json","markdown","html","sarif","manifest"), default="audit-json")
    diff = commands.add_parser("compare-reports", help="Compare unverified audit report summaries")
    diff.add_argument("--before", required=True, type=Path)
    diff.add_argument("--after", required=True, type=Path)
    integrity = commands.add_parser("verify-report-manifest", help="Check a report against a separately retained content digest")
    for flag in ("input","manifest"):
        integrity.add_argument("--"+flag, required=True, type=Path)
    integrity.add_argument("--expected-digest", required=True)
    inspect = commands.add_parser("inspect", help="Parse a draft evidence document without verifying it")
    inspect.add_argument("--input", required=True, type=Path)
    inspect.add_argument("--config", type=Path)
    policy = commands.add_parser("evaluate-policy", help="Evaluate policy claims without authorizing dispatch")
    policy.add_argument("--input", required=True, type=Path)
    policy.add_argument("--expected-revision", required=True)
    policy.add_argument("--expected-digest", required=True)
    policy.add_argument("--config", type=Path)
    identity = commands.add_parser("verify-identity", help="Verify a local identity chain; no dispatch authorization")
    identity.add_argument("--input", required=True, type=Path)
    identity.add_argument("--trust-config", required=True, type=Path)
    identity.add_argument("--proof", required=True, type=Path)
    identity.add_argument("--request-id", required=True)
    identity.add_argument("--reference-time", required=True)
    for name in ("verify-approval", "consume-approval", "init-approval-store", "refresh-approval-store"):
        command = commands.add_parser(name, help="Local experimental approval operation; no dispatch")
        command.add_argument("--trust-config", required=True, type=Path)
        command.add_argument("--approval-trust", required=True, type=Path)
        if name != "verify-approval":
            command.add_argument("--store", required=True, type=Path)
        if name in ("verify-approval", "consume-approval"):
            command.add_argument("--input", required=True, type=Path)
            command.add_argument("--proof", required=True, type=Path)
            command.add_argument("--approval", required=True, type=Path)
            command.add_argument("--request-id", required=True)
        if name == "verify-approval":
            command.add_argument("--reference-time", required=True)
    gateway = commands.add_parser("mcp-stdio", help="One prebound synthetic MCP session; no external tools")
    for flag in ("input", "trust-config", "approval-trust", "proof", "approval", "store"):
        gateway.add_argument("--" + flag, required=True, type=Path)
    gateway.add_argument("--request-id", required=True)
    gateway.add_argument("--journal-anchor", type=Path)
    audit = commands.add_parser("export-journal", help="Export local audit evidence; never a verified security verdict")
    audit.add_argument("--store", required=True, type=Path)
    reconcile = commands.add_parser("reconcile-journal", help="Mark pending local outcomes unknown; operator must stop all gateway processes")
    reconcile.add_argument("--store", required=True, type=Path)
    reconcile.add_argument("--confirm-quiescent", required=True, action="store_true")
    crypto = commands.add_parser("verify-evidence", help="Verify externally anchored evidence")
    source = crypto.add_mutually_exclusive_group(required=True)
    source.add_argument("--snapshot", type=Path)
    source.add_argument("--store", type=Path)
    for flag in ("attestation", "evidence-trust", "anchor"):
        crypto.add_argument("--" + flag, required=True, type=Path)
    replay = commands.add_parser("replay", help="Offline reconstruction using separately pinned historical inputs")
    for flag in ("bundle", "scope", "attestation", "evidence-trust", "anchor"):
        replay.add_argument("--" + flag, required=True, type=Path)
    risk = commands.add_parser("assess-risk", help="Assess risk from freshly verified historical evidence; advisory only")
    for flag in ("bundle", "scope", "attestation", "evidence-trust", "anchor"):
        risk.add_argument("--" + flag, required=True, type=Path)
    simulation = commands.add_parser("simulate", help="Run fixed local synthetic security scenarios from the trusted checkout")
    select_scenario = simulation.add_mutually_exclusive_group()
    select_scenario.add_argument("--scenario")
    select_scenario.add_argument("--list", action="store_true")
    commands.add_parser("list-adapters", help="List fixed synthetic adapter capabilities")
    agent = commands.add_parser("run-agent", help="Run one synthetic agent call through the gateway")
    agent.add_argument("--adapter", required=True, choices=("local", "mcp", "openai", "anthropic", "langchain"))
    for flag in ("agent-call", "input", "trust-config", "approval-trust", "proof", "approval", "store"):
        agent.add_argument("--" + flag, required=True, type=Path)
    agent.add_argument("--request-id", required=True)
    agent.add_argument("--journal-anchor", type=Path)
    try:
        args = parser.parse_args(argv)
    except CliError:
        print('{"assurance":"not_evaluated","code":"invalid_argument","coverage":"not_evaluated","exit_code":2,"findings":[],"schema_version":"aap-foundation-inspection/1","status":"invalid_input"}')
        print("aap:invalid_argument", file=sys.stderr)
        return 2
    if args.command == "serve-api":
        from .optional_interfaces import serve_api
        return serve_api(args.config, args.port, dashboard=args.dashboard, telemetry=args.telemetry)
    if args.command == "dashboard-trace":
        from .verification import dashboard_trace_files
        result = dashboard_trace_files(args.bundle, args.scope, args.attestation, args.evidence_trust, args.anchor)
        print(json.dumps(result, sort_keys=True, separators=(",", ":")))
        return result["exit_code"]
    if args.command == "report":
        if args.operation == "inspect":
            result = sdk.inspect(args.input, config=args.config)
        elif args.operation == "policy":
            result = sdk.policy(args.input, expected_revision=args.expected_revision,
                                expected_digest=args.expected_digest, config=args.config)
        elif args.operation == "identity":
            result = sdk.identity(args.input, trust=args.trust, proof=args.proof,
                                  request_id=args.request_id, reference_time=args.reference_time)
        elif args.operation == "approval":
            result = sdk.approval(args.input, trust=args.trust, approval_trust=args.approval_trust,
                                  proof=args.proof, grant=args.grant, request_id=args.request_id,
                                  reference_time=args.reference_time)
        elif args.operation == "evidence":
            result = sdk.evidence(args.snapshot, attestation=args.attestation,
                                  evidence_trust=args.evidence_trust, anchor=args.anchor)
        else:
            inputs = sdk.ReplayFiles(args.bundle, args.scope, args.attestation, args.evidence_trust, args.anchor)
            result = sdk.replay(inputs) if args.operation == "replay" else sdk.risk(inputs)
        try:
            print(result.to_json() if args.format == "json" else result.to_text() if args.format == "text" else result.to_audit(args.format))
        except (ValueError, TypeError, KeyError):
            print('{"status":"report_unavailable","exit_code":4,"dispatch_authorized":false}')
            return 4
        return int(result.exit_code)
    if args.command in ("report-simulation","compare-reports","verify-report-manifest"):
        from .contracts import parse_object, read_regular_file, FoundationError
        from .reporting import audit_simulation, export_audit, compare_audits, verify_report_manifest
        try:
            if args.command == "report-simulation":
                print(export_audit(audit_simulation(parse_object(read_regular_file(args.input))),args.format))
            elif args.command=="verify-report-manifest":
                result=verify_report_manifest(parse_object(read_regular_file(args.input)),
                    parse_object(read_regular_file(args.manifest)),args.expected_digest)
                print(json.dumps(result,sort_keys=True,separators=(",",":")))
                return 3 if result["content_matches"] else 1
            else:
                print(json.dumps(compare_audits(parse_object(read_regular_file(args.before)),
                                                parse_object(read_regular_file(args.after))),sort_keys=True,separators=(",",":")))
            return 3
        except (ValueError, TypeError, KeyError, FoundationError):
            print('{"status":"invalid_report","exit_code":2,"dispatch_authorized":false}')
            return 2
    if args.command == "reconcile-journal":
        try:
            from .persistence import reconcile_journal
            count = reconcile_journal(args.store, confirmed_quiescent=args.confirm_quiescent)
            print(json.dumps({"schema_version": "aap-journal-reconciliation/1", "marked_unknown": count,
                              "independently_verified": False, "dispatch_authorized": False}, sort_keys=True))
            return 3
        except Exception:
            print('{"status":"operational_error","independently_verified":false}')
            return 4
    if args.command == "simulate":
        import subprocess
        root = Path(__file__).resolve().parents[1]
        if not all((root / path).is_file() for path in ("security_simulation.py", "spec/aap15/scenarios.json", "tests/test_simulation.py")):
            print('{"status":"source_checkout_required","exit_code":4,"dispatch_authorized":false}')
            return 4
        command = [sys.executable, "-I", "-B", str(root / "security_simulation.py")]
        if args.list:
            command.append("--list")
        elif args.scenario is not None:
            command.append("--scenario=" + args.scenario)
        try:
            result = subprocess.run(command, cwd=Path(__file__).resolve().parents[1],
                                    env={"LANG":"C","LC_ALL":"C","PATH":"/usr/bin:/bin"},
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=190)
            if result.returncode in (0, 1, 2, 4) and len(result.stdout) <= 131072:
                print(result.stdout.rstrip())
                return result.returncode
        except (OSError, subprocess.SubprocessError):
            pass
        print('{"status":"operational_error","exit_code":4,"dispatch_authorized":false}')
        return 4
    if args.command == "assess-risk":
        from .verification import risk_files
        report = risk_files(args.bundle, args.scope, args.attestation, args.evidence_trust, args.anchor)
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return report["exit_code"]
    if args.command == "replay":
        from .verification import replay_files
        report = replay_files(args.bundle, args.scope, args.attestation, args.evidence_trust, args.anchor)
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))
        return report["exit_code"]
    if args.command == "verify-evidence":
        try:
            from .verification import verify_evidence_files
            if args.store:
                from .persistence import export_journal
                snapshot = export_journal(args.store)
            else:
                snapshot = None
            report = verify_evidence_files(args.snapshot, args.attestation, args.evidence_trust, args.anchor, snapshot)
            print(json.dumps(report, sort_keys=True))
            return 3 if report["snapshot_integrity_verified"] else 4 if report["status"] == "operational_error" else 1
        except Exception:
            print('{"status":"operational_error","snapshot_integrity_verified":false,"dispatch_authorized":false}')
            return 4
    if args.command == "export-journal":
        try:
            from .persistence import export_journal
            report = export_journal(args.store)
            if report["assessment"]["status"] == "invalid":
                report.pop("events", None)
            print(json.dumps(report, sort_keys=True))
            return 1 if report["assessment"]["status"] == "invalid" else 3
        except Exception:
            print('{"status":"operational_error","independently_verified":false}')
            return 4
    if args.command == "list-adapters":
        from .adapters import capabilities
        print(json.dumps({"schema_version": "aap-adapter-registry/1", "adapters": capabilities()}, sort_keys=True))
        return 0
    if args.command == "run-agent":
        return run_agent(args)
    if args.command == "mcp-stdio":
        try:
            from .gateway import Gateway, serve
            inputs, fingerprint = load_approval_inputs(args.input, args.trust_config, args.approval_trust,
                                                       args.proof, args.approval)
            return serve(Gateway(inputs, fingerprint, args.store, args.request_id, journal_pin=_load_pin(args.journal_anchor)), sys.stdin.fileno(), sys.stdout)
        except Exception:
            print("aap:gateway_failed", file=sys.stderr)
            return 4
    if args.command in ("verify-approval", "consume-approval", "init-approval-store", "refresh-approval-store"):
        try:
            if args.command in ("init-approval-store", "refresh-approval-store"):
                from .persistence import initialize, refresh
                fingerprint, actor, human = load_approval_configs(args.trust_config, args.approval_trust)
                operation = initialize if args.command == "init-approval-store" else refresh
                assessment = operation(args.store, fingerprint, actor, human)
            else:
                inputs, fingerprint = load_approval_inputs(args.input, args.trust_config, args.approval_trust,
                                                           args.proof, args.approval)
                if args.command == "verify-approval":
                    assessment = assess_approval_at(inputs, args.request_id, args.reference_time)
                else:
                    from .persistence import consume
                    assessment = consume(args.store, fingerprint, inputs.claim(),
                                         lambda now: inputs.assess(args.request_id, now))
            print(render_approval(assessment))
            return approval_exit(assessment)
        except Exception as exc:
            result = approval_error(exc)
    elif args.command == "verify-identity":
        assessment, error = assess_identity_file(args.input, args.trust_config, args.proof,
                                                 args.request_id, args.reference_time)
        if error is None:
            print(render_identity(assessment))
            return identity_exit(assessment)
        result = error
    elif args.command == "evaluate-policy":
        assessment, error = assess_file(args.input, args.expected_revision, args.expected_digest, args.config)
        if error is None:
            print(render_policy(assessment))
            return 3
        result = error
    else:
        result = create_inspector().inspect(args.input, args.config)
    print(render(result))
    diagnostic(result, sys.stderr)
    return result.exit_code


def run_agent(args):
    from .adapters import normalize, CALL_LIMITS
    from .contracts import FoundationError, read_regular_file
    from .domain import AdapterReceipt
    from .gateway import AgentSession, Gateway, LocalTransport, StdioTransport
    try:
        call = normalize(read_regular_file(args.agent_call, CALL_LIMITS), args.adapter)
        if args.adapter == "mcp":
            import subprocess
            command = [sys.executable, "-E", "-s", "-B", "-m", "aap", "mcp-stdio"]
            for flag in ("input", "trust-config", "approval-trust", "proof", "approval", "request-id", "store"):
                value = getattr(args, flag.replace("-", "_"))
                if flag != "request-id":
                    value = str(value.absolute())
                command.extend(["--" + flag, value])
            if args.journal_anchor is not None:
                command.extend(["--journal-anchor", str(args.journal_anchor.absolute())])
            process = subprocess.Popen(command, cwd=Path(__file__).resolve().parents[1],
                                       env={"LANG": "C", "LC_ALL": "C"},
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, close_fds=True)
            transport = StdioTransport(process)
        else:
            inputs, fingerprint = load_approval_inputs(args.input, args.trust_config, args.approval_trust,
                                                       args.proof, args.approval)
            transport = LocalTransport(Gateway(inputs, fingerprint, args.store, args.request_id, source_adapter=args.adapter, journal_pin=_load_pin(args.journal_anchor)))
        receipt = AgentSession(transport).run(call)
    except FoundationError as exc:
        error = approval_error(exc)
        receipt = AdapterReceipt(args.adapter, "invalid_input" if error.exit_code == 2 else "outcome_unconfirmed",
                                 "input_rejected")
    except Exception:
        receipt = AdapterReceipt(args.adapter, "outcome_unconfirmed", "adapter_failure")
    print(json.dumps({"schema_version": "aap-adapter-receipt/1", "adapter": receipt.adapter,
                      "status": receipt.status, "reason": receipt.reason, "receipt": receipt.receipt,
                      "exit_code": receipt.exit_code, "external_effects": False,
                      "independently_verified": False}, sort_keys=True))
    return receipt.exit_code



def _load_pin(path):
    if path is None:
        return None
    from .contracts import read_regular_file, parse_object, Limits
    import re
    limits=Limits(max_bytes=4096,max_nodes=32,max_depth=4)
    anchor=parse_object(read_regular_file(path,limits,private=True),limits)
    if (set(anchor)!={"schema_version","journal_id","index","sequence","head","checkpoint_digest"}
            or anchor["schema_version"]!="aap-external-anchor/1"
            or type(anchor["sequence"]) is not int or not 1<=anchor["sequence"]<=10000
            or type(anchor["index"]) is not int or not 1<=anchor["index"]<=64
            or type(anchor["journal_id"]) is not str or not re.fullmatch("[A-Za-z0-9_-]{1,128}",anchor["journal_id"])
            or any(type(anchor[key]) is not str or not re.fullmatch("sha256:[a-f0-9]{64}",anchor[key])
                   for key in ("head","checkpoint_digest"))):
        raise ValueError("invalid_anchor")
    return anchor["sequence"], anchor["head"]


def _restrict_worker():
    import ctypes
    import os
    import resource
    if sys.platform != "linux":
        raise ValueError("unsupported worker platform")
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(38,1,0,0,0)!=0 or libc.prctl(39,0,0,0,0)!=1:
        raise OSError("no_new_privs unavailable")
    for key, ceiling in ((resource.RLIMIT_CORE,0),(resource.RLIMIT_AS,512*1024*1024),
                         (resource.RLIMIT_CPU,40),(resource.RLIMIT_NOFILE,64),
                         (resource.RLIMIT_FSIZE,2*1024*1024)):
        soft,hard=resource.getrlimit(key)
        target=min(v for v in (ceiling,soft,hard) if v!=resource.RLIM_INFINITY)
        resource.setrlimit(key,(target,target))
    os.umask(0o077)


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "--internal-verification-worker":
        if len(arguments)<2 or arguments[1] not in ("report","dashboard-trace"):
            return 2
        try:
            _restrict_worker()
        except (OSError,ValueError,ImportError):
            return 4
        return _main(arguments[1:])
    if not arguments or arguments[0] != "--telemetry-format":
        return _main(arguments)
    if len(arguments)<3 or arguments[1] not in ("json","jsonl","prometheus") or arguments[2]=="serve-api":
        print("aap:invalid_telemetry_option",file=sys.stderr)
        return 2
    from .telemetry import Collector, collect
    collector = Collector()
    with collect(collector):
        try:
            return _main(arguments[2:])
        finally:
            try:
                if arguments[1]=="prometheus":
                    sys.stderr.write(collector.prometheus())
                elif arguments[1]=="jsonl":
                    sys.stderr.write(collector.logs())
                else:
                    sys.stderr.write(json.dumps(collector.snapshot(),sort_keys=True,separators=(",",":"))+"\n")
            except Exception:
                pass
