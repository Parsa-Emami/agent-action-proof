import argparse
import sys
from pathlib import Path

from .reporting import diagnostic, render, render_policy, render_identity, identity_exit
from .verification import create_inspector, assess_file, assess_identity_file


class CliError(Exception):
    pass


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise CliError()


def main(argv: list[str] | None = None) -> int:
    parser = SafeParser(prog="aap", description="Experimental bounded input inspection; no security verdict.")
    commands = parser.add_subparsers(dest="command", required=True)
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
    try:
        args = parser.parse_args(argv)
    except CliError:
        print('{"assurance":"not_evaluated","code":"invalid_argument","coverage":"not_evaluated","exit_code":2,"findings":[],"schema_version":"aap-foundation-inspection/1","status":"invalid_input"}')
        print("aap:invalid_argument", file=sys.stderr)
        return 2
    if args.command == "verify-identity":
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
