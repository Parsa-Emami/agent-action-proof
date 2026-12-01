import argparse
import sys
from pathlib import Path

from .reporting import diagnostic, render
from .verification import create_inspector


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
    try:
        args = parser.parse_args(argv)
    except CliError:
        print('{"assurance":"not_evaluated","code":"invalid_argument","coverage":"not_evaluated","exit_code":2,"findings":[],"schema_version":"aap-foundation-inspection/1","status":"invalid_input"}')
        print("aap:invalid_argument", file=sys.stderr)
        return 2
    result = create_inspector().inspect(args.input, args.config)
    print(render(result))
    diagnostic(result, sys.stderr)
    return result.exit_code
