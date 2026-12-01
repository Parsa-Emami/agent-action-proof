import json
from typing import TextIO

from .domain import Inspection


def render(result: Inspection) -> str:
    return json.dumps({
        "schema_version": "aap-foundation-inspection/1",
        "status": result.status.value,
        "code": result.code.value,
        "exit_code": result.exit_code,
        "assurance": "not_evaluated",
        "coverage": "not_evaluated",
        "findings": [],
    }, sort_keys=True, separators=(",", ":"))


def diagnostic(result: Inspection, stream: TextIO) -> None:
    stream.write("aap:" + result.code.value + "\n")
