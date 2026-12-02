import argparse
import dis
import json
import subprocess
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SELECTED = (
    "test_independent_assessment.AssessmentProperties",
    "test_foundation.ParserTests",
    "test_policy.PolicyTests.test_seeded_exact_match_properties",
    "test_crypto_evidence.EvidenceCryptoTests.test_tampering",
    "test_gateway.GatewayTests.test_receipt_failure_is_nonretryable",
    "test_hardening.ClaimTests.test_independent_prefix_rejects_restored_store_before_effect",
)


def key(code):
    return (code.co_qualname, code.co_firstlineno, code.co_code)


def code_objects(code):
    yield code
    for value in code.co_consts:
        if isinstance(value, types.CodeType):
            yield from code_objects(value)


class Coverage:
    def __init__(self, root):
        self.files = {}
        for path in sorted((root / "aap").glob("*.py")):
            lines, branches = set(), set()
            code_map = {}
            for code in code_objects(compile(path.read_text(encoding="utf-8"), str(path), "exec")):
                identifier = key(code)
                instructions = list(dis.get_instructions(code))
                lines.update(line for _, line in dis.findlinestarts(code) if line and line > 0)
                targets = {}
                for left, right in zip(instructions, instructions[1:]):
                    if (left.opname.startswith(("POP_JUMP", "JUMP_IF")) or left.opname == "FOR_ITER") and isinstance(left.argval, int):
                        targets[left.offset] = {left.argval, right.offset}
                        branches.update((identifier, left.offset, target) for target in targets[left.offset])
                code_map[identifier] = targets
            self.files[str(path)] = {"lines": lines, "branches": branches, "map": code_map,
                                     "hit_lines": set(), "hit_branches": set()}

    def trace(self, frame, event, arg):
        data = self.files.get(frame.f_code.co_filename)
        if data is None or event != "call":
            return None
        identifier = key(frame.f_code)
        targets = data["map"].get(identifier)
        if targets is None:
            return None
        frame.f_trace_opcodes = bool(targets)
        previous = None

        def local(f, kind, value):
            nonlocal previous
            if kind == "line":
                data["hit_lines"].add(f.f_lineno)
            elif kind == "opcode":
                offset = f.f_lasti
                if previous is not None and offset in targets.get(previous, ()):
                    data["hit_branches"].add((identifier, previous, offset))
                previous = offset
            return local
        return local

    def report(self):
        rows = []
        for path, data in self.files.items():
            lines = data["lines"]
            hit = lines & data["hit_lines"]
            rows.append({"file": Path(path).name, "line_total": len(lines), "line_hit": len(hit),
                         "uncovered_lines": sorted(lines - hit),
                         "conditional_edge_total": len(data["branches"]),
                         "conditional_edge_hit": len(data["branches"] & data["hit_branches"])})
        return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(ROOT / "tests"))
    coverage = Coverage(ROOT)
    frame = sys._getframe()
    previous_opcodes = frame.f_trace_opcodes
    frame.f_trace_opcodes = True
    sys.settrace(coverage.trace)
    try:
        suite = unittest.defaultTestLoader.loadTestsFromNames(SELECTED)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
    finally:
        sys.settrace(None)
        frame.f_trace_opcodes = previous_opcodes
    rows = coverage.report()
    totals = {k: sum(row[k] for row in rows)
              for k in ("line_total", "line_hit", "conditional_edge_total", "conditional_edge_hit")}
    passed = (result.wasSuccessful() and not result.skipped and result.testsRun >= 10
              and totals["line_hit"] > 0 and totals["conditional_edge_hit"] > 0)
    report = {"schema_version": "aap-bounded-coverage/1",
              "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "python": sys.version.split()[0], "selection": list(SELECTED), "tests_run": result.testsRun,
              "passed": passed, "scope": "selected_tests_main_thread_only",
              "branch_metric": "conditional_bytecode_edges_not_full_source_branch_coverage",
              "totals": totals, "files": rows, "production_certified": False}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(totals, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
