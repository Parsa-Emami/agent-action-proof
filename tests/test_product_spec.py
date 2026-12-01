import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "spec" / "aap03"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def shape(value, schema, root):
    if "$ref" in schema:
        name = schema["$ref"].removeprefix("#/$defs/")
        shape(value, root["$defs"][name], root)
        return
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(value, dict):
            raise ValueError("object required")
        if not set(schema.get("required", ())) <= set(value):
            raise ValueError("missing required field")
        if schema.get("additionalProperties") is False and set(value) - set(schema["properties"]):
            raise ValueError("unknown property")
        for key, item in value.items():
            if key in schema["properties"]:
                shape(item, schema["properties"][key], root)
    elif kind == "array":
        if not isinstance(value, list):
            raise ValueError("array required")
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", 100000):
            raise ValueError("array bounds")
        if schema.get("uniqueItems") and len({json.dumps(x, sort_keys=True) for x in value}) != len(value):
            raise ValueError("duplicate array item")
        for item in value:
            shape(item, schema["items"], root)
    elif kind == "string":
        if not isinstance(value, str):
            raise ValueError("string required")
        if not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", 100000):
            raise ValueError("string bounds")
        if "pattern" in schema and re.fullmatch(schema["pattern"], value) is None:
            raise ValueError("pattern")
    elif kind == "integer":
        if type(value) is not int or not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            raise ValueError("integer required or out of bounds")
    elif kind == "boolean" and type(value) is not bool:
        raise ValueError("boolean required")
    if "const" in schema and value != schema["const"]:
        raise ValueError("constant mismatch")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError("enum mismatch")


class ProductSpecTests(unittest.TestCase):
    def test_requirements_traceability(self):
        requirements = load(SPEC / "requirements.json")["requirements"]
        criteria = load(SPEC / "acceptance.json")["criteria"]
        cases = {c["id"] for c in load(ROOT / "research/aap02/scenarios.json")["cases"]}
        self.assertEqual(len(requirements), 26)
        self.assertEqual(len({r["id"] for r in requirements}), 26)
        self.assertEqual(len({c["id"] for c in criteria}), 26)
        self.assertEqual({r["acceptance_id"] for r in requirements}, {c["id"] for c in criteria})
        for r in requirements:
            self.assertTrue(set(r["baseline_cases"]) <= cases)
            self.assertTrue(r["audit_ids"] and r["phases"])
            self.assertIn(r["id"], next(c["requirements"] for c in criteria if c["id"] == r["acceptance_id"]))
        self.assertTrue(all(c["status"] == "planned" for c in criteria))

    def test_input_example_structure_and_incomplete_evidence(self):
        schema = load(SPEC / "evidence.schema.json")
        sample = load(SPEC / "examples/evidence-incomplete.json")
        shape(sample, schema, schema)
        self.assertEqual(sample["events"][0]["type"], "requested")
        self.assertEqual(sample["proof_refs"], [])
        self.assertNotIn(sample["scope"]["checkpoint_proof_id"], {p["proof_id"] for p in sample["proof_refs"]})

    def test_unknown_field_and_wrong_boolean_rejected(self):
        schema = load(SPEC / "evidence.schema.json")
        sample = load(SPEC / "examples/evidence-incomplete.json")
        sample["trusted"] = True
        with self.assertRaises(ValueError):
            shape(sample, schema, schema)
        del sample["trusted"]
        sample["policy"]["rules"][0]["approval_required"] = "false"
        with self.assertRaises(ValueError):
            shape(sample, schema, schema)

    def test_report_example_and_status_codes(self):
        schema = load(SPEC / "report.schema.json")
        report = load(SPEC / "examples/report-incomplete.json")
        shape(report, schema, schema)
        self.assertEqual((report["status"], report["exit_code"], report["assurance"], report["coverage"]),
                         ("incomplete", 3, "unverified", "incomplete"))
        codes = {rule["if"]["properties"]["status"]["const"]: rule["then"]["properties"]["exit_code"]["const"]
                 for rule in schema["allOf"] if "exit_code" in rule["then"]["properties"]}
        self.assertEqual(codes, {"ok": 0, "findings": 1, "invalid_input": 2,
                                 "incomplete": 3, "operational_error": 4})
        ok_rule = schema["allOf"][0]["then"]["properties"]
        self.assertEqual(ok_rule["assurance"]["const"], "verified")
        self.assertEqual(ok_rule["coverage"]["const"], "complete")

    def test_discovery_not_fabricated(self):
        ledger = load(SPEC / "discovery-ledger.json")
        self.assertEqual(ledger["completed_sessions"], [])
        self.assertEqual(ledger["freeze_status"], "blocked")
        self.assertGreaterEqual(ledger["minimum_real_sessions"], 3)
