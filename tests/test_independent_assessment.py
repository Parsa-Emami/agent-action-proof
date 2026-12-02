import json
import random
import unittest
from pathlib import Path

from aap.adapters import normalize
from aap.canonical import digest
from aap.contracts import ErrorCode, FoundationError, Limits, parse_object
from aap.sdk import ExitCode, Result

ROOT = Path(__file__).resolve().parents[1]


class AssessmentProperties(unittest.TestCase):
    def test_seeded_parser_roundtrip_and_key_order(self):
        rng = random.Random(27001)
        for _ in range(500):
            keys = ["k" + str(i) for i in range(rng.randint(1, 20))]
            values = {k: [rng.randint(-1000000, 1000000), None, bool(rng.randrange(2)),
                          "synthetic-" + str(rng.randrange(1000))] for k in keys}
            shuffled = keys[:]
            rng.shuffle(shuffled)
            other = {k: values[k] for k in shuffled}
            self.assertEqual(parse_object(json.dumps(values).encode()), values)
            self.assertEqual(parse_object(json.dumps(other).encode()), values)
            self.assertEqual(digest("arguments", values), digest("arguments", other))

    def test_seeded_malformed_input_corpus(self):
        rng = random.Random(27002)
        limits = Limits(max_bytes=4096, max_depth=12, max_nodes=1024)
        for _ in range(1000):
            payload = rng.randbytes(rng.randint(0, 128))
            with self.assertRaises(FoundationError):
                parse_object(b"!" + payload, limits)
        cases = [(b'{"x":1,"x":2}', ErrorCode.DUPLICATE_KEY),
                 (b'{"x":"\\ud800"}', ErrorCode.INVALID_UNICODE),
                 (b'{"x":NaN}', ErrorCode.INVALID_NUMBER),
                 (b'{"x":1.5}', ErrorCode.INVALID_NUMBER),
                 (b'{"x":' + b'[' * 15 + b'0' + b']' * 15 + b'}', ErrorCode.RESOURCE_LIMIT),
                 (b'{"x":"' + b'a' * 4096 + b'"}', ErrorCode.INPUT_TOO_LARGE)]
        for raw, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(FoundationError) as result:
                    parse_object(raw, limits)
                self.assertIs(result.exception.code, expected)
        for _ in range(500):
            raw = rng.randbytes(rng.randint(0, 128))
            try:
                parsed = parse_object(raw, limits)
            except FoundationError:
                continue
            self.assertIsInstance(parsed, dict)

    def test_adapter_target_mutations_reject(self):
        rng = random.Random(27003)
        for profile in ("local", "mcp", "openai", "anthropic", "langchain"):
            original = (ROOT / "spec/aap10/examples" / (profile + ".json")).read_bytes()
            for _ in range(100):
                data = json.loads(original)
                key = {"anthropic": "input", "langchain": "args"}.get(profile, "arguments")
                args = {"target": "synthetic-other-" + str(rng.randrange(100000))}
                data["call"][key] = json.dumps(args) if profile == "openai" else args
                with self.assertRaises(FoundationError):
                    normalize(json.dumps(data).encode(), profile)
            self.assertEqual(normalize(original, profile).tool, "read-record")

    def test_result_rejects_ambiguous_json(self):
        for raw in ('{"dispatch_authorized":true,"dispatch_authorized":false}',
                    '{"nested":{"dispatch_authorized":true,"dispatch_authorized":false}}',
                    '{"nested":{"a":1,"a":2}}'):
            with self.assertRaises(ValueError):
                Result("inspect", ExitCode.INCOMPLETE_OR_ADVISORY, "advisory", raw)
        self.assertFalse(Result("inspect", ExitCode.INCOMPLETE_OR_ADVISORY,
                                "advisory", '{"dispatch_authorized":false}').dispatch_authorized)
