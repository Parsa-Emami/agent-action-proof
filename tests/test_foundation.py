import importlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch

from aap.contracts import ErrorCode, FoundationError, Limits, parse_config, parse_evidence, parse_object, read_regular_file
from aap.domain import ClaimedAction, Inspection, InspectionStatus
from aap.reporting import render
from aap.verification import Inspector

ROOT = Path(__file__).resolve().parents[1]
VALID = b'{"schema_version":"1.0-draft"}'
LINUX_READER = hasattr(os, "O_PATH") and os.path.isdir("/proc/self/fd")


class ParserTests(unittest.TestCase):
    def assert_code(self, raw, code, limits=Limits()):
        with self.assertRaises(FoundationError) as caught:
            parse_object(raw, limits)
        self.assertIs(caught.exception.code, code)

    def test_strict_valid_object(self):
        self.assertEqual(parse_evidence(VALID)["schema_version"], "1.0-draft")
        self.assertEqual(parse_object(b'{"a":[true,null,-9007199254740991,9007199254740991]}')["a"][2], -9007199254740991)

    def test_duplicate_keys_in_nested_objects(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":{"a":1,"a":2}}', b'{"x":1,"\\u0078":2}'):
            with self.subTest(raw=raw):
                self.assert_code(raw, ErrorCode.DUPLICATE_KEY)

    def test_numbers_reject_nonfinite_floats_and_unsafe_integers(self):
        for token in (b'NaN', b'Infinity', b'-Infinity', b'1.0', b'1e2', b'9007199254740992', b'-9007199254740992', b'9' * 1000):
            with self.subTest(token=token[:30]):
                self.assert_code(b'{"x":' + token + b'}', ErrorCode.INVALID_NUMBER)

    def test_invalid_encoding_and_unicode(self):
        self.assert_code(b'{"x":"\xff"}', ErrorCode.INVALID_ENCODING)
        for raw in (b'{"x":"\\ud800"}', b'{"\\udfff":1}'):
            self.assert_code(raw, ErrorCode.INVALID_UNICODE)
        self.assertEqual(parse_object(b'{"x":"\\ud83d\\ude00"}')["x"], "\U0001f600")

    def test_invalid_json_and_root(self):
        for raw in (b'{', b'{"a":1,}', b'{"a":1} trailing', b'}'):
            self.assert_code(raw, ErrorCode.INVALID_JSON)
        for raw in (b'[]', b'null', b'true', b'1'):
            self.assert_code(raw, ErrorCode.INVALID_ROOT)

    def test_limits_and_exact_boundary(self):
        self.assertEqual(parse_object(b'{}', Limits(max_bytes=2)), {})
        self.assert_code(b'{} ', ErrorCode.INPUT_TOO_LARGE, Limits(max_bytes=2))
        self.assertEqual(parse_object(b'{"x":[]}', Limits(max_depth=2)), {"x": []})
        self.assert_code(b'{"x":[[]]}', ErrorCode.RESOURCE_LIMIT, Limits(max_depth=2))
        self.assert_code(b'{"x":[1,2,3]}', ErrorCode.RESOURCE_LIMIT, Limits(max_container_items=2))
        self.assert_code(b'{"x":"abcd"}', ErrorCode.RESOURCE_LIMIT, Limits(max_string_chars=3))
        self.assert_code(b'{"a":1}', ErrorCode.RESOURCE_LIMIT, Limits(max_nodes=2))
        self.assertEqual(parse_object(b'{"x":"[\\\"{}]"}', Limits(max_depth=1))["x"], '["{}]')

    def test_version_and_config(self):
        for raw in (b'{}', b'{"schema_version":1}', b'{"schema_version":"1.0"}'):
            with self.assertRaises(FoundationError) as caught:
                parse_evidence(raw)
            self.assertIs(caught.exception.code, ErrorCode.UNSUPPORTED_VERSION)
        config = b'{"schema_version":"aap-foundation-config/1","limits":{"max_depth":2}}'
        self.assertEqual(parse_config(config).max_depth, 2)
        for item in ({"max_depth":33}, {"max_depth":True}, {"max_bytes":0}, {"unknown":1}):
            raw = json.dumps({"schema_version":"aap-foundation-config/1","limits":item}).encode()
            with self.assertRaises(FoundationError):
                parse_config(raw)


@unittest.skipUnless(LINUX_READER, "Linux descriptor reader required")
class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_regular_file_and_size(self):
        path = self.root / "evidence.json"
        path.write_bytes(VALID)
        self.assertEqual(read_regular_file(path), VALID)
        with self.assertRaises(FoundationError) as caught:
            read_regular_file(path, Limits(max_bytes=2))
        self.assertIs(caught.exception.code, ErrorCode.INPUT_TOO_LARGE)

    def test_reject_symlink_directory_fifo_and_device(self):
        path = self.root / "evidence.json"
        path.write_bytes(VALID)
        link = self.root / "link"
        link.symlink_to(path)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for candidate in (link, fifo, self.root, Path("/dev/null")):
            with self.subTest(candidate=candidate):
                with self.assertRaises(FoundationError) as caught:
                    read_regular_file(candidate)
                self.assertIs(caught.exception.code, ErrorCode.INPUT_NOT_REGULAR)

    def test_missing_path_sanitized(self):
        with self.assertRaises(FoundationError) as caught:
            read_regular_file(self.root / "private-secret-marker")
        self.assertIs(caught.exception.code, ErrorCode.INPUT_IO)
        self.assertNotIn("private-secret-marker", str(caught.exception))

    def test_growth_during_read_is_bounded(self):
        path = self.root / "mutable"
        path.write_bytes(b"ab")
        actual = os.read

        def grow(fd, size):
            with path.open("ab") as handle:
                handle.write(b"cd")
            return actual(fd, size)

        with patch("aap.contracts.os.read", side_effect=grow):
            with self.assertRaises(FoundationError) as caught:
                read_regular_file(path, Limits(max_bytes=3))
        self.assertIs(caught.exception.code, ErrorCode.INPUT_TOO_LARGE)

    def test_mutation_detected(self):
        path = self.root / "mutable"
        path.write_bytes(b"ab")
        actual = os.read
        changed = False

        def mutate(fd, size):
            nonlocal changed
            if not changed:
                path.write_bytes(b"cd")
                changed = True
            return actual(fd, size)

        with patch("aap.contracts.os.read", side_effect=mutate):
            with self.assertRaises(FoundationError) as caught:
                read_regular_file(path)
        self.assertIs(caught.exception.code, ErrorCode.INPUT_CHANGED)


class FoundationTests(unittest.TestCase):
    def test_claimed_domain_frozen_not_verified(self):
        action = ClaimedAction(*["synthetic"] * 8)
        with self.assertRaises(FrozenInstanceError):
            action.actor_id = "different"

    def test_injected_reader_and_no_success_verdict(self):
        result = Inspector(reader=lambda path, limits: VALID).inspect(Path("unused"))
        self.assertEqual(result.status, InspectionStatus.PARSED_UNVERIFIED)
        self.assertEqual(result.exit_code, 3)
        self.assertEqual(json.loads(render(result))["assurance"], "not_evaluated")

    def test_injected_error_and_logging_redacted(self):
        def fail(path, limits):
            raise RuntimeError("private-secret-marker")
        result = Inspector(reader=fail).inspect(Path("private-path"))
        self.assertEqual(result, Inspection(InspectionStatus.OPERATIONAL_ERROR, ErrorCode.INTERNAL_ERROR))
        self.assertNotIn("private", render(result))

    def test_reserved_modules_have_no_runtime_capability(self):
        for name in ("canonical","trust","policy","approval","persistence","evidence","gateway","adapters","optional_interfaces","release_governance"):
            module = importlib.import_module("aap." + name)
            self.assertIs(module.AVAILABLE, False)

    def test_offline_imports_and_cli(self):
        result = subprocess.run([sys.executable, "-c", "import sys; import aap.cli; assert 'aap.gateway' not in sys.modules; assert 'aap.adapters' not in sys.modules; assert 'aap.persistence' not in sys.modules"], cwd=ROOT, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([sys.executable, "-m", "aap", "inspect", "--unknown", "private-secret-marker"], cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("private-secret-marker", result.stdout + result.stderr)

    @unittest.skipUnless(LINUX_READER, "Linux descriptor reader required")
    def test_cli_real_incomplete_fixture_and_legacy_compatibility(self):
        result = subprocess.run([sys.executable, "-m", "aap", "inspect", "--input", "spec/aap03/examples/evidence-incomplete.json", "--config", "examples/foundation-config.json"], cwd=ROOT, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "parsed_unverified")
        for fixture, expected in (("pass.json", 0), ("finding.json", 1)):
            result = subprocess.run([sys.executable, "check.py", "examples/" + fixture], cwd=ROOT, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, expected)

    def test_architecture_guard_rejects_illegal_imports(self):
        spec = importlib.util.spec_from_file_location("architecture_guard", ROOT / "scripts/check_architecture.py")
        guard = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(guard)
        modules = {"verification", "gateway", "contracts"}
        for source in ("from .gateway import x", "import aap.gateway", "from aap import gateway", "import socket", "__import__('aap.gateway')", "from .. import x"):
            self.assertTrue(guard.check_source("verification", source, {"contracts"}, modules), source)
        self.assertFalse(guard.check_source("verification", "from .contracts import Limits", {"contracts"}, modules))
