import importlib.util
import unittest
from pathlib import Path


def load_helper():
    path = Path(__file__).resolve().parents[1] / "scripts" / "reference_recovery.py"
    spec = importlib.util.spec_from_file_location("reference_recovery", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


helper = load_helper()


class ReferenceRecoveryTests(unittest.TestCase):
    def test_exact_upstream_overrides(self):
        upstream = {
            "name": "promptfoo", "version": "0.126.0", "license": "MIT",
            "dependencies": {"ws": "^8.0.0"},
            "devDependencies": {"chokidar": "^4.0.0"},
            "overrides": {"mongoose": {"gcp-metadata": "^9.2.3"},
                          "engine.io": {"ws": "$ws"}, "nunjucks": {"chokidar": "$chokidar"}},
        }
        result = helper.build_manifest(upstream)
        self.assertEqual(result["dependencies"], {"promptfoo": "0.126.0"})
        self.assertEqual(result["overrides"]["mongoose"]["gcp-metadata"], "^9.2.3")
        self.assertEqual(result["overrides"]["engine.io"]["ws"], "^8.0.0")
        self.assertEqual(result["overrides"]["nunjucks"]["chokidar"], "^4.0.0")

    def test_unresolved_override_rejected(self):
        with self.assertRaises(ValueError):
            helper.build_manifest({"name": "promptfoo", "version": "0.126.0",
                                   "license": "MIT", "overrides": {"x": "$missing"}})

    def test_wrong_version_rejected(self):
        with self.assertRaises(ValueError):
            helper.build_manifest({"name": "promptfoo", "version": "latest", "license": "MIT"})

    def test_diagnostic_never_returns_log_text(self):
        raw = "SecurityConfigurationError: AUTH_ENCRYPTION_SECRET missing; secret-value-example"
        result = helper.classify_gateway_log(raw)
        self.assertTrue(result["security_configuration"])
        self.assertFalse(result["startup_complete"])
        self.assertTrue(all(type(value) is bool for value in result.values()))
