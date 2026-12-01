import json
import sys
from pathlib import Path


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def build_manifest(upstream):
    if upstream.get("name") != "promptfoo" or upstream.get("version") != "0.126.0":
        raise ValueError("unexpected upstream version")
    if upstream.get("license") != "MIT":
        raise ValueError("unexpected upstream license")
    dependencies = upstream.get("dependencies", {})
    dev_dependencies = upstream.get("devDependencies", {})
    overrides = upstream.get("overrides")
    if not isinstance(overrides, dict):
        raise ValueError("missing upstream overrides")

    def resolve(value):
        if isinstance(value, dict):
            return {key: resolve(item) for key, item in value.items()}
        if not isinstance(value, str):
            raise ValueError("unsupported override")
        if value.startswith("$"):
            name = value[1:]
            if name not in dependencies and name not in dev_dependencies:
                raise ValueError("unresolved upstream dependency reference: " + name)
            return dependencies.get(name, dev_dependencies.get(name))
        return value

    return {
        "name": "aap02b-trial",
        "version": "0.0.0",
        "private": True,
        "dependencies": {"promptfoo": "0.126.0"},
        "overrides": resolve(overrides),
    }


def classify_gateway_log(raw):
    categories = {
        "security_configuration": ("SecurityConfigurationError", "known-weak/default value rejected",
                                   "placeholder", "AUTH_ENCRYPTION_SECRET"),
        "configuration_validation": ("ValidationError", "Invalid configuration"),
        "database": ("OperationalError", "alembic", "database is locked"),
        "missing_dependency": ("ModuleNotFoundError", "ImportError"),
        "startup_failure": ("Application startup failed", "Traceback"),
        "startup_complete": ("Application startup complete", "Uvicorn running"),
    }
    return {name: any(marker.lower() in raw.lower() for marker in markers)
            for name, markers in categories.items()}


def main():
    mode = sys.argv[1]
    if mode == "npm-manifest" and len(sys.argv) == 4:
        Path(sys.argv[3]).write_text(json.dumps(build_manifest(read(sys.argv[2])), indent=2) + "\n",
                                     encoding="utf-8")
    elif mode == "gateway-diagnostics" and len(sys.argv) == 2:
        raw = sys.stdin.read()
        print(json.dumps(classify_gateway_log(raw), sort_keys=True))
    else:
        raise SystemExit("unsupported operation")


if __name__ == "__main__":
    main()
