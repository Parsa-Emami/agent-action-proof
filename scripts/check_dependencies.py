import ast
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

DEPENDENCY_MANIFESTS = re.compile(
    r"(?i)(pyproject\.toml|setup\.(py|cfg)|requirements.*\.(txt|in)|Pipfile(\.lock)?|"
    r"poetry\.lock|uv\.lock|pdm\.lock|package(-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|"
    r"go\.(mod|sum)|pom\.xml|Cargo\.(toml|lock)|Gemfile(\.lock)?|build\.gradle(\.kts)?|"
    r"gradle\.lockfile|composer\.(json|lock)|Dockerfile.*|Containerfile.*|.*\.whl)"
)
PINNED_ACTION = re.compile(r"^\s*(?:-\s*)?uses:\s+[-\w.]+/[-\w./]+@[0-9a-f]{40}\s*$")


def tracked_files():
    result = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True, text=True)
    return [Path(name) for name in result.stdout.split("\0") if name]


def main():
    paths = tracked_files()
    first_party = {path.stem for path in paths if len(path.parts) == 1 and path.suffix == ".py"}
    packages = {path.parts[0] for path in paths if len(path.parts) == 2 and path.name == "__init__.py"}
    allowed = sys.stdlib_module_names | first_party | packages
    test_modules = {path.stem for path in paths if len(path.parts) == 2
                    and path.parent.as_posix() == "tests" and path.name.startswith("test_")
                    and path.suffix == ".py"}
    policy=json.loads(Path('spec/aap23/dependency-policy.json').read_text())
    reviewed=set(policy['allowed_actions'])
    errors = []
    for path in paths:
        if path == Path("pyproject.toml"):
            config = tomllib.loads(path.read_text(encoding="utf-8"))
            if (config.get("build-system") != {"requires": [], "build-backend": "aap_build", "backend-path": ["."]}
                    or config.get("project", {}).get("dependencies") != []
                    or "optional-dependencies" in config.get("project", {})):
                errors.append("pyproject.toml: unreviewed dependency or build backend")
        elif DEPENDENCY_MANIFESTS.fullmatch(path.name):
            errors.append(f"{path}: review the dependency and add lockfile-based advisory scanning")
        if path.suffix == ".py":
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"), filename=str(path))):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    local_test = (path.parent.as_posix() == "tests" and name in test_modules)
                    if name and name.partition(".")[0] not in allowed and not local_test:
                        errors.append(f"{path}:{node.lineno}: unreviewed dependency {name}")
        if path.parent.as_posix() == ".github/workflows":
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.match(r"^\s*(?:-\s*)?uses\s*:", line):
                    if not PINNED_ACTION.fullmatch(line) or line.split("uses:",1)[1].strip() not in reviewed:
                        errors.append(f"{path}:{number}: action not approved at exact commit")
                if re.match(r"^\s*pull_request_target\s*:",line):
                    errors.append(f"{path}:{number}: privileged PR trigger not allowed")
    result = subprocess.run([sys.executable, "scripts/check_architecture.py"], capture_output=True, text=True)
    if result.returncode:
        errors.append(result.stdout + result.stderr)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("No third-party runtime dependencies. Workflow action references are commit-pinned.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
