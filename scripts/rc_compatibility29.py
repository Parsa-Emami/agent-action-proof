import argparse
import ast
import hashlib
import json
import subprocess
import sys
import tempfile
import venv
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import aap_build
from aap import __version__
from aap import release_governance as g
from scripts.package_acceptance import run

BASELINE = "12d8117c163ec832ee07dff290f06a279b6f45f3"
SCHEMAS = ("spec/aap16/sdk-result.schema.json", "spec/aap17/openapi.json")
VERSIONS = ("0.1.0b1", "1.0.0rc1", "0.1.0b1")
FILES = g.PACKAGE_FILES | {"README.md", "LICENSE", "NOTICE", "aap_build.py", "pyproject.toml"}


def require(condition):
    if not condition:
        raise ValueError("rc_compatibility_rejected")


def git_file(commit, path):
    return subprocess.check_output(["git", "show", commit + ":" + path], cwd=ROOT, timeout=15)


def sdk_contract(raw):
    tree = ast.parse(raw)
    nodes = {node.name: node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    assignments = {target.id: node.value for node in tree.body if isinstance(node, ast.Assign)
                   for target in node.targets if isinstance(target, ast.Name)}
    exports = ast.literal_eval(assignments["__all__"])
    result = {"exports": exports, "version": ast.literal_eval(assignments["API_VERSION"]),
              "schema": ast.literal_eval(assignments["SCHEMA_VERSION"])}
    for name in ("inspect", "policy", "identity", "approval", "evidence", "replay", "risk"):
        node = nodes[name]
        result[name] = [ast.dump(node.args), ast.dump(node.returns)]
    for name in ("Result", "ReplayFiles", "ExitCode"):
        node = nodes[name]
        result[name] = [ast.dump(n) for n in node.body if isinstance(n, (ast.AnnAssign, ast.Assign))]
        result[name] += [[n.name, ast.dump(n.args), ast.dump(n.returns) if n.returns else None]
                         for n in node.body if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")]
    return result


def check_contracts():
    require(sdk_contract(git_file(BASELINE, "aap/sdk.py")) == sdk_contract((ROOT / "aap/sdk.py").read_bytes()))
    for name in SCHEMAS:
        require(json.loads(git_file(BASELINE, name)) == json.loads((ROOT / name).read_bytes()))


def build(source, output, version, baseline):
    source.mkdir()
    output.mkdir()
    for name in sorted(FILES):
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = git_file(BASELINE, name) if baseline and name != "aap_build.py" else (ROOT / name).read_bytes()
        if name in ("pyproject.toml", "aap/__init__.py"):
            old_version = "0.1.0.dev26" if baseline else __version__
            raw = raw.replace(old_version.encode(), version.encode())
        if name == "pyproject.toml" and baseline:
            raw = raw.replace(b'license-files = ["LICENSE"]', b'license-files = ["LICENSE", "NOTICE"]')
        target.write_bytes(raw)
    with patch.object(aap_build, "ROOT", source):
        wheel = aap_build.build_wheel(output)
        sdist = aap_build.build_sdist(output)
    g.verify_packages((output / wheel).read_bytes(), (output / sdist).read_bytes(), version)
    return output / wheel


def exercise():
    check_contracts()
    with tempfile.TemporaryDirectory(prefix="aap-rc29-") as temp:
        work = Path(temp)
        beta = build(work / "beta", work / "beta-dist", VERSIONS[0], True)
        rc = build(work / "rc", work / "rc-dist", VERSIONS[1], False)
        fixture = work / "fixture.json"
        fixture.write_bytes((ROOT / "spec/aap03/examples/evidence-incomplete.json").read_bytes())
        before = hashlib.sha256(fixture.read_bytes()).hexdigest()
        env = work / "env"
        venv.EnvBuilder(with_pip=True).create(env)
        python, cli = env / "bin/python", env / "bin/aap"
        reports = []
        for version, wheel in zip(VERSIONS, (beta, rc, beta)):
            run([python, "-m", "pip", "install", "--no-index", "--no-deps", "--force-reinstall", wheel], work)
            run([python, "-m", "pip", "check"], work)
            require(run([python, "-c", "import aap; print(aap.__version__)"], work).strip() == version)
            report = json.loads(run([cli, "report", "inspect", "--input", fixture], work, expected=3))
            require(report["dispatch_authorized"] is False and report["api_version"] == "1")
            require(hashlib.sha256(fixture.read_bytes()).hexdigest() == before)
            reports.append(report)
        require(reports[0] == reports[1] == reports[2])
    return {"schema_version": "aap-rc-compatibility/1", "source_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(), "baseline_commit": BASELINE,
            "versions": list(VERSIONS), "contract_match": True, "offline_package_transition_passed": True,
            "scope": "synthetic_baseline_packages_read_only_fixture_no_live_store",
            "actual_published_beta_tested": False, "production_certified": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    result = exercise()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
