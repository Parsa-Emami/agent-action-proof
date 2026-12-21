import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import aap_build
from aap import __version__
from aap.release_governance import names, read, verify_packages

TARGETS = {"linux": "linux_runtime_candidate", "win32": "package_and_formats_only",
           "darwin": "package_and_formats_only"}
PROFILES = ("local", "mcp", "openai", "anthropic", "langchain")
CHECKS = ("offline_install", "metadata", "entrypoint", "adapter_formats", "reader_boundary")


def require(condition):
    if not condition:
        raise ValueError("portability_acceptance_failed")


def revision():
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=10).strip()


def run(args, cwd, expected=0):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("PIP_", "PYTHON"))}
    env.update({"PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1",
                "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PYTHONUTF8": "1"})
    result = subprocess.run([str(arg) for arg in args], cwd=cwd, env=env,
                            capture_output=True, text=True, encoding="utf-8", timeout=120)
    if result.returncode != expected:
        raise RuntimeError("portability command failed: " + result.stdout[-1000:] + result.stderr[-1000:])
    return result.stdout


PROBE = """
import json
import sys
from importlib.metadata import version, requires
from pathlib import Path
import aap
from aap.adapters import normalize
from aap.sdk import inspect
p = Path(sys.argv[1])
def require(condition):
    if not condition:
        raise ValueError('installed_probe_failed')
require(Path(aap.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()))
require(version('agent-action-proof') == aap.__version__ == sys.argv[2])
require(not requires('agent-action-proof'))
profiles = ('local', 'mcp', 'openai', 'anthropic', 'langchain')
for name in profiles:
    call = normalize((p / (name + '.json')).read_bytes(), name)
    require(call.tool == 'read-record' and call.arguments() == {'target': 'synthetic-record'})
report = inspect(p / 'incomplete.json').to_dict()
require(report['dispatch_authorized'] is False)
if sys.platform == 'linux':
    require(report['exit_code'] == 3 and report['report']['status'] == 'parsed_unverified')
else:
    require(report['exit_code'] == 4 and report['report']['code'] == 'unsupported_platform')
require(not {'aap.gateway', 'aap.persistence'} & sys.modules.keys())
print(json.dumps({'profiles': len(profiles), 'reader_exit': report['exit_code'], 'dispatch_authorized': False}))
"""


def execute(target):
    require(target in TARGETS and target == sys.platform and sys.version_info >= (3, 11))
    with tempfile.TemporaryDirectory(prefix="aap-portability-") as temp:
        work = Path(temp).resolve()
        require(not work.is_relative_to(ROOT))
        first, second, fixtures = (work / name for name in ("first", "second", "fixtures"))
        for directory in (first, second, fixtures):
            directory.mkdir()
        for directory in (first, second):
            aap_build.build_wheel(directory)
            aap_build.build_sdist(directory)
        wheel, = first.glob("*.whl")
        sdist, = first.glob("*.tar.gz")
        verify_packages(wheel.read_bytes(), sdist.read_bytes(), __version__)
        for artifact in (wheel, sdist):
            require(artifact.read_bytes() == (second / artifact.name).read_bytes())
        for profile in PROFILES:
            (fixtures / (profile + ".json")).write_bytes(
                (ROOT / "spec/aap10/examples" / (profile + ".json")).read_bytes())
        (fixtures / "incomplete.json").write_bytes(
            (ROOT / "spec/aap03/examples/evidence-incomplete.json").read_bytes())
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in fixtures.iterdir()}
        distributions = {}
        for kind, artifact in (("wheel", wheel), ("sdist", sdist)):
            environment = work / kind
            venv.EnvBuilder(with_pip=True).create(environment)
            if target == "win32":
                python, cli = environment / "Scripts/python.exe", environment / "Scripts/aap.exe"
            else:
                python, cli = environment / "bin/python", environment / "bin/aap"
            run([python, "-m", "pip", "install", "--no-index", "--no-deps", "--no-cache-dir", artifact], work)
            run([python, "-m", "pip", "check"], work)
            require(run([cli, "--version"], work).strip() == "aap " + __version__ + " (SDK API 1)")
            result = json.loads(run([python, "-I", "-c", PROBE, fixtures, __version__], work))
            require(result == {"profiles": 5, "reader_exit": 3 if target == "linux" else 4,
                               "dispatch_authorized": False})
            require(before == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in fixtures.iterdir()})
            distributions[kind] = {"sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                                   "checks": {name: "passed" for name in CHECKS},
                                   "reader_exit": result["reader_exit"]}
    return {"schema_version": "aap-portability-evidence/1", "source_commit": revision(),
            "version": __version__, "platform": target,
            "python": ".".join(str(v) for v in sys.version_info[:3]),
            "scope": TARGETS[target], "distributions": distributions,
            "reproducible_same_host": True, "cross_host_reproducibility": False,
            "full_nonlinux_runtime": False, "production_certified": False}


def validate(report, target, commit, version):
    require(type(report) is dict and set(report) == {"schema_version", "source_commit", "version",
            "platform", "python", "scope", "distributions", "reproducible_same_host",
            "cross_host_reproducibility", "full_nonlinux_runtime", "production_certified"})
    require(target in TARGETS and report["schema_version"] == "aap-portability-evidence/1"
            and report["source_commit"] == commit and report["version"] == version
            and report["platform"] == target and report["scope"] == TARGETS[target])
    python = report["python"]
    require(type(python) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", python) is not None
            and tuple(map(int, python.split("."))) >= (3, 11))
    require(report["reproducible_same_host"] is True and report["cross_host_reproducibility"] is False
            and report["full_nonlinux_runtime"] is False and report["production_certified"] is False)
    require(type(report["distributions"]) is dict and set(report["distributions"]) == {"wheel", "sdist"})
    for record in report["distributions"].values():
        require(type(record) is dict and set(record) == {"sha256", "checks", "reader_exit"})
        require(type(record["sha256"]) is str and re.fullmatch("[a-f0-9]{64}", record["sha256"]) is not None)
        require(record["checks"] == {name: "passed" for name in CHECKS})
        require(type(record["reader_exit"]) is int and record["reader_exit"] == (3 if target == "linux" else 4))


def match_linux_packages(directory, version, distributions):
    """Compare the retained candidate to the actual Linux installation inputs."""
    require(directory.is_dir() and not directory.is_symlink())
    wheel, sdist = (read(directory / name) for name in names(version))
    verify_packages(wheel, sdist, version)
    digests = {"wheel": hashlib.sha256(wheel).hexdigest(),
               "sdist": hashlib.sha256(sdist).hexdigest()}
    require(all(distributions[kind]["sha256"] == digest for kind, digest in digests.items()))
    return digests


def verify_reports(directory, commit, version, candidate=None):
    expected = {directory / ("aap26-portability-" + target) / "report.json": target for target in TARGETS}
    require(directory.is_dir() and not directory.is_symlink())
    require(set(directory.iterdir()) == {path.parent for path in expected})
    require(type(commit) is str and re.fullmatch(r"[a-f0-9]{40}", commit) is not None)
    results = {}
    for path, target in expected.items():
        require(path.parent.is_dir() and not path.parent.is_symlink()
                and set(path.parent.iterdir()) == {path})
        raw = read(path, 16384)
        def unique(pairs):
            result = {}
            for key, value in pairs:
                require(key not in result)
                result[key] = value
            return result
        report = json.loads(raw, object_pairs_hook=unique)
        validate(report, target, commit, version)
        results[target] = {"scope": report["scope"], "sha256": hashlib.sha256(raw).hexdigest()}
        if target == "linux" and candidate is not None:
            results[target]["installed_package_sha256"] = match_linux_packages(
                candidate, version, report["distributions"])
    return {"schema_version": "aap-portability-acceptance/1", "source_commit": commit,
            "version": version, "status": "bounded_matrix_passed", "platforms": results,
            "production_certified": False}


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--target", choices=TARGETS)
    mode.add_argument("--verify-root", type=Path)
    parser.add_argument("--match-directory", type=Path, help="Match both Linux installation inputs to this candidate")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.target and args.match_directory is not None:
        parser.error("--match-directory requires --verify-root")
    report = (execute(args.target) if args.target else
              verify_reports(args.verify_root, revision(), __version__, args.match_directory))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
