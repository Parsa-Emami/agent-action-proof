import csv
import hashlib
import base64
import json
import os
import subprocess
import sys
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(args, cwd, expected=0):
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "PIP_CONFIG_FILE": os.devnull,
           "PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env, capture_output=True, text=True, timeout=90)
    if result.returncode != expected:
        raise RuntimeError("package acceptance failed: " + result.stdout[-2000:] + result.stderr[-2000:])
    return result.stdout


def main():
    with tempfile.TemporaryDirectory(prefix="aap-package-") as temp:
        work = Path(temp)
        dist = work / "dist"
        dist.mkdir()
        run([sys.executable,"-c","import aap_build,sys; aap_build.build_wheel(sys.argv[1]); aap_build.build_sdist(sys.argv[1])",dist], ROOT)
        wheel, = dist.glob("*.whl")
        sdist, = dist.glob("*.tar.gz")
        second = work / "repeat"
        second.mkdir()
        run([sys.executable,"-c","import aap_build,sys; aap_build.build_wheel(sys.argv[1]); aap_build.build_sdist(sys.argv[1])",second], ROOT)
        for artifact in (wheel, sdist):
            assert artifact.read_bytes() == (second / artifact.name).read_bytes()
        with zipfile.ZipFile(wheel) as archive:
            record, = [name for name in archive.namelist() if name.endswith("/RECORD")]
            rows = list(csv.reader(archive.read(record).decode().splitlines()))
            assert {row[0] for row in rows} == set(archive.namelist())
            assert len(rows) == len(archive.namelist())
            for name, checksum, size in rows:
                if name == record:
                    assert not checksum and not size
                    continue
                raw = archive.read(name)
                assert checksum == "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
                assert len(raw) == int(size)
            assert not any(name.startswith(("tests/", "spec/")) or name.endswith("security_simulation.py") for name in archive.namelist())
        fixture = work / "fixture.json"
        fixture.write_bytes((ROOT / "spec/aap03/examples/evidence-incomplete.json").read_bytes())
        for index, artifact in enumerate((wheel,sdist)):
            env_dir = work / ("env-" + str(index))
            venv.EnvBuilder(with_pip=True).create(env_dir)
            python = env_dir / "bin/python"
            executable = env_dir / "bin/aap"
            run([python,"-m","pip","install","--no-index","--no-deps",artifact],work)
            run([python,"-m","pip","check"],work)
            result = run([executable,"report","inspect","--input",fixture],work,3)
            assert json.loads(result)["dispatch_authorized"] is False
            assert json.loads(result)["report"]["status"] == "parsed_unverified"
            run([python,"-I","-c","from importlib.metadata import version, requires; from aap.sdk import inspect; from pathlib import Path; import aap,sys; assert version('agent-action-proof') == aap.__version__; assert not requires('agent-action-proof'); assert 'site-packages' in aap.__file__; assert inspect(Path(sys.argv[1])).exit_code == 3",fixture],work)
            assert json.loads(run([executable,"simulate","--list"],work,4))["status"] == "source_checkout_required"
            print("AAP-16 clean offline installation:", artifact.name, "PASS")
        print("AAP-16 wheel RECORD and deterministic wheel/sdist rebuild: PASS")


if __name__ == "__main__":
    main()
