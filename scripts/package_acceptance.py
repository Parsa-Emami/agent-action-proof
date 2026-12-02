import csv
import hashlib
import http.client
import secrets
import selectors
import base64
import json
import os
import shutil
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


def installed_api(executable, work, signed):
    token = secrets.token_hex(32)
    trust = json.loads((signed / "identity_trust.json").read_text())
    config = {"schema_version":"aap-local-api-config/1",
              "jobs":[{"id":"policy","operation":"policy","parameters":{
                  "input":str(signed / "bundle.json"), "expected-revision":trust["policy_revision"],
                  "expected-digest":trust["policy_digest"]}}],
              "credentials":[{"token_sha256":hashlib.sha256(token.encode()).hexdigest(),"jobs":["policy"],"telemetry":True}]}
    path = work / "installed-api.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    process = subprocess.Popen([str(executable),"serve-api","--config",str(path),"--port","0","--dashboard","--telemetry"],
                               cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"})
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stderr,selectors.EVENT_READ)
            if not selector.select(10):
                raise RuntimeError("installed API startup timeout")
            line = process.stderr.readline().decode().strip()
        if not line.startswith("aap:local_api_ready:"):
            raise RuntimeError("installed API startup failed")
        port = int(line.rsplit(":",1)[1])
        connection = http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        try:
            connection.request("POST","/v1/policy",json.dumps({"job":"policy"}),
                               {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
            response = connection.getresponse()
            value = json.loads(response.read())
            assert response.status == 200 and value["exit_code"] == 3
            assert value["report"]["decisions"][0]["policy_match"]
            assert value["dispatch_authorized"] is False
        finally:
            connection.close()
        connection = http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        try:
            connection.request("GET","/dashboard")
            response = connection.getresponse()
            assert response.status == 200 and b"Evidence workspace" in response.read()
        finally:
            connection.close()
        connection = http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        try:
            connection.request("POST","/v1/audit",json.dumps({"job":"policy"}),
                               {"Authorization":"Bearer "+token,"Content-Type":"application/json"})
            response=connection.getresponse()
            value=json.loads(response.read())
            assert response.status==200 and value["report"]["operation"]=="policy"
            assert value["manifest"]["signed"] is False
        finally:
            connection.close()
        connection=http.client.HTTPConnection("127.0.0.1",port,timeout=15)
        try:
            connection.request("GET","/v1/telemetry",headers={"Authorization":"Bearer "+token})
            response=connection.getresponse()
            value=json.loads(response.read())
            assert response.status==200 and value["scope"]=="process_local"
            assert any(r["operation"]=="policy" and r["count"]==2 for r in value["metrics"])
        finally:
            connection.close()
        print("AAP-21 installed dashboard, audit, telemetry and loopback API policy: PASS")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stderr.close()
        path.unlink()


def main():
    if sys.argv[1:] not in ([], ["--retain"]):
        raise SystemExit(2)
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
        signed = work / "signed"
        signed.mkdir()
        run([sys.executable,"-c","import sys; sys.path.insert(0,'tests'); from test_sdk import write_installation_fixtures; from pathlib import Path; write_installation_fixtures(Path(sys.argv[1]))",signed],ROOT)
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
            code = """from pathlib import Path
import json, sys
from aap import sdk
p = Path(sys.argv[1])
def f(name):
    return p / (name + '.json')
trust = json.loads(f('identity_trust').read_text())
scope = json.loads(f('scope').read_text())
r = sdk.policy(f('bundle'), expected_revision=trust['policy_revision'], expected_digest=trust['policy_digest'])
assert r.exit_code == 3 and r.to_dict()['report']['decisions'][0]['policy_match']
r = sdk.identity(f('bundle'), trust=f('identity_trust'), proof=f('identity_proof'), request_id='request-1', reference_time=scope['reference_time'])
assert r.exit_code == 3 and r.to_dict()['report']['identity_verified']
r = sdk.approval(f('bundle'), trust=f('identity_trust'), approval_trust=f('approval_trust'), proof=f('identity_proof'), grant=f('approval_proof'), request_id='request-1', reference_time=scope['reference_time'])
assert r.exit_code == 3 and r.to_dict()['report']['approval_verified']
r = sdk.evidence(f('fresh_snapshot'), attestation=f('fresh_attestation'), evidence_trust=f('fresh_trust'), anchor=f('fresh_anchor'))
assert r.exit_code == 3 and r.to_dict()['report']['snapshot_integrity_verified'], r.to_json()
files = sdk.ReplayFiles(*[f(name) for name in ('replay','scope','attestation','evidence_trust','anchor')])
assert sdk.replay(files).to_dict()['report']['status'] == 'replayed_consistent'
assert sdk.risk(files).to_dict()['report']['score'] == 10
assert not {'aap.persistence','aap.gateway','aap.adapters'} & sys.modules.keys()
assert not r.dispatch_authorized
"""
            before = {p.name: p.read_bytes() for p in signed.iterdir()}
            run([python,"-I","-c",code,signed],work)
            assert before == {p.name: p.read_bytes() for p in signed.iterdir()}
            installed_api(executable,work,signed)
            print("AAP-21 installed signed SDK operations: 6/6 PASS", artifact.name)
            print("AAP-21 clean offline installation:", artifact.name, "PASS")
        print("AAP-21 wheel RECORD and deterministic wheel/sdist rebuild: PASS")
        if sys.argv[1:] == ["--retain"]:
            target = ROOT / "dist" / "aap21"
            target.mkdir(parents=True, exist_ok=False)
            hashes = []
            for artifact in (wheel, sdist):
                shutil.copyfile(artifact, target / artifact.name)
                digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
                hashes.append(digest + "  " + artifact.name)
                print("AAP-21 SHA256:", hashes[-1])
            (target / "SHA256SUMS").write_text("\n".join(hashes) + "\n", encoding="ascii")


if __name__ == "__main__":
    main()
