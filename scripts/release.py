import argparse
import json
import re
import subprocess
import sys
import tomllib
import tarfile
import zipfile
from pathlib import Path

from aap import release_governance as governance


def git(*args):
    return subprocess.run(["git",*args],check=True,capture_output=True,text=True,timeout=10).stdout.strip()


def source():
    version=tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    return version,git("rev-parse","HEAD"),git("rev-parse","HEAD^{tree}"),int(git("show","-s","--format=%ct","HEAD"))


def generate(directory, version, commit, tree, epoch):
    wheel,sdist=governance.names(version)
    existing={p.name for p in directory.iterdir()}
    governance.require(existing in ({wheel,sdist},{wheel,sdist,"SHA256SUMS"}))
    artifacts={name:governance.read(directory/name) for name in (wheel,sdist)}
    artifacts.update(governance.documents(version,commit,tree,epoch,artifacts[wheel],artifacts[sdist]))
    verify_source(artifacts[wheel],artifacts[sdist],version,commit)
    artifacts["integrity.json"]=governance.manifest(version,commit,tree,epoch,artifacts)
    for name in governance.DOCUMENTS+("integrity.json",):
        with (directory/name).open("xb") as stream:
            stream.write(artifacts[name])
    (directory/"SHA256SUMS").write_bytes(governance.checksums(artifacts))
    return governance.verify_directory(directory,version,commit,tree,epoch)


def verify_source(wheel_raw,sdist_raw,version,commit):
    wheel=governance._archive(wheel_raw,True)
    sdist=governance._archive(sdist_raw,False)
    prefix="agent_action_proof-"+version+"/"
    for name in sorted(governance.PACKAGE_FILES|{"pyproject.toml","aap_build.py","README.md","LICENSE","NOTICE"}):
        raw=subprocess.run(["git","show",commit+":"+name],check=True,capture_output=True,timeout=10).stdout
        governance.require(sdist[prefix+name]==raw)
        if name in governance.PACKAGE_FILES:
            governance.require(wheel[name]==raw)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("generate","verify"))
    parser.add_argument("--directory",type=Path,required=True)
    parser.add_argument("--stable-tag")
    args=parser.parse_args()
    try:
        version,commit,tree,epoch=source()
        if args.stable_tag is not None:
            governance.require(re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)",args.stable_tag)
                               and args.stable_tag=="v"+version)
            governance.require(git("rev-parse",args.stable_tag+"^{commit}")==commit
                               and git("rev-parse","refs/remotes/origin/main")==commit)
        governance.require(not git("status","--porcelain","--untracked-files=no"))
        result=(generate if args.mode=="generate" else governance.verify_directory)(args.directory,version,commit,tree,epoch)
        wheel,sdist=governance.names(version)
        verify_source(governance.read(args.directory/wheel),governance.read(args.directory/sdist),version,commit)
        result["checkout_source_verified"]=True
        print(json.dumps(result,sort_keys=True))
        return 0
    except (ValueError,OSError,subprocess.SubprocessError,KeyError,TypeError,tarfile.TarError,zipfile.BadZipFile) as exc:
        print("supply-chain verification failed: "+type(exc).__name__,file=sys.stderr)
        return 1


if __name__=="__main__":
    raise SystemExit(main())
