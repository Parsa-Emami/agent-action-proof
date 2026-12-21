import base64
import csv
import hashlib
import io
import json
import re
import stat
import tarfile
import zipfile
import uuid
from datetime import datetime, timezone
from email.parser import BytesParser
from pathlib import Path

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-23"
NAME = "agent-action-proof"
MAX_ARTIFACT = 16 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024
VERSION = re.compile(r"0|[1-9][0-9]*")
VERSION_PATTERN = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:\.dev[0-9]+|b[1-9][0-9]*|rc[1-9][0-9]*)?"
DOCUMENTS = ("sbom.cdx.json", "sbom.spdx.json", "build-materials.json")
PACKAGE_MODULES = ("__init__", "__main__", "adapters", "approval", "canonical", "cli",
                   "contracts", "domain", "evidence", "gateway", "optional_interfaces",
                   "persistence", "policy", "release_governance", "reporting", "sdk",
                   "trust", "verification", "telemetry")
PACKAGE_FILES = frozenset([*(f"aap/{module}.py" for module in PACKAGE_MODULES),
                           "aap/py.typed", "aap/dashboard.html", "aap/dashboard.css", "aap/dashboard.js"])


def require(condition):
    if not condition:
        raise ValueError("invalid_supply_chain_artifact")


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def names(version):
    require(type(version) is str and re.fullmatch(VERSION_PATTERN,version))
    prefix = "agent_action_proof-" + version
    return prefix+"-py3-none-any.whl", prefix+".tar.gz"


def read(path, ceiling=MAX_ARTIFACT):
    path=Path(path)
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= ceiling)
    with path.open("rb") as stream:
        data=stream.read(ceiling+1)
    require(len(data)<=ceiling)
    return data


def _safe_name(name):
    return (type(name) is str and len(name)<=240 and name.isascii() and
            all(re.fullmatch(r"[A-Za-z0-9_.-]+",p) and p not in (".","..") for p in name.split("/")))


def _archive(raw, wheel):
    files={}
    size=0
    if wheel:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            entries=archive.infolist()
            require(0<len(entries)<=128)
            for member in entries:
                name=member.filename
                size+=member.file_size
                require(_safe_name(name) and name not in files and not member.is_dir()
                        and stat.S_ISREG(member.external_attr>>16)
                        and not member.flag_bits&1 and 0<=member.file_size<=MAX_ARTIFACT and size<=MAX_EXPANDED)
                data=archive.read(member)
                require(len(data)==member.file_size)
                files[name]=data
    else:
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r|gz") as archive:
            for member in archive:
                name=member.name
                size+=member.size
                require(len(files)<128 and _safe_name(name) and name not in files and member.isfile()
                        and 0<=member.size<=MAX_ARTIFACT and size<=MAX_EXPANDED)
                with archive.extractfile(member) as stream:
                    data=stream.read(member.size+1)
                require(len(data)==member.size)
                files[name]=data
    return files


def verify_packages(wheel_raw, sdist_raw, version):
    wheel, sdist = _archive(wheel_raw, True), _archive(sdist_raw, False)
    dist="agent_action_proof-"+version+".dist-info/"
    prefix="agent_action_proof-"+version+"/"
    extras={"METADATA","WHEEL","entry_points.txt","licenses/LICENSE","licenses/NOTICE","RECORD"}
    require(set(wheel)==PACKAGE_FILES|{dist+x for x in extras})
    require(set(sdist)=={prefix+x for x in PACKAGE_FILES|{"pyproject.toml","aap_build.py","README.md","LICENSE","NOTICE","PKG-INFO"}})
    require(all(wheel[name]==sdist[prefix+name] for name in PACKAGE_FILES))
    require(wheel[dist+"METADATA"]==sdist[prefix+"PKG-INFO"] and
            wheel[dist+"licenses/LICENSE"]==sdist[prefix+"LICENSE"] and
            wheel[dist+"licenses/NOTICE"]==sdist[prefix+"NOTICE"])
    expected_metadata = ("Metadata-Version: 2.4\nName: " + NAME + "\nVersion: " + version
                         + "\nSummary: Experimental offline agent action evidence verification"
                         + "\nRequires-Python: >=3.11\nLicense-Expression: Apache-2.0\n"
                         + "License-File: LICENSE\nLicense-File: NOTICE\n"
                         + "Description-Content-Type: text/markdown\n\n").encode()
    require(wheel[dist+"METADATA"] == expected_metadata + sdist[prefix+"README.md"])
    require(wheel[dist+"WHEEL"] == b"Wheel-Version: 1.0\nGenerator: aap-build/1\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    metadata=BytesParser().parsebytes(wheel[dist+"METADATA"])
    require(metadata.get_all("Name")==[NAME] and metadata.get_all("Version")==[version]
            and metadata.get_all("License-Expression")==["Apache-2.0"]
            and not metadata.get_all("Requires-Dist") and not metadata.get_all("Provides-Extra"))
    require(wheel[dist+"entry_points.txt"]==b"[console_scripts]\naap = aap.cli:main\n")
    seen=set()
    for row in csv.reader(io.StringIO(wheel[dist+"RECORD"].decode("utf-8"))):
        require(len(row)==3)
        name,digest,length=row
        require(name in wheel and name not in seen)
        seen.add(name)
        if name==dist+"RECORD":
            require(not digest and not length)
        else:
            expected=base64.urlsafe_b64encode(hashlib.sha256(wheel[name]).digest()).decode().rstrip("=")
            require(digest=="sha256="+expected and length==str(len(wheel[name])))
    require(seen==set(wheel))
    return {"wheel_members":len(wheel),"sdist_members":len(sdist),
            "source_files":{name:sha(wheel[name]) for name in sorted(PACKAGE_FILES)}}


def documents(version, commit, tree, epoch, wheel_raw, sdist_raw):
    require(type(commit) is str and re.fullmatch("[a-f0-9]{40}",commit)
            and type(tree) is str and re.fullmatch("[a-f0-9]{40}",tree)
            and type(epoch) is int and 0<=epoch<=4102444800)
    inventory=verify_packages(wheel_raw,sdist_raw,version)
    wheel,sdist=names(version)
    purl="pkg:pypi/"+NAME+"@"+version
    cdx={"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
         "serialNumber":uuid.uuid5(uuid.NAMESPACE_URL,"https://github.com/Parsa-Emami/agent-action-proof/sbom/"+commit+"/"+version).urn,
         "metadata":{"component":{"type":"application","bom-ref":purl,"name":NAME,"version":version,
                                  "purl":purl,"licenses":[{"license":{"id":"Apache-2.0"}}]},
                     "properties":[{"name":"aap:scope","value":"distributed Python package only"},
                                   {"name":"aap:external-runtime","value":"Python >=3.11; SQLite; OpenSSL; Linux for restricted operations"}]},
         "components":[],"dependencies":[{"ref":purl,"dependsOn":[]}]}
    spdx={"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
          "name":NAME+"-"+version,"documentNamespace":"https://github.com/Parsa-Emami/agent-action-proof/sbom/"+commit+"/"+version,
          "creationInfo":{"created":datetime.fromtimestamp(epoch,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          "creators":["Tool: aap-release-governance-1"]},
          "documentDescribes":["SPDXRef-Package"],
          "packages":[{"SPDXID":"SPDXRef-Package","name":NAME,"versionInfo":version,"downloadLocation":"NOASSERTION",
                       "filesAnalyzed":False,"licenseConcluded":"Apache-2.0","licenseDeclared":"Apache-2.0",
                       "copyrightText":"NOASSERTION","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER",
                           "referenceType":"purl","referenceLocator":purl}]}],
          "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-Package"}]}
    materials={"schema_version":"aap-build-materials/1","source_commit":commit,"source_tree":tree,
               "source_commit_epoch":epoch,"version":version,"distribution_scope":"python_package",
               "declared_runtime_dependencies":[],"declared_build_dependencies":[],
               "external_runtime_requirements":["python>=3.11","sqlite","openssl","linux_restricted_operations"],
               "external_runtime_inventory_complete":False,"ci_transitive_inventory_complete":False,
               "provenance_attested":False,"production_certified":False,
               "wheel":wheel,"sdist":sdist,**inventory}
    return dict(zip(DOCUMENTS,map(canonical,(cdx,spdx,materials))))


def manifest(version, commit, tree, epoch, artifacts):
    expected=set(names(version))|set(DOCUMENTS)
    require(set(artifacts)==expected)
    return canonical({"schema_version":"aap-artifact-integrity/1","version":version,"source_commit":commit,
                      "source_tree":tree,"source_commit_epoch":epoch,"signed":False,"production_certified":False,
                      "artifacts":[{"name":name,"bytes":len(raw),"sha256":sha(raw)}
                                   for name,raw in sorted(artifacts.items())]})


def verify_directory(directory, version, commit, tree, epoch):
    directory=Path(directory)
    expected=set(names(version))|set(DOCUMENTS)|{"integrity.json","SHA256SUMS"}
    require(directory.is_dir() and not directory.is_symlink() and {p.name for p in directory.iterdir()}==expected)
    artifacts={name:read(directory/name) for name in sorted(expected-{"integrity.json","SHA256SUMS"})}
    wheel,sdist=names(version)
    generated=documents(version,commit,tree,epoch,artifacts[wheel],artifacts[sdist])
    require(all(artifacts[name]==raw for name,raw in generated.items()))
    integrity=manifest(version,commit,tree,epoch,artifacts)
    require(read(directory/"integrity.json")==integrity)
    artifacts["integrity.json"]=integrity
    require(read(directory/"SHA256SUMS")==checksums(artifacts))
    return {"schema_version":"aap-supply-chain-check/1","content_verified":True,
            "independent_provenance_verified":False,"production_certified":False,
            "artifact_count":len(artifacts)}


def checksums(artifacts):
    return "".join(sha(raw)+"  "+name+"\n" for name,raw in sorted(artifacts.items())).encode("ascii")
