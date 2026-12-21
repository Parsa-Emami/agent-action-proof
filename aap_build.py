import ast
import base64
import csv
import gzip
import hashlib
import io
import tarfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODULES = ("__init__", "__main__", "adapters", "approval", "canonical", "cli",
           "contracts", "domain", "evidence", "gateway", "optional_interfaces",
           "persistence", "policy", "release_governance", "reporting", "sdk",
           "trust", "verification", "telemetry")
NAME = "agent_action_proof"


def _read(name):
    path = ROOT / name
    if path.resolve(strict=True) != path or path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("invalid build input")
    return path.read_bytes()


def _project():
    config = tomllib.loads(_read("pyproject.toml").decode())
    expected = {"requires": [], "build-backend": "aap_build", "backend-path": ["."]}
    p = config["project"]
    version = next(ast.literal_eval(node.value) for node in ast.parse(_read("aap/__init__.py")).body
                   if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets))
    if config["build-system"] != expected or p != {
        "name": "agent-action-proof", "version": version,
        "description": "Experimental offline agent action evidence verification",
        "requires-python": ">=3.11", "readme": "README.md", "license": "Apache-2.0",
        "license-files": ["LICENSE", "NOTICE"], "dependencies": [], "scripts": {"aap": "aap.cli:main"}
    }:
        raise ValueError("unreviewed packaging metadata")
    if version not in ("0.1.0.dev26", "0.1.0b1", "1.0.0rc1", "1.0.0"):
        raise ValueError("unreviewed version")
    return p


def _metadata():
    p = _project()
    header = ("Metadata-Version: 2.4\nName: " + p["name"] + "\nVersion: " + p["version"]
              + "\nSummary: " + p["description"] + "\nRequires-Python: " + p["requires-python"]
              + "\nLicense-Expression: Apache-2.0\nLicense-File: LICENSE\nLicense-File: NOTICE\n"
              + "Description-Content-Type: text/markdown\n\n")
    return header.encode() + _read("README.md")


def _sources():
    return {name: _read(name) for name in
            [*(f"aap/{module}.py" for module in MODULES), "aap/py.typed", "aap/dashboard.html", "aap/dashboard.css", "aap/dashboard.js"]}


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    if config_settings:
        raise ValueError("unsupported build settings")
    version = _project()["version"]
    dist = NAME + "-" + version + ".dist-info"
    files = _sources()
    files.update({dist + "/METADATA": _metadata(),
                  dist + "/WHEEL": b"Wheel-Version: 1.0\nGenerator: aap-build/1\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
                  dist + "/entry_points.txt": b"[console_scripts]\naap = aap.cli:main\n",
                  dist + "/licenses/LICENSE": _read("LICENSE"),
                  dist + "/licenses/NOTICE": _read("NOTICE")})
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for name, data in sorted(files.items()):
        hash_value = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        writer.writerow((name, "sha256=" + hash_value, len(data)))
    writer.writerow((dist + "/RECORD", "", ""))
    files[dist + "/RECORD"] = record.getvalue().encode()
    filename = NAME + "-" + version + "-py3-none-any.whl"
    with zipfile.ZipFile(Path(wheel_directory) / filename, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return filename


def build_sdist(sdist_directory, config_settings=None):
    if config_settings:
        raise ValueError("unsupported build settings")
    prefix = NAME + "-" + _project()["version"]
    files = _sources()
    files.update({name: _read(name) for name in ("pyproject.toml", "aap_build.py", "README.md", "LICENSE", "NOTICE")})
    files["PKG-INFO"] = _metadata()
    filename = prefix + ".tar.gz"
    with (Path(sdist_directory) / filename).open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name, data in sorted(files.items()):
                    info = tarfile.TarInfo(prefix + "/" + name)
                    info.size = len(data)
                    info.mode = 0o644
                    info.mtime = 0
                    archive.addfile(info, io.BytesIO(data))
    return filename
