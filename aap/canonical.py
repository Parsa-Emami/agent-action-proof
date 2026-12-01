import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path

AVAILABLE = True
IMPLEMENTATION_PHASE = "AAP-07"
PROVIDER = "/usr/bin/openssl"
PREFIX = bytes.fromhex("302a300506032b6570032100")


class CryptoUnavailable(Exception):
    pass


def _ascii_profile(value):
    if type(value) is str:
        if not value.isascii():
            raise ValueError("non-ASCII identity profile")
    elif type(value) is dict:
        for key, item in value.items():
            if type(key) is not str or not key.isascii():
                raise ValueError("invalid profile key")
            _ascii_profile(item)
    elif type(value) is list:
        for item in value:
            _ascii_profile(item)
    elif type(value) is int:
        if abs(value) > 2**53 - 1:
            raise ValueError("invalid profile integer")
    elif type(value) is not bool and value is not None:
        raise ValueError("invalid profile type")


def canonical_bytes(purpose: str, payload: dict) -> bytes:
    if purpose not in {"policy", "request", "identity", "approval", "arguments", "registry", "journal-event"}:
        raise ValueError("unsupported purpose")
    _ascii_profile(payload)
    return b"AAP/v1/" + purpose.encode("ascii") + b"\x00" + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def digest(purpose: str, payload: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_bytes(purpose, payload)).hexdigest()


def verify_ed25519(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64 or not 0 < len(message) <= 65_536:
        return False
    try:
        info = os.stat(PROVIDER)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise CryptoUnavailable()
        with tempfile.TemporaryDirectory(prefix="aap-identity-") as temp:
            directory = Path(temp)
            (directory / "key.der").write_bytes(PREFIX + public_key)
            (directory / "message").write_bytes(message)
            (directory / "signature").write_bytes(signature)
            result = subprocess.run(
                [PROVIDER, "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                 "-inkey", "key.der", "-rawin", "-in", "message", "-sigfile", "signature"],
                cwd=directory, env={"LANG": "C", "LC_ALL": "C", "OPENSSL_CONF": "/dev/null"},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=3, check=False, close_fds=True,
            )
        if result.returncode not in (0, 1):
            raise CryptoUnavailable()
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        raise CryptoUnavailable() from None
