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
        provider = Path(PROVIDER)
        if provider.resolve(strict=True) != provider:
            raise CryptoUnavailable()
        for parent in provider.parents:
            parent_info = parent.stat()
            if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
                raise CryptoUnavailable()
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


def jcs_bytes(value):
    import math

    def string(item):
        item.encode("utf-8", errors="strict")
        return json.dumps(item, ensure_ascii=False, separators=(",", ":"))

    def number(item):
        if type(item) is int:
            if abs(item) > 2**53 - 1:
                raise ValueError("unsafe integer")
            return str(item)
        if not math.isfinite(item):
            raise ValueError("nonfinite number")
        if item == 0:
            return "0"
        sign = "-" if item < 0 else ""
        mantissa, _, exponent = repr(abs(item)).lower().partition("e")
        whole, _, fraction = mantissa.partition(".")
        digits = whole + fraction
        point = len(whole) + int(exponent or "0")
        leading = len(digits) - len(digits.lstrip("0"))
        point -= leading
        digits = digits.lstrip("0").rstrip("0")
        if 0 < point <= 21:
            return sign + (digits[:point] + "." + digits[point:] if point < len(digits) else digits.ljust(point, "0"))
        if -6 < point <= 0:
            return sign + "0." + "0" * (-point) + digits
        exp = point - 1
        return sign + digits[0] + ("." + digits[1:] if len(digits) > 1 else "") + "e" + ("+" if exp >= 0 else "-") + str(abs(exp))

    def encode(item, depth=0):
        if depth > 32:
            raise ValueError("canonical depth exceeded")
        if item is None:
            return "null"
        if type(item) is bool:
            return "true" if item else "false"
        if type(item) in (int, float):
            return number(item)
        if type(item) is str:
            return string(item)
        if type(item) is list:
            return "[" + ",".join(encode(child, depth+1) for child in item) + "]"
        if type(item) is dict:
            if any(type(key) is not str for key in item):
                raise ValueError("nonstring key")
            return "{" + ",".join(string(key) + ":" + encode(item[key], depth+1)
                                  for key in sorted(item, key=lambda k: k.encode("utf-16-be"))) + "}"
        raise ValueError("unsupported JSON type")

    return encode(value).encode("utf-8")


EVIDENCE_DOMAINS = frozenset({"manifest", "checkpoint", "manifest-envelope", "checkpoint-envelope", "event-list", "replay-material"})


def evidence_bytes(purpose, payload):
    if purpose not in EVIDENCE_DOMAINS:
        raise ValueError("unsupported evidence purpose")
    return b"AAP/v2/evidence/" + purpose.encode("ascii") + b"\x00" + jcs_bytes(payload)


def evidence_digest(purpose, payload):
    return "sha256:" + hashlib.sha256(evidence_bytes(purpose, payload)).hexdigest()
