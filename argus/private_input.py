"""Strict bounded owner-only JSON input shared by offline tools and private API."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat

DIGEST = re.compile(r"[0-9a-f]{64}")
MAX_INPUT_BYTES = 65536

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("Invalid JSON number")


def private_json(path: Path, expected_sha256: str | None = None):
    # Check the opened FD, not the path prior to opening; reject symlinks,
    # pipes, devices and public files. Never return raw input in errors.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        mode = os.fstat(source.fileno())
        if not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or mode.st_mode & 0o077:
            raise ValueError("Private input must be a regular owner-only file")
        raw = source.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("Private input limit exceeded")
    if expected_sha256 is not None and (
        not DIGEST.fullmatch(expected_sha256)
        or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256)
    ):
        raise ValueError("Config checksum mismatch")
    return json.loads(raw, object_pairs_hook=unique_object, parse_constant=reject_constant)
