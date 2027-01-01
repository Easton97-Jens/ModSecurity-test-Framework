"""Pure source-pinned contract, JSON and physical artifact/path helpers."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

DIGEST = re.compile(r"[a-f0-9]{64}\Z")


class ReviewError(ValueError):
    """The build-review contract or one current file binding differs."""


# Framework source binding currently hashes Python sources. Pin this adjacent
# contract so changing JSON alone cannot weaken a guard while that binding stays.
CONTRACT_SHA256 = "d3a7e7a78fa9dbd5902dd2d23034fe211e251e10fa3777a26e0e6eadf2290f26"


def load_contract(path):
    """Check the calling reader's adjacent JSON, including copied-reader fixtures."""
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != CONTRACT_SHA256:
        raise ReviewError("Rust-host review contract source digest differs")
    return json.loads(raw)


def require(condition, reason):
    if not condition:
        raise ReviewError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def physical(value, directory=False):
    path = Path(value)
    require(
        path.is_absolute()
        and ".." not in path.parts
        and path.resolve(strict=True) == path,
        "absolute physical path without aliases required",
    )
    if directory:
        require(path.is_dir(), "selected directory missing")
    return path


def read_file(path, maximum, private=False):
    before = path.lstat()
    require(
        stat.S_ISREG(before.st_mode) and not before.st_mode & 0o022,
        "protected regular file required",
    )
    if private:
        require(
            before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600,
            "JSON evidence must be owned and private",
        )
    require(before.st_size <= maximum, "file exceeds its explicit bound")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(
        len(data) <= maximum
        and all(getattr(before, k) == getattr(after, k) for k in fields),
        "file changed during read",
    )
    return data


def decode(data):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(_value):
        raise ReviewError("non-finite JSON value")

    value = json.loads(data, object_pairs_hook=pairs, parse_constant=constant)
    require(isinstance(value, dict), "JSON object required")
    return value


def exact_names(value, wanted, reason):
    require(
        isinstance(value, list)
        and all(isinstance(x, str) for x in value)
        and len(value) == len(set(value))
        and set(value) == set(wanted),
        reason,
    )


def bound_artifact(
    reference,
    inputs,
    source_roots,
    *,
    maximum=256 * 1024 * 1024,
    private=False,
    external=False,
    magic=None,
):
    require(
        isinstance(reference, dict) and set(reference) == {"path", "sha256"},
        "closed artifact reference required",
    )
    require(
        isinstance(reference["sha256"], str) and DIGEST.fullmatch(reference["sha256"]),
        "lowercase artifact digest required",
    )
    path = physical(reference["path"])
    if external:
        require(
            not any(path.is_relative_to(root) for root in source_roots),
            "native/build artifact must be outside source checkouts",
        )
    data = read_file(path, maximum, private)
    require(sha(data) == reference["sha256"], "selected file digest differs")
    if magic is not None:
        require(data.startswith(magic), "native artifact magic differs")
    inputs[path] = reference["sha256"]
    return data


def package_digest(root, inputs):
    value = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "package source symlink unsupported")
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if "host-abi" in relative.parts or not (
            path.suffix in {".rs", ".toml", ".lock", ".h"}
            or path.name == "providers.json"
        ):
            continue
        raw = read_file(physical(path), 16 * 1024 * 1024)
        inputs[path] = sha(raw)
        value.update(os.fsencode(relative) + b"\0" + sha(raw).encode() + b"\0")
    return value.hexdigest()


def sdk_digest(root, inputs):
    value = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "SDK source symlink unsupported")
        if path.is_dir():
            continue
        raw = read_file(physical(path), 16 * 1024 * 1024)
        inputs[path] = sha(raw)
        value.update(
            os.fsencode(path.relative_to(root)) + b"\0" + sha(raw).encode() + b"\0"
        )
    return value.hexdigest()
