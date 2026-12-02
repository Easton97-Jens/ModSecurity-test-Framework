"""Bound the prepared Traefik CRS include tree to the native provisioner pin."""
from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess

MAX_RULE_BYTES = 8 * 1024 * 1024


def _contained_path(path: Path, roots: tuple[Path, ...]) -> Path:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("CRS include escapes the explicitly prepared roots")
    path = Path(os.path.abspath(path))
    if not any(path.is_relative_to(root) for root in roots):
        raise ValueError("CRS include escapes the explicitly prepared roots")
    return path


def _read_regular(path: Path, roots: tuple[Path, ...]) -> tuple[Path, bytes]:
    """Read only a bounded file through a no-follow walk from an allowed root."""
    path = _contained_path(path, roots)
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Walk the root too: swapping any parent for a symlink must not redirect
        # the validated include to a different file at the point of reading.
        for part in path.parent.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
        with os.fdopen(leaf, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_RULE_BYTES:
                raise ValueError("CRS include is not a bounded regular file")
            data = handle.read(MAX_RULE_BYTES + 1)
            if len(data) > MAX_RULE_BYTES:
                raise ValueError("CRS include exceeds the bounded file size")
        return path, data
    except OSError as error:
        raise ValueError("CRS include is missing or contains an unsafe path") from error
    finally:
        os.close(descriptor)


def _include_children(data: bytes):
    for line in data.decode("utf-8").splitlines():
        if not re.match(r"^\s*Include(?:\s|$)", line, re.IGNORECASE):
            continue
        tokens = shlex.split(line, comments=True)
        if len(tokens) != 2 or not Path(tokens[1]).is_absolute() or ".." in Path(tokens[1]).parts:
            raise ValueError("CRS Include must name one absolute prepared path")
        children = sorted(glob.glob(tokens[1]))
        if not children and not any(ch in tokens[1] for ch in "*?["):
            raise ValueError("CRS Include file missing")
        yield from (Path(child) for child in children)


class _IncludeClosure:
    def __init__(self, roots):
        self.roots = roots
        self.visited: set[Path] = set()
        self.active: set[Path] = set()
        self.files = []

    def visit(self, path):
        path = _contained_path(path, self.roots)
        if path in self.active:
            raise ValueError("recursive CRS Include")
        if path in self.visited:
            return
        if len(self.visited) >= 512:
            raise ValueError("CRS include closure exceeds bounded file count")
        path, data = _read_regular(path, self.roots)
        self.visited.add(path)
        self.active.add(path)
        self.files.append({"path": str(path), "sha256": hashlib.sha256(data).hexdigest()})
        for child in _include_children(data):
            self.visit(child)
        self.active.remove(path)


def _repository_pins(framework_root, source_root):
    common = framework_root / "ci/lib/common.sh"
    verifier = framework_root / "ci/provisioning/crs-provenance.sh"
    env = {**os.environ, "CRS_SOURCE_DIR": str(source_root)}
    checked = subprocess.run(["sh", "-c", '. "$1"; . "$2"; crs_verify_checked_out_provenance',
                              "traefik-crs-identity", str(common), str(verifier)],
                             env=env, capture_output=True, timeout=60, check=False)
    if checked.returncode:
        raise ValueError("prepared CRS failed the repository provenance verifier")
    _, data = _read_regular(common, (framework_root,))
    pins = data.decode("utf-8")
    values = {}
    for name in ("CRS_RELEASE_TAG", "CRS_APPROVED_COMMIT", "CRS_APPROVED_REPO_URL"):
        matches = re.findall(r'^' + name + r'="([^"\n]+)"$', pins, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError("ambiguous repository CRS pin")
        values[name] = matches[0]
    return values


def prepared_crs_identity(rules_file: Path, *, framework_root: Path,
                          source_root: Path, runtime_root: Path) -> dict:
    """Verify native checkout provenance and hash the actual expanded Includes.

    This is source/config identity only. It establishes no engine load or rule hit.
    Caller must compare the receipt again after the host run.
    """
    paths = (rules_file, source_root, runtime_root, framework_root)
    if not all(p.is_absolute() and ".." not in p.parts for p in paths):
        raise ValueError("CRS requires absolute prepared paths")
    roots = tuple(Path(os.path.abspath(p)) for p in (source_root, runtime_root))
    if any(len(p.parts) < 4 for p in roots):
        raise ValueError("CRS requires explicit narrow prepared roots")
    pins = _repository_pins(framework_root, roots[0])
    closure = _IncludeClosure(roots)
    closure.visit(rules_file)
    files = closure.files
    if not any(Path(item["path"]).is_relative_to(roots[0] / "rules") for item in files):
        raise ValueError("prepared Include closure contains no CRS rules")
    return {"schema_version": 1, "version": pins["CRS_RELEASE_TAG"],
            "source_revision": pins["CRS_APPROVED_COMMIT"],
            "repository": pins["CRS_APPROVED_REPO_URL"], "files": files,
            "include_closure_sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
            "runtime_verified": False}
