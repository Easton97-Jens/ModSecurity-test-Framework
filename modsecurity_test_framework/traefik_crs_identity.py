"""Bound the prepared Traefik CRS include tree to the native provisioner pin."""
from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess


def _regular(path: Path, roots: tuple[Path, ...]) -> Path:
    if not path.is_absolute() or not any(path.is_relative_to(root) for root in roots):
        raise ValueError("CRS include escapes the explicitly prepared roots")
    for component in (path, *path.parents):
        if component.is_symlink():
            raise ValueError("CRS include contains a symlink")
    if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("CRS include is missing or exceeds the bounded file size")
    return path


def prepared_crs_identity(rules_file: Path, *, framework_root: Path,
                          source_root: Path, runtime_root: Path) -> dict:
    """Verify native checkout provenance and hash the actual expanded Includes.

    This is source/config identity only. It establishes no engine load or rule hit.
    Caller must compare the receipt again after the host run.
    """
    if not all(p.is_absolute() for p in (rules_file, source_root, runtime_root, framework_root)):
        raise ValueError("CRS requires absolute prepared paths")
    roots = tuple(Path(os.path.abspath(p)) for p in (source_root, runtime_root, rules_file.parent))
    if any(not p.is_absolute() or len(p.parts) < 4 for p in roots):
        raise ValueError("CRS requires explicit narrow prepared roots")
    common = framework_root / "ci/lib/common.sh"
    verifier = framework_root / "ci/provisioning/crs-provenance.sh"
    env = {**os.environ, "CRS_SOURCE_DIR": str(roots[0])}
    checked = subprocess.run(["sh", "-c", '. "$1"; . "$2"; crs_verify_checked_out_provenance',
                              "traefik-crs-identity", str(common), str(verifier)],
                             env=env, capture_output=True, timeout=60, check=False)
    if checked.returncode:
        raise ValueError("prepared CRS failed the repository provenance verifier")
    pins = common.read_text(encoding="utf-8")
    def pin(name):
        values = re.findall(r'^' + name + r'="([^"\n]+)"$', pins, re.MULTILINE)
        if len(values) != 1:
            raise ValueError("ambiguous repository CRS pin")
        return values[0]
    visited: set[Path] = set()
    active: set[Path] = set()
    files = []
    def visit(path):
        path = _regular(Path(os.path.abspath(path)), roots)
        if path in active:
            raise ValueError("recursive CRS Include")
        if path in visited:
            return
        if len(visited) >= 512:
            raise ValueError("CRS include closure exceeds bounded file count")
        visited.add(path)
        active.add(path)
        data = path.read_bytes()
        files.append({"path": str(path), "sha256": hashlib.sha256(data).hexdigest()})
        for line in data.decode("utf-8").splitlines():
            if not re.match(r"^\s*Include(?:\s|$)", line, re.IGNORECASE):
                continue
            tokens = shlex.split(line, comments=True)
            if len(tokens) != 2 or not Path(tokens[1]).is_absolute() or ".." in Path(tokens[1]).parts:
                raise ValueError("CRS Include must name one absolute prepared path")
            children = sorted(glob.glob(tokens[1]))
            if not children and not any(ch in tokens[1] for ch in "*?["):
                raise ValueError("CRS Include file missing")
            for child in children:
                visit(Path(child))
        active.remove(path)
    visit(rules_file)
    if not any(Path(item["path"]).is_relative_to(roots[0] / "rules") for item in files):
        raise ValueError("prepared Include closure contains no CRS rules")
    return {"schema_version": 1, "version": pin("CRS_RELEASE_TAG"),
            "source_revision": pin("CRS_APPROVED_COMMIT"),
            "repository": pin("CRS_APPROVED_REPO_URL"), "files": files,
            "include_closure_sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
            "runtime_verified": False}
