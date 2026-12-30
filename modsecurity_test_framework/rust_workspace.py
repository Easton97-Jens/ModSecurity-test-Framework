"""Recognize the two explicit Connector Rust layouts without executing Cargo."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import tomllib


class WorkspaceError(ValueError):
    """The selected workspace is missing, malformed or not a regular source tree."""


@dataclass(frozen=True)
class Workspace:
    """Exact paths beneath an already validated Connector checkout."""

    manifest: Path
    lockfile: Path


def _regular(path: Path) -> bool:
    try:
        return stat.S_ISREG(path.lstat().st_mode)
    except FileNotFoundError:
        return False


def discover(root: Path) -> Workspace:
    """Prefer the root workspace; use rust/ only when neither root Cargo file
    exists. A malformed present root must never fall back to another workspace.
    Both files and their immediate directory must be physical regular sources.
    """
    directory = root
    if not any(os.path.lexists(root / name) for name in ("Cargo.toml", "Cargo.lock")):
        directory = root / "rust"
    try:
        physical_directory = stat.S_ISDIR(directory.lstat().st_mode)
    except FileNotFoundError:
        physical_directory = False
    manifest, lockfile = directory / "Cargo.toml", directory / "Cargo.lock"
    if not physical_directory or not _regular(manifest) or not _regular(lockfile):
        raise WorkspaceError("Connector Rust workspace requires regular manifest and lockfile")
    if manifest.stat().st_size > 1024 * 1024:
        raise WorkspaceError("Connector Rust workspace manifest exceeds its input bound")
    try:
        document = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as error:
        raise WorkspaceError("Connector Rust workspace manifest is invalid TOML") from error
    if not isinstance(document.get("workspace"), dict):
        raise WorkspaceError("Connector Rust manifest does not declare a workspace")
    return Workspace(manifest, lockfile)


def is_connector_workspace(root: Path) -> bool:
    """Product marker for a Rust-only Connector checkout, without execution.

    This complements the retained C marker; it never replaces Git root/revision
    validation or admits arbitrary standalone Cargo projects.
    """
    try:
        workspace = discover(root)
        directory = workspace.manifest.parent
        for crate in ("modsecurity-core", "modsecurity-rs", "modsecurity-connectors"):
            if not stat.S_ISDIR((directory / crate).lstat().st_mode):
                return False
        return all(_regular(directory / crate / "Cargo.toml")
                   for crate in ("modsecurity-core", "modsecurity-rs"))
    except (OSError, WorkspaceError):
        return False
