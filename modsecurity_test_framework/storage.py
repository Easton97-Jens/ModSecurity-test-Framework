"""One external scratch root for tests and specialist tools.

``TEST_STORAGE_ROOT`` selects it. Without it, the GitHub runner's
``RUNNER_TEMP`` applies, and outside CI a private per-user directory below the
interpreter's temporary directory (``TMPDIR`` or ``/tmp``). No host path is
fixed in source and nothing is derived from ``HOME``, so a run under
``HOME=/root`` or on another machine selects the same kind of root.

The root is validated, created with mode 0700 when missing, and must be a real
directory owned by the current user that no other user can write to. Broad
roots and existing directories that every user can write to, such as the system
temporary directories, are rejected as roots.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile


VARIABLE = "TEST_STORAGE_ROOT"
_PRIVATE_LEAF = "ModSecurity-conector-tests"
_BROAD_ROOTS = frozenset({Path("/"), Path("/home"), Path("/root")})


class StorageError(ValueError):
    """The selected storage root is unsafe or unusable."""


def _selected() -> tuple[Path, bool]:
    """Return the configured root and whether it is the private fallback."""
    for name in (VARIABLE, "RUNNER_TEMP"):
        value = os.environ.get(name, "")
        if value:
            return Path(value), False
    leaf = f"{_PRIVATE_LEAF}-{os.geteuid()}"
    return Path(tempfile.gettempdir()) / leaf, True


def _require_private_directory(path: Path) -> None:
    details = path.lstat()
    if stat.S_ISLNK(details.st_mode) or not stat.S_ISDIR(details.st_mode):
        raise StorageError(f"{VARIABLE} must be a real directory: {path}")
    if details.st_uid != os.geteuid():
        raise StorageError(f"{VARIABLE} must belong to the current user: {path}")
    if details.st_mode & 0o022:
        raise StorageError(f"{VARIABLE} must not be group- or world-writable: {path}")


def _is_shared_directory(path: Path) -> bool:
    """Return whether ``path`` is an existing directory every user can write to."""
    try:
        mode = path.stat().st_mode
    except FileNotFoundError:
        return False
    except OSError as error:
        raise StorageError(f"cannot inspect {VARIABLE} {path}: {error}") from error
    return stat.S_ISDIR(mode) and bool(mode & stat.S_IWOTH)


def storage_root(*parts: str, create: bool = True) -> Path:
    """Return the storage root, or a child of it, creating it when asked.

    ``parts`` are relative path components such as ``"tmp"``. They must not
    contain ``..`` or start a new absolute path.
    """
    root, private = _selected()
    if not root.is_absolute() or ".." in root.parts:
        raise StorageError(f"{VARIABLE} must be an absolute path without '..': {root}")
    root = Path(os.path.normpath(root))
    if root in _BROAD_ROOTS or _is_shared_directory(root):
        raise StorageError(f"{VARIABLE} must not be a broad shared directory: {root}")
    child = Path(*parts) if parts else Path()
    if child.is_absolute() or ".." in child.parts:
        raise StorageError(f"storage path components must stay below the root: {child}")
    if create:
        root.mkdir(mode=0o700, parents=not private, exist_ok=True)
        if private:
            _require_private_directory(root)
    target = root / child
    if create and parts:
        target.mkdir(mode=0o700, parents=True, exist_ok=True)
    return target
