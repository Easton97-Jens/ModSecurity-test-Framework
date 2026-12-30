"""Shared source-directory ancestry checks for native and analysis callers."""

import os
from pathlib import Path
import stat


def verify_trusted_directory(path):
    """Require canonical root/euid ancestry without shared write access.

    Root-owned sticky temporary ancestors are permitted; the task leaf itself
    is created privately by the caller. No existing permissions are changed.
    """
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
        raise ValueError("external directory must be canonical and already exist")
    for directory in (path, *path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.geteuid()}:
            raise ValueError(
                "external directory ancestor is not root/current-user owned"
            )
        if info.st_mode & 0o022 and not (
            info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        ):
            raise ValueError(
                "external directory ancestor permits untrusted shared writes"
            )
