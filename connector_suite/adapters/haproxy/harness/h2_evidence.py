"""Bounded, no-follow evidence input for the HAProxy H2 acceptance."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

MAX_LOG = 16 * 1024 * 1024


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def read_text(path: Path) -> str:
    require(path.is_absolute(), "absolute evidence path required")
    directory = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for component in path.parts[1:-1]:
            require(component not in ("", ".", ".."), "unsafe evidence component")
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            os.close(directory)
            directory = child
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            metadata = os.fstat(descriptor)
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and metadata.st_nlink == 1,
                    "evidence must be an owned regular single-link file")
            require(metadata.st_size <= MAX_LOG, "oversize evidence")
            content = bytearray()
            while len(content) <= MAX_LOG:
                chunk = os.read(descriptor, min(65536, MAX_LOG + 1 - len(content)))
                if not chunk:
                    break
                content.extend(chunk)
            require(len(content) <= MAX_LOG, "evidence grew beyond bound")
            return content.decode("utf-8")
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def load_json(value: str):
    def reject_constant(_value):
        raise ValueError("non-finite JSON number")
    return json.loads(value, object_pairs_hook=unique_object, parse_constant=reject_constant)
