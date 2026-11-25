"""Choosing entries, mapping them to safe paths, and writing files atomically."""

from __future__ import annotations

import errno
import fnmatch
import os
import re
import time

from .zipformat import Entry

_ILLEGAL_WIN = re.compile(r'[<>:"|?*\x00-\x1f]')
_RESERVED_WIN = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}


class DiskFull(Exception):
    pass


def wanted(name: str, include: list[str], exclude: list[str]) -> bool:
    """Glob matching on the path inside the archive (case-insensitive).

    A pattern also matches everything below it, so "train" selects "train/...".
    """
    path = name.rstrip("/").lower()

    def hit(patterns: list[str]) -> bool:
        for pattern in patterns:
            p = pattern.replace("\\", "/").strip("/").lower()
            if p and (fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(path, p + "/*")):
                return True
        return False

    if include and not hit(include):
        return False
    return not (exclude and hit(exclude))
