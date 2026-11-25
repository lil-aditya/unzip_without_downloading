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


def _windows_safe(part: str) -> str:
    part = _ILLEGAL_WIN.sub("_", part).rstrip(" .") or "_"
    if part.split(".")[0].upper() in _RESERVED_WIN:
        part = "_" + part
    return part


def dest_parts(name: str, strip: int = 0) -> list[str] | None:
    """Path components to write an entry to, relative to the output folder.

    Returns None for unsafe names ("zip slip": entries containing "..") and an empty
    list when --strip-components removes the whole path. Absolute paths and drive
    letters are made relative, so nothing can land outside the output folder.
    """
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if ".." in parts:
        return None
    parts = parts[strip:]
    if os.name == "nt":
        parts = [_windows_safe(p) for p in parts]
    return parts


def default_out_dir(archive_name: str) -> str:
    base = archive_name or "download"
    stem, ext = os.path.splitext(base)
    if ext.lower() in (".zip", ".jar", ".whl", ".apk", ".epub", ".nupkg", ".cbz", ".xpi"):
        base = stem
    base = _windows_safe(base) if os.name == "nt" else base.replace("/", "_")
    return base if base not in ("", ".", "..") else "download"
