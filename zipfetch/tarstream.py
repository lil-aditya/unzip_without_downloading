"""Archives without an index: .tar, .tar.gz/.bz2/.xz/.zst, and single compressed files.

A tar file has no table of contents, so there's no way to fetch just one file:
the archive is read front to back in one pass. It is still never saved to disk;
each file is written as it streams past. When the server supports range
requests, a dropped connection resumes from the exact byte, mid-stream.
An interrupted run downloads again from the start but skips the files it already
finished writing.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import itertools
import lzma
import os
import tarfile
import zlib

from .files import (
    DiskFull,
    atomic_write,
    default_out_dir,
    dest_parts,
    is_disk_full,
    long_path,
    same_size,
    single_file_name,
    wanted,
)
from .journal import Journal
from .model import Failure, Options, Result
from .progress import Progress
from .source import SourceError, strip_query
from .zipformat import PIECE, ZipFormatError, _zstd

SNIFF_SIZE = 64 * 1024
TAR_SUFFIXES = (".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz", ".txz", ".tar.zst", ".tzst")
STREAM_ERRORS = (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, OSError, ValueError)


def detect_kind(head: bytes, name: str) -> str:
    """zip, tar, gzip, bzip2, xz or zstd, from the first bytes of the file."""
    if head[:2] == b"PK":
        return "zip"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh":
        return "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if head[257:262] == b"ustar" or name.lower().endswith(".tar"):
        return "tar"
    return "zip"  # anything else may be a self-extracting zip; the zip reader will decide


def sniff(source):
    """(kind, first bytes, chunk iterator or None) for a probed source.

    Without range support the first bytes come from the one and only download,
    so the iterator returned replays them before the rest.
    """
    if source.supports_range and source.size:
        head = source.read_range(0, min(source.size, SNIFF_SIZE))
        return detect_kind(head, source.name), head, None
    stream = iter(source.iter_all())
    head = b""
    for chunk in stream:
        head += chunk
        if len(head) >= SNIFF_SIZE:
            break
    return detect_kind(head, source.name), head, itertools.chain([head] if head else [], stream)


def _decompressor(kind: str):
    if kind == "gzip":
        return zlib.decompressobj(31)
    if kind == "bzip2":
        return bz2.BZ2Decompressor()
    if kind == "xz":
        return lzma.LZMADecompressor()
    if kind == "zstd" and _zstd is not None:
        return _zstd.ZstdDecompressor()
    raise SourceError(f"{kind} compression needs a newer Python (3.14+)")


def is_tar(kind: str, head: bytes, name: str) -> bool:
    lowered = name.lower()
    if kind == "tar" or lowered.endswith(TAR_SUFFIXES) or ".tar." in lowered:
        return True
    try:
        out = _decompressor(kind).decompress(head)
    except Exception:
        return False
    return out[257:262] == b"ustar"


class _ChunkReader(io.RawIOBase):
    """A readable file object over an iterator of chunks."""

    def __init__(self, chunks) -> None:
        self._it = iter(chunks)
        self._buf = b""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        while not self._buf:
            try:
                self._buf = bytes(next(self._it))
            except StopIteration:
                return 0
        n = min(len(buffer), len(self._buf))
        buffer[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


def _counted(chunks, on_bytes):
    for chunk in chunks:
        on_bytes(len(chunk))
        yield chunk


def _exactly(fileobj, size: int):
    total = 0
    while True:
        block = fileobj.read(1 << 20)
        if not block:
            break
        total += len(block)
        yield block
    if total != size:
        raise ZipFormatError(f"expected {size:,} bytes but the archive ended after {total:,}")
