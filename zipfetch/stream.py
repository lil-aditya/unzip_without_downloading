"""Fallback for servers that don't support range requests.

Reads the archive front to back in a single download, using the local header in
front of each file. The archive is still never written to disk; only the files
are. Without ranges there is no selective download, no parallelism and no
mid-file resume, but already-extracted files are kept and skipped when re-run.
"""

from __future__ import annotations

import hashlib
import os
import struct
import zlib

from .extract import Failure, Options, Result
from .files import DiskFull, apply_metadata, atomic_write, dest_parts, is_disk_full, long_path, same_size, wanted
from .journal import Journal
from .progress import Progress
from .source import ByteStream, EndOfStream, SourceError, strip_query
from .zipformat import (
    DECOMPRESS_ERRORS,
    DESCRIPTOR_SIG,
    LOCAL,
    LOCAL_SIG,
    PIECE,
    TRAILER_SIGS,
    Entry,
    ZipFormatError,
    apply_zip64,
    decode_name,
    inflate,
    iter_extra,
    make_decompressor,
)


class _LostSync(Exception):
    """We no longer know where the next entry starts, so the stream can't continue."""


def _read_local_entry(stream: ByteStream, index: int, signature: bytes) -> tuple[Entry, bool]:
    header_offset = stream.pos - 4
    header = signature + stream.read_exact(LOCAL.size - 4)
    (_, _, flags, method, mtime, mdate, crc, csize, usize, name_len, extra_len) = LOCAL.unpack(header)
    raw_name = stream.read_exact(name_len)
    extra = stream.read_exact(extra_len)
    zip64 = False
    for header_id, data in iter_extra(extra):
        if header_id == 0x0001:
            zip64 = True
            usize, csize, _ = apply_zip64(data, usize, csize, None)
    entry = Entry(
        index=index,
        name=decode_name(raw_name, flags, extra),
        method=method,
        flags=flags,
        crc=crc,
        comp_size=csize,
        size=usize,
        header_offset=header_offset,
        dos_date=mdate,
        dos_time=mtime,
    )
    return entry, zip64
