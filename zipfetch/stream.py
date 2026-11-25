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


def _until_end_of_stream(stream: ByteStream, entry: Entry, zip64: bool):
    """Decompress an entry whose size is only given *after* its data (a data descriptor).

    Compressed streams mark their own end, so we feed bytes until the decompressor
    says it is done, hand back whatever it read too far, then check the descriptor.
    """
    decompressor = make_decompressor(entry.method)
    crc = out_total = in_total = 0
    while not decompressor.eof:
        try:
            piece = stream.read_some(PIECE)
        except EndOfStream:
            raise _LostSync(f"{entry.name}: the download ended in the middle of this file") from None
        try:
            out = decompressor.decompress(piece)
        except DECOMPRESS_ERRORS as exc:
            raise _LostSync(f"{entry.name}: compressed data is corrupt ({exc})") from exc
        used = len(piece)
        if decompressor.eof:
            overshoot = len(decompressor.unused_data)
            stream.unread(overshoot)
            used -= overshoot
        in_total += used
        if out:
            crc = zlib.crc32(out, crc)
            out_total += len(out)
            yield out

    word = stream.read_exact(4)
    if word == DESCRIPTOR_SIG:  # the descriptor's signature is optional
        word = stream.read_exact(4)
    expected_crc = struct.unpack("<L", word)[0]
    if zip64 or in_total >= 1 << 32 or out_total >= 1 << 32:
        comp_size, size = struct.unpack("<QQ", stream.read_exact(16))
    else:
        comp_size, size = struct.unpack("<LL", stream.read_exact(8))
    if comp_size != in_total or size != out_total:
        raise ZipFormatError("sizes don't match the archive's data descriptor (corrupt data)")
    if expected_crc != crc:
        raise ZipFormatError("CRC-32 check failed (the data is corrupt)")
    entry.size, entry.comp_size, entry.crc = size, comp_size, expected_crc


def _entry_data(stream: ByteStream, entry: Entry, zip64: bool):
    if entry.flags & 0x08:
        return _until_end_of_stream(stream, entry, zip64)
    return inflate(entry, stream.iter_exact(entry.comp_size))


def _skip_entry(stream: ByteStream, entry: Entry, zip64: bool) -> None:
    if not entry.flags & 0x08:
        stream.skip(entry.comp_size)
        return
    if entry.method == 0 or entry.problem():
        raise _LostSync(
            f"{entry.name}: can't find where this entry ends without range support; "
            "download the archive normally instead"
        )
    for _ in _until_end_of_stream(stream, entry, zip64):
        pass
