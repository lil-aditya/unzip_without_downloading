"""Reading the ZIP format from a random-access byte source.

A zip file ends with a *central directory*: a compact index that lists every
entry's name, sizes, CRC-32 and the byte offset where its data lives. We download
only that index first (usually well under 1% of the archive). After that, every
file can be fetched on its own with a byte-range request.

    [local header|data][local header|data] ... [central directory][end record]
     ^ fetched per file, only if wanted         ^ fetched first (small)
"""

from __future__ import annotations

import bisect
import bz2
import hashlib
import lzma
import struct
import time
import zlib
from dataclasses import dataclass
from typing import Iterable, Iterator

try:  # Python 3.14+
    from compression import zstd as _zstd  # type: ignore[import-not-found]
except ImportError:
    _zstd = None


class ZipFormatError(Exception):
    """The archive is malformed, or an entry's data failed verification."""


class UnsupportedEntry(ZipFormatError):
    """The entry cannot be extracted (encrypted, unknown compression, ...)."""


LOCAL_SIG = b"PK\x03\x04"
CENTRAL_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"
EOCD64_SIG = b"PK\x06\x06"
EOCD64_LOCATOR_SIG = b"PK\x06\x07"
DESCRIPTOR_SIG = b"PK\x07\x08"
TRAILER_SIGS = {CENTRAL_SIG, EOCD_SIG, EOCD64_SIG, EOCD64_LOCATOR_SIG, b"PK\x05\x05", b"PK\x06\x08"}

_EOCD = struct.Struct("<4s4H2LH")  # 22 bytes
_EOCD64_LOCATOR = struct.Struct("<4sLQL")  # 20 bytes
_EOCD64 = struct.Struct("<4sQ2H2L4Q")  # 56 bytes
_CENTRAL = struct.Struct("<4s6H3L5H2L")  # 46 bytes
LOCAL = struct.Struct("<4s5H3L2H")  # 30 bytes
LOCAL_HEADER_SIZE = LOCAL.size

# The end record may be followed by a comment of up to 65535 bytes.
MAX_TAIL = 0xFFFF + _EOCD.size + _EOCD64_LOCATOR.size + _EOCD64.size

PIECE = 64 * 1024  # max compressed bytes fed to a decompressor at once (bounds memory)

METHODS = {
    0: "stored",
    1: "shrunk",
    6: "imploded",
    8: "deflate",
    9: "deflate64",
    12: "bzip2",
    14: "lzma",
    93: "zstd",
    95: "xz",
    98: "ppmd",
    99: "aes-encrypted",
}
SUPPORTED_METHODS = {0, 8, 12, 14, 95} | ({93} if _zstd else set())


def method_name(method: int) -> str:
    return METHODS.get(method, f"method {method}")


@dataclass(slots=True)
class Entry:
    index: int
    name: str
    method: int
    flags: int
    crc: int
    comp_size: int
    size: int
    header_offset: int  # absolute position of the local header in the file
    dos_date: int = 0
    dos_time: int = 0
    external_attr: int = 0
    made_by: int = 0
    utc_mtime: int | None = None
    end_offset: int = 0  # where the next entry (or the central directory) begins

    @property
    def is_dir(self) -> bool:
        return self.name.endswith("/")

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & 0x1) or self.method == 99

    def problem(self) -> str | None:
        """Why this entry can't be extracted, or None if it can."""
        if self.encrypted:
            return "encrypted (password-protected)"
        if not self.is_dir and self.method not in SUPPORTED_METHODS:
            return f"unsupported compression ({method_name(self.method)})"
        return None

    def mtime(self) -> float | None:
        if self.utc_mtime is not None:
            return float(self.utc_mtime)
        return dos_to_timestamp(self.dos_date, self.dos_time)

    def unix_mode(self) -> int | None:
        if self.made_by >> 8 == 3:  # created on Unix
            return (self.external_attr >> 16) or None
        return None


@dataclass
class Archive:
    size: int
    entries: list[Entry]
    cd_start: int
    cd_size: int
    digest: str  # identifies this exact archive (used to resume)
    prefix: int  # bytes before the zip data (self-extractor stubs etc.)
    zip64: bool
    comment: bytes

    @property
    def files(self) -> list[Entry]:
        return [e for e in self.entries if not e.is_dir]


def dos_to_timestamp(date: int, time_: int) -> float | None:
    if date == 0:
        return None
    try:
        return time.mktime(
            (
                (date >> 9) + 1980,
                (date >> 5) & 0xF,
                date & 0x1F,
                time_ >> 11,
                (time_ >> 5) & 0x3F,
                (time_ & 0x1F) * 2,
                0,
                0,
                -1,
            )
        )
    except (OverflowError, ValueError):
        return None


def iter_extra(extra: bytes) -> Iterator[tuple[int, bytes]]:
    i = 0
    while i + 4 <= len(extra):
        header_id, length = struct.unpack_from("<HH", extra, i)
        yield header_id, extra[i + 4 : i + 4 + length]
        i += 4 + length


def apply_zip64(data: bytes, size: int, comp_size: int, offset: int | None):
    """Replace 0xFFFFFFFF placeholders with the 64-bit values from a zip64 extra field."""
    k = 0

    def take() -> int:
        nonlocal k
        if k + 8 > len(data):
            raise ZipFormatError("truncated zip64 extra field")
        value = struct.unpack_from("<Q", data, k)[0]
        k += 8
        return value

    if size == 0xFFFFFFFF:
        size = take()
    if comp_size == 0xFFFFFFFF:
        comp_size = take()
    if offset is not None and offset == 0xFFFFFFFF:
        offset = take()
    return size, comp_size, offset


def decode_name(raw: bytes, flags: int, extra: bytes) -> str:
    for header_id, data in iter_extra(extra):
        # Info-ZIP Unicode Path field: a UTF-8 copy of the name, tied to the raw name by CRC.
        if header_id == 0x7075 and len(data) >= 5 and data[0] == 1:
            if struct.unpack_from("<L", data, 1)[0] == zlib.crc32(raw):
                return data[5:].decode("utf-8", "replace").replace("\\", "/")
    if flags & 0x800:
        name = raw.decode("utf-8", "replace")
    else:
        # The flag is often missing even when names are UTF-8; fall back to the
        # spec's code page 437 only when the bytes aren't valid UTF-8.
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            name = raw.decode("cp437")
    return name.replace("\\", "/")


def _find_eocd(buf: bytes) -> int:
    fallback = -1
    i = buf.rfind(EOCD_SIG)
    while i >= 0:
        if i + _EOCD.size <= len(buf):
            comment_len = struct.unpack_from("<H", buf, i + 20)[0]
            end = i + _EOCD.size + comment_len
            if end == len(buf):
                return i
            if fallback < 0 and end <= len(buf):
                fallback = i  # tolerate junk appended after the archive
        i = buf.rfind(EOCD_SIG, 0, i)
    return fallback


def read_archive(source) -> Archive:
    """Download and parse the central directory. `source` must support ranges."""
    size = source.size
    if not size:
        raise ZipFormatError("the server did not report the file's size")
    if size < _EOCD.size:
        raise ZipFormatError("the file is too small to be a zip archive")

    tail_start = max(0, size - MAX_TAIL)
    tail = source.read_range(tail_start, size)

    def read_at(start: int, length: int) -> bytes:
        if start < 0 or start + length > size:
            raise ZipFormatError("the archive's index points outside the file (truncated or corrupt)")
        if start >= tail_start:
            return tail[start - tail_start : start - tail_start + length]
        return source.read_range(start, start + length)

    pos = _find_eocd(tail)
    if pos < 0:
        raise ZipFormatError("not a zip archive (no end-of-central-directory record)")
    _, disk, cd_disk, _, count, cd_size, cd_offset, comment_len = _EOCD.unpack_from(tail, pos)
    comment = tail[pos + _EOCD.size : pos + _EOCD.size + comment_len]
    cd_end = tail_start + pos
    zip64 = False

    locator = pos - _EOCD64_LOCATOR.size
    if locator >= 0 and tail[locator : locator + 4] == EOCD64_LOCATOR_SIG:
        _, _, record_offset, disks = _EOCD64_LOCATOR.unpack_from(tail, locator)
        if disks > 1:
            raise ZipFormatError("multi-part (split/spanned) archives are not supported")
        # The zip64 record normally sits right before the locator; checking there
        # first also works when the archive has data prepended to it.
        record_start = tail_start + locator - _EOCD64.size
        record = read_at(record_start, _EOCD64.size) if record_start >= 0 else b""
        if record[:4] != EOCD64_SIG:
            record_start = record_offset
            record = read_at(record_start, _EOCD64.size)
            if record[:4] != EOCD64_SIG:
                raise ZipFormatError("corrupt zip64 end-of-central-directory record")
        (_, _, _, _, disk, cd_disk, _, count, cd_size, cd_offset) = _EOCD64.unpack(record)
        cd_end = record_start
        zip64 = True

    if disk != 0 or cd_disk != 0:
        raise ZipFormatError("multi-part (split/spanned) archives are not supported")

    prefix = cd_end - cd_size - cd_offset
    if prefix < 0:
        raise ZipFormatError("the archive's index is inconsistent (truncated or corrupt file)")
    cd_start = cd_offset + prefix
    cd = read_at(cd_start, cd_size)
    entries = _parse_central(cd, prefix)
    if len(entries) < count and count != 0xFFFF:
        raise ZipFormatError(f"the index lists {len(entries)} entries but should have {count}")

    starts = sorted({e.header_offset for e in entries})
    for e in entries:
        k = bisect.bisect_right(starts, e.header_offset)
        e.end_offset = starts[k] if k < len(starts) else cd_start

    digest = hashlib.sha1(cd + struct.pack("<Q", size)).hexdigest()
    return Archive(size, entries, cd_start, cd_size, digest, prefix, zip64, comment)


def _parse_central(cd: bytes, prefix: int) -> list[Entry]:
    entries: list[Entry] = []
    i, n = 0, len(cd)
    while i < n:
        if cd[i : i + 4] in TRAILER_SIGS - {CENTRAL_SIG}:
            break
        if n - i < _CENTRAL.size or cd[i : i + 4] != CENTRAL_SIG:
            raise ZipFormatError(f"corrupt central directory at entry {len(entries)}")
        (_, made_by, _, flags, method, mtime, mdate, crc, csize, usize,
         name_len, extra_len, comment_len, _, _, ext_attr, offset) = _CENTRAL.unpack_from(cd, i)
        j = i + _CENTRAL.size
        raw = cd[j : j + name_len]
        extra = cd[j + name_len : j + name_len + extra_len]
        i = j + name_len + extra_len + comment_len
        if i > n:
            raise ZipFormatError("the central directory is truncated")
        utc = None
        for header_id, data in iter_extra(extra):
            if header_id == 0x0001:
                usize, csize, offset = apply_zip64(data, usize, csize, offset)
            elif header_id == 0x5455 and len(data) >= 5 and data[0] & 1:
                utc = struct.unpack_from("<l", data, 1)[0]  # extended timestamp, UTC
        entries.append(
            Entry(
                index=len(entries),
                name=decode_name(raw, flags, extra),
                method=method,
                flags=flags,
                crc=crc,
                comp_size=csize,
                size=usize,
                header_offset=offset + prefix,
                dos_date=mdate,
                dos_time=mtime,
                external_attr=ext_attr,
                made_by=made_by,
                utc_mtime=utc,
            )
        )
    return entries


def local_header_lengths(header: bytes) -> tuple[int, int]:
    """(name length, extra length) from a 30-byte local file header."""
    if len(header) != LOCAL.size or header[:4] != LOCAL_SIG:
        raise ZipFormatError("no local file header where the index says one should be")
    fields = LOCAL.unpack(header)
    return fields[9], fields[10]


# -- decompression ------------------------------------------------------------------


class _Stored:
    eof = False
    unused_data = b""

    def decompress(self, data):
        return data


class _ZipLzma:
    """ZIP's LZMA flavour: version (2 bytes), properties size (2), properties, raw LZMA1."""

    def __init__(self) -> None:
        self._d = None
        self._head = b""
        self.eof = False

    def decompress(self, data):
        if self._d is None:
            self._head += bytes(data)
            if len(self._head) < 4:
                return b""
            props_size = struct.unpack_from("<H", self._head, 2)[0]
            if len(self._head) < 4 + props_size:
                return b""
            props = self._head[4 : 4 + props_size]
            lzma_filter = lzma._decode_filter_properties(lzma.FILTER_LZMA1, props)  # type: ignore[attr-defined]
            self._d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[lzma_filter])
            data = self._head[4 + props_size :]
            self._head = b""
        out = self._d.decompress(data)
        self.eof = self._d.eof
        return out

    @property
    def unused_data(self) -> bytes:
        return self._d.unused_data if self._d is not None else b""


def make_decompressor(method: int):
    if method == 0:
        return _Stored()
    if method == 8:
        return zlib.decompressobj(-15)
    if method == 12:
        return bz2.BZ2Decompressor()
    if method == 14:
        return _ZipLzma()
    if method == 95:
        return lzma.LZMADecompressor(lzma.FORMAT_XZ)
    if method == 93 and _zstd is not None:
        return _zstd.ZstdDecompressor()
    raise UnsupportedEntry(f"unsupported compression ({method_name(method)})")


DECOMPRESS_ERRORS = (zlib.error, OSError, lzma.LZMAError, EOFError, ValueError)


def inflate(entry: Entry, chunks: Iterable) -> Iterator:
    """Decompress an entry's data, verifying its size and CRC-32 as it goes.

    Raises ZipFormatError at the end if anything doesn't match, so callers that
    write to a temporary file can throw it away instead of keeping bad data.
    """
    decompressor = make_decompressor(entry.method)
    crc = 0
    total = 0
    for chunk in chunks:
        view = memoryview(chunk)
        for k in range(0, len(view), PIECE):
            if decompressor.eof:
                break  # padding after the end of the compressed stream
            try:
                out = decompressor.decompress(view[k : k + PIECE])
            except DECOMPRESS_ERRORS as exc:
                raise ZipFormatError(f"compressed data is corrupt ({exc})") from exc
            if out:
                total += len(out)
                if total > entry.size:
                    raise ZipFormatError(
                        f"decompresses to more than the {entry.size:,} bytes the archive declares"
                    )
                crc = zlib.crc32(out, crc)
                yield out
    flush = getattr(decompressor, "flush", None)
    if flush is not None:
        out = flush()
        if out:
            total += len(out)
            if total > entry.size:
                raise ZipFormatError(f"decompresses to more than the {entry.size:,} bytes the archive declares")
            crc = zlib.crc32(out, crc)
            yield out
    if total != entry.size:
        raise ZipFormatError(f"expected {entry.size:,} bytes but got {total:,} (corrupt data)")
    if crc != entry.crc:
        raise ZipFormatError("CRC-32 check failed (the data is corrupt)")
