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
