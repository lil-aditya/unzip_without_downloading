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
