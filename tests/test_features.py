"""Tests for Deflate64, encryption, big files, split archives, tar/gz streaming and links.

Run from the project folder:  python -m unittest -v
"""

from __future__ import annotations

import bisect
import bz2
import gzip
import hashlib
import hmac
import io
import json
import lzma
import os
import random
import shutil
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import fields
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.server import TestServer  # noqa: E402
from tests.test_zipfetch import make_files, write_zip  # noqa: E402
from zipfetch import cli  # noqa: E402
from zipfetch.crypto import AES_KEY_SIZE, PyAES, WrongPassword, ZipCryptoDecrypter  # noqa: E402
from zipfetch.deflate64 import DeflateDecompressor, DeflateError  # noqa: E402
from zipfetch.extract import Options, fetch  # noqa: E402
from zipfetch.links import direct_link  # noqa: E402
from zipfetch.progress import Progress  # noqa: E402
from zipfetch.source import HttpSource, SourceError  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
PASSWORD = b"correct horse"


# -- building test archives -----------------------------------------------------------


def raw_zip(entries) -> bytes:
    """A zip from (name, stored_bytes, method, crc, size, flags, extra) tuples, with no extra logic."""
    local, central = bytearray(), bytearray()
    for name, payload, method, crc, size, flags, extra in entries:
        raw = name.encode()
        offset = len(local)
        local += struct.pack("<4s5H3L2H", b"PK\x03\x04", 51, flags, method, 0x6000, 0x5821,
                             crc, len(payload), size, len(raw), len(extra)) + raw + extra + payload
        central += struct.pack("<4s6H3L5H2L", b"PK\x01\x02", 51, 51, flags, method, 0x6000, 0x5821,
                               crc, len(payload), size, len(raw), len(extra), 0, 0, 0, 0, offset) + raw + extra
    end = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, len(entries), len(entries), len(central), len(local), 0)
    return bytes(local + central) + end


def deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def zipcrypto_encrypt(password: bytes, data: bytes, check: int) -> bytes:
    keys = ZipCryptoDecrypter(password)
    out = bytearray()
    for plain in random.Random(5).randbytes(11) + bytes([check]) + data:
        k = keys.k2 | 2
        out.append(plain ^ (((k * (k ^ 1)) >> 8) & 0xFF))
        keys._update(plain)
    return bytes(out)


def winzip_aes_encrypt(password: bytes, data: bytes, strength: int) -> bytes:
    size = AES_KEY_SIZE[strength]
    salt = bytes(range(4 + 4 * strength))
    material = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * size + 2)
    aes = PyAES(material[:size])
    stream = b"".join(aes.encrypt_block((i + 1).to_bytes(16, "little")) for i in range((len(data) + 15) // 16))
    encrypted = bytes(a ^ b for a, b in zip(data, stream))
    mac = hmac.new(material[size : 2 * size], encrypted, "sha1").digest()[:10]
    return salt + material[-2:] + encrypted + mac


def encrypted_zip(files: dict[str, bytes], scheme: str) -> bytes:
    entries = []
    for name, data in files.items():
        compressed, crc = deflate(data), zlib.crc32(data)
        if scheme == "zipcrypto":
            payload = zipcrypto_encrypt(PASSWORD, compressed, crc >> 24)
            entries.append((name, payload, 8, crc, len(data), 0x1, b""))
        else:  # "aes1-128", "aes2-256", ...
            version, strength = int(scheme[3]), {"128": 1, "192": 2, "256": 3}[scheme[5:]]
            extra = struct.pack("<HHH2sBH", 0x9901, 7, version, b"AE", strength, 8)
            payload = winzip_aes_encrypt(PASSWORD, compressed, strength)
            entries.append((name, payload, 99, crc if version == 1 else 0, len(data), 0x1, extra))
    return raw_zip(entries)


def make_spanned(zip_bytes: bytes, cuts: list[int]) -> list[bytes]:
    """Turn a normal zip into a spanned set (.z01, .z02, ..., .zip) cut at the given offsets."""
    buf = bytearray(b"PK\x07\x08" + zip_bytes)  # spanning marker; every offset moves by 4
    starts = [0] + cuts

    def locate(position: int) -> tuple[int, int]:
        disk = bisect.bisect_right(starts, position) - 1
        return disk, position - starts[disk]

    end = buf.rfind(b"PK\x05\x06")
    _, _, _, _, count, cd_size, cd_offset, comment_len = struct.unpack_from("<4s4H2LH", buf, end)
    pos = cd_offset + 4
    for _ in range(count):
        name_len, extra_len, comment = struct.unpack_from("<3H", buf, pos + 28)
        disk, local = locate(struct.unpack_from("<L", buf, pos + 42)[0] + 4)
        struct.pack_into("<H", buf, pos + 34, disk)
        struct.pack_into("<L", buf, pos + 42, local)
        pos += 46 + name_len + extra_len + comment
    cd_disk, cd_local = locate(cd_offset + 4)
    struct.pack_into("<4s4H2LH", buf, end, b"PK\x05\x06", len(cuts), cd_disk, count, count, cd_size, cd_local, comment_len)
    return [bytes(buf[a:b]) for a, b in zip(starts, cuts + [len(buf)])]


class _BitWriter:
    def __init__(self) -> None:
        self.value = 0
        self.count = 0

    def bits(self, value: int, n: int) -> None:  # stored least significant bit first
        self.value |= value << self.count
        self.count += n

    def code(self, code: int, n: int) -> None:  # Huffman codes go most significant bit first
        self.bits(int(format(code, f"0{n}b")[::-1], 2), n)

    def literal(self, symbol: int) -> None:  # fixed Huffman literal/length code
        if symbol < 144:
            self.code(0x30 + symbol, 8)
        elif symbol < 256:
            self.code(0x190 + symbol - 144, 9)
        elif symbol < 280:
            self.code(symbol - 256, 7)
        else:
            self.code(0xC0 + symbol - 280, 8)

    def to_bytes(self) -> bytes:
        return self.value.to_bytes((self.count + 7) // 8, "little")


def hand_made_deflate64(tokens) -> bytes:
    """A one-block, fixed-Huffman Deflate64 stream from literals and (length, distance) matches."""
    dist_base = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
                 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153]
    dist_extra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14]
    w = _BitWriter()
    w.bits(1, 1)  # final block
    w.bits(1, 2)  # fixed Huffman codes
    for token in tokens:
        if isinstance(token, int):
            w.literal(token)
            continue
        length, distance = token
        w.literal(285)  # Deflate64: length = 3 + 16 extra bits
        w.bits(length - 3, 16)
        code = bisect.bisect_right(dist_base, distance) - 1
        w.code(code, 5)
        w.bits(distance - dist_base[code], dist_extra[code])
    w.literal(256)
    return w.to_bytes()
