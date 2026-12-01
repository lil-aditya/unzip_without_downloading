"""Decrypting password-protected zip entries.

Two schemes are in common use:

* Traditional PKWARE encryption ("ZipCrypto"): weak, but still what many tools
  produce by default. A 12-byte header precedes the data.
* WinZip AES (AES-128/192/256 in counter mode, HMAC-SHA1 authenticated), used by
  7-Zip, WinZip and others: salt + 2-byte password check before the data, a
  10-byte authentication code after it.

Everything here is standard library only. AES is implemented in pure Python
(validated against the FIPS-197 test vectors); if the `cryptography` package is
installed it is used instead because it is much faster.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Iterable, Iterator

from .zipformat import Entry, ZipFormatError


class WrongPassword(ZipFormatError):
    pass


# -- traditional PKWARE encryption ----------------------------------------------------


def _crc_entry(n: int) -> int:
    for _ in range(8):
        n = (n >> 1) ^ 0xEDB88320 if n & 1 else n >> 1
    return n


_CRC_TABLE = [_crc_entry(i) for i in range(256)]
# The keystream byte depends only on the low 16 bits of key 2, so look it up instead of multiplying.
_KEYSTREAM = [((((k | 2) * ((k | 2) ^ 1)) >> 8) & 0xFF) for k in range(65536)]


class ZipCryptoDecrypter:
    def __init__(self, password: bytes) -> None:
        self.k0, self.k1, self.k2 = 0x12345678, 0x23456789, 0x34567890
        for byte in password:
            self._update(byte)

    def _update(self, byte: int) -> None:
        self.k0 = (self.k0 >> 8) ^ _CRC_TABLE[(self.k0 ^ byte) & 0xFF]
        self.k1 = ((self.k1 + (self.k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        self.k2 = (self.k2 >> 8) ^ _CRC_TABLE[(self.k2 ^ (self.k1 >> 24)) & 0xFF]

    def decrypt(self, data) -> bytes:
        k0, k1, k2 = self.k0, self.k1, self.k2
        table, keystream = _CRC_TABLE, _KEYSTREAM
        out = bytearray(data)
        for i in range(len(out)):
            p = out[i] ^ keystream[k2 & 0xFFFF]
            out[i] = p
            k0 = (k0 >> 8) ^ table[(k0 ^ p) & 0xFF]
            k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
            k2 = (k2 >> 8) ^ table[(k2 ^ (k1 >> 24)) & 0xFF]
        self.k0, self.k1, self.k2 = k0, k1, k2
        return bytes(out)
