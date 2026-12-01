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


# -- AES (encryption direction only: counter mode never needs to decrypt a block) ----


def _rotl8(x: int, shift: int) -> int:
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


def _make_sbox() -> list[int]:
    # Walk the multiplicative group of GF(2^8) with generator 3, keeping p and its
    # inverse q in step, and apply the affine transform to each inverse.
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        sbox[p] = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_SBOX = _make_sbox()


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _ror32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


_T0 = [(_xtime(s) << 24) | (s << 16) | (s << 8) | (_xtime(s) ^ s) for s in _SBOX]
_T1 = [_ror32(t, 8) for t in _T0]
_T2 = [_ror32(t, 16) for t in _T0]
_T3 = [_ror32(t, 24) for t in _T0]


class PyAES:
    """AES block encryption (FIPS-197), 128/192/256-bit keys."""

    def __init__(self, key: bytes) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError("AES keys are 16, 24 or 32 bytes")
        nk = len(key) // 4
        self.rounds = nk + 6
        words = list(struct.unpack(f">{nk}I", key))
        rcon = 1
        sbox = _SBOX
        for i in range(nk, 4 * (self.rounds + 1)):
            t = words[i - 1]
            if i % nk == 0:
                t = ((t << 8) & 0xFFFFFFFF) | (t >> 24)  # RotWord
                t = (sbox[t >> 24] << 24) | (sbox[(t >> 16) & 0xFF] << 16) | (sbox[(t >> 8) & 0xFF] << 8) | sbox[t & 0xFF]
                t ^= rcon << 24
                rcon = _xtime(rcon)
            elif nk > 6 and i % nk == 4:
                t = (sbox[t >> 24] << 24) | (sbox[(t >> 16) & 0xFF] << 16) | (sbox[(t >> 8) & 0xFF] << 8) | sbox[t & 0xFF]
            words.append(words[i - nk] ^ t)
        self._w = words

    def encrypt_block(self, block: bytes) -> bytes:
        w = self._w
        t0, t1, t2, t3, sbox = _T0, _T1, _T2, _T3, _SBOX
        s0, s1, s2, s3 = struct.unpack(">4I", block)
        s0 ^= w[0]
        s1 ^= w[1]
        s2 ^= w[2]
        s3 ^= w[3]
        k = 4
        for _ in range(self.rounds - 1):
            n0 = t0[s0 >> 24] ^ t1[(s1 >> 16) & 0xFF] ^ t2[(s2 >> 8) & 0xFF] ^ t3[s3 & 0xFF] ^ w[k]
            n1 = t0[s1 >> 24] ^ t1[(s2 >> 16) & 0xFF] ^ t2[(s3 >> 8) & 0xFF] ^ t3[s0 & 0xFF] ^ w[k + 1]
            n2 = t0[s2 >> 24] ^ t1[(s3 >> 16) & 0xFF] ^ t2[(s0 >> 8) & 0xFF] ^ t3[s1 & 0xFF] ^ w[k + 2]
            n3 = t0[s3 >> 24] ^ t1[(s0 >> 16) & 0xFF] ^ t2[(s1 >> 8) & 0xFF] ^ t3[s2 & 0xFF] ^ w[k + 3]
            s0, s1, s2, s3 = n0, n1, n2, n3
            k += 4
        r0 = (sbox[s0 >> 24] << 24) | (sbox[(s1 >> 16) & 0xFF] << 16) | (sbox[(s2 >> 8) & 0xFF] << 8) | sbox[s3 & 0xFF]
        r1 = (sbox[s1 >> 24] << 24) | (sbox[(s2 >> 16) & 0xFF] << 16) | (sbox[(s3 >> 8) & 0xFF] << 8) | sbox[s0 & 0xFF]
        r2 = (sbox[s2 >> 24] << 24) | (sbox[(s3 >> 16) & 0xFF] << 16) | (sbox[(s0 >> 8) & 0xFF] << 8) | sbox[s1 & 0xFF]
        r3 = (sbox[s3 >> 24] << 24) | (sbox[(s0 >> 16) & 0xFF] << 16) | (sbox[(s1 >> 8) & 0xFF] << 8) | sbox[s2 & 0xFF]
        return struct.pack(">4I", r0 ^ w[k], r1 ^ w[k + 1], r2 ^ w[k + 2], r3 ^ w[k + 3])

    def encrypt_blocks(self, data: bytes) -> bytes:
        return b"".join(self.encrypt_block(data[i : i + 16]) for i in range(0, len(data), 16))


def _block_encrypter(key: bytes):
    """A function encrypting a run of 16-byte blocks independently (ECB)."""
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return PyAES(key).encrypt_blocks
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update


def _xor(data, keystream: bytes) -> bytes:
    n = len(data)
    return (int.from_bytes(data, "little") ^ int.from_bytes(keystream[:n], "little")).to_bytes(n, "little")


AES_SALT_SIZE = {1: 8, 2: 12, 3: 16}
AES_KEY_SIZE = {1: 16, 2: 24, 3: 32}


class WinZipAESDecrypter:
    """WinZip AE-1/AE-2: PBKDF2-HMAC-SHA1 keys, AES-CTR with a little-endian counter."""

    def __init__(self, password: bytes, strength: int, salt: bytes, check: bytes) -> None:
        size = AES_KEY_SIZE[strength]
        material = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * size + 2)
        if not hmac.compare_digest(material[-2:], check):
            raise WrongPassword("wrong password")
        self._encrypt = _block_encrypter(material[:size])
        self._mac = hmac.new(material[size : 2 * size], digestmod=hashlib.sha1)
        self._counter = 1
        self._keystream = b""

    def decrypt(self, data) -> bytes:
        self._mac.update(data)
        short = len(data) - len(self._keystream)
        if short > 0:
            blocks = (short + 15) // 16
            counters = b"".join((self._counter + i).to_bytes(16, "little") for i in range(blocks))
            self._counter += blocks
            self._keystream += self._encrypt(counters)
        out = _xor(data, self._keystream)
        self._keystream = self._keystream[len(data) :]
        return out

    def verify(self, code: bytes) -> None:
        if not hmac.compare_digest(self._mac.digest()[:10], code):
            raise ZipFormatError("authentication failed: the data is corrupt or was tampered with")


# -- entry pipeline -------------------------------------------------------------------


class _Taker:
    """Takes exact byte counts from an iterator of chunks."""

    def __init__(self, chunks: Iterable) -> None:
        self._it = iter(chunks)
        self._buf = b""

    def take(self, n: int) -> bytes:
        while len(self._buf) < n:
            try:
                self._buf += bytes(next(self._it))
            except StopIteration:
                raise ZipFormatError("encrypted data is truncated") from None
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def stream(self, n: int) -> Iterator[bytes]:
        while n > 0:
            if not self._buf:
                try:
                    self._buf = bytes(next(self._it))
                except StopIteration:
                    raise ZipFormatError("encrypted data is truncated") from None
            piece, self._buf = self._buf[:n], self._buf[n:]
            n -= len(piece)
            yield piece


def decrypt(entry: Entry, chunks: Iterable, password: bytes) -> Iterator[bytes]:
    """Turn an encrypted entry's raw bytes (exactly comp_size of them) into its compressed data."""
    taker = _Taker(chunks)
    if entry.aes is not None:
        strength = entry.aes[0]
        salt_size = AES_SALT_SIZE[strength]
        header = taker.take(salt_size + 2)
        decrypter = WinZipAESDecrypter(password, strength, header[:salt_size], header[salt_size:])
        body = entry.comp_size - salt_size - 2 - 10
        if body < 0:
            raise ZipFormatError("encrypted entry is too short")
        for piece in taker.stream(body):
            yield decrypter.decrypt(piece)
        decrypter.verify(taker.take(10))
        return
    if entry.comp_size < 12:
        raise ZipFormatError("encrypted entry is too short")
    decrypter = ZipCryptoDecrypter(password)
    header = decrypter.decrypt(taker.take(12))
    # The last header byte repeats part of the CRC (or of the time, when sizes follow the data).
    check = (entry.dos_time >> 8) & 0xFF if entry.flags & 0x08 else (entry.crc >> 24) & 0xFF
    if header[11] != check:
        raise WrongPassword("wrong password")
    for piece in taker.stream(entry.comp_size - 12):
        yield decrypter.decrypt(piece)


def password_matches(source, entry: Entry, password: bytes) -> bool:
    """Check a password against one entry, downloading only its first few bytes."""
    from .zipformat import LOCAL_HEADER_SIZE, local_header_lengths

    name_len, extra_len = local_header_lengths(
        source.read_range(entry.header_offset, entry.header_offset + LOCAL_HEADER_SIZE)
    )
    start = entry.header_offset + LOCAL_HEADER_SIZE + name_len + extra_len
    if entry.aes is not None:
        salt_size = AES_SALT_SIZE[entry.aes[0]]
        header = source.read_range(start, start + salt_size + 2)
        try:
            WinZipAESDecrypter(password, entry.aes[0], header[:salt_size], header[salt_size:])
        except WrongPassword:
            return False
        return True
    header = ZipCryptoDecrypter(password).decrypt(source.read_range(start, start + 12))
    check = (entry.dos_time >> 8) & 0xFF if entry.flags & 0x08 else (entry.crc >> 24) & 0xFF
    return header[11] == check


def checks_crc(entry: Entry) -> bool:
    """AE-2 entries store no CRC (the HMAC protects them instead)."""
    return not (entry.aes is not None and entry.aes[1] == 2)
