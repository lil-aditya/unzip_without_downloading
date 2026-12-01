"""Pure-Python Deflate64 decompressor (ZIP method 9, "enhanced deflate").

Deflate64 is ordinary deflate with three changes: a 64 KB window instead of 32 KB,
two extra distance codes (30 and 31), and length code 285 meaning "3 + 16 extra
bits" instead of a fixed 258. Windows Explorer uses it for some large zips, and
Python's zlib can't read it.

The interface matches zlib.decompressobj(): decompress(data) returns whatever
output the input so far allows, `eof` turns true at the end of the stream, and
`unused_data` holds any bytes after it. Input can arrive in pieces of any size:
when a piece ends in the middle of a code, decoding rolls back to the start of
that code and continues when more input arrives.

DeflateDecompressor(deflate64=False) decodes plain deflate; the tests use that to
check the decoder against zlib.

If the optional C package `inflate64` is installed it is used instead, because it
is much faster (see zipformat.make_decompressor).
"""

from __future__ import annotations


class DeflateError(ValueError):
    """The compressed data is invalid."""


class _NeedInput(Exception):
    pass


_LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227]
_LEN_EXTRA = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4
_DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
              2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153]
_DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14]
_CODE_LENGTH_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


def _build(lengths: list[int]) -> tuple[list[int], int]:
    """Lookup table for a canonical Huffman code.

    The table is indexed by the next `maxlen` input bits (least significant bit
    first, as deflate stores them). Each entry is (symbol << 4) | code_length, or
    0 where no code exists.
    """
    maxlen = max(lengths, default=0)
    if maxlen == 0:
        return [0, 0], 1
    counts = [0] * 16
    for n in lengths:
        counts[n] += 1
    counts[0] = 0
    code = 0
    next_code = [0] * 16
    for bits in range(1, 16):
        code = (code + counts[bits - 1]) << 1
        next_code[bits] = code
    size = 1 << maxlen
    table = [0] * size
    for symbol, n in enumerate(lengths):
        if n == 0:
            continue
        code = next_code[n]
        next_code[n] += 1
        if code >= 1 << n:
            raise DeflateError("over-subscribed Huffman code")
        reversed_code = int(format(code, f"0{n}b")[::-1], 2)
        entry = (symbol << 4) | n
        for index in range(reversed_code, size, 1 << n):
            table[index] = entry
    return table, maxlen


_FIXED = None


def _fixed_tables():
    global _FIXED
    if _FIXED is None:
        literal_lengths = [8] * 144 + [9] * 112 + [7] * 24 + [8] * 8
        _FIXED = (_build(literal_lengths), _build([5] * 32))
    return _FIXED
