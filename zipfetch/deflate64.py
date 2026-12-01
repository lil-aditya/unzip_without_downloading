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


class DeflateDecompressor:
    HEADER, STORED, CODES, DONE = range(4)

    def __init__(self, deflate64: bool = True) -> None:
        self._deflate64 = deflate64
        self._window = 65536 if deflate64 else 32768
        self._in = b""  # input not yet consumed
        self._pos = 0
        self._bitbuf = 0  # bits taken from the input but not yet used, LSB first
        self._bitcnt = 0
        self._history = bytearray()  # output, trimmed to the last window's worth
        self._state = self.HEADER
        self._final = False
        self._stored_left = 0
        self._literals = self._distances = None
        self.eof = False
        self.unused_data = b""

    # -- public ---------------------------------------------------------------------

    def decompress(self, data) -> bytes:
        if self.eof:
            self.unused_data += bytes(data)
            return b""
        if self._pos:
            self._in = self._in[self._pos :]
            self._pos = 0
        self._in += bytes(data)
        history = self._history
        start = len(history)
        while not self.eof:
            if self._state == self.HEADER:
                progressed = self._block_header()
            elif self._state == self.STORED:
                progressed = self._stored_block()
            else:
                progressed = self._coded_block()
            if not progressed:
                break
        out = bytes(history[start:])
        if len(history) > 4 * self._window:
            del history[: len(history) - self._window]
        return out

    # -- bit reading (block headers; the hot loop inlines its own) -------------------

    def _need(self, n: int) -> None:
        while self._bitcnt < n:
            if self._pos >= len(self._in):
                raise _NeedInput
            self._bitbuf |= self._in[self._pos] << self._bitcnt
            self._pos += 1
            self._bitcnt += 8

    def _bits(self, n: int) -> int:
        self._need(n)
        value = self._bitbuf & ((1 << n) - 1)
        self._bitbuf >>= n
        self._bitcnt -= n
        return value

    def _symbol(self, table: list[int], maxlen: int) -> int:
        try:
            self._need(maxlen)
        except _NeedInput:
            pass  # a short code may still be complete
        entry = table[self._bitbuf & ((1 << maxlen) - 1)]
        n = entry & 15
        if n == 0 or n > self._bitcnt:
            if self._bitcnt >= maxlen:
                raise DeflateError("invalid Huffman code")
            raise _NeedInput
        self._bitbuf >>= n
        self._bitcnt -= n
        return entry >> 4

    # -- blocks ---------------------------------------------------------------------

    def _block_header(self) -> bool:
        saved = (self._pos, self._bitbuf, self._bitcnt)
        try:
            final = self._bits(1)
            block_type = self._bits(2)
            if block_type == 0:
                drop = self._bitcnt & 7  # stored blocks start on a byte boundary
                self._bitbuf >>= drop
                self._bitcnt -= drop
                length = self._bits(16)
                if self._bits(16) != length ^ 0xFFFF:
                    raise DeflateError("corrupt stored block length")
                self._stored_left = length
                state = self.STORED
            elif block_type == 1:
                self._literals, self._distances = _fixed_tables()
                state = self.CODES
            elif block_type == 2:
                self._literals, self._distances = self._dynamic_tables()
                state = self.CODES
            else:
                raise DeflateError("invalid block type")
        except _NeedInput:
            self._pos, self._bitbuf, self._bitcnt = saved
            return False
        self._final = bool(final)
        self._state = state
        return True

    def _dynamic_tables(self):
        literal_count = self._bits(5) + 257
        distance_count = self._bits(5) + 1
        code_length_count = self._bits(4) + 4
        code_lengths = [0] * 19
        for i in range(code_length_count):
            code_lengths[_CODE_LENGTH_ORDER[i]] = self._bits(3)
        table, maxlen = _build(code_lengths)
        lengths: list[int] = []
        total = literal_count + distance_count
        while len(lengths) < total:
            symbol = self._symbol(table, maxlen)
            if symbol < 16:
                lengths.append(symbol)
            elif symbol == 16:
                if not lengths:
                    raise DeflateError("length repeat with nothing to repeat")
                lengths += [lengths[-1]] * (3 + self._bits(2))
            elif symbol == 17:
                lengths += [0] * (3 + self._bits(3))
            else:
                lengths += [0] * (11 + self._bits(7))
        if len(lengths) > total:
            raise DeflateError("too many code lengths")
        if lengths[256] == 0:
            raise DeflateError("missing end-of-block code")
        return _build(lengths[:literal_count]), _build(lengths[literal_count:])

    def _stored_block(self) -> bool:
        history = self._history
        left = self._stored_left
        while left and self._bitcnt >= 8:  # whole bytes already pulled into the bit buffer
            history.append(self._bitbuf & 0xFF)
            self._bitbuf >>= 8
            self._bitcnt -= 8
            left -= 1
        if left:
            take = min(left, len(self._in) - self._pos)
            history += self._in[self._pos : self._pos + take]
            self._pos += take
            left -= take
        self._stored_left = left
        if left:
            return False
        self._end_block()
        return True

    def _end_block(self) -> None:
        if not self._final:
            self._state = self.HEADER
            return
        self._state = self.DONE
        self.eof = True
        drop = self._bitcnt & 7
        whole = self._bitbuf >> drop
        self.unused_data = whole.to_bytes((self._bitcnt - drop) // 8, "little") + bytes(self._in[self._pos :])
        self._in, self._pos, self._bitbuf, self._bitcnt = b"", 0, 0, 0

    def _coded_block(self) -> bool:
        """Decode literals and matches until the block ends or the input runs out."""
        data = self._in
        n = len(data)
        pos, buf, cnt = self._pos, self._bitbuf, self._bitcnt
        history = self._history
        literals, literal_max = self._literals
        distances, distance_max = self._distances
        literal_mask = (1 << literal_max) - 1
        distance_mask = (1 << distance_max) - 1
        deflate64 = self._deflate64
        distance_codes = 32 if deflate64 else 30

        while True:
            saved_pos, saved_buf, saved_cnt = pos, buf, cnt

            while cnt < literal_max and pos < n:
                buf |= data[pos] << cnt
                pos += 1
                cnt += 8
            entry = literals[buf & literal_mask]
            length_bits = entry & 15
            if length_bits == 0 or length_bits > cnt:
                if cnt >= literal_max:
                    raise DeflateError("invalid literal/length code")
                break
            buf >>= length_bits
            cnt -= length_bits
            symbol = entry >> 4

            if symbol < 256:
                history.append(symbol)
                continue
            if symbol == 256:
                self._pos, self._bitbuf, self._bitcnt = pos, buf, cnt
                self._end_block()
                return True

            symbol -= 257
            if symbol > 28:
                raise DeflateError("invalid length code")
            if symbol == 28:
                base, extra = (3, 16) if deflate64 else (258, 0)
            else:
                base, extra = _LEN_BASE[symbol], _LEN_EXTRA[symbol]
            if extra:
                while cnt < extra and pos < n:
                    buf |= data[pos] << cnt
                    pos += 1
                    cnt += 8
                if cnt < extra:
                    break
                length = base + (buf & ((1 << extra) - 1))
                buf >>= extra
                cnt -= extra
            else:
                length = base

            while cnt < distance_max and pos < n:
                buf |= data[pos] << cnt
                pos += 1
                cnt += 8
            entry = distances[buf & distance_mask]
            length_bits = entry & 15
            if length_bits == 0 or length_bits > cnt:
                if cnt >= distance_max:
                    raise DeflateError("invalid distance code")
                break
            buf >>= length_bits
            cnt -= length_bits
            symbol = entry >> 4
            if symbol >= distance_codes:
                raise DeflateError("invalid distance code")
            extra = _DIST_EXTRA[symbol]
            if extra:
                while cnt < extra and pos < n:
                    buf |= data[pos] << cnt
                    pos += 1
                    cnt += 8
                if cnt < extra:
                    break
                distance = _DIST_BASE[symbol] + (buf & ((1 << extra) - 1))
                buf >>= extra
                cnt -= extra
            else:
                distance = _DIST_BASE[symbol]

            if distance > len(history):
                raise DeflateError("match refers to data before the start of the stream")
            start = len(history) - distance
            if length <= distance:
                history += history[start : start + length]
            else:  # overlapping match: the last `distance` bytes repeat
                pattern = history[start:]
                repeats, rest = divmod(length, distance)
                history += pattern * repeats + pattern[:rest]

        # The input ran out in the middle of a code: roll back to where it started.
        self._pos, self._bitbuf, self._bitcnt = saved_pos, saved_buf, saved_cnt
        return False
