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


# -- unit tests -----------------------------------------------------------------------


class Deflate64Tests(unittest.TestCase):
    def decode(self, data: bytes, deflate64: bool, piece: int) -> tuple[bytes, bytes]:
        d = DeflateDecompressor(deflate64=deflate64)
        out = b"".join(d.decompress(data[i : i + piece]) for i in range(0, len(data), piece))
        self.assertTrue(d.eof)
        return out, d.unused_data

    def test_plain_deflate_matches_zlib(self) -> None:
        rnd = random.Random(3)
        samples = [b"", b"a", rnd.randbytes(100_000), bytes(300_000),
                   b"".join(f"{i},{i % 7}\n".encode() for i in range(30_000))]
        for data in samples:
            for level in (0, 1, 9):
                c = zlib.compressobj(level, zlib.DEFLATED, -15)
                stream = c.compress(data) + c.flush() + b"after"
                for piece in (1, 777, 1 << 20):
                    with self.subTest(size=len(data), level=level, piece=piece):
                        out, rest = self.decode(stream, False, piece)
                        self.assertTrue(out == data)
                        self.assertEqual(rest, b"after")

    def test_deflate64_only_codes(self) -> None:
        rnd = random.Random(4)
        head = list(rnd.randbytes(64_000))
        tokens = head + [(1_000, 61_000), (500, 40_000)] + list(b"xyz") + [(2_997, 3)]
        expected = bytearray(head)
        for token in tokens[len(head):]:
            if isinstance(token, int):
                expected.append(token)
            else:
                length, distance = token
                for _ in range(length):
                    expected.append(expected[-distance])
        out, _ = self.decode(hand_made_deflate64(tokens), True, 4096)
        self.assertTrue(out == bytes(expected))

    def test_corrupt_data_raises(self) -> None:
        with self.assertRaises(DeflateError):
            DeflateDecompressor().decompress(b"\x07" + bytes(10))  # block type 3 doesn't exist

    def test_against_inflate64_if_installed(self) -> None:
        try:
            import inflate64
        except ImportError:
            self.skipTest("inflate64 is not installed")
        data = bytes(500_000) + random.Random(1).randbytes(100_000) * 2
        d = inflate64.Deflater()
        out, _ = self.decode(d.deflate(data) + d.flush(), True, 10_000)
        self.assertTrue(out == data)


class CryptoTests(unittest.TestCase):
    def test_aes_fips197_vectors(self) -> None:
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        vectors = {
            16: "69c4e0d86a7b0430d8cdb78070b4c55a",
            24: "dda97ca4864cdfe06eaf70a0ec0d7191",
            32: "8ea2b7ca516745bfeafc49904b496089",
        }
        for size, expected in vectors.items():
            self.assertEqual(PyAES(bytes(range(size))).encrypt_block(plain).hex(), expected)

    def test_test_helper_zipcrypto_is_readable_by_python_zipfile(self) -> None:
        archive = encrypted_zip({"a.txt": b"secret data " * 100}, "zipcrypto")
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            self.assertEqual(z.read("a.txt", pwd=PASSWORD), b"secret data " * 100)


class LinkTests(unittest.TestCase):
    def test_share_links(self) -> None:
        cases = {
            "https://drive.google.com/file/d/1AbC-dEf_9/view?usp=sharing":
                "https://drive.usercontent.google.com/download?id=1AbC-dEf_9&export=download&confirm=t",
            "https://drive.google.com/open?id=XYZ123":
                "https://drive.usercontent.google.com/download?id=XYZ123&export=download&confirm=t",
            "https://www.dropbox.com/scl/fi/abc/data.zip?rlkey=k1&dl=0":
                "https://www.dropbox.com/scl/fi/abc/data.zip?rlkey=k1&dl=1",
            "https://github.com/owner/repo/blob/main/files/data.zip":
                "https://github.com/owner/repo/raw/main/files/data.zip",
            "https://example.com/data.zip": "https://example.com/data.zip",
        }
        for link, expected in cases.items():
            self.assertEqual(direct_link(link), expected)


# -- end-to-end tests against the local server ----------------------------------------


class FeatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.mkdtemp(prefix="zipfetch-features-")
        root = cls.srv = os.path.join(cls.tmp, "srv")
        os.makedirs(root)
        cls.files = make_files()

        def put(name: str, data: bytes) -> None:
            with open(os.path.join(root, name), "wb") as f:
                f.write(data)

        buffer = io.BytesIO()
        write_zip(buffer, cls.files)
        cls.mixed = buffer.getvalue()
        put("mixed.zip", cls.mixed)

        for name in ("pyzipper_aes128.zip", "pyzipper_aes256.zip", "deflate64.zip"):
            shutil.copy(os.path.join(DATA, name), root)

        cls.secret = {"notes/secret.txt": b"top secret " * 3000, "plan.md": b"# plan\n" * 50, "empty.txt": b""}
        for scheme in ("zipcrypto", "aes1-128", "aes2-192", "aes2-256"):
            put(f"{scheme}.zip", encrypted_zip(cls.secret, scheme))
        tampered = bytearray(encrypted_zip(cls.secret, "aes2-256"))
        # local header (30) + name + AES extra (11) + salt (16) + password check (2): encrypted bytes start here
        tampered[30 + len("notes/secret.txt") + 11 + 18 + 2] ^= 0xFF
        put("tampered.zip", tampered)

        third = len(cls.mixed) // 3
        for i, piece in enumerate((cls.mixed[:third], cls.mixed[third : 2 * third], cls.mixed[2 * third :]), 1):
            put(f"pieces.zip.{i:03d}", piece)
        spanned = make_spanned(cls.mixed, [1_000_000, 2_200_000])
        for i, piece in enumerate(spanned[:-1], 1):
            put(f"spanned.z{i:02d}", piece)
        put("spanned.zip", spanned[-1])

        cls.tar_files = {k: v for k, v in cls.files.items() if not k.startswith("many/")}
        tar_buffer = io.BytesIO()
        with tarfile.open(fileobj=tar_buffer, mode="w") as tar:
            for name, data in cls.tar_files.items():
                info = tarfile.TarInfo(name)
                info.size, info.mtime = len(data), 1_700_000_000
                tar.addfile(info, io.BytesIO(data))
            link = tarfile.TarInfo("link-to-readme")
            link.type, link.linkname = tarfile.SYMTYPE, "readme.txt"
            tar.addfile(link)
            evil = tarfile.TarInfo("../evil.txt")
            evil.size = 4
            tar.addfile(evil, io.BytesIO(b"evil"))
        cls.tar = tar_buffer.getvalue()
        put("plain.tar", cls.tar)
        put("data.tar.gz", gzip.compress(cls.tar))
        put("data.tar.bz2", bz2.compress(cls.tar))
        put("data.tar.xz", lzma.compress(cls.tar))
        put("noext", gzip.compress(cls.tar))  # recognised by content, not by name
        gz = gzip.compress(cls.tar)
        put("split.tar.gz.001", gz[: len(gz) // 2])
        put("split.tar.gz.002", gz[len(gz) // 2 :])

        cls.csv = b"".join(f"{i},{i * 3},row\n".encode() for i in range(200_000))
        put("table.csv.gz", gzip.compress(cls.csv))
        put("two.txt.gz", gzip.compress(b"first part\n") + gzip.compress(b"second part\n"))
        put("cut.csv.gz", gzip.compress(cls.csv)[:-5000])
        put("page.zip", b"<html><body>Please log in</body></html>")

        cls.server = TestServer(root).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.server.reset()
        self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)

    def run_fetch(self, name: str, *, retries: int = 4, **options):
        names = {f.name for f in fields(Options)}
        opts = Options(out_dir=options.pop("out_dir", self.out), **{k: v for k, v in options.items() if k in names})
        source = HttpSource(self.server.url(name), retries=retries, backoff=0.01, timeout=10)
        return fetch(source, opts, Progress(quiet=True))

    def tree(self) -> dict[str, bytes]:
        found = {}
        for dirpath, dirnames, filenames in os.walk(self.out):
            if ".zipfetch" in dirnames:
                dirnames.remove(".zipfetch")
            for filename in filenames:
                full = os.path.join(dirpath, filename)
                with open(full, "rb") as f:
                    found[os.path.relpath(full, self.out).replace(os.sep, "/")] = f.read()
        return found

    def assertTree(self, expected: dict[str, bytes]) -> None:
        actual = self.tree()
        self.assertEqual(sorted(actual), sorted(expected))
        for name, data in expected.items():
            self.assertTrue(actual[name] == data, f"content differs: {name}")

    # -- Deflate64 and encryption ---------------------------------------------------------

    def test_deflate64_zip(self) -> None:
        result = self.run_fetch("deflate64.zip")
        self.assertTrue(result.ok, result)
        text = b"".join(f"line {i} of a deflate64 test\n".encode() for i in range(1_500))
        self.assertTree({"zeros.bin": bytes(3_000_000), "text.txt": text})

    def test_encrypted_zips(self) -> None:
        for scheme in ("zipcrypto", "aes1-128", "aes2-192", "aes2-256"):
            with self.subTest(scheme=scheme):
                self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
                result = self.run_fetch(f"{scheme}.zip", password=PASSWORD.decode())
                self.assertTrue(result.ok, result)
                self.assertTree(self.secret)

    def test_zips_made_by_pyzipper(self) -> None:
        expected = {
            "hello.txt": b"Hello from an AES-encrypted zip made by pyzipper!\n" * 40,
            "data/numbers.csv": "".join(f"{i},{i * i}\n" for i in range(300)).encode(),
            "tiny.txt": b"hi",
        }
        for name in ("pyzipper_aes128.zip", "pyzipper_aes256.zip"):
            with self.subTest(name=name):
                self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
                result = self.run_fetch(name, password="s3cret pass")
                self.assertTrue(result.ok, result)
                self.assertTree(expected)

    def test_password_problems(self) -> None:
        result = self.run_fetch("aes2-256.zip")
        self.assertEqual({f.reason for f in result.skipped}, {"encrypted: needs a password (--password)"})
        self.assertEqual(self.tree(), {})

        for scheme in ("zipcrypto", "aes2-256"):
            with self.assertRaises(WrongPassword):
                self.run_fetch(f"{scheme}.zip", password="nope")

        answers = iter(["wrong", "still wrong", PASSWORD.decode()])
        result = self.run_fetch("aes1-128.zip", ask_password=lambda: next(answers))
        self.assertTrue(result.ok, result)
        self.assertTree(self.secret)

    def test_tampered_aes_data_is_rejected(self) -> None:
        result = self.run_fetch("tampered.zip", password=PASSWORD.decode())
        self.assertEqual([f.name for f in result.failures], ["notes/secret.txt"])
        self.assertNotIn("notes/secret.txt", self.tree())

    def test_encrypted_zip_without_range_support(self) -> None:
        self.server.behavior.ranges = False
        result = self.run_fetch("zipcrypto.zip", password=PASSWORD.decode())
        self.assertEqual(result.mode, "stream")
        self.assertTrue(result.ok, result)
        self.assertTree(self.secret)

    # -- big files ------------------------------------------------------------------------

    def test_big_file_downloads_in_parallel_pieces(self) -> None:
        result = self.run_fetch("mixed.zip", big_entry=1 << 20, segment=256 * 1024)
        self.assertTrue(result.ok, result)
        self.assertTree(self.files)
        self.assertGreaterEqual(self.server.requests, 12)  # the 3 MB file alone is 12 pieces

    def test_big_stored_file_resumes_mid_file(self) -> None:
        # probe, file type, index, local header, then two 256 KB pieces; everything after fails
        self.server.behavior.fail_after = 6
        first = self.run_fetch("mixed.zip", jobs=1, big_entry=1 << 20, segment=256 * 1024, retries=1)
        self.assertIsNotNone(first.fatal)
        folder = os.path.join(self.out, "a", "b", "c")
        parts = [n for n in os.listdir(folder) if n.endswith(".part")]
        self.assertEqual(len(parts), 1)
        self.assertEqual(os.path.getsize(os.path.join(folder, parts[0])), 512 * 1024)

        self.server.reset()
        second = self.run_fetch("mixed.zip", jobs=1, big_entry=1 << 20, segment=256 * 1024)
        self.assertTrue(second.ok, second)
        self.assertTree(self.files)
        self.assertLess(self.server.bytes_sent, len(self.mixed) - 300_000)  # the first 512 KB weren't fetched again

    # -- split archives -------------------------------------------------------------------

    def test_numbered_pieces(self) -> None:
        for given in ("pieces.zip.001", "pieces.zip.003"):
            with self.subTest(given=given):
                self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
                result = self.run_fetch(given)
                self.assertTrue(result.ok, result)
                self.assertTree(self.files)

    def test_spanned_zip(self) -> None:
        for given in ("spanned.zip", "spanned.z01"):
            with self.subTest(given=given):
                self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
                result = self.run_fetch(given)
                self.assertTrue(result.ok, result)
                self.assertTree(self.files)

    def test_spanned_zip_selective(self) -> None:
        result = self.run_fetch("spanned.zip", include=["many"])
        self.assertTrue(result.ok, result)
        self.assertTree({k: v for k, v in self.files.items() if k.startswith("many/")})

    # -- tar and compressed files ---------------------------------------------------------

    def test_tar_formats(self) -> None:
        for name in ("plain.tar", "data.tar.gz", "data.tar.bz2", "data.tar.xz", "noext", "split.tar.gz.001"):
            with self.subTest(name=name):
                self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
                result = self.run_fetch(name)
                self.assertEqual(result.mode, "tar")
                self.assertTrue(result.ok, result)
                self.assertTree(self.tar_files)
                skipped = {f.name: f.reason for f in result.skipped}
                self.assertIn("unsafe", skipped["../evil.txt"])
                self.assertIn("links", skipped["link-to-readme"])
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "evil.txt")))

    def test_tar_selective(self) -> None:
        result = self.run_fetch("data.tar.gz", include=["a"])
        self.assertTrue(result.ok, result)
        self.assertTree({k: v for k, v in self.tar_files.items() if k.startswith("a/")})

    def test_tar_survives_dropped_connections_mid_stream(self) -> None:
        self.server.behavior.drop_after = 300_000
        self.server.behavior.drops_left = 3
        result = self.run_fetch("data.tar.xz")
        self.assertTrue(result.ok, result)
        self.assertTree(self.tar_files)

    def test_tar_resumes_by_skipping_finished_files(self) -> None:
        self.server.behavior.ranges = False
        self.server.behavior.drop_after = len(self.tar) - 2_000_000  # in the middle of a/b/text.log
        self.server.behavior.drops_left = 2  # the probe uses up one
        first = self.run_fetch("plain.tar")
        self.assertIsNotNone(first.fatal)
        self.assertGreater(first.files_written, 0)

        self.server.reset()
        self.server.behavior.ranges = False
        second = self.run_fetch("plain.tar")
        self.assertTrue(second.ok, second)
        self.assertEqual(second.already_done, first.files_written)
        self.assertTree(self.tar_files)

    def test_single_compressed_file(self) -> None:
        result = self.run_fetch("table.csv.gz")
        self.assertEqual(result.mode, "single")
        self.assertTrue(result.ok, result)
        self.assertTree({"table.csv": self.csv})

        self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
        self.assertTrue(self.run_fetch("two.txt.gz").ok)
        self.assertTree({"two.txt": b"first part\nsecond part\n"})

        self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)
        result = self.run_fetch("cut.csv.gz")
        self.assertIsNotNone(result.fatal)
        self.assertEqual(self.tree(), {})

    # -- links and listings ---------------------------------------------------------------

    def test_web_page_instead_of_file(self) -> None:
        self.server.behavior.content_type = "text/html; charset=utf-8"
        with self.assertRaises(SourceError) as caught:
            self.run_fetch("page.zip")
        self.assertIn("web page", str(caught.exception))

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err), mock.patch("zipfetch.cli._setup_output"):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_ls_json_and_split_listing(self) -> None:
        code, out, err = self.run_cli("ls", self.server.url("spanned.z01"), "--json")
        self.assertEqual(code, 0, err)
        listing = json.loads(out)
        self.assertEqual(listing["archive"]["parts"], 3)
        self.assertEqual(listing["archive"]["files"], len(self.files))
        names = {e["name"] for e in listing["entries"]}
        self.assertTrue(set(self.files) <= names)

        code, out, err = self.run_cli("ls", self.server.url("aes2-256.zip"))
        self.assertEqual(code, 0, err)
        self.assertIn("encrypted, AES-256", out)

        code, _, err = self.run_cli("ls", self.server.url("data.tar.gz"))
        self.assertEqual(code, 2)
        self.assertIn("no index", err)

    def test_cli_password_option(self) -> None:
        code, _, err = self.run_cli("get", self.server.url("aes2-256.zip"), "-o", self.out, "-q",
                                    "--password", PASSWORD.decode())
        self.assertEqual(code, 0, err)
        self.assertTree(self.secret)
        code, _, err = self.run_cli("get", self.server.url("aes2-256.zip"), "-o", self.out + "x", "-q",
                                    "--password", "nope")
        self.assertEqual(code, 2)
        self.assertIn("wrong password", err)


if __name__ == "__main__":
    unittest.main()
