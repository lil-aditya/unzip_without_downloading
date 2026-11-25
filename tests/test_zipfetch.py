"""End-to-end tests against a local HTTP server.

Run from the project folder:  python -m unittest -v
"""

from __future__ import annotations

import io
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import fields
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.server import TestServer  # noqa: E402
from zipfetch import cli  # noqa: E402
from zipfetch.extract import NotEnoughSpace, Options, fetch  # noqa: E402
from zipfetch.progress import Progress  # noqa: E402
from zipfetch.source import HttpSource, LocalSource  # noqa: E402
from zipfetch.zipformat import read_archive  # noqa: E402

DATE = (2024, 5, 17, 12, 30, 0)
METHOD_FOR = {
    "a/b/c/random.bin": zipfile.ZIP_STORED,
    "a/b/text.log": zipfile.ZIP_BZIP2,
    "readme.txt": zipfile.ZIP_LZMA,
}


def make_files() -> dict[str, bytes]:
    rnd = random.Random(1234)
    files = {
        "readme.txt": b"hello zipfetch\n" * 200,
        "données/naïve ☃.txt": "unicode ✓\n".encode() * 50,
        "empty.txt": b"",
        "a/b/c/random.bin": rnd.randbytes(3 * 1024 * 1024),
        "a/b/text.log": "".join(f"line {i} {'x' * (i % 50)}\n" for i in range(100_000)).encode(),
    }
    for i in range(300):
        files[f"many/f{i:03d}.txt"] = f"small file {i}\n".encode() * (i % 7 + 1)
    return files


def write_zip(target, files: dict[str, bytes], *, methods=METHOD_FOR, dirs=("emptydir/",), force_zip64=False):
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        for d in dirs:
            z.mkdir(d)
        for name, data in files.items():
            info = zipfile.ZipInfo(name, date_time=DATE)
            info.compress_type = methods.get(name, zipfile.ZIP_DEFLATED)
            with z.open(info, "w", force_zip64=force_zip64) as f:
                f.write(data)


class _NoSeek(io.RawIOBase):
    """Makes zipfile write a 'streamed' archive, with data descriptors after each file."""

    def __init__(self, f) -> None:
        self._f = f

    def writable(self) -> bool:
        return True

    def write(self, b) -> int:
        return self._f.write(b)


def patch_central(data: bytearray, name: str, *, flags_or: int = 0, method: int | None = None) -> None:
    """Edit an entry's record in the central directory."""
    raw = name.encode()
    pos = data.find(b"PK\x01\x02")
    while pos >= 0:
        name_len = struct.unpack_from("<H", data, pos + 28)[0]
        if bytes(data[pos + 46 : pos + 46 + name_len]) == raw:
            flags = struct.unpack_from("<H", data, pos + 8)[0]
            struct.pack_into("<H", data, pos + 8, flags | flags_or)
            if method is not None:
                struct.pack_into("<H", data, pos + 10, method)
            return
        pos = data.find(b"PK\x01\x02", pos + 4)
    raise KeyError(name)


class ZipfetchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.mkdtemp(prefix="zipfetch-test-")
        root = cls.srv = os.path.join(cls.tmp, "srv")
        os.makedirs(root)
        cls.files = make_files()

        mixed = os.path.join(root, "mixed.zip")
        write_zip(mixed, cls.files)
        with open(mixed, "rb") as f:
            cls.mixed_bytes = f.read()

        cls.stream_files = {k: v for k, v in cls.files.items() if k != "a/b/c/random.bin"}
        with open(os.path.join(root, "descriptor.zip"), "wb") as f:
            write_zip(_NoSeek(f), cls.stream_files, methods={"a/b/text.log": zipfile.ZIP_BZIP2}, dirs=())

        cls.stub = b"MZ-not-really-an-exe-" * 500
        with open(os.path.join(root, "prefixed.zip"), "wb") as f:
            f.write(cls.stub + cls.mixed_bytes)

        cls.small = {k: v for k, v in cls.files.items() if not k.startswith("many/")}
        write_zip(os.path.join(root, "zip64.zip"), cls.small, force_zip64=True)

        write_zip(
            os.path.join(root, "nested.zip"),
            {f"project-main/{k}": v for k, v in cls.small.items()},
            methods={},
            dirs=("project-main/",),
        )

        with zipfile.ZipFile(os.path.join(root, "evil.zip"), "w") as z:
            for name in ("../evil.txt", "safe/../../evil2.txt", "/abs/root.txt", "good.txt"):
                z.writestr(zipfile.ZipInfo(name, date_time=DATE), b"payload " + name.encode())

        corrupt = bytearray(cls.mixed_bytes)
        with zipfile.ZipFile(io.BytesIO(cls.mixed_bytes)) as z:
            info = z.getinfo("a/b/c/random.bin")
        name_len, extra_len = struct.unpack_from("<HH", corrupt, info.header_offset + 26)
        corrupt[info.header_offset + 30 + name_len + extra_len + 1000] ^= 0xFF
        with open(os.path.join(root, "corrupt.zip"), "wb") as f:
            f.write(corrupt)

        locked = bytearray(cls.mixed_bytes)
        patch_central(locked, "readme.txt", flags_or=0x1)
        patch_central(locked, "a/b/text.log", method=9)  # deflate64
        with open(os.path.join(root, "locked.zip"), "wb") as f:
            f.write(locked)

        cls.server = TestServer(root).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self) -> None:
        self.server.reset()
        self.out = tempfile.mkdtemp(prefix="out-", dir=self.tmp)

    # -- helpers ----------------------------------------------------------------------

    def run_fetch(self, name: str, *, retries: int = 4, headers=None, **options):
        names = {f.name for f in fields(Options)}
        opts = Options(out_dir=options.pop("out_dir", self.out), **{k: v for k, v in options.items() if k in names})
        source = HttpSource(self.server.url(name), headers=headers, retries=retries, backoff=0.01, timeout=10)
        return fetch(source, opts, Progress(quiet=True))

    def tree(self, root: str | None = None) -> dict[str, bytes]:
        root = root or self.out
        found = {}
        for dirpath, dirnames, filenames in os.walk(root):
            if ".zipfetch" in dirnames:
                dirnames.remove(".zipfetch")
            for filename in filenames:
                full = os.path.join(dirpath, filename)
                with open(full, "rb") as f:
                    found[os.path.relpath(full, root).replace(os.sep, "/")] = f.read()
        return found

    def assertTree(self, expected: dict[str, bytes], root: str | None = None) -> None:
        actual = self.tree(root)
        self.assertEqual(sorted(actual), sorted(expected))
        for name, data in expected.items():
            self.assertTrue(actual[name] == data, f"content differs: {name}")

    def assertClean(self) -> None:
        leftovers = [n for n in self.tree() if n.rsplit("/", 1)[-1].startswith(".zf-")]
        self.assertEqual(leftovers, [], "temporary .part files were left behind")

    # -- reading the index --------------------------------------------------------------

    def test_index_matches_zipfile(self) -> None:
        source = LocalSource(os.path.join(self.srv, "mixed.zip"))
        source.probe()
        archive = read_archive(source)
        with zipfile.ZipFile(os.path.join(self.srv, "mixed.zip")) as z:
            infos = z.infolist()
        self.assertEqual([e.name for e in archive.entries], [i.filename for i in infos])
        self.assertEqual([e.crc for e in archive.entries], [i.CRC for i in infos])
        self.assertEqual([e.size for e in archive.entries], [i.file_size for i in infos])
        self.assertEqual([e.header_offset for e in archive.entries], [i.header_offset for i in infos])

    def test_zip64_end_record_with_many_entries(self) -> None:
        path = os.path.join(self.tmp, "manyentries.zip")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
            for i in range(70_000):
                z.writestr(f"n/{i}", b"")
        source = LocalSource(path)
        source.probe()
        archive = read_archive(source)
        self.assertTrue(archive.zip64)
        self.assertEqual(len(archive.entries), 70_000)
