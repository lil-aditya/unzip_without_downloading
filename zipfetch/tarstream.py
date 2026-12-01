"""Archives without an index: .tar, .tar.gz/.bz2/.xz/.zst, and single compressed files.

A tar file has no table of contents, so there's no way to fetch just one file:
the archive is read front to back in one pass. It is still never saved to disk;
each file is written as it streams past. When the server supports range
requests, a dropped connection resumes from the exact byte, mid-stream.
An interrupted run downloads again from the start but skips the files it already
finished writing.
"""

from __future__ import annotations

import bz2
import hashlib
import io
import itertools
import lzma
import os
import tarfile
import zlib

from .files import (
    DiskFull,
    atomic_write,
    default_out_dir,
    dest_parts,
    is_disk_full,
    long_path,
    same_size,
    single_file_name,
    wanted,
)
from .journal import Journal
from .model import Failure, Options, Result
from .progress import Progress
from .source import SourceError, strip_query
from .zipformat import PIECE, ZipFormatError, _zstd

SNIFF_SIZE = 64 * 1024
TAR_SUFFIXES = (".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz", ".txz", ".tar.zst", ".tzst")
STREAM_ERRORS = (tarfile.TarError, EOFError, zlib.error, lzma.LZMAError, OSError, ValueError)


def detect_kind(head: bytes, name: str) -> str:
    """zip, tar, gzip, bzip2, xz or zstd, from the first bytes of the file."""
    if head[:2] == b"PK":
        return "zip"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh":
        return "bzip2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd"
    if head[257:262] == b"ustar" or name.lower().endswith(".tar"):
        return "tar"
    return "zip"  # anything else may be a self-extracting zip; the zip reader will decide


def sniff(source):
    """(kind, first bytes, chunk iterator or None) for a probed source.

    Without range support the first bytes come from the one and only download,
    so the iterator returned replays them before the rest.
    """
    if source.supports_range and source.size:
        head = source.read_range(0, min(source.size, SNIFF_SIZE))
        return detect_kind(head, source.name), head, None
    stream = iter(source.iter_all())
    head = b""
    for chunk in stream:
        head += chunk
        if len(head) >= SNIFF_SIZE:
            break
    return detect_kind(head, source.name), head, itertools.chain([head] if head else [], stream)


def _decompressor(kind: str):
    if kind == "gzip":
        return zlib.decompressobj(31)
    if kind == "bzip2":
        return bz2.BZ2Decompressor()
    if kind == "xz":
        return lzma.LZMADecompressor()
    if kind == "zstd" and _zstd is not None:
        return _zstd.ZstdDecompressor()
    raise SourceError(f"{kind} compression needs a newer Python (3.14+)")


def is_tar(kind: str, head: bytes, name: str) -> bool:
    lowered = name.lower()
    if kind == "tar" or lowered.endswith(TAR_SUFFIXES) or ".tar." in lowered:
        return True
    try:
        out = _decompressor(kind).decompress(head)
    except Exception:
        return False
    return out[257:262] == b"ustar"


class _ChunkReader(io.RawIOBase):
    """A readable file object over an iterator of chunks."""

    def __init__(self, chunks) -> None:
        self._it = iter(chunks)
        self._buf = b""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        while not self._buf:
            try:
                self._buf = bytes(next(self._it))
            except StopIteration:
                return 0
        n = min(len(buffer), len(self._buf))
        buffer[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


def _counted(chunks, on_bytes):
    for chunk in chunks:
        on_bytes(len(chunk))
        yield chunk


def _exactly(fileobj, size: int):
    total = 0
    while True:
        block = fileobj.read(1 << 20)
        if not block:
            break
        total += len(block)
        yield block
    if total != size:
        raise ZipFormatError(f"expected {size:,} bytes but the archive ended after {total:,}")


def extract_stream_archive(source, opts: Options, progress: Progress, kind: str, head: bytes, chunks) -> Result:
    if chunks is None:
        # Range support: a dropped connection can pick up mid-stream instead of failing.
        chunks = source.iter_range(0, source.size) if source.supports_range and source.size else source.iter_all()
    chunks = _counted(chunks, progress.add_net)
    if is_tar(kind, head, source.name):
        if opts.out_dir is None:
            opts.out_dir = default_out_dir(source.name)
        return _extract_tar(source, opts, progress, chunks)
    if opts.out_dir is None:
        opts.out_dir = "."
    return _extract_single(source, opts, progress, kind, chunks)


def _extract_tar(source, opts: Options, progress: Progress, chunks) -> Result:
    out_dir = os.path.abspath(opts.out_dir)
    identity = f"{strip_query(getattr(source, 'url', ''))}|{source.size}"
    journal = Journal(out_dir, "tar-" + hashlib.sha1(identity.encode()).hexdigest()[:16])
    done = journal.load()
    result = Result(mode="tar", out_dir=out_dir, archive_size=source.size)
    progress.info(f"zipfetch  {source.name or 'archive'}  (tar archive, read front to back)")
    if opts.dry_run:
        progress.info("  tar archives have no index, so a dry run can't show their contents without downloading them.")
        return result
    journal.open({"url": strip_query(getattr(source, "url", "")), "size": source.size})
    progress.info()
    progress.start(source.size, None)
    reader = io.BufferedReader(_ChunkReader(chunks), 1 << 20)
    try:
        with tarfile.open(fileobj=reader, mode="r|*") as archive:
            for index, member in enumerate(archive):
                name = member.name
                if not wanted(name, opts.include, opts.exclude):
                    continue
                parts = dest_parts(name, opts.strip)
                if parts is None:
                    result.skipped.append(Failure(name, "unsafe path (contains '..'), not extracted"))
                    continue
                if not parts:
                    continue
                path = os.path.join(out_dir, *parts)
                if member.isdir():
                    try:
                        os.makedirs(long_path(path), exist_ok=True)
                    except OSError as exc:
                        result.failures.append(Failure(name, f"could not create folder: {exc.strerror or exc}"))
                    continue
                if not member.isfile():
                    result.skipped.append(Failure(name, "links and special files are not extracted"))
                    continue
                if (index in done or opts.skip_existing) and same_size(path, member.size):
                    result.already_done += 1
                    continue
                result.total_files += 1
                data = archive.extractfile(member)
                try:
                    written = atomic_write(path, f"t{index}", _exactly(data, member.size))
                except OSError as exc:
                    if is_disk_full(exc):
                        raise DiskFull(
                            f"the disk is full (while writing {name}). Free some space and run the same "
                            "command again: finished files are kept and skipped"
                        ) from exc
                    result.failures.append(Failure(name, f"could not write it: {exc.strerror or exc}"))
                    continue
                try:
                    os.utime(long_path(path), (member.mtime, member.mtime))
                    if os.name != "nt":
                        os.chmod(path, (member.mode & 0o777) | 0o600)
                except (OSError, OverflowError, ValueError):
                    pass
                journal.mark(index)
                progress.file_done()
                result.files_written += 1
                result.bytes_written += written
    except KeyboardInterrupt:
        result.interrupted = True
    except (SourceError, DiskFull) as exc:
        result.fatal = str(exc)
    except ZipFormatError as exc:
        result.fatal = f"the archive is truncated ({exc})"
    except STREAM_ERRORS as exc:
        result.fatal = f"this isn't a valid tar archive, or it is corrupt or truncated ({exc})"
    finally:
        progress.finish()
        journal.close()

    result.bytes_downloaded = progress.net
    result.seconds = progress.elapsed()
    if result.ok:
        journal.discard()
    return result


def _decompress_all(kind: str, chunks):
    """Decompress a whole stream, including several compressed streams back to back."""
    decompressor = _decompressor(kind)
    fed = False
    for chunk in chunks:
        view = memoryview(chunk)
        for k in range(0, len(view), PIECE):
            data = bytes(view[k : k + PIECE])
            while data:
                if decompressor.eof:
                    if kind == "gzip":
                        data = data.lstrip(b"\x00")  # gzip files may be padded with zeros
                        if not data:
                            break
                    decompressor = _decompressor(kind)
                try:
                    out = decompressor.decompress(data)
                except (zlib.error, OSError, lzma.LZMAError, EOFError, ValueError) as exc:
                    raise ZipFormatError(f"the compressed data is corrupt ({exc})") from exc
                fed = True
                if out:
                    yield out
                data = decompressor.unused_data if decompressor.eof else b""
    if not fed or not decompressor.eof:
        raise ZipFormatError("the download ended before the compressed data did")


def _extract_single(source, opts: Options, progress: Progress, kind: str, chunks) -> Result:
    out_dir = os.path.abspath(opts.out_dir)
    path = os.path.join(out_dir, single_file_name(source.name))
    result = Result(mode="single", out_dir=out_dir, archive_size=source.size, total_files=1)
    progress.info(f"zipfetch  {source.name or 'download'}  ({kind}-compressed file)")
    progress.info(f"  writing    {path}")
    if opts.dry_run:
        return result
    if opts.skip_existing and os.path.exists(long_path(path)):
        result.already_done, result.total_files = 1, 0
        return result
    progress.info()
    progress.start(source.size, 1)
    try:
        result.bytes_written = atomic_write(path, "single", _decompress_all(kind, chunks))
        result.files_written = 1
        progress.file_done()
    except KeyboardInterrupt:
        result.interrupted = True
    except (SourceError, DiskFull) as exc:
        result.fatal = str(exc)
    except ZipFormatError as exc:
        result.fatal = str(exc)
    except OSError as exc:  # decompression errors arrive as ZipFormatError, so this is the disk
        if is_disk_full(exc):
            result.fatal = "the disk is full. Free some space and run the same command again"
        else:
            result.fatal = f"could not write {path}: {exc.strerror or exc}"
    finally:
        progress.finish()
    result.bytes_downloaded = progress.net
    result.seconds = progress.elapsed()
    return result
