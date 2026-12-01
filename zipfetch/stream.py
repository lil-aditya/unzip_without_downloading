"""Fallback for servers that don't support range requests.

Reads the archive front to back in a single download, using the local header in
front of each file. The archive is still never written to disk; only the files
are. Without ranges there is no selective download, no parallelism and no
mid-file resume, but already-extracted files are kept and skipped when re-run.
"""

from __future__ import annotations

import hashlib
import os
import struct
import zlib

from .crypto import checks_crc, decrypt
from .model import Failure, Options, Result
from .files import DiskFull, apply_metadata, atomic_write, dest_parts, is_disk_full, long_path, same_size, wanted
from .journal import Journal
from .progress import Progress
from .source import ByteStream, EndOfStream, SourceError, strip_query
from .zipformat import (
    DECOMPRESS_ERRORS,
    DESCRIPTOR_SIG,
    LOCAL,
    LOCAL_SIG,
    PIECE,
    TRAILER_SIGS,
    Entry,
    ZipFormatError,
    aes_info,
    apply_zip64,
    decode_name,
    inflate,
    iter_extra,
    make_decompressor,
)


class _LostSync(Exception):
    """We no longer know where the next entry starts, so the stream can't continue."""


def _read_local_entry(stream: ByteStream, index: int, signature: bytes) -> tuple[Entry, bool]:
    header_offset = stream.pos - 4
    header = signature + stream.read_exact(LOCAL.size - 4)
    (_, _, flags, method, mtime, mdate, crc, csize, usize, name_len, extra_len) = LOCAL.unpack(header)
    raw_name = stream.read_exact(name_len)
    extra = stream.read_exact(extra_len)
    zip64 = False
    for header_id, data in iter_extra(extra):
        if header_id == 0x0001:
            zip64 = True
            usize, csize, _, _ = apply_zip64(data, usize, csize)
    aes = None
    info = aes_info(extra)
    if info is not None and method == 99:
        strength, version, method = info
        aes = (strength, version)
    entry = Entry(
        index=index,
        name=decode_name(raw_name, flags, extra),
        method=method,
        flags=flags,
        crc=crc,
        comp_size=csize,
        size=usize,
        header_offset=header_offset,
        dos_date=mdate,
        dos_time=mtime,
        aes=aes,
    )
    return entry, zip64


def _until_end_of_stream(stream: ByteStream, entry: Entry, zip64: bool):
    """Decompress an entry whose size is only given *after* its data (a data descriptor).

    Compressed streams mark their own end, so we feed bytes until the decompressor
    says it is done, hand back whatever it read too far, then check the descriptor.
    """
    decompressor = make_decompressor(entry.method, need_unused_data=True)
    crc = out_total = in_total = 0
    while not decompressor.eof:
        try:
            piece = stream.read_some(PIECE)
        except EndOfStream:
            raise _LostSync(f"{entry.name}: the download ended in the middle of this file") from None
        try:
            out = decompressor.decompress(piece)
        except DECOMPRESS_ERRORS as exc:
            raise _LostSync(f"{entry.name}: compressed data is corrupt ({exc})") from exc
        used = len(piece)
        if decompressor.eof:
            overshoot = len(decompressor.unused_data)
            stream.unread(overshoot)
            used -= overshoot
        in_total += used
        if out:
            crc = zlib.crc32(out, crc)
            out_total += len(out)
            yield out

    word = stream.read_exact(4)
    if word == DESCRIPTOR_SIG:  # the descriptor's signature is optional
        word = stream.read_exact(4)
    expected_crc = struct.unpack("<L", word)[0]
    if zip64 or in_total >= 1 << 32 or out_total >= 1 << 32:
        comp_size, size = struct.unpack("<QQ", stream.read_exact(16))
    else:
        comp_size, size = struct.unpack("<LL", stream.read_exact(8))
    if comp_size != in_total or size != out_total:
        raise ZipFormatError("sizes don't match the archive's data descriptor (corrupt data)")
    if expected_crc != crc:
        raise ZipFormatError("CRC-32 check failed (the data is corrupt)")
    entry.size, entry.comp_size, entry.crc = size, comp_size, expected_crc


def _entry_data(stream: ByteStream, entry: Entry, zip64: bool, password: bytes | None):
    if entry.flags & 0x08:
        if entry.encrypted:
            raise _LostSync(
                f"{entry.name}: encrypted entries whose size comes after the data can't be "
                "streamed; this archive needs a server that supports range requests"
            )
        return _until_end_of_stream(stream, entry, zip64)
    raw = stream.iter_exact(entry.comp_size)
    if entry.encrypted:
        raw = decrypt(entry, raw, password)
    return inflate(entry, raw, check_crc=checks_crc(entry))


def _skip_entry(stream: ByteStream, entry: Entry, zip64: bool) -> None:
    if not entry.flags & 0x08:
        stream.skip(entry.comp_size)
        return
    if entry.method == 0 or entry.encrypted or entry.problem(have_password=True):
        raise _LostSync(
            f"{entry.name}: can't find where this entry ends without range support; "
            "download the archive normally instead"
        )
    for _ in _until_end_of_stream(stream, entry, zip64):
        pass


def stream_extract(source, opts: Options, progress: Progress, chunks=None) -> Result:
    out_dir = os.path.abspath(opts.out_dir)
    password = opts.password_bytes
    identity = f"{strip_query(getattr(source, 'url', ''))}|{source.size}"
    journal = Journal(out_dir, "stream-" + hashlib.sha1(identity.encode()).hexdigest()[:16])
    done = journal.load()
    result = Result(mode="stream", out_dir=out_dir, archive_size=source.size)

    journal.open({"url": strip_query(getattr(source, "url", "")), "size": source.size})
    stream = ByteStream(source.iter_all() if chunks is None else chunks, 0, progress.add_net)
    progress.start(source.size, None)
    index = -1
    try:
        while True:
            try:
                signature = stream.read_exact(4)
            except EndOfStream:
                if index < 0:
                    raise ZipFormatError("the download is empty") from None
                break
            if index < 0 and stream.pos == 4 and signature in (DESCRIPTOR_SIG, b"PK00"):
                continue  # marker at the start of a split archive's first part
            if signature != LOCAL_SIG:
                if signature in TRAILER_SIGS:
                    break  # reached the central directory: every file has been seen
                if index < 0:
                    raise ZipFormatError(
                        "this doesn't start like a zip archive (self-extracting archives "
                        "need a server that supports range requests)"
                    )
                raise ZipFormatError(f"unexpected data at byte {stream.pos - 4:,}")
            index += 1
            entry, zip64 = _read_local_entry(stream, index, signature)
            data_start = stream.pos

            path = None
            if wanted(entry.name, opts.include, opts.exclude):
                parts = dest_parts(entry.name, opts.strip)
                problem = entry.problem(have_password=password is not None)
                if parts is None:
                    result.skipped.append(Failure(entry.name, "unsafe path (contains '..'), not extracted"))
                elif parts and problem:
                    result.skipped.append(Failure(entry.name, problem))
                elif parts:
                    path = os.path.join(out_dir, *parts)

            if path is not None and entry.is_dir:
                os.makedirs(long_path(path), exist_ok=True)
                path = None
            elif path is not None and (
                (index in done and os.path.exists(long_path(path)))
                or (opts.skip_existing and not entry.flags & 0x08 and same_size(path, entry.size))
            ):
                result.already_done += 1
                path = None

            if path is None:
                _skip_entry(stream, entry, zip64)
                continue

            if entry.method == 0 and entry.flags & 0x08:
                raise _LostSync(
                    f"{entry.name}: can't find where this entry ends without range support; "
                    "download the archive normally instead"
                )
            result.total_files += 1
            try:
                written = atomic_write(path, f"s{index}", _entry_data(stream, entry, zip64, password))
            except ZipFormatError as exc:
                # Corrupt data mid-way through a descriptor entry raises _LostSync instead,
                # so here we either know the entry's size or have read it to its end.
                result.failures.append(Failure(entry.name, str(exc)))
                if not entry.flags & 0x08:
                    stream.skip(max(0, data_start + entry.comp_size - stream.pos))
                continue
            except OSError as exc:
                if is_disk_full(exc):
                    raise DiskFull(
                        f"the disk is full (while writing {entry.name}). Free some space and run "
                        "the same command again: finished files are kept and skipped"
                    ) from exc
                result.failures.append(Failure(entry.name, f"could not write it: {exc.strerror or exc}"))
                if entry.flags & 0x08:
                    raise _LostSync(f"{entry.name}: lost our place in the stream after a write error") from exc
                stream.skip(max(0, data_start + entry.comp_size - stream.pos))
                continue
            apply_metadata(path, entry)
            journal.mark(index)
            progress.file_done()
            result.files_written += 1
            result.bytes_written += written
    except KeyboardInterrupt:
        result.interrupted = True
    except (SourceError, DiskFull, _LostSync) as exc:
        result.fatal = str(exc)
    finally:
        stream.close()
        progress.finish()
        journal.close()

    result.bytes_downloaded = progress.net
    result.seconds = progress.elapsed()
    if result.ok:
        journal.discard()
    return result
