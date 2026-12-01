"""Planning and running an extraction straight from a URL.

1. Probe the server: how big is the file, and will it send us parts of it?
   Look at the first bytes to tell a zip from a tar.gz and friends.
2. Download only the central directory (the zip's index at the end of the file).
3. Pick the entries to extract. Neighbouring small files are grouped into one
   range request each; a big file is downloaded as several parallel pieces.
4. Workers fetch those byte ranges and decompress (and decrypt) them straight into
   the destination files, so the archive itself is never written to disk.
5. Every finished file is recorded in a journal, so an interrupted run picks up
   where it left off. Big uncompressed files even continue mid-file.
"""

from __future__ import annotations

import os
import queue
import shutil
import threading
import time
import traceback
from dataclasses import dataclass, field

from .crypto import WrongPassword, checks_crc, decrypt, password_matches
from .files import (
    DiskFull,
    apply_metadata,
    atomic_write,
    default_out_dir,
    dest_parts,
    is_disk_full,
    long_path,
    partial_crc,
    partial_size,
    same_size,
    wanted,
)
from .journal import Journal
from .model import Failure, NotEnoughSpace, Options, Result
from .multipart import expand, load_zip
from .progress import Progress, fmt_size
from .source import ByteStream, Cancelled, ParallelRange, SourceError, acquire, strip_query
from .stream import stream_extract
from .tarstream import extract_stream_archive, sniff
from .zipformat import LOCAL_HEADER_SIZE, Archive, Entry, ZipFormatError, inflate, local_header_lengths

__all__ = ["Failure", "NotEnoughSpace", "Options", "Result", "fetch", "make_plan", "plan_batches"]


@dataclass
class Plan:
    key: str  # identifies the archive; used to name temporary files
    selected: list[Entry]
    dest: dict[int, str]
    skipped: list[Failure]
    todo_files: list[Entry]
    todo_dirs: list[Entry]
    already_done: int
    batches: list[list[Entry]]
    partial: dict[int, int] = field(default_factory=dict)  # bytes already on disk for big stored files

    def tag(self, entry: Entry) -> str:
        return f"{self.key}-{entry.index}"

    @property
    def download_bytes(self) -> int:
        return sum(b[-1].end_offset - b[0].header_offset for b in self.batches) - sum(self.partial.values())

    @property
    def write_bytes(self) -> int:
        return sum(e.size for e in self.todo_files) - sum(self.partial.values())

    @property
    def selected_bytes(self) -> int:
        return sum(e.size for e in self.selected)


def free_space(path: str) -> int:
    probe = os.path.abspath(path)
    while not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    return shutil.disk_usage(probe).free


def plan_batches(entries: list[Entry], batch_bytes: int, max_gap: int, big_entry: int | None = None) -> list[list[Entry]]:
    """Group entries that sit close together in the archive into single range requests.

    Entries of `big_entry` bytes or more always get a batch of their own; they are
    downloaded in parallel pieces instead.
    """
    batches: list[list[Entry]] = []
    current: list[Entry] = []
    for entry in sorted(entries, key=lambda e: e.header_offset):
        if big_entry is not None and entry.span >= big_entry:
            batches.append([entry])
            continue
        if current:
            gap = entry.header_offset - current[-1].end_offset
            if 0 <= gap <= max_gap and entry.end_offset - current[0].header_offset <= batch_bytes:
                current.append(entry)
                continue
            batches.append(current)
        current = [entry]
    if current:
        batches.append(current)
    # Biggest first: the long downloads start early, so no worker is left alone at the end.
    batches.sort(key=lambda b: b[-1].end_offset - b[0].header_offset, reverse=True)
    return batches


def make_plan(archive: Archive, opts: Options, journal_done: set[int]) -> Plan:
    out_dir = os.path.abspath(opts.out_dir or ".")
    have_password = opts.password is not None
    selected: list[Entry] = []
    dest: dict[int, str] = {}
    skipped: list[Failure] = []
    for entry in archive.entries:
        if not wanted(entry.name, opts.include, opts.exclude):
            continue
        parts = dest_parts(entry.name, opts.strip)
        if parts is None:
            skipped.append(Failure(entry.name, "unsafe path (contains '..'), not extracted"))
            continue
        if not parts:
            continue  # removed entirely by --strip-components
        problem = entry.problem(have_password)
        if problem:
            skipped.append(Failure(entry.name, problem))
            continue
        selected.append(entry)
        dest[entry.index] = os.path.join(out_dir, *parts)

    plan = Plan(archive.digest[:8], selected, dest, skipped, [], [], 0, [])
    for entry in selected:
        if entry.is_dir:
            plan.todo_dirs.append(entry)
            continue
        path = dest[entry.index]
        if (entry.index in journal_done or opts.skip_existing) and same_size(path, entry.size):
            plan.already_done += 1
            continue
        plan.todo_files.append(entry)
        if entry.span >= opts.big_entry and entry.method == 0 and not entry.encrypted:
            have = partial_size(path, plan.tag(entry))
            if 0 < have <= entry.size:
                plan.partial[entry.index] = have

    # Smaller batches for smaller archives, so every worker has something to download.
    span = sum(e.span for e in plan.todo_files)
    batch_bytes = min(opts.batch_bytes, max(256 * 1024, span // (max(1, opts.jobs) * 4)))
    plan.batches = plan_batches(plan.todo_files, batch_bytes, opts.max_gap, opts.big_entry)
    return plan


class RangeExtractor:
    """Fetches the planned batches with a pool of worker threads."""

    def __init__(self, source, plan: Plan, journal: Journal, progress: Progress, opts: Options) -> None:
        self.source = source
        self.plan = plan
        self.journal = journal
        self.progress = progress
        self.opts = opts
        self.jobs = max(1, opts.jobs)
        self.password = opts.password_bytes
        self.slots = threading.Semaphore(self.jobs)  # caps simultaneous connections
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.failures: list[Failure] = []
        self.files_written = 0
        self.bytes_written = 0
        self.fatal: str | None = None
        self.trace: str | None = None
        self.interrupted = False

    def run(self) -> None:
        for entry in self.plan.todo_dirs:
            try:
                os.makedirs(long_path(self.plan.dest[entry.index]), exist_ok=True)
            except OSError as exc:
                self.failures.append(Failure(entry.name, f"could not create folder: {exc.strerror or exc}"))

        work: queue.Queue = queue.Queue()
        for batch in self.plan.batches:
            work.put(batch)
        count = max(1, min(self.jobs, len(self.plan.batches)))
        threads = [
            threading.Thread(target=self._worker, args=(work,), name=f"zipfetch-{i}", daemon=True)
            for i in range(count)
        ]
        for thread in threads:
            thread.start()
        try:
            # Short joins keep Ctrl+C responsive (a plain join() can't be interrupted on Windows).
            while any(t.is_alive() for t in threads):
                for thread in threads:
                    thread.join(0.2)
        except KeyboardInterrupt:
            self.interrupted = True
            self.stop.set()
            deadline = time.monotonic() + 5
            for thread in threads:
                thread.join(max(0.0, deadline - time.monotonic()))

    def _set_fatal(self, message: str) -> None:
        with self.lock:
            if self.fatal is None:
                self.fatal = message
        self.stop.set()

    def _fail(self, entry: Entry, reason: str) -> None:
        with self.lock:
            self.failures.append(Failure(entry.name, reason))

    def _worker(self, work: queue.Queue) -> None:
        while not self.stop.is_set():
            try:
                batch = work.get_nowait()
            except queue.Empty:
                return
            try:
                self._run_batch(batch)
            except Cancelled:
                return
            except (SourceError, DiskFull) as exc:
                self._set_fatal(str(exc))
                return
            except Exception as exc:  # a bug: stop cleanly and keep the traceback for --debug
                self.trace = traceback.format_exc()
                self._set_fatal(f"unexpected error: {exc!r}")
                return

    def _guarded(self, entry: Entry, action) -> None:
        """Run one entry's extraction; its own problems are recorded, not fatal."""
        try:
            action()
        except ZipFormatError as exc:
            self._fail(entry, str(exc))
        except OSError as exc:
            if is_disk_full(exc):
                raise DiskFull(
                    f"the disk is full (while writing {entry.name}). Free some space and run "
                    "the same command again: finished files are kept and skipped"
                ) from exc
            self._fail(entry, f"could not write it: {exc.strerror or exc}")

    def _run_batch(self, batch: list[Entry]) -> None:
        if len(batch) == 1 and batch[0].span >= self.opts.big_entry:
            self._guarded(batch[0], lambda: self._extract_big(batch[0]))
            return
        acquire(self.slots, self.stop)
        try:
            start, end = batch[0].header_offset, batch[-1].end_offset
            stream = ByteStream(self.source.iter_range(start, end), start, self.progress.add_net)
            try:
                for entry in batch:
                    if self.stop.is_set():
                        raise Cancelled
                    if entry.header_offset < stream.pos:
                        self._fail(entry, "overlaps another entry (corrupt or malicious archive)")
                        continue
                    stream.skip(entry.header_offset - stream.pos)
                    self._guarded(entry, lambda: self._extract_from_stream(entry, stream))
            finally:
                stream.close()
        finally:
            self.slots.release()

    def _extract_from_stream(self, entry: Entry, stream: ByteStream) -> None:
        name_len, extra_len = local_header_lengths(stream.read_exact(LOCAL_HEADER_SIZE))
        stream.skip(name_len + extra_len)
        if stream.pos + entry.comp_size > entry.end_offset:
            raise ZipFormatError("its data overlaps the next entry (corrupt or malicious archive)")
        self._write(entry, stream.iter_exact(entry.comp_size))

    def _extract_big(self, entry: Entry) -> None:
        header = self.source.read_range(entry.header_offset, entry.header_offset + LOCAL_HEADER_SIZE)
        name_len, extra_len = local_header_lengths(header)
        data_start = entry.header_offset + LOCAL_HEADER_SIZE + name_len + extra_len
        if data_start + entry.comp_size > entry.end_offset:
            raise ZipFormatError("its data overlaps the next entry (corrupt or malicious archive)")
        resume = self.plan.partial.get(entry.index, 0)
        crc = 0
        if resume:
            crc = partial_crc(self.plan.dest[entry.index], self.plan.tag(entry), resume)
            self.progress.info(f"  continuing {entry.name} from {fmt_size(resume)}")
        pieces = ParallelRange(
            self.source,
            data_start + resume,
            data_start + entry.comp_size,
            segment=self.opts.segment,
            parallel=self.jobs,
            on_bytes=self.progress.add_net,
            stop=self.stop,
            slots=self.slots,
        )
        # Only uncompressed, unencrypted data can be continued from the middle later.
        resumable = entry.method == 0 and not entry.encrypted
        self._write(entry, pieces, resume=resume, crc=crc, keep_partial=resumable)

    def _write(self, entry: Entry, raw, *, resume: int = 0, crc: int = 0, keep_partial: bool = False) -> None:
        dest = self.plan.dest[entry.index]
        data = self._until_stopped(raw)
        if entry.encrypted:
            data = decrypt(entry, data, self.password)
        out = inflate(entry, data, check_crc=checks_crc(entry), crc=crc, total=resume)
        written = atomic_write(dest, self.plan.tag(entry), out, append=resume > 0, keep_partial=keep_partial)
        apply_metadata(dest, entry)
        self.journal.mark(entry.index)
        self.progress.file_done()
        with self.lock:
            self.files_written += 1
            self.bytes_written += written

    def _until_stopped(self, chunks):
        for chunk in chunks:
            if self.stop.is_set():
                raise Cancelled
            yield chunk


def describe_plan(source, archive: Archive, plan: Plan, opts: Options, progress: Progress) -> None:
    say = progress.info
    files = archive.files
    say(f"zipfetch  {source.name or 'archive'}  ({fmt_size(archive.size)})")
    original = getattr(source, "original_url", None)
    if original and original != getattr(source, "url", original):
        say("  link       converted to a direct download link")
    parts = getattr(source, "parts", None)
    if parts:
        say(f"  parts      {len(parts)} files joined")
    say(f"  contents   {len(files):,} files, {fmt_size(sum(e.size for e in files))} unpacked")
    if opts.include or opts.exclude:
        selected_files = [e for e in plan.selected if not e.is_dir]
        say(f"  selected   {len(selected_files):,} files, {fmt_size(plan.selected_bytes)} unpacked")
    if plan.already_done:
        say(f"  resuming   {plan.already_done:,} files already extracted, {len(plan.todo_files):,} to go")
    if plan.partial:
        say(f"  resuming   {fmt_size(sum(plan.partial.values()))} of partly downloaded big files")
    say(
        f"  transfer   download {fmt_size(plan.download_bytes)} in {len(plan.batches):,}"
        f" request{'s' if len(plan.batches) != 1 else ''},"
        f" write {fmt_size(plan.write_bytes)}"
    )
    browser_way = archive.size + plan.selected_bytes
    say(
        f"  disk       download-then-unzip would need {fmt_size(browser_way)};"
        f" zipfetch needs {fmt_size(plan.write_bytes)} (the archive is never saved)"
    )
    if plan.skipped:
        say(f"  skipping   {len(plan.skipped):,} entries that can't be extracted (listed at the end)")


def _settle_password(source, archive: Archive, opts: Options, progress: Progress) -> None:
    """Get a password if selected entries need one, and check it before downloading anything big."""
    encrypted = [
        e for e in archive.entries
        if e.encrypted and not e.is_dir and e.problem(have_password=True) is None
        and wanted(e.name, opts.include, opts.exclude)
    ]
    if not encrypted:
        return
    if opts.password is None and opts.ask_password is not None:
        opts.password = opts.ask_password()
    if opts.password is None:
        return  # the encrypted entries are reported as skipped
    sample = min(encrypted, key=lambda e: e.comp_size)
    for attempt in range(3):
        if password_matches(source, sample, opts.password_bytes):
            return
        if opts.ask_password is None or attempt == 2:
            raise WrongPassword("wrong password")
        progress.warn("Wrong password, try again.")
        opts.password = opts.ask_password()
        if opts.password is None:
            raise WrongPassword("wrong password")


def fetch(source, opts: Options, progress: Progress) -> Result:
    """Extract (part of) the archive at `source`."""
    if not getattr(source, "probed", False):
        source.probe()
    source = expand(source)
    kind, head, chunks = sniff(source)
    if kind != "zip":
        return extract_stream_archive(source, opts, progress, kind, head, chunks)

    if opts.out_dir is None:
        opts.out_dir = default_out_dir(source.name)
    if not source.supports_range:
        progress.warn("note: this server doesn't support partial (range) downloads.")
        progress.warn("      Streaming instead: the archive is still never saved, but the whole of it is")
        progress.warn("      downloaded, and a dropped connection means downloading again (finished files are kept).")
        return stream_extract(source, opts, progress, chunks)

    source, archive = load_zip(source)
    _settle_password(source, archive, opts, progress)
    out_dir = os.path.abspath(opts.out_dir)
    journal = Journal(out_dir, archive.digest[:16])
    plan = make_plan(archive, opts, journal.load())
    describe_plan(source, archive, plan, opts, progress)

    result = Result(
        mode="range",
        out_dir=out_dir,
        archive_size=archive.size,
        total_files=len(plan.todo_files),
        already_done=plan.already_done,
        skipped=list(plan.skipped),
    )

    need = plan.write_bytes + 4096 * len(plan.todo_files)  # plus cluster slack per file
    free = free_space(out_dir)
    if need > free and not opts.ignore_space and not opts.dry_run:
        raise NotEnoughSpace(need, free, out_dir)
    progress.info(f"  free       {fmt_size(free)} at {out_dir}")

    if opts.dry_run:
        return result
    if not plan.todo_files and not plan.todo_dirs:
        journal.discard()
        return result

    journal.open({"url": strip_query(getattr(source, "url", "")), "size": archive.size})
    extractor = RangeExtractor(source, plan, journal, progress, opts)
    progress.info()
    progress.start(plan.download_bytes, len(plan.todo_files))
    try:
        extractor.run()
    finally:
        progress.finish()
        journal.close()

    result.files_written = extractor.files_written
    result.bytes_written = extractor.bytes_written
    result.bytes_downloaded = progress.net
    result.failures = extractor.failures
    result.interrupted = extractor.interrupted
    result.fatal = extractor.fatal
    result.trace = extractor.trace
    result.seconds = progress.elapsed()
    if result.ok:
        journal.discard()
    return result
