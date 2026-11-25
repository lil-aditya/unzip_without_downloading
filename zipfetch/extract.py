"""Planning and running an extraction straight from a URL.

1. Probe the server: how big is the file, and will it send us parts of it?
2. Download only the central directory (the zip's index at the end of the file).
3. Pick the entries to extract and group neighbouring ones into batches, so a
   folder of 50,000 small images costs a handful of requests, not 50,000.
4. Several workers fetch batches in parallel. Each one decompresses straight into
   the destination file, so the archive itself is never written to disk.
5. Every finished file is recorded in a journal; an interrupted run picks up
   where it left off.
"""

from __future__ import annotations

import os
import queue
import shutil
import threading
import time
import traceback
from dataclasses import dataclass, field

from .files import (
    DiskFull,
    apply_metadata,
    atomic_write,
    dest_parts,
    is_disk_full,
    long_path,
    same_size,
    wanted,
)
from .journal import Journal
from .progress import Progress, fmt_size
from .source import ByteStream, SourceError, strip_query
from .zipformat import (
    LOCAL_HEADER_SIZE,
    Archive,
    Entry,
    ZipFormatError,
    inflate,
    local_header_lengths,
    read_archive,
)


@dataclass
class Options:
    out_dir: str
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    jobs: int = 4
    strip: int = 0
    skip_existing: bool = False
    ignore_space: bool = False
    dry_run: bool = False
    batch_bytes: int = 32 * 1024 * 1024  # max bytes per range request
    max_gap: int = 1024 * 1024  # read through gaps this small rather than open a new request


@dataclass
class Failure:
    name: str
    reason: str


@dataclass
class Result:
    mode: str = "range"
    out_dir: str = ""
    archive_size: int | None = None
    total_files: int = 0  # files this run set out to write
    files_written: int = 0
    bytes_written: int = 0
    bytes_downloaded: int = 0
    already_done: int = 0
    failures: list[Failure] = field(default_factory=list)
    skipped: list[Failure] = field(default_factory=list)
    interrupted: bool = False
    fatal: str | None = None
    trace: str | None = None
    seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return not (self.failures or self.interrupted or self.fatal)


class NotEnoughSpace(Exception):
    def __init__(self, need: int, free: int, where: str) -> None:
        super().__init__(f"need {fmt_size(need)} but only {fmt_size(free)} is free at {where}")
        self.need, self.free, self.where = need, free, where


@dataclass
class Plan:
    selected: list[Entry]
    dest: dict[int, str]
    skipped: list[Failure]
    todo_files: list[Entry]
    todo_dirs: list[Entry]
    already_done: int
    batches: list[list[Entry]]

    @property
    def download_bytes(self) -> int:
        return sum(b[-1].end_offset - b[0].header_offset for b in self.batches)

    @property
    def write_bytes(self) -> int:
        return sum(e.size for e in self.todo_files)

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


def plan_batches(entries: list[Entry], batch_bytes: int, max_gap: int) -> list[list[Entry]]:
    """Group entries that sit close together in the archive into single range requests."""
    batches: list[list[Entry]] = []
    current: list[Entry] = []
    for entry in sorted(entries, key=lambda e: e.header_offset):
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
    out_dir = os.path.abspath(opts.out_dir)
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
        problem = entry.problem()
        if problem:
            skipped.append(Failure(entry.name, problem))
            continue
        selected.append(entry)
        dest[entry.index] = os.path.join(out_dir, *parts)

    todo_files: list[Entry] = []
    todo_dirs: list[Entry] = []
    already_done = 0
    for entry in selected:
        if entry.is_dir:
            todo_dirs.append(entry)
            continue
        path = dest[entry.index]
        if (entry.index in journal_done or opts.skip_existing) and same_size(path, entry.size):
            already_done += 1
            continue
        todo_files.append(entry)

    # Smaller batches for smaller archives, so every worker has something to download.
    span = sum(e.end_offset - e.header_offset for e in todo_files)
    batch_bytes = min(opts.batch_bytes, max(256 * 1024, span // (max(1, opts.jobs) * 4)))
    batches = plan_batches(todo_files, batch_bytes, opts.max_gap)
    return Plan(selected, dest, skipped, todo_files, todo_dirs, already_done, batches)


class _Stopped(Exception):
    pass


class RangeExtractor:
    """Fetches the planned batches with a pool of worker threads."""

    def __init__(self, source, plan: Plan, journal: Journal, progress: Progress, jobs: int) -> None:
        self.source = source
        self.plan = plan
        self.journal = journal
        self.progress = progress
        self.jobs = max(1, jobs)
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
            except _Stopped:
                return
            except (SourceError, DiskFull) as exc:
                self._set_fatal(str(exc))
                return
            except Exception as exc:  # a bug: stop cleanly and keep the traceback for --debug
                self.trace = traceback.format_exc()
                self._set_fatal(f"unexpected error: {exc!r}")
                return

    def _run_batch(self, batch: list[Entry]) -> None:
        start, end = batch[0].header_offset, batch[-1].end_offset
        stream = ByteStream(self.source.iter_range(start, end), start, self.progress.add_net)
        try:
            for entry in batch:
                if self.stop.is_set():
                    raise _Stopped
                if entry.header_offset < stream.pos:
                    self._fail(entry, "overlaps another entry (corrupt or malicious archive)")
                    continue
                stream.skip(entry.header_offset - stream.pos)
                try:
                    self._extract(entry, stream)
                except ZipFormatError as exc:
                    self._fail(entry, str(exc))
                except OSError as exc:
                    if is_disk_full(exc):
                        raise DiskFull(
                            f"the disk is full (while writing {entry.name}). Free some space and run "
                            "the same command again: finished files are kept and skipped"
                        ) from exc
                    self._fail(entry, f"could not write it: {exc.strerror or exc}")
        finally:
            stream.close()

    def _extract(self, entry: Entry, stream: ByteStream) -> None:
        name_len, extra_len = local_header_lengths(stream.read_exact(LOCAL_HEADER_SIZE))
        stream.skip(name_len + extra_len)
        if stream.pos + entry.comp_size > entry.end_offset:
            raise ZipFormatError("its data overlaps the next entry (corrupt or malicious archive)")
        dest = self.plan.dest[entry.index]
        data = self._until_stopped(stream.iter_exact(entry.comp_size))
        written = atomic_write(dest, entry.index, inflate(entry, data))
        apply_metadata(dest, entry)
        self.journal.mark(entry.index)
        self.progress.file_done()
        with self.lock:
            self.files_written += 1
            self.bytes_written += written

    def _until_stopped(self, chunks):
        for chunk in chunks:
            if self.stop.is_set():
                raise _Stopped
            yield chunk


def describe_plan(source, archive: Archive, plan: Plan, opts: Options, progress: Progress) -> None:
    say = progress.info
    files = archive.files
    say(f"zipfetch  {source.name or 'archive'}  ({fmt_size(archive.size)} on the server)")
    say(f"  contents   {len(files):,} files, {fmt_size(sum(e.size for e in files))} unpacked")
    if opts.include or opts.exclude:
        selected_files = [e for e in plan.selected if not e.is_dir]
        say(f"  selected   {len(selected_files):,} files, {fmt_size(plan.selected_bytes)} unpacked")
    if plan.already_done:
        say(f"  resuming   {plan.already_done:,} files already extracted, {len(plan.todo_files):,} to go")
    say(
        f"  transfer   download {fmt_size(plan.download_bytes)} in {len(plan.batches):,} requests,"
        f" write {fmt_size(plan.write_bytes)}"
    )
    browser_way = archive.size + plan.selected_bytes
    say(
        f"  disk       download-then-unzip would need {fmt_size(browser_way)};"
        f" zipfetch needs {fmt_size(plan.write_bytes)} (the archive is never saved)"
    )
    if plan.skipped:
        say(f"  skipping   {len(plan.skipped):,} entries that can't be extracted (listed at the end)")


def fetch(source, opts: Options, progress: Progress) -> Result:
    """Extract (part of) the archive at `source` into opts.out_dir."""
    if not getattr(source, "probed", False):
        source.probe()
    if not source.supports_range:
        from .stream import stream_extract

        progress.warn("note: this server doesn't support partial (range) downloads.")
        progress.warn("      Streaming instead: the archive is still never saved, but the whole of it is")
        progress.warn("      downloaded, and a dropped connection means downloading again (finished files are kept).")
        return stream_extract(source, opts, progress)

    archive = read_archive(source)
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
    extractor = RangeExtractor(source, plan, journal, progress, opts.jobs)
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
