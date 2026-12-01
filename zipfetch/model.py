"""Settings and results shared by every extraction mode."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .progress import fmt_size


@dataclass
class Options:
    out_dir: str | None = None  # None: a folder named after the archive
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    jobs: int = 4  # parallel connections
    strip: int = 0
    skip_existing: bool = False
    ignore_space: bool = False
    dry_run: bool = False
    password: str | None = None
    ask_password: Callable[[], str | None] | None = None  # called when a password is needed
    batch_bytes: int = 32 * 1024 * 1024  # max bytes per range request for small files
    max_gap: int = 1024 * 1024  # read through gaps this small rather than open a new request
    big_entry: int = 16 * 1024 * 1024  # files this big download in parallel pieces
    segment: int = 4 * 1024 * 1024  # size of those pieces

    @property
    def password_bytes(self) -> bytes | None:
        return None if self.password is None else self.password.encode("utf-8")


@dataclass
class Failure:
    name: str
    reason: str


@dataclass
class Result:
    mode: str = "range"  # range | stream | tar | single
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
