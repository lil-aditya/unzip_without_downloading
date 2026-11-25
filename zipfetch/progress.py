"""Status messages and a live progress line on stderr."""

from __future__ import annotations

import collections
import shutil
import sys
import threading
import time


def fmt_size(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m{seconds % 60:02d}s"
    return f"{seconds // 3600}h{seconds % 3600 // 60:02d}m"


class Progress:
    """Thread-safe counters plus a redrawn status line (only when stderr is a terminal)."""

    def __init__(self, quiet: bool = False, stream=None) -> None:
        self.out = stream or sys.stderr
        self.quiet = quiet
        isatty = getattr(self.out, "isatty", lambda: False)
        self.live = not quiet and isatty()
        self.net = 0
        self.files = 0
        self.total_net: int | None = None
        self.total_files: int | None = None
        self.started = time.monotonic()
        self._lock = threading.Lock()
        self._samples: collections.deque = collections.deque()
        self._running = False
        self._shown = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- messages -------------------------------------------------------------------

    def info(self, message: str = "") -> None:
        if not self.quiet:
            self._print(message)

    def warn(self, message: str) -> None:
        self._print(message)

    def _print(self, message: str) -> None:
        with self._lock:
            self._clear()
            print(message, file=self.out, flush=True)
            self._draw()

    # -- counters -------------------------------------------------------------------

    def add_net(self, n: int) -> None:
        with self._lock:
            self.net += n

    def file_done(self) -> None:
        with self._lock:
            self.files += 1

    # -- live line ------------------------------------------------------------------

    def start(self, total_net: int | None, total_files: int | None) -> None:
        with self._lock:
            self.total_net = total_net
            self.total_files = total_files
            self.net = 0
            self.files = 0
            self.started = time.monotonic()
            self._samples.clear()
            self._running = True
        if self.live:
            self._thread = threading.Thread(target=self._loop, name="zipfetch-progress", daemon=True)
            self._thread.start()

    def finish(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(1.0)
        with self._lock:
            self._clear()
            self._running = False

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def _loop(self) -> None:
        while not self._stop.wait(0.25):
            with self._lock:
                self._draw()

    def _speed(self, now: float) -> float:
        self._samples.append((now, self.net))
        while len(self._samples) > 2 and now - self._samples[0][0] > 5.0:
            self._samples.popleft()
        t0, n0 = self._samples[0]
        return (self.net - n0) / (now - t0) if now > t0 else 0.0

    def _line(self) -> str:
        now = time.monotonic()
        speed = self._speed(now)
        parts = []
        if self.total_net:
            fraction = min(1.0, self.net / self.total_net)
            filled = int(fraction * 24)
            bar = "=" * filled + (">" if filled < 24 else "") + " " * (23 - filled)
            parts.append(f"[{bar}] {fraction * 100:5.1f}%")
            parts.append(f"{fmt_size(self.net)} / {fmt_size(self.total_net)}")
        else:
            parts.append(fmt_size(self.net))
        parts.append(f"{fmt_size(speed)}/s")
        if self.total_net and speed > 0:
            parts.append(f"ETA {fmt_duration(max(0, self.total_net - self.net) / speed)}")
        if self.total_files:
            parts.append(f"files {self.files:,}/{self.total_files:,}")
        else:
            parts.append(f"files {self.files:,}")
        return "  ".join(parts)

    def _draw(self) -> None:
        if not (self.live and self._running):
            return
        width = max(20, shutil.get_terminal_size((100, 20)).columns - 1)
        line = self._line()[:width]
        self.out.write("\r" + line + " " * max(0, self._shown - len(line)))
        self.out.flush()
        self._shown = len(line)

    def _clear(self) -> None:
        if self._shown:
            self.out.write("\r" + " " * self._shown + "\r")
            self.out.flush()
            self._shown = 0
