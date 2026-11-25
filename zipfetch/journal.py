"""An append-only log of finished entries, so an interrupted run can resume."""

from __future__ import annotations

import json
import os
import threading


class Journal:
    def __init__(self, out_dir: str, key: str) -> None:
        self.dir = os.path.join(os.path.abspath(out_dir), ".zipfetch")
        self.path = os.path.join(self.dir, f"{key}.log")
        self._fh = None
        self._lock = threading.Lock()

    def load(self) -> set[int]:
        done: set[int] = set()
        try:
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    # Ignore a half-written last line from a run that was killed.
                    if line.endswith("\n") and line[:-1].isdigit():
                        done.add(int(line[:-1]))
        except FileNotFoundError:
            pass
        return done

    def open(self, header: dict) -> None:
        os.makedirs(self.dir, exist_ok=True)
        is_new = not os.path.exists(self.path)
        self._fh = open(self.path, "a", encoding="utf-8")
        if is_new:
            self._fh.write("# " + json.dumps(header) + "\n")
            self._fh.flush()

    def mark(self, index: int) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.write(f"{index}\n")
                self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None

    def discard(self) -> None:
        """Remove the log after a complete run, leaving the output folder clean."""
        self.close()
        try:
            os.remove(self.path)
        except OSError:
            pass
        try:
            os.rmdir(self.dir)  # only succeeds if no other archive's log is in there
        except OSError:
            pass
