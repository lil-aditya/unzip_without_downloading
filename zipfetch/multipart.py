"""Archives split into several files.

Two styles are common:

* Numbered pieces: data.zip.001, data.zip.002, ... (7-Zip, HJSplit, file-size
  limits on upload sites). These are one file cut into pieces, so reading them
  back to back gives the original archive. Works for any format (zip, tar.gz...).
* Spanned zips: data.z01, data.z02, ..., data.zip (WinZip, Info-ZIP). The index
  in the last part records which part each entry starts in.

Give zipfetch the link to any one part; it finds the others next to it.
"""

from __future__ import annotations

import re

from .source import CHUNK, NotFound, SourceError
from .zipformat import Archive, SpannedArchive, read_archive

NUMBERED = re.compile(r"^(?P<base>.+)\.(?P<num>\d{3})$")
SPANNED = re.compile(r"^(?P<base>.+)\.z(?P<num>\d{2,})$", re.IGNORECASE)


class MultiSource:
    """Several sources read as if they were one file, back to back."""

    probed = True

    def __init__(self, parts: list, name: str) -> None:
        self.parts = parts
        self.offsets: list[int] = []
        total = 0
        for part in parts:
            self.offsets.append(total)
            total += part.size
        self.size = total
        self.supports_range = all(part.supports_range for part in parts)
        self.name = self.path_name = name
        self.url = getattr(parts[-1], "url", "")

    def probe(self) -> None:
        pass

    def iter_range(self, start: int, end: int, chunk: int = CHUNK):
        for offset, part in zip(self.offsets, self.parts):
            low, high = max(start, offset), min(end, offset + part.size)
            if low < high:
                yield from part.iter_range(low - offset, high - offset, chunk)

    def read_range(self, start: int, end: int) -> bytes:
        return b"".join(self.iter_range(start, end))

    def iter_all(self, chunk: int = CHUNK):
        for part in self.parts:
            yield from part.iter_all(chunk)
