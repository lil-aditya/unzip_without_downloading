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


def _probe(part, missing_message: str):
    if not part.probed:
        try:
            part.probe()
        except NotFound as exc:
            raise SourceError(missing_message) from exc
    if part.size is None:
        raise SourceError(f"{part.path_name}: the server did not report its size, so split parts can't be joined")
    return part


def expand(source):
    """If `source` is one piece of a numbered split (name.001, name.002...), join all pieces.

    For a spanned zip piece (name.z01...), switch to the final name.zip part;
    load_zip() then gathers the rest once the index says how many parts exist.
    """
    name = getattr(source, "path_name", "") or ""
    match = NUMBERED.match(name)
    if match:
        base, width = match["base"], len(match["num"])
        parts = []
        number = 1
        while True:
            part_name = f"{base}.{number:0{width}d}"
            part = source if part_name == name else source.sibling(part_name)
            if not part.probed:
                try:
                    part.probe()
                except NotFound:
                    if number == 1:
                        raise SourceError(f"the first piece ({part_name}) was not found next to {name}") from None
                    break
            parts.append(_probe(part, f"{part_name} is missing"))
            number += 1
        return parts[0] if len(parts) == 1 else MultiSource(parts, base)

    match = SPANNED.match(name)
    if match:
        last_name = match["base"] + ".zip"
        return _probe(source.sibling(last_name), f"the last part ({last_name}) was not found next to {name}")
    return source


def load_zip(source) -> tuple[object, Archive]:
    """Read the zip index, gathering the other parts first if it's a spanned archive."""
    try:
        return source, read_archive(source)
    except SpannedArchive as exc:
        name = source.path_name
        base = name[:-4] if name.lower().endswith(".zip") else name
        parts = []
        for number in range(1, exc.parts):
            part_name = f"{base}.z{number:02d}"
            parts.append(_probe(source.sibling(part_name), f"part {part_name} of the split archive is missing"))
        multi = MultiSource(parts + [source], name)
        return multi, read_archive(multi, disk_offsets=multi.offsets)
