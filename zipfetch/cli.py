"""Command-line interface: `zipfetch ls URL` and `zipfetch get URL`."""

from __future__ import annotations

import argparse
import sys
import time

from . import __version__
from .extract import NotEnoughSpace, Options, Result, fetch
from .files import default_out_dir, wanted
from .progress import Progress, fmt_duration, fmt_size
from .source import SourceError, open_source
from .zipformat import ZipFormatError, read_archive

EXIT_OK = 0
EXIT_PARTIAL = 1  # finished, but some files failed
EXIT_ERROR = 2
EXIT_NO_SPACE = 3
EXIT_INTERRUPTED = 130

EXAMPLES = r"""
examples:
  zipfetch ls  https://example.com/dataset.zip --depth 1     what's inside, by folder
  zipfetch get https://example.com/dataset.zip               extract everything
  zipfetch get https://example.com/dataset.zip -i train -o D:\data
  zipfetch get URL -i "*.csv" -x "*/backup/*"                 only some files
  zipfetch get URL -H "Authorization: Bearer TOKEN"           private downloads

Interrupted? Run the same command again: finished files are kept and skipped.
"""

MAX_LISTED = 20


def _header(text: str) -> tuple[str, str]:
    name, sep, value = text.partition(":")
    if not sep or not name.strip():
        raise argparse.ArgumentTypeError(f"expected 'Name: value', got {text!r}")
    return name.strip(), value.strip()
