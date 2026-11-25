"""Where the archive's bytes come from.

HttpSource reads byte ranges of a URL. When a connection drops mid-transfer it
reconnects and asks for the rest starting at the exact byte where it stopped, so
a flaky network costs a few seconds, not the whole download.

LocalSource offers the same interface for a file on disk.
"""

from __future__ import annotations

import http.client
import os
import random
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Iterator

from . import __version__

CHUNK = 256 * 1024  # bytes per network read

_RETRY_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})
_CONTENT_RANGE = re.compile(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", re.IGNORECASE)
_DISPOSITION_NAME = re.compile(r"""filename\*?=(?:UTF-8'')?"?([^";]+)"?""", re.IGNORECASE)


class SourceError(Exception):
    """Reading from the archive's location failed for good."""


class RangeNotSupported(SourceError):
    """The server ignores Range requests, so it cannot serve parts of the file."""


class RemoteChanged(SourceError):
    """The file on the server changed while it was being read."""


class EndOfStream(Exception):
    """A ByteStream ran out of data."""


RetryCallback = Callable[[int, int, str, float], None]


def _parse_content_range(value: str | None) -> tuple[int, int, int | None] | None:
    match = _CONTENT_RANGE.match(value or "")
    if not match:
        return None
    first, last, total = match.groups()
    return int(first), int(last), None if total == "*" else int(total)


def _retryable(exc: BaseException) -> bool:
    if isinstance(exc, SourceError):
        return False
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _RETRY_STATUS
    reason = getattr(exc, "reason", None)
    if isinstance(exc, ssl.SSLCertVerificationError) or isinstance(reason, ssl.SSLCertVerificationError):
        return False
    return isinstance(exc, (OSError, http.client.HTTPException))


def describe_error(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code} {exc.reason}"
    if isinstance(exc, urllib.error.URLError):
        return f"network error: {exc.reason}"
    text = str(exc)
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def strip_query(url: str) -> str:
    """The URL without query string or fragment (those often hold expiring tokens)."""
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _name_from_url(url: str) -> str:
    path = urllib.parse.urlsplit(url).path
    return urllib.parse.unquote(path.rstrip("/").rsplit("/", 1)[-1])


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows redirects but never forwards credentials to a different host.

    Download links often redirect to a signed storage URL (S3, GCS, a CDN). Sending
    our Authorization header along would leak it, and many of those hosts reject
    requests that carry two kinds of authentication.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            old_host = urllib.parse.urlsplit(req.full_url).hostname
            new_host = urllib.parse.urlsplit(newurl).hostname
            if old_host != new_host:
                for header in ("Authorization", "Cookie"):
                    new.headers.pop(header, None)
                    new.unredirected_hdrs.pop(header, None)
        return new


class HttpSource:
    """Random access to a file on an HTTP(S) server, via Range requests."""

    def __init__(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
        retries: int = 8,
        backoff: float = 1.0,
        on_retry: RetryCallback | None = None,
    ) -> None:
        self.url = url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.on_retry = on_retry
        self.size: int | None = None
        self.supports_range = False
        self.probed = False
        self.name = _name_from_url(url)
        self._opener = urllib.request.build_opener(_RedirectHandler)

    # -- plumbing -----------------------------------------------------------------

    def _open(self, start: int | None = None, end: int | None = None):
        headers = {"User-Agent": f"zipfetch/{__version__}", "Accept-Encoding": "identity"}
        headers.update(self.headers)
        if start is not None:
            headers["Range"] = f"bytes={start}-" if end is None else f"bytes={start}-{end - 1}"
        request = urllib.request.Request(self.url, headers=headers)
        return self._opener.open(request, timeout=self.timeout)

    def _pause(self, attempt: int, exc: BaseException) -> None:
        delay = None
        if isinstance(exc, urllib.error.HTTPError) and exc.headers is not None:
            retry_after = (exc.headers.get("Retry-After") or "").strip()
            if retry_after.isdigit():
                delay = min(float(retry_after), 60.0)
        if delay is None:
            delay = min(30.0, self.backoff * 2 ** (attempt - 1)) * (0.5 + random.random() / 2)
        if self.on_retry:
            self.on_retry(attempt, self.retries, describe_error(exc), delay)
        time.sleep(delay)

    def _open_with_retries(self, start=None, end=None, attempts=None):
        attempts = self.retries if attempts is None else attempts
        attempt = 0
        while True:
            try:
                return self._open(start, end)
            except Exception as exc:
                if isinstance(exc, urllib.error.HTTPError):
                    exc.close()
                attempt += 1
                if not _retryable(exc) or attempt > attempts:
                    raise SourceError(f"{describe_error(exc)} ({strip_query(self.url)})") from exc
                self._pause(attempt, exc)

    # -- public API ---------------------------------------------------------------

    def probe(self) -> None:
        """Find the file's size and whether the server can send parts of it."""
        try:
            response = self._open_with_retries(0, 1, attempts=min(self.retries, 3))
        except SourceError as exc:
            cause = exc.__cause__
            if isinstance(cause, urllib.error.HTTPError) and cause.code == 416:
                raise SourceError("the server reports an empty file") from cause
            raise
        self.probed = True
        with response:
            disposition = response.headers.get("Content-Disposition") or ""
            match = _DISPOSITION_NAME.search(disposition)
            if match:
                self.name = urllib.parse.unquote(match.group(1)).strip()
            if response.status == 206:
                parsed = _parse_content_range(response.headers.get("Content-Range"))
                if parsed and parsed[2] is not None:
                    self.size = parsed[2]
                    self.supports_range = True
                    return
            length = (response.headers.get("Content-Length") or "").strip()
            self.size = int(length) if length.isdigit() else None
            self.supports_range = False
