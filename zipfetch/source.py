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

    def iter_range(self, start: int, end: int, chunk: int = CHUNK) -> Iterator[bytes]:
        """Yield bytes [start, end), reconnecting from the current byte on failure."""
        pos = start
        attempt = 0
        while pos < end:
            response = None
            try:
                response = self._open(pos, end)
                self._check_partial(response, pos)
                read = getattr(response, "read1", response.read)
                while pos < end:
                    data = read(min(chunk, end - pos))
                    if not data:
                        raise ConnectionResetError("connection closed before the range was complete")
                    if len(data) > end - pos:
                        data = data[: end - pos]
                    pos += len(data)
                    attempt = 0
                    yield data
            except Exception as exc:
                if isinstance(exc, urllib.error.HTTPError):
                    exc.close()
                if not _retryable(exc):
                    if isinstance(exc, SourceError):
                        raise
                    raise SourceError(f"{describe_error(exc)} ({strip_query(self.url)})") from exc
                attempt += 1
                if attempt > self.retries:
                    raise SourceError(
                        f"gave up after {self.retries} retries: {describe_error(exc)}"
                    ) from exc
                self._pause(attempt, exc)
            finally:
                if response is not None:
                    response.close()

    def read_range(self, start: int, end: int) -> bytes:
        return b"".join(self.iter_range(start, end))

    def iter_all(self, chunk: int = CHUNK) -> Iterator[bytes]:
        """Yield the whole file in one request (for servers without Range support)."""
        response = self._open_with_retries()
        received = 0
        with response:
            read = getattr(response, "read1", response.read)
            while True:
                try:
                    data = read(chunk)
                except Exception as exc:
                    raise SourceError(
                        f"connection dropped ({describe_error(exc)}) and this server cannot resume"
                    ) from exc
                if not data:
                    break
                received += len(data)
                yield data
        if self.size is not None and received < self.size:
            raise SourceError("connection dropped before the download finished and this server cannot resume")

    def _check_partial(self, response, pos: int) -> None:
        if response.status != 206:
            raise RangeNotSupported("the server stopped honouring range requests")
        parsed = _parse_content_range(response.headers.get("Content-Range"))
        if parsed is None or parsed[0] != pos:
            raise SourceError("the server sent a different byte range than requested")
        if self.size is not None and parsed[2] is not None and parsed[2] != self.size:
            raise RemoteChanged("the file on the server changed during the download; run again to start over")


class LocalSource:
    """The same interface as HttpSource, for a file on disk."""

    supports_range = True

    def __init__(self, path: str) -> None:
        self.path = path
        self.url = path
        self.name = os.path.basename(path)
        self.size: int | None = None
        self.probed = False

    def probe(self) -> None:
        try:
            self.size = os.path.getsize(self.path)
        except OSError as exc:
            raise SourceError(f"cannot open {self.path}: {exc.strerror or exc}") from exc
        self.probed = True

    def iter_range(self, start: int, end: int, chunk: int = CHUNK) -> Iterator[bytes]:
        with open(self.path, "rb") as f:
            f.seek(start)
            pos = start
            while pos < end:
                data = f.read(min(chunk, end - pos))
                if not data:
                    raise SourceError(f"{self.path} is shorter than expected")
                pos += len(data)
                yield data

    def read_range(self, start: int, end: int) -> bytes:
        return b"".join(self.iter_range(start, end))

    def iter_all(self, chunk: int = CHUNK) -> Iterator[bytes]:
        return self.iter_range(0, self.size or 0, chunk)


def open_source(target: str, **http_options) -> HttpSource | LocalSource:
    parts = urllib.parse.urlsplit(target)
    scheme = parts.scheme.lower()
    if scheme in ("http", "https"):
        return HttpSource(target, **http_options)
    if scheme == "file":
        return LocalSource(urllib.request.url2pathname(parts.path))
    return LocalSource(target)


class ByteStream:
    """Sequential reader over an iterator of chunks that tracks its absolute offset."""

    def __init__(self, chunks, start: int = 0, on_bytes: Callable[[int], None] | None = None) -> None:
        self._it = iter(chunks)
        self._buf = b""
        self._off = 0
        self.pos = start
        self._on_bytes = on_bytes

    def _fill(self) -> None:
        try:
            chunk = next(self._it)
        except StopIteration:
            raise EndOfStream from None
        if self._on_bytes:
            self._on_bytes(len(chunk))
        self._buf = chunk
        self._off = 0

    def _available(self) -> int:
        return len(self._buf) - self._off

    def read_exact(self, n: int) -> bytes:
        if self._available() >= n:
            out = self._buf[self._off : self._off + n]
            self._off += n
            self.pos += n
            return bytes(out)
        parts = bytearray()
        while len(parts) < n:
            if not self._available():
                self._fill()
            take = min(n - len(parts), self._available())
            parts += self._buf[self._off : self._off + take]
            self._off += take
            self.pos += take
        return bytes(parts)

    def read_some(self, limit: int) -> memoryview:
        """Up to `limit` bytes: whatever is buffered, fetching more only if empty."""
        if not self._available():
            self._fill()
        take = min(limit, self._available())
        piece = memoryview(self._buf)[self._off : self._off + take]
        self._off += take
        self.pos += take
        return piece

    def unread(self, n: int) -> None:
        """Give back the last n bytes of the most recent read_some()."""
        if n > self._off:
            raise ValueError("cannot unread across chunk boundaries")
        self._off -= n
        self.pos -= n

    def iter_exact(self, n: int) -> Iterator[memoryview]:
        while n > 0:
            piece = self.read_some(min(n, 1 << 20))
            n -= len(piece)
            yield piece

    def skip(self, n: int) -> None:
        while n > 0:
            if not self._available():
                self._fill()
            take = min(n, self._available())
            self._off += take
            self.pos += take
            n -= take

    def close(self) -> None:
        close = getattr(self._it, "close", None)
        if close:
            close()
