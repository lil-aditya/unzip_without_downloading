"""Command-line interface: `zipfetch ls URL` and `zipfetch get URL`."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import time

from . import __version__
from .crypto import WrongPassword
from .extract import fetch
from .files import wanted
from .model import NotEnoughSpace, Options, Result
from .multipart import expand, load_zip
from .progress import Progress, fmt_duration, fmt_size
from .source import SourceError, open_source
from .tarstream import sniff
from .zipformat import ZipFormatError, method_name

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
  zipfetch get URL -p                                         password-protected zip (asks)
  zipfetch get https://example.com/data.zip.001              split archives: any one part

Also works with .tar.gz / .tar.bz2 / .tar.xz / .tar and single .gz/.bz2/.xz files,
and with Google Drive, Dropbox and GitHub share links.

Interrupted? Run the same command again: finished files are kept and skipped.
"""

MAX_LISTED = 20


def _header(text: str) -> tuple[str, str]:
    name, sep, value = text.partition(":")
    if not sep or not name.strip():
        raise argparse.ArgumentTypeError(f"expected 'Name: value', got {text!r}")
    return name.strip(), value.strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zipfetch",
        description="Extract zip archives straight from a URL. The archive is never saved, so you "
        "only need disk space for the files themselves. Selective, resumable and parallel.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"zipfetch {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("target", help="URL (or local path) of a .zip archive")
    common.add_argument(
        "-i", "--include", action="append", default=[], metavar="PATTERN",
        help="only entries matching this glob (repeatable); a folder name selects everything in it",
    )
    common.add_argument(
        "-x", "--exclude", action="append", default=[], metavar="PATTERN",
        help="leave out entries matching this glob (repeatable)",
    )
    common.add_argument(
        "-H", "--header", action="append", default=[], type=_header, metavar="'NAME: VALUE'",
        help="extra HTTP header, e.g. for authentication (repeatable)",
    )
    common.add_argument("--timeout", type=float, default=30.0, help="seconds before a stalled connection is retried")
    common.add_argument("--retries", type=int, default=8, help="retries per request on network errors (default 8)")
    common.add_argument("--debug", action="store_true", help="show a traceback for unexpected errors")
    common.add_argument(
        "-p", "--password", nargs="?", const="", default=None, metavar="PASSWORD",
        help="password for encrypted zips; give -p alone to be asked (safer than typing it in the "
        "command, which shells keep in their history). The ZIPFETCH_PASSWORD variable also works",
    )

    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    ls = commands.add_parser(
        "ls", parents=[common], help="list what's inside a remote archive (downloads only its index)",
        description="List a remote archive's contents. Only the index at the end of the file is downloaded.",
    )
    ls.add_argument("-d", "--depth", type=int, default=0, metavar="N", help="summarise sizes per folder, N levels deep")
    ls.add_argument("--json", action="store_true", help="print the listing as JSON")

    get = commands.add_parser(
        "get", parents=[common], help="extract a remote archive without saving the archive",
        description="Extract a remote archive. Only the extracted files take disk space.",
    )
    get.add_argument("-o", "--out", metavar="DIR", help="output folder (default: a folder named after the archive)")
    get.add_argument("-j", "--jobs", type=int, default=4, help="parallel downloads (default 4)")
    get.add_argument("--strip-components", type=int, default=0, metavar="N", help="drop the first N folders of every path")
    get.add_argument("-n", "--skip-existing", action="store_true", help="skip files that already exist with the right size")
    get.add_argument("--ignore-space", action="store_true", help="start even if the free-space check fails")
    get.add_argument("--dry-run", action="store_true", help="show what would be downloaded and written, then stop")
    get.add_argument("-q", "--quiet", action="store_true", help="print only warnings and errors")
    return parser


def _setup_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:  # redirected to a file or pipe: file names may contain any character
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _setup_output()
    args = build_parser().parse_args(argv)
    progress = Progress(quiet=getattr(args, "quiet", False))

    def on_retry(attempt: int, limit: int, reason: str, delay: float) -> None:
        progress.warn(f"  network hiccup ({reason}); retrying in {delay:.1f}s [{attempt}/{limit}]")

    source = open_source(
        args.target, headers=dict(args.header), timeout=args.timeout, retries=args.retries, on_retry=on_retry
    )
    try:
        if args.command == "ls":
            return cmd_ls(source, args, progress)
        return cmd_get(source, args, progress)
    except NotEnoughSpace as exc:
        progress.warn(f"zipfetch: not enough disk space: {exc}")
        progress.warn("  Free up space, take only part of the archive with -i/-x, or pick another drive with -o.")
        return EXIT_NO_SPACE
    except WrongPassword:
        progress.warn("zipfetch: wrong password")
        return EXIT_ERROR
    except (SourceError, ZipFormatError) as exc:
        progress.warn(f"zipfetch: error: {exc}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        progress.warn("zipfetch: interrupted")
        return EXIT_INTERRUPTED


def _password(args) -> tuple[str | None, object]:
    """The password given up front, and a function that asks for one (or None)."""
    def ask() -> str | None:
        if not sys.stdin.isatty():
            return None
        return getpass.getpass("Password: ")

    if args.password:  # given on the command line
        return args.password, None
    if os.environ.get("ZIPFETCH_PASSWORD"):
        return os.environ["ZIPFETCH_PASSWORD"], None
    if args.password == "":  # -p with no value: ask now if needed, and again if wrong
        return None, ask
    return None, ask if sys.stdin.isatty() else None


def _entry_json(e) -> dict:
    mtime = e.mtime()
    return {
        "name": e.name,
        "is_dir": e.is_dir,
        "size": e.size,
        "packed": e.comp_size,
        "modified": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(mtime)) if mtime else None,
        "compression": method_name(e.method),
        "encryption": e.encryption(),
        "problem": e.problem(have_password=True),
    }


def cmd_ls(source, args, progress: Progress) -> int:
    source.probe()
    source = expand(source)
    if not source.supports_range:
        raise SourceError(
            "this server doesn't support partial (range) downloads, so the list can't be read without "
            "downloading the whole archive. 'zipfetch get' still works: it streams the archive without saving it."
        )
    kind, _, _ = sniff(source)
    if kind != "zip":
        raise SourceError(
            f"this is a {kind} file. Unlike zips, tar and compressed files have no index, so listing them "
            "means downloading everything. 'zipfetch get' extracts them without saving the archive."
        )
    source, archive = load_zip(source)
    entries = [e for e in archive.entries if wanted(e.name, args.include, args.exclude)]
    files = [e for e in entries if not e.is_dir]
    out = sys.stdout

    if args.json:
        summary = {
            "name": source.name,
            "size": archive.size,
            "files": len(files),
            "unpacked": sum(e.size for e in files),
            "parts": len(getattr(source, "parts", [])) or 1,
        }
        json.dump({"archive": summary, "entries": [_entry_json(e) for e in entries]}, out, indent=2, ensure_ascii=False)
        out.write("\n")
        return EXIT_OK

    if args.depth > 0:
        groups: dict[str, list[int]] = {}
        for e in files:
            parts = e.name.split("/")
            key = "/".join(parts[: args.depth]) + ("/" if len(parts) > args.depth else "")
            group = groups.setdefault(key, [0, 0, 0])
            group[0] += e.size
            group[1] += e.comp_size
            group[2] += 1
        print(f"{'Unpacked':>10}  {'Packed':>10}  {'Files':>9}  Path", file=out)
        for key, (size, packed, count) in sorted(groups.items(), key=lambda kv: (-kv[1][0], kv[0])):
            print(f"{fmt_size(size):>10}  {fmt_size(packed):>10}  {count:>9,}  {key}", file=out)
    else:
        print(f"{'Unpacked':>10}  {'Packed':>10}  {'Modified':16}  Name", file=out)
        for e in entries:
            stamp = ""
            mtime = e.mtime()
            if mtime is not None:
                try:
                    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime))
                except (OverflowError, OSError, ValueError):
                    pass
            sizes = f"{'':>10}  {'':>10}" if e.is_dir else f"{fmt_size(e.size):>10}  {fmt_size(e.comp_size):>10}"
            problem = e.problem(have_password=True)
            encryption = e.encryption()
            notes = [n for n in (f"encrypted, {encryption}" if encryption else None, problem) if n]
            note = f"   [{'; '.join(notes)}]" if notes else ""
            print(f"{sizes}  {stamp:16}  {e.name}{note}", file=out)

    unpacked = sum(e.size for e in files)
    packed = sum(e.comp_size for e in files)
    progress.info(
        f"{len(files):,} files, {fmt_size(unpacked)} unpacked ({fmt_size(packed)} packed). "
        f"Archive is {fmt_size(archive.size)}; only its {fmt_size(archive.cd_size)} index was downloaded."
    )
    return EXIT_OK


def cmd_get(source, args, progress: Progress) -> int:
    password, ask = _password(args)
    opts = Options(
        out_dir=args.out,
        include=args.include,
        exclude=args.exclude,
        jobs=args.jobs,
        strip=args.strip_components,
        skip_existing=args.skip_existing,
        ignore_space=args.ignore_space,
        dry_run=args.dry_run,
        password=password,
        ask_password=ask,
    )
    result = fetch(source, opts, progress)
    return report(result, opts, progress, args.debug)


def _list(progress: Progress, title: str, items) -> None:
    if not items:
        return
    progress.warn(f"{title} ({len(items):,}):")
    for item in items[:MAX_LISTED]:
        progress.warn(f"  {item.name}: {item.reason}")
    if len(items) > MAX_LISTED:
        progress.warn(f"  ... and {len(items) - MAX_LISTED:,} more")


def report(result: Result, opts: Options, progress: Progress, debug: bool = False) -> int:
    if opts.dry_run:
        progress.info("Dry run: nothing was downloaded or written.")
        return EXIT_OK

    _list(progress, "Skipped entries", result.skipped)
    nothing_attempted = result.total_files == 0 and not (result.failures or result.fatal or result.interrupted)
    if nothing_attempted:
        if result.already_done:
            progress.info(f"Nothing to do: all {result.already_done:,} selected files are already in {result.out_dir}")
        else:
            progress.info("Nothing to extract.")
        return EXIT_OK

    speed = result.bytes_downloaded / result.seconds if result.seconds > 0 else 0.0
    summary = (
        f"{result.files_written:,} files ({fmt_size(result.bytes_written)}) written to {result.out_dir} "
        f"in {fmt_duration(result.seconds)}; downloaded {fmt_size(result.bytes_downloaded)} "
        f"at {fmt_size(speed)}/s"
    )
    if result.already_done:
        summary += f"; {result.already_done:,} were already done"
    _list(progress, "Failed", result.failures)

    if result.interrupted:
        progress.warn(f"Stopped. {summary}")
        progress.warn("Run the same command again to resume: finished files are kept and skipped.")
        return EXIT_INTERRUPTED
    if result.fatal:
        progress.warn(f"zipfetch: stopped: {result.fatal}")
        if debug and result.trace:
            progress.warn(result.trace)
        progress.warn(f"So far: {summary}")
        progress.warn("Run the same command again to resume: finished files are kept and skipped.")
        return EXIT_ERROR
    progress.info(f"Done: {summary}")
    return EXIT_PARTIAL if result.failures else EXIT_OK
