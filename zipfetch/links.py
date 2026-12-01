"""Turning common share links into direct download links."""

from __future__ import annotations

import re
import urllib.parse


def direct_link(url: str) -> str:
    """The direct-download form of a Google Drive, Dropbox or GitHub file-page link.

    Other URLs are returned unchanged.
    """
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()

    # Google Drive: /file/d/<id>/view, /open?id=<id>, /uc?id=<id>
    if host in ("drive.google.com", "docs.google.com"):
        match = re.search(r"/file/d/([\w-]+)", parts.path)
        file_id = match.group(1) if match else urllib.parse.parse_qs(parts.query).get("id", [None])[0]
        if file_id:
            # confirm=t skips the "can't scan this file for viruses" page shown for large files.
            return f"https://drive.usercontent.google.com/download?id={file_id}&export=download&confirm=t"

    # Dropbox: dl=0 opens a preview page, dl=1 downloads the file.
    if host == "dropbox.com" or host.endswith(".dropbox.com"):
        query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        if query.get("dl") != ["1"]:
            query["dl"] = ["1"]
            return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query, doseq=True)))

    # GitHub file pages: /owner/repo/blob/<ref>/<path> -> /owner/repo/raw/<ref>/<path>
    if host == "github.com":
        match = re.match(r"^/([^/]+)/([^/]+)/blob/(.+)$", parts.path)
        if match:
            owner, repo, rest = match.groups()
            return urllib.parse.urlunsplit(parts._replace(path=f"/{owner}/{repo}/raw/{rest}"))

    return url
