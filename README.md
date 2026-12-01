# zipfetch: unzip without downloading

Extract a `.zip` (or `.tar.gz`, `.tar.xz`, ...) straight from a URL. The archive itself is **never saved
to your disk**, so you only need space for the files you actually want.

```
zipfetch get https://example.com/dataset.zip
```

## The problem

Getting a big archive from the internet onto your machine is surprisingly painful:

- **It needs double the disk space.** A 40 GB zip that unpacks to 50 GB needs ~90 GB free, even though
  you only keep 50 GB in the end.
- **You can't look inside first.** You download all 40 GB just to see what's in it.
- **You can't take only part of it.** You need the `train/` folder, but you download everything.
- **A dropped connection at 90% means starting over.**

## What zipfetch does

| | Browser + unzip | zipfetch |
|---|---|---|
| Disk space needed | archive + extracted files | extracted files only |
| See contents before downloading | no | `zipfetch ls` (downloads only the index) |
| Download only some files | no | `-i train/` |
| Connection drops | start over | continues from the exact byte |
| Closed it halfway | start over | rerun the same command, it resumes (even mid-file for big uncompressed files) |
| One huge file | one connection | several connections at once |
| Every file verified | yes | yes (CRC-32, and HMAC for AES) |

A real run against the Node.js Windows zip:

```
> zipfetch get https://nodejs.org/dist/v22.17.0/node-v22.17.0-win-x64.zip
zipfetch  node-v22.17.0-win-x64.zip  (33.9 MB)
  contents   2,447 files, 94.0 MB unpacked
  disk       download-then-unzip would need 127.8 MB; zipfetch needs 94.0 MB (the archive is never saved)

Done: 2,447 files (94.0 MB) written to node-v22.17.0-win-x64
```

## What it can open

- **Zip**, including zip64 (over 4 GB), self-extracting `.exe` zips, and every common compression
  method: stored, deflate, **Deflate64** (used by Windows for big zips), bzip2, LZMA, xz, and zstd on
  Python 3.14+.
- **Password-protected zips**: traditional ZipCrypto and **AES-128/192/256** (7-Zip, WinZip).
- **Split archives**: `data.zip.001, .002, ...` (7-Zip style, any format) and `data.z01, .z02, ..., .zip`
  (WinZip style). Give it the link to any one part.
- **`.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`** (and `.tar.zst` on Python 3.14+), plus single compressed
  files like `data.csv.gz`.
- **Share links** from Google Drive, Dropbox and GitHub are turned into direct download links
  automatically.

## Install

Needs Python 3.10+. No other dependencies.

```
pip install git+https://github.com/lil-aditya/unzip_without_downloading.git
```

Optional speed-ups for Deflate64 and AES (everything works without them, but plain-Python AES
decrypts at well under 1 MB/s; with these it's about 100× faster):

```
pip install "zipfetch[fast] @ git+https://github.com/lil-aditya/unzip_without_downloading.git"
```

You can also run it without installing (`python -m zipfetch ...`), or use a standalone program that
needs no Python, from the [Releases](https://github.com/lil-aditya/unzip_without_downloading/releases)
page once one is published.

## Usage

```
zipfetch ls  URL                      list everything inside (downloads only the index)
zipfetch ls  URL --depth 1            sizes per top-level folder
zipfetch ls  URL --json               machine-readable listing
zipfetch get URL                      extract everything into a folder named after the archive
zipfetch get URL -o D:\data           choose the output folder
zipfetch get URL -i train             only the train/ folder
zipfetch get URL -i "*.csv" -x "*/backup/*"   include / exclude by pattern
zipfetch get URL --strip-components 1 drop the top folder (e.g. project-main/)
zipfetch get URL -p                   password-protected zip: asks for the password
zipfetch get URL --dry-run            show what would be downloaded and written
zipfetch get URL -j 8                 use 8 parallel connections (default 4)
zipfetch get URL -H "Authorization: Bearer TOKEN"   private downloads
```

Interrupted, out of space, or lost Wi-Fi? Run the same command again. Finished files are kept and skipped.

The password can also come from the `ZIPFETCH_PASSWORD` environment variable. Typing it after
`--password` works too, but your shell will remember it in its history.

Exit codes: `0` success, `1` some files failed, `2` error (including a wrong password),
`3` not enough disk space, `130` interrupted.

## How it works

A zip file keeps a small **index** (the "central directory") at its very end. It lists every file's
name, size, checksum and the exact byte position where its data starts.

```
[ header | file 1 data ][ header | file 2 data ] ... [ index ][ end record ]
  ^ fetched one piece at a time, only if wanted         ^ fetched first (tiny)
```

1. Ask the server for the file size and check that it supports **range requests** ("send me bytes
   5,000 to 9,000"). Almost all download servers and CDNs do. Look at the first bytes to tell a zip
   from a tar.gz.
2. Download only the index from the end of the file.
3. Pick the files you asked for. Neighbouring small files are grouped so thousands of them cost only a
   few requests; a big file is split into pieces downloaded in parallel.
4. Workers decompress (and decrypt) the downloaded bytes **straight into the final files**. Each file is
   verified and only appears under its real name once it is complete.
5. Finished files are written to a small journal (`.zipfetch/` in the output folder), so a rerun
   resumes. The journal is deleted when everything is done.

Tar files have no index, so they are read front to back in one pass: still never saved, but the
whole archive is downloaded even if you only want part of it. The same goes for zips on servers that
don't support range requests.

## Safety

- Paths with `..` are refused, and absolute paths are made relative ("zip slip" protection), so nothing
  can be written outside the output folder. Links and device files inside tar archives are skipped.
- Windows-illegal names (`CON`, `aux.txt`, `a:b`) are made safe.
- Decompressed output is capped at the size the archive declares (zip bomb protection).
- AES-encrypted files are authenticated (HMAC-SHA1), so tampered data is rejected.
- Your `Authorization` header is never forwarded when a download redirects to another host.

## Limitations

- Tar archives and servers without range support can't be listed or partly downloaded (no index to
  read), and they resume by downloading again and skipping finished files.
- Big *compressed* files resume from the start of that file (mid-file resume needs uncompressed data).
- PKWARE "strong encryption", PPMd, and old methods like shrink and implode aren't supported (all rare).
- Google Drive support is best effort: Google sometimes shows a web page instead of the file (quota or
  permission problems), which zipfetch reports clearly.

## Development

```
python -m unittest -v
```

The tests run against a local HTTP server that misbehaves on purpose: it drops connections, fails,
redirects, refuses range requests and pretends to be a web page. Zips made by other tools (pyzipper for
AES, inflate64 for Deflate64) are in `tests/data/` to check compatibility. GitHub Actions runs the tests
on Windows, macOS and Linux for every push, and builds the standalone programs when a version tag
(`v*`) is pushed.

## Ideas

- A small GUI, or a browser extension: right-click a link, choose "Extract here"
- Listing and partial download of uncompressed `.tar` files using range requests
- RAR and 7z support
