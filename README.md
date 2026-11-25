# zipfetch: unzip without downloading

Extract a `.zip` straight from a URL. The archive itself is **never saved to your disk**, so you only
need space for the files you actually want.

```
zipfetch get https://example.com/dataset.zip
```

## The problem

Getting a big zip from the internet onto your machine is surprisingly painful:

- **It needs double the disk space.** A 40 GB zip that unpacks to 50 GB needs ~90 GB free, even though
  you only keep 50 GB in the end.
- **You can't look inside first.** You download all 40 GB just to see what's in it.
- **You can't take only part of it.** You need the `train/` folder, but you download everything.
- **A dropped connection at 90% means starting over.**

## What zipfetch does

| | Browser + unzip | zipfetch |
|---|---|---|
| Disk space needed | zip + extracted files | extracted files only |
| See contents before downloading | no | `zipfetch ls` (downloads only the index) |
| Download only some files | no | `-i train/` |
| Connection drops | start over | continues from the exact byte |
| Closed it halfway | start over | rerun the same command, it resumes |
| Parallel downloads | no | yes (4 by default) |
| Every file verified (CRC-32) | yes | yes |

A real run against the Node.js Windows zip:

```
> zipfetch get https://nodejs.org/dist/v22.17.0/node-v22.17.0-win-x64.zip
zipfetch  node-v22.17.0-win-x64.zip  (33.9 MB on the server)
  contents   2,447 files, 94.0 MB unpacked
  transfer   download 33.4 MB, write 94.0 MB
  disk       download-then-unzip would need 127.8 MB; zipfetch needs 94.0 MB (the archive is never saved)

Done: 2,447 files (94.0 MB) written to node-v22.17.0-win-x64
```

## Install

Needs Python 3.10+. No other dependencies.

```
pip install git+https://github.com/lil-aditya/unzip_without_downloading.git
```

Or clone the repo and run `pip install .`, or run it without installing: `python -m zipfetch ...`

## Usage

```
zipfetch ls  URL                      list everything inside (downloads only the index)
zipfetch ls  URL --depth 1            sizes per top-level folder
zipfetch get URL                      extract everything into a folder named after the zip
zipfetch get URL -o D:\data           choose the output folder
zipfetch get URL -i train             only the train/ folder
zipfetch get URL -i "*.csv" -x "*/backup/*"   include / exclude by pattern
zipfetch get URL --strip-components 1 drop the top folder (e.g. project-main/)
zipfetch get URL --dry-run            show what would be downloaded and written
zipfetch get URL -H "Authorization: Bearer TOKEN"   private downloads
```

Interrupted, out of space, or lost Wi-Fi? Run the same command again. Finished files are kept and skipped.

Exit codes: `0` success, `1` some files failed, `2` error, `3` not enough disk space, `130` interrupted.

## How it works

A zip file keeps a small **index** (the "central directory") at its very end. It lists every file's
name, size, checksum and the exact byte position where its data starts.

```
[ header | file 1 data ][ header | file 2 data ] ... [ index ][ end record ]
  ^ fetched one piece at a time, only if wanted         ^ fetched first (tiny)
```

1. Ask the server for the file size and check that it supports **range requests** ("send me bytes
   5,000 to 9,000"). Almost all download servers and CDNs do.
2. Download only the index from the end of the file.
3. Pick the files you asked for, and group neighbouring ones so thousands of small files cost only
   a few requests.
4. Several workers download those byte ranges in parallel and decompress them **straight into the
   final files**. Each file is checked against its CRC-32 and only appears under its real name once it
   is complete.
5. Finished files are written to a small journal (`.zipfetch/` in the output folder), so a rerun
   resumes. The journal is deleted when everything is done.

If a server doesn't support range requests, zipfetch falls back to **streaming**: it reads the zip front
to back in one download. The archive is still never saved, but selective download and resuming
mid-file aren't possible.

## Safety

- Paths with `..` are refused, and absolute paths are made relative ("zip slip" protection), so nothing
  can be written outside the output folder.
- Windows-illegal names (`CON`, `aux.txt`, `a:b`) are made safe.
- Decompressed output is capped at the size the archive declares (zip bomb protection).
- Your `Authorization` header is never forwarded when a download redirects to another host.

## Limitations (for now)

- Deflate64 compression (used by Windows Explorer for some very large zips) isn't supported yet.
- Password-protected zips and split archives (`.z01`, `.z02`...) aren't supported.
- One huge file inside a zip downloads over a single connection.
- Google Drive and Kaggle links need their direct download URL (and `-H` for auth).

## Running the tests

```
python -m unittest -v
```

The tests run against a local HTTP server that misbehaves on purpose: it drops connections, fails,
redirects, and refuses range requests.

## Ideas

- A single `.exe` build (Go port) that needs no Python
- Splitting one huge file across parallel connections
- `.tar.gz` support
- A small GUI or a browser extension: right-click a link, choose "Extract here"
