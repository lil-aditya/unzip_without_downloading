# zipfetch

Unzip files straight from a link, without downloading the zip first.

```
pip install git+https://github.com/lil-aditya/unzip_without_downloading.git
zipfetch get https://example.com/dataset.zip
```

## The idea

The usual way to get a zip from the internet: download the whole zip, unzip it, then delete the zip.
While you're unzipping, both copies sit on your disk at the same time.

```
usual way    [ dataset.zip  40 GB ][ dataset/  50 GB ]    needs 90 GB free
zipfetch     [ dataset/  50 GB ]                          needs 50 GB free
```

zipfetch skips the middle step. It reads the zip over the network and writes the files out
directly, so the zip itself never lands on your disk.

The same trick also means you can:

- see what's inside before downloading anything (`zipfetch ls`)
- download only the files or folders you need (`-i train`)
- carry on after the Wi-Fi drops or you close it: run the same command again
- download several parts at once, which is often faster than a browser

## How it works

Every zip file ends with a table of contents. It lists each file's name, size, and the exact
position where its data starts.

```
 start of the zip                                            end of the zip
 ┌──────────┬──────────┬──────────┬─────┬─────────────────────┐
 │  file 1  │  file 2  │  file 3  │ ... │  table of contents  │
 └──────────┴──────────┴──────────┴─────┴─────────────────────┘
      ▲          ▲                                 ▲
      │          │                                 └── downloaded first (small)
      └──────────┴── downloaded later, only the ones you asked for
```

Almost every download server can send just a part of a file ("bytes 5,000 to 9,000"). This is
called a range request; it's what lets a browser resume a download. zipfetch uses it like this:

```mermaid
sequenceDiagram
    participant Z as zipfetch
    participant S as server
    Z->>S: How big is the file? Can you send parts of it?
    S-->>Z: 40 GB, yes
    Z->>S: Send me the last 64 KB
    S-->>Z: The table of contents
    Note over Z: Pick the files you asked for
    par several connections at once
        Z->>S: Bytes for files 1 to 200
    and at the same time
        Z->>S: Bytes for file 201
    end
    S-->>Z: Compressed data
    Note over Z: Unzip it straight into the final files
```

A few details that make it reliable:

- Small files that sit next to each other are fetched in one request, so a folder of 50,000
  images doesn't mean 50,000 requests. A big file is split into pieces fetched in parallel.
- Every file is checked against the checksum stored in the zip, and only gets its real name once
  it's complete and correct. You never end up with a half-written file that looks finished.
- A small log in the output folder (`.zipfetch/`) remembers which files are done. That's how
  running the same command again picks up where it stopped. The log is deleted at the end.
- If the connection drops in the middle of a file, zipfetch reconnects and asks for the rest
  starting at the exact byte where it stopped.

If a server can't send parts of a file (rare), zipfetch reads the zip from start to finish
instead. The zip still isn't saved, but all of it has to be downloaded.

## Usage

```
zipfetch ls  URL                   list what's inside
zipfetch ls  URL --depth 1         size of each top-level folder
zipfetch get URL                   extract everything into a new folder
zipfetch get URL -o D:\data        extract into D:\data
zipfetch get URL -i train          only the train folder
zipfetch get URL -i "*.csv"        only CSV files
zipfetch get URL -x "*/backup/*"   everything except backup folders
zipfetch get URL -p                password-protected zip (it asks for the password)
zipfetch get URL --dry-run         show what would happen without downloading
```

If it stops for any reason (no internet, disk full, Ctrl+C), run the same command again.
For zips, zipfetch checks there's enough free disk space before it starts.

`zipfetch get --help` lists every option.

## What it can open

- Zip files, including ones over 4 GB, the "Deflate64" zips Windows sometimes makes for big
  files, and password-protected zips (both the old ZipCrypto kind and AES).
- Split zips: `data.zip.001, data.zip.002, ...` or `data.z01, data.z02, ..., data.zip`. Pass the
  link to any one part and zipfetch finds the rest.
- `.tar`, `.tar.gz`, `.tar.bz2`, `.tar.xz`, and single compressed files like `data.csv.gz`.
- Share links from Google Drive, Dropbox and GitHub, which are turned into direct download links.

Tar files have no table of contents, so zipfetch can't jump around inside them. It reads them
from start to finish. The archive still isn't saved, but you can't download just one folder.

## Install

Needs Python 3.10 or newer. Nothing else.

```
pip install git+https://github.com/lil-aditya/unzip_without_downloading.git
```

AES-encrypted zips decrypt slowly in plain Python (under 1 MB/s). For big ones, add the optional
extras, which make it about 100 times faster:

```
pip install "zipfetch[fast] @ git+https://github.com/lil-aditya/unzip_without_downloading.git"
```

## Safety

- Files can't be written outside the output folder, even if the zip contains paths like
  `../../file`.
- A file whose data doesn't match its checksum is thrown away and reported.
- If you pass a login header with `-H`, it isn't sent along when the link redirects to another
  website.

## Limits

- If a big compressed file gets interrupted, that file starts over (finished files are kept).
  Uncompressed files carry on from where they stopped.
- Google Drive sometimes shows a warning page instead of the file. zipfetch tells you when this
  happens.
- RAR, 7z and a few rare old zip compression types aren't supported.

## Tests

```
python -m unittest -v
```

The tests start a small local server that misbehaves on purpose: it drops connections, fails,
redirects, and pretends to be a web page. They run on Windows, macOS and Linux on every push.
