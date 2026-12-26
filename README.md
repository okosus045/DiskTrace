# DiskTrace

**Preview 0.1.0** — [Download the complete source tree (ZIP)](DiskTrace-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


A free, local-first folder-growth investigator. Select a folder, record a baseline, and see which file paths grow or shrink while apps are running. No deletion, automatic cleanup, network communication or admin rights.

[Русский README](README.ru.md)

**v0.1.0 preview.** This is a snapshot-based disk-growth tool, not a filesystem event driver. It never claims to know which process wrote an observed file.

## Run

Python 3.10+ and psutil. Tkinter is needed only for the native desktop GUI.

```bash
python -m pip install .
disktrace gui
```

Without package installation:

```bash
python -m pip install -r requirements.txt
python -m disktrace gui
```

Use **Choose folder**, then **Start watch** for cumulative growth relative to the baseline. Or click **Scan once** twice, before and after the activity. **Stop/cancel** stops scanning; no source files are modified. **Export report** saves JSON to a new file. Choosing a new folder clears the old baseline. Open handle clues and SHA-256 for files ≤1 MiB are optional.

CLI mode:

```bash
python -m disktrace snapshot /path/to/folder before.json
python -m disktrace snapshot /path/to/folder after.json
python -m disktrace compare before.json after.json --output changes.json
python -m disktrace watch /path/to/folder --seconds 10 --output growth.json
```

Optional `--hash-limit-mib 1` reads and hashes regular files up to 1 MiB; `--observe-handles` samples accessible process open-file information. Keep exported reports outside the monitored folder to avoid counting the reports as observed growth. Existing files are never overwritten.

## Evidence and limits

* Reports logical byte lengths (not actual allocation, sparse-file use, compression or quotas). Hard-linked paths may count twice.
* Distinguishes added/removed/growing/shrinking files, modification-time changes and SHA-256 differences if both snapshots were hashed. Relative paths and root location appear in local JSON. Ordinary scans only read metadata; optional hashing reads file contents for SHA and may update access times.
* Explicitly skips symlinks/reparse points (including junctions), devices and named pipes; caps scans at 250,000 entries. Errors and incomplete coverage are surfaced. A path missing from an incomplete snapshot is not confidently counted as deleted.
* May correlate an open or writable handle when observed at a snapshot. Windows may not expose handle mode, protected processes and short-lived handles can be missed. **An open handle does not establish a writer.** All growth attribution is unknown in this version. No kernel-level monitoring, event tracing or file content capture.
* A directory tree may change during scanning: snapshots are not atomic and the tool does not defend against an adversarial tree concurrently replacing parent directories. Scan only trusted folders. Stop is cooperative between filesystem/process operations; an OS call can still block temporarily.
* Review reports before sharing; root/path names, processes and timestamps may be private. No automatic uploads.

## Test

```bash
python -m unittest discover -s tests -v
```

Linux CLI/watch, synthetic and actual file differences tested. Windows and visual Tk startup not yet verified. MIT.

**Windows compatibility fix:** SHA-256 file identity verification corrected for Windows DirEntry.stat; actual Windows 3.14 test run passed 19 tests with 2 POSIX-specific skips. Native Tk window construction passed; visible layout not yet inspected.
