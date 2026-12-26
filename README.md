# DiskTrace — native C++17
[Русский](README.ru.md)

Read-only snapshots of an explicitly selected local folder, comparison of logical file lengths, modification times, optional SHA-256, folder-level growth and uncertainty. No source changes, deletion, continuous filesystem tracing or invented writer attribution. Native Win32 desktop plus CLI.

Linux: `g++ -std=c++17 -O2 -pthread src/main.cpp -o DiskTrace`
CMake: `cmake -S . -B build && cmake --build build --config Release`
MSVC: `cl /std:c++17 /EHsc /O2 /DUNICODE /D_UNICODE /DNOMINMAX src\main.cpp user32.lib gdi32.lib comdlg32.lib shell32.lib ole32.lib /Fe:DiskTrace.exe`

- `DiskTrace gui`: folder picker, baseline/compare-now/timed watch/cancel/export. Hash limit in MiB, watch seconds.
- `DiskTrace snapshot chosen-folder before.json --hash-limit-mib 2`
- `DiskTrace compare before.json after.json --output changes.json`
- `DiskTrace watch chosen-folder --seconds 10 --output changes.json`
- `DiskTrace --self-test`

Default metadata only; opt-in hashing up to selected file limit (0–1024 MiB), aggregate read budget 512 MiB per pass, identity/size/mtime rechecked before/after. 250k entry bound, 64 MiB snapshot/report bound; links/reparse points and unsupported names skipped, selected ancestors must be real dirs. Path checks are not a security guarantee against hostile concurrent relocations; choose genuinely local trusted folder. Logical byte lengths, hard-linked files may double count. Partial scans withhold uncertain additions/removals and net; snapshots are not atomic.

CLI Linux optional `--observe-handles`: bounded /proc FD metadata exact device/inode matches only, matching process comm and mode clues when available, no command lines or file contents. Hard-linked aliases and process races make this uncertain; not proof of writer identity. Windows handle observations explicitly unavailable in native port instead of invasive enumeration. Both modes retain unknown attribution. JSON contains root/path names, metadata and optional hashes or observed PIDs; private local data, review before sharing. Export outside measured folder, exclusive new file; no destructive cleanup. Existing schema-1 snapshot JSON supported within bounds; imports are data, never executed or used as paths to read. Linux synthetic SHA-256 vectors, folder fixture, comparisons and exclusive JSON passed. Windows x64 cross-build checked; actual GUI/Windows filesystem runtime untested. MIT.

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](DiskTrace-0.2.0-native-source.zip)
