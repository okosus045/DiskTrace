"""Filesystem snapshots and observed growth. Never delete or change source files."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Callable, Optional

import psutil


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


class Cancelled(Exception):
    pass


def reparse(st: os.stat_result) -> bool:
    # Not every junction is classified as a symlink by old Python/Windows.
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


@dataclass(frozen=True)
class FileEntry:
    size: int
    mtime_ns: int
    sha256: str | None = None


@dataclass
class Snapshot:
    root: str
    utc: str
    files: dict[str, FileEntry]
    errors: list[str]
    skipped_links: int = 0
    open_handles: Optional[dict[str, list[dict]]] = None
    inaccessible_processes: int = 0

    @property
    def total_bytes(self):
        return sum(f.size for f in self.files.values())

    def json(self):
        return {"schema":1,"kind":"snapshot","root":self.root,"utc":self.utc,
                "files":{k:asdict(v) for k,v in self.files.items()},"errors":self.errors,
                "skipped_links":self.skipped_links,"open_handles":self.open_handles,
                "inaccessible_processes":self.inaccessible_processes}


def check_cancel(cancel: Callable[[],bool]) -> None:
    if cancel(): raise Cancelled("scan cancelled")


def sha_file(path, expected, cancel):
    """Hash regular files only, and reject results if source identity changed."""
    flags=os.O_RDONLY | getattr(os,"O_BINARY",0) | getattr(os,"O_NOFOLLOW",0) | getattr(os,"O_NONBLOCK",0)
    fd=os.open(path,flags)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        def identity(st):
            return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns
        if not stat.S_ISREG(before.st_mode) or identity(expected)!=identity(before):
            raise OSError("file changed before hashing")
        digest=hashlib.sha256()
        while True:
            check_cancel(cancel)
            block=f.read(1024*1024)
            if not block: break
            digest.update(block)
        after=os.fstat(f.fileno())
        actual=os.lstat(path)
        if reparse(actual) or identity(before)!=identity(after) or identity(before)!=identity(actual):
            raise OSError("file changed during hashing")
        return digest.hexdigest()


def open_hints(root: str,cancel=lambda:False):
    """Explicit opt-in process handle observation, not write attribution."""
    root_key=os.path.normcase(os.path.abspath(root))
    results={}
    inaccessible=0
    for p in psutil.process_iter():
        check_cancel(cancel)
        try:
            if not p.is_running(): continue
            name=p.name()
            created=p.create_time()
            handles=p.open_files()
            if not p.is_running(): continue
        except (psutil.Error,OSError,NotImplementedError):
            inaccessible+=1
            continue
        for handle in handles:
            hpath=os.path.normcase(os.path.abspath(handle.path))
            try:
                if os.path.commonpath([hpath,root_key])!=root_key: continue
                rel=Path(os.path.relpath(hpath,root_key)).as_posix()
            except ValueError:
                continue
            mode=getattr(handle,"mode",None)
            writable = mode is not None and ("w" in mode or "a" in mode or "+" in mode)
            hint={"name":name[:160],"pid":p.pid,"created":created,
                  "handle":"writable" if writable else ("open" if mode is None else "read-only")}
            entry=results.setdefault(rel,[])
            if hint not in entry: entry.append(hint)
    return results,inaccessible


def scan(root,*,hash_limit=0,observe=False,cancel=lambda:False,max_entries=250_000)->Snapshot:
    if hash_limit<0 or max_entries<1: raise ValueError("invalid limits")
    path=Path(root).absolute()
    first=path.lstat()
    if not stat.S_ISDIR(first.st_mode) or reparse(first):
        raise ValueError("select a real directory, not a symlink/junction")
    path=path.resolve(strict=True)
    files={}
    errors=[]
    skipped=0
    seen=0
    stack=[path]
    while stack:
        check_cancel(cancel)
        directory=stack.pop()
        rel_d=directory.relative_to(path).as_posix()
        try:
            ds=directory.lstat()
            # Recheck to avoid following replaced directory entries.
            if not stat.S_ISDIR(ds.st_mode) or reparse(ds):
                skipped+=1
                continue
            with os.scandir(directory) as entries:
                for entry in entries:
                    check_cancel(cancel)
                    if seen>=max_entries: raise OverflowError("entry limit reached")
                    seen+=1
                    file=Path(entry.path)
                    rel=file.relative_to(path).as_posix()
                    try:
                        s=entry.stat(follow_symlinks=False)
                        if reparse(s): skipped+=1; continue
                        if stat.S_ISDIR(s.st_mode):
                            stack.append(file)
                        elif stat.S_ISREG(s.st_mode):
                            digest=None
                            if hash_limit and s.st_size<=hash_limit:
                                try:
                                    expected=s
                                    if os.name=="nt":
                                        # Windows DirEntry.stat reports zero dev/ino.
                                        # Refresh full identity before opening; reject
                                        # a changed type/size/mtime and reparse points.
                                        expected=file.lstat()
                                        if (reparse(expected) or not stat.S_ISREG(expected.st_mode)
                                                or (expected.st_size,expected.st_mtime_ns)!=(s.st_size,s.st_mtime_ns)):
                                            raise OSError("file changed before hashing")
                                    digest=sha_file(file,expected,cancel)
                                except OSError as exc: errors.append(f"{rel}: hash unavailable ({exc.errno or 'changed'})")
                            files[rel]=FileEntry(s.st_size,s.st_mtime_ns,digest)
                        else:
                            # Devices, sockets, named pipes are not regular files.
                            continue
                    except OSError as exc:
                        errors.append(f"{rel}: scan unavailable ({exc.errno})")
        except OverflowError:
            errors.append("entry limit reached; snapshot incomplete")
            break
        except OSError as exc:
            errors.append(f"{rel_d}: scan unavailable ({exc.errno})")
    hints,denied=(open_hints(str(path),cancel) if observe else (None,0))
    if hints is not None:
        # Keep process observations only for file entries measured in this snapshot.
        normalized={os.path.normcase(k).replace(os.sep,"/"):k for k in files}
        hints={normalized[os.path.normcase(k).replace(os.sep,"/")]:v for k,v in hints.items() if os.path.normcase(k).replace(os.sep,"/") in normalized}
    return Snapshot(str(path),timestamp(),files,errors,skipped,hints,denied)


def valid_rel(rel):
    return isinstance(rel,str) and rel not in ("",".") and not rel.startswith("/") and "\\" not in rel and all(p not in ("",".","..") for p in rel.split("/"))


def load_snapshot(path):
    with Path(path).open("r",encoding="utf-8") as f:
        doc=json.load(f)
    if doc.get("schema")!=1 or doc.get("kind")!="snapshot": raise ValueError("not a supported snapshot")
    root=doc.get("root"); utc=doc.get("utc")
    if not isinstance(root,str) or not isinstance(utc,str): raise ValueError("invalid root or timestamp")
    files={}
    for rel,item in doc["files"].items():
        if not valid_rel(rel): raise ValueError("invalid relative file path")
        size=item["size"]; mt=item["mtime_ns"]; sha=item.get("sha256")
        if type(size) is not int or size<0 or type(mt) is not int: raise ValueError("invalid size/mtime")
        if sha is not None and (not isinstance(sha,str) or len(sha)!=64 or any(c not in "0123456789abcdef" for c in sha)):
            raise ValueError("invalid SHA-256")
        files[rel]=FileEntry(size,mt,sha)
    errors=doc.get("errors",[])
    if not isinstance(errors,list) or not all(isinstance(e,str) for e in errors): raise ValueError("invalid errors")
    handles=doc.get("open_handles")
    if handles is not None:
        if not isinstance(handles,dict): raise ValueError("invalid handle observations")
        for rel,values in handles.items():
            if rel not in files or not isinstance(values,list): raise ValueError("invalid handle observations")
            for h in values:
                if not isinstance(h,dict) or not isinstance(h.get("name"),str) or type(h.get("pid")) is not int or h.get("handle") not in ("open","writable","read-only"):
                    raise ValueError("invalid handle observation")
    return Snapshot(root,utc,files,errors,int(doc.get("skipped_links",0)),handles,
                    int(doc.get("inaccessible_processes",0)))


def compare(before:Snapshot,after:Snapshot)->dict:
    if os.path.normcase(before.root)!=os.path.normcase(after.root): raise ValueError("snapshots are from different roots")
    entries=[]
    for rel in set(before.files)|set(after.files):
        first=before.files.get(rel); last=after.files.get(rel)
        if first is None: kind="added"
        elif last is None: kind="not observed" if after.errors else "removed"
        elif first.size!=last.size: kind="grew" if last.size>first.size else "shrank"
        elif first.sha256 and last.sha256 and first.sha256!=last.sha256: kind="content changed"
        elif first.mtime_ns!=last.mtime_ns: kind="mtime changed"
        else: continue
        handles=[]
        for snap,when in ((before,"before"),(after,"after")):
            for hint in (snap.open_handles or {}).get(rel,[]):
                info=dict(hint);info["observed"]=when;handles.append(info)
        uncertainty=(first is None and bool(before.errors)) or (last is None and bool(after.errors))
        delta=None if uncertainty else (last.size if last else 0)-(first.size if first else 0)
        entries.append(dict(path=rel,change=kind,before_bytes=first.size if first else None,
                            after_bytes=last.size if last else None,delta_bytes=delta,
                            attribution="unknown",open_handle_observations=handles))
    entries.sort(key=lambda e:(-(e["delta_bytes"] if e["delta_bytes"] is not None else -1),e["path"]))
    growth=sum(e["delta_bytes"] for e in entries if e["delta_bytes"] is not None and e["delta_bytes"]>0)
    shrink=-sum(e["delta_bytes"] for e in entries if e["delta_bytes"] is not None and e["delta_bytes"]<0)
    folders={}
    for e in entries:
        delta=e["delta_bytes"]
        if delta is not None:
            key=e["path"].split("/")[0] if "/" in e["path"] else "(root files)"
            folders[key]=folders.get(key,0)+delta
    return {"schema":1,"kind":"growth_report","root":before.root,
            "before_utc":before.utc,"after_utc":after.utc,
            "before_observed_total":before.total_bytes,"after_observed_total":after.total_bytes,
            "coverage_complete":not before.errors and not after.errors,
            "observed_growth_bytes":growth,"observed_shrink_bytes":shrink,
            "net_bytes":after.total_bytes-before.total_bytes if not before.errors and not after.errors else None,
            "changes":entries,"folders":dict(sorted(folders.items(),key=lambda x:-x[1])),
            "errors":{"before":before.errors,"after":after.errors},
            "skipped_links":{"before":before.skipped_links,"after":after.skipped_links},
            "inaccessible_processes":{"before":before.inaccessible_processes,"after":after.inaccessible_processes},
            "notes":["File byte lengths, not allocated disk blocks; hard-linked paths may be counted twice.",
                     "File changes observed between two scans are evidence, not a continuous event trace.",
                     "Process attribution is unknown. An observed open/writable handle alone does not prove which process wrote bytes.",
                     "Snapshots are not atomic; skips/permissions and concurrent changes can hide data.",
                     "Only SHA-256 values from both snapshots can prove a hash difference. Hash equality is not asserted for un-hashed files."]}


def save_json(data,path):
    with Path(path).open("x",encoding="utf-8") as f:
        json.dump(data,f,ensure_ascii=False,indent=2,allow_nan=False);f.write("\n")


def size_text(n):
    if n is None:return "unknown"
    sign="-" if n<0 else ""
    num=abs(n)
    for units in ("B","KiB","MiB","GiB","TiB"):
        if num<1024 or units=="TiB":
            return f"{sign}{num:.1f} {units}" if units!="B" else f"{sign}{num} B"
        num/=1024
