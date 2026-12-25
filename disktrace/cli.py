import argparse
import math
from pathlib import Path
import sys
import time
from .core import scan,compare,save_json,load_snapshot,size_text,Cancelled


def describe(report,limit=20):
    lines=[f"Observed growth: {size_text(report['observed_growth_bytes'])} | shrink: {size_text(report['observed_shrink_bytes'])}",
           f"Net: {size_text(report['net_bytes'])} | coverage: {'complete' if report['coverage_complete'] else 'incomplete'}",
           "Writer identity is UNKNOWN; open handles are only clues."]
    for item in report["changes"][:limit]:
        hint="; ".join(f'{h["name"]} [{h["pid"]}] {h["handle"]} ({h["observed"]})' for h in item["open_handle_observations"])
        lines.append(f'{item["change"]:16} {size_text(item["delta_bytes"]):>12} {item["path"]}'+(f"  |  {hint}" if hint else ""))
    return "\n".join(lines)


def main(argv=None):
    p=argparse.ArgumentParser(description="Read-only folder size snapshot and comparison.")
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("gui",help="native desktop tool")
    def options(q):
        q.add_argument("folder",type=Path)
        q.add_argument("--hash-limit-mib",type=int,default=0,help="hash files up to N MiB, default off")
        q.add_argument("--observe-handles",action="store_true",help="observe open file names/PIDs; not writer proof")
    a=sub.add_parser("snapshot")
    options(a);a.add_argument("output",type=Path)
    b=sub.add_parser("compare")
    b.add_argument("before",type=Path);b.add_argument("after",type=Path)
    b.add_argument("--output",type=Path)
    m=sub.add_parser("watch",help="compare selected folder before and after a wait")
    options(m);m.add_argument("--seconds",type=float,default=10)
    m.add_argument("--output",type=Path)
    args=p.parse_args(argv)
    if args.cmd=="gui":
        from .gui import launch
        return launch()
    try:
        if args.cmd=="compare":
            report=compare(load_snapshot(args.before),load_snapshot(args.after))
        else:
            if not 0<=args.hash_limit_mib<=1024: p.error("hash-limit-mib must be 0..1024")
            opts=dict(hash_limit=args.hash_limit_mib*1024**2,observe=args.observe_handles)
            if args.cmd=="watch" and (not math.isfinite(args.seconds) or not 0<args.seconds<=86400):
                p.error("seconds must be 0..86400")
            first=scan(args.folder,**opts)
            if args.cmd=="snapshot":
                save_json(first.json(),args.output)
                print(f"{len(first.files)} files | {size_text(first.total_bytes)} | {len(first.errors)} errors")
                return 0
            print(f"Baseline ready. Waiting {args.seconds:g} seconds.",flush=True)
            time.sleep(args.seconds)
            report=compare(first,scan(args.folder,**opts))
        print(describe(report))
        if args.output: save_json(report,args.output)
        return 0
    except (OSError,ValueError,TypeError,KeyError,Cancelled) as exc:
        print(f"DiskTrace: {exc}",file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Cancelled. Source files untouched.",file=sys.stderr)
        return 130
