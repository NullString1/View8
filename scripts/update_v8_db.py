#!/usr/bin/env python3
"""Offline generator for per-checksum V8 lookup tables in Parser/tables/.

Safely extracts BOTH:
  - ``roots`` (RootIndex -> root name)
  - ``ro_heap_strings`` ((chunk, offset) -> string literal)
from any official Node.js binary by running ``node --trace-deserialization -e ""``
(never loads or executes any untrusted .jsc file).
"""

import argparse
import json
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from Parser.tables_db import extract_and_cache_from_d8, get_tables_dir  # noqa: E402

_RRO = re.compile(
    r"ReadOnlyHeapRef \[(\d+),\s*(\d+)\]\s*:\s*\S+\s+<String\[(\d+)\]:\s*#(.*)>$"
)
_RROOT = re.compile(r"RootArray(?:Constants)? \[(\d+)\]\s*:\s*(\S+)")


def extract_from_node(node_bin: str, tables_dir: str, electron_version: str = "") -> dict:
    """Extract metadata, roots, and RO heap strings from an official Node.js binary."""
    meta_js = (
        "const vm = require('vm');"
        "const d = new vm.Script('1').createCachedData();"
        "console.log(JSON.stringify({"
        "node: process.version,"
        "v8: process.versions.v8,"
        "version_hash: d.readUInt32LE(4),"
        "ro_snapshot_checksum: d.readUInt32LE(16)"
        "}));"
    )
    meta_proc = subprocess.run(
        [node_bin, "-e", meta_js], capture_output=True, text=True, check=True, timeout=30
    )
    meta = json.loads(meta_proc.stdout.strip())
    v8_base = meta["v8"].split("-", 1)[0]
    ro_chk = int(meta["ro_snapshot_checksum"]) & 0xFFFFFFFF
    ver_hash = int(meta["version_hash"]) & 0xFFFFFFFF

    trace_proc = subprocess.run(
        [node_bin, "--trace-deserialization", "-e", ""],
        capture_output=True,
        text=True,
        timeout=60,
    )
    combined = (trace_proc.stdout or "") + "\n" + (trace_proc.stderr or "")

    roots = {}
    ro_strings = {}
    for line in combined.splitlines():
        rm = _RROOT.search(line)
        if rm:
            roots[int(rm.group(1))] = rm.group(2)
            continue
        m = _RRO.search(line)
        if m:
            chunk, off, length_str, content = m.groups()
            if len(content) == int(length_str):
                ro_strings[(int(chunk), int(off))] = content

    if not roots and not ro_strings:
        raise RuntimeError(
            f"{node_bin} ({meta['node']} / V8 {v8_base}) did not emit "
            "--trace-deserialization output (flag may be disabled in this build)"
        )

    os.makedirs(tables_dir, exist_ok=True)
    out_path = os.path.join(tables_dir, f"0x{ro_chk:08x}.json")
    payload = {
        "v8_version": v8_base,
        "node_version": meta["node"],
        "electron_version": electron_version or None,
        "version_hash": f"0x{ver_hash:08x}",
        "ro_snapshot_checksum": f"0x{ro_chk:08x}",
        "layout": "modern",
        "roots": {str(k): roots[k] for k in sorted(roots)},
        "ro_heap_strings": {
            f"{c},{o}": ro_strings[(c, o)] for (c, o) in sorted(ro_strings)
        },
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=1)
        f.write("\n")

    return {
        "file": out_path,
        "v8_version": v8_base,
        "node_version": meta["node"],
        "version_hash": f"0x{ver_hash:08x}",
        "ro_snapshot_checksum": f"0x{ro_chk:08x}",
        "roots": len(roots),
        "ro_heap_strings": len(ro_strings),
    }


def main():
    parser = argparse.ArgumentParser(description="Generate per-checksum JSON tables in Parser/tables/")
    parser.add_argument("--tables-dir", default=get_tables_dir(), help="Output tables directory")
    parser.add_argument("--from-node", help="Path to official node binary")
    parser.add_argument("--from-d8", help="Path to d8 binary (requires --ro-checksum)")
    parser.add_argument("--ro-checksum", help="Hex ro_snapshot_checksum for --from-d8 (e.g. 0x4be86e94)")
    parser.add_argument("--v8-version", default="", help="V8 version string for --from-d8")
    parser.add_argument("--electron-version", default="", help="Optional Electron version note")
    args = parser.parse_args()

    if args.from_node:
        info = extract_from_node(args.from_node, args.tables_dir, args.electron_version)
        print(json.dumps(info))
    elif args.from_d8:
        if not args.ro_checksum:
            parser.error("--from-d8 requires --ro-checksum")
        ro_chk = int(args.ro_checksum, 16)
        ok = extract_and_cache_from_d8(
            args.from_d8,
            ro_chk,
            v8_version=args.v8_version or None,
            cache_dir=args.tables_dir,
        )
        if not ok:
            raise SystemExit("d8 did not emit --trace-deserialization output")
        print(json.dumps({"file": os.path.join(args.tables_dir, f"0x{ro_chk:08x}.json"), "ok": True}))
    else:
        parser.error("Specify --from-node or --from-d8")


if __name__ == "__main__":
    main()
