#!/usr/bin/env python3
"""Offline generator for Parser/v8_tables.db.

Populates:
1. Root tables from JSON (e.g. Parser/root_tables.json).
2. Read-Only Heap string tables safely from an official Node.js binary by
   running ``node --trace-deserialization -e ""`` (no untrusted .jsc input).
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

from Parser.tables_db import init_db, get_db_path  # noqa: E402

_RRO = re.compile(
    r"ReadOnlyHeapRef \[(\d+),\s*(\d+)\]\s*:\s*\S+\s+<String\[(\d+)\]:\s*#(.*)>$"
)


def import_root_json(conn, json_path: str) -> int:
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    total = 0
    for version, entry in data.items():
        v8_ver = entry.get("version") or version
        roots = entry.get("roots", {})
        contents = entry.get("strings") or entry.get("contents") or {}
        rows = [
            (v8_ver, int(idx), name, contents.get(name))
            for idx, name in roots.items()
        ]
        conn.executemany(
            "INSERT OR REPLACE INTO roots (v8_version, root_index, name, content) VALUES (?, ?, ?, ?)",
            rows,
        )
        total += len(rows)
    conn.commit()
    return total


def extract_ro_heap_from_node(conn, node_bin: str, electron_version: str = "") -> dict:
    """Safely extract version_hash, ro_snapshot_checksum, and RO heap strings from a Node.js binary."""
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
    strings = {}
    for line in combined.splitlines():
        m = _RRO.search(line)
        if not m:
            continue
        chunk, off, length_str, content = m.groups()
        # Handle trailing chars or exact length match
        if len(content) != int(length_str):
            continue
        strings[(int(chunk), int(off))] = content

    conn.execute(
        """
        INSERT OR REPLACE INTO versions
            (v8_version, version_hash, ro_snapshot_checksum, node_version, electron_version, layout)
        VALUES (?, ?, ?, ?, ?, 'modern')
        """,
        (v8_base, ver_hash, ro_chk, meta["node"], electron_version or None),
    )
    conn.executemany(
        """
        INSERT OR REPLACE INTO ro_heap_strings
            (ro_snapshot_checksum, chunk, offset, value)
        VALUES (?, ?, ?, ?)
        """,
        [(ro_chk, chunk, off, val) for (chunk, off), val in strings.items()],
    )
    conn.commit()
    return {
        "v8_version": v8_base,
        "node_version": meta["node"],
        "version_hash": f"0x{ver_hash:08x}",
        "ro_snapshot_checksum": f"0x{ro_chk:08x}",
        "ro_heap_strings": len(strings),
    }


def main():
    parser = argparse.ArgumentParser(description="Build/update Parser/v8_tables.db")
    parser.add_argument("--db", default=get_db_path(), help="Path to SQLite DB")
    parser.add_argument("--import-roots-json", help="Import root_tables.json into DB")
    parser.add_argument("--from-node", help="Path to official node binary to extract RO heap strings")
    parser.add_argument("--electron-version", default="", help="Optional Electron version note")
    args = parser.parse_args()

    conn = init_db(args.db)
    try:
        if args.import_roots_json:
            n = import_root_json(conn, args.import_roots_json)
            print(f"Imported {n} root entries from {args.import_roots_json}")
        if args.from_node:
            info = extract_ro_heap_from_node(conn, args.from_node, args.electron_version)
            print(f"Extracted RO heap table: {json.dumps(info)}")
        conn.execute("VACUUM")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
