"""Decode V8 code-cache (.jsc) headers in pure Python without external binaries.

Provides header decoding, version hash analysis, and V8 -> Node.js -> Electron
version mapping.
"""

import os
import struct
import sys
from typing import Any, Dict, List, Optional, Union

MAGIC_XOR = 0xC0DE0000
LEGACY_SIZE = 24
MODERN_SIZE = 28

# Matrix of known V8 versions and corresponding Node.js / Electron releases
VERSION_MATRIX: List[Dict[str, Any]] = [
    {
        "v8": "13.6.233.17",
        "v8_prefix": "13.6",
        "hash": 0xDC338CFA,
        "node": "v24.x (Node 24.13.0+)",
        "electron": "v35.x, v36.x",
    },
    {
        "v8": "12.9.202",
        "v8_prefix": "12.9",
        "hash": None,
        "node": "v23.x",
        "electron": "v34.x",
    },
    {
        "v8": "12.4.254.20",
        "v8_prefix": "12.4",
        "hash": None,
        "node": "v22.x (Node 22.0 - 22.x LTS)",
        "electron": "v31.x, v32.x, v33.x",
    },
    {
        "v8": "11.8.172",
        "v8_prefix": "11.8",
        "hash": None,
        "node": "v21.x",
        "electron": "v28.x, v29.x, v30.x",
    },
    {
        "v8": "11.3.244.8",
        "v8_prefix": "11.3",
        "hash": None,
        "node": "v20.x (Node 20.0 - 20.x LTS)",
        "electron": "v25.x, v26.x, v27.x",
    },
    {
        "v8": "10.8.168",
        "v8_prefix": "10.8",
        "hash": None,
        "node": "v19.x",
        "electron": "v23.x, v24.x",
    },
    {
        "v8": "10.2.154.26",
        "v8_prefix": "10.2",
        "hash": None,
        "node": "v18.x (Node 18.0 - 18.x LTS)",
        "electron": "v20.x, v21.x, v22.x",
    },
    {
        "v8": "9.4.146.24",
        "v8_prefix": "9.4",
        "hash": None,
        "node": "v16.x (Node 16.0 - 16.x LTS)",
        "electron": "v15.x, v16.x, v17.x, v18.x, v19.x",
    },
    {
        "v8": "8.9.255.24",
        "v8_prefix": "8.9",
        "hash": None,
        "node": "v15.x",
        "electron": "v13.x, v14.x",
    },
    {
        "v8": "8.4.371.19",
        "v8_prefix": "8.4",
        "hash": None,
        "node": "v14.x (Node 14.0 - 14.x LTS)",
        "electron": "v10.x, v11.x, v12.x",
    },
    {
        "v8": "7.8.279.23",
        "v8_prefix": "7.8",
        "hash": None,
        "node": "v12.x (Node 12.0 - 12.x LTS)",
        "electron": "v7.x, v8.x, v9.x",
    },
    {
        "v8": "6.8.275.32",
        "v8_prefix": "6.8",
        "hash": None,
        "node": "v10.x (Node 10.0 - 10.x LTS)",
        "electron": "v3.x, v4.x, v5.x",
    },
]


def decode_header(data: bytes, total_size: Optional[int] = None) -> Dict[str, Union[str, int, None]]:
    """Decode the header of raw .jsc bytes."""
    if len(data) < LEGACY_SIZE:
        raise ValueError(f"file too small for a header: {len(data)} bytes")

    magic = struct.unpack_from("<I", data, 0)[0]
    if (magic & 0xFFFF0000) != MAGIC_XOR:
        raise ValueError(
            f"invalid V8 code-cache magic 0x{magic:08x} (expected 0xC0DE****)"
        )

    file_len = total_size if total_size is not None else len(data)

    candidates = []
    for size in (MODERN_SIZE, LEGACY_SIZE):
        if len(data) < size:
            continue
        aligned = (size + 7) & ~7  # POINTER_SIZE_ALIGN on 64-bit
        if size == MODERN_SIZE:
            (magic_m, ver, src, flags, ro, pay, chk) = struct.unpack_from("<7I", data, 0)
            if pay <= file_len - aligned:
                candidates.append({
                    "layout": "modern",
                    "magic": magic_m,
                    "version_hash": ver,
                    "source_hash": src,
                    "flag_hash": flags,
                    "ro_snapshot_checksum": ro,
                    "payload_length": pay,
                    "checksum": chk,
                    "header_size": aligned,
                    "payload_offset": aligned,
                    "trailing_bytes": file_len - aligned - pay,
                })
        else:
            (magic_l, ver, src, flags, pay, chk) = struct.unpack_from("<6I", data, 0)
            if pay <= file_len - aligned:
                candidates.append({
                    "layout": "legacy",
                    "magic": magic_l,
                    "version_hash": ver,
                    "source_hash": src,
                    "flag_hash": flags,
                    "ro_snapshot_checksum": None,
                    "payload_length": pay,
                    "checksum": chk,
                    "header_size": aligned,
                    "payload_offset": aligned,
                    "trailing_bytes": file_len - aligned - pay,
                })

    if candidates:
        # Prefer an exact payload_length match (trailing_bytes == 0) so legacy
        # files whose checksum happens to be <= file_len - 32 are not misclassified.
        for cand in candidates:
            if cand["trailing_bytes"] == 0:
                return cand
        return candidates[0]

    raise ValueError(
        f"payload length fits neither header layout (file size {file_len}). Not a V8 code cache, or truncated."
    )


def read_header_from_file(file_path: str) -> Dict[str, Union[str, int, None]]:
    """Read and decode header directly from a file path."""
    total_size = os.path.getsize(file_path)
    with open(file_path, "rb") as f:
        data = f.read(64)
    return decode_header(data, total_size=total_size)


def find_version_info(header: Dict[str, Union[str, int, None]]) -> Dict[str, str]:
    """Find matching V8, Node.js, and Electron version information from a decoded header."""
    from Parser.tables_db import lookup_version_by_hash, lookup_version_by_ro_checksum

    ro_chk = header.get("ro_snapshot_checksum")
    if isinstance(ro_chk, int):
        db_hit = lookup_version_by_ro_checksum(ro_chk)
        if db_hit:
            return {
                "v8": db_hit["v8"],
                "node": db_hit["node"],
                "electron": db_hit["electron"],
                "confidence": "exact",
            }

    ver_hash = header.get("version_hash")
    if isinstance(ver_hash, int):
        db_hit = lookup_version_by_hash(ver_hash)
        if db_hit:
            return {
                "v8": db_hit["v8"],
                "node": db_hit["node"],
                "electron": db_hit["electron"],
                "confidence": "exact",
            }

    # 1. Match by exact version hash in static matrix
    if ver_hash is not None:
        for entry in VERSION_MATRIX:
            if entry.get("hash") == ver_hash:
                return {
                    "v8": entry["v8"],
                    "node": entry["node"],
                    "electron": entry["electron"],
                    "confidence": "exact",
                }

    # 2. Default fallback based on header layout
    if header.get("layout") == "modern":
        entry = VERSION_MATRIX[0]  # Default to modern V8 13.6
        return {
            "v8": entry["v8"],
            "node": entry["node"],
            "electron": entry["electron"],
            "confidence": "inferred",
        }

    # Legacy header fallback
    entry = next(e for e in VERSION_MATRIX if e["v8_prefix"] == "9.4")
    return {
        "v8": entry["v8"],
        "node": entry["node"],
        "electron": entry["electron"],
        "confidence": "inferred",
    }


def detect_and_print_version(file_path: str) -> bool:
    """Detect and print V8, Node.js, and Electron versions for a .jsc file."""
    try:
        header = read_header_from_file(file_path)
    except Exception as e:
        sys.stderr.write(f"Error reading header from {file_path}: {e}\n")
        return False

    info = find_version_info(header)
    ver_hash_str = f"0x{header['version_hash']:08X}" if header.get("version_hash") is not None else "unknown"
    ro_chk = header.get("ro_snapshot_checksum")
    ro_chk_str = f"0x{ro_chk:08X}" if ro_chk is not None else "n/a"

    print("==================================================")
    print("V8 Code-Cache (.jsc) Version Information")
    print("==================================================")
    print(f"Target File:      {os.path.abspath(file_path)}")
    print(f"Header Layout:    {header['layout']} ({header['header_size']} bytes, payload: {header['payload_length']} bytes)")
    print(f"Version Hash:     {ver_hash_str}")
    print(f"RO Checksum:      {ro_chk_str}")
    print(f"V8 Version:       {info['v8']} ({info['confidence']})")
    print(f"Node.js Version:  {info['node']}")
    print(f"Electron Version: {info['electron']}")
    print("==================================================")
    return True
