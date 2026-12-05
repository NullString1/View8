"""Per-checksum JSON lookup tables for V8 roots and Read-Only Heap strings.

Stores one small, git-diffable JSON file per ``ro_snapshot_checksum`` in
``Parser/tables/0x<checksum>.json`` plus a shared, version-independent
``Parser/tables/root_strings.json`` for non-trivial root string literals.
"""

import json
import os
from typing import Dict, Optional, Tuple

_TABLES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tables")
_ROOT_STRINGS_CACHE: Optional[Dict[str, str]] = None
_FILE_CACHE: Dict[str, dict] = {}


def get_tables_dir() -> str:
    return _TABLES_DIR


def _load_root_strings(tables_dir: Optional[str] = None) -> Dict[str, str]:
    global _ROOT_STRINGS_CACHE
    if tables_dir is None and _ROOT_STRINGS_CACHE is not None:
        return _ROOT_STRINGS_CACHE
    tdir = tables_dir or _TABLES_DIR
    path = os.path.join(tdir, "root_strings.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if tables_dir is None:
        _ROOT_STRINGS_CACHE = data
    return data


def _load_checksum_file(ro_checksum: int, tables_dir: Optional[str] = None) -> Optional[dict]:
    tdir = tables_dir or _TABLES_DIR
    key = f"0x{ro_checksum & 0xFFFFFFFF:08x}"
    cache_key = f"{tdir}:{key}"
    if cache_key in _FILE_CACHE:
        return _FILE_CACHE[cache_key]
    path = os.path.join(tdir, f"{key}.json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    _FILE_CACHE[cache_key] = data
    return data


def _build_root_contents(roots: Dict[str, str], tables_dir: Optional[str] = None) -> Dict[str, str]:
    """Resolve ``root_name -> string_literal`` using root_strings.json + trivial ``*_string`` rule."""
    non_trivial = _load_root_strings(tables_dir)
    contents: Dict[str, str] = {}
    for name in roots.values():
        if name in non_trivial:
            contents[name] = non_trivial[name]
        elif name.endswith("_string"):
            contents[name] = name[:-7]
    return contents


def lookup_version_by_ro_checksum(
    ro_checksum: int,
    tables_dir: Optional[str] = None,
) -> Optional[dict]:
    """Look up V8/Node/Electron metadata by 32-bit ``ro_snapshot_checksum``."""
    data = _load_checksum_file(ro_checksum, tables_dir)
    if not data:
        return None
    return {
        "v8": data.get("v8_version") or "Unknown",
        "hash": int(data["version_hash"], 16) if isinstance(data.get("version_hash"), str) else data.get("version_hash"),
        "ro_snapshot_checksum": ro_checksum & 0xFFFFFFFF,
        "node": data.get("node_version") or "Unknown",
        "electron": data.get("electron_version") or "Unknown",
        "layout": data.get("layout") or "modern",
    }


def load_root_tables(
    version: Optional[str] = None,
    ro_snapshot_checksum: Optional[int] = None,
    tables_dir: Optional[str] = None,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Return ``(roots, contents)`` dicts for a ``ro_snapshot_checksum`` or V8 version.

    Returns ``({}, {})`` if no matching table exists (never silently mixes
    incompatible V8 versions).
    """
    if ro_snapshot_checksum is not None:
        data = _load_checksum_file(ro_snapshot_checksum, tables_dir)
        if data and data.get("roots"):
            roots = {str(k): str(v) for k, v in data["roots"].items()}
            return roots, _build_root_contents(roots, tables_dir)

    if not version:
        return {}, {}

    tdir = tables_dir or _TABLES_DIR
    if not os.path.isdir(tdir):
        return {}, {}

    base = version.split("-", 1)[0]
    for fname in sorted(os.listdir(tdir)):
        if not (fname.startswith("0x") and fname.endswith(".json")):
            continue
        path = os.path.join(tdir, fname)
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        file_ver = str(data.get("v8_version") or "")
        if file_ver == version or file_ver.split("-", 1)[0] == base:
            roots = {str(k): str(v) for k, v in data.get("roots", {}).items()}
            return roots, _build_root_contents(roots, tables_dir)

    return {}, {}


def load_ro_heap_strings(
    ro_snapshot_checksum: Optional[int],
    tables_dir: Optional[str] = None,
) -> Dict[Tuple[str, str], str]:
    """Return ``{(str(chunk), str(offset)): value}`` for a ``ro_snapshot_checksum``."""
    if ro_snapshot_checksum is None:
        return {}
    data = _load_checksum_file(ro_snapshot_checksum, tables_dir)
    if not data:
        return {}
    out: Dict[Tuple[str, str], str] = {}
    for k, val in data.get("ro_heap_strings", {}).items():
        if "," in k:
            chunk, off = k.split(",", 1)
            out[(chunk.strip(), off.strip())] = val
    return out


def clear_caches() -> None:
    global _ROOT_STRINGS_CACHE
    _ROOT_STRINGS_CACHE = None
    _FILE_CACHE.clear()
