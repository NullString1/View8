"""Per-checksum JSON lookup tables for V8 roots and Read-Only Heap strings.

Stores one small, git-diffable JSON file per ``ro_snapshot_checksum`` in
``Parser/tables/0x<checksum>.json`` plus a shared, version-independent
``Parser/tables/root_strings.json`` for non-trivial root string literals.
"""

import json
import os
import re
import subprocess
from typing import Dict, Optional, Tuple

_TABLES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tables")
_ROOT_STRINGS_CACHE: Optional[Dict[str, str]] = None
_FILE_CACHE: Dict[str, dict] = {}

_RRO = re.compile(
    r"ReadOnlyHeapRef \[(\d+),\s*(\d+)\]\s*:\s*\S+\s+<String\[(\d+)\]:\s*#(.*)>$"
)
_RROOT = re.compile(r"RootArray(?:Constants)? \[(\d+)\]\s*:\s*(\S+)")


def get_tables_dir() -> str:
    return _TABLES_DIR


def get_user_cache_dir() -> str:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = xdg if xdg else os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "view8", "tables")


def _search_dirs(tables_dir: Optional[str] = None) -> Tuple[str, ...]:
    if tables_dir is not None:
        return (tables_dir,)
    return (_TABLES_DIR, get_user_cache_dir())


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
    key = f"0x{ro_checksum & 0xFFFFFFFF:08x}"
    for tdir in _search_dirs(tables_dir):
        cache_key = f"{tdir}:{key}"
        if cache_key in _FILE_CACHE:
            return _FILE_CACHE[cache_key]
        path = os.path.join(tdir, f"{key}.json")
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        _FILE_CACHE[cache_key] = data
        return data
    return None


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


def extract_and_cache_from_d8(
    d8_path: str,
    ro_snapshot_checksum: int,
    v8_version: Optional[str] = None,
    version_hash: Optional[int] = None,
    cache_dir: Optional[str] = None,
    timeout: int = 30,
) -> bool:
    """Best-effort extraction of roots and RO heap strings from a d8 binary.

    Runs ``d8 --trace-deserialization -e ""`` (never touching any untrusted
    ``.jsc`` file) and caches the resulting table under ``cache_dir``
    (default ``~/.cache/view8/tables/0x<ro_checksum>.json``). Returns ``True``
    if a table was written, or ``False`` cleanly if the d8 build does not
    support ``--trace-deserialization``.
    """
    if not d8_path or not os.path.isfile(d8_path):
        return False

    real_bin = os.path.realpath(os.path.abspath(d8_path))
    try:
        proc = subprocess.run(
            [real_bin, "--trace-deserialization", "-e", ""],
            cwd=os.path.dirname(real_bin),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return False

    if proc.returncode != 0:
        return False

    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    roots: Dict[int, str] = {}
    ro_strings: Dict[Tuple[int, int], str] = {}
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
        return False

    ro_hex = f"0x{ro_snapshot_checksum & 0xFFFFFFFF:08x}"
    out_dir = cache_dir or get_user_cache_dir()
    try:
        os.makedirs(out_dir, exist_ok=True)
        out_path = os.path.join(out_dir, f"{ro_hex}.json")
        tmp_path = f"{out_path}.tmp.{os.getpid()}"
        payload = {
            "v8_version": v8_version or "Unknown",
            "node_version": None,
            "electron_version": None,
            "version_hash": f"0x{version_hash & 0xFFFFFFFF:08x}" if isinstance(version_hash, int) else None,
            "ro_snapshot_checksum": ro_hex,
            "layout": "modern",
            "roots": {str(k): roots[k] for k in sorted(roots)},
            "ro_heap_strings": {
                f"{c},{o}": ro_strings[(c, o)] for (c, o) in sorted(ro_strings)
            },
        }
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=1)
            f.write("\n")
        os.replace(tmp_path, out_path)
    except OSError:
        return False

    _FILE_CACHE[f"{out_dir}:{ro_hex}"] = payload
    return True


def clear_caches() -> None:
    global _ROOT_STRINGS_CACHE
    _ROOT_STRINGS_CACHE = None
    _FILE_CACHE.clear()
