"""SQLite-backed lookup tables for V8 roots and Read-Only Heap strings.

Replaces monolithic JSON loading and the unsafe runtime Node.js oracle with
indexed O(log N) lookups keyed by V8 version and ``ro_snapshot_checksum``.
"""

import os
import sqlite3
from typing import Dict, Optional, Tuple

_DB_FILENAME = "v8_tables.db"
_ROOT_CACHE: Dict[str, Tuple[Dict[str, str], Dict[str, str]]] = {}
_RO_HEAP_CACHE: Dict[int, Dict[Tuple[str, str], str]] = {}


def get_db_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), _DB_FILENAME)


def init_db(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Create (or open) the SQLite database with the required schema."""
    path = db_path or get_db_path()
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS versions (
            v8_version TEXT PRIMARY KEY,
            version_hash INTEGER,
            ro_snapshot_checksum INTEGER,
            node_version TEXT,
            electron_version TEXT,
            layout TEXT DEFAULT 'modern'
        );

        CREATE INDEX IF NOT EXISTS idx_versions_hash
            ON versions(version_hash);
        CREATE INDEX IF NOT EXISTS idx_versions_ro_checksum
            ON versions(ro_snapshot_checksum);

        CREATE TABLE IF NOT EXISTS roots (
            v8_version TEXT NOT NULL,
            root_index INTEGER NOT NULL,
            name TEXT NOT NULL,
            content TEXT,
            PRIMARY KEY (v8_version, root_index)
        );

        CREATE TABLE IF NOT EXISTS ro_heap_strings (
            ro_snapshot_checksum INTEGER NOT NULL,
            chunk INTEGER NOT NULL,
            offset INTEGER NOT NULL,
            value TEXT NOT NULL,
            PRIMARY KEY (ro_snapshot_checksum, chunk, offset)
        );
        """
    )
    conn.commit()
    return conn


def _open_readonly(db_path: Optional[str] = None) -> Optional[sqlite3.Connection]:
    path = db_path or get_db_path()
    if not os.path.isfile(path):
        return None
    try:
        return sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except sqlite3.Error:
        return sqlite3.connect(path)


def lookup_version_by_hash(version_hash: int, db_path: Optional[str] = None) -> Optional[dict]:
    """Look up V8/Node/Electron metadata by 32-bit version_hash."""
    conn = _open_readonly(db_path)
    if conn is None:
        return None
    try:
        row = conn.execute(
            """
            SELECT v8_version, version_hash, ro_snapshot_checksum,
                   node_version, electron_version, layout
            FROM versions
            WHERE version_hash = ?
            LIMIT 1
            """,
            (version_hash & 0xFFFFFFFF,),
        ).fetchone()
        if not row:
            return None
        return {
            "v8": row[0],
            "hash": row[1],
            "ro_snapshot_checksum": row[2],
            "node": row[3] or "Unknown",
            "electron": row[4] or "Unknown",
            "layout": row[5] or "modern",
        }
    finally:
        conn.close()


def lookup_version_by_ro_checksum(ro_checksum: int, db_path: Optional[str] = None) -> Optional[dict]:
    """Look up V8/Node/Electron metadata by 32-bit ro_snapshot_checksum."""
    conn = _open_readonly(db_path)
    if conn is None:
        return None
    try:
        row = conn.execute(
            """
            SELECT v8_version, version_hash, ro_snapshot_checksum,
                   node_version, electron_version, layout
            FROM versions
            WHERE ro_snapshot_checksum = ?
            LIMIT 1
            """,
            (ro_checksum & 0xFFFFFFFF,),
        ).fetchone()
        if not row:
            return None
        return {
            "v8": row[0],
            "hash": row[1],
            "ro_snapshot_checksum": row[2],
            "node": row[3] or "Unknown",
            "electron": row[4] or "Unknown",
            "layout": row[5] or "modern",
        }
    finally:
        conn.close()


def load_root_tables(
    version: Optional[str] = None,
    db_path: Optional[str] = None,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Return ``(roots, contents)`` dicts for the requested V8 version.

    ``roots`` maps ``str(root_index) -> name`` and ``contents`` maps
    ``name -> string_literal``. Returns ``({}, {})`` if the version is not
    present in the database (never silently mixes incompatible V8 versions).
    """
    cache_key = f"{db_path or ''}:{version or ''}"
    if cache_key in _ROOT_CACHE:
        return _ROOT_CACHE[cache_key]

    conn = _open_readonly(db_path)
    if conn is None:
        return {}, {}
    try:
        target_version = version
        if target_version:
            # Support exact match or prefix match (e.g. "13.6.233.17-node.63" -> "13.6.233.17")
            row = conn.execute(
                "SELECT DISTINCT v8_version FROM roots WHERE v8_version = ? LIMIT 1",
                (target_version,),
            ).fetchone()
            if not row:
                base = target_version.split("-", 1)[0]
                row = conn.execute(
                    "SELECT DISTINCT v8_version FROM roots WHERE v8_version = ? LIMIT 1",
                    (base,),
                ).fetchone()
            if not row:
                return {}, {}
            target_version = row[0]
        else:
            return {}, {}

        rows = conn.execute(
            "SELECT root_index, name, content FROM roots WHERE v8_version = ?",
            (target_version,),
        ).fetchall()
        roots: Dict[str, str] = {}
        contents: Dict[str, str] = {}
        for idx, name, content in rows:
            roots[str(idx)] = name
            if content is not None:
                contents[name] = content

        result = (roots, contents)
        _ROOT_CACHE[cache_key] = result
        return result
    finally:
        conn.close()


def load_ro_heap_strings(
    ro_snapshot_checksum: Optional[int],
    db_path: Optional[str] = None,
) -> Dict[Tuple[str, str], str]:
    """Return ``{(str(chunk), str(offset)): value}`` for a ``ro_snapshot_checksum``."""
    if ro_snapshot_checksum is None:
        return {}
    key = ro_snapshot_checksum & 0xFFFFFFFF
    if db_path is None and key in _RO_HEAP_CACHE:
        return _RO_HEAP_CACHE[key]

    conn = _open_readonly(db_path)
    if conn is None:
        return {}
    try:
        rows = conn.execute(
            """
            SELECT chunk, offset, value
            FROM ro_heap_strings
            WHERE ro_snapshot_checksum = ?
            """,
            (key,),
        ).fetchall()
        out = {(str(chunk), str(offset)): value for chunk, offset, value in rows}
        if db_path is None:
            _RO_HEAP_CACHE[key] = out
        return out
    finally:
        conn.close()


def clear_caches() -> None:
    _ROOT_CACHE.clear()
    _RO_HEAP_CACHE.clear()
