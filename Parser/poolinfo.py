"""Constant pool resolution and SQLite-backed root/RO-heap lookup for View8."""

import json
import os
import re
import struct
from typing import Dict, Optional, Tuple, Union

from Parser.header import decode_header, find_version_info
from Parser.tables_db import (
    extract_and_cache_from_d8,
    load_ro_heap_strings,
    load_root_tables,
    lookup_version_by_ro_checksum,
)

_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_$][a-zA-Z0-9_$]*$")

_SEQ_ONE_BYTE_STRING_MAPS = frozenset({
    "seq_one_byte_string_map",
    "internalized_one_byte_string_map",
})
_SEQ_TWO_BYTE_STRING_MAPS = frozenset({
    "seq_two_byte_string_map",
    "internalized_two_byte_string_map",
})


def load_tables(version: Optional[str] = None) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Return ``(roots, string_contents)`` for a V8 version from ``v8_tables.db``."""
    return load_root_tables(version)


def _string_kind(map_name: str) -> Optional[str]:
    """Return 'one_byte' or 'two_byte' only for inline sequential string maps."""
    if map_name in _SEQ_ONE_BYTE_STRING_MAPS:
        return "one_byte"
    if map_name in _SEQ_TWO_BYTE_STRING_MAPS:
        return "two_byte"
    return None


def decode_string(rb, obj: dict, map_name: str) -> Tuple[int, str]:
    kind = _string_kind(map_name)
    if kind is None:
        raise ValueError(f"not a sequential string map: {map_name}")
    runs = rb.raw_runs(obj)
    if not runs:
        raise ValueError("string object has no raw run")
    run = runs[0]
    rs, re_ = run["raw_start"], run["raw_end"]
    if re_ - rs < 8:
        raise ValueError("string raw run too short for header")
    length = struct.unpack_from("<I", rb.payload, rs + 4)[0]
    width = 1 if kind == "one_byte" else 2
    char_start = rs + 8
    char_end = char_start + length * width
    if char_end > re_:
        raise ValueError(f"string length {length} exceeds raw run")
    raw = bytes(rb.payload[char_start:char_end])
    if kind == "one_byte":
        text = raw.decode("latin1")
    else:
        text = raw.decode("utf-16-le", errors="replace")
    return length, text


def _fmt_string(length: int, text: str) -> str:
    return f"<String[{length}]: #{text}>"


def _content_slots(rb, pool: dict) -> list:
    children = rb.direct_children(pool)
    ops = []
    for ev in sorted(rb.events, key=lambda e: e["pos"]):
        if not (pool["content_start"] <= ev["pos"]
                and ev["end"] <= pool["content_end"]):
            continue
        if any(c["start"] < ev["pos"] and ev["end"] <= c["end"]
               for c in children):
            continue
        ops.append(ev)
    return ops


def _extract_slots(rb, obj: dict) -> list:
    """Extract ordered slot descriptors for an object's content range."""
    tag_size = getattr(rb, "tag_size", 8)
    hot_ids = None
    slots: list = []
    for ev in _content_slots(rb, obj):
        op = ev["op"]
        if op in ("FixedRawData", "VariableRawData") and "raw_start" in ev:
            slots.extend([("raw", ev["raw_start"] + i * tag_size)
                          for i in range(ev["slots"])])
        elif op in ("FixedRepeatRoot", "VariableRepeatRoot"):
            m = re.search(r"root=(\d+)", ev["detail"])
            root = int(m.group(1)) if m else -1
            slots.extend([("repeat", root)] * ev["slots"])
        elif op == "Backref":
            slots.append(("backref", int(ev["detail"][1:-1])))
        elif op in ("RootArray", "RootArrayConstants"):
            slots.append(("root", int(ev["detail"][1:-1])))
        elif op == "ReadOnlyHeapRef":
            slots.append(("roref", ev["detail"][1:-1]))
        elif op == "HotObject":
            if hot_ids is None:
                hot_ids = rb.hot_identities()
            ident = hot_ids[ev["pos"]]
            slots.append(("backref", ident[1]) if ident[0] == "backref"
                         else ("root", ident[1]))
        elif op.startswith("NewObject"):
            slots.append(("object", ev["pos"]))
        elif op in ("WeakPrefix", "ProtectedPointerPrefix",
                    "IndirectPointerPrefix", "ResolvePendingForwardRef",
                    "Synchronize", "Nop"):
            pass
        elif op in ("RegisterPendingForwardRef", "ClearedWeakReference",
                    "InitializeSelfIndirectPointer", "SandboxedApiReference",
                    "SandboxedExternalReference", "SandboxedRawExternalReference",
                    "AllocateJSDispatchEntry", "JSDispatchEntry"):
            slots.append(("special",))
        else:
            raise ValueError(f"unexpected pool content op {op}")
    return slots


def describe_pool(rb, pool: dict, version: Optional[str], ro_snapshot_checksum: Optional[int] = None) -> list:
    roots, contents = load_root_tables(version, ro_snapshot_checksum=ro_snapshot_checksum)
    slots = _extract_slots(rb, pool)

    if len(slots) != pool["size"] - 1:
        raise ValueError(f"pool slot miscount ({len(slots)} != {pool['size'] - 1})")
    payload = bytes(rb.payload)
    return [(j, _describe_slot(rb, pool, s, payload, roots, contents))
            for j, s in enumerate(slots[1:])]


def _describe_slot(rb, pool, slot, payload, roots, contents, _depth: int = 0):
    if _depth > 4:
        return None
    kind = slot[0]
    if kind in ("root", "repeat"):
        name = roots.get(str(slot[1]), f"root#{slot[1]}")
        if name in contents:
            return f"<root: {name} = {json.dumps(contents[name])}>"
        return f"<root: {name}>"
    if kind == "roref":
        return f"<ro-heap [{slot[1]}]>"
    if kind == "raw":
        tag_size = getattr(rb, "tag_size", 8)
        if tag_size == 4:
            word = struct.unpack_from("<i", payload, slot[1])[0]
            if word & 1 == 0:
                return f"<smi {word >> 1}>"
        else:
            word = struct.unpack_from("<Q", payload, slot[1])[0]
            if word & 1 == 0:
                # 64-bit V8 without pointer compression stores signed 32-bit Smis
                # in the upper 32 bits (kSmiTagSize=1, kSmiShiftSize=31).
                smi_val = struct.unpack_from("<i", payload, slot[1] + 4)[0]
                return f"<smi {smi_val}>"
        return None
    if kind in ("backref", "object"):
        if kind == "backref":
            targets = [o for o in rb.objects if o["backref"] == slot[1]]
            if not targets:
                return None
            target = targets[0]
        else:
            target = next((o for o in rb.objects if o["start"] == slot[1]), None)
            if target is None:
                return None
        return _describe_object(rb, target, roots, contents, _depth=_depth + 1)
    return None


def decode_scope_info(rb, obj: dict, roots, contents) -> Optional[list]:
    """Decode context-local variable names from a V8 ScopeInfo snapshot object.

    In V8 ScopeInfo:
      slot[0]: flags (Smi)
      slot[1]: parameter_count (Smi)
      slot[2]: context_local_count (Smi)
      slot[3..]: optional start/end position Smis, followed by context_local_count
                 variable name strings (which live at Context slots 2, 3, ...).
    """
    try:
        slots = _extract_slots(rb, obj)
    except Exception:
        return None
    if len(slots) < 3:
        return None
    payload = bytes(rb.payload)

    def _as_smi(idx: int) -> Optional[int]:
        if idx >= len(slots):
            return None
        d = _describe_slot(rb, obj, slots[idx], payload, roots, contents)
        if d and d.startswith("<smi "):
            m = re.match(r"^<smi\s+(-?\d+)>$", d)
            if m:
                return int(m.group(1))
        return None

    local_count = _as_smi(2)
    if local_count is None or local_count <= 0 or local_count > 1024:
        return None

    # Skip optional position_info Smis (slots 3 and 4) before the variable names
    pos = 3
    while pos < len(slots) and slots[pos][0] == "raw":
        pos += 1

    names = []
    for i in range(local_count):
        if pos + i >= len(slots):
            break
        d = _describe_slot(rb, obj, slots[pos + i], payload, roots, contents)
        if d is None:
            names.append(None)
            continue
        cleaned = clean_pool_value(d)
        if cleaned.startswith('"') and cleaned.endswith('"'):
            try:
                var_name = json.loads(cleaned)
            except ValueError:
                var_name = cleaned[1:-1]
            names.append(var_name if is_valid_js_identifier(var_name) else None)
        else:
            names.append(None)
    return names if any(names) else None


def extract_scope_info_names(rb, pool: dict, version: Optional[str], ro_snapshot_checksum: Optional[int] = None) -> Dict[int, list]:
    """Return ``{const_pool_index: [var_name_for_slot_2, ...]}`` for ScopeInfo entries in pool."""
    roots, contents = load_root_tables(version, ro_snapshot_checksum=ro_snapshot_checksum)
    try:
        slots = _extract_slots(rb, pool)
    except Exception:
        return {}
    result: Dict[int, list] = {}
    for j, s in enumerate(slots[1:]):
        if s[0] not in ("backref", "object"):
            continue
        if s[0] == "backref":
            target = next((o for o in rb.objects if o["backref"] == s[1]), None)
        else:
            target = next((o for o in rb.objects if o["start"] == s[1]), None)
        if target is None:
            continue
        try:
            _, rid = rb.map_root(target)
        except Exception:
            continue
        if roots.get(str(rid)) == "scope_info_map":
            names = decode_scope_info(rb, target, roots, contents)
            if names:
                result[j] = names
    return result


def _decode_bigint(rb, obj: dict) -> Optional[str]:
    runs = rb.raw_runs(obj)
    if not runs:
        return None
    rs, re_ = runs[0]["raw_start"], runs[0]["raw_end"]
    if re_ - rs < 4:
        return None
    bitfield = struct.unpack_from("<I", rb.payload, rs)[0]
    sign = bitfield & 1
    length = (bitfield >> 1) & 0x3FFFFFFF
    if length == 0:
        return "<BigInt 0>"
    tag_size = getattr(rb, "tag_size", 8)
    digits_off = rs + (4 if tag_size == 4 else 8)
    if digits_off + length * 8 > re_:
        return None
    val = 0
    for i in range(length):
        digit = struct.unpack_from("<Q", rb.payload, digits_off + i * 8)[0]
        val |= digit << (64 * i)
    if sign:
        val = -val
    return f"<BigInt {val}>"


def _describe_object(rb, obj: dict, roots, contents, _depth: int = 0):
    try:
        _, rid = rb.map_root(obj)
    except Exception:
        return None
    name = roots.get(str(rid), f"root#{rid}")
    if _string_kind(name) is not None:
        try:
            length, text = decode_string(rb, obj, name)
        except ValueError:
            return None
        return _fmt_string(length, text)
    if name == "heap_number_map":
        runs = rb.raw_runs(obj)
        if runs and runs[0]["raw_end"] - runs[0]["raw_start"] >= 8:
            val = struct.unpack_from("<d", rb.payload, runs[0]["raw_start"])[0]
            return f"<HeapNumber {val!r}>"
    if name == "bigint_map":
        res = _decode_bigint(rb, obj)
        if res is not None:
            return res
    if name == "array_boilerplate_description_map" and _depth <= 6:
        try:
            children = rb.direct_children(obj)
            if not children:
                return "[]"
            elem_slots = _extract_slots(rb, children[0])
            payload = bytes(rb.payload)
            items = []
            for s in elem_slots[1:]:
                d = _describe_slot(rb, children[0], s, payload, roots, contents, _depth + 1)
                items.append(clean_pool_value(d) if d is not None else "undefined")
            return "[" + ", ".join(items) + "]"
        except Exception:
            pass
    if name == "object_boilerplate_description_map" and _depth <= 6:
        try:
            slots = _extract_slots(rb, obj)
            payload = bytes(rb.payload)
            # Skip leading raw metadata slots (flags/capacity/length)
            start_idx = 0
            while start_idx < len(slots) and slots[start_idx][0] == "raw":
                start_idx += 1
            kv_slots = slots[start_idx:]
            pairs = []
            for i in range(0, len(kv_slots) - 1, 2):
                kd = _describe_slot(rb, obj, kv_slots[i], payload, roots, contents, _depth + 1)
                vd = _describe_slot(rb, obj, kv_slots[i + 1], payload, roots, contents, _depth + 1)
                if kd is not None:
                    k_clean = clean_pool_value(kd)
                    v_clean = clean_pool_value(vd) if vd is not None else "null"
                    pairs.append(f"{k_clean}: {v_clean}")
            return "{" + ", ".join(pairs) + "}"
        except Exception:
            pass
    if name == "regexp_boilerplate_description_map" and _depth <= 3:
        try:
            from Translate.translate_table import parse_regex_flags
            slots = _extract_slots(rb, obj)
            payload = bytes(rb.payload)
            pattern = None
            flags_str = ""
            for s in slots:
                d = _describe_slot(rb, obj, s, payload, roots, contents, _depth + 1)
                if d and d.startswith("<String["):
                    m = re.match(r"^<String\[\d+\]:\s*#(.*)>$", d, re.DOTALL)
                    if m:
                        pattern = m.group(1)
                elif d and d.startswith("<smi "):
                    m = re.match(r"^<smi\s+(-?\d+)>$", d)
                    if m:
                        flags_str = parse_regex_flags(int(m.group(1)))
            if pattern is not None:
                return f"/{pattern}/{flags_str}"
        except Exception:
            pass
    return f"[{name}]"


def is_valid_js_identifier(name: str) -> bool:
    return bool(_IDENTIFIER_RE.match(name))


_V8_ESCAPE_RE = re.compile(r'\\([\\nrt"\'0bfv]|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4})')
_V8_SIMPLE_ESCAPES = {
    "\\": "\\",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "'": "'",
    "0": "\0",
    "b": "\b",
    "f": "\f",
    "v": "\v",
}


def _unescape_v8_short_print(text: str) -> str:
    """Unescape C-style escapes emitted by V8's String::ShortPrint in `<String[N]: #...>`."""
    def _repl(match):
        esc = match.group(1)
        if esc in _V8_SIMPLE_ESCAPES:
            return _V8_SIMPLE_ESCAPES[esc]
        if esc.startswith(("x", "u")):
            return chr(int(esc[1:], 16))
        return match.group(0)
    return _V8_ESCAPE_RE.sub(_repl, text)


def clean_pool_value(raw_str: str) -> str:
    """Convert raw pool description strings into clean JS literals."""
    if not isinstance(raw_str, str):
        return str(raw_str)
    raw_str = raw_str.strip()
    if not raw_str:
        return raw_str

    # Smi: <smi -42> -> "-42"
    m = re.match(r"^<smi\s+(-?\d+)>$", raw_str)
    if m:
        return m.group(1)

    # BigInt: <BigInt 123> or truncated <BigInt ...123> -> "123n"
    m = re.match(r"^<BigInt\s+(-?)(?:\.\.\.)?(\d+)>$", raw_str)
    if m:
        return f"{m.group(1)}{m.group(2)}n"

    # Regular strings: <String[N]: #...> (or two-byte u#...) and
    # non-internalized <String[N]: "..."> (or u"...").
    # (greedy + DOTALL so embedded '>' is preserved)
    m = re.match(r'^<String\[(\d+)\]:\s*[uc]?#(.*)>$', raw_str, re.DOTALL)
    if m:
        declared_len = int(m.group(1))
        inner = m.group(2)
        if len(inner) > declared_len and not inner.endswith("...<truncated>"):
            inner = _unescape_v8_short_print(inner)
        return json.dumps(inner)
    m = re.match(r'^<String\[\d+\]:\s*[uc]?"(.*)"\s*>$', raw_str, re.DOTALL)
    if m:
        inner = m.group(1)
        try:
            return json.dumps(json.loads(f'"{inner}"'))
        except ValueError:
            return json.dumps(inner)
    # Truncated V8 ShortPrint strings missing a closing `>` (e.g. large strings
    # containing control characters or cut off mid-output).
    m = re.match(r'^<String\[\d+\]:\s*[uc]?[#"]?(.*)', raw_str, re.DOTALL)
    if m:
        inner = m.group(1)
        if inner.endswith(">"):
            inner = inner[:-1]
        return json.dumps(inner)

    # Oddball / root / ro-heap values
    if raw_str.startswith("<root: ") or raw_str.startswith("<ro-heap "):
        m = re.search(r'=\s*("(?:\\.|[^"\\])*")>$', raw_str)
        if m:
            try:
                return json.dumps(json.loads(m.group(1)))
            except ValueError:
                return m.group(1)

    # Named oddballs (check specific values BEFORE generic <Odd Oddball fallback)
    if "undefined_value" in raw_str or "<Oddball: undefined>" in raw_str or "<Odd Oddball: undefined>" in raw_str:
        return "undefined"
    if "true_value" in raw_str or "<Oddball: true>" in raw_str or "<Odd Oddball: true>" in raw_str:
        return "true"
    if "false_value" in raw_str or "<Oddball: false>" in raw_str or "<Odd Oddball: false>" in raw_str:
        return "false"
    if "null_value" in raw_str or "<Oddball: null>" in raw_str or "<Odd Oddball: null>" in raw_str:
        return "null"
    if "the_hole_value" in raw_str or "uninitialized_value" in raw_str or raw_str.startswith("<Odd Oddball"):
        return "null"
    if raw_str == "<root: array_boilerplate_description_map>":
        return "[]"
    if raw_str == "<root: object_boilerplate_description_map>":
        return "{}"

    # Unresolved <root: foo_string> -> clean string if recognizable
    m = re.match(r"^<root:\s*([a-zA-Z0-9_]+)_string>$", raw_str)
    if m:
        return json.dumps(m.group(1))

    # Strip <HeapNumber 1.5> -> 1.5
    m = re.match(r"^<HeapNumber\s+([^>]+)>$", raw_str)
    if m:
        return m.group(1)

    return raw_str


def _resolve_jsc_version(
    jsc_bytes: bytes,
    explicit_version: Optional[str],
) -> Tuple[Optional[str], Optional[int], Optional[int]]:
    """Determine (v8_version, ro_snapshot_checksum, version_hash) from a .jsc header."""
    ro_chk = None
    ver_hash = None
    detected_version = explicit_version
    try:
        hdr = decode_header(jsc_bytes)
        ro_chk = hdr.get("ro_snapshot_checksum")
        ver_hash = hdr.get("version_hash")
        if not detected_version:
            if ro_chk is not None:
                db_hit = lookup_version_by_ro_checksum(ro_chk)
                if db_hit:
                    detected_version = db_hit["v8"]
            if not detected_version:
                info = find_version_info(hdr, online=False)
                if info.get("confidence") == "exact":
                    detected_version = info["v8"]
    except ValueError:
        pass
    return detected_version, ro_chk, ver_hash


def enrich_functions_from_jsc(
    all_functions: dict,
    jsc_source: Optional[Union[str, bytes]] = None,
    version: Optional[str] = None,
    pool_overrides: Optional[Dict[str, list]] = None,
    d8_path: Optional[str] = None,
) -> None:
    """Enrich `<unknown>` constant pool entries in all_functions from pool_overrides or .jsc."""
    if pool_overrides:
        for fn_name, sfi in all_functions.items():
            matched_pool = None
            if fn_name in pool_overrides:
                matched_pool = pool_overrides[fn_name]
            else:
                addr_matches = re.findall(r"0x[0-9a-fA-F]+", fn_name)
                if addr_matches:
                    addr = addr_matches[-1].lower()
                    addr_no_prefix = addr[2:]
                    for key in (addr, addr_no_prefix, addr.upper(), addr_no_prefix.upper()):
                        if key in pool_overrides:
                            matched_pool = pool_overrides[key]
                            break

            if matched_pool is not None:
                existing_pool = list(sfi.const_pool) if sfi.const_pool else []
                new_pool = list(existing_pool)
                for item in matched_pool:
                    if isinstance(item, (tuple, list)) and len(item) == 2:
                        idx, val = item
                        if not isinstance(idx, int) or idx < 0:
                            continue
                        while len(new_pool) <= idx:
                            new_pool.append("<unknown>")
                        # Preserve existing SFI function identifiers so closure
                        # context propagation continues to work.
                        if (
                            idx < len(existing_pool)
                            and isinstance(existing_pool[idx], str)
                            and existing_pool[idx].startswith("func_")
                        ):
                            continue
                        new_pool[idx] = clean_pool_value(str(val))
                    elif isinstance(item, str):
                        new_pool.append(clean_pool_value(item))
                sfi.const_pool = new_pool

    if not jsc_source:
        return

    if isinstance(jsc_source, bytes):
        jsc_bytes = jsc_source
    elif isinstance(jsc_source, str) and os.path.isfile(jsc_source):
        with open(jsc_source, "rb") as f:
            jsc_bytes = f.read()
    else:
        return

    resolved_version, ro_chk, ver_hash = _resolve_jsc_version(jsc_bytes, version)
    # On a table cache miss, best-effort extract roots + RO heap strings from the
    # passed-in d8 binary (never touching the untrusted .jsc) and cache under ~/.cache/view8/tables/.
    if ro_chk is not None and lookup_version_by_ro_checksum(ro_chk) is None and d8_path:
        extract_and_cache_from_d8(
            d8_path,
            ro_chk,
            v8_version=resolved_version,
            version_hash=ver_hash,
        )
    ro_strings = load_ro_heap_strings(ro_chk)

    try:
        from Parser.snapshot import SnapshotIndex
        rb = SnapshotIndex(jsc_bytes)
    except Exception:
        return

    for fn_name, sfi in all_functions.items():
        if not sfi.code or not sfi.const_pool:
            continue
        has_enrichable = any(
            isinstance(val, str) and val.strip() in {"<unknown>", "[]", "{}"}
            for val in sfi.const_pool
        )
        has_ctx_create = any(
            line.v8_instruction and "Create" in line.v8_instruction and "Context" in line.v8_instruction
            for line in sfi.code
        )
        if not has_enrichable and not has_ctx_create:
            continue

        raw_bytes_list = []
        for line in sfi.code:
            if line.v8_opcode:
                for tok in line.v8_opcode.split():
                    try:
                        raw_bytes_list.append(int(tok, 16))
                    except ValueError:
                        pass
        if not raw_bytes_list:
            continue
        raw_bytes = bytes(raw_bytes_list)

        try:
            _, bc_obj = rb.bc_object_for_stream(raw_bytes)
            if not bc_obj:
                continue
            pool_obj = rb.pool_of_bc(bc_obj)
            if not pool_obj:
                continue
            scope_names = extract_scope_info_names(rb, pool_obj, resolved_version, ro_snapshot_checksum=ro_chk)
            if scope_names:
                sfi.scope_info_names = scope_names
            if not has_enrichable:
                continue
            entries = describe_pool(rb, pool_obj, resolved_version, ro_snapshot_checksum=ro_chk)
            for idx, desc in entries:
                if idx >= len(sfi.const_pool) or not isinstance(sfi.const_pool[idx], str):
                    continue
                cur_val = sfi.const_pool[idx].strip()
                if cur_val not in {"<unknown>", "[]", "{}"}:
                    continue
                if desc is None:
                    continue
                if "<ro-heap [" in desc:
                    def _sub_ro(m_ro):
                        key = (m_ro.group(1), m_ro.group(2))
                        if key in ro_strings:
                            if desc.startswith("<ro-heap [") and m_ro.start() == 0 and m_ro.end() == len(desc):
                                return f"<ro-heap [{key[0]},{key[1]}] = {json.dumps(ro_strings[key])}>"
                            return json.dumps(ro_strings[key])
                        return m_ro.group(0)
                    desc = re.sub(r"<ro-heap \[(\d+),\s*(\d+)\]>", _sub_ro, desc)
                cleaned = clean_pool_value(desc)
                # Only overwrite placeholder `[]`/`{}` when snapshot decoded a valid JS literal
                if cur_val == "<unknown>" or (
                    cur_val in {"[]", "{}"}
                    and cleaned not in {"<unknown>", "[]", "{}"}
                    and "<ro-heap" not in cleaned
                    and "<unknown>" not in cleaned
                    and cleaned.startswith(cur_val[0])
                ):
                    sfi.const_pool[idx] = cleaned
        except Exception:
            continue
