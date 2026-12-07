import json
import re
from typing import Dict, List, Optional

from Parser.shared_function_info import SharedFunctionInfo, CodeLine
from Parser.poolinfo import clean_pool_value

all_functions: Dict[str, SharedFunctionInfo] = {}
repeat_last_line = False


def set_repeat_line_flag(flag: bool):
    global repeat_last_line
    repeat_last_line = flag


import os


def get_next_line(source: str):
    if not source or "\n" in source or (not os.path.isfile(source) and ("[" in source or "@" in source or ":" in source)):
        for line in source.splitlines():
            line = line.strip()
            if not line:
                continue
            yield line
            while repeat_last_line:
                set_repeat_line_flag(False)
                yield line
        while True:
            yield None

    with open(source, encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            yield line
            while repeat_last_line:
                set_repeat_line_flag(False)
                yield line
    while True:
        yield None


def parse_array(lines, func_name: str) -> str:
    line = next(lines)
    if "Start " not in line:
        raise Exception(f"Error got line \"{line}\" not Start Array")
    const_list = parse_const_array(lines, func_name)
    array_literal = "[" + ", ".join(const_list) + "]"
    while True:
        line = next(lines)
        if line is None or "End " in line:
            break
    line = next(lines)
    if line != ">" and line is not None:
        set_repeat_line_flag(True)
    return array_literal


def parse_object(lines, func_name: str) -> str:
    line = next(lines)
    if "Start " not in line:
        raise Exception(f"Error got line \"{line}\" not Start Object")
    # V8 <= 10 prints ObjectBoilerplateDescription as a FixedArray-like
    # object with `- length:` and stores flags in slot 0.
    # V8 13 prints metadata separately (`- capacity:`, `- flags:`,
    # `- elements:`), so the element list contains only key/value pairs.
    is_modern = False
    size = 0
    while True:
        line = next(lines)
        if line is None:
            return "{}"
        if "- capacity:" in line or "capacity:" in line:
            m = re.search(r"capacity:\s*(\d+)", line)
            size = int(m.group(1)) if m else 0
            is_modern = True
            break
        if "- length:" in line or "length:" in line:
            m = re.search(r"length:\s*(\d+)", line)
            size = int(m.group(1)) if m else 0
            break

    if is_modern:
        while True:
            line = next(lines)
            if line is None:
                return "{}"
            if line == "- elements:":
                break

    if not size:
        const_list = []
    else:
        while True:
            line = next(lines)
            if line is None:
                return "{}"
            if line.startswith("0") or re.match(r"^\d+:", line):
                break
        set_repeat_line_flag(True)

        value = ""
        next_idx = 0
        const_list = []
        for idx in range(size):
            if next_idx != idx:
                const_list.append(value)
                continue
            next_idx, value = parse_const_line(lines, func_name)
            const_list.append(value)

    # Old layout: slot 0 is the flags Smi. New layout prints flags separately.
    if not is_modern:
        const_list = const_list[1:] if len(const_list) > 1 else []

    const_iter = iter(const_list)
    object_literal = "{" + ", ".join(
        [f"{key}: {value}" for key, value in zip(const_iter, const_iter)]
    ) + "}"

    while True:
        line = next(lines)
        if line is None or "End " in line:
            break
    return object_literal


_RE_BYTECODE_LINE = re.compile(r"^[^@]*@\s*(\d+)\s*:\s*([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s+([A-Za-z]\S*.*)$")
_RE_BYTECODE_FALLBACK = re.compile(r"@\s*(\d+)\s*:\s*(.+)$")
_RE_CONST_LINE = re.compile(r"^(\d+(?:\-\d+)?):\s*(0x[0-9a-fA-F]+\s*)?(.+)")
_RE_BIGINT = re.compile(r"^<BigInt\s+(-?)(?:\.\.\.)?(\d+)>$")
_RE_SFI_NAME = re.compile(r"<SharedFunctionInfo\s*([^>]*)>")
_RE_SAFE_IDENT = re.compile(r"[^a-zA-Z0-9_$]")


def parse_bytecode_line(line: str) -> CodeLine:
    match = _RE_BYTECODE_LINE.match(line)
    if match:
        offset, opcode, inst = match.groups()
        return CodeLine(opcode=opcode.strip(), line=int(offset), inst=inst.strip())
    # Try simpler fallback match
    match_fallback = _RE_BYTECODE_FALLBACK.search(line)
    if match_fallback:
        offset, rest = match_fallback.groups()
        parts = rest.strip().split(None, 1)
        opcode = parts[0] if parts else ""
        inst = parts[1] if len(parts) > 1 else opcode
        return CodeLine(opcode=opcode, line=int(offset), inst=inst)
    raise ValueError(f"Invalid bytecode line format: {line}")


def parse_bytecode(line: str, lines) -> List[CodeLine]:
    code_list = []
    while line and "@" in line:
        code_list.append(parse_bytecode_line(line))
        line = next(lines)
    set_repeat_line_flag(True)
    return code_list


def parse_const_line(lines, func_name: str):
    var_line = next(lines)
    match = _RE_CONST_LINE.match(var_line)
    if not match:
        raise ValueError(f"Invalid constant line format: {var_line}")

    idx_range, address, value = match.groups()
    var_idx = int(idx_range.split('-')[-1]) + 1
    value = value.strip()

    if not address:
        return var_idx, clean_pool_value(value)
    if value == "<null>":
        return var_idx, "null"
    if value.startswith("<BigInt"):
        bm = _RE_BIGINT.match(value)
        if bm:
            return var_idx, f"{bm.group(1)}{bm.group(2)}n"
    if value.startswith("<String"):
        return var_idx, clean_pool_value(value)
    if value.startswith("<SharedFunctionInfo"):
        sfi_match = _RE_SFI_NAME.search(value)
        sfi_name = sfi_match.group(1).strip() if sfi_match else ""
        safe_sfi_name = _RE_SAFE_IDENT.sub("_", sfi_name) if sfi_name else ""
        addr = address.strip() if address else ""
        func_ref = f"func_{safe_sfi_name}_{addr}" if addr else (f"func_{safe_sfi_name}" if safe_sfi_name else "func_unknown")
        next_line = next(lines)
        if next_line is not None:
            set_repeat_line_flag(True)
            if next_line.startswith("Start SharedFunctionInfo") or (next_line.startswith("0x") and "[SharedFunctionInfo]" in next_line):
                return var_idx, parse_shared_function_info(lines, sfi_name, func_name)
        return var_idx, func_ref
    if value.startswith("<ArrayBoilerplateDescription") or value.startswith("<FixedArray"):
        next_line = next(lines)
        if next_line is not None:
            set_repeat_line_flag(True)
            if "Start " in next_line:
                return var_idx, parse_array(lines, func_name)
        return var_idx, "[]"
    if value.startswith("<ObjectBoilerplateDescription"):
        next_line = next(lines)
        if next_line is not None:
            set_repeat_line_flag(True)
            if "Start " in next_line:
                return var_idx, parse_object(lines, func_name)
        return var_idx, "{}"
    if value.startswith("<Odd Oddball") or value.startswith("<Oddball:"):
        return var_idx, clean_pool_value(value)
    # V8 13 prints internal Oddball sentinels directly instead of as
    # `<Odd Oddball: ...>`. Object boilerplate descriptions use
    # `<uninitialized_value>` as a placeholder for properties whose values are
    # filled by subsequent bytecodes. Keep View8's historical representation
    # of these internal sentinel values as `null` for JSON compatibility.
    if value in {"<uninitialized_value>", "<the_hole_value>"}:
        return var_idx, "null"
    if "<root:" in value or "<ro-heap" in value:
        return var_idx, clean_pool_value(value)
    cleaned = value.strip('<>').split(" ", 1)[-1]
    return var_idx, clean_pool_value(cleaned)


def parse_const_array(lines, func_name: str) -> List[str]:
    while True:
        line = next(lines)
        if line is None:
            return []
        if "- length:" in line or "length:" in line:
            break
    m = re.search(r"length:\s*(\d+)", line)
    size = int(m.group(1)) if m else 0
    if not size:
        return []

    while True:
        line = next(lines)
        if line is None:
            return []
        if line.startswith("0") or re.match(r"^\d+:", line):
            break
    set_repeat_line_flag(True)

    value = ""
    next_idx = 0
    const_list = []

    for idx in range(size):
        if next_idx != idx:
            const_list.append(value)
            continue
        next_idx, value = parse_const_line(lines, func_name)
        const_list.append(value)

    return const_list


def parse_const_pool(line: str, lines, func_name: str) -> List[str]:
    if "size = 0" in line:
        return []
    return parse_const_array(lines, func_name)


def parse_exception_table_line(line: str):
    m = re.search(r"\(\s*(\d+)\s*,\s*(\d+)\s*\)\s*->\s*(\d+)", line)
    if m:
        from_, to_, key = m.group(1), m.group(2), m.group(3)
        return int(key), [int(from_), int(to_)]
    return 0, [0, 0]


def parse_handler_table(line: str, lines) -> Dict[int, List[int]]:
    if "size = 0" in line:
        return {}
    exception_table = {}
    next(lines)
    while True:
        line = next(lines)
        if not line or " -> " not in line:
            break
        key, value = parse_exception_table_line(line)
        exception_table[key] = value
    set_repeat_line_flag(True)
    return exception_table


def parse_parameter_count(line: str) -> int:
    m = re.search(r"(?:Parameter count|parameter_count:)\s*(\d+)", line, re.IGNORECASE)
    return int(m.group(1)) if m else 0


def parse_register_count(line: str) -> int:
    m = re.search(r"(?:Register count|register_count:)\s*(\d+)", line, re.IGNORECASE)
    return int(m.group(1)) if m else 0


def parse_address(line: str) -> str:
    match = re.match(r"^(?:0x)?([0-9a-fA-F]+): \[[^\]]+\](?: in .+)?$", line)
    if match:
        return f"0x{int(match.group(1), 16):x}"
    m = re.search(r"(0x[0-9a-fA-F]+)", line)
    if m:
        return m.group(1)
    parts = line.split(":", 1)
    return parts[0].strip()


def parse_shared_function_info(lines, name: str = "", declarer=None) -> str:
    sfi = SharedFunctionInfo()
    sfi.declarer = declarer
    sfi.name = 'func_unknown'
    real_name = name.strip() if name else ""
    address = ""

    while True:
        line = next(lines)
        if line is None or line == "End SharedFunctionInfo":
            break

        if (
            line.startswith("Start SharedFunctionInfo")
            or line.startswith("[generated bytecode for function:")
            or "[SharedFunctionInfo]" in line
        ) and (address or sfi.code):
            set_repeat_line_flag(True)
            break

        if "Parameter count" in line or "parameter_count:" in line:
            sfi.argument_count = parse_parameter_count(line)
        elif "Register count" in line or "register_count:" in line:
            sfi.register_count = parse_register_count(line)
        elif "Constant pool" in line or "constant_pool:" in line:
            sfi.const_pool = parse_const_pool(line, lines, sfi.name)
        elif "Handler Table" in line or "handler_table:" in line:
            sfi.exception_table = parse_handler_table(line, lines)
        elif "@    0 : " in line or re.match(r"^[^@]*@\s*0\s*:\s*", line):
            sfi.code = parse_bytecode(line, lines)
        elif "- kind:" in line:
            km = re.search(r"- kind:\s*(\S+)", line)
            if km:
                sfi.kind = km.group(1).strip()
        elif "- name:" in line:
            nm = re.search(r"- name:\s*(?:0x[0-9a-fA-F]+\s+)?<String\[\d+\]:\s*[uc]?#([^>]*)>", line)
            if nm and nm.group(1).strip():
                real_name = nm.group(1).strip()
        elif "- inferred name:" in line and not real_name:
            nm = re.search(r"- inferred name:\s*(?:0x[0-9a-fA-F]+\s+)?<String\[\d+\]:\s*[uc]?#([^>]*)>", line)
            if nm and nm.group(1).strip():
                real_name = nm.group(1).strip()
        elif line.startswith("[generated bytecode for function:"):
            address = parse_address(line)
            gm = re.search(r"\[generated bytecode for function:\s*([^(]+?)\s*\(", line)
            if gm and gm.group(1).strip():
                real_name = gm.group(1).strip()
            else:
                sfi_m = re.search(r"<SharedFunctionInfo\s*([^>]*)>", line)
                if sfi_m and sfi_m.group(1).strip() and not real_name:
                    real_name = sfi_m.group(1).strip()
        elif "[SharedFunctionInfo]" in line or "[BytecodeArray]" in line:
            address = parse_address(line)
            # Check for embedded SFI name in bracket line
            sfi_m = re.search(r"<SharedFunctionInfo\s*([^>]*)>", line)
            if sfi_m and sfi_m.group(1).strip() and not real_name:
                real_name = sfi_m.group(1).strip()

    func_id = re.sub(r"[^a-zA-Z0-9_$]", "_", real_name) if real_name else "unknown"
    if address:
        sfi.name = f'func_{func_id}_{address}'
    else:
        sfi.name = f'func_{func_id}'

    sfi.real_name = real_name
    all_functions[sfi.name] = sfi

    if not sfi.is_fully_parsed():
        # Fill defaults if missing
        if sfi.argument_count is None:
            sfi.argument_count = 0
        if sfi.register_count is None:
            sfi.register_count = 0
        if sfi.const_pool is None:
            sfi.const_pool = []
        if sfi.exception_table is None:
            sfi.exception_table = {}
        if sfi.code is None:
            sfi.code = []

    return sfi.name


_RE_ADDR_SUFFIX = re.compile(r"_(0x[0-9a-fA-F]+)$")
_PAR_PARSE_CHUNKS: List[tuple] = []


def _parse_chunk_worker(chunk_idx: int) -> Dict[str, SharedFunctionInfo]:
    chunk_text, is_first = _PAR_PARSE_CHUNKS[chunk_idx]
    return _parse_single(chunk_text, first_sfi=is_first, reconcile=False)


def _reconcile_function_refs(funcs: Dict[str, SharedFunctionInfo]) -> None:
    # Reconcile constant-pool function references (`func__0xADDR` or `func_X_0xADDR`)
    # against parsed SFI names by heap address so anonymous arrow functions match.
    addr_to_name = {}
    for fname in funcs:
        m_addr = _RE_ADDR_SUFFIX.search(fname)
        if m_addr:
            addr_to_name[m_addr.group(1).lower()] = fname
    if not addr_to_name:
        return
    for sfi in funcs.values():
        if not sfi.const_pool:
            continue
        for i, entry in enumerate(sfi.const_pool):
            if isinstance(entry, str) and entry.startswith("func_") and entry not in funcs:
                m_addr = _RE_ADDR_SUFFIX.search(entry)
                if m_addr:
                    resolved = addr_to_name.get(m_addr.group(1).lower())
                    if resolved:
                        sfi.const_pool[i] = resolved


def _parse_single(source: str, first_sfi: bool = True, reconcile: bool = True) -> Dict[str, SharedFunctionInfo]:
    global all_functions
    all_functions = {}
    set_repeat_line_flag(False)
    lines = get_next_line(source)
    while True:
        line = next(lines)
        if line is None:
            break
        if line.startswith("Start SharedFunctionInfo"):
            set_repeat_line_flag(True)
            parse_shared_function_info(lines, "start" if first_sfi else "unknown")
            first_sfi = False
            continue
        if (
            line.startswith("[generated bytecode for function:")
            or "[SharedFunctionInfo]" in line
            or "[BytecodeArray]" in line
        ):
            set_repeat_line_flag(True)
            parse_shared_function_info(lines, "start")

    if reconcile:
        _reconcile_function_refs(all_functions)

    return all_functions


def parse_file(file: str = "test.txt", jobs: Optional[int] = None) -> Dict[str, SharedFunctionInfo]:
    global all_functions, _PAR_PARSE_CHUNKS
    import sys

    if jobs is None or jobs == 0:
        jobs = min(os.cpu_count() or 1, 12)

    # Parallelize large flat multi-SFI `Start SharedFunctionInfo` dumps via fork
    # on POSIX platforms so 100+ MB dumps parse across all CPU cores.
    if (
        jobs > 1
        and sys.platform != "win32"
        and isinstance(file, str)
        and "\n" not in file
        and os.path.isfile(file)
        and os.path.getsize(file) >= 2 * 1024 * 1024
    ):
        with open(file, encoding="utf-8", errors="ignore") as f:
            raw_text = f.read()
        marker = "\nStart SharedFunctionInfo\n"
        # Find top-level block starts (skip nested ones inside constant pools by
        # checking preceding `End SharedFunctionInfo` or start of file).
        parts = raw_text.split(marker)
        if len(parts) >= 200:
            blocks = [parts[0]] + ["Start SharedFunctionInfo\n" + p for p in parts[1:]]
            # Group blocks into `jobs` balanced byte-size chunks
            total_bytes = sum(len(b) for b in blocks)
            target = max(1, total_bytes // jobs)
            chunks = []
            cur = []
            cur_bytes = 0
            is_first_chunk = True
            for b in blocks:
                cur.append(b)
                cur_bytes += len(b)
                if cur_bytes >= target and len(chunks) < jobs - 1:
                    chunks.append(("\n".join(cur), is_first_chunk))
                    is_first_chunk = False
                    cur = []
                    cur_bytes = 0
            if cur:
                chunks.append(("\n".join(cur), is_first_chunk))

            if len(chunks) > 1:
                import multiprocessing
                _PAR_PARSE_CHUNKS = chunks
                try:
                    ctx = multiprocessing.get_context("fork")
                    with ctx.Pool(processes=len(chunks)) as pool:
                        results = pool.map(_parse_chunk_worker, range(len(chunks)))
                finally:
                    _PAR_PARSE_CHUNKS = []
                merged: Dict[str, SharedFunctionInfo] = {}
                for part in results:
                    merged.update(part)
                _reconcile_function_refs(merged)
                all_functions = merged
                return all_functions

        return _parse_single(raw_text, first_sfi=True, reconcile=True)

    return _parse_single(file, first_sfi=True, reconcile=True)


def parse_text(text: str) -> Dict[str, SharedFunctionInfo]:
    return _parse_single(text, first_sfi=True, reconcile=True)


if __name__ == '__main__':
    parse_file()
