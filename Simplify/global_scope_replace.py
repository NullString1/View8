import re
from collections import defaultdict
from typing import Optional

def find_assignment_op(line: str) -> Optional[int]:
    """
    Return the index of the first assignment '=' in `line` that is not part of
    ==, ===, !=, <=, >=, =>. Ignores '=' inside single or double quoted strings.
    Note: backtick/template strings are not tracked (they don't appear in
    decompiled bytecode output).
    """
    in_sq = False   # inside single-quoted string
    in_dq = False   # inside double-quoted string
    esc = False

    for i, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == '\\' and (in_sq or in_dq):
            esc = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            continue
        if in_sq or in_dq:
            continue
        if ch == '=':
            prev = line[i - 1] if i > 0 else ''
            nxt  = line[i + 1] if i + 1 < len(line) else ''
            if nxt in ('=', '>'):        # == / === / =>
                continue
            if prev in ('!', '<', '>', '='):  # != / <= / >= / == / ===
                continue
            return i
    return None

###

def _print_assignments(scope_assignments):
    for key in scope_assignments.keys():
        if scope_assignments[key] is None:
            continue
        (x,y) = key
        print(f"Scope[{x}][{y}] = {scope_assignments[key]}")

_SCOPE_ASSIGN_RE = re.compile(r'Scope\[(\d+)\]\[(\d+)\] = (.+)$')
_SCOPE_ANY_WRITE_RE = re.compile(r'Scope\[(\d+)\]\[(\d+)\]\s*(?:(?:>>>|>>|<<|[+\-*/%&|^])?=(?!=)|\+\+|--)|(?:\+\+|--)\s*Scope\[(\d+)\]\[(\d+)\]')
_SCOPE_VALUE_RE = re.compile(r'([\w#$]+|\"[\w#$]+\")$')
_SCOPE_EXCLUSION_RE = re.compile(r'(ACCU|r\d+|a\d+|this|arguments)$')
_SCOPE_REF_RE = re.compile(r'Scope\[(\d+)\]\[(\d+)\](?![\[])')


def _replace_global_scope2_func(scope_lines, verbosity) -> int:
    """
    Collect 2 dimensional Scope definitions, i.e. `Scope[x][y] = value`
    Replace their occurrences in the code with the literal value.
    Only the Scope values that are assigned once are used for the replacements.
    """

    def _replace_value(match):
        key = (match.group(1), match.group(2))
        val = replaceable.get(key)
        if val is not None:
            return val
        return match.group(0)

    scope_assignments = {}
    scope_counts = defaultdict(int)

    # First pass: Find all unique Scope assignments
    for line_obj in scope_lines:
        raw = line_obj.decompiled
        if "Scope[" not in raw:
            continue
        has_write_op = ("=" in raw or "++" in raw or "--" in raw)
        if not has_write_op:
            continue
        line = raw.strip()
        match = _SCOPE_ASSIGN_RE.match(line)
        if match:
            key = (match.group(1), match.group(2))
            value = match.group(3)
            if value in ("null", "undefined"):
                line_obj.visible = False
                continue

            if key in scope_assignments or not _SCOPE_VALUE_RE.match(value) or _SCOPE_EXCLUSION_RE.match(value):
                # If the same Scope is assigned more than once, or the value is not eligible, mark it as invalid
                scope_assignments[key] = None
            else:
                scope_assignments[key] = value
            scope_counts[key] += 1
        else:
            # Also detect writes embedded in comma expressions or compound/inc-dec ops
            # (e.g. `&& (r3 = Number(Scope[X][Y]), Scope[X][Y] = r3 + 1)` or `Scope[X][Y]++`)
            for wm in _SCOPE_ANY_WRITE_RE.finditer(line):
                k = (wm.group(1), wm.group(2)) if wm.group(1) is not None else (wm.group(3), wm.group(4))
                scope_assignments[k] = None
                scope_counts[k] += 1
    if verbosity > 1:
        _print_assignments(scope_assignments)

    replaceable = {
        k: v for k, v in scope_assignments.items()
        if v is not None and scope_counts[k] == 1
    }
    if not replaceable:
        return 0

    replaced_count = 0
    # Second pass: Replace Scope[num][num] with value if it's set only once
    for line_obj in scope_lines:
        line = line_obj.decompiled
        if "Scope[" not in line:
            continue

        # Split into left-hand and right-hand side of assignment
        if "=" in line:
            idx = find_assignment_op(line)
        else:
            idx = None

        if idx is not None:
            rhs = line[idx + 1:]
            if "Scope[" not in rhs:
                continue
            lhs = line[:idx]
            # Only replace Scope[x][y] if it appears **not** in LHS
            new_rhs = _SCOPE_REF_RE.sub(_replace_value, rhs)
            if new_rhs == rhs:
                continue
            new_line = lhs + '=' + new_rhs
        else:
            # No assignment; apply replacements freely
            new_line = _SCOPE_REF_RE.sub(_replace_value, line)
            if new_line == line:
                continue

        replaced_count += 1
        if verbosity > 0:
            print(f"[G] Replaced:\n\t{line}\n\t{new_line}")
        line_obj.decompiled = new_line
    return replaced_count

def replace_global_scope(all_functions, verbosity) -> int:
    # Pre-collect only visible lines referencing `Scope[` so fixpoint passes skip 95%+ of lines.
    scope_lines = [
        line_obj
        for func in all_functions.values()
        for line_obj in func.code
        if line_obj.visible and line_obj.decompiled and "Scope[" in line_obj.decompiled
    ]
    if not scope_lines:
        return 0
    total_repl = 0
    while True:
        repl_cnt = _replace_global_scope2_func(scope_lines, verbosity)
        if not repl_cnt:
            break
        total_repl += repl_cnt
        if verbosity:
            print(f"[G] Replaced count: {repl_cnt}")
    return total_repl
