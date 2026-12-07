"""Idiomatic JavaScript readability passes for View8.

These passes run at the end of ``SharedFunctionInfo.decompile()`` after
``clean_decompiled_code()`` and strictly preserve execution semantics:

1. ``reconstruct_for_of_loops``: collapses V8's ``GetIterator`` +
   ``while (true)`` + ``try/catch`` iterator-closing epilogue into
   ``for (rX of iterable) { ... }``.
2. ``reconstruct_for_loops``: collapses ``rI = init; while (true) { if (!(cond)) break; ...; rI = (rI + 1); }``
   into ``for (rI = init; cond; rI++) { ... }``.
3. ``eliminate_dead_stores``: removes provably pure dead assignments
   (e.g. ``r5 = r1`` immediately overwritten, or ``ACCU = ...`` before a
   ``return``/overwrite that does not read ``ACCU``) and simplifies
   redundant double parentheses in ``if ((expr))``.
"""

import json
import re

_GET_ITER_RE = re.compile(r"^(\s*)(r\d+)\s*=\s*GetIterator\((.+)\)$")
_ITER_NEXT_RE = re.compile(r"^\s*(r\d+)\s*=\s*(r\d+)\.next$")
_ITER_DONE_INIT_RE = re.compile(r"^\s*(r\d+)\s*=\s*false$")
_PURE_SETUP_RE = re.compile(r"^\s*(?:ACCU|r\d+)\s*=\s*(?:undefined|Scope\[\d+\]|null|false|true|-?\d+)$")
_REG_ASSIGN_RE = re.compile(r"^(\s*)(ACCU|r\d+)\s*=\s*(.+)$")
_IF_NOT_BREAK_RE = re.compile(r"^\s*if\s*\(!\((.+)\)\)\s*break$")
_PURE_VALUE_RE = re.compile(
    r"^(?:[ra]\d+|ACCU|true|false|null|undefined|-?\d+(?:\.\d+)?|"
    r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')$'
)
_CTRL_BOUNDARY_RE = re.compile(
    r"^(?:\{|\}|if\b|else\b|while\b|for\b|switch\b|case\b|default\b|try\b|catch\b|break\b|continue\b|return\b|throw\b)"
)


def _find_matching_brace(lines, open_idx):
    """Return index of the matching `}` for `{` at `open_idx`, or None."""
    depth = 0
    for idx in range(open_idx, len(lines)):
        s = lines[idx].decompiled.strip()
        if s == "{":
            depth += 1
        elif s == "}":
            depth -= 1
            if depth == 0:
                return idx
    return None


def _reconstruct_for_of_loops(code):
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    while i < len(visible):
        m_it = _GET_ITER_RE.match(visible[i].decompiled)
        if not m_it or i + 8 >= len(visible):
            i += 1
            continue

        indent, r_it, iterable = m_it.groups()
        m_next = _ITER_NEXT_RE.match(visible[i + 1].decompiled)
        if not m_next or m_next.group(2) != r_it:
            i += 1
            continue
        r_next = m_next.group(1)

        m_done = _ITER_DONE_INIT_RE.match(visible[i + 2].decompiled)
        if not m_done:
            i += 1
            continue
        r_done = m_done.group(1)

        # Skip 0..4 pure setup lines (rMSG = undefined, rCTX = Scope[N], ACCU = ...)
        k = i + 3
        while k < min(len(visible), i + 8) and _PURE_SETUP_RE.match(visible[k].decompiled):
            k += 1

        # Expect: try { while (true) { r_done = true; r_res = r_next(); if (r_res.done) break; r_done = false
        if (
            k + 7 >= len(visible)
            or visible[k].decompiled.strip() != "try"
            or visible[k + 1].decompiled.strip() != "{"
            or visible[k + 2].decompiled.strip() != "while (true)"
            or visible[k + 3].decompiled.strip() != "{"
        ):
            i += 1
            continue

        try_close = _find_matching_brace(visible, k + 1)
        while_close = _find_matching_brace(visible, k + 3)
        if try_close is None or while_close is None or while_close >= try_close:
            i += 1
            continue

        if visible[k + 4].decompiled.strip() != f"{r_done} = true":
            i += 1
            continue
        m_res = re.match(rf"^\s*(r\d+)\s*=\s*{re.escape(r_next)}\(\)$", visible[k + 5].decompiled)
        if not m_res:
            i += 1
            continue
        r_res = m_res.group(1)
        if (
            visible[k + 6].decompiled.strip() != f"if ({r_res}.done) break"
            or visible[k + 7].decompiled.strip() != f"{r_done} = false"
        ):
            i += 1
            continue

        # Parse try-end completion state assignments (r_err = -1; r_mode = -1)
        try_tail = [visible[t].decompiled.strip() for t in range(while_close + 1, try_close)]
        if not try_tail or not all(re.match(r"^r\d+\s*=\s*-1$", s) for s in try_tail):
            i += 1
            continue
        r_mode = try_tail[-1].split("=")[0].strip()

        # Expect catch (_err) { ... }
        c_hdr = try_close + 1
        if (
            c_hdr + 2 >= len(visible)
            or not visible[c_hdr].decompiled.strip().startswith("catch")
            or visible[c_hdr + 1].decompiled.strip() != "{"
        ):
            i += 1
            continue
        catch_close = _find_matching_brace(visible, c_hdr + 1)
        if catch_close is None:
            i += 1
            continue

        # Expect optional `ACCU = ...` then `if (!r_done) { ... }`
        cl_hdr = catch_close + 1
        if cl_hdr < len(visible) and visible[cl_hdr].decompiled.strip().startswith("ACCU = "):
            cl_hdr += 1
        if (
            cl_hdr + 2 >= len(visible)
            or visible[cl_hdr].decompiled.strip() != f"if (!{r_done})"
            or visible[cl_hdr + 1].decompiled.strip() != "{"
        ):
            i += 1
            continue
        cleanup_close = _find_matching_brace(visible, cl_hdr + 1)
        if cleanup_close is None:
            i += 1
            continue

        # Expect optional `ACCU = ...` then either:
        # (a) plain rethrow epilogue: `if ((r_mode === 0)) { [ACCU = ...;] throw r_err }`
        # (b) early-return switch epilogue:
        #     `switch (r_mode) { default: { break } case (0): { throw r_err } case (1): { return r_err } }`
        ep_hdr = cleanup_close + 1
        if ep_hdr < len(visible) and visible[ep_hdr].decompiled.strip().startswith("ACCU = "):
            ep_hdr += 1
        if ep_hdr + 2 >= len(visible) or visible[ep_hdr + 1].decompiled.strip() != "{":
            i += 1
            continue
        ep_line = visible[ep_hdr].decompiled.strip()
        r_err = try_tail[0].split("=")[0].strip() if len(try_tail) >= 2 else None
        is_plain_ep = ep_line in (f"if (({r_mode} === 0))", f"if ({r_mode} === 0)")
        is_switch_ep = (
            ep_line == f"switch ({r_mode})"
            and r_err is not None
            and r_err != r_mode
        )
        if not is_plain_ep and not is_switch_ep:
            i += 1
            continue
        ep_close = _find_matching_brace(visible, ep_hdr + 1)
        if ep_close is None:
            i += 1
            continue

        body_start = k + 8
        body_end = while_close
        mode_re = re.compile(rf"\b{re.escape(r_mode)}\s*=")

        early_returns = []
        if is_plain_ep:
            # Verify no completion-mode assignment (`r_mode = ...`) inside the loop body
            if any(mode_re.search(visible[b].decompiled) for b in range(body_start, body_end)):
                i += 1
                continue
        else:
            # Verify the switch epilogue is the standard 0=throw / 1=return completion dispatcher
            sw_text = "\n".join(visible[t].decompiled.strip() for t in range(ep_hdr + 2, ep_close))
            if f"case (0):" not in sw_text or f"case (1):" not in sw_text or f"return {r_err}" not in sw_text:
                i += 1
                continue
            if "case (2):" in sw_text:
                i += 1
                continue
            # Match every `r_mode = 1` inside body as either:
            #   `r_err = <val>; r_mode = 1; break`  OR  `r_mode = 1; r_err = <val>; break`
            ok_returns = True
            for b in range(body_start, body_end):
                s_b = visible[b].decompiled.strip()
                if not mode_re.search(s_b):
                    continue
                if s_b != f"{r_mode} = 1":
                    ok_returns = False
                    break
                # Pattern 1: prev is `r_err = <val>`, next is `break`
                if (
                    b - 1 >= body_start
                    and b + 1 < body_end
                    and visible[b - 1].decompiled.strip().startswith(f"{r_err} = ")
                    and visible[b + 1].decompiled.strip() == "break"
                ):
                    early_returns.append((b - 1, b, b + 1, visible[b - 1].decompiled.strip()[len(r_err) + 3:]))
                # Pattern 2: next is `r_err = <val>`, next+1 is `break`
                elif (
                    b + 2 < body_end
                    and visible[b + 1].decompiled.strip().startswith(f"{r_err} = ")
                    and visible[b + 2].decompiled.strip() == "break"
                ):
                    early_returns.append((b, b + 1, b + 2, visible[b + 1].decompiled.strip()[len(r_err) + 3:]))
                else:
                    ok_returns = False
                    break
            if not ok_returns:
                i += 1
                continue

        # Determine loop variable:
        # Case A: first body statement is `rV = r_res.value` and `r_res` is not used in rest of body
        loop_var = None
        first_body = visible[body_start].decompiled.strip() if body_start < body_end else ""
        m_val = re.match(rf"^(r\d+)\s*=\s*{re.escape(r_res)}(?:\.value|\[\"value\"\])$", first_body)
        r_res_word = re.compile(rf"\b{re.escape(r_res)}\b")
        r_res_val_re = re.compile(rf"\b{re.escape(r_res)}(?:\.value|\[\"value\"\])")
        r_res_assign_re = re.compile(rf"^\s*{re.escape(r_res)}\s*=")
        if m_val and not any(r_res_word.search(visible[b].decompiled) for b in range(body_start + 1, body_end)):
            loop_var = m_val.group(1)
            visible[body_start].visible = False
            body_start += 1
        else:
            # Case B: `r_res` is only referenced as `r_res.value` / `r_res["value"]`
            # (until possibly overwritten later in the body as a scratch register).
            safe_val_only = True
            reassigned_at = None
            for b in range(body_start, body_end):
                line_txt = visible[b].decompiled
                if r_res_assign_re.match(line_txt):
                    # Check RHS before stopping
                    rhs = line_txt.split("=", 1)[1]
                    if r_res_word.search(r_res_val_re.sub("", rhs)):
                        safe_val_only = False
                    reassigned_at = b
                    break
                if r_res_word.search(r_res_val_re.sub("", line_txt)):
                    safe_val_only = False
                    break
            if not safe_val_only:
                i += 1
                continue
            stop_b = reassigned_at if reassigned_at is not None else body_end
            if m_val and reassigned_at is not None:
                # `r_res` is reused as a scratch register later; bind loop_var to `rV`
                loop_var = m_val.group(1)
                visible[body_start].visible = False
                for b in range(body_start + 1, stop_b):
                    visible[b].decompiled = r_res_val_re.sub(loop_var, visible[b].decompiled)
                if reassigned_at is not None:
                    lhs, rhs = visible[reassigned_at].decompiled.split("=", 1)
                    visible[reassigned_at].decompiled = lhs + "=" + r_res_val_re.sub(loop_var, rhs)
                body_start += 1
            elif reassigned_at is None:
                loop_var = r_res
                for b in range(body_start, body_end):
                    visible[b].decompiled = r_res_val_re.sub(r_res, visible[b].decompiled)
            else:
                i += 1
                continue

        # Rewrite early-return triples (`r_err = val; r_mode = 1; break` -> `return val`)
        for idx1, idx2, idx3, ret_val in early_returns:
            ret_indent = visible[idx1].decompiled[: len(visible[idx1].decompiled) - len(visible[idx1].decompiled.lstrip())]
            visible[idx1].decompiled = f"{ret_indent}return {ret_val}"
            visible[idx2].visible = False
            visible[idx3].visible = False

        # Rewrite: emit `for (loop_var of iterable)` + `{`, dedent body by 1 tab, emit `}`
        visible[i].decompiled = f"{indent}for ({loop_var} of {iterable})"
        visible[i + 1].decompiled = f"{indent}{{"
        for h in range(i + 2, body_start):
            visible[h].visible = False
        for b in range(body_start, body_end):
            if visible[b].decompiled.startswith("\t"):
                visible[b].decompiled = visible[b].decompiled[1:]
        visible[while_close].decompiled = f"{indent}}}"
        for h in range(while_close + 1, ep_close + 1):
            visible[h].visible = False

        i += 1


def _reconstruct_for_loops(code):
    visible = [l for l in code if l.visible and l.decompiled]
    i = 1
    while i < len(visible) - 3:
        if visible[i].decompiled.strip() != "while (true)" or visible[i + 1].decompiled.strip() != "{":
            i += 1
            continue

        close_idx = _find_matching_brace(visible, i + 1)
        if close_idx is None or close_idx < i + 4:
            i += 1
            continue

        indent = visible[i].decompiled[: len(visible[i].decompiled) - len(visible[i].decompiled.lstrip())]
        prev_line = visible[i - 1].decompiled
        prev_indent = prev_line[: len(prev_line) - len(prev_line.lstrip())]
        if prev_indent != indent:
            i += 1
            continue

        m_init = _REG_ASSIGN_RE.match(prev_line)
        if not m_init:
            i += 1
            continue
        _, reg, init_expr = m_init.groups()
        if reg == "ACCU" or any(ch in init_expr for ch in (",", ";", "{", "}")):
            i += 1
            continue

        m_cond = _IF_NOT_BREAK_RE.match(visible[i + 2].decompiled)
        if not m_cond:
            i += 1
            continue
        cond = m_cond.group(1).strip()
        if not re.search(rf"\b{re.escape(reg)}\b", cond):
            i += 1
            continue

        last_stmt = visible[close_idx - 1].decompiled.strip()
        update = None
        if last_stmt == f"{reg} = ({reg} + 1)":
            update = f"{reg}++"
        elif last_stmt == f"{reg} = ({reg} - 1)":
            update = f"{reg}--"
        else:
            m_upd = re.match(rf"^{re.escape(reg)}\s*=\s*\({re.escape(reg)}\s*([+-])\s*([^,();{{}}]+)\)$", last_stmt)
            if m_upd:
                update = f"{reg} {m_upd.group(1)}= {m_upd.group(2).strip()}"
        if not update:
            i += 1
            continue

        # Do not rewrite if a `continue` sits directly inside this loop body
        # (would change whether `update` runs on `continue`).
        has_continue = False
        nested_depth = 0
        for b in range(i + 3, close_idx - 1):
            s = visible[b].decompiled.strip()
            if s.startswith(("while ", "while(", "for ", "for(")):
                nested_depth += 1
            elif s == "}" and nested_depth > 0:
                nested_depth -= 1
            elif nested_depth == 0 and re.search(r"\bcontinue\b", s):
                has_continue = True
                break
        if has_continue:
            i += 1
            continue

        visible[i - 1].visible = False
        visible[i + 2].visible = False
        visible[close_idx - 1].visible = False
        visible[i].decompiled = f"{indent}for ({reg} = {init_expr}; {cond}; {update})"
        i += 1


_FOR_IN_OBJ_RE = re.compile(r"^(\s*)(r\d+)\s*=\s*Object\((.+)\)$")
_FOR_IN_PREP_RE = re.compile(
    r"^\s*;\[(r\d+),\s*(r\d+),\s*(r\d+)\]\s*=\s*_forInPrepare\(_forInKeys\((r\d+)\)\)$"
)


def _reconstruct_for_in_loops(code):
    """Collapse V8's ForInEnumerate/ForInPrepare/while(true)/ForInNext/ForInStep
    sequence into an idiomatic `for (rKey in target) { ... }` loop.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    while i < len(visible):
        m_obj = _FOR_IN_OBJ_RE.match(visible[i].decompiled)
        if not m_obj or i + 6 >= len(visible):
            i += 1
            continue

        indent, r_obj, target = m_obj.groups()
        m_prep = _FOR_IN_PREP_RE.match(visible[i + 1].decompiled)
        if not m_prep or m_prep.group(4) != r_obj:
            i += 1
            continue
        r_keys, r_type, r_len, _ = m_prep.groups()

        m_idx = re.match(r"^\s*(r\d+)\s*=\s*0$", visible[i + 2].decompiled)
        if not m_idx:
            i += 1
            continue
        r_idx = m_idx.group(1)

        if visible[i + 3].decompiled.strip() != "while (true)":
            i += 1
            continue
        if visible[i + 4].decompiled.strip() != "{":
            i += 1
            continue
        close_idx = _find_matching_brace(visible, i + 4)
        if close_idx is None or close_idx < i + 7:
            i += 1
            continue

        if visible[i + 5].decompiled.strip() != f"if ({r_idx} >= {r_len}) break":
            i += 1
            continue
        if visible[close_idx - 1].decompiled.strip() != f"{r_idx} = ({r_idx} + 1)":
            i += 1
            continue

        # Match either Form 1 (`if (rKeys[rIdx] != undefined) { rKey = rKeys[rIdx]; ... }`)
        # or Form 2 (`if (rKeys[rIdx] == undefined) continue; rKey = rKeys[rIdx]; ...`).
        line6 = visible[i + 6].decompiled.strip()
        key_expr = f"{r_keys}[{r_idx}]"
        form = None
        if line6 == f"if ({key_expr} != undefined)" and i + 8 < close_idx and visible[i + 7].decompiled.strip() == "{":
            inner_close = _find_matching_brace(visible, i + 7)
            if inner_close == close_idx - 2:
                form = 1
                key_assign_idx = i + 8
                body_start = i + 9
                body_end = inner_close
        elif line6 == f"if ({key_expr} == undefined) continue" and i + 7 < close_idx - 1:
            form = 2
            key_assign_idx = i + 7
            body_start = i + 8
            body_end = close_idx - 1

        if form is None:
            i += 1
            continue

        m_key = re.match(rf"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*{re.escape(key_expr)}$", visible[key_assign_idx].decompiled)
        if not m_key:
            i += 1
            continue
        r_key = m_key.group(1)

        # Ensure internal iterator registers are not referenced inside the body
        internal_re = re.compile(rf"\b(?:{re.escape(r_keys)}|{re.escape(r_type)}|{re.escape(r_len)}|{re.escape(r_idx)})\b")
        if any(internal_re.search(visible[b].decompiled) for b in range(body_start, body_end)):
            i += 1
            continue

        # Hide setup lines and loop boilerplate
        visible[i].visible = False
        visible[i + 1].visible = False
        visible[i + 2].visible = False
        visible[i + 5].visible = False
        visible[i + 6].visible = False
        visible[key_assign_idx].visible = False
        visible[close_idx - 1].visible = False

        if form == 1:
            visible[i + 7].visible = False
            visible[body_end].visible = False
            # Dedent inner body by 1 tab level
            for b in range(body_start, body_end):
                if visible[b].decompiled.startswith("\t"):
                    visible[b].decompiled = visible[b].decompiled[1:]

        # Check if wrapped directly in V8's redundant `if (target != undefined) { ... }` guard
        dedent_outer = False
        if (
            i >= 2
            and close_idx + 1 < len(visible)
            and visible[i - 2].decompiled.strip() == f"if ({target} != undefined)"
            and visible[i - 1].decompiled.strip() == "{"
            and _find_matching_brace(visible, i - 1) == close_idx + 1
        ):
            outer_indent = re.match(r"^(\s*)", visible[i - 2].decompiled).group(1)
            visible[i - 2].visible = False
            visible[i - 1].visible = False
            visible[close_idx + 1].visible = False
            visible[i + 3].decompiled = f"{outer_indent}for ({r_key} in {target})"
            dedent_outer = True
        else:
            visible[i + 3].decompiled = f"{indent}for ({r_key} in {target})"

        if dedent_outer:
            for b in range(i + 4, close_idx + 1):
                if visible[b].visible and visible[b].decompiled.startswith("\t"):
                    visible[b].decompiled = visible[b].decompiled[1:]

        i = close_idx + 1


def _reconstruct_while_loops(code):
    """Collapse:
    1. `while (true) { if (!(cond)) break; ... }` into `while (cond) { ... }`
    2. `while (true) { ...; if (cond) break }` into `do { ... } while (!cond)`
    """
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    while i < len(visible):
        if visible[i].decompiled.strip() != "while (true)":
            i += 1
            continue
        if i + 3 >= len(visible) or visible[i + 1].decompiled.strip() != "{":
            i += 1
            continue
        close_idx = _find_matching_brace(visible, i + 1)
        if close_idx is None or close_idx < i + 3:
            i += 1
            continue
        indent = re.match(r"^(\s*)", visible[i].decompiled).group(1)

        # 1. Pre-test `while (cond)`
        m_cond = _IF_NOT_BREAK_RE.match(visible[i + 2].decompiled)
        if m_cond:
            cond = m_cond.group(1).strip()
            if cond and "ACCU =" not in cond:
                visible[i].decompiled = f"{indent}while ({cond})"
                visible[i + 2].visible = False
                i += 1
                continue

        # 2. Post-test `do { ... } while (inv_cond)` when last line is `if (cond) break`
        #    and there are no `continue` statements directly inside this loop body.
        last_s = visible[close_idx - 1].decompiled.strip()
        m_post = re.match(r"^if\s*\((.+)\)\s*break$", last_s)
        if m_post and close_idx > i + 3:
            cond = m_post.group(1).strip()
            if cond and "ACCU =" not in cond:
                has_continue = False
                nested = 0
                for b in range(i + 2, close_idx - 1):
                    bs = visible[b].decompiled.strip()
                    if bs.startswith(("while ", "while(", "for ", "for(", "do")):
                        nested += 1
                    elif bs == "}" and nested > 0:
                        nested -= 1
                    elif nested == 0 and re.search(r"\bcontinue\b", bs):
                        has_continue = True
                        break
                if not has_continue:
                    inv = None
                    if cond.startswith("!(") and cond.endswith(")") and _is_single_wrapped_parens(cond[1:]):
                        inv = cond[2:-1].strip()
                    else:
                        cond_inner = cond[1:-1].strip() if _is_single_wrapped_parens(cond) else cond
                        m_eq = re.match(r"^([^()=!<>&|]+?)\s*(===|!==|==|!=)\s*([^()=!<>&|]+?)$", cond_inner)
                        if m_eq:
                            inv = f"{m_eq.group(1).strip()} {_NEG_EQ_INVERT[m_eq.group(2)]} {m_eq.group(3).strip()}"
                        else:
                            inv = f"!({cond_inner})"
                    if _is_single_wrapped_parens(inv):
                        inv = inv[1:-1].strip()
                    visible[i].decompiled = f"{indent}do"
                    visible[close_idx - 1].visible = False
                    visible[close_idx].decompiled = f"{indent}}} while ({inv})"
        i += 1


_BRACKET_IDENT_RE = re.compile(r'^\["([A-Za-z_$][A-Za-z0-9_$]*)"\]')


def _replace_chained_bracket_props(line_text):
    """Replace `expr["ident"]` with `expr.ident` outside string/regex literals."""
    if '["' not in line_text:
        return line_text
    out = []
    i = 0
    n = len(line_text)
    in_quote = None
    while i < n:
        ch = line_text[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(line_text[i])
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "[" and out and (out[-1].isalnum() or out[-1] in ("_", "$", "]", ")")):
            m = _BRACKET_IDENT_RE.match(line_text[i:])
            if m:
                out.append(".")
                out.append(m.group(1))
                i += len(m.group(0))
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _simplify_bracketed_properties(code):
    """Rewrite chained bracketed identifier accesses like `a[i]["prop"]` -> `a[i].prop`."""
    for line in code:
        if line.visible and line.decompiled and '["' in line.decompiled:
            line.decompiled = _replace_chained_bracket_props(line.decompiled)


_INC_DEC_RE = re.compile(r"^(\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(\2\s*([+-])\s*1\)$")
_COMPOUND_ASSIGN_RE = re.compile(
    r"^(\s*)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(\2\s+(>>>|>>|<<|\+|-|\*|/|%|\||&|\^)\s+([^,;{}]+)\)$"
)


def _simplify_compound_assignments(code):
    """Rewrite `r = (r + 1)` -> `r++`, `r = (r - 1)` -> `r--`, and `r = (r + x)` -> `r += x`."""
    for line in code:
        if not (line.visible and line.decompiled):
            continue
        m_inc = _INC_DEC_RE.match(line.decompiled)
        if m_inc:
            indent, reg, op = m_inc.groups()
            if reg != "ACCU":
                line.decompiled = f"{indent}{reg}{'++' if op == '+' else '--'}"
                continue
        m_cmp = _COMPOUND_ASSIGN_RE.match(line.decompiled)
        if m_cmp:
            indent, reg, op, rhs = m_cmp.groups()
            rhs = rhs.strip()
            if reg != "ACCU" and "=" not in rhs and _has_balanced_parens(rhs):
                line.decompiled = f"{indent}{reg} {op}= {rhs}"


def _has_balanced_parens(expr):
    depth = 0
    for ch in expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


_ARR_LIT_INIT_RE = re.compile(r"^(\s*)(r\d+)\s*=\s*\[([^\]]*)\]$")
_OBJ_LIT_INIT_RE = re.compile(r"^(\s*)(r\d+)\s*=\s*\{([^}]*)\}$")


def _hydrate_literals(code):
    """Fold sequential array/object boilerplate initialization writes into the literal.

    Examples:
      `r6 = [0, 0]; r6[0] = r2; r6[1] = r1.value` -> `r6 = [r2, r1.value]`
      `r2 = {"a": null, "b": null}; r2.a = x; r2.b = y` -> `r2 = {"a": x, "b": y}`
    """
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    n = len(visible)
    while i < n:
        line_text = visible[i].decompiled

        # 1. Array literal hydration
        m_arr = _ARR_LIT_INIT_RE.match(line_text)
        if m_arr:
            indent, reg, inner = m_arr.groups()
            reg_re = re.compile(rf"\b{re.escape(reg)}\b")
            elems = [e.strip() for e in inner.split(",")] if inner.strip() else []
            # Only hydrate simple flat boilerplates (no nested brackets/braces/commas in strings)
            if all(not any(c in e for c in "[]{}'\"") for e in elems):
                j = i + 1
                expected_idx = 0
                updates = []
                while j < n:
                    m_set = re.match(rf"^\s*{re.escape(reg)}\[(\d+)\]\s*=\s*(.+)$", visible[j].decompiled)
                    if not m_set:
                        break
                    idx_val = int(m_set.group(1))
                    rhs = m_set.group(2).strip()
                    if idx_val != expected_idx or reg_re.search(rhs):
                        break
                    updates.append((idx_val, rhs))
                    expected_idx += 1
                    j += 1
                if updates and (not elems or len(updates) <= len(elems)):
                    new_elems = list(elems)
                    for idx_val, rhs in updates:
                        if idx_val < len(new_elems):
                            new_elems[idx_val] = rhs
                        else:
                            new_elems.append(rhs)
                    visible[i].decompiled = f"{indent}{reg} = [{', '.join(new_elems)}]"
                    for k in range(i + 1, j):
                        visible[k].visible = False
                    i = j
                    continue

        # 2. Object literal hydration
        m_obj = _OBJ_LIT_INIT_RE.match(line_text)
        if m_obj:
            indent, reg, inner = m_obj.groups()
            reg_re = re.compile(rf"\b{re.escape(reg)}\b")
            pairs = []
            parse_ok = True
            if inner.strip():
                for part in inner.split(","):
                    m_kv = re.match(r'^\s*("(?:[^"\\]|\\.)*"|[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(.+)$', part)
                    if not m_kv:
                        parse_ok = False
                        break
                    k_raw, v_raw = m_kv.group(1), m_kv.group(2).strip()
                    if any(c in v_raw for c in "[]{}"):
                        parse_ok = False
                        break
                    pairs.append([k_raw, v_raw])
            if parse_ok:
                j = i + 1
                updates = []
                while j < n:
                    m_set = re.match(rf"^\s*{re.escape(reg)}\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)$", visible[j].decompiled)
                    if not m_set:
                        break
                    prop, rhs = m_set.group(1), m_set.group(2).strip()
                    if reg_re.search(rhs):
                        break
                    updates.append((prop, rhs))
                    j += 1
                if updates:
                    key_to_idx = {p[0].strip('"'): idx for idx, p in enumerate(pairs)}
                    new_pairs = [list(p) for p in pairs]
                    ok = True
                    for prop, rhs in updates:
                        if prop in key_to_idx:
                            new_pairs[key_to_idx[prop]][1] = rhs
                        else:
                            key_to_idx[prop] = len(new_pairs)
                            new_pairs.append([f'"{prop}"', rhs])
                    if ok:
                        kv_str = ", ".join(f"{k}: {v}" for k, v in new_pairs)
                        visible[i].decompiled = f"{indent}{reg} = {{{kv_str}}}"
                        for k in range(i + 1, j):
                            visible[k].visible = False
                        i = j
                        continue

        i += 1


def _is_accu_dead_from(visible, start_idx, stop_idx=None):
    """Return True if `ACCU` is provably overwritten or exits before being read."""
    n = len(visible) if stop_idx is None else min(stop_idx, len(visible))
    accu_re = re.compile(r"\bACCU\b")
    for j in range(start_idx, n):
        s = visible[j].decompiled.strip()
        if not s:
            continue
        if s in ("{", "}"):
            if stop_idx is None:
                return not _accu_read_in_range(visible, j, len(visible))
            return False
        if s.startswith("ACCU = "):
            rhs = s[len("ACCU = "):]
            return not accu_re.search(rhs)
        if s.startswith(("return ", "throw ")) or s in ("return", "throw"):
            return not accu_re.search(s)
        if accu_re.search(s):
            return False
        if s.startswith(("else", "catch", "finally", "while", "for", "switch", "case", "default", "break", "continue", "if ", "if(")):
            # Conservative fallback: if ACCU is never read anywhere in the rest of
            # the function, no branch or loop can read the value from before `j`.
            if stop_idx is None:
                return not _accu_read_in_range(visible, j, len(visible))
            return False
    # Reached end of function body without reading ACCU
    return stop_idx is None


def _find_if_extent(visible, if_idx):
    """Given the index of an `if (...)` header (possibly multi-line), return
    `(open_brace_idx, end_idx)` where `end_idx` is the index immediately after
    the entire `if ... [else ...]` statement, or `(None, None)` for single-line `if ... break/continue`.
    """
    n = len(visible)
    j = if_idx
    # Skip continuation lines of multi-line compound `if` (`&& ...` / `|| ...`)
    while j + 1 < n and visible[j + 1].decompiled.strip().startswith(("&&", "||")):
        j += 1
    first_s = visible[if_idx].decompiled.strip()
    if j == if_idx and (first_s.endswith(" break") or first_s.endswith(" continue")):
        return None, j + 1
    if j + 1 >= n or visible[j + 1].decompiled.strip() != "{":
        return None, None
    open_idx = j + 1
    close_idx = _find_matching_brace(visible, open_idx)
    if close_idx is None:
        return None, None
    end_idx = close_idx + 1
    # Follow any chained `else { ... }` or `else if (...) { ... }`
    while end_idx < n and visible[end_idx].decompiled.strip() == "else":
        if end_idx + 1 < n and visible[end_idx + 1].decompiled.strip() == "{":
            else_close = _find_matching_brace(visible, end_idx + 1)
            if else_close is None:
                return None, None
            end_idx = else_close + 1
        else:
            return None, None
    return open_idx, end_idx


def _accu_read_in_range(visible, start_idx, end_idx):
    """Return True if `ACCU` is read before being unconditionally overwritten in
    `visible[start_idx:end_idx]`.
    """
    accu_re = re.compile(r"\bACCU\b")
    accu_lhs_re = re.compile(r"\bACCU\s*=(?!=)")
    depth = 0
    for k in range(start_idx, end_idx):
        s = visible[k].decompiled.strip()
        if s == "{":
            depth += 1
            continue
        if s == "}":
            depth = max(0, depth - 1)
            continue
        if s.startswith("ACCU = "):
            rhs = s[len("ACCU = "):]
            if accu_re.search(accu_lhs_re.sub("", rhs)):
                return True
            # At top-level of the scanned range (depth == 0), an unconditional
            # overwrite kills any earlier ACCU value.
            if depth == 0:
                return False
            continue
        if depth == 0 and (s.startswith(("return ", "throw ")) or s in ("return", "throw")):
            return bool(accu_re.search(s))
        # Ignore `ACCU =` write targets inside compound `if` headers
        if accu_re.search(accu_lhs_re.sub("", s)):
            return True
    return False


def _split_top_level_commas(text):
    """Split `text` on commas outside parentheses, brackets, braces, strings, and regexes."""
    parts = []
    cur = []
    depth = 0
    in_quote = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                cur.append(text[i])
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            cur.append(ch)
            i += 1
            continue
        if ch == "/" and (not cur or cur[-1] in " =(,![&|?:+-*%^~"):
            # Skip regex literal so commas inside `/a{1,2}/` don't split
            cur.append(ch)
            i += 1
            in_cls = False
            while i < n:
                rc = text[i]
                cur.append(rc)
                if rc == "\\" and i + 1 < n:
                    i += 1
                    cur.append(text[i])
                elif rc == "[":
                    in_cls = True
                elif rc == "]":
                    in_cls = False
                elif rc == "/" and not in_cls:
                    i += 1
                    break
                i += 1
            continue
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    parts.append("".join(cur).strip())
    return parts


def _clean_short_circuit_clause(line_text):
    """Simplify `(rK = /regex/, ACCU = expr, expr)` -> `(expr_with_regex)` in compound `if` lines."""
    m = re.match(r"^(\s*(?:&&|\|\|)\s*\()(.+?)(\)+)$", line_text)
    if not m:
        return line_text
    prefix, inner, suffix = m.groups()
    if "ACCU = " not in inner and not re.search(r"r\d+\s*=\s*/", inner):
        return line_text
    parts = _split_top_level_commas(inner)
    if len(parts) < 2:
        return line_text

    # 1. Remove redundant `ACCU = expr` immediately followed by `expr` or `!expr` / `!(expr)`
    cleaned = []
    idx = 0
    while idx < len(parts):
        p = parts[idx]
        if p.startswith("ACCU = ") and idx + 1 < len(parts):
            rhs = p[len("ACCU = "):].strip()
            nxt = parts[idx + 1].strip()
            # Also match inverted equality: `ACCU = (a === b), (a !== b)`
            is_inv = False
            rhs_clean = rhs[1:-1].strip() if _is_single_wrapped_parens(rhs) else rhs
            m_eq = re.match(r"^([^()=!<>&|]+?)\s*(===|!==|==|!=)\s*([^()=!<>&|]+?)$", rhs_clean)
            if m_eq:
                inv_eq = f"{m_eq.group(1).strip()} {_NEG_EQ_INVERT[m_eq.group(2)]} {m_eq.group(3).strip()}"
                if nxt in (inv_eq, f"({inv_eq})"):
                    is_inv = True
            if (
                is_inv
                or nxt == rhs
                or nxt == f"!{rhs}"
                or nxt == f"!({rhs})"
                or nxt.startswith(f"{rhs} ")
                or nxt.startswith(f"({rhs})")
            ):
                idx += 1
                continue
        cleaned.append(p)
        idx += 1

    # 2. Inline single-use regex literal staging register `(rK = /.../, expr_using_rK)`
    if len(cleaned) == 2:
        m_rx = re.match(r"^(r\d+)\s*=\s*(/(?:\\.|[^/\\])+/[a-z]*)$", cleaned[0])
        if m_rx:
            reg, rx = m_rx.groups()
            reg_re = re.compile(rf"\b{re.escape(reg)}\b")
            if len(reg_re.findall(cleaned[1])) == 1:
                cleaned = [reg_re.sub(lambda _: rx, cleaned[1], count=1)]

    return f"{prefix}{', '.join(cleaned)}{suffix}"


def _eliminate_dead_accu_around_if(code):
    """Remove redundant `ACCU = expr` lines before `if (...)` and redundant
    `ACCU = expr,` writes inside compound `if` short-circuit headers when
    `ACCU` is provably dead across and after the `if` statement.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    for i in range(n):
        s = visible[i].decompiled.strip()
        if not (s.startswith("if (") or s.startswith("if(")):
            continue
        open_idx, end_idx = _find_if_extent(visible, i)
        if end_idx is None:
            continue

        # Check if ACCU is dead in the if/else body and after the if statement
        body_reads_accu = open_idx is not None and _accu_read_in_range(visible, open_idx, end_idx)
        if body_reads_accu or not _is_accu_dead_from(visible, end_idx):
            continue

        # 1. Strip `ACCU = expr,` and staging regexes inside multi-line short-circuit clauses
        hdr_end = open_idx if open_idx is not None else end_idx
        for h in range(i, hdr_end):
            if "ACCU = " in visible[h].decompiled or re.search(r"r\d+\s*=\s*/", visible[h].decompiled):
                visible[h].decompiled = _clean_short_circuit_clause(visible[h].decompiled)

        # 2. Hide preceding `ACCU = expr` if `ACCU` is not read in the `if` header
        #    and `expr` is either pure (no calls) or already evaluated inside the `if` condition.
        if i > 0 and visible[i - 1].visible:
            prev_s = visible[i - 1].decompiled.strip()
            if prev_s.startswith("ACCU = "):
                rhs = prev_s[len("ACCU = "):].strip()
                hdr_text = "\n".join(visible[h].decompiled for h in range(i, hdr_end))
                if not re.search(r"\bACCU\b", hdr_text):
                    # Pure comparison/property/identifier without function calls (allow grouping parens)
                    is_no_call = not re.search(r"[A-Za-z0-9_$\]\)]\s*\(", rhs)
                    if is_no_call or rhs in hdr_text or rhs.strip("()") in hdr_text:
                        visible[i - 1].visible = False


def _reconstruct_short_circuit_assign(code):
    """Collapse short-circuit value assignments (iteratively for chains like `a || b || c`):
      `ACCU = expr; if (expr) { ACCU = rhs }`  -> `ACCU = (expr && rhs)`
      `ACCU = expr; if (!expr) { ACCU = rhs }` -> `ACCU = (expr || rhs)`
    and fold into an immediately following `r = ACCU` or `return ACCU` when `ACCU` is dead after.
    """
    changed = True
    while changed:
        changed = False
        visible = [l for l in code if l.visible and l.decompiled]
        i = 0
        n = len(visible)
        while i < n:
            s0 = visible[i].decompiled.strip()
            if not s0.startswith("ACCU = ") or i + 4 >= n:
                i += 1
                continue
            lhs_expr = s0[len("ACCU = "):].strip()
            if "ACCU" in lhs_expr or not lhs_expr:
                i += 1
                continue

            if_s = visible[i + 1].decompiled.strip()
            op = None
            lhs_clean = lhs_expr[1:-1].strip() if _is_single_wrapped_parens(lhs_expr) else lhs_expr
            if if_s in (f"if ({lhs_expr})", f"if (({lhs_expr}))", f"if ({lhs_clean})"):
                op = "&&"
            elif if_s in (f"if (!{lhs_expr})", f"if (!({lhs_expr}))", f"if (!({lhs_clean}))"):
                op = "||"
            else:
                # Also match inverted equality: `ACCU = (a === b); if (a !== b)` -> `||`
                m_eq = re.match(r"^([^()=!<>&|]+?)\s*(===|!==|==|!=)\s*([^()=!<>&|]+?)$", lhs_clean)
                if m_eq:
                    inv_eq = f"{m_eq.group(1).strip()} {_NEG_EQ_INVERT[m_eq.group(2)]} {m_eq.group(3).strip()}"
                    if if_s in (f"if ({inv_eq})", f"if (({inv_eq}))"):
                        op = "||"
            if op is None:
                i += 1
                continue

            if (
                visible[i + 2].decompiled.strip() != "{"
                or not visible[i + 3].decompiled.strip().startswith("ACCU = ")
                or visible[i + 4].decompiled.strip() != "}"
            ):
                i += 1
                continue
            # Must not be followed by `else`
            if i + 5 < n and visible[i + 5].decompiled.strip() == "else":
                i += 1
                continue

            rhs_expr = visible[i + 3].decompiled.strip()[len("ACCU = "):].strip()
            if "ACCU" in rhs_expr or len(lhs_expr) + len(rhs_expr) > 120:
                i += 1
                continue

            indent = re.match(r"^(\s*)", visible[i].decompiled).group(1)
            combined = f"({lhs_expr} {op} {rhs_expr})"
            for k in range(i + 1, i + 5):
                visible[k].visible = False
            changed = True

            if i + 5 < n and _is_accu_dead_from(visible, i + 6):
                nxt_s = visible[i + 5].decompiled.strip()
                m_r = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", nxt_s)
                if m_r:
                    visible[i].decompiled = f"{indent}{m_r.group(1)} = {combined}"
                    visible[i + 5].visible = False
                    i += 6
                    continue
                if nxt_s == "return ACCU":
                    visible[i].decompiled = f"{indent}return {combined}"
                    visible[i + 5].visible = False
                    i += 6
                    continue

            visible[i].decompiled = f"{indent}ACCU = {combined}"
            i += 5


def _reconstruct_array_destructuring(code):
    """Collapse V8's `GetIterator` + `try/catch` array destructuring sequence
    (e.g. `const [a, b = ""] = iter`) into `;[a, b = ""] = iter`.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    n = len(visible)
    while i < n:
        m_it = _GET_ITER_RE.match(visible[i].decompiled)
        if not m_it or i + 10 >= n:
            i += 1
            continue

        indent, r_it, iterable = m_it.groups()
        # Next line is `r_done = false` (or `r_next = r_it.next` then `r_done = false`)
        j = i + 1
        r_next = None
        m_next = _ITER_NEXT_RE.match(visible[j].decompiled)
        if m_next and m_next.group(2) == r_it:
            r_next = m_next.group(1)
            j += 1
        if j >= n:
            i += 1
            continue
        m_done = _ITER_DONE_INIT_RE.match(visible[j].decompiled)
        if not m_done:
            i += 1
            continue
        r_done = m_done.group(1)

        # Find `try` within a few setup lines
        try_idx = None
        for k in range(j + 1, min(j + 8, n)):
            s = visible[k].decompiled.strip()
            if s == "try":
                try_idx = k
                break
        if try_idx is None or try_idx + 2 >= n or visible[try_idx + 1].decompiled.strip() != "{":
            i += 1
            continue

        try_close = _find_matching_brace(visible, try_idx + 1)
        if try_close is None or try_close < try_idx + 5:
            i += 1
            continue

        # Must NOT contain `while (true)` (that's a `for..of` loop)
        if any(visible[k].decompiled.strip() == "while (true)" for k in range(try_idx + 2, try_close)):
            i += 1
            continue

        # Check end of `try` body: `r_err = -1` and `r_mode = -1`
        m_m = re.match(r"^\s*(r\d+)\s*=\s*-1$", visible[try_close - 1].decompiled)
        m_e = re.match(r"^\s*(r\d+)\s*=\s*-1$", visible[try_close - 2].decompiled)
        if not (m_m and m_e):
            i += 1
            continue
        r_mode = m_m.group(1)
        r_err = m_e.group(1)

        # Parse all element extraction blocks inside `try { ... }` before `r_err = -1`
        call_pat = re.escape(f"{r_next}()") if r_next else re.escape(f"{r_it}.next()")
        cur = try_idx + 2
        stop = try_close - 2
        targets = []
        parse_ok = True
        while cur < stop:
            s = visible[cur].decompiled.strip()
            # Optional `ACCU = false` / `ACCU = r_done`
            if s in ("ACCU = false", f"ACCU = {r_done}"):
                cur += 1
                continue

            # Form A (plain element):
            #   if ((!false / !r_done)
            #       && (r_done = true, r_res = r_it.next(), ACCU = r_res.done, !r_res.done))
            #   { r_done = false; ACCU = r_res.value } else { ACCU = undefined }
            #   target = ACCU
            if s in ("if ((!false)", f"if ((!{r_done})") and cur + 10 < stop:
                m_and = re.match(
                    rf"^\s*&&\s*\({re.escape(r_done)}\s*=\s*true,\s*(r\d+)\s*=\s*{call_pat},\s*(?:ACCU\s*=\s*\1\.done,\s*)?!\1\.done\)\)$",
                    visible[cur + 1].decompiled,
                )
                if (
                    m_and
                    and visible[cur + 2].decompiled.strip() == "{"
                    and visible[cur + 3].decompiled.strip() == f"{r_done} = false"
                    and visible[cur + 4].decompiled.strip() == f"ACCU = {m_and.group(1)}.value"
                    and visible[cur + 5].decompiled.strip() == "}"
                    and visible[cur + 6].decompiled.strip() == "else"
                    and visible[cur + 7].decompiled.strip() == "{"
                    and visible[cur + 8].decompiled.strip() == "ACCU = undefined"
                    and visible[cur + 9].decompiled.strip() == "}"
                ):
                    m_tgt = re.match(r"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", visible[cur + 10].decompiled)
                    if m_tgt:
                        targets.append(m_tgt.group(1))
                        cur += 11
                        continue

            # Form B (element with default value):
            #   if ((false / r_done)
            #       || (r_done = true, r_res = r_it.next(), ACCU = r_res.done, r_res.done)
            #       || (r_done = false, ACCU = r_res.value, r_res.value == undefined))
            #   { ACCU = defaultExpr }
            #   target = ACCU
            if s in ("if ((false)", f"if (({r_done})") and cur + 6 < stop:
                m_or1 = re.match(
                    rf"^\s*\|\|\s*\({re.escape(r_done)}\s*=\s*true,\s*(r\d+)\s*=\s*{call_pat},\s*(?:ACCU\s*=\s*\1\.done,\s*)?\1\.done\)$",
                    visible[cur + 1].decompiled,
                )
                if m_or1:
                    r_res = m_or1.group(1)
                    m_or2 = re.match(
                        rf"^\s*\|\|\s*\({re.escape(r_done)}\s*=\s*false,\s*(?:ACCU\s*=\s*{re.escape(r_res)}\.value,\s*)?{re.escape(r_res)}\.value\s*==\s*undefined\)\)$",
                        visible[cur + 2].decompiled,
                    )
                    if (
                        m_or2
                        and visible[cur + 3].decompiled.strip() == "{"
                        and visible[cur + 4].decompiled.strip().startswith("ACCU = ")
                        and visible[cur + 5].decompiled.strip() == "}"
                    ):
                        def_expr = visible[cur + 4].decompiled.strip()[len("ACCU = "):].strip()
                        m_tgt = re.match(r"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", visible[cur + 6].decompiled)
                        if m_tgt:
                            targets.append(f"{m_tgt.group(1)} = {def_expr}")
                            cur += 7
                            continue

            parse_ok = False
            break

        if not parse_ok or not targets:
            i += 1
            continue

        # Match the standard iterator-closing epilogue after `try { ... }`:
        # `catch (_err) { ... }`, `if (!r_done) { ... }`, `if (r_mode === 0) { ... }`
        ep = try_close + 1
        if ep + 1 >= n or not visible[ep].decompiled.strip().startswith("catch"):
            i += 1
            continue
        catch_close = _find_matching_brace(visible, ep + 1)
        if catch_close is None:
            i += 1
            continue
        ep = catch_close + 1
        if ep < n and visible[ep].decompiled.strip() == f"ACCU = {r_done}":
            ep += 1
        if ep + 1 < n and visible[ep].decompiled.strip() == f"if (!{r_done})" and visible[ep + 1].decompiled.strip() == "{":
            done_close = _find_matching_brace(visible, ep + 1)
            if done_close is None:
                i += 1
                continue
            ep = done_close + 1
        if ep < n and visible[ep].decompiled.strip() == f"ACCU = ({r_mode} === 0)":
            ep += 1
        if ep + 1 < n and visible[ep].decompiled.strip() == f"if ({r_mode} === 0)" and visible[ep + 1].decompiled.strip() == "{":
            mode_close = _find_matching_brace(visible, ep + 1)
            if mode_close is None:
                i += 1
                continue
            ep = mode_close + 1

        # Hide the entire destructuring sequence and replace with `;[t1, t2] = iterable`
        for k in range(i + 1, ep):
            # Preserve any non-iterator setup assignments between `r_done = false` and `try`
            # (e.g. `r2 = a0` if `r2` is used later).
            if j < k < try_idx:
                m_s = _REG_ASSIGN_RE.match(visible[k].decompiled)
                if m_s and m_s.group(2) not in (r_it, r_done, r_err, r_mode) and not _PURE_SETUP_RE.match(visible[k].decompiled):
                    continue
            visible[k].visible = False

        visible[i].decompiled = f"{indent};[{', '.join(targets)}] = {iterable}"
        i = ep


_OPT_CHAIN_L1_RE = re.compile(r"^(\s*)if\s*\(\((.+?)\s*==\s*null\)$")
_OPT_CHAIN_L2_RE = re.compile(r"^\s*\|\|\s*\((?:ACCU\s*=\s*.+?,\s*)?(.+?)\s*==\s*undefined\)\)$")


def _reconstruct_optional_chaining_and_ternary(code):
    """Collapse:
    1. Optional chaining: `if ((x == null) || (x == undefined)) { ACCU = undefined } else { ACCU = x.prop }`
       -> `ACCU = x?.prop` (folded into `r = x?.prop` or `return x?.prop` when immediately consumed).
    2. Simple ternary: `if (cond) { ACCU = a } else { ACCU = b }`
       -> `ACCU = (cond ? a : b)` (folded into `r = ...` or `return ...` when immediately consumed).
    """
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    n = len(visible)
    while i < n:
        # 1. Optional chaining (`if ((x == null)\n || (x == undefined)) { ACCU = undefined } else { ACCU = x.prop }`)
        m1 = _OPT_CHAIN_L1_RE.match(visible[i].decompiled)
        if m1 and i + 8 < n:
            indent, expr1 = m1.groups()
            expr1 = expr1.strip()
            m2 = _OPT_CHAIN_L2_RE.match(visible[i + 1].decompiled)
            if (
                m2
                and m2.group(1).strip() == expr1
                and visible[i + 2].decompiled.strip() == "{"
                and visible[i + 3].decompiled.strip() == "ACCU = undefined"
                and visible[i + 4].decompiled.strip() == "}"
                and visible[i + 5].decompiled.strip() == "else"
                and visible[i + 6].decompiled.strip() == "{"
                and visible[i + 8].decompiled.strip() == "}"
            ):
                else_s = visible[i + 7].decompiled.strip()
                if else_s.startswith(f"ACCU = {expr1}."):
                    prop = else_s[len(f"ACCU = {expr1}."):].strip()
                    opt_expr = f"{expr1}?.{prop}"
                    for k in range(i + 1, i + 9):
                        visible[k].visible = False
                    # Hide preceding `ACCU = expr1` if present
                    if i > 0 and visible[i - 1].visible and visible[i - 1].decompiled.strip() == f"ACCU = {expr1}":
                        visible[i - 1].visible = False
                    # Fold into immediate `r = ACCU` or `return ACCU` if ACCU is dead after
                    if i + 9 < n and _is_accu_dead_from(visible, i + 10):
                        nxt_s = visible[i + 9].decompiled.strip()
                        m_r = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", nxt_s)
                        if m_r:
                            visible[i].decompiled = f"{indent}{m_r.group(1)} = {opt_expr}"
                            visible[i + 9].visible = False
                            i += 10
                            continue
                        if nxt_s == "return ACCU":
                            visible[i].decompiled = f"{indent}return {opt_expr}"
                            visible[i + 9].visible = False
                            i += 10
                            continue
                    visible[i].decompiled = f"{indent}ACCU = {opt_expr}"
                    i += 9
                    continue

        # 1b. Single-check optional chaining (`JumpIfUndefinedOrNull`):
        #     `ACCU = base; rTmp = ACCU; if (ACCU != undefined) { ACCU = rTmp.prop } else { ACCU = undefined }`
        #     -> `ACCU = base?.prop` (or `base` wrapped in parens if compound).
        if (
            visible[i].decompiled.strip().startswith("ACCU = ")
            and i + 8 < n
        ):
            indent = re.match(r"^(\s*)", visible[i].decompiled).group(1)
            base_expr = visible[i].decompiled.strip()[len("ACCU = "):].strip()
            m_tmp = re.match(r"^\s*(r\d+)\s*=\s*ACCU$", visible[i + 1].decompiled)
            if (
                m_tmp
                and visible[i + 2].decompiled.strip() in ("if (ACCU != undefined)", f"if ({m_tmp.group(1)} != undefined)")
                and visible[i + 3].decompiled.strip() == "{"
                and visible[i + 5].decompiled.strip() == "}"
                and visible[i + 6].decompiled.strip() == "else"
                and visible[i + 7].decompiled.strip() == "{"
                and visible[i + 8].decompiled.strip() == "ACCU = undefined"
                and i + 9 < n
                and visible[i + 9].decompiled.strip() == "}"
            ):
                r_tmp = m_tmp.group(1)
                then_s = visible[i + 4].decompiled.strip()
                if then_s.startswith(f"ACCU = {r_tmp}.") and _is_reg_dead_after(visible, r_tmp, i + 10):
                    prop = then_s[len(f"ACCU = {r_tmp}."):].strip()
                    needs_parens = any(op in base_expr for op in (" ? ", " && ", " || ", " ?? ")) and not _is_single_wrapped_parens(base_expr)
                    opt_base = f"({base_expr})" if needs_parens else base_expr
                    opt_expr = f"{opt_base}?.{prop}"
                    for k in range(i + 1, i + 10):
                        visible[k].visible = False
                    if i + 10 < n and _is_accu_dead_from(visible, i + 11):
                        nxt_s = visible[i + 10].decompiled.strip()
                        m_r = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", nxt_s)
                        if m_r:
                            visible[i].decompiled = f"{indent}{m_r.group(1)} = {opt_expr}"
                            visible[i + 10].visible = False
                            i += 11
                            continue
                        if nxt_s == "return ACCU":
                            visible[i].decompiled = f"{indent}return {opt_expr}"
                            visible[i + 10].visible = False
                            i += 11
                            continue
                    visible[i].decompiled = f"{indent}ACCU = {opt_expr}"
                    # Do NOT advance past `i` so nullish coalescing (`??`) right after can chain onto `ACCU = ...`!
                    visible = [l for l in code if l.visible and l.decompiled]
                    n = len(visible)
                    continue

        # 1c. Nullish coalescing (`JumpIfUndefinedOrNull`):
        #     `ACCU = lhs; if (ACCU == undefined) { ACCU = rhs }` (no `else`)
        #     -> `ACCU = (lhs ?? rhs)` (folded into `r = ...` / `return ...` if consumed).
        if (
            visible[i].decompiled.strip().startswith("ACCU = ")
            and i + 4 < n
            and visible[i + 1].decompiled.strip() == "if (ACCU == undefined)"
            and visible[i + 2].decompiled.strip() == "{"
            and visible[i + 3].decompiled.strip().startswith("ACCU = ")
            and visible[i + 4].decompiled.strip() == "}"
            and not (i + 5 < n and visible[i + 5].decompiled.strip() == "else")
        ):
            indent = re.match(r"^(\s*)", visible[i].decompiled).group(1)
            lhs_expr = visible[i].decompiled.strip()[len("ACCU = "):].strip()
            rhs_expr = visible[i + 3].decompiled.strip()[len("ACCU = "):].strip()
            if "ACCU" not in lhs_expr and "ACCU" not in rhs_expr and len(lhs_expr) + len(rhs_expr) < 120:
                lhs_wrap = f"({lhs_expr})" if (" && " in lhs_expr or " || " in lhs_expr or " ? " in lhs_expr) and not _is_single_wrapped_parens(lhs_expr) else lhs_expr
                rhs_wrap = f"({rhs_expr})" if (" && " in rhs_expr or " || " in rhs_expr or " ? " in rhs_expr) and not _is_single_wrapped_parens(rhs_expr) else rhs_expr
                nc_expr = f"({lhs_wrap} ?? {rhs_wrap})"
                for k in range(i + 1, i + 5):
                    visible[k].visible = False
                if i + 5 < n and _is_accu_dead_from(visible, i + 6):
                    nxt_s = visible[i + 5].decompiled.strip()
                    m_r = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", nxt_s)
                    if m_r:
                        visible[i].decompiled = f"{indent}{m_r.group(1)} = {nc_expr}"
                        visible[i + 5].visible = False
                        i += 6
                        continue
                    if nxt_s == "return ACCU":
                        visible[i].decompiled = f"{indent}return {nc_expr}"
                        visible[i + 5].visible = False
                        i += 6
                        continue
                visible[i].decompiled = f"{indent}ACCU = {nc_expr}"
                i += 5
                continue

        # 2. Simple ternary (`if (cond) { ACCU = a } else { ACCU = b }`)
        m_if = re.match(r"^(\s*)if\s*\((.+)\)$", visible[i].decompiled)
        if m_if and i + 7 < n:
            indent, cond = m_if.groups()
            cond = cond.strip()
            if (
                not visible[i + 1].decompiled.strip().startswith(("&&", "||"))
                and visible[i + 1].decompiled.strip() == "{"
                and visible[i + 2].decompiled.strip().startswith("ACCU = ")
                and visible[i + 3].decompiled.strip() == "}"
                and visible[i + 4].decompiled.strip() == "else"
                and visible[i + 5].decompiled.strip() == "{"
                and visible[i + 6].decompiled.strip().startswith("ACCU = ")
                and visible[i + 7].decompiled.strip() == "}"
            ):
                t_expr = visible[i + 2].decompiled.strip()[len("ACCU = "):].strip()
                f_expr = visible[i + 6].decompiled.strip()[len("ACCU = "):].strip()
                if (
                    "ACCU" not in cond
                    and "ACCU" not in t_expr
                    and "ACCU" not in f_expr
                    and len(cond) + len(t_expr) + len(f_expr) < 120
                ):
                    tern_expr = f"({cond} ? {t_expr} : {f_expr})"
                    for k in range(i + 1, i + 8):
                        visible[k].visible = False
                    if i > 0 and visible[i - 1].visible and visible[i - 1].decompiled.strip() in (f"ACCU = {cond}", f"ACCU = ({cond})"):
                        visible[i - 1].visible = False
                    if i + 8 < n and _is_accu_dead_from(visible, i + 9):
                        nxt_s = visible[i + 8].decompiled.strip()
                        m_r = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*ACCU$", nxt_s)
                        if m_r:
                            visible[i].decompiled = f"{indent}{m_r.group(1)} = {tern_expr}"
                            visible[i + 8].visible = False
                            i += 9
                            continue
                        if nxt_s == "return ACCU":
                            visible[i].decompiled = f"{indent}return {tern_expr}"
                            visible[i + 8].visible = False
                            i += 9
                            continue
                    visible[i].decompiled = f"{indent}ACCU = {tern_expr}"
                    i += 8
                    continue

        i += 1


_NEG_EQ_DBL_RE = re.compile(
    r'!\(\(([^()=!<>&|]+?)\s*(===|!==|==|!=)\s*("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^()=!<>&|]+?)\)\)'
)
_NEG_EQ_SGL_RE = re.compile(
    r'!\(([^()=!<>&|]+?)\s*(===|!==|==|!=)\s*("(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^()=!<>&|]+?)\)'
)
_NEG_EQ_INVERT = {"===": "!==", "!==": "===", "==": "!=", "!=": "=="}
_NEG_SIMPLE_RE = re.compile(r"!\(([A-Za-z_$][A-Za-z0-9_$.]*)\)")


def _simplify_negated_comparisons(code):
    """Rewrite `!(a === b)` / `!((a === b))` -> `(a !== b)` and `!(ident)` -> `!ident`."""
    for line in code:
        if not (line.visible and line.decompiled) or "!(" not in line.decompiled:
            continue
        text = line.decompiled

        def _repl_eq(m):
            lhs, op, rhs = m.group(1).strip(), m.group(2), m.group(3).strip()
            return f"({lhs} {_NEG_EQ_INVERT[op]} {rhs})"

        text = _NEG_EQ_DBL_RE.sub(_repl_eq, text)
        text = _NEG_EQ_SGL_RE.sub(_repl_eq, text)
        text = _NEG_SIMPLE_RE.sub(r"!\1", text)
        # Clean `if ((a !== b))` -> `if (a !== b)`
        if text.strip().startswith("if (("):
            text = _strip_redundant_if_parens(text)
        line.decompiled = text


_PURE_STAGING_RHS_RE = re.compile(
    r"^(?:"
    r"/(?:\\.|[^/\\])+/[a-z]*|"
    r"`(?:[^`\\]|\\.)*`|"
    r'"(?:[^"\\]|\\.)*"|'
    r"'(?:[^'\\]|\\.)*'|"
    r"-?\d+(?:\.\d+)?|true|false|null|undefined|"
    r"String\([A-Za-z0-9_$.\[\]]+\)|"
    r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*|\[(?:[A-Za-z_$][A-Za-z0-9_$]*|\d+)\])*|"
    r"\([A-Za-z0-9_$.\[\]\"' ]+\s*[+\-*/%&|^]\s*[A-Za-z0-9_$.\[\]\"' ]+\)"
    r")$"
)


def _is_reg_dead_after(visible, reg, start_idx):
    """Conservative check: return True if `reg` is overwritten before being read
    (or never read in the rest of the function) and not read before being written
    inside an enclosing loop.
    """
    reg_re = re.compile(rf"\b{re.escape(reg)}\b")
    n = len(visible)
    # Walk forward in straight-line code first
    for j in range(start_idx, n):
        s = visible[j].decompiled.strip()
        if not s:
            continue
        if s in ("{", "}") or _CTRL_BOUNDARY_RE.match(s):
            return not any(reg_re.search(visible[k].decompiled) for k in range(j, n))
        if s.startswith(("return ", "throw ")) or s in ("return", "throw"):
            return not reg_re.search(s)
        m_a = re.match(rf"^{re.escape(reg)}\s*=\s*(.+)$", s)
        if m_a:
            return not reg_re.search(m_a.group(1))
        if reg_re.search(s):
            return False
    return True


_STAGING_ASSIGN_RE = re.compile(r"^(\s*)(r\d+)\s*=\s*(.+)$")
_STAGING_MUT_AFTER_RE = re.compile(r"^\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--)")
_STAGING_DESTR_BEFORE_RE = re.compile(r";\[[^\]]*$")
_STAGING_PROP_LHS_RE = re.compile(r"^(?:\.[A-Za-z_$][A-Za-z0-9_$]*|\[[^\]]+\])*\s*=(?!=)")
_STAGING_NUM_RE = re.compile(r"^-?\d")


def _inline_single_use_staging_regs(code):
    """Inline single-use pure staging registers (`rK = expr`) into the following
    statement when `rK` is referenced once as an r-value and dead afterward.
    Runs backward over contiguous staging runs so multi-arg call staging
    (`r2 = a; r3 = b; foo(r2, r3)`) collapses into `foo(a, b)`.
    """
    for _ in range(4):
        visible = [l for l in code if l.visible and l.decompiled]
        n = len(visible)
        changed = False
        for i in range(n - 2, -1, -1):
            if not visible[i].visible:
                continue
            line_i = visible[i].decompiled
            if "=" not in line_i:
                continue
            m = _STAGING_ASSIGN_RE.match(line_i)
            if not m:
                continue
            _, reg, rhs = m.groups()
            nxt = visible[i + 1].decompiled
            if reg not in nxt or "\n" in nxt:
                continue
            rhs = rhs.strip()
            if len(nxt) + len(rhs) > 120:
                continue
            if not _PURE_STAGING_RHS_RE.match(rhs):
                continue
            nxt_s = nxt.strip()
            if (
                not nxt_s
                or nxt_s in ("{", "}")
                or nxt_s.startswith(("while", "for", "switch", "try", "catch", "else", "class ", "const __ctor_"))
                or "DefineClass(" in nxt_s
            ):
                continue
            reg_re = re.compile(rf"\b{re.escape(reg)}\b")
            if reg in rhs and reg_re.search(rhs):
                continue

            # Must appear exactly once in `nxt`
            matches = list(reg_re.finditer(nxt))
            if len(matches) != 1:
                continue

            # Must NOT be mutated on the LHS (`rK = ...`, `rK.x = ...`, `rK[...] = ...`, `rK++`, `;[rK, ...]`)
            pos = matches[0].start()
            before = nxt[:pos]
            after = nxt[matches[0].end():]
            if _STAGING_MUT_AFTER_RE.match(after):
                continue
            if ";[" in before and _STAGING_DESTR_BEFORE_RE.search(before):
                continue
            if before.strip() == "" and _STAGING_PROP_LHS_RE.match(after):
                continue
            # Do not inline a number literal as a method call receiver (`123.toString`)
            if after.startswith(".") and _STAGING_NUM_RE.match(rhs):
                continue
            # Do not inline into `delete rK[...]` where `rK` is target
            if nxt_s.startswith("delete ") and pos < nxt.find("["):
                continue
            # Avoid comma expressions that could reorder side effects
            if "," in nxt_s and ("(" not in nxt_s or nxt_s.startswith("if ")):
                continue

            if not _is_reg_dead_after(visible, reg, i + 2):
                continue

            visible[i + 1].decompiled = nxt[:pos] + rhs + after
            visible[i].visible = False
            changed = True
        if not changed:
            break


def _eliminate_param_aliases(code):
    """Eliminate read-only parameter aliases (`rK = aN`) at the top of a function
    when neither `rK` nor `aN` is ever reassigned in the function.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    if len(visible) < 3 or visible[0].decompiled.strip() != "{":
        return

    # Collect candidate `rK = aN` lines at the top of the function (before any control flow)
    candidates = []
    for idx in range(1, min(12, len(visible))):
        s = visible[idx].decompiled.strip()
        if _CTRL_BOUNDARY_RE.match(s):
            break
        m = re.match(r"^(r\d+)\s*=\s*(a\d+)$", s)
        if m:
            candidates.append((idx, m.group(1), m.group(2)))

    if not candidates:
        return

    for idx, reg, param in candidates:
        # Ensure neither `reg` nor `param` is ever assigned/mutated anywhere else
        reg_write_re = re.compile(
            rf"(?:^|\W)(?:{re.escape(reg)}\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--)|(?:\+\+|--)\s*{re.escape(reg)}\b)"
        )
        param_write_re = re.compile(
            rf"(?:^|\W)(?:{re.escape(param)}\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--)|(?:\+\+|--)\s*{re.escape(param)}\b)"
        )
        destr_re = re.compile(rf";\[[^\]]*\b(?:{re.escape(reg)}|{re.escape(param)})\b[^\]]*\]\s*=")
        for_in_of_re = re.compile(rf"\bfor\s*\(\s*(?:{re.escape(reg)}|{re.escape(param)})\s+(?:in|of)\b")

        mutated = False
        for k, line in enumerate(visible):
            if k == idx:
                continue
            txt = line.decompiled
            if (
                reg_write_re.search(txt)
                or param_write_re.search(txt)
                or destr_re.search(txt)
                or for_in_of_re.search(txt)
            ):
                mutated = True
                break
        if mutated:
            continue

        reg_word_re = re.compile(rf"\b{re.escape(reg)}\b")
        visible[idx].visible = False
        for k in range(idx + 1, len(visible)):
            if visible[k].visible and reg in visible[k].decompiled:
                visible[k].decompiled = reg_word_re.sub(param, visible[k].decompiled)


def _collapse_else_if(code):
    """Collapse `else { if (...) { ... } [else ...] }` into `else if (...) { ... } [else ...]`."""
    changed = True
    while changed:
        changed = False
        visible = [l for l in code if l.visible and l.decompiled]
        n = len(visible)
        i = 0
        while i < n:
            if visible[i].decompiled.strip() != "else" or i + 3 >= n:
                i += 1
                continue
            if visible[i + 1].decompiled.strip() != "{":
                i += 1
                continue
            else_close = _find_matching_brace(visible, i + 1)
            if else_close is None or else_close <= i + 3:
                i += 1
                continue
            inner_if_idx = i + 2
            inner_s = visible[inner_if_idx].decompiled.strip()
            if not (inner_s.startswith("if (") or inner_s.startswith("if(")):
                i += 1
                continue
            _, inner_end = _find_if_extent(visible, inner_if_idx)
            # Only collapse when the inner `if ... [else ...]` is the ENTIRE `else` block
            if inner_end != else_close:
                i += 1
                continue

            else_indent = re.match(r"^(\s*)", visible[i].decompiled).group(1)
            visible[i].visible = False
            visible[i + 1].visible = False
            visible[else_close].visible = False
            visible[inner_if_idx].decompiled = f"{else_indent}else {inner_s}"
            for k in range(inner_if_idx + 1, else_close):
                if visible[k].decompiled.startswith("\t"):
                    visible[k].decompiled = visible[k].decompiled[1:]
            changed = True
            break


def _eliminate_dead_scope_saves(code):
    """Hide dead `rK = Scope[N]` context-save assignments that are never read."""
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    for i in range(n):
        m = re.match(r"^\s*(r\d+)\s*=\s*Scope\[\d+\]$", visible[i].decompiled)
        if not m:
            continue
        reg = m.group(1)
        if _is_reg_dead_after(visible, reg, i + 1):
            visible[i].visible = False


def _fold_assign_then_return_or_await(code):
    """Fold `rK = expr; return rK` -> `return expr` and
    `rK = expr; [rM =] await rK` -> `[rM =] await expr` when `rK` is dead after.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    for i in range(n - 1):
        if not visible[i].visible:
            continue
        m = re.match(r"^(\s*)(r\d+)\s*=\s*(.+)$", visible[i].decompiled)
        if not m:
            continue
        indent, reg, rhs = m.groups()
        rhs = rhs.strip()
        if "\n" in visible[i].decompiled or rhs.startswith("class "):
            continue
        nxt_s = visible[i + 1].decompiled.strip()

        # 1. `rK = expr; return rK` -> `return expr`
        if nxt_s == f"return {reg}":
            if not rhs.startswith((";", "const ", "let ", "var ")) and len(rhs) < 120:
                visible[i].visible = False
                visible[i + 1].decompiled = f"{indent}return {rhs}"
            continue

        # 2. `rK = expr; [lhs =] await rK` -> `[lhs =] await expr`
        m_aw = re.match(rf"^(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*)?await\s+{re.escape(reg)}$", nxt_s)
        if m_aw and _is_reg_dead_after(visible, reg, i + 2):
            if not rhs.startswith((";", "const ", "let ", "var ")) and len(rhs) < 110:
                # Wrap ternary or binary expressions in parens if needed for `await` precedence
                aw_rhs = f"({rhs})" if (" ? " in rhs or " && " in rhs or " || " in rhs) and not (rhs.startswith("(") and rhs.endswith(")")) else rhs
                lhs = m_aw.group(1)
                visible[i].visible = False
                visible[i + 1].decompiled = f"{indent}{lhs} = await {aw_rhs}" if lhs else f"{indent}await {aw_rhs}"


def _is_single_wrapped_parens(expr):
    """Return True if `expr` starts with `(` and its matching `)` is the very last char."""
    if not (expr.startswith("(") and expr.endswith(")")):
        return False
    depth = 0
    in_quote = None
    n = len(expr)
    i = 0
    while i < n:
        ch = expr[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and i < n - 1:
                return False
        i += 1
    return depth == 0


def _strip_redundant_outer_parens(code):
    """Strip unnecessary outer parentheses on assignment RHS, `return`, and bracket indices:
      `r1 = (a + b)` -> `r1 = a + b`
      `return (a + b)` -> `return a + b`
      `arr[(i - 1)]` -> `arr[i - 1]`
    """
    idx_paren_re = re.compile(r"\[\(([^()\[\]{},;]+)\)\]")
    for line in code:
        if not (line.visible and line.decompiled) or "(" not in line.decompiled:
            continue
        text = line.decompiled
        # 1. `arr[(i - 1)]` -> `arr[i - 1]`
        if "[(" in text:
            text = idx_paren_re.sub(r"[\1]", text)
        # 2. `lhs = (expr)` -> `lhs = expr`
        m_as = re.match(r"^(\s*[A-Za-z_$][A-Za-z0-9_$.\[\]]*\s*=\s*)(\(.+\))$", text)
        if m_as:
            prefix, rhs = m_as.groups()
            if _is_single_wrapped_parens(rhs):
                inner = rhs[1:-1].strip()
                # Keep parens if inner starts with `{` or contains top-level comma
                if inner and not inner.startswith("{") and len(_split_top_level_commas(inner)) == 1:
                    text = f"{prefix}{inner}"
        # 3. `return (expr)` -> `return expr`
        m_ret = re.match(r"^(\s*return\s+)(\(.+\))$", text)
        if m_ret:
            prefix, rhs = m_ret.groups()
            if _is_single_wrapped_parens(rhs):
                inner = rhs[1:-1].strip()
                if inner and not inner.startswith("{") and len(_split_top_level_commas(inner)) == 1:
                    text = f"{prefix}{inner}"
        line.decompiled = text


def _strip_trailing_return_undefined(code):
    """Hide V8's implicit trailing `return undefined` at the end of a function body."""
    visible = [l for l in code if l.visible and l.decompiled]
    if len(visible) >= 3 and visible[-1].decompiled.strip() == "}":
        if visible[-2].decompiled == "\treturn undefined":
            visible[-2].visible = False


def _strip_redundant_if_parens(line_text):
    """Simplify `if ((expr))` -> `if (expr)` when the inner parens wrap the whole condition."""
    m = re.match(r"^(\s*if\s*)\(\((.+)\)\)(\s*(?:break|continue)?)$", line_text)
    if not m:
        return line_text
    prefix, inner, suffix = m.groups()
    # Verify `inner` has balanced parens and doesn't close the inner `(` early (e.g. `(a) || (b)`)
    depth = 0
    for ch in inner:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return line_text
    if depth != 0:
        return line_text
    return f"{prefix}({inner}){suffix}"


def _eliminate_dead_stores(code):
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    for i in range(n):
        text = visible[i].decompiled
        stripped = text.strip()
        if stripped.startswith("if (("):
            visible[i].decompiled = _strip_redundant_if_parens(text)
            continue

        m = _REG_ASSIGN_RE.match(text)
        if not m:
            continue
        _, reg, rhs = m.groups()
        rhs = rhs.strip()
        if not _PURE_VALUE_RE.match(rhs):
            continue

        # Look ahead within the same straight-line block for overwrite or terminal return/throw
        reg_re = re.compile(rf"\b{re.escape(reg)}\b")
        is_dead = False
        for j in range(i + 1, n):
            nxt = visible[j].decompiled.strip()
            if nxt.startswith(("return ", "throw ")) or nxt in ("return", "throw"):
                if not reg_re.search(nxt):
                    is_dead = True
                break
            if _CTRL_BOUNDARY_RE.match(nxt):
                if reg == "ACCU" and _is_accu_dead_from(visible, j):
                    is_dead = True
                break
            m_nxt = _REG_ASSIGN_RE.match(visible[j].decompiled)
            if m_nxt and m_nxt.group(2) == reg:
                if not reg_re.search(m_nxt.group(3)):
                    is_dead = True
                break
            if reg_re.search(nxt):
                break
        if is_dead:
            visible[i].visible = False


_DEFINE_CLASS_RE = re.compile(
    r"^(\s*)(?:([^=]+?)\s*=\s*)?DefineClass\(ClassBoilerplate,\s*([^)]+)\)$"
)
_FUNC_REF_RE = re.compile(r"^func_([A-Za-z0-9_$]+)_0x[0-9a-fA-F]+$")


def _reconstruct_define_class(code):
    """Rewrite `DefineClass(ClassBoilerplate, ctor, super, methods...)` into a
    readable ES6 `class` expression that delegates to the decompiled method functions.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    for i, line in enumerate(visible):
        m = _DEFINE_CLASS_RE.match(line.decompiled)
        if not m:
            continue
        indent, lhs_reg, args_str = m.groups()
        args = [a.strip() for a in args_str.split(",") if a.strip()]
        if len(args) < 2:
            continue
        ctor_ref, super_ref = args[0], args[1]
        m_ctor = _FUNC_REF_RE.match(ctor_ref)
        if not m_ctor:
            continue
        cls_name = m_ctor.group(1)
        if cls_name in ("unknown", "start"):
            cls_name = ""

        # Check if `super_ref` is known to be `undefined`
        has_super = super_ref != "undefined"
        if has_super:
            for back in range(i - 1, max(-1, i - 10), -1):
                prev_s = visible[back].decompiled.strip()
                if prev_s == f"{super_ref} = undefined":
                    has_super = False
                    break
                if re.match(rf"^{re.escape(super_ref)}\s*=", prev_s):
                    break

        ctor_alias = f"__ctor_{cls_name or 'cls'}_{i}"
        # Parse remaining method / computed-method entries
        super_call = "super(...args); " if has_super else ""
        members = [
            f"{indent}\tconstructor(...args) {{ {super_call}return {ctor_alias}.apply(this, args) }}"
        ]
        k = 2
        valid = True
        while k < len(args):
            tok = args[k]
            m_fn = _FUNC_REF_RE.match(tok)
            if m_fn:
                m_name = m_fn.group(1)
                if m_name.startswith("get_") and len(m_name) > 4:
                    prop = m_name[4:]
                    members.append(f"{indent}\tget {prop}() {{ return {tok}.call(this) }}")
                    members.append(f"{indent}\tstatic get {prop}() {{ return {tok}.call(this) }}")
                elif m_name.startswith("set_") and len(m_name) > 4:
                    prop = m_name[4:]
                    members.append(f"{indent}\tset {prop}(v) {{ return {tok}.call(this, v) }}")
                elif re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", m_name):
                    members.append(f"{indent}\t{m_name}(...args) {{ return {tok}.apply(this, args) }}")
                else:
                    valid = False
                    break
                k += 1
            elif k + 1 < len(args) and _FUNC_REF_RE.match(args[k + 1]):
                # Computed property key pair: `keyExpr, func_...`
                key_expr = tok
                fn_ref = args[k + 1]
                members.append(f"{indent}\t[{key_expr}](...args) {{ return {fn_ref}.apply(this, args) }}")
                k += 2
            else:
                valid = False
                break
        if not valid:
            continue

        # If a preceding line copied `ctor_ref` into a register (`rK = ctor_ref`),
        # include `rK =` in the assignment chain since V8's DefineClass mutates that
        # register's constructor object in place.
        extra_regs = []
        for back in range(max(0, i - 4), i):
            m_prev = re.match(rf"^\s*(r\d+)\s*=\s*{re.escape(ctor_ref)}$", visible[back].decompiled)
            if m_prev and m_prev.group(1) not in extra_regs:
                extra_regs.append(m_prev.group(1))

        ext_clause = f" extends {super_ref}" if has_super else ""
        name_part = f" {cls_name}" if cls_name else ""
        lhs_parts = ["ACCU"]
        if lhs_reg and lhs_reg != "ACCU":
            lhs_parts.append(lhs_reg)
        for er in extra_regs:
            if er not in lhs_parts:
                lhs_parts.append(er)
        lhs_parts.append(ctor_ref)
        lhs_prefix = " = ".join(lhs_parts) + " = "
        body_str = "\n".join(members)
        line.decompiled = (
            f"{indent}const {ctor_alias} = {ctor_ref}\n"
            f"{indent}{lhs_prefix}class{name_part}{ext_clause}\n"
            f"{indent}{{\n{body_str}\n{indent}}}"
        )


def _reconstruct_async_await(code):
    """Strip V8's `_AsyncFunctionEnter` / `_GeneratorGetResumeMode` / implicit
    outer `try { ... } catch {}` boilerplate from `async` functions.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    if n < 5:
        return

    # 1. Collapse per-`await` resume-mode throw guards:
    #    `rRes = await expr`
    #    `rMode = _GeneratorGetResumeMode(rGen)`
    #    `if (rMode !== 0) { throw rRes }`  (or `if (!(rMode === 0)) { throw rRes }`)
    #    `rDest = rRes`  (optional)
    gen_regs = set()
    i = 0
    while i < n:
        m_aw = re.match(r"^(\s*)(r\d+)\s*=\s*await\s+(.+)$", visible[i].decompiled)
        if not m_aw or i + 5 >= n:
            i += 1
            continue
        indent, r_res, aw_expr = m_aw.groups()
        m_gm = re.match(r"^\s*(r\d+)\s*=\s*_GeneratorGetResumeMode\((r\d+)\)$", visible[i + 1].decompiled)
        if not m_gm:
            i += 1
            continue
        r_mode, r_gen = m_gm.groups()
        if_pos = i + 2
        if if_pos < n and visible[if_pos].decompiled.strip() in (f"ACCU = ({r_mode} === 0)", f"ACCU = {r_mode}"):
            if_pos += 1
        if if_pos + 3 >= n:
            i += 1
            continue
        if_s = visible[if_pos].decompiled.strip()
        if (
            if_s in (f"if ({r_mode} !== 0)", f"if (!({r_mode} === 0))", f"if (({r_mode} !== 0))")
            and visible[if_pos + 1].decompiled.strip() == "{"
            and visible[if_pos + 2].decompiled.strip() == f"throw {r_res}"
            and visible[if_pos + 3].decompiled.strip() == "}"
        ):
            gen_regs.add(r_gen)
            # Hide preceding `rN = r_gen` move right before `await` (V8's _AsyncFunctionAwait receiver)
            if i > 0 and visible[i - 1].visible and re.match(rf"^\s*r\d+\s*=\s*{re.escape(r_gen)}$", visible[i - 1].decompiled):
                visible[i - 1].visible = False
            after_guard = if_pos + 4
            for k in range(i + 1, after_guard):
                visible[k].visible = False
            # Fold immediate `rDest = rRes` if `rRes` is dead after
            if after_guard < n:
                m_mv = re.match(rf"^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*{re.escape(r_res)}$", visible[after_guard].decompiled)
                if m_mv and _is_reg_dead_after(visible, r_res, after_guard + 1):
                    visible[i].decompiled = f"{indent}{m_mv.group(1)} = await {aw_expr}"
                    visible[after_guard].visible = False
                    i = after_guard + 1
                    continue
            # If `rRes` is dead after, emit bare `await expr`
            if _is_reg_dead_after(visible, r_res, after_guard):
                visible[i].decompiled = f"{indent}await {aw_expr}"
            i = after_guard
            continue
        i += 1

    # 2. Unwrap V8's implicit outer async `try { ... } catch {} rN = ACCU; return rN`
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    if n < 6 or visible[0].decompiled.strip() != "{":
        return
    has_async_enter = any("_AsyncFunctionEnter" in (l.v8_instruction or "") for l in code)
    if not (has_async_enter or gen_regs):
        return

    try_idx = None
    for k in range(1, min(8, n)):
        s = visible[k].decompiled.strip()
        if s == "try":
            try_idx = k
            break
        if not (
            re.match(r"^r\d+\s*=\s*(?:_closure|this|ACCU|Scope\[\d+\])$", s)
            or s.startswith("ACCU = _AsyncFunctionEnter")
        ):
            break

    if try_idx is None or try_idx + 2 >= n or visible[try_idx + 1].decompiled.strip() != "{":
        return
    try_close = _find_matching_brace(visible, try_idx + 1)
    if try_close is None or try_close + 1 >= n:
        return
    # Verify everything after `try_close` is just V8's async reject epilogue + `}`
    ep_lines = [visible[k].decompiled.strip() for k in range(try_close + 1, n - 1)]
    if not ep_lines or not ep_lines[0].startswith("catch"):
        return
    # Check that epilogue has only `catch {}` / `rN = ACCU` / `ACCU = undefined` / `rN = rGen` / `return ...`
    ep_ok = all(
        s == "catch {}"
        or s == "ACCU = undefined"
        or re.match(r"^r\d+\s*=\s*(?:ACCU|r\d+)$", s)
        or re.match(r"^return\s+(?:r\d+|ACCU)$", s)
        for s in ep_lines
    )
    if not ep_ok:
        return

    # Hide prologue, outer try/catch/epilogue, and dedent body by 1 tab
    for k in range(1, try_idx + 2):
        visible[k].visible = False
    for k in range(try_close, n - 1):
        visible[k].visible = False
    # Also hide any dead `rN = rGen` moves right before `return ...` inside the async body
    for k in range(try_idx + 2, try_close):
        if visible[k].decompiled.startswith("\t"):
            visible[k].decompiled = visible[k].decompiled[1:]
        if gen_regs and k + 1 < try_close and visible[k + 1].decompiled.strip().startswith("return "):
            m_gm = re.match(r"^\s*(r\d+)\s*=\s*(r\d+)$", visible[k].decompiled)
            if m_gm and m_gm.group(2) in gen_regs and m_gm.group(1) not in visible[k + 1].decompiled:
                visible[k].visible = False


def _match_generator_resume_switch(visible, sw_idx, r_gen, r_res):
    """Match V8's generator resume switch:
        switch (_GeneratorGetResumeMode(rGen))
        {
            default: { throw rRes }
            case (1): { return rRes }
            case (0): {}
            ...hoisted...
        }
    Returns `(hoist_start, sw_close)` or `(None, None)`.
    """
    n = len(visible)
    if sw_idx + 10 >= n:
        return None, None
    if visible[sw_idx].decompiled.strip() != f"switch (_GeneratorGetResumeMode({r_gen}))":
        return None, None
    if visible[sw_idx + 1].decompiled.strip() != "{":
        return None, None
    sw_close = _find_matching_brace(visible, sw_idx + 1)
    if sw_close is None or sw_close < sw_idx + 10:
        return None, None

    pos = sw_idx + 2
    def _consume(expected_s):
        nonlocal pos
        if pos < sw_close and visible[pos].decompiled.strip() == expected_s:
            pos += 1
            return True
        return False

    if not (_consume("default:") and _consume("{")):
        return None, None
    _consume(f"ACCU = {r_res}")
    if not (_consume(f"throw {r_res}") and _consume("}")):
        return None, None
    if not (_consume("case (1):") and _consume("{")):
        return None, None
    _consume(f"ACCU = {r_res}")
    if not (_consume(f"return {r_res}") and _consume("}")):
        return None, None
    if not (_consume("case (0):") and _consume("{}")):
        return None, None
    return pos, sw_close


def _reconstruct_generator_yield(code):
    """Collapse V8's `_CreateJSGeneratorObject`, `_CreateIterResultObject`, and
    `switch (_GeneratorGetResumeMode(...))` boilerplate into clean `yield` expressions.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    if n < 10:
        return

    # Find generator object register `rGen = _CreateJSGeneratorObject(_closure, this)`
    gen_idx = None
    r_gen = None
    for idx in range(1, min(10, n)):
        m = re.match(r"^\s*(r\d+)\s*=\s*_CreateJSGeneratorObject\(", visible[idx].decompiled)
        if m:
            gen_idx = idx
            r_gen = m.group(1)
            break
    if gen_idx is None:
        return

    # 1. Strip initial suspend switch right after `_CreateJSGeneratorObject`
    sw_idx = None
    r_res_init = None
    for k in range(gen_idx + 1, min(gen_idx + 8, n)):
        s = visible[k].decompiled.strip()
        m_mv = re.match(rf"^(r\d+)\s*=\s*{re.escape(r_gen)}$", s)
        if m_mv:
            r_res_init = m_mv.group(1)
            continue
        if s == f"switch (_GeneratorGetResumeMode({r_gen}))":
            sw_idx = k
            break
    if sw_idx is not None and r_res_init is not None:
        hoist_start, sw_close = _match_generator_resume_switch(visible, sw_idx, r_gen, r_res_init)
        if hoist_start is not None:
            visible[gen_idx].visible = False
            for k in range(gen_idx + 1, sw_idx):
                if visible[k].decompiled.strip() == f"{r_res_init} = {r_gen}":
                    visible[k].visible = False
            for k in range(sw_idx, hoist_start):
                visible[k].visible = False
            visible[sw_close].visible = False
            for k in range(hoist_start, sw_close):
                if visible[k].decompiled.startswith("\t"):
                    visible[k].decompiled = visible[k].decompiled[1:]

    # 2. Collapse each `rRes = _CreateIterResultObject(val, false)` + resume switch into `yield val`
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    i = 0
    while i < n:
        m_y = re.match(r"^(\s*)(r\d+)\s*=\s*_CreateIterResultObject\((.+),\s*false\)$", visible[i].decompiled)
        if not m_y:
            i += 1
            continue
        indent, r_res, val_expr = m_y.groups()
        val_expr = val_expr.strip()
        sw_pos = i + 1
        if sw_pos < n and visible[sw_pos].decompiled.strip() == f"ACCU = _GeneratorGetResumeMode({r_gen})":
            sw_pos += 1
        if sw_pos >= n:
            i += 1
            continue
        hoist_start, sw_close = _match_generator_resume_switch(visible, sw_pos, r_gen, r_res)
        if hoist_start is None:
            i += 1
            continue

        # Inline preceding `rVal = expr` if `val_expr` is `r_res` (e.g. `r6 = (r5 * 2); r6 = _CreateIterResultObject(r6, false)`)
        if i > 0 and visible[i - 1].visible and val_expr == r_res:
            m_prev = re.match(rf"^\s*{re.escape(r_res)}\s*=\s*(.+)$", visible[i - 1].decompiled)
            if m_prev:
                val_expr = m_prev.group(1).strip()
                visible[i - 1].visible = False

        # Hide ACCU + switch boilerplate and dedent hoisted lines
        for k in range(i + 1, hoist_start):
            visible[k].visible = False
        visible[sw_close].visible = False
        for k in range(hoist_start, sw_close):
            if visible[k].decompiled.startswith("\t"):
                visible[k].decompiled = visible[k].decompiled[1:]

        # Check if `r_res` is used after the yield
        r_res_re = re.compile(rf"\b{re.escape(r_res)}\b")
        used_after = any(
            visible[k].visible and r_res_re.search(visible[k].decompiled)
            for k in range(hoist_start, n)
        )
        if used_after:
            visible[i].decompiled = f"{indent}{r_res} = yield {val_expr}"
        else:
            visible[i].decompiled = f"{indent}yield {val_expr}"
        i = hoist_start


    # 3. Clean `ACCU = rX; rX = (ACCU + 1)` left behind after hoisting out of resume switch
    visible = [l for l in code if l.visible and l.decompiled]
    for k in range(len(visible) - 1):
        m_a = re.match(r"^\s*ACCU\s*=\s*(r\d+)$", visible[k].decompiled)
        if m_a:
            rg = m_a.group(1)
            nxt = visible[k + 1].decompiled
            if re.match(rf"^\s*{re.escape(rg)}\s*=\s*\(ACCU\s*([+-])\s*1\)$", nxt):
                visible[k + 1].decompiled = nxt.replace("(ACCU ", f"({rg} ", 1)
                visible[k].visible = False


def _escape_template_chunk(raw_json_str):
    """Unescape a double-quoted JS string literal and escape it for a template literal."""
    try:
        s = json.loads(raw_json_str)
    except ValueError:
        return None
    s = (
        s.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("${", "\\${")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )
    return s


def _parse_template_atom(expr):
    """Parse a template piece: either a double-quoted literal or `String(inner)`."""
    expr = expr.strip()
    if expr.startswith('"') and expr.endswith('"') and len(expr) >= 2:
        chunk = _escape_template_chunk(expr)
        if chunk is not None:
            return ("lit", chunk)
    if expr.startswith("String(") and expr.endswith(")") and _has_balanced_parens(expr[7:-1]):
        return ("expr", expr[7:-1].strip())
    return None


def _split_top_level_plus(expr):
    """Split `(a + b)` on a single top-level `+` outside quotes and parens."""
    expr = expr.strip()
    if not (expr.startswith("(") and expr.endswith(")")):
        return None
    inner = expr[1:-1]
    depth = 0
    in_quote = None
    plus_pos = None
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return None
        elif ch == "+" and depth == 0:
            if plus_pos is not None:
                return None
            plus_pos = i
        i += 1
    if plus_pos is None or depth != 0:
        return None
    return inner[:plus_pos].strip(), inner[plus_pos + 1:].strip()


def _reconstruct_template_literals(code):
    """Collapse V8 template literal `String(...)` + `+`/`+=` chains into `` `...${x}...` ``."""
    visible = [l for l in code if l.visible and l.decompiled]
    i = 0
    n = len(visible)
    while i < n:
        m = re.match(r"^(\s*)(ACCU|r\d+)\s*=\s*(.+)$", visible[i].decompiled)
        if not m:
            i += 1
            continue
        indent, cur_reg, rhs = m.groups()
        pair = _split_top_level_plus(rhs)
        if pair:
            a1 = _parse_template_atom(pair[0])
            a2 = _parse_template_atom(pair[1])
            if not (a1 and a2):
                i += 1
                continue
            pieces = [a1, a2]
        else:
            # Also handle templates starting with `${expr}...` (`rK = String(x); rK += "..."`)
            a1 = _parse_template_atom(rhs)
            if not a1 or a1[0] != "expr":
                i += 1
                continue
            pieces = [a1]
        # Must contain at least one `String(...)` interpolation (V8's template-literal fingerprint)
        has_interp = any(kind == "expr" for kind, _ in pieces)

        j = i + 1
        final_lhs = cur_reg
        is_return = False
        while j < n:
            nxt_s = visible[j].decompiled.strip()
            # `cur_reg += atom`
            if nxt_s.startswith(f"{cur_reg} += "):
                atom = _parse_template_atom(nxt_s[len(f"{cur_reg} += "):])
                if atom:
                    pieces.append(atom)
                    has_interp = has_interp or atom[0] == "expr"
                    j += 1
                    continue
            # `next_reg = (cur_reg + atom)` when `cur_reg` is dead after
            m_next = re.match(r"^([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(.+)$", nxt_s)
            if m_next:
                n_lhs, n_rhs = m_next.groups()
                np = _split_top_level_plus(n_rhs)
                if np and np[0] == cur_reg:
                    atom = _parse_template_atom(np[1])
                    if atom and (n_lhs == cur_reg or _is_reg_dead_after(visible, cur_reg, j + 1)):
                        pieces.append(atom)
                        has_interp = has_interp or atom[0] == "expr"
                        cur_reg = n_lhs
                        final_lhs = n_lhs
                        j += 1
                        continue
            # `return (cur_reg + atom)` when `cur_reg` is dead after
            if nxt_s.startswith("return "):
                np = _split_top_level_plus(nxt_s[len("return "):])
                if np and np[0] == cur_reg:
                    atom = _parse_template_atom(np[1])
                    if atom:
                        pieces.append(atom)
                        has_interp = has_interp or atom[0] == "expr"
                        is_return = True
                        j += 1
                        break
            break

        if not has_interp or not any(kind == "lit" for kind, _ in pieces):
            i += 1
            continue

        tpl_body = "".join(val if kind == "lit" else f"${{{val}}}" for kind, val in pieces)
        tpl = f"`{tpl_body}`"
        for k in range(i + 1, j):
            visible[k].visible = False
        if is_return:
            visible[i].decompiled = f"{indent}return {tpl}"
        else:
            visible[i].decompiled = f"{indent}{final_lhs} = {tpl}"
        i = j


_SIMPLE_DEFAULT_VAL_RE = re.compile(
    r"^(?:\{\}|\[\]|true|false|null|-?\d+(?:\.\d+)?|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')$"
)


def _lift_rest_and_default_params(code, sfi):
    """Lift top-of-function `CreateRestParameter` (`rK = [...arguments]`) into
    `...rK` in the function header, and simple default parameter guards
    (`rK = (aN == undefined ? defVal : aN)`) into `aN = defVal`.
    """
    if sfi is None:
        return
    visible = [l for l in code if l.visible and l.decompiled]
    if len(visible) < 3 or visible[0].decompiled.strip() != "{":
        return

    param_count = max(0, int(getattr(sfi, "argument_count", 1) or 1) - 1)
    valid_params = {f"a{idx}" for idx in range(param_count)}

    for idx in range(1, min(10, len(visible))):
        line = visible[idx]
        s = line.decompiled.strip()
        if _CTRL_BOUNDARY_RE.match(s):
            break

        # 1. Rest parameter: `rK = [...arguments]`
        m_rest = re.match(r"^(r\d+)\s*=\s*\[\.\.\.arguments\]$", s)
        if m_rest and getattr(sfi, "rest_param", None) is None:
            r_rest = m_rest.group(1)
            sfi.rest_param = r_rest
            line.visible = False
            # Also fold immediate `r2 = r_rest` if `r_rest` is otherwise unused
            if idx + 1 < len(visible):
                m_cp = re.match(rf"^(r\d+)\s*=\s*{re.escape(r_rest)}$", visible[idx + 1].decompiled.strip())
                if m_cp and _is_reg_dead_after(visible, r_rest, idx + 2):
                    sfi.rest_param = m_cp.group(1)
                    visible[idx + 1].visible = False
            continue

        # 2. Default parameter: `aN = (aN == undefined ? def : aN)` or `rK = (aN == undefined ? def : aN)`
        m_def = re.match(r"^(a\d+|r\d+)\s*=\s*\((a\d+)\s*==\s*undefined\s*\?\s*(.+?)\s*:\s*\2\)$", s)
        if m_def:
            lhs, param, def_val = m_def.groups()
            def_val = def_val.strip()
            if param not in valid_params or param in sfi.default_params or not _SIMPLE_DEFAULT_VAL_RE.match(def_val):
                continue
            if lhs == param:
                sfi.default_params[param] = def_val
                line.visible = False
            else:
                # Only lift `rK = (aN == undefined ? def : aN)` when `aN` is not used anywhere else
                # and `rK` is not reassigned elsewhere.
                param_re = re.compile(rf"\b{re.escape(param)}\b")
                reg_write_re = re.compile(
                    rf"(?:^|\W)(?:{re.escape(lhs)}\s*(?:[+\-*/%&|^]?=(?!=)|\+\+|--)|(?:\+\+|--)\s*{re.escape(lhs)}\b)"
                )
                if not any(param_re.search(visible[k].decompiled) for k in range(1, len(visible)) if k != idx) and not any(
                    reg_write_re.search(visible[k].decompiled) for k in range(1, len(visible)) if k != idx
                ):
                    sfi.default_params[param] = def_val
                    line.visible = False
                    lhs_re = re.compile(rf"\b{re.escape(lhs)}\b")
                    for k in range(idx + 1, len(visible)):
                        if visible[k].visible and lhs in visible[k].decompiled:
                            visible[k].decompiled = lhs_re.sub(param, visible[k].decompiled)
            continue

        # 2b. Inline default parameter expression `(aN == undefined ? def : aN)` on first use
        #     (e.g. `r4 = ((a1 == undefined ? {} : a1)?.prefix) ?? "item"` -> `a1 = {}` in header + `r4 = a1?.prefix ?? "item"`)
        m_inl = re.search(r"\(\s*(a\d+)\s*==\s*undefined\s*\?\s*([^?:()]+?)\s*:\s*\1\s*\)", s)
        if m_inl:
            param, def_val = m_inl.group(1), m_inl.group(2).strip()
            if param in valid_params and param not in sfi.default_params and _SIMPLE_DEFAULT_VAL_RE.match(def_val):
                param_re = re.compile(rf"\b{re.escape(param)}\b")
                # Safe when `param` is not read before this line and not mutated anywhere
                used_earlier = any(param_re.search(visible[k].decompiled) for k in range(1, idx))
                if not used_earlier:
                    sfi.default_params[param] = def_val
                    new_line = line.decompiled.replace(m_inl.group(0), param, 1)
                    # Clean `((a1?.prefix))` -> `a1?.prefix` if wrapping parens are now redundant
                    new_line = re.sub(rf"\(({re.escape(param)}\?\.[^()]+)\)", r"\1", new_line)
                    line.decompiled = new_line


_STANDALONE_CALL_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$.\[\]]*\([^;]*\)$")


def _strip_dead_accu_call_lhs(code):
    """Turn `ACCU = obj.method(...)` into `obj.method(...)` when `ACCU` is dead after."""
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    for i in range(n):
        m = re.match(r"^(\s*)ACCU\s*=\s*(.+)$", visible[i].decompiled)
        if not m:
            continue
        indent, rhs = m.groups()
        rhs = rhs.strip()
        if _STANDALONE_CALL_RE.match(rhs) and _is_accu_dead_from(visible, i + 1):
            visible[i].decompiled = f"{indent}{rhs}"


_CALL_CHAIN_DEF_RE = re.compile(r"^(\s*)(r\d+)\s*=\s*([A-Za-z_$][A-Za-z0-9_$.\[\]]*\([^;]*\))$")
_DECL_REG_RE = re.compile(r"\b(r\d+)\b")
_DECL_FOR_RE = re.compile(r"^for\s*\((r\d+)\s*=\s*([^;]+);([^;]+);([^)]+)\)$")
_DECL_FOR_IO_RE = re.compile(r"^for\s*\((r\d+)\s+(of|in)\s+(.+)\)$")
_DECL_DESTR_RE = re.compile(r"^;?\[([^\]]+)\]\s*=\s*(.+)$")
_DECL_DESTR_PART_RE = re.compile(r"^(r\d+)(?:\s*=\s*.+)?$")
_DECL_ASSIGN_RE = re.compile(r"^(r\d+)\s*=\s*(.+)$")
_DECL_CHAIN_RE = re.compile(r"^(?:ACCU|r\d+|func_)\s*=")


def _inline_single_use_call_chains(code):
    """Inline a single-use call result `rK = call(...)` into the immediately
    following single-argument call `fn(rK)` / `obj.method(rK)` or chained method
    call `lhs = rK.method(...)` when `rK` is dead after and evaluation order is preserved.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    for i in range(n - 1):
        if not visible[i].visible:
            continue
        line_i = visible[i].decompiled
        if "(" not in line_i or "=" not in line_i or "\n" in line_i:
            continue
        m = _CALL_CHAIN_DEF_RE.match(line_i)
        if not m:
            continue
        _, reg, call_rhs = m.groups()
        nxt = visible[i + 1].decompiled
        if reg not in nxt or "\n" in nxt:
            continue
        call_rhs = call_rhs.strip()
        if len(nxt) + len(call_rhs) > 110 or not _has_balanced_parens(call_rhs):
            continue
        reg_re = re.compile(rf"\b{re.escape(reg)}\b")
        if reg in call_rhs and reg_re.search(call_rhs):
            continue
        if len(reg_re.findall(nxt)) != 1:
            continue
        if not _is_reg_dead_after(visible, reg, i + 2):
            continue

        # Case A: `obj.method(rK)` / `lhs = obj.method(rK)` / `return obj.method(rK)` (single arg)
        m_arg = re.match(
            rf"^(\s*(?:(?:[A-Za-z_$][A-Za-z0-9_$.\[\]]*\s*=\s*)|return\s+)?[A-Za-z_$][A-Za-z0-9_$.\[\]]*\(){re.escape(reg)}(\))$",
            nxt,
        )
        if m_arg:
            visible[i + 1].decompiled = f"{m_arg.group(1)}{call_rhs}{m_arg.group(2)}"
            visible[i].visible = False
            continue

        # Case B: `[lhs = | return ]rK.method(...)` (fluent method chain)
        m_chain = re.match(
            rf"^(\s*(?:(?:[A-Za-z_$][A-Za-z0-9_$.\[\]]*\s*=\s*)|return\s+)?){re.escape(reg)}(\.[A-Za-z_$][A-Za-z0-9_$]*\(.*\))$",
            nxt,
        )
        if m_chain:
            visible[i + 1].decompiled = f"{m_chain.group(1)}{call_rhs}{m_chain.group(2)}"
            visible[i].visible = False


def _is_reg_written_in_line(reg, text):
    """Return True if `reg` is assigned or mutated on `text`."""
    if "=" not in text and "++" not in text and "--" not in text and "for " not in text and "for(" not in text:
        return False
    if re.search(
        rf"(?:^|\W)(?:{re.escape(reg)}\s*(?:(?:>>>|>>|<<|[+\-*/%&|^])?=(?!=)|\+\+|--)|(?:\+\+|--)\s*{re.escape(reg)}\b)",
        text,
    ):
        return True
    if "[" in text and re.search(rf";?\[[^\]]*\b{re.escape(reg)}\b[^\]]*\]\s*=", text):
        return True
    if "for" in text and re.search(rf"\bfor\s*\(\s*(?:(?:const|let|var)\s+)?{re.escape(reg)}\s+(?:in|of)\b", text):
        return True
    return False


def _synthesize_declarations(code, sfi=None):
    """Add idiomatic `const` / `let` declarations to block-local registers `r0..rN`.

    Soundness invariants:
    - Only declares `rK` at its FIRST occurrence in the entire function.
    - Every occurrence of `rK` in the function must lie inside `def_block` (or a child
      block of `def_block`), so `const`/`let` can never cause a `ReferenceError` outside.
    - Uses `const` iff `rK` is never written/mutated after its declaration; otherwise `let`.
    - Handles `for (let rI = ...; ...; ...)`, `for (const/let rX of/in ...)`,
      `const/let rK = ...`, and `const/let [rA, rB] = ...` (dropping the `;` ASI guard).
    - Records declared registers on `sfi.declared_regs` so `--runnable` mode omits them
      from its top-of-function `var ...;` header.
    """
    visible = [l for l in code if l.visible and l.decompiled]
    n = len(visible)
    if n < 3 or visible[0].decompiled.strip() != "{":
        return

    # 1. Compute block path for every visible line, and track which blocks are `switch` bodies
    block_paths = [None] * n
    switch_blocks = set()
    stack = [0]
    cur_tuple = (0,)
    next_id = 1
    for i, line in enumerate(visible):
        s = line.decompiled.strip()
        if s == "{":
            if i == 0:
                block_paths[i] = cur_tuple
            else:
                prev_s = visible[i - 1].decompiled.strip()
                bid = next_id
                next_id += 1
                stack.append(bid)
                cur_tuple = tuple(stack)
                if prev_s.startswith("switch ") or prev_s.startswith("switch("):
                    switch_blocks.add(bid)
                block_paths[i] = cur_tuple
        elif s == "}" or s.startswith("} while"):
            if len(stack) > 1:
                stack.pop()
                cur_tuple = tuple(stack)
            # `} while (cond)` evaluates `cond` in the enclosing parent scope
            block_paths[i] = cur_tuple
        else:
            block_paths[i] = cur_tuple

    # 2. Index every occurrence of every `r\d+` register across the function
    reg_uses = {}
    for i, line in enumerate(visible):
        dec = line.decompiled
        if "r" not in dec:
            continue
        for m in _DECL_REG_RE.finditer(dec):
            reg = m.group(1)
            lst = reg_uses.get(reg)
            if lst is None:
                reg_uses[reg] = [i]
            else:
                lst.append(i)

    rest_param = getattr(sfi, "rest_param", None) if sfi is not None else None
    declared = set()

    for i, line in enumerate(visible):
        text = line.decompiled
        if "\n" in text:
            continue
        s = text.strip()
        if not s or (s[0] not in ("r", "f", ";", "[")):
            continue
        cur_path = block_paths[i]

        # Skip lines directly inside a `switch` body (all cases share one block scope)
        if cur_path and cur_path[-1] in switch_blocks:
            continue

        indent = text[:len(text) - len(text.lstrip())]

        # Case A: `for (rI = init; cond; upd)` -> `for (let rI = init; cond; upd)`
        if s.startswith("for"):
            m_for = _DECL_FOR_RE.match(s)
            if m_for and i + 1 < n and visible[i + 1].decompiled.strip() == "{":
                reg, init_expr, cond_expr, upd_expr = m_for.groups()
                if reg in declared or reg == rest_param:
                    continue
                close_idx = _find_matching_brace(visible, i + 1)
                if close_idx is None:
                    continue
                uses = reg_uses.get(reg, ())
                if (
                    uses
                    and uses[0] == i
                    and all(i <= u <= close_idx for u in uses)
                    and not (reg in init_expr and re.search(rf"\b{re.escape(reg)}\b", init_expr))
                ):
                    line.decompiled = f"{indent}for (let {reg} = {init_expr};{cond_expr};{upd_expr})"
                    declared.add(reg)
                continue

            # Case B: `for (rX of iter)` / `for (rX in obj)` -> `for (const/let rX of/in ...)`
            m_for_io = _DECL_FOR_IO_RE.match(s)
            if m_for_io and i + 1 < n and visible[i + 1].decompiled.strip() == "{":
                reg, kw, target_expr = m_for_io.groups()
                if reg in declared or reg == rest_param:
                    continue
                close_idx = _find_matching_brace(visible, i + 1)
                if close_idx is None:
                    continue
                uses = reg_uses.get(reg, ())
                if (
                    uses
                    and uses[0] == i
                    and all(i <= u <= close_idx for u in uses)
                    and not (reg in target_expr and re.search(rf"\b{re.escape(reg)}\b", target_expr))
                ):
                    mutated = any(_is_reg_written_in_line(reg, visible[u].decompiled) for u in uses if u > i)
                    decl_kw = "let" if mutated else "const"
                    line.decompiled = f"{indent}for ({decl_kw} {reg} {kw} {target_expr})"
                    declared.add(reg)
                continue
            continue

        # Case C: Destructuring `;[rA, rB = def, ...] = rhs` -> `const/let [rA, rB = def, ...] = rhs`
        if s[0] in (";", "["):
            m_destr = _DECL_DESTR_RE.match(s)
            if m_destr:
                targets_str, rhs = m_destr.groups()
                parts = [p.strip() for p in targets_str.split(",")]
                regs_in_destr = []
                all_ok = True
                cur_len = len(cur_path)
                for p in parts:
                    m_t = _DECL_DESTR_PART_RE.match(p)
                    if not m_t:
                        all_ok = False
                        break
                    r_t = m_t.group(1)
                    if r_t in declared or r_t == rest_param or r_t in regs_in_destr:
                        all_ok = False
                        break
                    uses = reg_uses.get(r_t, ())
                    if (
                        not uses
                        or uses[0] != i
                        or (r_t in rhs and re.search(rf"\b{re.escape(r_t)}\b", rhs))
                        or not all(block_paths[u][:cur_len] == cur_path for u in uses)
                    ):
                        all_ok = False
                        break
                    regs_in_destr.append(r_t)
                if all_ok and regs_in_destr:
                    any_mutated = any(
                        _is_reg_written_in_line(r_t, visible[u].decompiled)
                        for r_t in regs_in_destr
                        for u in reg_uses[r_t]
                        if u > i
                    )
                    decl_kw = "let" if any_mutated else "const"
                    line.decompiled = f"{indent}{decl_kw} [{targets_str}] = {rhs}"
                    declared.update(regs_in_destr)
            continue

        # Case D: Simple assignment `rK = rhs` -> `const/let rK = rhs`
        if "=" not in s:
            continue
        m_as = _DECL_ASSIGN_RE.match(s)
        if m_as:
            reg, rhs = m_as.groups()
            if reg in declared or reg == rest_param:
                continue
            # Never declare chained assignments (`r1 = r2 = ...` or `r1 = class ...`)
            if "=" in rhs and _DECL_CHAIN_RE.match(rhs):
                continue
            uses = reg_uses.get(reg, ())
            cur_len = len(cur_path)
            if (
                uses
                and uses[0] == i
                and not (reg in rhs and re.search(rf"\b{re.escape(reg)}\b", rhs))
                and all(block_paths[u][:cur_len] == cur_path for u in uses)
            ):
                mutated = any(_is_reg_written_in_line(reg, visible[u].decompiled) for u in uses if u > i)
                decl_kw = "let" if mutated else "const"
                line.decompiled = f"{indent}{decl_kw} {reg} = {rhs}"
                declared.add(reg)

    if sfi is not None:
        sfi.declared_regs = declared


def apply_idiomatic_passes(code, sfi=None):
    """Run all semantics-preserving readability passes on a function's CodeLine list."""
    if not code:
        return
    _simplify_bracketed_properties(code)
    _reconstruct_for_of_loops(code)
    _reconstruct_array_destructuring(code)
    _reconstruct_for_in_loops(code)
    _reconstruct_async_await(code)
    _reconstruct_generator_yield(code)
    _reconstruct_for_loops(code)
    _reconstruct_while_loops(code)
    _reconstruct_define_class(code)
    _hydrate_literals(code)
    _simplify_negated_comparisons(code)
    _inline_single_use_staging_regs(code)
    _reconstruct_template_literals(code)
    _reconstruct_optional_chaining_and_ternary(code)
    _reconstruct_optional_chaining_and_ternary(code)
    _reconstruct_short_circuit_assign(code)
    _eliminate_dead_accu_around_if(code)
    _strip_dead_accu_call_lhs(code)
    _simplify_compound_assignments(code)
    _simplify_negated_comparisons(code)
    _eliminate_param_aliases(code)
    _inline_single_use_staging_regs(code)
    _inline_single_use_call_chains(code)
    _fold_assign_then_return_or_await(code)
    _eliminate_dead_scope_saves(code)
    _collapse_else_if(code)
    _eliminate_dead_stores(code)
    _lift_rest_and_default_params(code, sfi)
    _strip_redundant_outer_parens(code)
    _strip_trailing_return_undefined(code)
    _synthesize_declarations(code, sfi)
