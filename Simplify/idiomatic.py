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


def apply_idiomatic_passes(code):
    """Run all semantics-preserving readability passes on a function's CodeLine list."""
    if not code:
        return
    _reconstruct_for_of_loops(code)
    _reconstruct_for_loops(code)
    _reconstruct_define_class(code)
    _eliminate_dead_stores(code)
