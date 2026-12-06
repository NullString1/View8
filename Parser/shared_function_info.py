from Translate.translate import translate_bytecode
from Translate.jump_blocks import CodeLine
from Simplify.simplify import simplify_translated_bytecode

import json
import re
import pickle
from typing import Dict, List, Optional, Union

###

class GlobalVars:
    _STRING_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
    _FUNC_RE = re.compile(r'\b(func_([A-Za-z0-9_$]+)_0x[0-9a-fA-F]+)\b')

    def __init__(self):
        self.strings_set = None
        self.funcs_map = None

    def parse(self, value) -> bool:
        is_parsed = False

        strings = set(self._STRING_RE.findall(value))
        funcs = list(self._FUNC_RE.finditer(value))

        if strings:
            is_parsed = True
            self.strings_set = (self.strings_set or set())
            self.strings_set.update(strings)

        if funcs:
            is_parsed = True
            self.funcs_map = (self.funcs_map or {})

            for match in funcs:
                full_name = match.group(1)
                short_name = match.group(2)
                self.funcs_map[short_name] = full_name

        return is_parsed
     
    def is_filled(self) -> bool:
        if self.strings_set or self.funcs_map:
            return True
        return False

    def has_value(self, value) -> bool:
        if self.strings_set is not None:
            val = value.strip('"')
            if (value in self.strings_set or val in self.strings_set):
                return True
        if self.funcs_map is not None:
            if value in self.funcs_map.keys():
                return True
        return False
    
    def resolve_global_name(self, value) -> Optional[str]:

        def _is_string(value):
            if value.startswith('"') and value.endswith('"'):
                return True
            return False

        if not self.is_filled():
            return None

        if not _is_string(value):
            return None

        val = value.strip('"')
        if self.strings_set is not None:
            if (value in self.strings_set or val in self.strings_set):
                return "global_" + val

        if self.funcs_map is not None:
            if val in self.funcs_map:
                return self.funcs_map[val]

        return None    

###

class SharedFunctionInfo:
    def __init__(self):
        self.name = None
        self.declarer = None
        self.function_header = None
        self.argument_count = None
        self.register_count = None
        self.code = None
        self.const_pool = None
        self.exception_table = None
        self.kind = None
        self.visible = True
        self.metadata = None
        self.rest_param = None
        self.default_params = {}
        self.declared_regs = set()

    def is_fully_parsed(self):
        return all(
            value is not None for value in [
                self.argument_count, self.register_count,
                self.const_pool, self.exception_table, self.code
            ]
        )

    def create_function_header(self):
        defaults = getattr(self, "default_params", None) or {}
        param_list = []
        for i in range(int(self.argument_count) - 1):
            pname = f"a{i}"
            if pname in defaults:
                param_list.append(f"{pname} = {defaults[pname]}")
            else:
                param_list.append(pname)
        rest_param = getattr(self, "rest_param", None)
        if rest_param:
            param_list.append(f"...{rest_param}")
        parameters = ', '.join(param_list)
        kind = self.kind
        if kind is None and self.code:
            has_async_gen = any(
                "_CreateJSAsyncGeneratorObject" in (line.v8_instruction or "")
                for line in self.code
            )
            has_gen = any(
                "_CreateJSGeneratorObject" in (line.v8_instruction or "")
                or (line.visible and line.decompiled and re.search(r"\byield\b", line.decompiled))
                for line in self.code
            )
            has_async = any(
                "_AsyncFunctionEnter" in (line.v8_instruction or "")
                or (line.visible and line.decompiled and re.search(r"\bawait\b", line.decompiled))
                for line in self.code
            )
            if has_async_gen or (has_gen and has_async):
                kind = "AsyncGeneratorFunction"
            elif has_gen:
                kind = "GeneratorFunction"
            elif has_async:
                kind = "AsyncFunction"
        is_async = bool(kind and "Async" in kind)
        is_gen = bool(kind and "Generator" in kind)
        if is_async and is_gen:
            return f"async function* {self.name}({parameters})"
        if is_async:
            return f"async function {self.name}({parameters})"
        if is_gen:
            return f"function* {self.name}({parameters})"
        return f"function {self.name}({parameters})"

    def translate_bytecode(self):
        result = translate_bytecode(self.name, self.code, self.exception_table)

        if not isinstance(self.metadata, dict):
            self.metadata = {}

        available = bool(result and result.get("available"))
        self.metadata["jump_target_metadata_available"] = available

        self.metadata.pop("jump_target_metadata_error", None)
        if not available:
            error = result.get("error") if isinstance(result, dict) else None
            if error:
                self.metadata["jump_target_metadata_error"] = error

    def simplify_bytecode(self):
        simplify_translated_bytecode(self, self.code)

    def fill_global_variables(self, global_vars: GlobalVars):
        """
        If the Global Vars were defined anywhere in this function, fill them in and store in the global structure.
        """

        patternDef = re.compile(r'ConstPoolLiteral\[(\d+)\]')

        for obj in self.code:
            line = obj.decompiled
            if "DeclareGlobals(" not in line:
                continue
            match = re.search(patternDef, line.strip())
            if not match:
                continue
            index = int(match.group(1))
            # Ensure const_pool exists and index is within valid bounds; otherwise skip
            if self.const_pool is None or not (0 <= index < len(self.const_pool)):
                continue
            if global_vars.parse(self.const_pool[index]):
                return True
        return False

    def replace_const_pool(self, global_vars: GlobalVars):

        def _replacement(match):
            index = int(match.group(2))
            # Ensure const_pool exists and index is within valid bounds; otherwise leave unchanged
            if self.const_pool is None or not (0 <= index < len(self.const_pool)):
                return match.group(0)  # Leave unchanged

            value = self.const_pool[index]
            if match.group(1) == "ConstPool":  # Not ConstPoolLiteral

                global_symbol = global_vars.resolve_global_name(value)
                if global_symbol:
                    return global_symbol

                if isinstance(value, str) and value.startswith('"') and value.endswith('"'):
                    try:
                        return json.loads(value)
                    except ValueError:
                        return value[1:-1]
                return value.strip('"')
            return value
    
        # Replace /ConstPool[N]/flags with properly unescaped JS regex literals
        def _regex_replacement(match):
            index = int(match.group(1))
            flags = match.group(2)
            if self.const_pool is None or not (0 <= index < len(self.const_pool)):
                return match.group(0)
            value = self.const_pool[index]
            if isinstance(value, str) and value.startswith('"') and value.endswith('"'):
                try:
                    pat = json.loads(value)
                except ValueError:
                    pat = value[1:-1]
            else:
                pat = str(value).strip('"')
            # Escape any unescaped `/` outside character classes so `/pat/flags` parses
            out_chars = []
            escaped = False
            in_class = False
            for ch in pat:
                if escaped:
                    out_chars.append(ch)
                    escaped = False
                elif ch == "\\":
                    out_chars.append(ch)
                    escaped = True
                elif ch == "[":
                    in_class = True
                    out_chars.append(ch)
                elif ch == "]" and in_class:
                    in_class = False
                    out_chars.append(ch)
                elif ch == "/" and not in_class:
                    out_chars.append("\\/")
                else:
                    out_chars.append(ch)
            return f"/{''.join(out_chars) or '(?:)'}/{flags}"

        regex_pattern = r'/ConstPool\[(\d+)\]/([a-z]*)'
        pattern = r'(ConstPoolLiteral|ConstPool)\[(\d+)\]'

        for line in self.code:
            if "ConstPool" not in line.decompiled:
                continue
            if "/ConstPool[" in line.decompiled:
                line.decompiled = re.sub(regex_pattern, _regex_replacement, line.decompiled)
            line.decompiled = re.sub(pattern, _replacement, line.decompiled)

    def clean_decompiled_code(self):
        prop_re = re.compile(r'(\b[a-zA-Z_$][a-zA-Z0-9_$]*)\["([a-zA-Z_$][a-zA-Z0-9_$]*)"\]')
        call_re = re.compile(r"^[a-zA-Z_$][\w$.\[\]]*\(.*\)$")
        visible_lines = [line for line in self.code if line.visible and line.decompiled]
        for idx, line in enumerate(visible_lines):
            text = line.decompiled
            # Replace V8 special register markers with valid JS equivalents
            if "<" in text:
                text = text.replace("<this>", "this").replace("<closure>", "_closure").replace("<new.target>", "new.target")
            # Strip non-JS `mutable ` marker emitted for CreateArray/ObjectLiteral
            # (kept until after normalize.py so literals aren't inlined onto assignment LHS).
            if "mutable " in text:
                text = re.sub(r"\bmutable\s+(?=[\[\{])", "", text)
            # Avoid invalid JS assignment `this = ...` from derived constructor `Star <this>`
            text = re.sub(r"^(\s*)this\s*=\s*", r"\1_this = ", text)
            # Replace obj["prop"] with obj.prop (only on valid JS identifiers, not numbers)
            text = prop_re.sub(r'\1.\2', text)
            # Remove redundant `ACCU = call(...)` ONLY when ACCU is provably dead
            # (unconditionally overwritten or function exits before any read of ACCU).
            stripped = text.strip()
            if stripped.startswith("ACCU = "):
                call_expr = stripped[7:]
                if call_re.match(call_expr):
                    accu_dead = True
                    crossed_ctrl = False
                    for j in range(idx + 1, len(visible_lines)):
                        nxt = visible_lines[j].decompiled.strip()
                        if "ACCU" in nxt:
                            if not crossed_ctrl and nxt.startswith("ACCU = ") and "ACCU" not in nxt[7:]:
                                accu_dead = True
                            else:
                                accu_dead = False
                            break
                        if not crossed_ctrl and (nxt.startswith(("return ", "throw ")) or nxt in ("return", "throw")):
                            accu_dead = True
                            break
                        if nxt in {"{", "}", "break", "continue"} or nxt.startswith(
                            ("if ", "if(", "else", "while", "for", "switch", "try", "catch")
                        ):
                            crossed_ctrl = True
                    if accu_dead:
                        indent = text[:len(text) - len(text.lstrip())]
                        text = indent + call_expr
            line.decompiled = text

        def _paren_balance(expr: str) -> int:
            bal = 0
            quote = None
            esc = False
            for ch in expr:
                if esc:
                    esc = False
                elif quote is not None:
                    if ch == "\\":
                        esc = True
                    elif ch == quote:
                        quote = None
                elif ch in ('"', "'", "`"):
                    quote = ch
                elif ch == "(":
                    bal += 1
                elif ch == ")":
                    bal -= 1
            return bal

        # Fold any statements sandwiched inside a multi-line compound `if ((...`
        # condition into a comma expression on the following `&&`/`||` clause so
        # short-circuit evaluation and JS syntax are both preserved.
        i = 0
        while i < len(visible_lines):
            s = visible_lines[i].decompiled.strip()
            if (
                s.startswith("if ((")
                and not s.endswith((" break", " continue"))
                and _paren_balance(s) > 0
            ):
                pending = []
                j = i + 1
                while j < len(visible_lines):
                    cur = visible_lines[j].decompiled
                    cur_s = cur.strip()
                    if cur_s == "{":
                        break
                    m_op = re.match(r"^(\s*)(&&|\|\|)\s*\((.*)\)$", cur)
                    if m_op:
                        if pending:
                            indent, op, cond = m_op.groups()
                            # Preserve any extra trailing ')' closing the outer `if ((...))`
                            trailing = ""
                            if cond.endswith(")") and cond.count(")") > cond.count("("):
                                trailing = ")"
                                cond = cond[:-1]
                            joined = ", ".join(pending + [cond])
                            visible_lines[j].decompiled = f"{indent}{op} ({joined}){trailing}"
                            pending = []
                    else:
                        pending.append(cur_s)
                        visible_lines[j].visible = False
                    j += 1
                i = j
            i += 1

    def decompile(self, global_vars: GlobalVars):
        from Simplify.idiomatic import apply_idiomatic_passes
        self.translate_bytecode()
        self.simplify_bytecode()
        self.fill_global_variables(global_vars)
        self.replace_const_pool(global_vars)
        self.clean_decompiled_code()
        apply_idiomatic_passes(self.code, sfi=self)

    def export(self, export_v8code=False, export_translated=False, export_decompiled=True):
        export_func = self.create_function_header() + '\n'
        for line in self.code:
            if (not line.visible or not line.decompiled) and not export_v8code and not export_translated:
                continue

            export_line = ""
            if export_v8code:
                export_line += f'{line.line_num:<6}'
                export_line += f'{line.v8_instruction:<50}'
            if export_translated:
                export_line += f'{line.translated:<60}'
            if export_decompiled:
                export_line += f'{line.decompiled}' * line.visible
            if export_line:
                export_func += export_line + '\n'
        return export_func

####

FunctionsBlob = Union[Dict[str, "SharedFunctionInfo"], List["SharedFunctionInfo"]]

# Helper function for serializing multiple functions

RUNNABLE_RUNTIME_SHIM = (
    "const Scope = new Proxy({}, { get(t, k) { return (t[k] ??= []); } });\n"
    "const GetIterator = (x) => {\n"
    "\tconst it = x[Symbol.iterator]();\n"
    "\tif (it && typeof it.next === 'function') it.next = it.next.bind(it);\n"
    "\tif (it && typeof it.return === 'function') it.return = it.return.bind(it);\n"
    "\treturn it;\n"
    "};\n"
    "const ToName = (x) => (typeof x === 'symbol' ? x : String(x));\n"
    "const CreateRestParameter = () => [];\n"
    "const CreatePrivateNameSymbol = (n) => Symbol(n);\n"
    "const CreatePrivateBrandSymbol = (n) => Symbol(n);\n"
    "const class_fields_symbol = Symbol('class_fields');\n"
    "const _closure = {};\n"
    "const FindNonDefaultConstructorOrConstruct = () => [true, undefined];\n"
    "const _getSuperProp = (h, k) => (Object.getPrototypeOf(typeof h === 'function' ? h.prototype : h) || {})[k];\n"
    "const _forInKeys = (o) => { const k = []; for (const x in o) k.push(x); return k; };\n"
    "const _forInPrepare = (k) => [k, k, k.length];\n"
)


_JS_RESERVED_WORDS = {
    "this", "super", "arguments", "new", "default", "class", "function",
    "return", "var", "let", "const", "if", "else", "for", "while", "do",
    "switch", "case", "break", "continue", "try", "catch", "finally",
    "throw", "in", "of", "typeof", "void", "delete", "instanceof",
    "true", "false", "null", "undefined", "await", "yield", "import", "export",
}


def export_nested_functions(
    all_functions: dict,
    export_v8code=False,
    export_translated=False,
    export_decompiled=True,
    runnable=False,
) -> str:
    """Export decompiled functions with child closures hoisted to the top of
    their declaring parent's body.

    When ``runnable=True``, prepends ``RUNNABLE_RUNTIME_SHIM`` and declares
    per-function local registers (``var ACCU, r0, ...;``), ScopeInfo-recovered
    locals, and per-call lexical context arrays (``const _scope_N = [];``) so
    recursive and returned closures execute with true lexical scoping.
    """
    visible_names = [fn for fn in list(all_functions)[::-1] if all_functions[fn].visible]
    visible_set = set(visible_names)

    def _creates_cycle(child: str, parent: str, parent_map: dict) -> bool:
        cur = parent
        while cur is not None:
            if cur == child:
                return True
            cur = parent_map.get(cur)
        return False

    # 1. Assign parent -> child strictly from V8's constant pool (`CreateClosure`),
    #    which records the true lexical declarer (unlike body text calls).
    parent_of = {}
    children_of = {fn: [] for fn in visible_names}
    for parent_name in visible_names:
        parent_sfi = all_functions[parent_name]
        pool = getattr(parent_sfi, "const_pool", None) or []
        for entry in pool:
            if (
                isinstance(entry, str)
                and entry in visible_set
                and entry != parent_name
                and entry not in parent_of
                and not _creates_cycle(entry, parent_name, parent_of)
            ):
                parent_of[entry] = parent_name
                children_of[parent_name].append(entry)

    # 2. Fallback: explicit declarer metadata if not already linked via const_pool
    for fn_name in visible_names:
        if fn_name in parent_of:
            continue
        declarer = getattr(all_functions[fn_name], "declarer", None)
        if (
            declarer in visible_set
            and declarer != fn_name
            and not _creates_cycle(fn_name, declarer, parent_of)
        ):
            parent_of[fn_name] = declarer
            children_of[declarer].append(fn_name)

    emitted = set()

    def _render(fn_name: str, indent_prefix: str = "") -> str:
        if fn_name in emitted:
            return ""
        emitted.add(fn_name)
        sfi = all_functions[fn_name]
        raw = sfi.export(
            export_v8code=export_v8code,
            export_translated=export_translated,
            export_decompiled=export_decompiled,
        )
        raw_lines = raw.splitlines()
        if not raw_lines:
            return ""

        # Render all direct children first (hoisted to top of parent's `{ ... }`)
        child_blocks = []
        for child_name in children_of.get(fn_name, []):
            if child_name not in emitted:
                cb = _render(child_name, indent_prefix + "\t")
                if cb:
                    child_blocks.append(cb)

        # Build local declarations when runnable=True
        local_header_lines = []
        created_ctxs = []
        if runnable:
            own_regs = sorted(set(re.findall(r"\b(?:ACCU|r\d+)\b", raw)))
            scope_vars = set()
            for names in (getattr(sfi, "scope_info_names", None) or {}).values():
                iterable = names.values() if isinstance(names, dict) else names
                for nm in iterable:
                    if isinstance(nm, str) and re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", nm):
                        scope_vars.add(f"_{nm}" if nm in _JS_RESERVED_WORDS else nm)
            # Exclude parameter names `a0..aK`, lifted `...rest`, and regs already
            # declared inline with `const`/`let` in this function's body.
            param_names = {f"a{i}" for i in range(max(0, (sfi.argument_count or 1) - 1))}
            if getattr(sfi, "rest_param", None):
                param_names.add(sfi.rest_param)
            declared_regs = set(getattr(sfi, "declared_regs", None) or ())
            all_locals = sorted((set(own_regs) | scope_vars) - param_names - declared_regs)
            if all_locals:
                local_header_lines.append(f"{indent_prefix}\tvar {', '.join(all_locals)};")
            created_ctxs = list(getattr(sfi, "created_contexts", None) or [])

        # Assemble parent lines with locals + hoisted children right after opening `{`
        out_lines = []
        inserted = False
        for idx_l, raw_line in enumerate(raw_lines):
            out_lines.append(f"{indent_prefix}{raw_line}" if raw_line else "")
            if not inserted and raw_line.strip() == "{":
                inserted = True
                for lh in local_header_lines:
                    out_lines.append(lh)
                # Placeholder markers for per-call lexical `_scope_N` allocations
                ctx_marker_idx = len(out_lines)
                for cb in child_blocks:
                    out_lines.append(cb)

        block_text = "\n".join(out_lines)
        if runnable and created_ctxs and inserted:
            # Allocate a fresh per-call lexical array for any Scope[N] created by
            # this function and referenced in this function or its nested closures.
            ctx_decls = []
            for ctx_id in created_ctxs:
                token = f"Scope[{ctx_id}]"
                if token in block_text:
                    local_name = f"_scope_{ctx_id}"
                    block_text = block_text.replace(token, local_name)
                    ctx_decls.append(f"{indent_prefix}\tconst {local_name} = [];")
            if ctx_decls:
                lines_split = block_text.splitlines()
                lines_split[ctx_marker_idx:ctx_marker_idx] = ctx_decls
                block_text = "\n".join(lines_split)

        return block_text

    chunks = []
    if runnable:
        chunks.append(RUNNABLE_RUNTIME_SHIM.rstrip("\n"))
    roots = [fn for fn in visible_names if fn not in parent_of]
    for fn in roots + visible_names:
        if fn not in emitted:
            block = _render(fn)
            if block:
                chunks.append(block)
    return "\n\n".join(chunks)


def save_functions_to_file(functions: FunctionsBlob, filename: str):
    """Save decompiled output to a pickle file.

    SECURITY NOTE:
      Pickle is unsafe for untrusted input. Only load serialized files that you
      generated yourself.
    """
    with open(filename, "wb") as f:
        pickle.dump(functions, f, protocol=pickle.HIGHEST_PROTOCOL)


def load_functions_from_file(filename: str) -> FunctionsBlob:
    """Load decompiled output from a pickle file.

    SECURITY NOTE:
      Unpickling can execute arbitrary code. Do not load files from untrusted
      sources.
    """
    with open(filename, "rb") as f:
        return pickle.load(f)
