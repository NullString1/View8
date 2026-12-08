#!/usr/bin/env python3
import argparse
import os

from Parser.parse_v8cache import parse_v8cache_file, parse_disassembled_file
from Parser.shared_function_info import GlobalVars, load_functions_from_file
from Parser.normalize import normalize_function_names
from Simplify.global_scope_replace import replace_global_scope
from split_util import save_trees, build_usage_map, split_usage_trees, split_trees

from view8_util import (
    export_to_file,
    find_functions_by_name,
    get_start_function,
    print_funcs
)
####

_AUTO_NORMALIZE_MAP = "__AUTO_NORMALIZE_MAP__"


def resolve_normalize_map_path(requested_path, out_path, input_path,
                               output_is_directory=False):
    """Resolve --normalize-map, including its path-less automatic form."""
    if requested_path is None:
        return None
    if requested_path != _AUTO_NORMALIZE_MAP:
        return requested_path

    if out_path and output_is_directory:
        input_stem = os.path.splitext(os.path.basename(input_path))[0]
        return os.path.join(out_path, f"{input_stem}.name_map.csv")

    base_path = out_path or input_path
    root, _ = os.path.splitext(base_path)
    return f"{root}.name_map.csv"

from typing import Optional, Union, Dict


def disassemble(in_file, input_is_disassembled, disassembler, jsc_path=None, d8_dir=None, jobs=None):
    out_name = 'disasm.tmp'
    view8_dir = os.path.dirname(os.path.abspath(__file__))
    used_bin = disassembler

    if input_is_disassembled:
        out_name = in_file
    else:
        # Disassemble the file
        used_bin = parse_v8cache_file(in_file, out_name, view8_dir, disassembler, d8_dir=d8_dir)

    all_functions = parse_disassembled_file(out_name, jobs=jobs)
    actual_jsc = in_file if not input_is_disassembled else jsc_path
    if actual_jsc:
        from Parser.poolinfo import enrich_functions_from_jsc
        used_d8 = used_bin if (used_bin and "d8" in os.path.basename(used_bin).lower()) else None
        enrich_functions_from_jsc(all_functions, actual_jsc, d8_path=used_d8)
    return all_functions


def _order_parents_first(all_functions):
    """Order functions so declarers/parents are decompiled before child closures
    referenced in their constant pools (works for both top-down `--no-lazy`
    dumps and bottom-up `.jsc` / `d8` dumps).
    """
    names = list(all_functions)[::-1]
    name_set = set(names)
    children_of = {n: [] for n in names}
    in_degree = {n: 0 for n in names}

    for n in names:
        pool = getattr(all_functions[n], "const_pool", None) or []
        seen = set()
        for entry in pool:
            if isinstance(entry, str) and entry in name_set and entry != n and entry not in seen:
                seen.add(entry)
                children_of[n].append(entry)
                in_degree[entry] += 1

    queue = [n for n in names if in_degree[n] == 0]
    ordered = []
    idx = 0
    while idx < len(queue):
        cur = queue[idx]
        idx += 1
        ordered.append(cur)
        for ch in children_of[cur]:
            in_degree[ch] -= 1
            if in_degree[ch] == 0:
                queue.append(ch)

    if len(ordered) < len(names):
        seen_ord = set(ordered)
        ordered.extend(n for n in names if n not in seen_ord)
    return ordered


_PAR_FUNCS = None
_PAR_GV = None
_PAR_WRITERS = None

_CTX_CREATE_TOKENS = (
    "CreateFunctionContext",
    "CreateBlockContext",
    "CreateCatchContext",
    "CreateEvalContext",
    "CreateWithContext",
)


def _classify_sfi_role(sfi):
    """Classify a function as ('writer' | 'closure_only' | 'leaf').

    - 'writer': creates a context AND creates closures (or declares globals),
      so it must run sequentially in parent-first order to populate
      `function_context_stack` and `GlobalVars`.
    - 'closure_only': creates closures without creating a new context; its
      children inherit its entry_context directly without running simplify.
    - 'leaf': creates no closures (even if it has local block/catch contexts);
      runs its entire pipeline in parallel with a disjoint worker ctx_id range.
    """
    has_ctx = False
    has_clo = False
    for cl in (sfi.code or ()):
        inst = cl.v8_instruction
        if not inst:
            continue
        if "DeclareGlobals" in inst:
            return "writer"
        if "CreateClosure" in inst:
            has_clo = True
            if has_ctx:
                return "writer"
        elif "Context" in inst:
            for tok in _CTX_CREATE_TOKENS:
                if tok in inst:
                    has_ctx = True
                    if has_clo:
                        return "writer"
                    break
    if has_clo:
        return "closure_only"
    return "leaf"


def _lpt_buckets(names, funcs, writers, n_buckets):
    """Distribute function names into `n_buckets` balanced buckets (LPT).
    Leaf functions run translate + simplify + idiomatic (~3x weight per line)
    while writers already ran translate + simplify (~1x weight per line).
    """
    def _weight(n):
        sz = len(funcs[n].code or ())
        return (sz if n in writers else sz * 3) + 1

    weighted = sorted(names, key=_weight, reverse=True)
    buckets = [[] for _ in range(n_buckets)]
    loads = [0] * n_buckets
    for name in weighted:
        min_idx = min(range(n_buckets), key=loads.__getitem__)
        buckets[min_idx].append(name)
        loads[min_idx] += _weight(name)
    return [(idx, b) for idx, b in enumerate(buckets) if b]


def _worker_decompile_bucket(args):
    worker_idx, names = args
    from Simplify.function_context_stack import function_context_stack
    from Simplify.idiomatic import apply_idiomatic_passes
    # Give each worker a disjoint synthetic ctx_id range so leaf functions with
    # local CreateBlockContext/CreateCatchContext never collide in Scope[N].
    base_id = max(function_context_stack.last_context_id + 1, 100_000)
    function_context_stack.last_context_id = base_id + worker_idx * 100_000

    gv = _PAR_GV
    writers = _PAR_WRITERS
    out = []
    for name in names:
        sfi = _PAR_FUNCS[name]
        if name not in writers:
            sfi.translate_bytecode()
            sfi.simplify_bytecode()
        sfi.replace_const_pool(gv)
        sfi.clean_decompiled_code()
        apply_idiomatic_passes(sfi.code, sfi)
        visible_lines = [
            line.decompiled
            for line in (sfi.code or ())
            if line.visible and line.decompiled
        ]
        out.append((name, visible_lines, sfi.rest_param, sfi.default_params, sfi.declared_regs))
    return out


def decompile(all_functions, jobs=None, keep_raw=False):
    import sys
    import threading
    from Simplify.function_context_stack import function_context_stack
    from Translate.jump_blocks import CodeLine
    global _PAR_FUNCS, _PAR_GV, _PAR_WRITERS

    function_context_stack.reset()
    global_vars = GlobalVars()
    print(f"Decompiling {len(all_functions)} functions.")
    ordered = _order_parents_first(all_functions)

    if jobs is None or jobs == 0:
        jobs = min(os.cpu_count() or 1, 12)

    use_parallel = (
        jobs > 1
        and not keep_raw
        and sys.platform != "win32"
        and threading.active_count() == 1
        and len(ordered) >= 200
    )

    if not use_parallel:
        for name in ordered:
            all_functions[name].decompile(global_vars)
        return

    import multiprocessing
    ctx = multiprocessing.get_context("fork")

    # Step 1: Run only true context+closure / global writers sequentially in
    # parent-first order (~10-12% of functions). For closure-only functions
    # (no Create*Context), directly propagate entry_context to child SFIs.
    writers = set()
    for name in ordered:
        sfi = all_functions[name]
        role = _classify_sfi_role(sfi)
        if role == "writer":
            writers.add(name)
            sfi.translate_bytecode()
            sfi.simplify_bytecode()
            sfi.fill_global_variables(global_vars)
        elif role == "closure_only":
            entry_ctx = function_context_stack.get_func_context(sfi.name, sfi.declarer)
            for entry in (sfi.const_pool or ()):
                if isinstance(entry, str) and entry in all_functions and entry != name:
                    function_context_stack.add_function_context(entry, entry_ctx)

    # Step 2: Single fork pool across all CPU cores:
    # - Leaf & closure-only functions (~88%+) run their entire translate + simplify + idiomatic pipeline
    # - Writer functions run replace_const_pool + clean + idiomatic
    # Workers return only compact visible decompiled strings (no CodeLine pickling).
    buckets = _lpt_buckets(ordered, all_functions, writers, jobs)
    _PAR_FUNCS = all_functions
    _PAR_GV = global_vars
    _PAR_WRITERS = writers
    try:
        with ctx.Pool(processes=len(buckets)) as pool:
            for chunk in pool.map(_worker_decompile_bucket, buckets):
                for name, visible_lines, rest_param, default_params, declared_regs in chunk:
                    sfi = all_functions[name]
                    sfi.code = [CodeLine(decompiled=d) for d in visible_lines]
                    sfi.rest_param = rest_param
                    sfi.default_params = default_params
                    sfi.declared_regs = declared_regs
    finally:
        _PAR_FUNCS = None
        _PAR_GV = None
        _PAR_WRITERS = None


def propagate_global_scope(all_func, verbosity=0):
    from Simplify.function_context_stack import function_context_stack
    changed = bool(replace_global_scope(all_func, verbosity))
    renamed = function_context_stack.apply_context_var_names(all_func)
    if verbosity and (changed or renamed):
        print(f"Replace global scope done (renamed {renamed} context slots).")
    return changed or bool(renamed)


def decompile_dump(
    dump_text: str,
    jsc_source: Optional[Union[str, bytes]] = None,
    pool_overrides: Optional[Dict[str, list]] = None,
    scope: bool = True,
    normalize: bool = False,
    nested: bool = False,
    runnable: bool = False,
    verbosity: int = 0,
) -> str:
    """Decompile disassembled bytecode dump text into JavaScript code.
    
    Args:
        dump_text: Disassembled text representation of bytecode.
        jsc_source: Optional path or bytes of .jsc bytecode cache for pool enrichment.
        pool_overrides: Optional dict mapping function names or addresses to resolved pools.
        scope: Propagate outer context/scope slot values.
        normalize: Rebase function names to deterministic static addresses.
        nested: Inline child closures inside their declaring parent functions.
        runnable: Emit standalone executable JS (implies nested hoisting, local `var`
            declarations, per-call lexical `_scope_N` arrays, and minimal runtime shim).
        verbosity: Verbosity level (0-3).
    Returns:
        Decompiled JavaScript code string.
    """
    from Parser.parse_v8cache import parse_disassembled_text
    all_func = parse_disassembled_text(dump_text)

    if pool_overrides or jsc_source:
        from Parser.poolinfo import enrich_functions_from_jsc
        enrich_functions_from_jsc(
            all_func,
            jsc_source=jsc_source,
            pool_overrides=pool_overrides,
        )

    if normalize:
        all_func = normalize_function_names(all_func, verbosity=verbosity)

    decompile(all_func)

    if scope:
        propagate_global_scope(all_func, verbosity)

    if nested or runnable:
        from Parser.shared_function_info import export_nested_functions
        return export_nested_functions(all_func, export_decompiled=True, runnable=runnable)

    chunks = []
    for fn in list(all_func)[::-1]:
        if all_func[fn].visible:
            chunks.append(all_func[fn].export(export_decompiled=True))
    return "\n".join(chunks)

###

def load_functions_set(filename):
    try:
        with open(filename, "r") as file:
            deobf_funcs = set()
            for line in file:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                deobf_funcs.add(stripped)
            return deobf_funcs
    except FileNotFoundError:
        return None
    return None

def main():
    parser = argparse.ArgumentParser(description="View8: V8 cache decompiler.")
    parser.add_argument('--input_format', '-f', choices=['raw', 'serialized', 'disassembled'],
        help="Specify the input format. Options are: 'raw', 'serialized' (pickle; trusted input only), 'disassembled'.", default='raw')
    parser.add_argument('--inp', '-i', help="The input file name.", default=None, required=True)
    parser.add_argument('--out', '-o', help="The output file name.", default=None)
    parser.add_argument('--path', '-p', help="Path to disassembler binary. Required if the input is in the raw format.", default=None)
    parser.add_argument('--d8', help="Path to d8 binary.", default=None)
    parser.add_argument('--d8-dir', '--d8_dir', dest='d8_dir', help="Directory containing d8 binaries.", default=None)
    parser.add_argument('--export_format', '-e', nargs='+', choices=['v8_opcode', 'translated', 'decompiled', 'serialized'], 
                        help="Specify the export format(s). Options are 'v8_opcode', 'translated', 'decompiled', and 'serialized'. Multiple options can be combined.", 
                        default=['decompiled'])
    parser.add_argument('--scope', help="Propagate scope arguments.", default=1, type=int, required=False)
    parser.add_argument('--normalize', action='store_true',
                        help="Rebase address-based function names onto a deterministic static base "
                             "so the same JSC file decompiles identically across runs, while "
                             "assigning identifiers by deterministic parse order.")
    parser.add_argument('--normalize-map', '--normalize_map', dest='normalize_map',
                        nargs='?', const=_AUTO_NORMALIZE_MAP, default=None, metavar='CSV',
                        help="Write an original_name -> normalized_name CSV while normalizing. "
                             "If CSV is omitted, derive '<output>.name_map.csv' from --out, "
                             "or from --inp when --out is not set. Requires --normalize.")
    parser.add_argument('--tree', '-t', default=None,
                        help="Show functions tree, starting from a given node. To start from the default main function, use 'start'"
    )
    parser.add_argument("--inline_branch_limit", "-l", metavar="N", type=int, default=1,
                        help=(
                            "Inline complete child branches with at most N functions into the main "
                            "tree file, but only when child branches are included by --inline_depth. "
                            "Larger branches are saved separately."
                        )
    )
    parser.add_argument("--inline_depth", "-d", metavar="N", type=int, default=0,
                        help=(
                            "Include functions reachable from the selected tree root up to depth N "
                            "in the main tree file. Depth 0 means only the root; depth 1 includes "
                            "direct callees/references; depth 2 includes their children. "
                            "Only used with --split_mode calls/references."
                        )
    )
    parser.add_argument('--split_depth', type=int, default=4,
                        help=(
                            "Maximum usage-graph depth counted from the selected tree root. "
                            "Only used with --tree in calls/references split modes."
                        )
    )
    parser.add_argument('--split_mode', choices=['declarers', 'calls', 'references'], default='declarers',
                        help="A mode in which the tree will be built if function splitting was requested. Only used with --tree."
    )
    parser.add_argument('--include', '-n', help="Functions to Include (file containing a list)", default=None)
    parser.add_argument('--exclude', '-x', help="Functions to Exclude (file containing a list)", default=None)
    parser.add_argument('--func', help="A function to be displayed.", default=None, required=False)
    parser.add_argument('--show_all', help="Should show lines marked as hidden (in function display mode)", default=False, required=False, action='store_true')
    parser.add_argument('--verbosity', '-v', help="Verbosity level (0-3)", default=0, type=int, required=False)
    parser.add_argument('--jsc', help="Path to .jsc file for constant pool resolution.", default=None)
    parser.add_argument('--nested', action='store_true',
                        help="Export child functions nested inside their parent functions.")
    parser.add_argument('--runnable', action='store_true',
                        help="Emit standalone runnable JS (nested hoisting, local var declarations, "
                             "per-call lexical contexts, and minimal runtime shim).")
    parser.add_argument('--detect-version', '--detect_version', '-V', dest='detect_version', action='store_true',
                        help="Detect V8, Node.js, and Electron version from input JSC file and exit.")
    parser.add_argument('--jobs', '-j', type=int, default=0,
                        help="Number of worker processes for parallel decompilation (0 = auto, 1 = single-threaded).")
    args = parser.parse_args()

    if not os.path.isfile(args.inp):
        raise FileNotFoundError(f"The input file {args.inp} does not exist.")

    if args.detect_version:
        import sys
        from Parser.header import detect_and_print_version
        success = detect_and_print_version(args.inp)
        sys.exit(0 if success else 1)

    if args.normalize_map is not None and not args.normalize:
        parser.error("--normalize-map requires --normalize")

    normalize_map_path = resolve_normalize_map_path(
        args.normalize_map,
        args.out,
        args.inp,
        output_is_directory=bool(args.tree),
    )
    
    if args.tree:
        if args.inline_depth < 0:
            parser.error("--inline_depth must be non-negative")

        if args.inline_branch_limit < 0:
            parser.error("--inline_branch_limit must be non-negative")

        if args.split_depth < 1:
            parser.error("--split_depth must be at least 1")

        if args.split_mode == "declarers" and args.inline_depth != 0:
            parser.error("--inline_depth is only supported with --split_mode calls/references")
            
    if not os.path.isfile(args.inp):
        raise FileNotFoundError(f"The input file {args.inp} does not exist.")

    funcs_to_include = None
    if args.include:
        funcs_to_include = load_functions_set(args.include)
    if funcs_to_include:
        print(f"Include: {len(funcs_to_include)} functions")

    funcs_to_exclude = None
    if args.exclude:
        funcs_to_exclude = load_functions_set(args.exclude)
    if funcs_to_exclude:
        print(f"Exclude: {len(funcs_to_exclude)} functions")

    if args.input_format == 'serialized':
        print(f"Reading from serialized, already decompiled input: {args.inp}")
        all_func = load_functions_from_file(args.inp)
        if args.normalize:
            all_func = normalize_function_names(
                all_func,
                verbosity=args.verbosity,
                mapping_csv=normalize_map_path,
            )
    else:
        disassembled = False
        if args.input_format == 'disassembled':
            disassembled = True
        all_func = disassemble(args.inp, disassembled, args.d8 or args.path, jsc_path=args.jsc, d8_dir=args.d8_dir, jobs=args.jobs)
        if args.normalize:
            # Normalize before decompilation so every downstream artifact
            # (decompiled code, scope propagation, tree splitting) uses the
            # deterministic names.
            all_func = normalize_function_names(
                all_func,
                verbosity=args.verbosity,
                mapping_csv=normalize_map_path,
            )
        keep_raw = (
            'v8_opcode' in args.export_format
            or 'translated' in args.export_format
            or 'serialized' in args.export_format
            or args.show_all
        )
        decompile(all_func, jobs=args.jobs, keep_raw=keep_raw)

    if args.scope:
        print("Propagating scope arguments...")
        propagate_global_scope(all_func, args.verbosity)

    # print a single selected function:
    if args.func:
        func_name = args.func
        filtered = find_functions_by_name(all_func, func_name)
        if func_name not in filtered:
            print(f"Function {func_name} was not found. Found {len(filtered)} similar names.")
            for key in filtered:
                print(key)
        if len(filtered) == 0:
            return
        _show_const=False
        if args.verbosity:
            _show_const=True
        print_funcs(filtered, args.show_all, show_line_num=False, show_const=_show_const)
        return

    usage_map = None

    if args.split_mode in ("calls", "references"):
        calls_only = args.split_mode == "calls"
        usage_map = build_usage_map(all_func, calls_only=calls_only)
        
    if args.tree:
        tree_root = args.tree
        if tree_root == "start":
            tree_root = get_start_function(all_func)
        if not tree_root:
            print("Error: tree root function not found.")
            return
        if args.split_mode == 'declarers':
            items_map = split_trees(all_func, tree_root)
        else:
            _calls_only=True
            if args.split_mode == 'references':
                _calls_only=False
            items_map = split_usage_trees(
                all_func,
                tree_root,
                _calls_only,
                max_depth=args.split_depth,
                usage_map=usage_map,
            )
        if items_map is None:
            print(f"Error: could not build tree from root '{tree_root}'.")
            return

        if args.out:
            inline_depth = args.inline_depth
            include_branch_roots = False

            if args.split_mode == "declarers":
                inline_depth = 0
                include_branch_roots = False
            else:
                inline_depth = args.inline_depth
                include_branch_roots = args.inline_depth >= 1
            
            save_trees(
                all_func,
                tree_root,
                args.inline_branch_limit,
                items_map,
                args.out,
                args.export_format,
                funcs_to_exclude,
                usage_map=usage_map,
                inline_depth=inline_depth,
                include_branch_roots=include_branch_roots,
            )
            print("Done.")
            return 

    if args.nested or args.runnable:
        from Parser.shared_function_info import export_nested_functions
        nested_out = export_nested_functions(
            all_func,
            export_v8code='v8_opcode' in args.export_format,
            export_translated='translated' in args.export_format,
            export_decompiled='decompiled' in args.export_format,
            runnable=args.runnable,
        )
        if args.out:
            label = "runnable" if args.runnable else "nested"
            print(f"Exporting {label} output to file {args.out}")
            with open(args.out, 'w', encoding="utf-8") as f:
                f.write(nested_out)
                f.write("\n")
        else:
            print(nested_out)
    elif args.out:
        export_to_file(args.out, all_func, args.export_format, funcs_to_include, funcs_to_exclude)
    print(f"Done.")


if __name__ == "__main__":
    main()
