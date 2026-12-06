#!/usr/bin/env python3
"""Real-world Node.js library decompilation & syntax-validity benchmark for View8.

Compiles production JS files from real Node.js libraries (e.g. npm's bundled
node_modules: semver, minimatch, glob, tar, lru-cache, iconv-lite, diff, ini,
ip-address, http-cache-semantics, jsonparse, brace-expansion) using
``node --no-lazy --print-bytecode``, decompiles every function with View8,
and validates every decompiled function with V8's ``new vm.Script()`` parser.
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from contextlib import redirect_stdout

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from Parser.parse_v8cache import parse_disassembled_text  # noqa: E402
from view8 import decompile, propagate_global_scope  # noqa: E402

DEFAULT_LIBS = [
    "semver",
    "ini",
    "brace-expansion",
    "diff",
    "jsonparse",
    "http-cache-semantics",
    "iconv-lite",
    "lru-cache",
    "minimatch",
    "glob",
    "tar",
    "ip-address",
]

_SYNTAX_CHECK_JS = r"""
const fs = require('fs');
const vm = require('vm');
const items = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const out = items.map(it => {
  try {
    new vm.Script(it.code);
    return { name: it.name, ok: true, error: null };
  } catch (e) {
    return { name: it.name, ok: false, error: e.message };
  }
});
process.stdout.write(JSON.stringify(out));
"""


def _find_npm_node_modules(node_bin: str) -> str:
    for p in (os.path.abspath(node_bin), os.path.realpath(node_bin)):
        prefix = os.path.dirname(os.path.dirname(p))
        cand = os.path.join(prefix, "lib", "node_modules", "npm", "node_modules")
        if os.path.isdir(cand):
            return cand
    raise FileNotFoundError(f"Could not locate npm/node_modules for {node_bin}")


def _collect_js_files(pkg_dir: str, max_files: int = 8) -> list:
    found = []
    for root, dirs, files in os.walk(pkg_dir):
        dirs[:] = sorted(d for d in dirs if d not in ("node_modules", "test", "tests", "esm"))
        for f in sorted(files):
            if f.endswith(".js") and not f.endswith(".min.js"):
                full = os.path.join(root, f)
                if 200 <= os.path.getsize(full) <= 150_000:
                    found.append(full)
    return found[:max_files]


def _dump_js_file(node_bin: str, js_path: str) -> str:
    with open(js_path, "r", encoding="utf-8", errors="replace") as f:
        src = f.read()
    # Strip shebang if present
    if src.startswith("#!"):
        src = "//" + src[2:]
    # Wrap in a CommonJS module function just like Node.js does, compile eagerly with --no-lazy
    wrapped = f"(function(exports, require, module, __filename, __dirname) {{\n{src}\n}});"
    driver = (
        "const vm = require('vm');\n"
        f"const src = {json.dumps(wrapped)};\n"
        "process.stdout.write('\\n__VIEW8_BENCH_START__\\n');\n"
        "new vm.Script(src, { filename: 'target.js' });\n"
    )
    proc = subprocess.run(
        [node_bin, "--no-lazy", "--print-bytecode", "-e", driver],
        capture_output=True,
        text=True,
        timeout=30,
    )
    stdout = proc.stdout or ""
    if "__VIEW8_BENCH_START__" in stdout:
        return stdout.split("__VIEW8_BENCH_START__", 1)[1]
    return ""


def benchmark_libraries(libs: list, max_files_per_lib: int = 6):
    node = shutil.which("node")
    if not node:
        raise SystemExit("Error: 'node' binary not found on PATH")
    nm_dir = _find_npm_node_modules(node)

    grand_total = 0
    grand_crashes = 0
    grand_warnings = 0
    grand_syntax_ok = 0
    error_counts = Counter()
    error_samples = defaultdict(list)

    print("=" * 76)
    print(f"View8 Real-World Node.js Library Benchmark (node --no-lazy --print-bytecode)")
    print("=" * 76)
    print(f"{'Library':<22} {'Files':>5} {'Funcs':>6} {'Crash':>6} {'Warn':>6} {'Syntax Valid':>16}")
    print("-" * 76)

    t_start = time.perf_counter()
    for lib in libs:
        pkg_dir = os.path.join(nm_dir, lib)
        if not os.path.isdir(pkg_dir):
            continue
        js_files = _collect_js_files(pkg_dir, max_files=max_files_per_lib)
        if not js_files:
            continue

        lib_funcs = 0
        lib_crashes = 0
        lib_warnings = 0
        exported_items = []

        for js_path in js_files:
            try:
                dump_text = _dump_js_file(node, js_path)
                if not dump_text.strip():
                    continue
                buf = io.StringIO()
                with redirect_stdout(buf):
                    all_func = parse_disassembled_text(dump_text)
                    decompile(all_func)
                    propagate_global_scope(all_func, 0)
                log = buf.getvalue()
                lib_warnings += sum(
                    1 for l in log.splitlines() if "Warning! failed to decompile" in l
                )
                for fn_name in list(all_func)[::-1]:
                    sfi = all_func[fn_name]
                    if sfi.visible:
                        code = sfi.export(export_decompiled=True)
                        lib_funcs += 1
                        exported_items.append({"name": f"{lib}:{os.path.basename(js_path)}:{fn_name}", "code": code})
            except Exception as e:
                lib_crashes += 1
                error_counts[f"DecompileCrash: {type(e).__name__}: {str(e)[:60]}"] += 1

        # Syntax-check all exported functions for this library in one Node call
        lib_syntax_ok = 0
        if exported_items:
            with tempfile.TemporaryDirectory() as tmp:
                h_path = os.path.join(tmp, "check.js")
                p_path = os.path.join(tmp, "items.json")
                with open(h_path, "w", encoding="utf-8") as f:
                    f.write(_SYNTAX_CHECK_JS)
                with open(p_path, "w", encoding="utf-8") as f:
                    json.dump(exported_items, f)
                ev = subprocess.run([node, h_path, p_path], capture_output=True, text=True, check=True, timeout=60)
                res = json.loads(ev.stdout)
            for item, r in zip(exported_items, res):
                if r["ok"]:
                    lib_syntax_ok += 1
                else:
                    err = r["error"] or "SyntaxError"
                    error_counts[err] += 1
                    if len(error_samples[err]) < 2:
                        error_samples[err].append((item["name"], item["code"][:300]))

        pct = (100.0 * lib_syntax_ok / lib_funcs) if lib_funcs else 0.0
        print(f"{lib:<22} {len(js_files):>5} {lib_funcs:>6} {lib_crashes:>6} {lib_warnings:>6} {lib_syntax_ok:>5}/{lib_funcs:<5} ({pct:5.1f}%)")
        grand_total += lib_funcs
        grand_crashes += lib_crashes
        grand_warnings += lib_warnings
        grand_syntax_ok += lib_syntax_ok

    dt = time.perf_counter() - t_start
    grand_pct = (100.0 * grand_syntax_ok / grand_total) if grand_total else 0.0
    print("-" * 76)
    print(f"{'TOTAL':<22} {'':>5} {grand_total:>6} {grand_crashes:>6} {grand_warnings:>6} {grand_syntax_ok:>5}/{grand_total:<5} ({grand_pct:5.1f}%)  [{dt:.1f}s]")
    print("=" * 76)

    if error_counts:
        print("\nTop failure / SyntaxError categories:")
        for err, cnt in error_counts.most_common(15):
            print(f"  {cnt:>4}x  {err}")
        print("\nSample failing outputs (top 5 categories):")
        for err, _ in error_counts.most_common(5):
            if error_samples[err]:
                name, snippet = error_samples[err][0]
                print(f"\n--- [{err}] in {name} ---")
                print(snippet)


def main():
    parser = argparse.ArgumentParser(description="Benchmark View8 on real-world Node.js libraries")
    parser.add_argument("--libs", nargs="+", default=DEFAULT_LIBS, help="Library names in npm/node_modules")
    parser.add_argument("--max-files", type=int, default=6, help="Max JS files per library")
    args = parser.parse_args()
    benchmark_libraries(args.libs, max_files_per_lib=args.max_files)


if __name__ == "__main__":
    main()
