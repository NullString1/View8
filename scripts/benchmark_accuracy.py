#!/usr/bin/env python3
"""Syntax validity and execution-matching accuracy benchmark for View8.

Compiles a JSON dataset of JS functions (with ``js_source``, ``test_inputs``,
and ``expected_outputs``) using Node.js ``--print-bytecode``, decompiles each
function with View8, and evaluates:
  1. Syntax validity (parses cleanly in V8 ``vm.Script``)
  2. Execution match (raw View8 output)
  3. Execution match (with local ``let r0..rN, ACCU;`` register declarations)
"""

import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from contextlib import redirect_stdout

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from view8 import decompile_dump  # noqa: E402

DEFAULT_DATASET = "/mdata/NS/Projects/jsc-edit/dataset/benchmark_suite_60_authentic.json"

_EVAL_HARNESS_JS = r"""
const fs = require('fs');
const vm = require('vm');

const items = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));

function deepEqual(a, b) {
  if (Object.is(a, b)) return true;
  if (typeof a === 'number' && typeof b === 'number' && Number.isNaN(a) && Number.isNaN(b)) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  if (Array.isArray(a)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
    return true;
  }
  const ka = Object.keys(a), kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  for (const k of ka) if (!deepEqual(a[k], b[k])) return false;
  return true;
}

function evalOne(code, fnName, testInputs, expectedOutputs) {
  // 1. Syntax check
  try {
    new vm.Script(code);
  } catch (e) {
    return { syntax_ok: false, exec_ok: false, error: 'SyntaxError: ' + e.message };
  }
  if (!Array.isArray(testInputs) || !Array.isArray(expectedOutputs) || testInputs.length === 0) {
    return { syntax_ok: true, exec_ok: null, error: null };
  }
  // 2. Execution check in isolated VM context
  for (let i = 0; i < testInputs.length; i++) {
    const args = testInputs[i];
    const expected = expectedOutputs[i];
    try {
      const ctx = vm.createContext({ Math, Number, String, Array, Object, Boolean, RegExp, JSON, parseInt, parseFloat, isNaN, isFinite, Error, TypeError, RangeError });
      const runner = code + `\n;__result = (${fnName}).apply(null, __args);`;
      ctx.__args = JSON.parse(JSON.stringify(args));
      vm.runInContext(runner, ctx, { timeout: 250 });
      if (!deepEqual(ctx.__result, expected)) {
        return {
          syntax_ok: true,
          exec_ok: false,
          error: `Mismatch on input ${JSON.stringify(args)}: got ${JSON.stringify(ctx.__result)}, expected ${JSON.stringify(expected)}`
        };
      }
    } catch (e) {
      return {
        syntax_ok: true,
        exec_ok: false,
        error: `RuntimeError on input ${JSON.stringify(args)}: ${e.name}: ${e.message}`
      };
    }
  }
  return { syntax_ok: true, exec_ok: true, error: null };
}

const results = items.map(it => {
  const raw = evalOne(it.code, it.fn_name, it.test_inputs, it.expected_outputs);
  const scoped = evalOne(it.scoped_code, it.fn_name, it.test_inputs, it.expected_outputs);
  return { id: it.id, name: it.name, category: it.category, raw, scoped };
});
process.stdout.write(JSON.stringify(results));
"""


def _inject_local_regs(code: str) -> str:
    """Insert ``let ACCU, r0, r1, ...;`` for any undeclared registers at function start."""
    regs = set(re.findall(r"\b(?:ACCU|r\d+)\b", code))
    declared = set(re.findall(r"\b(?:const|let|var)\s+(r\d+)\b", code))
    for m in re.finditer(r"\b(?:const|let|var)\s*\[([^\]]+)\]", code):
        declared.update(re.findall(r"\br\d+\b", m.group(1)))
    remaining = sorted(regs - declared)
    if not remaining:
        return code
    decl = f"\tlet {', '.join(remaining)};\n"
    return re.sub(r"(function\*?\s+\w+\([^)]*\)\s*\{\n)", r"\1" + decl, code, count=1)


def _extract_single_function(full_decompiled: str, tag: str) -> tuple:
    """Extract (decompiled_fn_code, actual_fn_name) for ``tag``."""
    m = re.search(rf"(function\s+(func_{re.escape(tag)}_[0-9a-fA-Fx]+)\([^)]*\)\n\{{)", full_decompiled)
    if not m:
        return "", ""
    start = m.start()
    fn_name = m.group(2)
    nxt = full_decompiled.find("\nfunction ", m.end())
    body = full_decompiled[start:] if nxt < 0 else full_decompiled[start:nxt]
    # Replace self-recursive calls to `tag(...)` with `fn_name(...)`
    body_fixed = re.sub(rf"\b{re.escape(tag)}\b", fn_name, body)
    return body_fixed, fn_name


def run_benchmark(dataset_path: str, max_items: int = None, show_failures: int = 15):
    node = shutil.which("node")
    if not node:
        raise SystemExit("Error: 'node' binary not found on PATH")

    with open(dataset_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if max_items is not None:
        data = data[:max_items]

    src_lines = []
    meta = []
    for i, item in enumerate(data):
        js = item.get("js_source", "")
        orig_name = item.get("name", f"fn_{i}")
        if not js:
            continue
        tag = f"v8acc_{i}_{orig_name}"
        renamed = js.replace(f"function {orig_name}", f"function {tag}", 1)
        if renamed == js:
            continue
        # Also rename recursive self-calls inside the source before compiling
        renamed = re.sub(rf"\b{re.escape(orig_name)}\b", tag, renamed)
        src_lines.append(renamed)
        args = (item.get("test_inputs") or [[]])[0]
        arg_str = ", ".join(json.dumps(a) for a in args) if isinstance(args, list) else ""
        src_lines.append(f"try {{ {tag}({arg_str}); }} catch (_) {{}}")
        meta.append({
            "id": item.get("id", i + 1),
            "name": orig_name,
            "tag": tag,
            "category": item.get("category", "unknown"),
            "test_inputs": item.get("test_inputs", []),
            "expected_outputs": item.get("expected_outputs", []),
        })

    combined = "\n".join(src_lines)
    driver = (
        "const vm = require('vm');\n"
        f"const src = {json.dumps(combined)};\n"
        "const s = new vm.Script(src);\n"
        "try { s.runInNewContext({ console: { log(){} } }); } catch (_) {}\n"
    )
    proc = subprocess.run(
        [node, "--print-bytecode", "--print-bytecode-filter=v8acc_*", "-e", driver],
        capture_output=True,
        text=True,
        timeout=60,
    )
    dump_text = (proc.stdout or "") + "\n" + (proc.stderr or "")

    buf = io.StringIO()
    with redirect_stdout(buf):
        full_decompiled = decompile_dump(dump_text)
    warnings = [l for l in buf.getvalue().splitlines() if "Warning! failed to decompile" in l]

    eval_items = []
    for m in meta:
        code, fn_name = _extract_single_function(full_decompiled, m["tag"])
        eval_items.append({
            "id": m["id"],
            "name": m["name"],
            "category": m["category"],
            "fn_name": fn_name,
            "code": code,
            "scoped_code": _inject_local_regs(code) if code else "",
            "test_inputs": m["test_inputs"],
            "expected_outputs": m["expected_outputs"],
        })

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        harness = os.path.join(tmp, "eval.js")
        payload = os.path.join(tmp, "items.json")
        with open(harness, "w", encoding="utf-8") as f:
            f.write(_EVAL_HARNESS_JS)
        with open(payload, "w", encoding="utf-8") as f:
            json.dump(eval_items, f)
        ev_proc = subprocess.run(
            [node, harness, payload], capture_output=True, text=True, check=True, timeout=120
        )
    results = json.loads(ev_proc.stdout)

    total = len(results)
    syntax_ok = sum(1 for r in results if r["raw"]["syntax_ok"])
    raw_exec_ok = sum(1 for r in results if r["raw"]["exec_ok"] is True)
    scoped_exec_ok = sum(1 for r in results if r["scoped"]["exec_ok"] is True)
    with_tests = sum(1 for r in results if r["raw"]["exec_ok"] is not None)

    print("=" * 68)
    print(f"View8 Accuracy Benchmark: {os.path.basename(dataset_path)} ({total} functions)")
    print("=" * 68)
    print(f"Decompile warnings:       {len(warnings)}")
    print(f"Syntax valid (JS parse):  {syntax_ok}/{total} ({100.0 * syntax_ok / total:.1f}%)")
    if with_tests:
        print(f"Exec match (raw output):  {raw_exec_ok}/{with_tests} ({100.0 * raw_exec_ok / with_tests:.1f}%)")
        print(f"Exec match (local regs):  {scoped_exec_ok}/{with_tests} ({100.0 * scoped_exec_ok / with_tests:.1f}%)")
    print("-" * 68)

    by_cat = defaultdict(lambda: [0, 0, 0, 0])  # total, syntax, raw_exec, scoped_exec
    for r in results:
        c = by_cat[r["category"]]
        c[0] += 1
        if r["raw"]["syntax_ok"]:
            c[1] += 1
        if r["raw"]["exec_ok"] is True:
            c[2] += 1
        if r["scoped"]["exec_ok"] is True:
            c[3] += 1

    print(f"{'Category':<16} {'Total':>5} {'Syntax':>10} {'Raw Exec':>12} {'Scoped Exec':>12}")
    for cat, (t, s, rx, sx) in sorted(by_cat.items()):
        print(f"{cat:<16} {t:>5} {s:>4}/{t:<4} {rx:>5}/{t:<4} {sx:>6}/{t:<4}")

    # Categorize failure reasons
    err_buckets = defaultdict(list)
    for r in results:
        if r["scoped"]["exec_ok"] is False:
            err = r["scoped"]["error"] or "unknown"
            kind = err.split(":", 1)[0]
            err_buckets[kind].append((r["name"], r["category"], err))

    if err_buckets:
        print("-" * 68)
        print("Failure breakdown (with local regs):")
        for kind, errs in sorted(err_buckets.items(), key=lambda kv: -len(kv[1])):
            print(f"  {kind}: {len(errs)}")
        print("-" * 68)
        shown = 0
        for kind, errs in sorted(err_buckets.items(), key=lambda kv: -len(kv[1])):
            for name, cat, err in errs:
                if shown >= show_failures:
                    break
                print(f"  [{cat}] {name}: {err[:120]}")
                shown += 1


def main():
    parser = argparse.ArgumentParser(description="Benchmark View8 syntax & execution accuracy")
    parser.add_argument("--dataset", default=DEFAULT_DATASET, help="Path to benchmark JSON dataset")
    parser.add_argument("--max-items", type=int, default=None, help="Limit number of functions")
    parser.add_argument("--show-failures", type=int, default=20, help="Max failure examples to print")
    args = parser.parse_args()
    run_benchmark(args.dataset, max_items=args.max_items, show_failures=args.show_failures)


if __name__ == "__main__":
    main()
