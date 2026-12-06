#!/usr/bin/env python3
"""Real-world upstream test-suite execution benchmark for View8.

Compiles production Node.js libraries (`ini`, `brace-expansion`, `semver`)
with ``node --no-lazy --print-bytecode``, decompiles them with View8 into
runnable CommonJS modules, fetches the libraries' real upstream test suites
from GitHub (cached under ``/tmp/view8_upstream_tests``), and executes the
upstream tests against BOTH the original library and View8's decompiled output.
"""

import argparse
import base64
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from Parser.parse_v8cache import parse_disassembled_text  # noqa: E402
from view8 import decompile, propagate_global_scope  # noqa: E402

CACHE_DIR = "/tmp/view8_upstream_tests"


def _find_npm_node_modules(node_bin: str) -> str:
    node_root = os.path.dirname(os.path.dirname(node_bin))
    return os.path.join(node_root, "lib", "node_modules", "npm", "node_modules")


def _fetch_github_file(repo: str, path: str, dest: str):
    if os.path.exists(dest):
        return
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    # Try `gh api` first (handles auth/rate limits), fallback to raw.githubusercontent.com
    gh = shutil.which("gh")
    if gh:
        p = subprocess.run(
            [gh, "api", f"repos/{repo}/contents/{path}", "--jq", ".content"],
            capture_output=True,
            text=True,
        )
        if p.returncode == 0 and p.stdout.strip():
            raw = base64.b64decode(p.stdout.strip())
            with open(dest, "wb") as f:
                f.write(raw)
            return
    url = f"https://raw.githubusercontent.com/{repo}/HEAD/{path}"
    with urllib.request.urlopen(url, timeout=20) as resp:
        with open(dest, "wb") as f:
            f.write(resp.read())


def decompile_cjs_module(node_bin: str, js_path: str) -> str:
    """Compile a CommonJS .js file with V8, decompile it with View8, and return
    a runnable CommonJS module string that populates ``module.exports``."""
    with open(js_path, "r", encoding="utf-8") as f:
        src = f.read()
    if src.startswith("#!"):
        src = "//" + src[2:]

    # Use a distinctive wrapper function name so we can reliably locate it
    wrapped = f"(function __view8_cjs_entry__(exports, require, module, __filename, __dirname) {{\n{src}\n}});"
    with tempfile.NamedTemporaryFile(suffix=".jsc", delete=False) as jf:
        jsc_path = jf.name
    try:
        driver = (
            "const fs = require('fs'), vm = require('vm');\n"
            f"const src = {json.dumps(wrapped)};\n"
            "process.stdout.write('\\n__VIEW8_MOD_START__\\n');\n"
            "const s = new vm.Script(src, { filename: 'target.js' });\n"
            f"fs.writeFileSync({json.dumps(jsc_path)}, s.createCachedData());\n"
        )
        proc = subprocess.run(
            [node_bin, "--no-lazy", "--print-bytecode", "-e", driver],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        dump = proc.stdout.split("__VIEW8_MOD_START__", 1)[1]
        sfis = parse_disassembled_text(dump)
        from Parser.poolinfo import enrich_functions_from_jsc
        # Suppress verbose output
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()):
            enrich_functions_from_jsc(sfis, jsc_path)
            decompile(sfis)
            propagate_global_scope(sfis)
    finally:
        if os.path.exists(jsc_path):
            os.remove(jsc_path)

    entry_name = None
    for s in sfis.values():
        if s.visible and "__view8_cjs_entry__" in s.name:
            entry_name = s.name
            break
    if not entry_name:
        raise RuntimeError(f"Could not find __view8_cjs_entry__ in {js_path}")

    # Collect only the transitive closure of functions reachable from entry_name
    needed = set()
    stack = [entry_name]
    all_names = set(sfis.keys())
    while stack:
        cur = stack.pop()
        if cur in needed or cur not in sfis:
            continue
        needed.add(cur)
        sfi = sfis[cur]
        code = sfi.export(export_decompiled=True)
        for m in re.findall(r"\bfunc_[A-Za-z0-9_$]*_0x[0-9a-f]+\b", code):
            if m in all_names and m not in needed:
                stack.append(m)

    from Parser.shared_function_info import export_nested_functions

    needed_sfis = {k: sfis[k] for k in sfis if k in needed and sfis[k].visible}
    runnable_src = export_nested_functions(needed_sfis, export_decompiled=True, runnable=True)

    pkg_dir = os.path.dirname(os.path.realpath(js_path))
    return (
        runnable_src
        + "\n\n"
        + f"const _modRequire = require('module').createRequire({json.dumps(os.path.realpath(js_path))});\n"
        + f"{entry_name}(exports, _modRequire, module, {json.dumps(os.path.realpath(js_path))}, {json.dumps(pkg_dir)});\n"
    )


def run_ini_suite(node_bin: str, nm_dir: str, show_failures: int = 5):
    js_path = glob.glob(os.path.join(nm_dir, "ini", "**", "ini.js"), recursive=True)[0]
    cache_ini = os.path.join(CACHE_DIR, "ini")
    for rel in [
        "test/fixtures/foo.ini",
        "test/foo.js",
        "test/bar.js",
        "test/proto.js",
        "test/duplicate-properties.js",
        "test/win32.js",
    ]:
        _fetch_github_file("npm/ini", rel, os.path.join(cache_ini, rel))

    dec_src = decompile_cjs_module(node_bin, js_path)
    with tempfile.TemporaryDirectory() as tmp:
        dec_path = os.path.join(tmp, "ini_decompiled.js")
        with open(dec_path, "w", encoding="utf-8") as f:
            f.write(dec_src)

        runner = r"""
const assert = require('assert');
const Module = require('module');
const path = require('path');
const fs = require('fs');

const origPath = process.argv[2];
const decPath = process.argv[3];
const testDir = process.argv[4];
const testFiles = ['foo.js', 'bar.js', 'proto.js', 'duplicate-properties.js', 'win32.js'];

function runFileAgainst(targetPath, testFile) {
  const results = [];
  const snapshots = [];
  const targetMod = require(targetPath);

  function makeT(name) {
    let failed = null;
    const t = {
      name,
      same(a, b, msg) { assert.deepStrictEqual(a, b, msg); },
      strictSame(a, b, msg) { assert.deepStrictEqual(a, b, msg); },
      equal(a, b, msg) { assert.strictEqual(a, b, msg); },
      not(a, b, msg) { assert.notStrictEqual(a, b, msg); },
      ok(a, msg) { assert.ok(a, msg); },
      notOk(a, msg) { assert.ok(!a, msg); },
      match(a, b, msg) {
        if (b instanceof RegExp) assert.match(String(a), b, msg);
        else assert.deepStrictEqual(a, b, msg);
      },
      matchSnapshot(val, msg) {
        snapshots.push({ test: name, msg: msg || '', val: typeof val === 'string' ? val.replace(/\r\n/g, '\n') : val });
      },
      throws(fn, msg) { assert.throws(fn, msg); },
      test(subName, fn) {
        const sub = makeT(`${name} > ${subName}`);
        try {
          fn(sub);
          results.push({ name: sub.name, ok: true });
        } catch (e) {
          results.push({ name: sub.name, ok: false, err: e.message });
        }
      },
      end() {},
      plan() {},
    };
    return t;
  }

  const tapShim = makeT(testFile);
  tapShim.cleanSnapshot = s => s;
  tapShim.t = tapShim;
  const origTest = tapShim.test;
  tapShim.test = function(name, fn) {
    const t = makeT(`${testFile} :: ${name}`);
    try {
      fn(t);
      results.push({ name: t.name, ok: true });
    } catch (e) {
      results.push({ name: t.name, ok: false, err: e.message });
    }
  };
  // Wrap top-level assertions on tapShim so they record pass/fail instead of crashing
  for (const m of ['same', 'strictSame', 'equal', 'not', 'ok', 'notOk', 'match', 'throws']) {
    const base = tapShim[m];
    tapShim[m] = function(...args) {
      const label = `${testFile} :: top-level ${m}#${results.length}`;
      try {
        base.apply(this, args);
        results.push({ name: label, ok: true });
      } catch (e) {
        results.push({ name: label, ok: false, err: e.message });
      }
    };
  }

  const origLoad = Module._load;
  Module._load = function(request, parent, isMain) {
    if (request === 'tap') return tapShim;
    if (request === '../' || request === '..' || request === '../lib/ini.js') return targetMod;
    return origLoad.apply(this, arguments);
  };
  try {
    const full = path.join(testDir, testFile);
    delete require.cache[require.resolve(full)];
    require(full);
  } catch (e) {
    results.push({ name: `${testFile} :: <module-level>`, ok: false, err: e.message });
  } finally {
    Module._load = origLoad;
  }
  return { results, snapshots };
}

let total = 0, passed = 0;
const failures = [];
for (const tf of testFiles) {
  const orig = runFileAgainst(origPath, tf);
  const dec = runFileAgainst(decPath, tf);

  for (let i = 0; i < orig.results.length; i++) {
    const o = orig.results[i];
    if (!o.ok) continue; // skip tests that don't match this npm version of ini
    total++;
    const d = dec.results.find(r => r.name === o.name);
    if (d && d.ok) {
      passed++;
    } else {
      failures.push({ name: o.name, err: d ? d.err : 'missing' });
    }
  }
  // Differential snapshot checks matched by test name + per-test index
  const decByTest = new Map();
  for (const ds of dec.snapshots) {
    if (!decByTest.has(ds.test)) decByTest.set(ds.test, []);
    decByTest.get(ds.test).push(ds);
  }
  const seenOrig = new Map();
  for (let i = 0; i < orig.snapshots.length; i++) {
    const osnap = orig.snapshots[i];
    const idx = seenOrig.get(osnap.test) || 0;
    seenOrig.set(osnap.test, idx + 1);
    const dsnap = (decByTest.get(osnap.test) || [])[idx];
    total++;
    try {
      assert.deepStrictEqual(dsnap && dsnap.val, osnap.val);
      passed++;
    } catch (e) {
      failures.push({
        name: `${osnap.test} [snapshot #${idx}]`,
        err: `expected ${String(JSON.stringify(osnap.val)).slice(0, 140)} got ${String(JSON.stringify(dsnap && dsnap.val)).slice(0, 140)}`,
      });
    }
  }
}
process.stdout.write(JSON.stringify({ total, passed, failures }));
"""
        r_path = os.path.join(tmp, "run_ini.js")
        with open(r_path, "w", encoding="utf-8") as f:
            f.write(runner)
        p = subprocess.run(
            [node_bin, r_path, js_path, dec_path, os.path.join(cache_ini, "test")],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if p.returncode != 0:
            print(f"ini runner crashed:\n{p.stderr}")
            return 0, 0
        data = json.loads(p.stdout)
        pct = 100.0 * data["passed"] / max(1, data["total"])
        print(f"{'ini (npm/ini upstream)':<32} {data['passed']:>4}/{data['total']:<4} ({pct:5.1f}%)")
        for f_item in data["failures"][:show_failures]:
            print(f"   FAIL {f_item['name']}: {f_item['err']}")
        return data["passed"], data["total"]


def run_brace_expansion_suite(node_bin: str, nm_dir: str, show_failures: int = 5):
    cands = sorted(glob.glob(os.path.join(nm_dir, "brace-expansion", "**", "index.js"), recursive=True))
    js_path = next((p for p in cands if "esm" not in p), cands[0])
    cache_be = os.path.join(CACHE_DIR, "brace-expansion")
    _fetch_github_file("juliangruber/brace-expansion", "test/bash-results.txt", os.path.join(cache_be, "test/bash-results.txt"))

    dec_src = decompile_cjs_module(node_bin, js_path)
    with tempfile.TemporaryDirectory() as tmp:
        dec_path = os.path.join(tmp, "be_decompiled.js")
        with open(dec_path, "w", encoding="utf-8") as f:
            f.write(dec_src)

        runner = r"""
const assert = require('assert');
const fs = require('fs');
const _o = require(process.argv[2]);
const _d = require(process.argv[3]);
const origExpand = typeof _o === 'function' ? _o : (_o.default || _o.expand);
const decExpand = typeof _d === 'function' ? _d : (_d.default || _d.expand);
const casesText = fs.readFileSync(process.argv[4], 'utf8').replace(/\r\n/g, '\n');
const cases = casesText.split('><><><><');
cases.pop();

let total = 0, passed = 0;
const failures = [];
for (const tc of cases) {
  const lines = tc.split('\n');
  const pattern = lines.shift();
  const o = origExpand(pattern);
  total++;
  try {
    const d = decExpand(pattern);
    assert.deepStrictEqual(d, o);
    passed++;
  } catch (e) {
    failures.push({ pattern, err: e.message.slice(0, 160) });
  }
}
process.stdout.write(JSON.stringify({ total, passed, failures }));
"""
        r_path = os.path.join(tmp, "run_be.js")
        with open(r_path, "w", encoding="utf-8") as f:
            f.write(runner)
        p = subprocess.run(
            [node_bin, r_path, js_path, dec_path, os.path.join(cache_be, "test/bash-results.txt")],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if p.returncode != 0:
            print(f"brace-expansion runner crashed:\n{p.stderr}")
            return 0, 0
        data = json.loads(p.stdout)
        pct = 100.0 * data["passed"] / max(1, data["total"])
        print(f"{'brace-expansion (bash-results)':<32} {data['passed']:>4}/{data['total']:<4} ({pct:5.1f}%)")
        for f_item in data["failures"][:show_failures]:
            print(f"   FAIL {f_item['pattern']!r}: {f_item['err']}")
        return data["passed"], data["total"]


def run_semver_suite(node_bin: str, nm_dir: str, show_failures: int = 5):
    semver_dir = os.path.join(nm_dir, "semver")
    cache_sv = os.path.join(CACHE_DIR, "semver")
    fixture_files = [
        "test/fixtures/valid-versions.js",
        "test/fixtures/invalid-versions.js",
        "test/fixtures/comparisons.js",
        "test/fixtures/equality.js",
        "test/fixtures/increments.js",
    ]
    for rel in fixture_files:
        _fetch_github_file("npm/node-semver", rel, os.path.join(cache_sv, rel))

    # Decompile semver's function modules (`valid`, `clean`, `compare`, `eq`, `inc`, `parse`)
    target_mods = [
        "functions/parse.js",
        "functions/valid.js",
        "functions/clean.js",
        "functions/compare.js",
        "functions/eq.js",
        "functions/inc.js",
    ]
    with tempfile.TemporaryDirectory() as tmp:
        dec_map = {}
        for rel in target_mods:
            orig_mod = os.path.join(semver_dir, rel)
            if not os.path.isfile(orig_mod):
                continue
            dec_src = decompile_cjs_module(node_bin, orig_mod)
            out_path = os.path.join(tmp, rel.replace("/", "_"))
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(dec_src)
            dec_map[rel] = out_path

        runner = r"""
const assert = require('assert');
const Module = require('module');
const path = require('path');
const semverDir = process.argv[2];
const decMap = JSON.parse(process.argv[3]);
const fixDir = process.argv[4];

const origLoad = Module._load;
Module._load = function(req, parent, isMain) {
  if (req === '../../internal/constants') {
    return origLoad.call(this, path.join(semverDir, 'internal/constants.js'), parent, isMain);
  }
  return origLoad.apply(this, arguments);
};

const orig = {
  parse: require(path.join(semverDir, 'functions/parse.js')),
  valid: require(path.join(semverDir, 'functions/valid.js')),
  clean: require(path.join(semverDir, 'functions/clean.js')),
  compare: require(path.join(semverDir, 'functions/compare.js')),
  eq: require(path.join(semverDir, 'functions/eq.js')),
  inc: require(path.join(semverDir, 'functions/inc.js')),
};
const dec = {
  parse: require(decMap['functions/parse.js']),
  valid: require(decMap['functions/valid.js']),
  clean: require(decMap['functions/clean.js']),
  compare: require(decMap['functions/compare.js']),
  eq: require(decMap['functions/eq.js']),
  inc: require(decMap['functions/inc.js']),
};

let total = 0, passed = 0;
const failures = [];
function check(label, fnOrig, fnDec) {
  total++;
  let oVal, oErr = null, dVal, dErr = null;
  try { oVal = fnOrig(); } catch (e) { oErr = e.message; }
  try { dVal = fnDec(); } catch (e) { dErr = e.message; }
  try {
    if (oErr !== null || dErr !== null) {
      assert.strictEqual(dErr !== null, oErr !== null, `err mismatch: orig=${oErr} dec=${dErr}`);
    } else {
      assert.deepStrictEqual(dVal, oVal);
    }
    passed++;
  } catch (e) {
    failures.push({ name: label, err: e.message.slice(0, 140) });
  }
}

for (const [v, expected] of require(path.join(fixDir, 'valid-versions.js'))) {
  check(`valid(${JSON.stringify(v)})`, () => orig.valid(v), () => dec.valid(v));
}
for (const v of require(path.join(fixDir, 'invalid-versions.js'))) {
  check(`invalid(${JSON.stringify(v)})`, () => orig.valid(v), () => dec.valid(v));
}
for (const [v0, v1, opts] of require(path.join(fixDir, 'comparisons.js'))) {
  check(`compare(${v0}, ${v1})`, () => orig.compare(v0, v1, opts), () => dec.compare(v0, v1, opts));
}
for (const [v0, v1, opts] of require(path.join(fixDir, 'equality.js'))) {
  check(`eq(${v0}, ${v1})`, () => orig.eq(v0, v1, opts), () => dec.eq(v0, v1, opts));
}
for (const [v, rel, expected, opts, id] of require(path.join(fixDir, 'increments.js'))) {
  check(`inc(${v}, ${rel})`, () => orig.inc(v, rel, opts, id), () => dec.inc(v, rel, opts, id));
}

process.stdout.write(JSON.stringify({ total, passed, failures }));
"""
        r_path = os.path.join(tmp, "run_semver.js")
        with open(r_path, "w", encoding="utf-8") as f:
            f.write(runner)
        p = subprocess.run(
            [node_bin, r_path, semver_dir, json.dumps(dec_map), os.path.join(cache_sv, "test/fixtures")],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if p.returncode != 0:
            print(f"semver runner crashed:\n{p.stderr}")
            return 0, 0
        data = json.loads(p.stdout)
        pct = 100.0 * data["passed"] / max(1, data["total"])
        print(f"{'semver (node-semver fixtures)':<32} {data['passed']:>4}/{data['total']:<4} ({pct:5.1f}%)")
        for f_item in data["failures"][:show_failures]:
            print(f"   FAIL {f_item['name']}: {f_item['err']}")
        return data["passed"], data["total"]


def run_semver_classes_suite(node_bin: str, nm_dir: str, show_failures: int = 5):
    """Decompile SemVer, Range, and Comparator ES6 classes and run upstream
    range-include / range-exclude / SemVer method fixtures against them."""
    semver_dir = os.path.join(nm_dir, "semver")
    cache_sv = os.path.join(CACHE_DIR, "semver")
    for rel in [
        "test/fixtures/range-include.js",
        "test/fixtures/range-exclude.js",
    ]:
        _fetch_github_file("npm/node-semver", rel, os.path.join(cache_sv, rel))

    with tempfile.TemporaryDirectory() as tmp:
        dec_sv = os.path.join(tmp, "semver_cls.js")
        dec_comp = os.path.join(tmp, "comparator_cls.js")
        dec_range = os.path.join(tmp, "range_cls.js")
        with open(dec_sv, "w", encoding="utf-8") as f:
            f.write(decompile_cjs_module(node_bin, os.path.join(semver_dir, "classes/semver.js")))
        with open(dec_comp, "w", encoding="utf-8") as f:
            f.write(decompile_cjs_module(node_bin, os.path.join(semver_dir, "classes/comparator.js")))
        with open(dec_range, "w", encoding="utf-8") as f:
            f.write(decompile_cjs_module(node_bin, os.path.join(semver_dir, "classes/range.js")))

        runner = r"""
const assert = require('assert');
const Module = require('module');
const path = require('path');

const semverDir = process.argv[2];
const decSvPath = process.argv[3];
const decCompPath = process.argv[4];
const decRangePath = process.argv[5];
const fixDir = process.argv[6];

const OrigSV = require(path.join(semverDir, 'classes/semver.js'));
const OrigRange = require(path.join(semverDir, 'classes/range.js'));

// Clear cached semver modules so decompiled classes wire cleanly to each other
for (const k of Object.keys(require.cache)) {
  if (k.includes('/semver/')) delete require.cache[k];
}
// Load decompiled classes wired to each other via Module._load
const origLoad = Module._load;
let DecSV, DecRange;
Module._load = function(req, parent, isMain) {
  if (req === './semver' || req === './semver.js' || req === '../classes/semver' || req.endsWith('/classes/semver.js')) {
    return origLoad.call(this, decSvPath, parent, isMain);
  }
  if (req === './comparator' || req === './comparator.js' || req === '../classes/comparator' || req.endsWith('/classes/comparator.js')) {
    return origLoad.call(this, decCompPath, parent, isMain);
  }
  if (req === './range' || req === './range.js' || req === '../classes/range' || req.endsWith('/classes/range.js')) {
    return origLoad.call(this, decRangePath, parent, isMain);
  }
  return origLoad.apply(this, arguments);
};
try {
  DecSV = require(decSvPath);
  DecRange = require(decRangePath);
} finally {
  Module._load = origLoad;
}

let total = 0, passed = 0;
const failures = [];
function check(label, fnOrig, fnDec) {
  total++;
  let oVal, oErr = null, dVal, dErr = null;
  try { oVal = fnOrig(); } catch (e) { oErr = e.message; }
  try { dVal = fnDec(); } catch (e) { dErr = e.message; }
  try {
    if (oErr !== null || dErr !== null) {
      assert.strictEqual(dErr !== null, oErr !== null, `err mismatch: orig=${oErr} dec=${dErr}`);
    } else {
      assert.deepStrictEqual(dVal, oVal);
    }
    passed++;
  } catch (e) {
    failures.push({ name: label, err: e.message.slice(0, 140) });
  }
}

for (const [r, v, opts] of require(path.join(fixDir, 'range-include.js'))) {
  check(`Range(${r}).test(${v})`, () => new OrigRange(r, opts).test(new OrigSV(v, opts)), () => new DecRange(r, opts).test(new DecSV(v, opts)));
}
for (const [r, v, opts] of require(path.join(fixDir, 'range-exclude.js'))) {
  check(`!Range(${r}).test(${v})`, () => new OrigRange(r, opts).test(new OrigSV(v, opts)), () => new DecRange(r, opts).test(new DecSV(v, opts)));
}

process.stdout.write(JSON.stringify({ total, passed, failures }));
"""
        r_path = os.path.join(tmp, "run_sv_cls.js")
        with open(r_path, "w", encoding="utf-8") as f:
            f.write(runner)
        p = subprocess.run(
            [node_bin, r_path, semver_dir, dec_sv, dec_comp, dec_range, os.path.join(cache_sv, "test/fixtures")],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if p.returncode != 0:
            print(f"semver-classes runner crashed:\n{p.stderr[:1000]}")
            return 0, 0
        data = json.loads(p.stdout)
        pct = 100.0 * data["passed"] / max(1, data["total"])
        print(f"{'semver/classes (Range+SemVer)':<32} {data['passed']:>4}/{data['total']:<4} ({pct:5.1f}%)")
        for f_item in data["failures"][:show_failures]:
            print(f"   FAIL {f_item['name']}: {f_item['err']}")
        return data["passed"], data["total"]


def run_diff_suite(node_bin: str, nm_dir: str, show_failures: int = 5):
    """Decompile jsdiff (dist/diff.js UMD bundle) and differentially test diffChars,
    diffWords, diffLines, diffArrays, diffJson, createPatch, applyPatch."""
    js_path = os.path.join(nm_dir, "diff", "dist", "diff.js")
    dec_src = decompile_cjs_module(node_bin, js_path)
    with tempfile.TemporaryDirectory() as tmp:
        dec_path = os.path.join(tmp, "diff_decompiled.js")
        with open(dec_path, "w", encoding="utf-8") as f:
            f.write(dec_src)

        runner = r"""
const assert = require('assert');
const vm = require('vm');
const fs = require('fs');
function loadUmd(p) {
  const ctx = { console, Math, Date, Array, Object, String, Number, Boolean, RegExp, Error, TypeError, Map, Set, Symbol, Proxy, JSON, parseInt, parseFloat, isNaN, isFinite, undefined, require };
  ctx.globalThis = ctx; ctx.self = ctx; ctx.window = ctx; ctx.global = ctx;
  ctx.module = { exports: {} }; ctx.exports = ctx.module.exports;
  vm.runInNewContext(fs.readFileSync(p, 'utf8'), ctx, { filename: p });
  return ctx.Diff || ctx.module.exports;
}
const orig = loadUmd(process.argv[2]);
const dec = loadUmd(process.argv[3]);

const cases = [
  ['diffChars basic', () => orig.diffChars('beep boop', 'beep boob blah'), () => dec.diffChars('beep boop', 'beep boob blah')],
  ['diffChars empty', () => orig.diffChars('', 'abc'), () => dec.diffChars('', 'abc')],
  ['diffChars equal', () => orig.diffChars('hello', 'hello'), () => dec.diffChars('hello', 'hello')],
  ['diffWords basic', () => orig.diffWords('beep boop', 'beep boob blah'), () => dec.diffWords('beep boop', 'beep boob blah')],
  ['diffWords ignoreCase', () => orig.diffWords('Hello World', 'hello world', { ignoreCase: true }), () => dec.diffWords('Hello World', 'hello world', { ignoreCase: true })],
  ['diffLines multi', () => orig.diffLines('a\nb\nc\nd\n', 'a\nx\nc\nd\ne\n'), () => dec.diffLines('a\nb\nc\nd\n', 'a\nx\nc\nd\ne\n')],
  ['diffLines trim', () => orig.diffLines('  a\n  b\n', 'a\nc\n', { ignoreWhitespace: true }), () => dec.diffLines('  a\n  b\n', 'a\nc\n', { ignoreWhitespace: true })],
  ['diffArrays nums', () => orig.diffArrays([1, 2, 3, 4], [1, 3, 5, 4]), () => dec.diffArrays([1, 2, 3, 4], [1, 3, 5, 4])],
  ['diffJson nested', () => orig.diffJson({ a: 1, b: [2, 3], c: 'x' }, { a: 1, b: [2, 4], d: true }), () => dec.diffJson({ a: 1, b: [2, 3], c: 'x' }, { a: 1, b: [2, 4], d: true })],
  ['createPatch + applyPatch', () => {
    const p = orig.createPatch('f.txt', 'line1\nline2\nline3\n', 'line1\nLINE2\nline3\nline4\n');
    return [p, orig.applyPatch('line1\nline2\nline3\n', p)];
  }, () => {
    const p = dec.createPatch('f.txt', 'line1\nline2\nline3\n', 'line1\nLINE2\nline3\nline4\n');
    return [p, dec.applyPatch('line1\nline2\nline3\n', p)];
  }],
];

let total = 0, passed = 0;
const failures = [];
for (const [name, fnO, fnD] of cases) {
  total++;
  try {
    const o = fnO();
    const d = fnD();
    assert.deepStrictEqual(JSON.parse(JSON.stringify(d)), JSON.parse(JSON.stringify(o)));
    passed++;
  } catch (e) {
    failures.push({ name, err: e.message.slice(0, 160) });
  }
}
process.stdout.write(JSON.stringify({ total, passed, failures }));
"""
        r_path = os.path.join(tmp, "run_diff.js")
        with open(r_path, "w", encoding="utf-8") as f:
            f.write(runner)
        p = subprocess.run([node_bin, r_path, js_path, dec_path], capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            print(f"diff runner crashed:\n{p.stderr[:1000]}")
            return 0, 0
        data = json.loads(p.stdout)
        pct = 100.0 * data["passed"] / max(1, data["total"])
        print(f"{'diff (jsdiff Diff classes)':<32} {data['passed']:>4}/{data['total']:<4} ({pct:5.1f}%)")
        for f_item in data["failures"][:show_failures]:
            print(f"   FAIL {f_item['name']}: {f_item['err']}")
        return data["passed"], data["total"]


def run_minimatch_suite(node_bin: str, nm_dir: str, show_failures: int = 5):
    """Decompile minimatch CJS index.js (Minimatch class) and differentially test
    glob matching, negation, extglobs, globstar, and braces."""
    js_path = os.path.join(nm_dir, "minimatch", "dist", "commonjs", "index.js")
    dec_src = decompile_cjs_module(node_bin, js_path)
    with tempfile.TemporaryDirectory() as tmp:
        dec_path = os.path.join(tmp, "minimatch_decompiled.js")
        with open(dec_path, "w", encoding="utf-8") as f:
            f.write(dec_src)

        runner = r"""
const assert = require('assert');
const orig = require(process.argv[2]);
const dec = require(process.argv[3]);

const patterns = [
  ['foo.js', '*.js', {}],
  ['a/b/c.js', '**/*.js', {}],
  ['a/b/c.ts', '**/*.js', {}],
  ['.hidden', '*', {}],
  ['.hidden', '*', { dot: true }],
  ['foo/bar', 'foo/{bar,baz}', {}],
  ['foo/qux', 'foo/{bar,baz}', {}],
  ['abc', '!def', {}],
  ['def', '!def', {}],
  ['FOO.JS', '*.js', { nocase: true }],
  ['a/b/c', 'a/*/c', {}],
  ['a/b/d/c', 'a/*/c', {}],
  ['file1.txt', 'file[0-9].txt', {}],
  ['filea.txt', 'file[0-9].txt', {}],
  ['ab', '+(a|b)', {}],
  ['c', '+(a|b)', {}],
  ['foo', '!(bar)', {}],
  ['bar', '!(bar)', {}],
];

let total = 0, passed = 0;
const failures = [];
for (const [target, pat, opts] of patterns) {
  total++;
  try {
    const o = orig.minimatch(target, pat, opts);
    const d = dec.minimatch(target, pat, opts);
    assert.strictEqual(d, o);
    passed++;
  } catch (e) {
    failures.push({ name: `minimatch(${target}, ${pat})`, err: e.message.slice(0, 160) });
  }
}
process.stdout.write(JSON.stringify({ total, passed, failures }));
"""
        r_path = os.path.join(tmp, "run_mm.js")
        with open(r_path, "w", encoding="utf-8") as f:
            f.write(runner)
        p = subprocess.run([node_bin, r_path, js_path, dec_path], capture_output=True, text=True, timeout=30)
        if p.returncode != 0:
            print(f"minimatch runner crashed:\n{p.stderr[:1000]}")
            return 0, 0
        data = json.loads(p.stdout)
        pct = 100.0 * data["passed"] / max(1, data["total"])
        print(f"{'minimatch (Minimatch class)':<32} {data['passed']:>4}/{data['total']:<4} ({pct:5.1f}%)")
        for f_item in data["failures"][:show_failures]:
            print(f"   FAIL {f_item['name']}: {f_item['err']}")
        return data["passed"], data["total"]


def main():
    parser = argparse.ArgumentParser(description="Run real-world upstream test suites against View8 decompiled modules.")
    parser.add_argument("--show-failures", type=int, default=5)
    parser.add_argument("--all", action="store_true", help="Also run experimental suites (diff, minimatch)")
    args = parser.parse_args()

    node = shutil.which("node")
    if not node:
        raise SystemExit("Error: 'node' binary not found on PATH")
    nm_dir = _find_npm_node_modules(node)

    print("=" * 64)
    print("View8 Real-World Upstream Test-Suite Execution Benchmark")
    print("=" * 64)
    suites = [
        run_ini_suite,
        run_brace_expansion_suite,
        run_semver_suite,
        run_semver_classes_suite,
        run_diff_suite,
        run_minimatch_suite,
    ]
    tot_p = tot_n = 0
    for fn in suites:
        p, n = fn(node, nm_dir, show_failures=args.show_failures)
        tot_p += p
        tot_n += n
    print("-" * 64)
    pct = 100.0 * tot_p / max(1, tot_n)
    print(f"{'TOTAL':<32} {tot_p:>4}/{tot_n:<4} ({pct:5.1f}%)")
    print("=" * 64)


if __name__ == "__main__":
    main()
