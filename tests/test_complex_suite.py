"""Large complex stress-test suite and dataset benchmark harness for View8.

Compiles complex modern JavaScript scenarios (and external benchmark datasets
when available) using live Node.js 24 (V8 13.6) ``--print-bytecode`` and
``vm.Script().createCachedData()`` to verify View8's parser, translator,
simplifier, snapshot enrichment, ScopeInfo recovery, and nested export end-to-end.
"""

import io
import json
import os
import shutil
import subprocess
import unittest
from contextlib import redirect_stdout

from view8 import decompile_dump

DATASET_60 = "/mdata/NS/Projects/jsc-edit/dataset/benchmark_suite_60_authentic.json"
DATASET_400 = "/mdata/NS/Projects/jsc-edit/dataset/distillation_suite_v9_400.json"


def _node_bin():
    return shutil.which("node")


def _compile_and_dump_batch(cases):
    """Compile a list of (name, js_source, invoke_js) in one Node.js invocation.

    Returns ``(dump_text, jsc_bytes)`` where ``dump_text`` is the V8
    ``--print-bytecode`` output for the user functions and ``jsc_bytes`` is the
    serialized ``.jsc`` cachedData for the combined script.
    """
    node = _node_bin()
    if not node:
        return None, None

    # Build a single JS source containing all test functions and an eager call
    # block (wrapped in try/catch) so V8 compiles every function's bytecode.
    src_parts = []
    filter_names = []
    for name, js_src, invoke in cases:
        src_parts.append(js_src)
        filter_names.append(name)
        if invoke:
            src_parts.append(f"try {{ {invoke}; }} catch (_) {{}}")
    combined_src = "\n".join(src_parts)

    # 1. Produce .jsc cachedData via vm.Script (no --print-bytecode noise)
    jsc_driver = (
        "const vm = require('vm');\n"
        f"const src = {json.dumps(combined_src)};\n"
        "const s = new vm.Script(src, { produceCachedData: true });\n"
        "try { s.runInNewContext({ console: { log(){} }, process: { argv: [] } }); } catch (_) {}\n"
        "const buf = s.createCachedData();\n"
        "process.stdout.write(buf.toString('base64'));\n"
    )
    jsc_proc = subprocess.run(
        [node, "-e", jsc_driver], capture_output=True, text=True, timeout=30
    )
    import base64
    jsc_bytes = base64.b64decode(jsc_proc.stdout.strip()) if jsc_proc.returncode == 0 and jsc_proc.stdout.strip() else None

    # 2. Dump bytecode via --print-bytecode --print-bytecode-filter
    # Use a common prefix filter so only our test functions are printed.
    dump_driver = (
        "const vm = require('vm');\n"
        f"const src = {json.dumps(combined_src)};\n"
        "const s = new vm.Script(src);\n"
        "try { s.runInNewContext({ console: { log(){} }, process: { argv: [] } }); } catch (_) {}\n"
    )
    dump_proc = subprocess.run(
        [node, "--print-bytecode", "--print-bytecode-filter=v8case_*", "-e", dump_driver],
        capture_output=True,
        text=True,
        timeout=30,
    )
    dump_text = (dump_proc.stdout or "") + "\n" + (dump_proc.stderr or "")
    return dump_text, jsc_bytes


COMPLEX_CASES = [
    (
        "v8case_nullish_false",
        """function v8case_nullish_false(a, b) {
            if (!(a ?? b)) { return "empty"; }
            return "ok";
        }""",
        "v8case_nullish_false(null, 0); v8case_nullish_false(1, 2);",
        ["return \"empty\"", "return \"ok\""],
    ),
    (
        "v8case_smi_switch",
        """function v8case_smi_switch(x) {
            switch (x) {
                case 0: return "zero";
                case 1: return "one";
                case 2:
                case 3: return "two_or_three";
                default: return "other";
            }
        }""",
        "v8case_smi_switch(0); v8case_smi_switch(2); v8case_smi_switch(9);",
        ["switch", "two_or_three", "other"],
    ),
    (
        "v8case_string_switch",
        """function v8case_string_switch(cmd) {
            switch (cmd) {
                case "start": return 1;
                case "stop": return 2;
                case "restart": return 3;
                default: return -1;
            }
        }""",
        'v8case_string_switch("start"); v8case_string_switch("x");',
        ["\"start\"", "\"stop\"", "\"restart\""],
    ),
    (
        "v8case_try_catch_jump",
        """function v8case_try_catch_jump(x) {
            let r = 0;
            try {
                if (x < 0) throw new Error("neg");
                r = x * 2;
            } catch (e) {
                r = -1;
            }
            return r;
        }""",
        "v8case_try_catch_jump(5); v8case_try_catch_jump(-1);",
        ["try", "catch", "throw"],
    ),
    (
        "v8case_try_catch_return",
        """function v8case_try_catch_return(x) {
            try {
                if (!x) throw "bad";
                return x + 1;
            } catch (err) {
                return "caught";
            }
        }""",
        "v8case_try_catch_return(0); v8case_try_catch_return(2);",
        ["try", "catch", "\"caught\""],
    ),
    (
        "v8case_for_in",
        """function v8case_for_in(obj) {
            let count = 0;
            for (const k in obj) {
                if (obj[k] > 0) count++;
            }
            return count;
        }""",
        "v8case_for_in({ a: 1, b: -2, c: 3 });",
        ["for (", " in ", "return"],
    ),
    (
        "v8case_for_of",
        """function v8case_for_of(arr) {
            let total = 0;
            for (const item of arr) {
                total += item;
            }
            return total;
        }""",
        "v8case_for_of([1, 2, 3]);",
        ["for (", " of ", "return"],
    ),
    (
        "v8case_while_break_continue",
        """function v8case_while_break_continue(n) {
            let i = 0, sum = 0;
            while (i < n) {
                i++;
                if (i % 2 === 0) continue;
                if (i > 15) break;
                sum += i;
            }
            return sum;
        }""",
        "v8case_while_break_continue(20);",
        ["while", "return"],
    ),
    (
        "v8case_do_while",
        """function v8case_do_while(n) {
            let x = 1;
            do {
                x = x * 2;
            } while (x < n);
            return x;
        }""",
        "v8case_do_while(10);",
        ["return"],
    ),
    (
        "v8case_async_await",
        """async function v8case_async_await(p) {
            const v = await p;
            return v ? v + 1 : 0;
        }""",
        "v8case_async_await(Promise.resolve(5));",
        ["await"],
    ),
    (
        "v8case_generator",
        """function* v8case_generator(n) {
            for (let i = 0; i < n; i++) {
                yield i * 2;
            }
        }""",
        "const g = v8case_generator(3); g.next();",
        ["return"],
    ),
    (
        "v8case_Derived",
        """class v8case_Base {
            constructor(x) { this.x = x; }
        }
        class v8case_Derived extends v8case_Base {
            constructor(x, y) {
                super(x);
                this.y = y;
            }
            v8case_sum() { return this.x + this.y; }
        }""",
        "new v8case_Derived(3, 4).v8case_sum();",
        ["FindNonDefaultConstructorOrConstruct"],
    ),
    (
        "v8case_spread_construct_call",
        """function v8case_spread_construct_call(Cls, fn, a, rest) {
            const inst = new Cls(a, ...rest);
            return fn(inst, ...rest);
        }""",
        "v8case_spread_construct_call(Array, (...x) => x.length, 1, [2, 3]);",
        ["new ", "..."],
    ),
    (
        "v8case_delete_and_clone",
        """function v8case_delete_and_clone(obj, key) {
            const copy = { ...obj };
            delete copy[key];
            return copy;
        }""",
        'v8case_delete_and_clone({ a: 1, b: 2 }, "a");',
        ["...", "delete "],
    ),
    (
        "v8case_regexp_flags",
        """function v8case_regexp_flags(s) {
            const re = /foo\\d+/gi;
            return re.test(s);
        }""",
        'v8case_regexp_flags("FOO123");',
        ["/gi", ".test("],
    ),
    (
        "v8case_bigint_and_float",
        """function v8case_bigint_and_float(x) {
            const big = 9007199254740993n + 7n;
            const pi = 3.141592653589793;
            return x ? big : pi;
        }""",
        "v8case_bigint_and_float(true); v8case_bigint_and_float(false);",
        ["9007199254740993n", "3.14159"],
    ),
    (
        "v8case_closures_scope",
        """function v8case_closures_scope(init) {
            const SECRET_KEY = "k-" + init;
            let counter = 0;
            function v8case_inner_inc(delta) {
                counter = counter + delta;
                return SECRET_KEY + ":" + counter;
            }
            return v8case_inner_inc(5);
        }""",
        'v8case_closures_scope("abc");',
        ["SECRET_KEY", "counter", "\"k-\""],
    ),
    (
        "v8case_bitwise_mix",
        """function v8case_bitwise_mix(a, b) {
            let x = (a & 0xff) | ((b << 8) ^ 0x55);
            return (~x >>> 1) + (a >> 2);
        }""",
        "v8case_bitwise_mix(42, 7);",
        ["&", "|", "^", ">>>", ">>"],
    ),
    (
        "v8case_typeof_null_undef",
        """function v8case_typeof_null_undef(v) {
            if (v === null) return "null";
            if (v === undefined) return "undef";
            if (typeof v === "string") return "str";
            if (typeof v === "number") return "num";
            return "other";
        }""",
        'v8case_typeof_null_undef(null); v8case_typeof_null_undef("a");',
        ["== null", "== undefined", "typeof "],
    ),
    (
        "v8case_special_strings",
        """function v8case_special_strings(x) {
            return x ? "usage: <cmd> --flag=\\"val\\"" : "a > b && c < d";
        }""",
        "v8case_special_strings(true); v8case_special_strings(false);",
        ["<cmd>", "a > b && c < d"],
    ),
    (
        "v8case_nested_branches",
        """function v8case_nested_branches(a, b, c) {
            if (a > 0) {
                if (b > 0) {
                    return c > 0 ? 1 : 2;
                } else {
                    return 3;
                }
            } else if (b < 0) {
                return 4;
            } else {
                return 5;
            }
        }""",
        "v8case_nested_branches(1, 1, 1); v8case_nested_branches(-1, -1, 0);",
        ["if (", "else", "return"],
    ),
    (
        "v8case_recursive_fib",
        """function v8case_recursive_fib(n) {
            if (n <= 1) return n;
            return v8case_recursive_fib(n - 1) + v8case_recursive_fib(n - 2);
        }""",
        "v8case_recursive_fib(5);",
        ["v8case_recursive_fib"],
    ),
    (
        "v8case_mutable_literals",
        """function v8case_mutable_literals(k, v) {
            const arr = [10, 20, 30];
            const obj = { first: 1, second: 2 };
            arr[0] = v;
            obj[k] = arr[0];
            return obj;
        }""",
        'v8case_mutable_literals("third", 99);',
        ["return"],
    ),
    (
        "v8case_short_circuit",
        """function v8case_short_circuit(a, b, c) {
            return (a && b) || c || "fallback";
        }""",
        'v8case_short_circuit(1, 0, "");',
        ["\"fallback\""],
    ),
]


class TestComplexDecompilationSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not _node_bin():
            raise unittest.SkipTest("node binary not available on PATH")
        cls.dump_text, cls.jsc_bytes = _compile_and_dump_batch(
            [(n, src, inv) for n, src, inv, _ in COMPLEX_CASES]
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            cls.decompiled = decompile_dump(cls.dump_text, jsc_source=cls.jsc_bytes)
        cls.stdout_log = buf.getvalue()

    def test_zero_decompilation_warnings(self):
        self.assertNotIn("Warning! failed to decompile", self.stdout_log)

    def test_all_complex_scenarios_present_and_decompiled(self):
        for name, _, _, expected_tokens in COMPLEX_CASES:
            with self.subTest(case=name):
                self.assertIn(name, self.decompiled, f"Missing function {name}")
                # Extract just this function's body for token assertions
                idx = self.decompiled.find(f"function func_{name}_")
                if idx < 0:
                    idx = self.decompiled.find(name)
                end_idx = self.decompiled.find("\nfunction ", idx + 1)
                fn_text = self.decompiled[idx:] if end_idx < 0 else self.decompiled[idx:end_idx]
                for tok in expected_tokens:
                    self.assertIn(tok, fn_text, f"Expected {tok!r} in {name}:\n{fn_text}")

    def test_nested_export_on_complex_suite(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            nested = decompile_dump(self.dump_text, jsc_source=self.jsc_bytes, nested=True)
        self.assertNotIn("Warning! failed to decompile", buf.getvalue())
        self.assertIn("v8case_closures_scope", nested)
        self.assertIn("v8case_inner_inc", nested)


class TestExternalBenchmarkDataset(unittest.TestCase):
    def _run_dataset(self, path, max_items=None):
        if not _node_bin():
            self.skipTest("node binary not available on PATH")
        if not os.path.isfile(path):
            self.skipTest(f"dataset not found: {path}")

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if max_items is not None:
            data = data[:max_items]

        # Compile all dataset functions in one Node.js invocation with a unique prefix
        src_lines = []
        expected_names = []
        for i, item in enumerate(data):
            js = item.get("js_source", "")
            orig_name = item.get("name", f"fn_{i}")
            if not js:
                continue
            # Wrap each item in a uniquely named wrapper or rename function
            tag = f"v8bench_{i}_{orig_name}"
            # Replace first `function <orig_name>` with `function <tag>`
            renamed = js.replace(f"function {orig_name}", f"function {tag}", 1)
            if renamed == js:
                continue
            src_lines.append(renamed)
            # Trigger eager bytecode compilation with first test input (or no args)
            args = (item.get("test_inputs") or [[]])[0]
            arg_str = ", ".join(json.dumps(a) for a in args) if isinstance(args, list) else ""
            src_lines.append(f"try {{ {tag}({arg_str}); }} catch (_) {{}}")
            expected_names.append(tag)

        combined = "\n".join(src_lines)
        driver = (
            "const vm = require('vm');\n"
            f"const src = {json.dumps(combined)};\n"
            "const s = new vm.Script(src);\n"
            "try { s.runInNewContext({ console: { log(){} } }); } catch (_) {}\n"
        )
        proc = subprocess.run(
            [_node_bin(), "--print-bytecode", "--print-bytecode-filter=v8bench_*", "-e", driver],
            capture_output=True,
            text=True,
            timeout=60,
        )
        dump_text = (proc.stdout or "") + "\n" + (proc.stderr or "")

        buf = io.StringIO()
        with redirect_stdout(buf):
            out = decompile_dump(dump_text)
        log = buf.getvalue()

        warnings = [l for l in log.splitlines() if "Warning! failed to decompile" in l]
        self.assertEqual(warnings, [], f"Decompilation warnings:\n" + "\n".join(warnings))
        for tag in expected_names:
            self.assertIn(tag, out, f"Dataset function {tag} missing from output")
        return len(expected_names)

    def test_benchmark_suite_60_authentic(self):
        n = self._run_dataset(DATASET_60)
        self.assertGreaterEqual(n, 50)

    def test_distillation_suite_400(self):
        n = self._run_dataset(DATASET_400)
        self.assertGreaterEqual(n, 350)


if __name__ == "__main__":
    unittest.main()
