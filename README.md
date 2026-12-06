# View8 (Enhanced)

**View8** is a static analysis and reverse engineering tool that decompiles serialized V8 bytecode objects (`.jsc` / Bytenode caches and `node --print-bytecode` / `d8` dumps) into readable, idiomatic, and optionally **executable** JavaScript.

This enhanced fork brings pure-Python V8 snapshot & `ScopeInfo` analysis, modern V8 13.6+ opcode & control-flow fidelity, idiomatic JS reconstruction (`for..of`, `for`, ES6 `class`), standalone `--runnable` output, cross-platform Linux / macOS / Windows support, and an automated real-world test & benchmark suite.

> [!NOTE]
> **Disclaimer:** The enhancements and improvements in this fork were developed with the assistance of AI.

---

## Verified Benchmarks

| Benchmark | Result | Scope |
|---|---|---|
| **Real-World JS Syntax Validity** (`scripts/benchmark_realworld.py`) | **40,963 / 40,963 (100.0%)** | 12 real-world Node.js libraries (`semver`, `ini`, `brace-expansion`, `diff`, `jsonparse`, `http-cache-semantics`, `iconv-lite`, `lru-cache`, `minimatch`, `glob`, `tar`, `ip-address`) — 0 crashes, 0 warnings |
| **Real-World Upstream Execution** (`scripts/benchmark_realworld_exec.py`) | **675 / 675 (100.0%)** | Full upstream & differential test suites executed on decompiled `--runnable` modules: `ini` (39/39), `brace-expansion` (151/151), `semver` (233/233), `semver/classes` (224/224), `diff` (10/10), `minimatch` (18/18) |
| **Synthetic Accuracy Suite** (`scripts/benchmark_accuracy.py`) | **60 / 60 (100.0%)** | Syntax + raw & scoped execution match |
| **Distillation Suite** (`distillation_suite_v9_400.json`) | **420 / 420 (100.0%)** | Syntax + raw & scoped execution match |
| **Unit & Integration Tests** (`tests/`) | **31 / 31** | Header parsing, snapshot decoding, translation, control flow, idiomatic passes, runnable closures, `async`/`await`, `function*`/`yield`, templates, rest/default params |

---

## Before vs After Comparison

### Original JavaScript Source (Node 24 / V8 13.6)
```javascript
async function summarize(items, opts = {}) {
  const prefix = opts?.prefix ?? "item";
  const out = [];
  for (const item of items) {
    if (!item) continue;
    const val = await Promise.resolve(item.name);
    out.push(`${prefix}:${val}`);
  }
  return out.length > 0 ? out.join(", ") : "empty";
}
```

### Enhanced View8 Output (15 lines — valid, runnable JS)
```javascript
async function func_summarize_0x3bcb407f8299(a0, a1 = {})
{
	const r4 = a1?.prefix ?? "item"
	const r5 = []
	for (const r7 of a0)
	{
		if (!r7)
		{
			continue
		}
		const r8 = await Promise.resolve(r7.name)
		r5.push(`${r4}:${r8}`)
	}
	return (r5.length > 0) ? r5.join(", ") : "empty"
}
```

> **What changed in this single function:**
> - **110 lines → 15 lines (-86%)** and goes from unparseable pseudocode (`SyntaxError`) to directly executable JS, statement-for-statement identical to the original source.
> - Recovers real function name (`func_summarize_...`), `async function` header, default parameter `a1 = {}`, and block-scoped `const`/`let` declarations (`const r4`, `const r5`, `for (const r7 of a0)`, `const r8`).
> - Reconstructs optional chaining + nullish coalescing (`const r4 = a1?.prefix ?? "item"`).
> - Strips V8's `_AsyncFunctionEnter` outer `try`/`catch` wrapper and `_GeneratorGetResumeMode` guards into `const r8 = await Promise.resolve(r7.name)`.
> - Collapses 45 lines of `GetIterator` + `while (true)` + broken `try { ... catch {} }` epilogue into `for (const r7 of a0)`.
> - Reconstructs the ES6 template literal `r5.push(\`${r4}:${r8}\`)` and ternary `return (r5.length > 0) ? r5.join(", ") : "empty"`.
> - Fixes operator precedence (`!r18 === 0`, `!ACCU == undefined`) and dot property notation (`r7.name`, `r5.push`, `r5.join`).

<details>
<summary>Original View8 Output (110 lines — broken <code>try/catch</code> syntax, raw iterator &amp; async state machine)</summary>

```javascript
function func_unknown(a0, a1)
{
	r9 = <closure>
	r10 = <this>
	r2 = ACCU
	r9 = Scope[0]
	try
	{
		r0 = a0
		ACCU = a1
		if (a1 == undefined)
		{
			ACCU = {}
		}
		else
		{
			ACCU = a1
		}
		r1 = ACCU
		r10 = r1
		if (!ACCU == undefined)
		{
			ACCU = r10["prefix"]
		}
		else
		{
			ACCU = undefined
		}
		if (!ACCU == undefined)
		{
			ACCU = "item"
		}
		r4 = ACCU
		r5 = []
		r11 = GetIterator(r0)
		r10 = r11["next"]
		r12 = false
		ACCU = null
		r15 = null
		r16 = Scope[0]
		try
		{
			while (true)
			{
				r12 = true
				r17 = r10()
				if (r17["done"]) break
				r12 = false
				r7 = r17["value"]
				if (!r17["value"])
				{
					continue
				}
				r18 = Promise["resolve"](r7["name"])
				r17 = r2
				r17 = await r18
				r18 = _GeneratorGetResumeMode(r2)
				if (!r18 === 0)
				{
					ACCU = r17
				}
				r8 = r17
				r19 = String(r4)
				r19 = (r19 + ":")
				r19 = (r19 + String(r8))
				ACCU = r5["push"](r19)
			}
			ACCU = -1
			r14 = -1
			r13 = -1
		}
		catch
		{
			r14 = ACCU
			r13 = 0
			r15 = null
		}
		if (!r12)
		{
			r17 = Scope[0]
			try
			{
				if (!r11["return"] == undefined)
				{
					ACCU = r11["return"]()
				}
				catch {}
			}
		}
		if (r13 === 0)
		{
			ACCU = r15
			ACCU = r14
		}
		ACCU = r5["length"] > 0
		if (r5["length"] > 0)
		{
			ACCU = r5["join"](", ")
		}
		else
		{
			ACCU = "empty"
		}
		r11 = ACCU
		r10 = r2
		return r11
	}
	catch {}
	r11 = ACCU
	ACCU = null
	r10 = r2
	return r11
}
```

</details>

---

## Key Improvements

### 1. Pure Python Header Parsing & Dynamic Version Detection
- Unified native Python `.jsc` header decoder (`Parser/header.py`) supporting both legacy (24-byte) and modern (28/32-byte) V8 code-cache headers.
- Implements V8's `Version::Hash()` algorithm (64-bit & 32-bit, forward & reverse fold orders) to match **any** V8 version hash against official Node.js and Electron release indexes using only Python's standard library (with an offline fallback table).
- Removes the Windows-only `VersionDetector.exe` dependency; runs natively on Linux, macOS, and Windows with `--d8` / `--d8-dir` auto-discovery.

### 2. Offline Snapshot Walking, Constant Pool & `ScopeInfo` Recovery
- Pure-Python V8 snapshot walker (`Parser/snapshot.py`) with **pointer-compressed (`tag_size=4`)** and sandbox opcode support, decoding:
  - Inline/two-byte/non-internalized Unicode strings, Smis, `HeapNumber`, `BigInt`, and oddballs (`undefined`, `null`, `true`, `false`).
  - `ObjectBoilerplateDescription`, `ArrayBoilerplateDescription` (including empty `empty_fixed_array` boilerplates), and `RegExpBoilerplateDescription` literals with proper regex escaping.
  - Real lexical context variable names from **`ScopeInfo`** objects (replacing opaque `Scope[N][M]` indices with original variable names when available).
  - Actual function names from `[SharedFunctionInfo]` metadata instead of generic `func_unknown_<address>`.
- Per-checksum JSON lookup tables (`Parser/tables/0x<ro_checksum>.json`, `Parser/tables/root_strings.json`, `Parser/tables_db.py`) prepopulated for **Node 24 (V8 13.6)**, **Node 26 (V8 14.6)**, and **Node 27 (V8 15.6)**, plus automatic root/RO-heap caching on `--d8` miss — **completely offline with zero execution of untrusted `.jsc` files**.

### 3. Control-Flow, Scoping & V8 13.6+ Semantic Fidelity
- **Loops & Branching** (`Translate/jump_blocks.py`):
  - Accurate `try`/`catch` handler table parsing and `for..of` `try`/`catch` boundary handling.
  - Proper nested-loop `break` vs `continue` classification when an inner loop exit jumps directly to an enclosing loop's `JumpLoop` latch.
  - Fixed `close_section()` so empty object literals (`ACCU = {}`) are not mistaken for block braces.
  - Compound `if`, short-circuit `&&`/`||`, and nested expression diamond (`?.`/`??`/`?:`) reconstruction.
- **V8 13.6+ Opcodes** (`Translate/translate_table.py`):
  - Full `for..in` support (`ToObject`, `ForInEnumerate`, `ForInPrepare`, `ForInNext`, `ForInStep`, `JumpIfForInDone`, `GetEnumeratedKeyedProperty`).
  - `GetNamedPropertyFromSuper` / `LdaNamedPropertyFromSuper`, `CallAnyReceiver` (`.call(...)`), 0-arg `Construct` (`r0-r0` byte inspection), `CreateMappedArguments` / `CreateUnmappedArguments` → `arguments`, `TestTypeOf`, `BigInt`, and multi-register destructuring (`FindNonDefaultConstructorOrConstruct`, `ForInPrepare`) with ASI guards.
- **Register & Context Simplification** (`Simplify/simplify.py`, `Simplify/global_scope_replace.py`):
  - Tracks outer-loop register reads, reassigned function parameters, `ACCU` liveness across short-circuit headers, and receiver-scoped property-mutation invalidation (`delete obj[k]` / `obj[k] = val`).
  - Counts multi-token RHS assignments to `Scope[N][M]` so mutable closure variables are never misclassified as single-assignment constants.
  - Parent-first topological decompilation and anonymous closure address resolution.

### 4. Idiomatic JavaScript Reconstruction (`Simplify/idiomatic.py`)
- Synthesizes block-scoped `const` / `let` declarations (`const r4 = ...`, `let r0 = 0`, `for (let r1 = 0; ...)`, `for (const r7 of a0)`, `const [a, b] = ...`) via def-use & block-scope analysis, omitting already-declared registers from `--runnable` `var` headers.
- Reconstructs clean `for (const x of iter)` loops (including early-return `switch (r_mode)` iterator cleanup patterns), `for (const k in obj)` loops, C-style `for (let r = 0; r < len; r++)` loops, `while (cond)` and `do { ... } while (cond)` loops, `else if` chains, and array destructuring (`const [a, b = ""] = iter`).
- Reconstructs `async`/`await` (stripping V8's `_AsyncFunctionEnter` outer `try`/`catch` wrapper and per-`await` resume-mode guards), `function*` / `yield` (collapsing `_CreateJSGeneratorObject` / `_CreateIterResultObject` resume switches), ES6 `class` expressions from `DefineClass(ClassBoilerplate, ...)`, ES6 template literals (`` `...${x}...` ``), and `...rest` / default parameters in function signatures.
- Reconstructs optional chaining (`x?.prop`), nullish coalescing (`a ?? b`), ternary expressions (`cond ? a : b`), chained short-circuit value assignments (`a || b || c`, `a && b`), compound assignments (`r++`, `r--`, `r += x`), fluent call chains (`r3.push(a0.slice(r1))`), and inline object/array literal hydration.
- Formats chained property accesses with dot notation (`process.argv[2]`, `a0.hunks[r2].oldLines`, `Object.prototype.hasOwnProperty.call`), simplifies negated equalities (`!(a === b)` → `a !== b`), strips redundant outer parentheses and dead `Scope[N]` saves, inlines multi-arg staging registers and read-only parameter aliases, eliminates dead `ACCU` / dead stores, and strips implicit void `return undefined`.

### 5. Nested & Standalone Runnable Output (`--nested`, `--runnable`, `decompile_dump`)
- **`--nested`**: Hoists child closures into the top of their declaring parent's body using V8's `const_pool` declarer links.
- **`--runnable`**: Emits directly executable JavaScript with:
  - Per-function `var` declarations for registers and `ScopeInfo`-recovered locals.
  - Per-call lexical context arrays (`const _scope_N = [];`) so recursive functions and returned closures keep isolated lexical state.
  - Minimal `RUNNABLE_RUNTIME_SHIM` (`Scope`, `GetIterator`, `ToName`, `_getSuperProp`, `_forInKeys`, `_forInPrepare`, etc.).
- **Library API**: `decompile_dump(raw_dump, jsc_path=..., pool_overrides=..., nested=False, runnable=False)` for programmatic use without CLI invocations.

---

## Requirements

- **Python 3.8+** (Standard Library only; zero `pip` dependencies).
- A compatible **`d8` binary** (or V8 disassembler) only when decompiling raw `.jsc` files directly — not required for `--input_format disassembled`, `node --print-bytecode` dumps, or `decompile_dump()`.

### Updating the Offline JSON Lookup Tables

To generate a new per-checksum JSON table in `Parser/tables/` for another official Node.js or `d8` build (without ever loading or executing untrusted `.jsc` files):

```bash
python3 scripts/update_v8_db.py --from-node /path/to/node
# or from a d8 binary:
python3 scripts/update_v8_db.py --from-d8 /path/to/d8
```

---

## Usage

### Command-Line Arguments

- `--inp`, `-i`: Path to input file (raw `.jsc`, disassembled bytecode dump, or serialized pickle).
- `--out`, `-o`: Path to output file or directory tree.
- `--input_format`, `-f`: `raw` (default), `disassembled`, or `serialized`.
- `--export_format`, `-e`: `decompiled` (default), `v8_opcode`, `translated`, `serialized`.
- `--nested`: Export child closures nested inside their declaring parent functions.
- `--runnable`: Emit standalone runnable JS (nested hoisting, local `var` declarations, per-call lexical `_scope_N` arrays, and minimal runtime shim).
- `--d8`: Path to `d8` executable.
- `--d8-dir`: Directory containing versioned `d8` binaries.
- `--jsc`: Path to `.jsc` file for constant pool & `ScopeInfo` enrichment when `--input_format disassembled` is used.
- `--path`, `-p`: Path to custom disassembler binary.
- `--scope`: Propagate scope arguments (default: `1`).
- `--normalize`: Rebase address-based function names deterministically.
- `--normalize-map [CSV]`: Output CSV mapping original names to normalized names.
- `--detect-version`, `-V`: Detect V8, Node.js, and Electron versions from input `.jsc` file and exit.
- `--tree`, `-t`: Export as hierarchical directory tree starting from root function.

### Quick Start

```bash
# Detect V8, Node.js, and Electron versions from a .jsc file and exit
python3 view8.py --inp app.jsc --detect-version

# Decompile a .jsc file directly (using auto-detected d8)
python3 view8.py --inp app.jsc --out app.decompiled.js

# Decompile into nested, standalone runnable JS
python3 view8.py --inp app.jsc --runnable --out app.runnable.js

# Decompile using a specific d8 binary
python3 view8.py --inp app.jsc --d8 /path/to/d8-13.6 --out app.decompiled.js

# Decompile an already disassembled dump (with optional .jsc pool enrichment)
python3 view8.py --inp dump.txt --input_format disassembled --jsc app.jsc --nested --out app.decompiled.js
```

### Python API

```python
from view8 import decompile_dump

js_code = decompile_dump(
    bytecode_dump_text,
    jsc_path="app.jsc",   # optional: offline snapshot & ScopeInfo enrichment
    nested=True,          # hoist closures into declaring parent
    runnable=True,        # emit per-call lexical scopes & runtime shim
)
```

---

## Running Tests & Benchmarks

```bash
# Unit & integration tests
python3 -m unittest discover -s tests -v

# Synthetic 60-function accuracy benchmark (requires node on PATH)
python3 scripts/benchmark_accuracy.py

# Real-world upstream test-suite execution benchmark (675 tests across 6 npm libraries)
python3 scripts/benchmark_realworld_exec.py

# Real-world JS syntax validity benchmark (40,963 functions across 12 Node.js libraries)
python3 scripts/benchmark_realworld.py
```
