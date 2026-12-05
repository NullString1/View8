# View8 (Enhanced)

**View8** is a static analysis and reverse engineering tool designed to decompile serialized V8 bytecode objects (`.jsc` files / Bytenode caches) into readable, high-level JavaScript-like pseudocode.

This enhanced version brings major decompilation improvements, pure Python snapshot and header analysis, and cross-platform Linux / macOS / Windows support.

> [!NOTE]
> **Disclaimer:** The enhancements and improvements in this fork were developed with the assistance of AI.

---

## Before vs After Comparison

### Original View8 Output
```javascript
function func_unknown_0x1338ca92f959(a0, a1, a2, a3, a4)
{
    r1 = Scope[0]
    Scope[1][2] = "amber-7749-octarine"
    Scope[1][3] = "FLAG{jsc_round_trip_works}"
    ACCU = func_unknown_0x1338ca92fa49(process["argv"][2])
    return undefined
}
function func_unknown_0x1338ca92fa49(a0)
{
    if (!(typeof(a0) == string))
        || (a0[<unknown>] === 0)
    {
        ACCU = <unknown>[<unknown>]("usage: node check.js <input")
        return undefined
    }
    if (a0 === Scope[1][2])
    {
        ACCU = <unknown>[<unknown>](("ACCESS GRANTED: " + Scope[1][3]))
    }
    else
    {
        ACCU = <unknown>[<unknown>]("denied")
    }
    return undefined
}
```

### Enhanced View8 Output
```javascript
function func_unknown_0x1338ca92f959(a0, a1, a2, a3, a4)
{
    r1 = Scope[0]
    Scope[1][2] = "amber-7749-octarine"
    Scope[1][3] = "FLAG{jsc_round_trip_works}"
    func_check_0x1338ca92fa49(process.argv[2])
    return undefined
}
function func_check_0x1338ca92fa49(a0)
{
    if (!(typeof a0 === 'string') || (a0.length === 0))
    {
        console.log("usage: node check.js <input>");
        return undefined
    }
    if (a0 === Scope[1][2])
    {
        console.log(("ACCESS GRANTED: " + Scope[1][3]));
    }
    else
    {
        console.log("denied");
    }
    return undefined
}
```

---

## Key Improvements

1. **Pure Python Header Parsing & Dynamic Version Detection**:
   - Native Python decoder (`Parser/header.py`) for both legacy (24-byte) and modern (28/32-byte) `.jsc` headers.
   - Computes V8's `Version::Hash()` algorithm (64-bit & 32-bit, forward & reverse fold orders) to match **any** V8 version hash against official Node.js and Electron release indexes using only Python's standard library (with an offline fallback table).
   - Removed Windows-only `VersionDetector.exe` requirement; works seamlessly across Linux, macOS, and Windows.
   - Cross-platform disassembler options: `--d8` and `--d8-dir` with automatic PATH / directory scanning.

2. **Offline Per-Checksum Constant Pool & Read-Only Heap Enrichment**:
   - Automatically resolves `<unknown>` pool slots using pure-Python V8 snapshot walking (`Parser/snapshot.py`) and per-checksum JSON lookup tables (`Parser/tables/0x<ro_checksum>.json`, `Parser/tables/root_strings.json`, `Parser/tables_db.py`).
   - Prepopulated for **Node 24 (V8 13.6)**, **Node 26 (V8 14.6)**, and **Node 27 (V8 15.6)**.
   - Resolves runtime globals (`console`, `process`, `Math`), Read-Only Heap strings (`log`, `length`), inline strings, Smis, and oddballs (`undefined`, `null`, `true`, `false`) **completely offline with zero Node.js execution**.
   - Includes `scripts/update_v8_db.py` to generate new per-checksum JSON tables safely offline via `node --trace-deserialization -e ""`.

3. **Accurate SFI Function Name Resolution**:
   - Resolves actual function names from `[SharedFunctionInfo]` metadata and string pools (e.g. `check`, `alpha`, `beta`) rather than generic `func_unknown_<address>`.

4. **Modern JavaScript Syntax Translation**:
   - **`TestTypeOf`**: Translates opcode type flags (#0..#7) to standard strict JavaScript expressions (e.g. `typeof a0 === 'string'`).
   - **Dot Property Notation**: Automatically formats property lookups using standard dot notation (`process.argv[2]`, `a0.length`, `console.log`) instead of bracketed strings.
   - **Call Expression Folding**: Eliminates redundant intermediate `ACCU = ...` lines for standalone statement calls.
   - **Zero External Dependencies**: Pure standard-library Python without requiring 3rd-party packages.

---

## Requirements

- **Python 3.8+** (Standard Library only; no `pip` dependencies required).
- A compatible **`d8` binary** or V8 disassembler when decompiling raw `.jsc` files directly (not needed for `-f disassembled` or `decompile_dump()`).

### Updating the Offline V8 Lookup Database

To add Read-Only Heap strings for another official Node.js release (without ever loading or executing untrusted `.jsc` files):

```bash
python3 scripts/update_v8_db.py --from-node /path/to/node
```

---

## Usage

### Command-Line Arguments

- `--inp`, `-i`: Path to input file (raw `.jsc` or disassembled text).
- `--out`, `-o`: Path to output file or directory tree.
- `--input_format`, `-f`: `raw` (default), `disassembled`, or `serialized`.
- `--export_format`, `-e`: `decompiled` (default), `v8_opcode`, `translated`, `serialized`.
- `--d8`: Path to `d8` executable.
- `--d8-dir`: Directory containing versioned `d8` binaries.
- `--jsc`: Path to `.jsc` file for constant pool enrichment when `--input_format disassembled` is used.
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

# Decompile using a specific d8 binary
python3 view8.py --inp app.jsc --d8 /path/to/d8-13.6 --out app.decompiled.js

# Decompile an already disassembled dump (with optional .jsc pool enrichment)
python3 view8.py --inp dump.txt --input_format disassembled --jsc app.jsc --out app.decompiled.js
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -p "*.py"
```
