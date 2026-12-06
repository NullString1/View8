import os
import unittest

from Parser.header import decode_header, read_header_from_file
from Parser.poolinfo import clean_pool_value, is_valid_js_identifier
from Parser.parse_v8cache import parse_disassembled_file
from Parser.sfi_file_parser import parse_bytecode_line, parse_file
from Translate.translate_table import get_typeof_value, operands
from Parser.shared_function_info import GlobalVars, SharedFunctionInfo


FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


class TestView8Header(unittest.TestCase):
    def test_decode_header_legacy_and_modern(self):
        from Parser.snapshot import parse_header, SnapshotError

        # 32 bytes modern header
        modern_data = (
            (0xC0DE0000).to_bytes(4, 'little') +
            (0x12345678).to_bytes(4, 'little') +
            (100).to_bytes(4, 'little') +
            (0xABCDEF01).to_bytes(4, 'little') +
            (0x55555555).to_bytes(4, 'little') +
            (256).to_bytes(4, 'little') +
            (0x99999999).to_bytes(4, 'little') +
            b"\x00" * 4 +  # pad to 32
            b"\x00" * 256  # payload
        )
        h = decode_header(modern_data)
        self.assertEqual(h["layout"], "modern")
        self.assertEqual(h["payload_length"], 256)
        self.assertEqual(h["version_hash"], 0x12345678)
        self.assertEqual(parse_header(modern_data)["layout"], "modern")

        # 24 bytes legacy header
        legacy_data = (
            (0xC0DE0100).to_bytes(4, 'little') +
            (0x11223344).to_bytes(4, 'little') +
            (50).to_bytes(4, 'little') +
            (0x22334455).to_bytes(4, 'little') +
            (64).to_bytes(4, 'little') +
            (0).to_bytes(4, 'little') +
            b"\x00" * 64
        )
        hl = parse_header(legacy_data)
        self.assertEqual(hl["layout"], "legacy")
        self.assertEqual(hl["header_size"], 24)
        self.assertEqual(hl["payload_length"], 64)
        with self.assertRaises(SnapshotError):
            parse_header(b"\x00" * 64)

    def test_fixture_headers(self):
        fixture = os.path.join(FIXTURES_DIR, "check.jsc")
        self.assertTrue(os.path.exists(fixture))
        h = read_header_from_file(fixture)
        self.assertIn(h["layout"], ("modern", "legacy"))
        self.assertGreater(h["payload_length"], 0)

    def test_detect_version(self):
        from Parser.header import find_version_info, detect_and_print_version
        fixture = os.path.join(FIXTURES_DIR, "check.jsc")
        h = read_header_from_file(fixture)
        info = find_version_info(h, online=False)
        self.assertEqual(info["v8"], "13.6.233.17")
        self.assertIn("v24", info["node"])
        self.assertIn("v35", info["electron"])
        self.assertTrue(detect_and_print_version(fixture, online=False))


class TestPoolInfo(unittest.TestCase):
    def test_clean_pool_value_strings(self):
        self.assertEqual(clean_pool_value("<String[5]: #hello>"), '"hello"')
        self.assertEqual(clean_pool_value("<String[12]: #hello world>"), '"hello world"')
        self.assertEqual(
            clean_pool_value("<String[28]: #usage: node check.js <input>>"),
            '"usage: node check.js <input>"',
        )
        # Non-internalized strings are printed with double quotes instead of `#`
        self.assertEqual(
            clean_pool_value('<String[11]: "hello world">'),
            '"hello world"',
        )
        self.assertEqual(
            clean_pool_value('<String[18]: "line1\\nline2 <tag>">'),
            '"line1\\nline2 <tag>"',
        )
        # Two-byte / Unicode strings printed with `u#` or `u"..."`
        self.assertEqual(
            clean_pool_value('<String[84111]: u#...<truncated>>'),
            '"...<truncated>"',
        )
        self.assertEqual(clean_pool_value("<smi -42>"), "-42")
        self.assertEqual(clean_pool_value("<Odd Oddball: undefined>"), "undefined")
        self.assertEqual(clean_pool_value("<Odd Oddball: true>"), "true")
        self.assertEqual(clean_pool_value("<Odd Oddball: false>"), "false")

    def test_json_tables_lookup(self):
        from Parser.tables_db import load_root_tables, load_ro_heap_strings
        # Node 24 / V8 13.6.233.17
        roots, contents = load_root_tables("13.6.233.17", ro_snapshot_checksum=0x4BE86E94)
        self.assertIn("18", roots)
        self.assertEqual(contents.get("console_string"), "console")
        self.assertEqual(contents.get("empty_string"), "")
        ro = load_ro_heap_strings(0x4BE86E94)
        self.assertEqual(ro.get(("0", "61616")), "log")
        # Node 26 / V8 14.6.202.34 & Node 27 / V8 15.6.75.60 prepopulated tables
        self.assertGreater(len(load_ro_heap_strings(0xE23C464C)), 800)
        self.assertGreater(len(load_ro_heap_strings(0x7EE35675)), 800)
        # Unknown version must not silently return V8 13.6 roots
        self.assertEqual(load_root_tables("99.99.99"), ({}, {}))

    def test_d8_auto_dump_and_graceful_fallback(self):
        import stat
        import tempfile
        from Parser.tables_db import (
            clear_caches,
            extract_and_cache_from_d8,
            load_ro_heap_strings,
            load_root_tables,
        )

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Mock d8 that supports --trace-deserialization
            good_d8 = os.path.join(tmp, "d8-good")
            with open(good_d8, "w", encoding="utf-8") as f:
                f.write(
                    "#!/bin/sh\n"
                    "echo '52  RootArrayConstants [18] : internalized_one_byte_string_map'\n"
                    "echo '07  RootArray [171] : console_string'\n"
                    "echo '05 ReadOnlyHeapRef [0, 61616] : 0x1234 <String[3]: #log>'\n"
                )
            os.chmod(good_d8, os.stat(good_d8).st_mode | stat.S_IXUSR)

            cache_dir = os.path.join(tmp, "cache")
            ok = extract_and_cache_from_d8(good_d8, 0x12345678, v8_version="13.9.0.0", cache_dir=cache_dir)
            self.assertTrue(ok)
            roots, contents = load_root_tables(ro_snapshot_checksum=0x12345678, tables_dir=cache_dir)
            self.assertEqual(roots.get("18"), "internalized_one_byte_string_map")
            self.assertEqual(contents.get("console_string"), "console")
            ro = load_ro_heap_strings(0x12345678, tables_dir=cache_dir)
            self.assertEqual(ro.get(("0", "61616")), "log")

            # 2. Mock older d8 that rejects --trace-deserialization
            old_d8 = os.path.join(tmp, "d8-old")
            with open(old_d8, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\necho 'unrecognized flag --trace-deserialization' >&2\nexit 1\n")
            os.chmod(old_d8, os.stat(old_d8).st_mode | stat.S_IXUSR)

            self.assertFalse(extract_and_cache_from_d8(old_d8, 0x87654321, cache_dir=cache_dir))
            clear_caches()

    def test_header_magic_validation(self):
        with self.assertRaises(ValueError):
            decode_header(b"\x00" * 64)

    def test_uint30_near_eof(self):
        from Parser.snapshot import get_uint30, encode_uint30
        buf = encode_uint30(42)  # 1-byte varint
        val, pos = get_uint30(buf, 0)
        self.assertEqual((val, pos), (42, 1))

    def test_pointer_compressed_snapshot_and_heap_number(self):
        import struct
        from Parser.snapshot import SnapshotIndex, encode_uint30
        from Parser.poolinfo import describe_pool

        # Build a synthetic pointer-compressed (tag_size=4) .jsc payload:
        # Root Trusted object (BytecodeArray, 4 slots):
        #   map: RootArrayConstants[12] (0x4C)
        #   slot 1: InitializeSelfIndirectPointer (0x1E) -> triggers tag_size=4 auto-detect
        #   slot 2: nested FixedArray pool (4 slots: map + len=2 Smi + Smi(-7) + HeapNumber(3.5))
        #   slot 3: FixedRawData(1 word = 4 bytes) containing bytecode b"\x0e\xb3\x00\x00"
        heap_num = (
            bytes([0x01]) + encode_uint30(3)  # Old space, 3 slots (map + 2*4B double)
            + bytes([0x40 + 25])              # RootArrayConstants[25] = heap_number_map
            + bytes([0x61])                   # FixedRawData(2 words = 8 bytes)
            + struct.pack("<d", 3.5)
        )
        pool_obj = (
            bytes([0x01]) + encode_uint30(4)  # Old space, 4 slots (map + len + 2 entries)
            + bytes([0x40 + 12])              # RootArrayConstants[12] = fixed_array_map
            + bytes([0x61])                   # FixedRawData(2 words = 8 bytes): [len=2 Smi, Smi(-7)]
            + struct.pack("<i", 2 << 1)
            + struct.pack("<i", (-7) << 1)
            + heap_num
        )
        bc_obj = (
            bytes([0x03]) + encode_uint30(4)  # Trusted space, 4 slots
            + bytes([0x40 + 12])              # map
            + bytes([0x1E])                   # InitializeSelfIndirectPointer (sandbox-only)
            + pool_obj                        # direct child FixedArray pool
            + bytes([0x60]) + b"\x0e\xb3\x00\x00"  # FixedRawData(1 word = 4 bytes)
        )
        payload = bc_obj + bytes([0x0B])      # kSynchronize
        header = (
            struct.pack("<7I", 0xC0DE0689, 0xDC338CFA, 10, 0, 0x4BE86E94, len(payload), 0)
            + b"\x00" * 4
        )
        idx = SnapshotIndex(header + payload)
        self.assertEqual(idx.tag_size, 4)
        _, found_bc = idx.bc_object_for_stream(b"\x0e\xb3")
        found_pool = idx.pool_of_bc(found_bc)
        entries = describe_pool(idx, found_pool, "13.6.233.17", ro_snapshot_checksum=0x4BE86E94)
        self.assertEqual(entries, [(0, "<smi -7>"), (1, "<HeapNumber 3.5>")])

    def test_snapshot_bigint_and_object_boilerplate_decoders(self):
        import struct
        from Parser.snapshot import SnapshotIndex, encode_uint30
        from Parser.poolinfo import describe_pool

        self.assertEqual(clean_pool_value("<BigInt -9007199254740993>"), "-9007199254740993n")

        # Build a synthetic tag_size=4 snapshot with a BigInt(-42) and ObjectBoilerplateDescription({a: 1})
        # Root indices in 0x4be86e94: 43 = bigint_map, 44 = object_boilerplate_description_map, 171 = prototype_string
        bigint_obj = (
            bytes([0x01]) + encode_uint30(4)          # Old, 4 slots (map + bitfield + 2*4B digit)
            + bytes([0x07]) + encode_uint30(43)       # RootArray[43] = bigint_map
            + bytes([0x62])                           # FixedRawData(3 words = 12 bytes)
            + struct.pack("<IQ", (1 << 1) | 1, 42)    # length=1, sign=1 (negative), digit=42
        )
        obj_bp = (
            bytes([0x01]) + encode_uint30(4)          # Old, 4 slots (map + flags + key + val)
            + bytes([0x07]) + encode_uint30(44)       # RootArray[44] = object_boilerplate_description_map
            + bytes([0x60]) + struct.pack("<I", 0)    # 1 raw metadata slot (flags)
            + bytes([0x07]) + encode_uint30(171)      # key: RootArray[171] = prototype_string ("prototype")
            + bytes([0x60]) + struct.pack("<i", 5 << 1)  # val: Smi(5)
        )
        pool_obj = (
            bytes([0x01]) + encode_uint30(4)          # map + len=2 + 2 entries
            + bytes([0x40 + 12])                      # fixed_array_map
            + bytes([0x60]) + struct.pack("<i", 2 << 1)
            + bigint_obj
            + obj_bp
        )
        bc_obj = (
            bytes([0x03]) + encode_uint30(4)
            + bytes([0x40 + 12])
            + bytes([0x1E])                           # sandbox marker -> tag_size=4
            + pool_obj
            + bytes([0x60]) + b"\x0e\xb3\x00\x00"
        )
        payload = bc_obj + bytes([0x0B])
        header = struct.pack("<7I", 0xC0DE0689, 0xDC338CFA, 10, 0, 0x4BE86E94, len(payload), 0) + b"\x00" * 4
        idx = SnapshotIndex(header + payload)
        _, found_bc = idx.bc_object_for_stream(b"\x0e\xb3")
        found_pool = idx.pool_of_bc(found_bc)
        entries = describe_pool(idx, found_pool, "13.6.233.17", ro_snapshot_checksum=0x4BE86E94)
        self.assertEqual(entries, [(0, "<BigInt -42>"), (1, '{"prototype": 5}')])

    def test_clean_pool_value_roots(self):
        self.assertEqual(clean_pool_value('<root: console_string = "console">'), '"console"')
        self.assertEqual(clean_pool_value('<root: process_string = "process">'), '"process"')
        self.assertEqual(clean_pool_value('<ro-heap [0,61616] = "log">'), '"log"')
        self.assertEqual(clean_pool_value('<root: undefined_value>'), 'undefined')
        self.assertEqual(clean_pool_value('<root: null_value>'), 'null')
        self.assertEqual(clean_pool_value('<root: true_value>'), 'true')
        self.assertEqual(clean_pool_value('<root: false_value>'), 'false')

    def test_is_valid_js_identifier(self):
        self.assertTrue(is_valid_js_identifier("console"))
        self.assertTrue(is_valid_js_identifier("argv"))
        self.assertTrue(is_valid_js_identifier("_$foo123"))
        self.assertFalse(is_valid_js_identifier("123abc"))
        self.assertFalse(is_valid_js_identifier("hello world"))


class TestTranslateTable(unittest.TestCase):
    def test_typeof_values(self):
        self.assertEqual(get_typeof_value("#0"), "number")
        self.assertEqual(get_typeof_value("#1"), "string")
        self.assertEqual(get_typeof_value("#2"), "symbol")
        self.assertEqual(get_typeof_value("#3"), "boolean")
        self.assertEqual(get_typeof_value("#4"), "bigint")
        self.assertEqual(get_typeof_value("#5"), "undefined")
        self.assertEqual(get_typeof_value("#6"), "function")
        self.assertEqual(get_typeof_value("#7"), "object")

    def test_bytecode_regex_no_swallowing(self):
        line = "  487 E> 0x1dcbb30c015f @   39 : 69 f9 f6 06       CallUndefinedReceiver1 r0, r3, [6]"
        parsed = parse_bytecode_line(line)
        self.assertEqual(parsed.line_num, 39)
        self.assertEqual(parsed.v8_opcode, "69 f9 f6 06")
        self.assertEqual(parsed.v8_instruction, "CallUndefinedReceiver1 r0, r3, [6]")

    def test_j4k0xb_translation_fixes(self):
        class _Op:
            def __init__(self, op, args=None):
                self.operator = op
                self.args = args or []

        self.assertEqual(
            operands["Construct"](_Op("Construct", ["r0", "r1-r2"])),
            "ACCU = new r0(r1, r2)",
        )
        self.assertEqual(
            operands["ConstructWithSpread"](_Op("ConstructWithSpread", ["r0", "r1-r3"])),
            "ACCU = new r0(r1, r2, ...r3)",
        )
        self.assertEqual(
            operands["CallWithSpread"](_Op("CallWithSpread", ["r0", "r1-r3"])),
            "ACCU = r0.call(r1, r2, ...r3)",
        )
        self.assertEqual(
            operands["CreateRegExpLiteral"](_Op("CreateRegExpLiteral", ["[0]", "[1]", "#3"])),
            "ACCU = /ConstPool[0]/gi",
        )
        self.assertEqual(
            operands["DeletePropertySloppy"](_Op("DeletePropertySloppy", ["r0"])),
            "delete r0[ACCU]",
        )
        self.assertEqual(
            operands["DeletePropertyStrict"](_Op("DeletePropertyStrict", ["r0"])),
            "delete r0[ACCU]",
        )
        self.assertEqual(
            operands["CloneObject"](_Op("CloneObject", ["r0"])),
            "ACCU = { ...r0 }",
        )
        self.assertEqual(
            operands["ToBooleanLogicalNot"](_Op("ToBooleanLogicalNot")),
            "ACCU = !(ACCU)",
        )
        self.assertEqual(
            operands["TestUndetectable"](_Op("TestUndetectable")),
            "ACCU = (ACCU == null)",
        )

    def test_regex_const_pool_unescaping_and_slash_escaping(self):
        from Parser.shared_function_info import SharedFunctionInfo
        from Translate.jump_blocks import CodeLine

        sfi = SharedFunctionInfo()
        sfi.name = "rx"
        # V8 --print-bytecode prints `\\[` and bare `/` inside `<String[N]: #...>`
        sfi.const_pool = [
            clean_pool_value(r"<String[11]: #^\\[[a-z/]+$>"),
            clean_pool_value(r"<String[7]: #foo/bar>"),
            clean_pool_value(r"<String[0]: #>"),
        ]
        sfi.code = [
            CodeLine(decompiled="r0 = /ConstPool[0]/g"),
            CodeLine(decompiled="r1 = /ConstPool[1]/i"),
            CodeLine(decompiled="r2 = /ConstPool[2]/"),
        ]
        sfi.replace_const_pool({})
        self.assertEqual(sfi.code[0].decompiled, r"r0 = /^\[[a-z/]+$/g")
        self.assertEqual(sfi.code[1].decompiled, r"r1 = /foo\/bar/i")
        self.assertEqual(sfi.code[2].decompiled, r"r2 = /(?:)/")

    def test_function_kinds_and_bigint(self):
        sfi = SharedFunctionInfo()
        sfi.name = "fn"
        sfi.argument_count = 2
        sfi.kind = "AsyncFunction"
        self.assertEqual(sfi.create_function_header(), "async function fn(a0)")
        sfi.kind = "GeneratorFunction"
        self.assertEqual(sfi.create_function_header(), "function* fn(a0)")
        sfi.kind = "AsyncGeneratorFunction"
        self.assertEqual(sfi.create_function_header(), "async function* fn(a0)")

        from Parser.sfi_file_parser import parse_const_line
        idx, val = parse_const_line(iter(["0: 0x1234 <BigInt 9007199254740993>"]), "fn")
        self.assertEqual((idx, val), (1, "9007199254740993n"))


class TestEndToEndDecompilation(unittest.TestCase):
    def test_decompile_fixture_check(self):
        fixture = os.path.join(FIXTURES_DIR, "check.jsc")
        from Parser.parse_v8cache import find_d8_binary
        if not find_d8_binary():
            self.skipTest("no d8 binary available on PATH")
        from view8 import disassemble, decompile
        all_func = disassemble(fixture, False, None)
        self.assertGreater(len(all_func), 0)
        decompile(all_func)
        # Check that check function is present
        found_check = any("check" in name for name in all_func)
        self.assertTrue(found_check)

    def test_decompile_dump_with_pool_overrides(self):
        dump_text = """
[SharedFunctionInfo] in OldSpace: 0x3f6b9aaafa49 <SharedFunctionInfo check>
 - name: <String[5]: #check>
Parameter count 2
Register count 3
Constant pool (size = 8)
0x1a8e8c680299: [FixedArray] in OldSpace
 - length: 8
           0: <unknown>
           1: <unknown>
           2: <unknown>
           3: 0x3f6b9aaafaa1 <String[28]: #usage: node check.js <input>>
           4: 0x3f6b9aaafa19 <String[6]: #SECRET>
           5: 0x3f6b9aaafad1 <String[16]: #ACCESS GRANTED: >
           6: 0x3f6b9aaafa31 <String[4]: #FLAG>
           7: 0x3f6b9aaafaf1 <String[6]: #denied>
Handler Table (size = 0)
Bytecode (size = 91)
@    0 : 0b 03                Ldar a0
@    2 : 22 01                TestTypeOf #1
@    4 : a3 0d                JumpIfFalse [13]
@    6 : 33 03 00 00          GetNamedProperty a0, [0], [0]
@   10 : ce                   Star0 
@   11 : 0c                   LdaZero 
@   12 : 74 f9 02             TestEqualStrict r0, [2]
@   15 : a3 15                JumpIfFalse [21]
@   17 : 23 01 03             LdaGlobal [1], [3]
@   20 : cd                   Star1 
@   21 : 33 f8 02 05          GetNamedProperty r1, [2], [5]
@   25 : ce                   Star0 
@   26 : 13 03                LdaConstant [3]
@   28 : cc                   Star2 
@   29 : 65 f9 f8 f7 07       CallProperty1 r0, r1, r2, [7]
@   34 : 0e                   LdaUndefined 
@   35 : b3                   Return 
@   36 : 19 02                LdaImmutableCurrentContextSlot [2]
@   38 : b4 04                ThrowReferenceErrorIfHole [4]
@   40 : 74 03 09             TestEqualStrict a0, [9]
@   43 : a3 1d                JumpIfFalse [29]
@   45 : 23 01 03             LdaGlobal [1], [3]
@   48 : cd                   Star1 
@   49 : 33 f8 02 05          GetNamedProperty r1, [2], [5]
@   53 : ce                   Star0 
@   54 : 13 05                LdaConstant [5]
@   56 : cc                   Star2 
@   57 : 19 03                LdaImmutableCurrentContextSlot [3]
@   59 : b4 06                ThrowReferenceErrorIfHole [6]
@   61 : 3f f7 0a             Add r2, [10]
@   64 : cc                   Star2 
@   65 : 65 f9 f8 f7 0b       CallProperty1 r0, r1, r2, [11]
@   70 : 93 13                Jump [19]
@   72 : 23 01 03             LdaGlobal [1], [3]
@   75 : cd                   Star1 
@   76 : 33 f8 02 05          GetNamedProperty r1, [2], [5]
@   80 : ce                   Star0 
@   81 : 13 07                LdaConstant [7]
@   83 : cc                   Star2 
@   84 : 65 f9 f8 f7 0d       CallProperty1 r0, r1, r2, [13]
@   89 : 0e                   LdaUndefined 
@   90 : b3                   Return 
"""
        from view8 import decompile_dump
        # With pool overrides
        overrides = {
            "3f6b9aaafa49": [
                (0, '<root: length_string = "length">'),
                (1, '<root: console_string = "console">'),
                (2, '<ro-heap [0,61616] = "log">'),
            ]
        }
        res = decompile_dump(dump_text, pool_overrides=overrides)
        self.assertIn("a0.length === 0", res)
        self.assertIn('console.log("usage: node check.js <input>")', res)
        self.assertNotIn("<unknown>", res)

    def test_decompile_dump_with_jsc_sqlite_no_node(self):
        dump_path = os.path.join(FIXTURES_DIR, "check_dump.txt")
        jsc_path = os.path.join(FIXTURES_DIR, "check.jsc")
        from view8 import decompile_dump
        with open(dump_path, "r", encoding="utf-8") as f:
            dump_text = f.read()
        res = decompile_dump(dump_text, jsc_source=jsc_path)
        self.assertIn("a0.length === 0", res)
        self.assertIn('console.log("usage: node check.js <input>")', res)
        self.assertIn('console.log("denied")', res)
        self.assertIn('SECRET = "amber-7749-octarine"', res)
        self.assertIn('FLAG = "FLAG{jsc_round_trip_works}"', res)
        self.assertIn("a0 === SECRET", res)
        self.assertIn('console.log(("ACCESS GRANTED: " + FLAG))', res)
        self.assertNotIn("<unknown>", res)
        self.assertNotIn("<ro-heap", res)
        self.assertNotIn("Scope[1][2]", res)
        self.assertNotIn("Scope[1][3]", res)

    def test_nested_export_inlines_child_functions(self):
        dump_path = os.path.join(FIXTURES_DIR, "check_dump.txt")
        jsc_path = os.path.join(FIXTURES_DIR, "check.jsc")
        from view8 import decompile_dump
        with open(dump_path, "r", encoding="utf-8") as f:
            dump_text = f.read()
        nested = decompile_dump(dump_text, jsc_source=jsc_path, nested=True)
        # func_unknown should be indented inside func_start, and func_check inside func_unknown
        self.assertIn("\tfunction func_unknown_0x31d4c75ef961(", nested)
        self.assertIn("\t\tfunction func_check_0x31d4c75efa51(", nested)
        # Each function emitted exactly once
        self.assertEqual(nested.count("function func_check_0x31d4c75efa51("), 1)
        self.assertEqual(nested.count("function func_unknown_0x31d4c75ef961("), 1)

    def test_try_catch_reconstruction(self):
        from view8 import decompile_dump
        dump_text = """
[SharedFunctionInfo] in OldSpace: 0x1000 <SharedFunctionInfo safeCall>
 - name: <String[8]: #safeCall>
Parameter count 2
Register count 2
Constant pool (size = 1)
0x2000: [FixedArray] in OldSpace
 - length: 1
           0: 0x3000 <String[4]: #fail>
Handler Table (size = 16)
   from   to       hdlr (prediction,   data)
  (   0,   6)  ->     8 (prediction=1, data=0)
Bytecode (size = 15)
@    0 : 0b 03                Ldar a0
@    2 : aa                   Throw
@    6 : 8a 06                Jump [6] (0x1000 @ 12)
@    8 : ce                   Star0
@    9 : 13 00                LdaConstant [0]
@   11 : b3                   Return
@   12 : 0e                   LdaUndefined
@   13 : b3                   Return
"""
        out = decompile_dump(dump_text)
        self.assertIn("try", out)
        self.assertIn("catch", out)
        self.assertIn('return "fail"', out)

    def test_for_of_and_optional_chaining_compound_if(self):
        import shutil
        import subprocess
        from view8 import decompile_dump

        node = shutil.which("node")
        if not node:
            self.skipTest("no node binary available on PATH")

        src = (
            "function sumIterable(items) {\n"
            "  let total = 0;\n"
            "  for (const x of items) {\n"
            "    if (x < 0) return -1;\n"
            "    total += x;\n"
            "  }\n"
            "  return total;\n"
            "}\n"
            "function checkNested(a, b, c) {\n"
            "  if (a && b?.ended && !c?.errored && c) {\n"
            "    return 1;\n"
            "  }\n"
            "  return 0;\n"
            "}\n"
            "async function* asyncGen(xs) {\n"
            "  for await (const x of xs) { yield x; }\n"
            "}\n"
            "function closureForLoop(arr) {\n"
            "  const fns = [];\n"
            "  for (let i = 0; i < arr.length; i++) {\n"
            "    fns.push(() => arr[i]);\n"
            "  }\n"
            "  return { fns, empty: {} };\n"
            "}\n"
            "sumIterable([1, 2]); checkNested(1, {ended: true}, {}); closureForLoop([1]);\n"
        )
        proc = subprocess.run(
            [node, "--no-lazy", "--print-bytecode", "-e", src],
            capture_output=True,
            text=True,
            check=True,
        )
        out = decompile_dump(proc.stdout)
        self.assertIn("function func_sumIterable_", out)
        self.assertIn("function func_checkNested_", out)
        self.assertIn("function* func_asyncGen_", out)
        self.assertIn("function func_closureForLoop_", out)
        self.assertNotIn("mutable {", out)
        self.assertNotIn("mutable [", out)

    def test_idiomatic_readability_passes(self):
        import shutil
        import subprocess
        from view8 import decompile_dump

        node = shutil.which("node")
        if not node:
            self.skipTest("no node binary available on PATH")

        src = (
            "function sumForLoop(arr) {\n"
            "  let s = 0;\n"
            "  for (let i = 0; i < arr.length; i++) { s += arr[i]; }\n"
            "  return s;\n"
            "}\n"
            "function sumForOf(arr) {\n"
            "  let s = 0;\n"
            "  for (const x of arr) { s += x; }\n"
            "  return s;\n"
            "}\n"
            "class Counter {\n"
            "  constructor(n) { this.n = n; }\n"
            "  inc() { return ++this.n; }\n"
            "}\n"
            "sumForLoop([1, 2]); sumForOf([1, 2]); new Counter(1).inc();\n"
        )
        proc = subprocess.run(
            [node, "--no-lazy", "--print-bytecode", "-e", src],
            capture_output=True,
            text=True,
            check=True,
        )
        out = decompile_dump(proc.stdout)
        # Verify idiomatic for-loop, for..of, and ES6 class reconstruction
        self.assertRegex(out, r"for \(let r\d+ = 0; r\d+ < a0\.length; r\d+\+\+\)")
        self.assertRegex(out, r"for \(const r\d+ of a0\)")
        self.assertIn("class Counter", out)
        self.assertIn("inc(...args)", out)
        chk = subprocess.run(
            [node, "-e", 'const vm = require("vm"); new vm.Script(require("fs").readFileSync(0, "utf8"));'],
            input=out,
            capture_output=True,
            text=True,
        )
        self.assertEqual(chk.returncode, 0, f"Decompiled JS failed to parse:\n{chk.stderr}\n{out}")

    def test_runnable_mode_returned_closures_and_recursion(self):
        import re
        import shutil
        import subprocess
        from view8 import decompile_dump

        node = shutil.which("node")
        if not node:
            self.skipTest("no node binary available on PATH")

        src = (
            "function makeAdder(x) {\n"
            "  return function(y) { return x + y; };\n"
            "}\n"
            "function recFilter(arr, limit) {\n"
            "  if (limit <= 0) return arr;\n"
            "  const filtered = arr.filter(v => v >= limit);\n"
            "  return recFilter(filtered, limit - 1).concat([limit]);\n"
            "}\n"
            "makeAdder(1)(2); recFilter([1, 2, 3], 2);\n"
        )
        proc = subprocess.run(
            [node, "--no-lazy", "--print-bytecode", "-e", src],
            capture_output=True,
            text=True,
            check=True,
        )
        runnable_js = decompile_dump(proc.stdout, runnable=True)
        m_adder = re.search(r"function\s+(func_makeAdder_0x[0-9a-f]+)\(", runnable_js)
        m_rec = re.search(r"function\s+(func_recFilter_0x[0-9a-f]+)\(", runnable_js)
        self.assertIsNotNone(m_adder)
        self.assertIsNotNone(m_rec)
        # Execute the decompiled JS directly in Node and verify true per-call lexical closures
        driver = (
            runnable_js
            + "\n"
            + f"const recFilter = {m_rec.group(1)};\n"
            + f"const f10 = {m_adder.group(1)}(10);\n"
            + f"const f20 = {m_adder.group(1)}(20);\n"
            + "if (f10(5) !== 15 || f20(5) !== 25) throw new Error('closure mismatch: ' + f10(5) + ',' + f20(5));\n"
            + "const r = recFilter([1, 2, 3, 4], 2);\n"
            + "if (JSON.stringify(r) !== '[2,3,4,1,2]') throw new Error('rec mismatch: ' + JSON.stringify(r));\n"
        )
        res = subprocess.run([node], input=driver, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"Runnable JS execution failed:\n{res.stderr}\n{runnable_js[:1200]}")

    def test_async_await_generator_yield_templates_and_params_execution(self):
        import re
        import shutil
        import subprocess
        from view8 import decompile_dump

        node = shutil.which("node")
        if not node:
            self.skipTest("no node binary available on PATH")

        src = (
            "async function fetchTwice(url, opts = {}) {\n"
            "  const a = await Promise.resolve(url);\n"
            "  const b = await Promise.resolve(a + (opts.suffix || '!'));\n"
            "  return `res:${a}:${b}`;\n"
            "}\n"
            "function* genRange(start, end, ...extra) {\n"
            "  for (let i = start; i < end; i++) {\n"
            "    yield i * 2;\n"
            "  }\n"
            "  return extra.length;\n"
            "}\n"
            "fetchTwice('hi', { suffix: '?' }); [...genRange(1, 4, 'a', 'b')];\n"
        )
        proc = subprocess.run(
            [node, "--no-lazy", "--print-bytecode", "-e", src],
            capture_output=True,
            text=True,
            check=True,
        )
        runnable_js = decompile_dump(proc.stdout, runnable=True)
        m_async = re.search(r"async function\s+(func_fetchTwice_0x[0-9a-f]+)\(", runnable_js)
        m_gen = re.search(r"function\*\s+(func_genRange_0x[0-9a-f]+)\(", runnable_js)
        self.assertIsNotNone(m_async, runnable_js)
        self.assertIsNotNone(m_gen, runnable_js)
        self.assertIn("await ", runnable_js)
        self.assertIn("yield ", runnable_js)
        self.assertIn("`res:${", runnable_js)
        self.assertIn("...", runnable_js)

        driver = (
            runnable_js
            + "\n(async () => {\n"
            + f"  const r1 = await {m_async.group(1)}('ok', {{ suffix: '?' }});\n"
            + f"  const r2 = await {m_async.group(1)}('ok');\n"
            + "  if (r1 !== 'res:ok:ok?' || r2 !== 'res:ok:ok!') throw new Error('async mismatch: ' + r1 + ' / ' + r2);\n"
            + f"  const g = {m_gen.group(1)}(1, 4, 'a', 'b');\n"
            + "  const vals = [];\n"
            + "  while (true) { const n = g.next(); if (n.done) { vals.push(n.value); break; } vals.push(n.value); }\n"
            + "  if (JSON.stringify(vals) !== '[2,4,6,2]') throw new Error('gen mismatch: ' + JSON.stringify(vals));\n"
            + "})().catch(e => { console.error(e); process.exit(1); });\n"
        )
        res = subprocess.run([node], input=driver, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"ES6+ execution failed:\n{res.stderr}")


if __name__ == '__main__':
    unittest.main()
