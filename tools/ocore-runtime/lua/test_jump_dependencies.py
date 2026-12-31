"""Offline tests for the static hosted-provider direct-transfer traversal."""
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("jump_dependencies", Path(__file__).with_name("jump_dependencies.py"))
dep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dep)


class Dependencies(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name).resolve()

    def walk(self, symbols, change=None):
        result = dict(bodies=[], direct=[], open_transfers=[])
        code = {32: ["bl 0x30", "bl 0x54", "br x30"], 48: ["bl 0x20", "bl 0x40"],
                64: ["svc #0", "bl 0x80", "blr x2"], 80: ["nop", "ret"]}
        if change:
            change(code)

        def decode(address, length):
            return bytes(length), [(address + 4*i, op) for i, op in enumerate(code[address])]

        roots = {"__longjmp": dict(address=32, bytes=12), "second": dict(address=80, bytes=8)}
        dep.walk(result, roots, symbols, decode, [(".plt", 128, 16)], {(36, 84): 80})
        return result

    def symbols(self):
        return dep.debug_functions("""
 1: 20 12 FUNC LOCAL DEFAULT 1 __longjmp
 2: 30 8 FUNC GLOBAL DEFAULT 1 next
 3: 30 8 FUNC WEAK DEFAULT 1 alias
 4: 40 12 FUNC LOCAL DEFAULT 1 nested
 5: 50 8 FUNC LOCAL DEFAULT 1 second
 6: 80 20 OBJECT GLOBAL DEFAULT 1 data
 7: 80 0 FUNC GLOBAL DEFAULT UND unknown
""")

    def test_recursive_cycle_and_aliases(self):
        result = self.walk(self.symbols())
        self.assertEqual([b["depth"] for b in result["bodies"]], [0, 0, 1, 2])
        self.assertEqual(result["bodies"][2]["aliases"], ["next", "alias"])
        self.assertEqual([e["function"] for e in result["direct"]], [48, 80, 32, 64])
        self.assertEqual([g["reason"] for g in result["open_transfers"]],
                         ["resume_pc", "system_call", "no_debug_function_entry", "indirect"])
        self.assertEqual(result["open_transfers"][2]["section"], [".plt"])

    def test_wrong_size_or_branch_into_instruction(self):
        symbols = self.symbols()
        symbols[48].append(("other", 9))
        with self.assertRaisesRegex(ValueError, "ambiguous function size"):
            self.walk(symbols)
        with self.assertRaisesRegex(ValueError, "jump into instruction"):
            self.walk(self.symbols(), lambda code: code[48].__setitem__(0, "b 0x31"))
        with self.assertRaisesRegex(ValueError, "changed seed"):
            self.walk(self.symbols() | {80: [("second", 4)]})

    def test_unconditional_conditional_and_system_transfers(self):
        for op in ("bl", "jal", "callq", "jne", "b.ls", "cbnz w5,", "tbz x1, #0,", "bnez s0,"):
            self.assertEqual(dep.transfer(op + " 0x300"), ("direct", 768))
        for op in ("svc #0", "syscall", "ecall"):
            self.assertEqual(dep.transfer(op), ("system_call", None))
        for op in ("jr t0", "blr x3", "callq *(%rax)"):
            self.assertEqual(dep.transfer(op), ("indirect", None))
        self.assertIsNone(dep.transfer("mov w0, #0x3"))
        self.assertEqual(dep.join_locks([(0, "lock"), (1, "subl $1, (%rax)")]), [(0, "lock subl $1, (%rax)")])
        for malformed in [[(0, "lock")], [(0, "lock"), (1, "retq")], [(0, "lock"), (2, "addl $1, (%rax)")]]:
            with self.assertRaises(ValueError):
                dep.join_locks(malformed)

    def test_cold_range_and_source_boundaries(self):
        table = list(dep.units("""DW_TAG_compile_unit
 DW_AT_name ("../signal/kill.c")
 DW_AT_comp_dir ("./libc")
 DW_AT_producer ("compiler")
 DW_AT_ranges (0x0
   [0x10, 0x1c)
   [0x90, 0xa0))
"""))
        bodies = [dict(address=144, bytes=16, aliases=["target"])]
        info = dict(StartAddress="0x90", FunctionName="target", FileName="./inc/header.h", Line=1)
        rows = [dict(Address="0x90", Symbol=[info])]
        self.assertEqual(dep.locations(bodies, table, rows), {"signal/kill.c", "inc/header.h"})
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            dep.locations(bodies, table + table, rows)
        info["FunctionName"] = "other"
        with self.assertRaisesRegex(ValueError, "crossed debug"):
            dep.locations(bodies, table, rows)
        info["FunctionName"] = "target"
        info["FileName"] = "../outside.c"
        with self.assertRaisesRegex(ValueError, "escapes"):
            dep.locations(bodies, table, rows)
        self.assertFalse(dep.locations(bodies, [], rows))
        self.assertIn("source_gap", bodies[0])

    def test_matched_original_archive(self):
        source, archive = self.path / "file.c", self.path / "source.tar.xz"
        source.write_bytes(b"body\n")
        with tarfile.open(archive, "w:xz") as tar:
            member = tarfile.TarInfo("glibc/file.c")
            member.size = 5
            tar.addfile(member, io.BytesIO(b"body\n"))
        record = dep.pin(archive)
        args = (record, record["sha256"], "glibc", self.path)
        self.assertEqual(dep.verify_archive(*args, {"file.c"})["files"]["file.c"]["lines"], 1)
        with self.assertRaisesRegex(ValueError, "missing archive"):
            dep.verify_archive(*args, {"other.c"})
        source.write_bytes(b"copy\n")
        with self.assertRaisesRegex(ValueError, "differs from archive"):
            dep.verify_archive(*args, {"file.c"})

    def test_replayed_logs(self):
        other = self.path / "retry"
        other.mkdir()
        rows = []
        for root in (self.path, other):
            row = dict(argv=["objdump", "-d"], status=0, cwd=str(root))
            for key in ("stdout", "stderr"):
                path = root / ("elf." + key)
                path.write_text(key)
                row[key] = dep.pin(path)
            rows.append(row)
        dep.check_log(*rows, self.path)
        for edits in [dict(status=False), dict(argv=["other"]), dict(stderr=rows[0]["stdout"])]:
            with self.assertRaises(ValueError):
                dep.check_log(dict(rows[0], **edits), rows[1], self.path)


if __name__ == "__main__":
    unittest.main()
