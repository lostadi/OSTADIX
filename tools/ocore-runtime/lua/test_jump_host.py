"""Negative controls for host source candidates, without network or debug packages."""
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("jump_host", Path(__file__).with_name("jump_host.py"))
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)


class HostCorrespondence(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tree = Path(temporary.name)
        self.file = self.tree / "setjmp/longjmp.c"
        self.file.parent.mkdir()
        self.file.write_text("one\ntwo\n")
        self.site = {"StartAddress": "0x100", "Line": 2, "FileName": "./setjmp/../setjmp/longjmp.c"}
        self.entries = [{"Address": "0x100", "Symbol": [self.site]}]
        self.units = [(256, 288, host.LONGJMP, "fixture")]

    def mapped(self):
        return host.map_lines({"_longjmp": (256, 32)}, self.units, self.entries, self.tree)

    def test_dwarf_wrapper_and_included_body(self):
        units = host.compilation_units("""0x0000: Compile Unit: length = 0xabcd
            DW_AT_name ("../sysdeps/unix/sysv/linux/x86/longjmp.c")
            DW_AT_comp_dir ("./setjmp")
            DW_AT_producer ("fixture")
            DW_AT_low_pc (0x100)
            DW_AT_high_pc (0x120)
        """)
        self.assertEqual(units, self.units)
        self.assertEqual(self.mapped()["_longjmp"]["line_file"], "setjmp/longjmp.c")
        self.units = [(256, 288, "setjmp/longjmp.c", "fixture")]
        with self.assertRaisesRegex(host.check.Unmet, "wrong or ambiguous CU"):
            self.mapped()

    def test_neighbor_function_or_incomplete_range(self):
        self.site["StartAddress"] = "0xf0"
        with self.assertRaisesRegex(host.check.Unmet, "wrong symbol start"):
            self.mapped()
        self.site["StartAddress"] = "0x100"
        self.units = [(256, 287, host.LONGJMP, "fixture")]
        with self.assertRaisesRegex(host.check.Unmet, "wrong or ambiguous CU"):
            self.mapped()

    def test_relocations_are_specific_to_the_caller_abi(self):
        relocations = "".join(f"  abcd  1 R_X86_64_PLT32  0000000000000000 {name} - 4\n"
                              for name in ("_longjmp", "_setjmp"))
        self.assertEqual(len(host.jump_calls(relocations)), 2)
        for different in (relocations * 2, relocations.replace("PLT32", "PC32"),
                          relocations.replace("_setjmp", "other"), relocations.replace("- 4", "+ 0")):
            with self.assertRaisesRegex(host.check.Unmet, "jump relocation"):
                host.jump_calls(different)

    def test_line_mapping(self):
        for field, value in [("Line", False), ("Line", 0), ("Line", 3),
                             ("FileName", "../outside.c"), ("FileName", host.LONGJMP)]:
            with self.subTest(field=field, value=value), patch.dict(self.site, {field: value}):
                with self.assertRaisesRegex(host.check.Unmet, "line"):
                    self.mapped()
        with self.assertRaisesRegex(host.check.Unmet, "missing symbolized"):
            host.map_lines({"_longjmp": (256, 32)}, self.units, [], self.tree)

    def test_aliases_and_cancellation_are_distinct(self):
        starts = {name: (i + 1) * 32 for i, name in enumerate(host.UNITS)}
        starts["__libc_siglongjmp"] = starts["_longjmp"]

        def row(name):
            return f"1: {starts[name]:x} 16 FUNC GLOBAL DEFAULT 9 {name}"

        def ranges():
            return host.symbol_ranges("\n".join(map(row, starts)), exports)

        exports = {name: row(name) for name in host.jump.EXPORTS}
        self.assertEqual(len(ranges()), len(starts))
        with patch.dict(starts, {"__longjmp_cancel": starts["__longjmp"]}):
            with self.assertRaisesRegex(host.check.Unmet, "overlapping"):
                ranges()
        with patch.dict(starts, {"__libc_siglongjmp": 12345}):
            with self.assertRaisesRegex(host.check.Unmet, "missing public alias"):
                ranges()
        with patch.dict(starts, {"_longjmp": 12345}):
            with self.assertRaisesRegex(host.check.Unmet, "dynamic export differs"):
                ranges()
        del starts["_longjmp_unwind"]
        with self.assertRaisesRegex(host.check.Unmet, "missing required debug symbol"):
            ranges()

    def test_missing_changed_or_linked_package_input(self):
        f = self.tree / host.DSC
        with self.assertRaisesRegex(host.check.Unmet, "missing regular"):
            host.source_files(self.tree)
        f.symlink_to(self.file)
        with self.assertRaisesRegex(host.check.Unmet, "missing regular"):
            host.source_files(self.tree)
        f.unlink()
        f.write_text("other package")
        with self.assertRaisesRegex(host.check.Unmet, "changed source"):
            host.source_files(self.tree)


if __name__ == "__main__":
    unittest.main()
