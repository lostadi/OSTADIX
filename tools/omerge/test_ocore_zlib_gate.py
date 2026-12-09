#!/usr/bin/env python3
"""Fail-closed controls for original-library unit inventory admission."""
import importlib.util
from pathlib import Path
import tempfile
import struct
import unittest


spec = importlib.util.spec_from_file_location("zlib_gate", Path(__file__).with_name("build-ocore-zlib-gate.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
probe_spec = importlib.util.spec_from_file_location("relro_probe", Path(__file__).with_name("build-relro-probe.py"))
probe = importlib.util.module_from_spec(probe_spec)
probe_spec.loader.exec_module(probe)


class CanonicalTargets(unittest.TestCase):
    def catalog(self, names):
        return {"schema": "ocore-target-catalog-v1", "targets": [
            {"architecture": name, "target": name + "-unknown-none"} for name in names]}

    def test_complete_canonical_inventory(self):
        self.assertEqual(len(probe.target_profiles(self.catalog(probe.NATIVE_PROFILES))), 3)

    def test_new_backend_without_profile_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "lack exact"):
            probe.target_profiles(self.catalog([*probe.NATIVE_PROFILES, "future_native_isa"]))

    def test_omitted_backend_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "lack exact"):
            probe.target_profiles(self.catalog(["aarch64", "x86_64"]))


class OriginalUnits(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.source = Path(self.directory.name)
        for name in ("a.c", "b.c"):
            (self.source / name).write_text("int " + name[0] + ";\n")
        self.compiler = Path("/trusted/clang")
        self.commands = [f"{self.compiler} -O1 -c -o {name}.o {self.source}/{name}.c" for name in ("a", "b")]

    def admit(self, lines):
        return gate.make_units("\n".join(lines), self.compiler, self.source)

    def test_complete_original_order(self):
        rows = self.admit([*self.commands, "ar rc libz.a a.o b.o", "(ranlib libz.a || true) >/dev/null 2>&1"])
        self.assertEqual([r["object"] for r in rows], ["a.o", "b.o"])

    def test_omitted_archive_member(self):
        with self.assertRaisesRegex(ValueError, "exactly every"):
            self.admit([*self.commands, "ar rc libz.a a.o"])

    def test_uncompiled_archive_member(self):
        with self.assertRaisesRegex(ValueError, "exactly every"):
            self.admit([*self.commands, "ar rc libz.a a.o b.o hidden.o"])

    def test_duplicate_unit(self):
        with self.assertRaisesRegex(ValueError, "exactly every"):
            self.admit([*self.commands, self.commands[0], "ar rc libz.a a.o b.o a.o"])

    def test_unaccounted_original_command(self):
        with self.assertRaisesRegex(ValueError, "unaccounted"):
            self.admit([*self.commands, "cp /host/foreign.o foreign.o", "ar rc libz.a a.o b.o"])

    def test_source_outside_original_tree(self):
        command = self.commands[0].replace(str(self.source / "a.c"), "/unreviewed/a.c")
        with self.assertRaisesRegex(ValueError, "original source"):
            self.admit([command, self.commands[1], "ar rc libz.a a.o b.o"])


class FinalRelro(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.binary = Path(self.directory.name) / "fixture"
        self.data = bytearray(120)
        struct.pack_into("<Q", self.data, 32, 64)
        struct.pack_into("<HH", self.data, 54, 56, 1)
        struct.pack_into("<II", self.data, 64, 0x6474E552, 4)
        struct.pack_into("<Q", self.data, 80, 0x2000)
        struct.pack_into("<Q", self.data, 104, 0x100)
        self.symbols = "1: 0000000000002040 8 OBJECT GLOBAL DEFAULT 1 table\n"

    def admit(self, symbols=None):
        self.binary.write_bytes(self.data)
        return gate.relro_symbols(self.binary, self.symbols if symbols is None else symbols, ["table"])

    def test_constant_table_fully_inside_relro(self):
        self.assertEqual(self.admit()["constant_tables"][0]["address"], 0x2040)

    def test_table_crossing_relro_boundary(self):
        with self.assertRaisesRegex(ValueError, "outside GNU_RELRO"):
            self.admit(self.symbols.replace("2040", "20fc"))

    def test_executable_relro_rejected(self):
        struct.pack_into("<I", self.data, 68, 5)
        with self.assertRaisesRegex(ValueError, "executable"):
            self.admit()

    def test_missing_table_rejected(self):
        with self.assertRaisesRegex(ValueError, "inventory incomplete"):
            self.admit("")

    def test_missing_relro_rejected(self):
        struct.pack_into("<I", self.data, 64, 1)
        with self.assertRaisesRegex(ValueError, "lacks GNU_RELRO"):
            self.admit()


if __name__ == "__main__":
    unittest.main()
