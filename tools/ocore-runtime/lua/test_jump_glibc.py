"""Offline controls for the original AArch64 glibc setjmp subdirectory."""
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("jump_glibc", Path(__file__).with_name("jump_glibc.py"))
build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(build)
elf, page = build.elf, build.lse.elf.page


class Setjmp(unittest.TestCase):
    def test_tree_identity(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root / "include").mkdir()
            file = root / "include/guard"
            file.write_bytes(b"source")
            link = root / "other"
            link.symlink_to("include")
            original = build.tree_identity(root)
            self.assertEqual(original["entries"], 3)
            file.chmod(0o755)
            self.assertNotEqual(original, build.tree_identity(root))
            file.chmod(0o644)
            file.write_bytes(b"altered")
            self.assertNotEqual(original, build.tree_identity(root))
            file.write_bytes(b"source")
            link.unlink()
            link.symlink_to("missing")
            self.assertNotEqual(original, build.tree_identity(root))

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as path:
            sub = Path(path) / "setjmp"
            sub.mkdir()
            names = list(build.UNITS)
            make = sub / "Makefile"
            stamp = sub / "stamp.os"
            make.write_text("routines := " + " ".join(names))
            outputs = ["setjmp/" + n + ".os" for n in names]
            for obj in outputs:
                (Path(path) / obj).touch()
            stamp.write_text(" ".join(outputs))
            build.inventory(Path(path), Path(path), ".os")
            for wrong in ([], outputs[:-1], outputs + outputs[:1], outputs[::-1]):
                stamp.write_text(" ".join(wrong))
                with self.assertRaises(ValueError):
                    build.inventory(Path(path), Path(path), ".os")
            stamp.write_text(" ".join(outputs))
            extra = sub / "extra.os"
            extra.touch()
            with self.assertRaises(ValueError):
                build.inventory(Path(path), Path(path), ".os")
            extra.unlink()
            make.write_text("routines := " + " ".join(names[:-1]))
            with self.assertRaises(ValueError):
                build.inventory(Path(path), Path(path), ".os")

    def test_action_dependencies(self):
        text = "lib.os: lib.c a.h \\\n b.h\na.h:\nb.h:\n"
        self.assertEqual(build.dependencies("lib.os", text), ["lib.os:", "lib.c", "a.h", "b.h"])
        for wrong in ("", text.replace("lib.os", "lib.o"), text.replace(" a.h", ""), text[:-5], text + "a.h:\n"):
            with self.assertRaises(ValueError):
                build.dependencies("lib.os", wrong)

        def digest(path, flags=(), order=("a", "b")):
            source, obj, sdk, sysroot = (path + k for k in ("/src", "/obj", "/sdk", "/sysroot"))
            record = dict(argv=[sdk + "/gcc", "--sysroot=" + sysroot, *flags, "-o", obj + "/lib.os"],
                          source={"path": source + "/lib.c"}, includes=[{"path": obj + "/" + h} for h in order])
            return build.action_digest({"lib.os": record}, source, obj, sdk, sysroot)

        self.assertEqual(digest("/first"), digest("/second"))
        self.assertNotEqual(digest("/first"), digest("/first", ["-DFLAG"]))
        self.assertNotEqual(digest("/first"), digest("/first", order=["b", "a"]))

    def test_guard_import_export(self):
        table = ("6: 0000 0 OBJECT GLOBAL DEFAULT UND __pointer_chk_guard@GLIBC_PRIVATE (24)\n"
                 "File: ld-linux-aarch64.so.1 Cnt: 1\nName: GLIBC_PRIVATE Flags: none Version: 24\n"
                 "1afe48 0600000401 R_AARCH64_GLOB_DAT 0000 __pointer_chk_guard@GLIBC_PRIVATE + 0\n")
        loader = "37: 03fb48 8 OBJECT GLOBAL DEFAULT 15 __pointer_chk_guard@@GLIBC_PRIVATE"
        self.assertEqual(elf.guard_slot(table, loader), 0x1afe48)
        for old, new in (("6:", "7:"), ("0000 0", "0001 0"), ("0000 0", "0000 8"), ("0401", "0402"),
                         ("(24)", "x24y"), ("linux", "other"), ("+ 0", "+ 8"), ("24)", "25)")):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                elf.guard_slot(table.replace(old, new), loader)
        with self.assertRaises(ValueError):
            elf.guard_slot(table + "1afe48 403 R_AARCH64_RELATIVE 0\n", loader)
        for old, new in (("8 OBJECT", "4 OBJECT"), ("15", "0"), ("@@", "@")):
            with self.assertRaises(ValueError):
                elf.guard_slot(table, loader.replace(old, new))

    def test_guard_load(self):
        rel = [(0, elf.ADRP, elf.GUARD), (4, elf.LOAD, elf.GUARD)]
        raw = struct.pack("<II", 0x90000002, 0xf9400042)
        expected = struct.pack("<II", 0xf0000b82, 0xf9472442)
        self.assertEqual(elf.relocate(raw, 0x3c8ec, rel, {}, 0x1afe48, page)[0], expected)
        for bad in [rel[:1], rel[1:], rel[::-1], rel + rel, [rel[0], (4, elf.LOAD, "other")]]:
            with self.assertRaises(ValueError):
                elf.relocate(raw, 0x3c8ec, bad, {}, 0x1afe48, page)
        for pc, addr in [(0, 0x100000000), (0, 0x1afe49)]:
            with self.assertRaises(ValueError):
                elf.relocate(raw, pc, rel, {}, addr, page)

    def test_branch_bounds(self):
        rel = [(0, elf.CALL, "save"), (4, elf.JUMP, "restore")]
        raw = struct.pack("<II", 0x94000000, 0x14000000)
        symbols = {"save": (0x1008, 4), "restore": (0x1000, 4)}
        result, _ = elf.relocate(raw, 0x1000, rel, symbols, 0, page)
        self.assertEqual(result, struct.pack("<II", 0x94000002, 0x17ffffff))
        for target in (0x1001, 0x8001000, -0x7fff004):
            with self.assertRaises(ValueError):
                elf.relocate(raw, 0x1000, rel, dict(symbols, save=(target, 4)), 0, page)
        for bad in ([(0, elf.JUMP, "save")], [(4, "unknown", "restore")], [(8, elf.JUMP, "restore")]):
            with self.assertRaises(ValueError):
                elf.relocate(raw, 0x1000, bad, symbols, 0, page)

    def test_prepatched_relocation_cannot_disappear(self):
        raw = bytearray(0x40 + 20)
        raw[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", raw, 16, 1, 183)
        struct.pack_into("<I", raw, 0x50, 0x14000000)
        symbols = {"_longjmp_unwind": (0x1000, 20), "__GI___pthread_cleanup_upto": (0x1018, 4)}
        headers = ("[ 1] .text PROGBITS 0000 0040 0014 00 AX 0 0 4\n"
                   "5: 0000 20 FUNC GLOBAL DEFAULT 1 _longjmp_unwind\n\n")
        section = "Relocation section '.rela.text' at offset 0x80 contains {}:\nOffset Info Type Value Name Addend\n"
        table = headers + section.format("1 entry") + "10 000602 R_AARCH64_JUMP26 0000 __GI___pthread_cleanup_upto + 0\n"
        linked = bytes(16) + struct.pack("<I", 0x14000002)
        with patch.object(build.lse.edge, "file_bytes", return_value=linked):
            result = elf.compare_object(build.lse, "jmp-unwind", raw, table, symbols, 0, b"")
            self.assertEqual(result["bytes"], len(linked))
            raw[0x40:] = linked
            with self.assertRaisesRegex(ValueError, "shared text relocations"):
                elf.compare_object(build.lse, "jmp-unwind", raw, headers + section.format("0 entries"), symbols, 0, b"")


if __name__ == "__main__":
    unittest.main()
