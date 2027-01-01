"""Offline tests for the RV64 local handler edge reader."""
import importlib.util
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest


SPEC = importlib.util.spec_from_file_location("links", Path(__file__).with_name("rv64_handler_links.py"))
links = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(links)


class HandlerLinks(unittest.TestCase):
    def test_signed_calls_and_tail(self):
        # Negative low twelve bits and negative AUIPC, respectively.
        self.assertEqual(links.paired_target(bytes.fromhex("97100000 e78000fe"), 0, 0x2000), 0x2fe0)
        code = bytes.fromhex("0100 17f3ffff 67008300")
        self.assertEqual(links.paired_target(code, 2, 0x2000, True), 0x1008)

    def test_call_encoding_and_registers(self):
        code = bytes.fromhex("97000000 e7800000")
        for offset in (-2, 1, 2):
            with self.assertRaises(ValueError):
                links.paired_target(code + b"\0", offset, 0)
        for mask in (1, 0x80, 1 << 32, 1 << 39, 1 << 44, 1 << 47, 1 << 52):
            changed = struct.pack("<Q", int.from_bytes(code, "little") ^ mask)
            with self.assertRaises(ValueError):
                links.paired_target(changed, 0, 0)
        with self.assertRaises(ValueError):
            links.paired_target(code, 0, 0, True)

    def test_jal_offset_and_no_link(self):
        for instruction, delta in ((0x06e0006f, 110), (0x8000006f, -1048576),
                                   (0x7ffff06f, 1048574), (0xfffff06f, -2)):
            self.assertEqual(links.jump_target(instruction, 0x200000), 0x200000+delta)
        for opcode in (0x67, 0xef, 0x17, 0):
            with self.assertRaises(ValueError):
                links.jump_target(opcode, 0)

    @staticmethod
    def symbols():
        definitions = {"_setjmp": (0, 4), "__GI__setjmp": (0, 4), "setjmp": (4, 2),
                       "__sigsetjmp": (8, 100), "__GI___sigsetjmp": (8, 100),
                       "__longjmp": (108, 104), "_longjmp": (212, 62),
                       **dict.fromkeys(links.ALIASES, (212, 62))}
        syms = [(name, 2, 0, 1, addr, size) for name, (addr, size) in definitions.items()]
        elf = SimpleNamespace(index={".symtab": 0, ".text": 1}, sections=[[0]*7+[len(syms)]],
                              symbols=syms, at=lambda *args: b"")
        elf.symbol = lambda key: links.elf64.one((i, *s[1:]) for i, s in enumerate(syms) if s[0] == key)
        rows = [[str(i)+":", f"{addr:016x}", str(size), "FUNC", "LOCAL", "DEFAULT", "1", name]
                for i, (name, _, _, _, addr, size) in enumerate(syms)]
        return elf, rows, {name: size for name, (_, size) in definitions.items()}

    def test_alias_membership_and_binding(self):
        elf, rows, sizes = self.symbols()
        self.assertEqual(links.local_functions(elf, rows, sizes, set())["__sigsetjmp"], 8)
        for field, changed in ((0, "wrong"), (1, 18), (2, 2), (3, 0), (4, 2), (5, 0)):
            elf, rows, sizes = self.symbols()
            item = list(elf.symbols[1])
            item[field] = changed
            elf.symbols[1] = tuple(item)
            if field == 4:
                rows[1][1] = f"{changed:016x}"
            with self.assertRaises(ValueError):
                links.local_functions(elf, rows, sizes, set())

    def test_readelf_disagrees(self):
        elf, rows, sizes = self.symbols()
        for listing in (rows[1:], rows + rows[:1], rows + [rows[0][:-1] + ["_setjmp@GLIBC_2.27"]]):
            with self.assertRaises(ValueError):
                links.local_functions(elf, listing, sizes, set())

    def test_reject_unknown_origin_and_truncated_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image"
            path.write_bytes(b"\x7fELF")
            for origin in ("gcc", "clang", "owned", "other", None):
                with self.assertRaises(ValueError):
                    links.verify(path, "", origin)


if __name__ == "__main__":
    unittest.main()
