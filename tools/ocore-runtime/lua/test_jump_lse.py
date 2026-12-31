"""Offline controls for AArch64 LSE member selection and relocation replay."""
import importlib.util
from pathlib import Path
import struct
import unittest

SPEC = importlib.util.spec_from_file_location("jump_lse", Path(__file__).with_name("jump_lse.py"))
lse = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lse)
elf = lse.elf


class LSE(unittest.TestCase):
    def test_member_inventory(self):
        members = [f"{op}_{size}_{model}.o" for op in ["cas", "swp", "ldadd", "ldclr", "ldeor", "ldset"]
                   for size in [1, 2, 4, 8, 16] if size < 16 or op == "cas" for model in range(1, 6)]
        members.append("lse-init.o")
        self.assertEqual(lse.objects(members + ["other.o"]), sorted(members))
        for bad in [[], members[1:], members[:-1], members + members[:1], members + ["swp_3_3.o"]]:
            with self.assertRaises(ValueError):
                lse.objects(bad)

    def test_positive_and_negative_page_delta(self):
        self.assertEqual(elf.page(16, 0x13fb94, 0x1bdf7f), 0xd00003f0)
        self.assertEqual(elf.page(1, 0x1000, 0), 0xf0ffffe1)
        for target in [0x100000000, -0x100001000]:
            with self.assertRaisesRegex(ValueError, "out-of-range ADRP"):
                elf.page(0, 0, target)

    def test_selector_access(self):
        entries = [(4, elf.PAGE, elf.FLAG), (8, elf.BYTE, elf.FLAG)]
        raw = struct.pack("<4I", 0xd503245f, 0x90000010, 0x39400210, 0x34000070)
        expected = struct.pack("<4I", 0xd503245f, 0xd00003f0, 0x397dfe10, 0x34000070)
        self.assertEqual(elf.relocate(raw, entries, 0x13fb90, 0x1bdf7f), expected)
        for bad in [[], entries[:-1], entries[::-1], entries + entries, [(4, elf.PAGE, "other"), entries[1]]]:
            with self.assertRaisesRegex(ValueError, "relocations"):
                elf.relocate(raw, bad, 0x13fb90, 0x1bdf7f)
        for offset in (4, 8):
            changed = bytearray(raw)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "instruction"):
                elf.relocate(changed, entries, 0x13fb90, 0x1bdf7f)

    def test_constructor_call_and_store(self):
        entries = [(12, "R_AARCH64_CALL26", "__getauxval"), (20, elf.PAGE, ".bss"), (28, elf.BYTE, ".bss")]
        raw = struct.pack("<8I", 0, 0, 0, 0x94000000, 0, 0x90000001, 0, 0x39000020)
        expected = struct.pack("<8I", 0, 0, 0, 0x97fffded, 0, 0xb0000ca1, 0, 0x393dfc20)
        self.assertEqual(elf.relocate(raw, entries, 0x28410, 0x1bdf7f, 0x27bd0), expected)
        for wrong in [0x27bd1, 0x802841c]:
            with self.assertRaisesRegex(ValueError, "CALL26"):
                elf.relocate(raw, entries, 0x28410, 0x1bdf7f, wrong)

    def test_jump_slot_contract(self):
        initializer = "00000000001ad110 0000000000000403 R_AARCH64_RELATIVE 28410\n"
        jump = "00000000001afce8 0000045600000402 R_AARCH64_JUMP_SLOT 000e4880 __getauxval@@GLIBC_2.17 + 0\n"
        dynsym = "1110: 000e4880 148 FUNC GLOBAL DEFAULT 12 __getauxval@@GLIBC_2.17\n"
        table = initializer + jump + dynsym
        self.assertEqual(elf.dynamic_slot(table, 0x1ad110, 0x28410), 0x1afce8)
        for changed in [table + initializer.replace("1ad110", "1afce8"),
                        table + jump.replace("1afce8", "1ad110"), table.replace("0403", "0402"),
                        table.replace("0456", "0457"), table.replace("0402", "0403")]:
            with self.assertRaises(ValueError):
                elf.dynamic_slot(changed, 0x1ad110, 0x28410)
        entry = struct.pack("<4I", 0x90000c50, 0xf9467611, 0x9133a210, 0xd61f0220)
        elf.check_plt(entry, 0x27bd0, 0x1afce8)
        for address in (0x1afce7, 0x1afce0, 0x1aece8):
            with self.assertRaisesRegex(ValueError, "PLT"):
                elf.check_plt(entry, 0x27bd0, address)
        with self.assertRaisesRegex(ValueError, "PLT"):
            elf.check_plt(entry[:-4] + bytes(4), 0x27bd0, 0x1afce8)

    def test_zero_rela_addends_only(self):
        table = ("Relocation section '.rela.text' at offset 0x10 contains 1 entry:\n"
                 "Offset Info Type Value Name Addend\n"
                 "004 0113 R_AARCH64_ADR_PREL_PG_HI21 0000 __aarch64_have_lse_atomics + 0\n")
        self.assertEqual(elf.read_relocations(table, ".text"), [(4, elf.PAGE, elf.FLAG)])
        for altered in [table.replace("+ 0", "+ 1"), table.replace("0000", "0001"), table + "\n" + table]:
            with self.assertRaises(ValueError):
                elf.read_relocations(altered, ".text")


if __name__ == "__main__":
    unittest.main()
