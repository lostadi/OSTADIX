"""Offline local label and direct x86 branch controls. No assembler or compiler runs."""
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("labels", Path(__file__).with_name("check_local_labels.py"))
labels = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(labels)
Unmet = labels.check.Unmet


class LocalLabels(unittest.TestCase):
    def setUp(self):
        self.source = (b"  .globl f\n  .text\n  .type f, @function\nf:\n  je .L.a\n  jmp .L.b\n"
                       b".L.a:\n  .loc 1 12\n.L.b:\n  ret\n")
        self.listing = b"".join(str(i).encode() + {5: b" 0000 7402", 6: b" 0002 EB00",
                                 10: b" 0004 C3"}.get(i, b"") + b"\t" + line
                                 for i, line in enumerate(self.source.splitlines(True), 1))
        self.text = b"\x74\x02\xeb\x00\xc3"
        self.symbols = [(0,) * 6, (1, 18, 0, 1, 0, 0), (3, 0, 0, 1, 4, 0), (8, 0, 0, 1, 4, 0)]

    def run_case(self, source=None, listing=None, text=None, relocs=None):
        table = (text or self.text, 1, self.symbols, {b"f": 1, b".L.a": 2, b".L.b": 3}, relocs or {}, [], [])
        with patch.object(labels.objects, "tables", return_value=table):
            return labels.observe(source or self.source, listing or self.listing, b"fixture")

    def test_all_names_and_branches_reach_the_next_instruction(self):
        found = self.run_case()
        group, = found["groups"]
        self.assertEqual(group["location_lines"], [8])
        self.assertEqual([(r["name"], r["record"], r["line"]) for r in group["labels"]],
                         [(".L.a", 6, 7), (".L.b", 8, 9)])
        self.assertEqual([(r["offset"], r["target"], r["destination"]) for r in found["branches"]],
                         [(0, ".L.a", 4), (2, ".L.b", 4)])

    def test_consistent_listing_and_object_do_not_excuse_wrong_branch(self):
        for op in (b"\x75\x02", b"\x74\x01", b"\xeb\x02"):
            with self.subTest(op=op), self.assertRaises(Unmet):
                self.run_case(text=op+self.text[2:], listing=self.listing.replace(b"7402", op.hex().encode()))
        for offset in (0, 1, 2, 3):
            with self.subTest(offset=offset), self.assertRaises(Unmet):
                self.run_case(relocs={offset: (1, 2, -4)})

    def test_relative_widths_are_signed_and_opcode_specific(self):
        for op, code in (("jne", "75fe"), ("jne", "0f85faffffff"), ("jmp", "ebfe"), ("jmp", "e9fbffffff")):
            self.assertEqual(labels.destination(op, 37, bytes.fromhex(code)), 37)
        for op, code in (("jne", "75000000"), ("jne", "0f85ff"), ("jmpw", "ebfe"), ("jmp", "7500")):
            with self.assertRaises(Unmet):
                labels.destination(op, 0, bytes.fromhex(code))

    def test_label_binding_scope_and_anchors(self):
        for index, value in ((1, 16), (2, 2), (3, 2), (4, 3), (5, 1)):
            old = self.symbols[3]
            self.symbols[3] = old[:index] + (value,) + old[index+1:]
            with self.subTest(index=index), self.assertRaises(Unmet):
                self.run_case()
            self.symbols[3] = old
        for source in (self.source.replace(b".L.b:", b".L.a:"), self.source.replace(b".loc 1 12", b".align 8"),
                       self.source.replace(b"jmp .L.b", b"jmp .L.b+1")):
            with self.assertRaises(Unmet):
                self.run_case(source=source)
        for before, after in ((b"8\t", b"8 0004 90\t"), (b"0004 C3", b"0001 C3"), (b"7\t", b"9\t")):
            with self.assertRaises(Unmet):
                self.run_case(listing=self.listing.replace(before, after))

    def test_changed_and_redirected_object_evidence(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "object"
            path.write_bytes(b"original")
            pin = labels.pin(path)
            path.write_bytes(b"changed!")
            with self.assertRaises(Unmet):
                labels.read(pin)
            path.write_bytes(b"original")
            path.symlink_to(path.rename(path.with_name("elsewhere")))
            with self.assertRaises(Unmet):
                labels.read(pin)


if __name__ == "__main__":
    unittest.main()
