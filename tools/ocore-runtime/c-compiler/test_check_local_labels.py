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

    def isolated(self, *, landing=b".L.b", before=b"jmp", dead=b"jmp .L.b", predecessor=b"\xeb\x04",
                 regular=b"\x89\xf8", kind=2, hidden=False, relocs=None):
        # The first JMP has a single target, outside the adjacent alias group.
        # The second JMP has no incoming edge and a zero displacement.
        source = (b"  .local f\n  .text\n  .type f, @function\nf:\n  je .L.a\n  " + before
                  + b" .L.ret\n  " + dead.replace(b".L.b", landing)
                  + b"\n  .loc 1 3\n.L.a:\n.L.b:\n  mov %edi, %eax\n.L.ret:\n  ret\n")
        code = {5: b"\x74\x04", 6: predecessor, 7: b"\xeb\0" if dead.startswith(b"jmp") else b"\x89\xf8",
                11: regular, 13: b"\xc3"}
        text, listing = b"", b""
        for i, line in enumerate(source.splitlines(True), 1):
            listing += str(i).encode()
            if i in code:
                listing += b" %04x " % len(text) + code[i].hex().encode()
                text += code[i]
            listing += b"\t" + line.replace(b", ", b",")
        names = {b"f": 1, b".L.a": 2, b".L.b": 3, b".L.ret": 4}
        symbols = [(0,) * 6, (1, kind, 0, 1, 0, 0), (3, 0, 0, 1, 6, 0),
                   (8, 0, 0, 1, 6, 0), (13, 0, 0, 1, 6 + len(regular), 0)]
        if hidden == "unnamed":
            symbols.append((0, 0, 0, 1, 4, 0))
        elif hidden:
            names[b"extra"] = 5
            symbols.append((20, 0, 0, 1, 4, 0))
        with patch.object(labels.objects, "tables", return_value=(text, 1, symbols, names, relocs or {}, [], [])):
            return labels.observe(source, listing, b"fixture")

    def test_isolated_jump_preserves_the_exact_target_among_aliases(self):
        for target, record in ((b".L.a", 8), (b".L.b", 9)):
            result = self.isolated(landing=target)
            self.assertEqual(result["isolated_jumps"], [
                dict(function="f", record=6, target_record=record, prior_jump_record=5, next_instruction_record=10)])
            jump = result["branches"][1]
            self.assertEqual((jump["target"], jump["code"], jump["destination"]), (target.decode(), "eb00", 6))

    def test_frame_match_binds_original_inputs_and_exact_label_records(self):
        event = dict(unit="host/reference/source.c.s", assembly={"sha256": "1" * 64})
        row = dict(input=event, **self.isolated())
        result = dict(units=[row], counts=dict(isolated_jumps=1), comparison_status="FAILED",
                      comparison_differences=1, inventory={"sha256": "a" * 64},
                      comparison={"sha256": "b" * 64}, plain_char_profile="target-default", expected=1)
        site = dict(unit=event["unit"], function="f", record=6, target_record=9)

        def compare(sites, *, original=event, report=result):
            return labels.compare_frame_sites(result, {original["unit"]: original}, report,
                                              dict(isolated_x86_jumps=sites))

        self.assertEqual(compare([site]), 1)
        for sites in ([], [site, site], [dict(site, target_record=8)], [dict(site, record=True)]):
            with self.subTest(sites=sites), self.assertRaises(Unmet):
                compare(sites)
        with self.assertRaises(Unmet):
            compare([site], original=dict(event, assembly={}))
        with self.assertRaises(Unmet):
            compare([site], report=dict(result, comparison_status="HOSTED_MATCH"))

    def test_no_isolation_for_reachable_dead_effect_or_relocated_code(self):
        for change in (dict(before=b"jne", predecessor=b"\x75\x04"), dict(dead=b"mov %edi, %eax"),
                       dict(relocs={6: (1, 2, -4)})):
            with self.subTest(change=change):
                self.assertEqual(self.isolated(**change)["isolated_jumps"], [])

    def test_isolation_rejects_redirected_predecessor_and_hidden_entry(self):
        for change in (dict(predecessor=b"\xeb\x00"), dict(predecessor=b"\x75\x04"),
                       dict(regular=b"\xeb\xfc"), dict(regular=b"\xc7\xf8"), dict(kind=18),
                       dict(hidden=True), dict(hidden="unnamed")):
            with self.subTest(change=change), self.assertRaises(Unmet):
                self.isolated(**change)

    def test_isolation_requires_one_whole_instruction_per_row(self):
        # MOVABS consumes bytes beyond this row. The second mutation hides
        # a reachable JMP at +8 back into the presumed isolated JMP at +4.
        for code in (b"\x48\xb9", b"\x89\xf8\xeb\xfa"):
            with self.subTest(code=code), self.assertRaisesRegex(Unmet, "extra bytes in listing row"):
                self.isolated(regular=code, predecessor=bytes((0xeb, 2 + len(code))))

    def test_integer_boundaries_and_opcode_extensions(self):
        for op, encoded in (
            ("push", "4151"), ("pop", "5d"), ("mov", "4889e5"), ("mov", "40887df7"),
            ("mov", "b900000000"), ("mov", "49b90000000000000000"), ("mov", "48c7c034120000"),
            ("mov", "8b442408"), ("mov", "8b841234120000"), ("mov", "8b042534120000"),
            ("mov", "488b01"), ("sub", "4883ec10"), ("add", "4881c008000000"), ("cmp", "83f800"),
            ("lea", "488d4508"), ("movsxd", "486300"), ("movsbl", "0fbe00"), ("movswl", "0fbf00"),
            ("movzb", "480fb6c0"), ("setle", "0f9ec0"),
        ):
            code = bytes.fromhex(encoded)
            labels.fallthrough(op.encode(), code)
            for shortened in [code[:end] for end in range(len(code))] + [code + b"\x90"]:
                with self.subTest(op=op, code=shortened), self.assertRaises(Unmet):
                    labels.fallthrough(op.encode(), shortened)
        for op, encoded in (
            ("sub", "4883c010"), ("add", "4881e810000000"), ("cmp", "83c000"),
            ("mov", "c7f800000000"), ("mov", "44c7c000000000"), ("setle", "0f9ec8"),
            ("lea", "488dc0"), ("mov", "488b0500000000"), ("mov", "67488b00"),
            ("mov", "484889e5"), ("movsxd", "6300"), ("movsbl", "480fbe00"),
            ("mov", "90" * 16), ("mov", "8b0425"),
        ):
            with self.subTest(op=op, code=encoded), self.assertRaises(Unmet):
                labels.fallthrough(op.encode(), bytes.fromhex(encoded))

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
