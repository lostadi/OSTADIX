"""Portable controls for the manifest and ELF envelope. No generated code runs."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("leaves", Path(__file__).with_name("check_integer_leaves.py"))
leaves = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(leaves)
Unmet = leaves.check.Unmet


def ledger(*rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


class LeafControls(unittest.TestCase):
    def setUp(self):
        self.raw = (b"  .local foo\n  .text\n  .type foo, @function\nfoo:\n  .loc 1 20\n"
                    b"  jmp .L.done\n.L.done:\n  ret\n")
        self.assembly = ".local foo\n.text\n.type foo,@function\nfoo:\n jmp .Lnew\n.Lnew:\n retq\n"
        self.event = dict(unit="host/reference/input.s", event={"sha256": "a" * 64})
        identity = dict(input=self.event, function="foo", start=0, end=len(self.raw),
                        source_sha256=sha256(self.raw).hexdigest())
        self.required = dict(identity, assembly_sha256=sha256(self.assembly.encode()).hexdigest())
        self.row = dict(identity, assembly=self.assembly)
        self.text = b"\xeb\x00\xc3"
        self.table = (self.text, 1, [(0,) * 6, (1, 2, 0, 1, 0, 0), (5, 0, 0, 1, 2, 0)],
                      {b"foo": 1, b".L.done": 2}, {}, [(0,) * 10], [])
        self.proposed = deepcopy(self.table)
        self.proposed[3][b".Lnew"] = self.proposed[3].pop(b".L.done")
        self.original = self.listing(self.raw)
        self.fresh = self.listing(self.assembly.encode())

    @staticmethod
    def listing(body):
        rows = []
        for i, line in enumerate(body.splitlines(), 1):
            segment = b" 0000 EB00" if b"jmp" in line else b" 0002 C3" if b"ret" in line else b""
            rows.append(str(i).encode() + segment + b"\t" + line)
        return rows

    def compare(self, **change):
        bounds = leaves.function_bounds(self.raw, self.table)
        original = self.raw, bounds, self.original, self.table
        result = {}
        with patch.object(leaves, "assemble", return_value=(b"\n".join(self.fresh), b"fixture")), \
                patch.object(leaves.objects, "tables", return_value=self.proposed):
            leaves.compare(self.event, original, dict(self.row, **change), None, None, result)
        return result

    def test_repeated_names_and_bytes_are_distinct_occurrences(self):
        event = dict(self.event, unit="host/diagnostic/input.s")
        required = ledger(self.required, dict(self.required, input=event))
        proposed = ledger(dict(self.row, input=event), self.row)
        self.assertEqual(len(leaves.reconcile(required, proposed)), 2)
        for change in (ledger(self.row), ledger(self.row, self.row), proposed[:-1], b""):
            with self.subTest(change=change), self.assertRaises(Unmet):
                leaves.reconcile(required, change)
        with self.assertRaises(Unmet):
            leaves.reconcile(ledger(self.required, self.required), proposed)

    def test_manifest_hashes_and_exact_types_are_mandatory(self):
        for change in (dict(start=False), dict(assembly=self.assembly + "\n"), dict(extra=True),
                       dict(end=1), dict(input=dict(self.event, event={})), dict(source_sha256="0" * 64)):
            with self.subTest(change=change), self.assertRaises(Unmet):
                leaves.reconcile(ledger(self.required), ledger(dict(self.row, **change)))

    def test_same_text_and_renamed_local_branch_preserve_offsets(self):
        match = self.compare()
        self.assertEqual(match["status"], "TEXT_MATCH")
        self.assertEqual(match["original"]["instructions"], [0, 2])
        self.assertEqual(match["original"]["labels"], [2])

    def test_original_binding_must_hold_even_when_manifest_agrees_with_proposal(self):
        for change in (dict(function="bar"), dict(input=dict(self.event, event={})),
                       dict(source_sha256="1" * 64), dict(start=1), dict(end=len(self.raw) - 1),
                       dict(assembly=self.assembly.replace(".local", ".globl"))):
            with self.subTest(change=change), self.assertRaises(Unmet):
                self.compare(**change)
        # Identical text can still change linkage or symbol visibility.
        for table in (self.table, self.proposed):
            original = table[2][1]
            for info, other in ((18, 0), (34, 0), (2, 2)):
                table[2][1] = (1, info, other, 1, 0, 0)
                with self.subTest(info=info, other=other), self.assertRaisesRegex(Unmet, "misbound"):
                    self.compare()
            table[2][1] = original

    def test_externally_relocated_and_partial_overlap_are_rejected(self):
        for table, offset in ((self.proposed, 0), (self.table, 1), (self.table, -3)):
            table[4][offset] = (2, 2, -4)
            with self.subTest(offset=offset), self.assertRaisesRegex(Unmet, "relocation"):
                self.compare()
            table[4].clear()

    def test_listing_and_symbol_offsets_are_checked_independently_of_text(self):
        for table in (self.proposed, self.table):
            table[2][2] = (5, 0, 0, 1, 1, 0)
            with self.assertRaisesRegex(Unmet, "symbol"):
                self.compare()
            table[2][2] = (5, 0, 0, 1, 2, 0)
        self.original[5] = self.original[5].replace(b"0000", b"0001")
        with self.assertRaisesRegex(Unmet, "address"):
            self.compare()

    def test_changed_matching_listing_and_object_still_fail_byte_comparison(self):
        self.proposed = (b"\xeb\x01\xc3", *self.proposed[1:])
        self.fresh[4] = self.fresh[4].replace(b"EB00", b"EB01")
        with self.assertRaisesRegex(Unmet, "machine bytes"):
            self.compare()

    def test_data_and_file_directives_hidden_statements_calls_and_external_branches_rejected(self):
        for statement in ('.include "file"', '.incbin "file"', ".byte 0xc3", ".loc 1 20", "nop ; ret",
                          "call helper", "je foreign", "jmp *%rax", ".Lnew:"):
            with self.subTest(statement=statement), self.assertRaises(Unmet):
                leaves.function_lines(self.assembly.replace("jmp .Lnew", statement).encode(), "foo", original=False)

    def test_changed_earlier_command_evidence_fails_final_check(self):
        with tempfile.TemporaryDirectory() as folder:
            command = {}
            for name in ("stdin", "stdout", "stderr", "object"):
                path = Path(folder) / name
                path.write_bytes(b"original")
                command[name] = leaves.pin(path)
            for section in ("units", "occurrences"):
                result = dict(units=[], occurrences=[])
                result[section].append(dict(command=command))
                leaves.check_retained(result)
                for name in command:
                    path = Path(folder) / name
                    path.write_bytes(b"mutated!")
                    with self.subTest(section=section, name=name), self.assertRaises(Unmet):
                        leaves.check_retained(result)
                    path.write_bytes(b"original")

    def test_changed_assembler_fails_before_dispatch(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "assembler"
            path.write_bytes(b"fixture")
            pin = leaves.pin(path)
            path.write_bytes(b"changed")
            with patch.object(leaves.subprocess, "run") as run:
                with self.assertRaises(Unmet):
                    leaves.assemble(Path(folder) / "work", pin, self.raw, {})
                run.assert_not_called()
