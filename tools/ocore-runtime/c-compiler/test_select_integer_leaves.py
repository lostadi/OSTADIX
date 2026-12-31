"""Reconcile optional leaf proposals with every original function and location."""
from collections import Counter
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("select_integer_leaves", Path(__file__).with_name("select_integer_leaves.py"))
leaves = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(leaves)
frames = leaves.frames
UNMET = leaves.inventory.check.Unmet
RAW = (b"  .globl foo\n  .text\n  .type foo, @function\nfoo:\n  push %rbp\n  mov %rsp, %rbp\n"
       b"  sub $16, %rsp\n  .loc 1 2\n  .loc 1 2\n  .loc 1 3 0\n  mov $1, %rax\n"
       b"  jmp .L.end\n.L.end:\n  mov %rbp, %rsp\n  pop %rbp\n  ret\n")


def selected():
    rows = []
    assembly = ""
    for i, (a, b, instruction) in enumerate(leaves.inventory.generated_records(RAW)):
        text = RAW[a:b].decode("ascii")
        start = len(assembly)
        if text.startswith(".loc"):
            kind = "debug"
            _, file, line, *column = text.split()
            effects = [dict(effect="location", file=int(file), line=int(line),
                            column=int(column[0]) if column else None)]
        else:
            assembly += text + "\n"
            kind = "instruction" if instruction else "label"
            effects = [dict(effect="body_item", body=0)]
            if i == 0:
                kind, effects = "symbol", [dict(effect="binding", symbol=0, binding="global")]
            elif i == 1:
                kind, effects = "section", [dict(effect="select_section", section=0)]
            elif i == 2:
                kind, effects = "symbol", [dict(effect="symbol_type", symbol=0, kind="function")]
            elif i == 3:
                effects.insert(0, dict(effect="define_symbol", symbol=0))
        span = dict(start=a, end=b)
        source = dict(id=i, kind=kind, span=span, origins=[dict(file=0, span=dict(span))], effects=effects)
        rows.append(dict(source=source, start=start, end=len(assembly)))
    return dict(state="selected", assembly=assembly, records=rows)


class LeafControls(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name).resolve()
        self.asm = self.root / "sample.s"
        self.prefix = b"  .type object, @object\n"
        self.asm.write_bytes(self.prefix + RAW + RAW.replace(b"foo", b"bar"))
        self.event = dict(unit="host/diagnostic/input.c.s", assembly=frames.pin(self.asm),
                          configuration=leaves.inventory.identity(b"settings"), event=leaves.inventory.identity(b"cc1"))
        self.reject = dict(stage="rejected", reason="construction",
                           detail=[dict(record=4, body=0, stage="body", reason="unsupported")])
        self.one, self.two = frames.envelopes(self.asm.read_bytes())
        self.good = selected()
        integer = dict(stage="constructed", format="ocore-machine-body-contract-v7",
                       records=len(self.good["records"]), locations=3, unresolved=0,
                       digest=leaves.inventory.identity(b"unit"))
        self.one.update(leaf=deepcopy(self.good), broad=self.reject, integer=integer)
        self.two.update(leaf=dict(state="unavailable"), broad=self.reject, integer=self.reject)
        self.response = dict(input=self.event, result=dict(functions=[self.one, self.two], **frames.GATES))

    def test_all_dispositions_and_distinct_required_manifest(self):
        state = leaves.Selections()
        counts = state.consume(self.event, self.response)
        self.assertEqual((counts["selected"], counts["unavailable"], counts["functions"]), (1, 1, 2))
        response = deepcopy(self.response)
        for row in response["result"]["functions"]:
            del row["leaf"]
        self.assertEqual(counts["integer_constructed"], frames.reconcile(self.event, response)["integer_constructed"])
        with self.assertRaises(UNMET):
            frames.reconcile(self.event, self.response)
        result = dict(counts=counts, failures=[])
        state.finish(result, self.root)
        self.assertEqual(result["distinct_selected_ranges"], 1)
        proposal = json.loads((self.root / "proposals.jsonl").read_bytes())
        self.assertEqual((proposal["start"], proposal["end"]), (len(self.prefix), len(self.prefix + RAW)))
        self.assertEqual(proposal["input"], self.event)
        text = proposal.pop("assembly")
        self.assertNotIn(".loc", text)
        required = json.loads((self.root / "required.jsonl").read_bytes())
        self.assertEqual(required, dict(proposal, assembly_sha256=leaves.inventory.identity(text.encode())["sha256"]))

    def test_local_binding_matches_original_effect_and_proposal(self):
        raw = RAW.replace(b".globl ", b".local ")
        local = self.good["assembly"].replace(".globl ", ".local ")
        rows = self.good["records"]
        with self.assertRaises(UNMET):
            leaves.validate_map(raw, rows, local)
        rows[0]["source"]["effects"][0]["binding"] = "local"
        leaves.validate_map(raw, rows, local)
        for source, proposal in [(RAW, local), (raw, self.good["assembly"]), (RAW, self.good["assembly"])]:
            with self.subTest(proposal=proposal), self.assertRaises(UNMET):
                leaves.validate_map(source, rows, proposal)

    def test_rehashed_loss_of_a_selected_occurrence_fails(self):
        state = leaves.Selections()
        counts = state.consume(self.event, self.response)
        pin = frames.pin

        def truncate(path):
            path.write_bytes(b"")
            return pin(path)

        with patch.object(frames, "pin", truncate), self.assertRaisesRegex(UNMET, "required ledger"):
            state.finish(dict(counts=counts, failures=[]), self.root)

    def test_repeated_location_and_omitted_column_are_preserved(self):
        for key, value in (("column", 0), ("line", 3), ("file", True)):
            rows = deepcopy(self.good["records"])
            rows[7]["source"]["effects"][0][key] = value
            with self.subTest(key=key), self.assertRaises(UNMET):
                leaves.validate_map(RAW, rows, self.good["assembly"])
        rows = self.good["records"]
        self.assertEqual(rows[7]["start"], rows[9]["end"])
        for changed in [rows[:7] + rows[8:], rows[:7] + [rows[8], rows[7]] + rows[9:]]:
            with self.assertRaises((UNMET, ValueError)):
                leaves.validate_map(RAW, changed, self.good["assembly"])

    def test_malformed_maps_cannot_hide_unaccounted_instructions(self):
        for index, key, value in [(0, "start", False), (7, "end", 1), (8, "source", {}),
                                  (5, "start", 0), (3, "end", 9999)]:
            rows = deepcopy(self.good["records"])
            rows[index][key] = value
            with self.subTest(key=key), self.assertRaises(UNMET):
                leaves.validate_map(RAW, rows, self.good["assembly"])
        asm = self.good["assembly"]
        for altered in (asm + "ret\n", asm.replace("foo:", "bar:"), asm.replace("push", ";ush"),
                        asm.replace(".text", ".data"), asm.replace(".globl", ".local")):
            with self.assertRaises(UNMET):
                leaves.validate_map(RAW, self.good["records"], altered)

    def test_unexpected_control_transfers_preserve_neither_result_nor_boundaries(self):
        for old, new in [("ret", "nop"), ("jmp .L.end", "jmp .L.bad"), ("push %rbp", "call dead"),
                         ("push %rbp", "loop .L.x"), ("push %rbp", "syscall  "), ("push %rbp", "rep ret  ")]:
            self.assertEqual(len(old), len(new))
            with self.subTest(new=new), self.assertRaises(UNMET):
                leaves.validate_map(RAW, self.good["records"], self.good["assembly"].replace(old, new))

    def test_explicit_widths_must_match_original_argument_registers(self):
        for suffix, registers in ((b"b", b"dil sil dl cl r8b r9b"), (b"w", b"di si dx cx r8w r9w"),
                                  (b"l", b"edi esi edx ecx r8d r9d"), (b"q", b"rdi rsi rdx rcx r8 r9")):
            for register in registers.split():
                operands = b" %" + register + b", -16(%rbp)"
                for width in (b"b", b"w", b"l", b"q"):
                    command = b"mov" + width + operands
                    if width == suffix:
                        leaves.validate_instruction(b"mov" + operands, command)
                    else:
                        with self.subTest(command=command), self.assertRaises(UNMET):
                            leaves.validate_instruction(b"mov" + operands, command)

    def test_extensions_boolean_and_arithmetic_preserve_operations_and_operands(self):
        for source, expected in (
            (b"movsxd (%rax), %rax", b"movslq (%rax), %rax"),
            (b"movzx %al, %eax", b"movzbl %al, %eax"),
            (b"movsbl %al, %eax", b"movsbl %al, %eax"),
            (b"movswl (%rax), %eax", b"movswl (%rax), %eax"),
            (b"cmp $0, %eax", b"cmpl $0, %eax"), (b"setne %al", b"setne %al"),
            (b"add %rdi, %rax", b"addq %rdi, %rax"), (b"sub %edi, %eax", b"subl %edi, %eax"),
        ):
            leaves.validate_instruction(source, expected)
            for altered in (b"movl " + expected.split(maxsplit=1)[1], expected.replace(b"%", b"%-", 1)):
                with self.subTest(altered=altered), self.assertRaises(UNMET):
                    leaves.validate_instruction(source, altered)

    def test_non_list_function_inventory_is_rejected(self):
        for invalid in ({}, "", None):
            self.response["result"]["functions"] = invalid
            with self.subTest(invalid=invalid), self.assertRaisesRegex(UNMET, "function inventory"):
                leaves.Selections().consume(self.event, self.response)

    def test_duplicate_ranges_preserve_the_reasons_for_refusal_and_rejection(self):
        self.one["leaf"] = dict(state="refused", reason="missing operand")
        state = leaves.Selections()
        state.consume(self.event, self.response)
        for field in ("leaf", "broad"):
            response = deepcopy(self.response)
            row = response["result"]["functions"][0][field]
            if field == "leaf":
                row["reason"] = "missing label"
            else:
                row["detail"][0]["reason"] = "missing symbol"
            with self.subTest(field=field), self.assertRaisesRegex(UNMET, "conflicting"):
                state.consume(self.event, response)

    def test_unsupported_or_missing_ranges_cannot_become_selected(self):
        for mutate in (lambda f: f[0].pop("leaf"), lambda f: f.pop(), lambda f: f.reverse(),
                       lambda f: f[1].update(leaf=self.good), lambda f: f[0].update(leaf=dict(state="unavailable")),
                       lambda f: f[0]["integer"].update(unresolved=1)):
            response = deepcopy(self.response)
            mutate(response["result"]["functions"])
            with self.assertRaises((UNMET, ValueError, KeyError)):
                leaves.Selections().consume(self.event, response)

    def test_conflicts_and_zero_selection_stay_failed(self):
        selections = leaves.Selections()
        counts = selections.consume(self.event, self.response)
        self.one["leaf"] = dict(state="refused", reason="unsupported")
        with self.assertRaisesRegex(UNMET, "conflicting"):
            selections.consume(self.event, self.response)
        empty = leaves.Selections()
        refusals = empty.consume(self.event, self.response)
        self.assertEqual(refusals["refused"], 1)
        for state, total, errors in [(empty, refusals, []), (selections, counts, ["failure"]),
                                     (selections, Counter(), [])]:
            with self.assertRaises(UNMET):
                state.finish(dict(counts=total, failures=errors), self.root)
        self.assertFalse((self.root / "proposals.jsonl").exists())


if __name__ == "__main__":
    unittest.main()
