"""Portable CC1 inventory controls. No compiler, emulator or generated program runs."""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("inventory_generated", Path(__file__).with_name("inventory_generated.py"))
inventory = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inventory)
Unmet = inventory.check.Unmet


class ProducerTests(unittest.TestCase):
    def setUp(self):
        self.scope = dict(schema="ostadix.chibicc-linux-cc1/v1", profile=inventory.COMPARISON_PROFILE,
                          clock_epoch=1609459200, host=dict(isa="x86_64", cpu="recorded CPU", kernel="recorded kernel"),
                          riscv_cpu="rv64", runtime_accepted=False, native_execution_qualified=False,
                          compiler_output_routed_through_ocore=False, all_isa_identity_qualified=False)
        env = {"LD_LIBRARY_PATH": "/sdk/lib", "PATH": "/sdk/bin:/usr/bin"}
        self.config = dict(schema=inventory.check.TOOL_SCHEMA, tools={"cc": "compiler"}, environment=env,
                           clang_targets={})
        profile, tools = (dict(path=name, **inventory.identity(name.encode())) for name in ("profile", "tools"))
        pins = {item["path"]: item for item in (profile, tools)}
        self.report = dict(schema="ocore-original-runtime-acceptance-result-v1", stage="complete",
                           started_epoch=1, finished_epoch=2.5, tools_stable=True, isa_inputs_stable=True,
                           profile=profile, toolchain=tools, isa_inputs_before=pins, isa_inputs_after=pins,
                           tools_before=self.config["tools"], tools_after=self.config["tools"],
                           environment_sha256=sha256(json.dumps(env, sort_keys=True).encode()).hexdigest())

    def test_host_metadata_is_recorded_independently_of_replay_hardware(self):
        inventory.check_scope(self.scope)
        for change in (dict(cpu=""), dict(kernel=None), dict(isa="aarch64")):
            with self.subTest(change=change), self.assertRaisesRegex(Unmet, "comparison scope"):
                inventory.check_scope(dict(self.scope, host={**self.scope["host"], **change}))

    def test_comparison_rule_clock_and_unqualified_scope_are_exact(self):
        for change in (dict(profile="ignore output differences"), dict(clock_epoch=1609459200.0),
                       dict(riscv_cpu="unrecorded"), dict(runtime_accepted=0),
                       dict(compiler_output_routed_through_ocore=True), dict(all_isa_identity_qualified=True)):
            with self.subTest(change=change), self.assertRaisesRegex(Unmet, "comparison scope"):
                inventory.check_scope({**self.scope, **change})

    def test_report_needs_finite_positive_ordered_epochs_and_final_stage(self):
        inventory.check_report(self.report)
        for stamp in (False, 0, -1, float("nan"), float("inf"), 0.5, "later", None):
            with self.subTest(stamp=stamp), self.assertRaisesRegex(Unmet, "finalized"):
                inventory.check_report(dict(self.report, finished_epoch=stamp))
        for change in (dict(stage="pending"), dict(started_epoch=True), dict(tools_stable=1),
                       dict(isa_inputs_stable=False)):
            with self.subTest(change=change), self.assertRaisesRegex(Unmet, "finalized"):
                inventory.check_report({**self.report, **change})

    def test_report_profile_and_toolchain_must_match_stable_isa_inputs(self):
        for name in ("profile", "toolchain"):
            changed = dict(self.report[name], sha256="0" * 64)
            with self.subTest(name=name), self.assertRaisesRegex(Unmet, "unbound report"):
                inventory.check_report({**self.report, name: changed})
        for name in ("isa_inputs_after", "tools_after"):
            with self.subTest(name=name), self.assertRaisesRegex(Unmet, "changed report"):
                inventory.check_report({**self.report, name: {}})

    def test_toolchain_requires_exact_schema_and_fields(self):
        inventory.check_tools(self.config, self.report)
        for change in (dict(schema="different"), dict(extra=True), dict(clang_targets=[]), dict(tools=None)):
            with self.subTest(change=change), self.assertRaisesRegex(Unmet, "unsupported CC1 toolchain"):
                inventory.check_tools({**self.config, **change}, self.report)

    def test_environment_allows_only_explicit_string_search_paths(self):
        for env in ({}, {"PATH": True}, {"PATH": "x\0y"}, {"PATH": "/bin", "LD_PRELOAD": "unbound"},
                    {"PATH": "/bin", "LD_LIBRARY_PATH": []}):
            with self.subTest(env=env), self.assertRaisesRegex(Unmet, "tool environment"):
                inventory.check_tools(dict(self.config, environment=env), self.report)

    def test_environment_digest_and_tool_identities_are_bound(self):
        with self.assertRaisesRegex(Unmet, "environment differs"):
            inventory.check_tools(dict(self.config, environment={"PATH": "/other"}), self.report)
        with self.assertRaisesRegex(Unmet, "compiler host tools"):
            inventory.check_tools(dict(self.config, tools={"cc": "changed"}), self.report)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.path = self.root / "case.s"
        self.source = b"  .loc 1 2\n  1: nop; mov %fs:0, %rax # comment\n"
        self.path.write_bytes(self.source)
        self.event = dict(unit="host/reference/case.c.s", configuration=inventory.identity(b"config"),
                          event=inventory.identity(b"producer"), assembly=inventory.pin(self.path))
        self.row = dict(targets=inventory.TARGETS, profile=inventory.PROFILE, floor=inventory.identity(b"floor"),
                        required_features=["thread_pointer"], coverage=True, syntax_supported=True,
                        unit_admitted=False, runtime_accepted=False, compiler_output_routed_through_ocore=False,
                        categories={"Debug": 1, "Label": 1, "Instruction": 2}, records=4, instructions=2,
                        isolated_lift_supported=1, isolated_lift_rejected=1, instruction_syntax_unavailable=0,
                        symbolic_lift_unresolved=0, symbolic_references=[],
                        syntax_problems=0, issues=[dict(kind="InstructionLift", reason="requires TLS", token="mov")],
                        sites=[[3, self.source.index(b"mov"), self.source.index(b" #"), 0]])

    def count(self, **changes):
        record = dict(input=self.event, result={**self.row, **changes})
        return inventory.output_counts(self.event, record, Counter())

    def test_source_ledger_splits_labels_statements_and_segment_overrides(self):
        actual = [(self.source[a:b], insn) for a, b, insn in inventory.generated_records(self.source)]
        self.assertEqual(actual, [(b".loc 1 2", False), (b"1:", False), (b"nop", True), (b"mov %fs:0, %rax", True)])
        self.assertEqual(self.count()["instructions"], 2)

    def test_symbols_bound_to_original_bytes_and_rejections(self):
        for line, token, symbol, kind, register in [
            (b"leaq .L.Obj(%rip), %r11", "leaq", ".L.Obj", "direct_pc_rel32", "r11"),
            (b"mov External@GOTPCREL(%rip), %rax", "mov", "External", "got_slot_pc_rel32", "rax"),
        ]:
            with self.subTest(line=line):
                src = self.source.replace(b"mov %fs:0, %rax", line)
                self.path.write_bytes(src)
                self.event["assembly"] = inventory.pin(self.path)
                a, b = src.index(line), src.index(b" #")
                ref = dict(record=3, start=a, end=b, operand=0, atom=0,
                           symbol=symbol, kind=kind, destination=register)
                issue = dict(kind="InstructionLift", reason=inventory.SYMBOL_REASON, token=token)
                self.row.update(sites=[[3, a, b, 0]], issues=[issue], symbolic_references=[ref],
                                symbolic_lift_unresolved=1)
                self.assertEqual(self.count()["symbolic_lift_unresolved"], 1)
                self.assertEqual(len(inventory.ledger_controls(self.event, dict(input=self.event, result=self.row))), 13)
                for changes in [dict(symbolic_lift_unresolved=True), dict(symbolic_lift_unresolved=0),
                                dict(issues=[dict(issue, reason="other")]),
                                dict(issues=[issue, dict(issue, reason="other")], isolated_lift_supported=0,
                                     isolated_lift_rejected=2, sites=[[3, a, b, 0], [3, a, b, 1]]),
                                dict(symbolic_references=[], symbolic_lift_unresolved=0, sites=[], issues=[],
                                     isolated_lift_rejected=0, isolated_lift_supported=2),
                                *(dict(symbolic_references=[dict(ref, **change)]) for change in (
                                    dict(kind="absolute"), dict(record=2), dict(symbol=symbol.lower()),
                                    dict(operand=False), dict(destination="rsp"), dict(end=b - 1)))]:
                    with self.subTest(changes=changes), self.assertRaises(Unmet):
                        self.count(**changes)

    def test_unsupported_address_forms_do_not_produce_references(self):
        for text in [b"lea .(%rip),%rax", b"lea a+8(%rip),%rax", b"mov a(%rip),%rax",
                     b"lea a@GOTPCREL(%rip),%rax", b"mov a@GOTTPOFF(%rip),%rax",
                     b"lea a(%rip),%rsp", b"lea a(%rip),%eax", b"lea a(%rip),%rax, %rbx",
                     b"lea _GLOBAL_OFFSET_TABLE_(%rip),%rax", b"lea\xc2\xa0a(%rip),%rax"]:
            self.assertFalse(list(inventory.source_references(text, inventory.generated_records(text))), text)

    def test_integrated_mutations_reject_without_changing_evidence(self):
        before = deepcopy(self.row)
        controls = inventory.ledger_controls(self.event, dict(input=self.event, result=self.row))
        self.assertEqual(len(controls), 9)
        self.assertEqual(self.row, before)
        with self.assertRaisesRegex(Unmet, "unexpected assembly result fields"):
            self.count(native_execution_qualified=True)
        with self.assertRaisesRegex(Unmet, "unbound problem description"):
            self.count(issues=[dict(self.row["issues"][0], qualified=True)])

    def test_reader_cannot_drop_a_backend_or_substitute_host_isa(self):
        with self.assertRaisesRegex(Unmet, "backend inventory"):
            self.count(targets=inventory.TARGETS[:-1])
        with self.assertRaisesRegex(Unmet, "machine profile"):
            self.count(profile=dict(inventory.PROFILE, architecture="rv64gc"))

    def test_wrong_ordinal_or_shortened_span_rejected_even_for_same_token(self):
        i, a, b, issue = self.row["sites"][0]
        for site in ([i - 1, a, b, issue], [i, a, a + 3, issue], [i, a, b, False]):
            with self.subTest(site=site), self.assertRaisesRegex(Unmet, "disordered issue site"):
                self.count(sites=[site])

    def test_internally_consistent_omission_still_disagrees_with_source(self):
        with self.assertRaisesRegex(Unmet, "differs from generated source"):
            self.count(records=3, instructions=1, isolated_lift_supported=0,
                       categories={"Debug": 1, "Label": 1, "Instruction": 1})

    def test_assembly_rechecked_before_using_response(self):
        self.path.write_bytes(self.source.replace(b"nop", b"ret"))
        with self.assertRaisesRegex(Unmet, "file bytes differ"):
            self.count()

    def batch(self, events, responses, status):
        def run(*args, stdout, **kwargs):
            for response in responses:
                stdout.write(inventory.encode(response) + b"\n")
            return SimpleNamespace(returncode=status)
        with patch.object(inventory.subprocess, "run", side_effect=run):
            return inventory.batch(self.root, {"path": "reader"}, "host", events)

    def test_reader_error_keeps_the_next_valid_unit_and_raw_log(self):
        bad = dict(self.event, unit="host/reference/missing.c.s")
        row = self.batch([bad, self.event], [dict(input=bad, result=dict(error="changed assembly input")),
                                            dict(input=self.event, result=self.row)], 1)
        self.assertEqual(row["recorded"], 1)
        self.assertEqual(row["failures"][0]["location"], bad["unit"])
        self.assertEqual(row["failures"][0]["detail"], "changed assembly input")
        self.assertEqual(row["reader"]["exit"], 1)
        self.assertGreater(row["reader"]["stdout"]["bytes"], 0)

    def test_reader_cannot_succeed_with_empty_output(self):
        row = self.batch([self.event], [], 0)
        self.assertEqual(row["recorded"], 0)
        self.assertTrue(any("omitted all cases" in f["detail"] for f in row["failures"]))


class ReferenceObjects(unittest.TestCase):
    """Small independent ELF64 fixture. The tests never run an assembler."""

    def setUp(self):
        self.source = b"lea here(%rip), %rax\nmov api@GOTPCREL(%rip), %r8\nlea item(%rip), %rax\n"
        self.listing = (b"1 0000 488D05F9 FFFFFF\t lea here(%rip),%rax\n"
                        b"2 0007 4C8B0500 000000\t mov api@GOTPCREL(%rip),%r8\n"
                        b"3 000e 488D0500 000000\t lea item(%rip),%rax\n")
        self.references = list(inventory.source_references(self.source, inventory.generated_records(self.source)))
        self.text = bytes.fromhex("488d05f9ffffff 4c8b0500000000 488d0500000000")
        self.symbols = [(0, 0, 0, 0, 0, 0), (0, 3, 0, 2, 0, 0), (1, 2, 0, 1, 0, 0),
                        (6, 1, 0, 2, 4, 4), (11, 16, 0, 0, 0, 0)]
        self.relocs = [(10, (4 << 32) | 9, -4), (17, (1 << 32) | 2, 0)]

    def make_elf(self):
        pack = struct.pack
        names = b"\0.text\0.data\0.rela.text\0.symtab\0.strtab\0.shstrtab\0"
        data = bytearray(64)
        sections = [bytes(64)]

        def add(name, kind, flags, raw, link=0, info=0, entry_size=0):
            sections.append(pack("<IIQQQQIIQQ", names.index(name + b"\0"), kind, flags, 0,
                                 len(data), len(raw), link, info, 1, entry_size))
            data.extend(raw)

        add(b".text", 1, 6, self.text)
        add(b".data", 1, 3, bytes(8))
        add(b".rela.text", 4, 0, b"".join(pack("<QQq", *r) for r in self.relocs), 4, 1, 24)
        add(b".symtab", 2, 0, b"".join(pack("<IBBHQQ", *s) for s in self.symbols), 5, 4, 24)
        add(b".strtab", 3, 0, b"\0here\0item\0api\0\xcf\x80\0")
        add(b".shstrtab", 3, 0, names)
        data[:64] = pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 1, 62, 1, 0, 0,
                         len(data), 0, 64, 0, 0, 64, len(sections), 6)
        return bytes(data) + b"".join(sections)

    def check(self):
        return inventory.objects.compare(self.source, self.references, self.listing, self.make_elf())

    def test_direct_displacement_got_and_section_relative(self):
        value = self.check()
        self.assertEqual(value["forms"], dict(same_section=1, gotpcrel=1, pc32_section=1))
        self.assertEqual(value["unselected_text_relocations"], [])
        self.assertEqual([r["offset"] for r in value["selected"]], [0, 7, 14])
        self.assertEqual(value["selected"][0]["displacement"], -7)

    def test_unselected_tls_is_retained_and_partial_overlap_is_rejected(self):
        self.text = bytes(4) + self.text
        self.listing = self.listing.replace(b" 0000 ", b" 0004 ").replace(b" 0007 ", b" 000b ").replace(
            b" 000e ", b" 0012 ")
        self.relocs = [(0, (4 << 32) | 23, -4)] + [(p + 4, k, a) for p, k, a in self.relocs]
        self.symbols[2] = (1, 2, 0, 1, 4, 0)
        self.assertEqual(self.check()["unselected_text_relocations"][0]["kind"], 23)
        self.relocs[0] = (1, (4 << 32) | 23, -4)
        with self.assertRaisesRegex(ValueError, "relocation offset"):
            self.check()

    def test_wrong_origin_addend_kind_or_relocation_range(self):
        for row in [(10, (3 << 32) | 9, -4), (10, (4 << 32) | 9, -3),
                    (10, (4 << 32) | 2, -4), (10, (4 << 32) | 99, -4),
                    (15, (4 << 32) | 9, -4), (18, (4 << 32) | 9, -4)]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.relocs[0] = row
                self.check()

    def test_spelling_and_instruction_bytes_are_independent(self):
        original = self.listing
        for old, new in [(b"lea here", b"leahere"), (b"item", b"it em"),
                         (b"000e", b"0_00e"), (b"4C8B", b"488B")]:
            self.listing = original.replace(old, new)
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.check()
        self.listing = original.replace(b"4C8B", b"488B")
        self.text = self.text.replace(b"\x4c\x8b", b"\x48\x8b")
        with self.assertRaisesRegex(ValueError, "ModRM"):
            self.check()

    def test_undefined_symbol_must_remain_external(self):
        for idx, value in [(1, 0), (1, 240), (2, 2), (3, 999), (4, 1), (5, 1)]:
            row = [11, 16, 0, 0, 0, 0]
            row[idx] = value
            self.symbols[-1] = row
            with self.subTest(idx=idx, value=value), self.assertRaises(ValueError):
                self.check()

    def test_bad_section_ranges_and_symbol_owner(self):
        data = self.make_elf()
        base = struct.unpack_from("<Q", data, 40)[0]
        for offset, fmt, value in [(7, "B", 1), (base + 2*64 + 24, "Q", len(data)),
                                   (base + 2*64 + 24, "Q", 64), (base + 4*64 + 44, "I", 0)]:
            changed = bytearray(data)
            struct.pack_into("<" + fmt, changed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                inventory.objects.tables(bytes(changed))
        self.symbols[1] = (0, 3, 0, 1, 0, 0)
        with self.assertRaisesRegex(ValueError, "section relocation"):
            self.check()

    def test_incomplete_or_forged_references_never_launch_assembler(self):
        with TemporaryDirectory() as temp, patch.object(inventory.subprocess, "run") as run:
            directory = Path(temp).resolve()
            path = directory / "source.s"
            path.write_bytes(self.source)
            event = dict(assembly=inventory.pin(path))
            for n, rows in enumerate([self.references[1:], [dict(r, record=0) for r in self.references]]):
                with self.assertRaisesRegex(Unmet, "references differ"):
                    inventory.reference_object(directory / str(n), {}, event,
                                               dict(result=dict(symbolic_references=rows)), {})
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
