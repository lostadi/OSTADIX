"""Offline boundary checks. Run rv64_save_edge.py separately on actual compiler captures."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("edge", Path(__file__).with_name("rv64_save_edge.py"))
e = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e)


def save():
    """Only the V11 and GNU fields projected by save_exit."""
    profile = dict(architecture="rv64", abi="riscv_lp64d", address_bits=64, byte_order="little",
                   entry_stack_alignment=16, entry_stack_remainder=0, features=["user_register_bits"],
                   cfi="required")
    symbol = dict(id=5, name=dict(name="named", value=e.OWNER), binding="global", kind="no_type",
                  visibility="default", definition=dict(definition="undefined"))
    uses = [{"use": "declaration"}, dict(use="instruction", record=158, operand=0, atom=0)]
    decl = dict(symbols=[symbol], external_obligations=[dict(symbol=5, uses=uses)])
    units, entries, pending = [], [], []
    for i, (name, rec, path, dest) in enumerate([
            ("_setjmp", 115, [3, 2], "__GI___sigsetjmp"),
            ("setjmp", 123, [2], "__sigsetjmp"), ("__sigsetjmp", 158, [5], e.OWNER)]):
        target = dict(name=dest, route="named_jump", symbol=path[0])
        if i == 1:
            target.update(route="fallthrough", alignment=127, entry=129)
        candidate = dict(kind="candidate", body=2, required_non_pc=28, missing=[], needs_target_pc=True,
                         stack_pointer_preserved=True, needs_ordered_memory=True, caller_has_ordered_memory=True)
        entries.append(dict(caller=i, record=rec, symbol_path=path,
                            destination=candidate if i < 2 else dict(kind="undefined")))
        pending.append(dict(body=i, record=rec, target=target))
        control = dict(control="rv64_pending_transfer", target=deepcopy(target))
        block = dict(terminator=dict(source_item=rec, control=control), instructions=[])
        interface = e.pair.save.interface("rv64_pending_fallthrough" if i == 1 else "rv64_pending_jump")
        units.append(dict(id=i, symbol=i, contract=dict(symbol=name, format="ocore-machine-body-contract-v11",
                                              profile=profile, interface=interface, blocks=[block])))
    records = [None] * 165
    for n, body in [(115, 0), (123, 1), (127, None), (158, 2)]:
        records[n] = dict(id=n, represented=True, body=body, kind="alignment" if n == 127 else "instruction")
    replay = dict(records=records, unit=dict(profile=profile, declarations=decl, bodies=units),
                  verification=dict(unresolved_external_symbols=1, ordinary_native_admission=False,
                                    provider_qualified=False, target_relocation_realization_verified=False,
                                    runtime_qualified=False, artifact_qualified=False,
                                    native_realization_verified=False, isa_equivalence_qualified=False,
                                    instruction_semantics_verified=False, unresolved_rv64_transfers=pending,
                                    rv64_entry_checks=entries))

    def add(body, record, operation, result=None):
        ins = units[body]["contract"]["blocks"][0]["instructions"]
        ins.append(dict(source_item=record, state_in=len(ins), state_out=len(ins)+1, operation=operation,
                        result=None if result is None else dict(id=result, bits=64)))

    def reg(index, bank="riscv_gpr"):
        return dict(register=dict(bank=bank, index=index), low_bit=0, bits=64)

    rows = []
    for n, rec in enumerate((114, 123)):
        add(n, rec, dict(op="constant", little_endian=list(n.to_bytes(8, "little"))), 0)
        add(n, rec, dict(op="write_register", view=reg(11), value=0, mode="whole_storage"))
        rows.append(dict(record=rec, width=2, word=(0x4581, 0x4585)[n], primitives=2,
                         decoded=dict(operation="li", dst=reg(11), value=n)))
    rows.insert(1, dict(record=115, width=2, word=0xa021, primitives=0, section_offset=4,
                        decoded=dict(operation="jump", placeholder=8)))
    indices = [8, 9, *range(18, 28)]
    sources = [reg(i) for i in [1, *indices, 2]] + [reg(i, "riscv_fpr") for i in indices]
    for i, src in enumerate(sources):
        rows.append(dict(record=131+i, primitives=5, decoded=dict(operation="store", offset=8*i,
                                                                src=src, base=reg(10))))
        add(2, 131+i, dict(op="read_register", view=reg(10)), 4*i)
        add(2, 131+i, dict(op="constant", little_endian=[8*i, 0, 0, 0, 0, 0, 0, 0]), 4*i+1)
        add(2, 131+i, dict(op="binary", kind="wrapping_add", lhs=4*i, rhs=4*i+1), 4*i+2)
        add(2, 131+i, dict(op="read_register", view=src), 4*i+3)
        add(2, 131+i, dict(op="store", address=4*i+2, value=4*i+3, alignment=1))
    rows.append(dict(record=158, width=4, word=0xf95ff06f, section_offset=108, primitives=0,
                     decoded=dict(operation="jump", placeholder=-108)))
    elf = dict(symbol_table=18, symbol_index=68)
    entries = []
    for n, (name, body, start, size, slot) in enumerate([
            ("_setjmp", 0, 2, 4, 64), ("setjmp", 1, 8, 2, 66), ("__sigsetjmp", 2, 12, 100, 67),
            ("__GI___sigsetjmp", 2, 12, 100, 65), ("__GI__setjmp", 0, 2, 4, 69)]):
        definition = (dict(definition="body", body=n, section=0) if n < 3 else
                      dict(definition="alias", target=body, addend=0))
        decl["symbols"].insert(n, dict(id=n, name=dict(name="named", value=name), definition=definition,
                                       kind="function" if n < 3 else "no_type", visibility="default",
                                       binding="global" if n != 4 else "weak"))
        entries.append(dict(source=n, name=name, definition=deepcopy(definition),
                            extent=dict(section_index=1, start=start, size=size),
                            object=dict(symbol_table=18, symbol_index=slot)))
    entries.append(dict(source=5, name=e.OWNER, definition=symbol["definition"], extent=None, object=elf))
    relocs = [dict(record=115, kind=45, symbol=dict(symbol_table=18, symbol_index=65), section_offset=4, addend=0),
              dict(record=127, kind=43, symbol=dict(symbol_table=18, symbol_index=0), section_offset=10, addend=2),
              dict(record=158, kind=17, symbol=elf, section_offset=108, addend=0)]
    return replay, dict(instructions=rows, symbols=entries, relocations=relocs)


def c_unit():
    module = e.sibling("test_rv64_sigjmp_compare").fixture()
    module.update(format="ocore-native-module-v1", globals=[], comdats=[],
                  provenance=dict(input_sha256="a"*64, frontend="LLVM IR"),
                  stack_protection=[dict(function=e.OWNER, kind="sspstrong", buffer_size=8)])
    module["types"].append(dict(kind="int", bits=64))
    owner, decl = module["functions"]
    for fn in (owner, decl):
        fn.update(comdat=None, intrinsic=None, exception_handling=None, managed_method=None)

    def field(i, offset):
        return dict(result=dict(ty=0, id=i), operation=dict(op="gep", base=dict(kind="value", id=0),
                    inbounds=True, offset=dict(kind="int", ty=2, bits=str(offset))))

    zero = dict(kind="int", ty=1, bits="0")
    call = dict(operation=dict(op="call", callee=dict(kind="symbol", name=e.MASK, ty=0),
                args=[zero, dict(kind="null", ty=0), dict(kind="value", id=3)], signature=decl["signature"]))
    store = dict(operation=dict(op="store", pointer=dict(kind="value", id=8),
                 value=dict(kind="value", id=7), alignment=8, volatile=False))
    owner["blocks"].extend([dict(id=1, instructions=[field(3, 216), call]),
                            dict(id=2, instructions=[dict(result=dict(id=7, ty=1)), field(8, 208), store],
                                 terminator=dict(op="return", value=zero))])
    return module, dict(consumed_llvm=dict(sha256="a"*64))


class EdgeTests(unittest.TestCase):
    def controls(self, check, items):
        for obj, key, value in items:
            original = obj[key]
            with self.subTest(key=key, value=value):
                try:
                    obj[key] = value
                    with self.assertRaises((ValueError, RuntimeError)):
                        check()
                finally:
                    obj[key] = original

    def test_three_pending_paths(self):
        replay, obs = save()
        result = e.save_exit(replay, obs)
        self.assertEqual(result["stored_bytes"], 208)
        self.assertEqual(result["wrapper_a1_values"], [0, 1])
        self.assertEqual(len(result["pending"]), 3)
        self.assertEqual([x["body_path"] for x in e.cases()], [[0, 2], [1, 2], [2]])
        self.assertIn("sign-extended", e.cases()[2]["x11"])
        self.assertFalse(any(e.GATES.values()))
        v = replay["verification"]
        checks = v["rv64_entry_checks"]
        self.controls(lambda: e.save_exit(replay, obs), [
            (v, "provider_qualified", True), (v, "ordinary_native_admission", True),
            (v, "target_relocation_realization_verified", True), (checks[0], "symbol_path", [2]),
            (checks[1]["destination"], "missing", [11]), (checks[2], "destination", dict(kind="candidate")),
            (v["unresolved_rv64_transfers"][1]["target"], "entry", 127),
            (replay["unit"]["profile"], "entry_stack_alignment", 8),
            (obs["relocations"][-1], "kind", 18), (obs["relocations"][-1], "addend", False),
            (obs["symbols"][0], "extent", 0), (obs["instructions"][-1], "word", 0xf95ff0ef)])

    def test_wrapper_aliases_and_alignment_gap(self):
        replay, obs = save()
        decl = replay["unit"]["declarations"]["symbols"]
        e.local_paths(replay, obs)
        self.controls(lambda: e.local_paths(replay, obs), [
            (decl[3]["definition"], "target", 1), (decl[4]["definition"], "addend", 2),
            (decl[4], "binding", "global"), (decl[2]["name"], "value", "_setjmp"),
            (replay["unit"]["bodies"][1], "symbol", 2), (obs["symbols"][3]["extent"], "start", 10),
            (obs["symbols"][1]["extent"], "size", 4), (obs["symbols"][4]["definition"], "target", 2),
            (obs["relocations"][0]["symbol"], "symbol_index", 67), (obs["relocations"][1], "addend", 0),
            (replay["records"][127], "body", 1), (replay["records"][158], "represented", False)])

    def test_reg_and_store_binding(self):
        replay, obs = save()
        contracts = [x["contract"] for x in replay["unit"]["bodies"]]
        exits = [x["interface"]["exits"][0] for x in contracts]
        first, second, last = [x["blocks"][0]["instructions"] for x in contracts]
        self.controls(lambda: e.save_exit(replay, obs), [
            (exits[0], "outputs", exits[0]["outputs"][1:]), (exits[2], "preserved", exits[2]["preserved"][:-1]),
            (exits[1]["outputs"][0], "bits", 32), (first[1]["operation"], "mode", "partial"),
            (second[0]["operation"], "little_endian", [0]*8), (obs["instructions"][0]["decoded"], "value", 1),
            (obs["instructions"][5]["decoded"], "offset", 88), (last[0]["operation"], "op", "write_register"),
            (last[1]["operation"], "little_endian", [8]*8), (last[2]["operation"], "lhs", 1),
            (last[-2]["operation"], "view", last[3]["operation"]["view"]), (last[4]["operation"], "value", 0),
            (last[-1], "state_out", 131)])

    def test_c_owner_and_field_binding(self):
        module, unit = c_unit()
        fn, decl = module["functions"]
        _, call, finish = (b.get("instructions") for b in fn["blocks"])
        # The live CPU witness is pinned separately by the capture checker.
        with patch.object(e.jump, "cross_signal_cpu"):
            self.assertEqual(e.c_owner(module, unit)["result_attributes"], ["signext"])
            self.controls(lambda: e.c_owner(module, unit), [
                (fn, "visibility", "hidden"), (decl, "name", "different"), (fn, "linkage", "weak"),
                (fn["signature"], "param_attributes", [[], []]), (decl["signature"], "result_attributes", []),
                (fn["signature"], "variadic", True), (fn["params"][0], "id", 1),
                (module["types"][0], "address_space", 1), (unit["consumed_llvm"], "sha256", "0"*64),
                (call[0]["operation"]["offset"], "bits", "208"), (finish[1]["operation"]["offset"], "bits", "200"),
                (call[1]["operation"]["args"][2], "id", 4), (finish[-1]["operation"], "alignment", 1),
                (finish[-1]["operation"]["pointer"], "id", 3),
                (fn["blocks"][2], "terminator", dict(op="unreachable"))])

    def test_declared_c_owner_must_be_unique_and_strong(self):
        module, unit = c_unit()
        unit["id"] = "source-id:0"
        lane = dict(units=dict(sigjmp=unit), signal_resolution=dict(resolved_unit="provider"))
        name = "glibc-shared-jump-unwind-actions-" + e.LANE
        selection = json.dumps([name, unit["id"]], separators=(",", ":"))
        candidate = dict(unit=selection, linkage="external", contract=e.canonical(module, module["functions"][0]),
                         alignment=0, alias_of=None, comdat=None, retained_group=True)
        definition = dict(candidate, symbol=e.OWNER, storage_layout=None)
        resolution = dict(symbol=e.OWNER, candidates=[dict(candidate, ordinal=0)], selected_unit=selection,
                          selected_linkage="external",
                          rule="strong definition overrides weak definitions", compatible=True)
        reference = dict(unit=selection, symbol=e.MASK, definition=e.OWNER, resolved=True,
                         resolved_unit="provider", builtin=False)
        table = dict(definitions=[definition], export_resolutions=[resolution], control_bindings=[], declarations=[],
                     definition_references=[reference], image_visibility={e.OWNER: "default"})
        coverage = dict(schema="ocore-runtime-lowering-v1", architecture="riscv64", name=name, units=[unit],
                        unit_lowering_complete=True, provider_admission_complete=True, symbol_closure_complete=False,
                        module_set_complete=False, artifact_complete=False, runtime_complete=False,
                        link_performed=False,
                        symbol_inventory=table)
        with (patch.object(e.jump, "cross_signal_cpu"), patch.object(e, "object_evidence", return_value={}),
              patch.object(e.jump, "signal_resolution", return_value=lane["signal_resolution"])):
            self.assertFalse(e.export(lane, coverage, module)["symbol_closure_complete"])
            self.controls(lambda: e.export(lane, coverage, module), [
                (definition, "retained_group", False), (definition, "linkage", "weak"),
                (definition, "comdat", "group"), (definition, "alias_of", e.MASK),
                (resolution, "selected_unit", "different"), (resolution, "compatible", 1),
                (resolution, "candidates", []), (table, "definitions", [definition, definition]),
                (table["image_visibility"], e.OWNER, "hidden"), (reference, "resolved_unit", None),
                (reference, "builtin", True), (coverage, "artifact_complete", True)])

    def test_failed_readmission_preserves_a_receipt(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent)
            folder, path = root / "out", root / "held" / "input.json"
            path.parent.mkdir()
            path.write_text("{}")
            args = ["edge", "--pair", str(path), "--pair-sha256", "0"*64,
                    "--jumps", str(path), "--jumps-sha256", "1"*64, "--output", str(folder)]
            with (patch.object(sys, "argv", args), redirect_stdout(io.StringIO()),
                  patch.object(e, "check", side_effect=e.p.check.Unmet("native verification failed"))):
                self.assertEqual(e.main(), 1)
                report = json.loads((folder / "edge.json").read_bytes())
                self.assertEqual(report["status"], "FAILED")
                self.assertEqual(report["failures"], ["native verification failed"])
                self.assertIs(report["static_interface_checked"], False)
                self.assertNotIn("edge", report)

    def test_cli_failure_has_no_admission(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent)
            folder, path = root / "out", root / "held" / "pair.json"
            path.parent.mkdir()
            path.write_text("{}")
            args = ["edge", "--pair", str(path), "--pair-sha256", "0"*64,
                    "--jumps", str(path), "--jumps-sha256", "1"*64, "--output", str(folder)]
            with patch.object(sys, "argv", args), redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(e.main(), 1)
                report = json.loads((folder / "edge.json").read_bytes())
                self.assertEqual(report["status"], "FAILED")
                self.assertTrue(report["failures"])
                self.assertNotIn("reconstruction", report)
                for field in ("static_interface_checked", *e.GATES):
                    self.assertIs(report[field], False)
                with self.assertRaises(SystemExit):
                    e.main()
                link = root / "existing"
                link.symlink_to(root / "missing")
                args[-1] = str(link)
                with self.assertRaises(SystemExit):
                    e.main()
                self.assertFalse((root / "missing").exists())


if __name__ == "__main__":
    unittest.main()
