"""Offline custody and replay controls. No guest, native code or saved command runs."""

from argparse import Namespace
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location("pair", Path(__file__).with_name("rv64_jump_pair.py"))
pair = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pair)


def encode(value):
    return json.dumps(value).encode()


class PairTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="pair λ ")
        self.addCleanup(temp.cleanup)
        self.root = root = Path(temp.name).resolve()
        self.args = Namespace(syntax=root / "syntax.json", jump_asm=root / "jump-asm.json",
                              olangc=Path(sys.executable), ocorec=Path(sys.executable),
                              output=root / "run", gnu_objects=False)
        self.args.output.mkdir()
        units = {}
        for name in pair.UNITS:
            owner = root / pair.LANE / name
            owner.mkdir(parents=True)
            action = units[name] = dict(status="REPRODUCED")
            for key, file in (("preprocessed", name + ".s"), ("macros", "macros"), ("driver", "pipeline")):
                (owner / file).write_bytes(file.encode())
                action[key] = pair.pin(owner / file)
        asm = pair.syntax.assembly
        lane = dict(arch="riscv64", machine=243, status="ASSEMBLY_CAPTURED", units=units)
        self.helper = root / "original.py"
        self.helper.write_bytes(b"retained helper")
        helpers = [pair.pin(self.helper)]
        capture = dict(schema=asm.SCHEMA, scope=asm.SCOPE, status="BLOCKED", failures=[], helpers=helpers,
                       lanes={pair.LANE: lane}, **asm.GATES)
        raw = pair.syntax.save(self.args.jump_asm, capture)
        self.args.jump_asm_sha256 = raw["sha256"]
        report = pair.syntax.save(self.args.syntax, dict(capture=raw, helpers=helpers))
        self.args.syntax_sha256 = report["sha256"]
        self.selectors = []
        for helper in pair.UNITS.values():
            patch = mock.patch.object(helper, "select", return_value={"bodies": []})
            self.selectors.append(patch.start())
            self.addCleanup(patch.stop)

    def test_both_selectors_receive_pins_only_when_requested(self):
        _, recipes = pair.select(self.args)
        self.assertEqual(list(recipes), ["setjmp", "__longjmp"])
        for selector in self.selectors:
            selector.assert_called_once_with(self.args.syntax, self.args.syntax_sha256)
            selector.return_value = {"gnu_rv64_object": {}}
        self.args.gnu_objects = True
        pair.select(self.args)
        for selector in self.selectors:
            selector.assert_called_with(self.args.syntax, self.args.syntax_sha256,
                                        self.args.jump_asm, self.args.jump_asm_sha256)

    def test_bad_or_crossed_inputs_precede_any_compiler(self):
        for field in ("syntax_sha256", "jump_asm_sha256"):
            with mock.patch.object(self.args, field, "0"*64), self.assertRaisesRegex(ValueError, "SHA-256"):
                pair.select(self.args)
        self.args.jump_asm.write_bytes(self.args.jump_asm.read_bytes() + b" ")
        self.args.jump_asm_sha256 = pair.pin(self.args.jump_asm)["sha256"]
        with self.assertRaisesRegex(ValueError, "capture"):
            pair.select(self.args)
        self.assertFalse(any(s.called for s in self.selectors))

    def test_source_only_must_still_match_both_configured_units(self):
        path = self.root / pair.LANE / "__longjmp" / "pipeline"
        path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            pair.select(self.args)

    def test_helper_moved_or_changed_explains_how_to_recapture(self):
        self.helper.rename(self.root / "moved.py")
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, "helper paths and hashes.*recapture"):
                pair.select(self.args)
            self.helper.write_bytes(b"changed")
        self.assertFalse(any(s.called for s in self.selectors))

    def test_object_mode_cannot_fall_back(self):
        self.args.gnu_objects = True
        with self.assertRaisesRegex(ValueError, "object selection"):
            pair.select(self.args)

    def test_tool_discovery_keeps_explicit_override_and_detects_change(self):
        path = self.root / "olangc"
        path.write_bytes(b"fixture")
        path.chmod(0o700)
        with mock.patch.dict(os.environ, PATH=str(self.root)), \
                mock.patch.object(pair, "__file__", str(self.root / "a/b/c/file.py")):
            found = pair.compiler("olangc", None)
            self.assertEqual(pair.checked_tool(found), path)
            self.assertEqual(pair.checked_tool(pair.compiler("olangc", Path(sys.executable))),
                             Path(sys.executable).absolute())
            with self.assertRaisesRegex(ValueError, "--olangc"):
                pair.compiler("olangc", self.root / "absent")
            with self.assertRaisesRegex(ValueError, "--ocorec"):
                pair.compiler("ocorec", None)
        path.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "compiler changed"):
            pair.checked_tool(found)

    def test_failed_compiler_retains_attempts_for_both_units(self):
        report = dict(status="FAILED", failures=[], units={})
        with mock.patch.object(pair.subprocess, "run", return_value=Namespace(returncode=7)) as invoke:
            pair.run(self.args, report)
        self.assertEqual(invoke.call_count, 2)
        self.assertEqual(report["status"], "FAILED")
        self.assertEqual(len(report["failures"]), 2)
        for result in report["units"].values():
            self.assertFalse(result["replay_matched"])
            step, = result["commands"]
            self.assertEqual(step["exit_code"], 7)
            self.assertTrue(pair.syntax.checked(step["stderr"]).is_file())
            self.assertIn("--native-runtime", step["argv"])

    def test_rechecks_capture_after_both_calls(self):
        def change(*args):
            self.args.jump_asm.write_bytes(b"changed")
        with mock.patch.object(pair, "reconstruct", side_effect=change), self.assertRaisesRegex(ValueError, "SHA-256"):
            pair.run(self.args, dict(status="FAILED", failures=[], units={}))

    def test_never_reuses_output_or_writes_inside_input_tree(self):
        existing = self.root.with_name(self.root.name + " existing")
        existing.mkdir()
        self.addCleanup(existing.rmdir)
        old = existing / "retained"
        old.write_bytes(b"keep")
        self.addCleanup(old.unlink)
        for output, reason in ((existing, b"new writable"), (self.root / "other", b"outside")):
            result = subprocess.run([sys.executable, "-BI", pair.__file__, "--syntax", self.args.syntax,
                                     "--syntax-sha256", "0"*64, "--jump-asm", self.args.jump_asm,
                                     "--jump-asm-sha256", "0"*64, "--output", output], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn(reason, result.stderr)
            self.assertFalse((output / "pair.json").exists())
        self.assertEqual(old.read_bytes(), b"keep")

    def test_transfer_and_entry_checks_cannot_be_dropped_or_redirected(self):
        rows, checks = [], []
        for i, (record, path, name) in enumerate(((115, [3, 2], "__GI___sigsetjmp"),
                                                  (123, [2], "__sigsetjmp"), (158, [5], "__sigjmp_save"))):
            target = dict(name=name, symbol=path[0], route="fallthrough" if i == 1 else "named_jump")
            rows.append(dict(body=i, record=record, target=target))
            dest = dict(kind="undefined") if i == 2 else dict(
                kind="candidate", body=2, required_non_pc=28, missing=[], needs_target_pc=True,
                stack_pointer_preserved=True, needs_ordered_memory=True, caller_has_ordered_memory=True)
            checks.append(dict(caller=i, record=record, symbol_path=path, destination=dest))
        ver = dict(unresolved_rv64_transfers=rows, rv64_entry_checks=checks)
        pair.open_edges(True, ver)
        for change in (dict(rv64_entry_checks=[]), dict(unresolved_rv64_transfers=rows[:2]),
                       dict(rv64_entry_checks=[dict(checks[0], symbol_path=[2]), *checks[1:]])):
            with self.assertRaises(ValueError):
                pair.open_edges(True, {**ver, **change})
        checks[-1]["destination"] = checks[0]["destination"]
        with self.assertRaises(ValueError):
            pair.open_edges(True, ver)


class ReplayTests(unittest.TestCase):
    """Deliberately small, inert JSON stand-ins for the two compiler envelopes."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        unit = self.root / "unit"
        unit.mkdir()

        def floor(name, data):
            (unit / name).write_bytes(data)
            return dict(path=name, identity=pair.identity(data))

        def blob(data):
            return dict(bytes=list(data), identity=pair.identity(data))

        data = {k: k.encode() for k in ("configured_assembly", "syntax_inventory", "unit_inventory")}
        source = dict(unit_id="__longjmp", decoded_assembly=pair.identity(data["configured_assembly"]))
        prior = dict(id=0, symbol="__longjmp", interface={}, record_ids=[112, 113])
        self.recipe = dict(bodies=[prior], syntax_inventory=pair.identity(data["syntax_inventory"]))
        inventory = b"body"
        selected = dict(format="ocore-configured-assembly-construction-selection-v1", owner=str(unit),
                        source=source, profile={}, syntax_inventory=floor("syntax.json", data["syntax_inventory"]),
                        unit_inventory=floor("unit.json", data["unit_inventory"]),
                        body_inventories=[dict(body=0, **floor("body-0.json", inventory))])
        body = dict(id=0, selected_inventory_json=list(inventory), contract=dict(symbol="__longjmp", interface={}))
        symbol = dict(name=dict(value="__longjmp"), binding="global", definition=dict(body=0))
        records = [dict(id=i, kind="label", span={}, origins=[]) for i in range(145)]
        typed = dict(bodies=[body], declarations=dict(symbols=[symbol], records=records))
        self.artifact = dict(format="ocore-configured-machine-unit-source-artifact-v1", target="rv64gc",
                             source=source, profile={}, typed_unit=blob(encode(typed)),
                             body_inventories=[dict(body=0, inventory=blob(inventory))],
                             **{k: blob(v) for k, v in data.items()})
        self.ver = dict(target="rv64gc", checked_records=145, checked_bodies=1, checked_symbols=1,
                        unresolved_layout_sections=1, unresolved_external_symbols=0,
                        unresolved_rv64_continuations=[dict(body=0, stack_load=127, transfer=142)],
                        structural_coverage_relative_to_selected_inventory=True, source_custody_verified=False,
                        inventory_authority_verified=False, original_unit_completeness_verified=False,
                        instruction_semantics_verified=False, directive_semantics_verified=False,
                        target_relocation_realization_verified=False, native_realization_verified=False,
                        artifact_qualified=False, provider_qualified=False, runtime_qualified=False,
                        ordinary_native_admission=False, isa_equivalence_qualified=False)
        self.report = dict(verification=self.ver, configured=floor("configured.s", data["configured_assembly"]),
                           replay_selection=floor("selection.json", encode(selected)),
                           artifact=floor("machine-unit.json", encode(self.artifact)))
        files = ("selection.json", "configured.s", "syntax.json", "unit.json", "body-0.json")
        s, u = selected["syntax_inventory"]["identity"], selected["unit_inventory"]["identity"]
        inputs = dict(configured=source["decoded_assembly"], syntax_floor=s, selected_syntax_floor=s,
                      unit_floor=u, selected_unit_floor=u, body_floors=[[0, pair.identity(inventory)]])
        origin = dict(mode="caller-selected-inventory", producer_attribution_proven=False,
                      unit_or_abi_inventory_derived=False)
        self.replay = dict(format="ocore-configured-machine-unit-construction-v1", target=pair.TARGET,
                           inputs=inputs, syntax_inventory_origin=origin,
                           selection=selected, unit=typed, verification=dict(self.ver), qualification=False,
                           original_inventory_authenticated=False, source_or_native_admission=False,
                           complete_runtime_or_provider=False,
                           records=[dict(row, body=0 if row["id"] in (112, 113) else None, represented=True)
                                    for row in records],
                           bodies=[dict(id=0, constructed=True, required_records=prior["record_ids"])],
                           consumed_files=[dict(path=str(unit / name), identity=pair.identity((unit / name).read_bytes()))
                                           for name in files],
                           **{k + "_bytes": list(v) for k, v in data.items()})

    def compare(self):
        (self.root / "replay.json").write_bytes(encode(self.replay))
        (self.root / "unit/report.json").write_bytes(encode(self.report))
        return pair.compare("__longjmp", self.root, self.recipe, self.report, self.replay)

    def test_matching_replay_retains_open_continuation(self):
        checked = self.compare()
        self.assertTrue(checked["replay_matched"])
        self.assertEqual(checked["verification"]["unresolved_rv64_continuations"][0]["transfer"], 142)

    def test_changed_replay_or_invented_admission_fails(self):
        for row, changes in ((self.replay, dict(unit={}, qualification=True, bodies=[], consumed_files=[])),
                             (self.replay["verification"], dict(provider_qualified=True)),
                             (self.report, dict(gnu_rv64_object={})),
                             (self.replay["inputs"], dict(configured={})),
                             (self.replay["records"][10], dict(represented=False, kind="wrong", span=0, body=1))):
            for key, value in changes.items():
                with self.subTest(key=key), mock.patch.dict(row, {key: value}), self.assertRaises(ValueError):
                    self.compare()

    def test_both_compilers_agreeing_on_admission_still_fails(self):
        self.ver["runtime_qualified"] = self.replay["verification"]["runtime_qualified"] = True
        with self.assertRaisesRegex(ValueError, "runtime_qualified"):
            self.compare()

    def test_resealed_artifact_with_changed_embedded_bytes_fails(self):
        self.artifact["body_inventories"][0]["inventory"]["bytes"][0] += 1
        raw = encode(self.artifact)
        (self.root / "unit/machine-unit.json").write_bytes(raw)
        self.report["artifact"]["identity"] = pair.identity(raw)
        with self.assertRaisesRegex(ValueError, "identity"):
            self.compare()

    def test_object_summary_checks_words_extents_and_refuses_qualification(self):
        data = bytes(108)
        obj = self.root / "held.os"
        obj.write_bytes(data)
        held = dict(path=str(obj), identity=pair.identity(data), symbol_table=18, symbol_index=55)
        strict = dict(object_bytes=len(data), object_sha256=held["identity"]["sha256"], machine=243,
                      elf_flags=5, unwind_execution_verified=False, fde_pc_verified=False, fde_rules_executed=False,
                      object_provenance_verified=False, source_profile_admitted=False)
        extent = dict(section_index=1, start=2, size=104)
        frame = dict(register_update=2, established_cfa_offset=None, strict=strict,
                     source_function_identity_verified=False, final_linked_addresses_verified=False,
                     symbol=dict(symbol_table=18, symbol_index=55), function_name=list(b"__longjmp"), extent=extent)
        words = []
        offset = 2
        for index, width in enumerate([2]*6 + [4]*23):
            self.replay["records"][index].update(kind="instruction", body=0)
            words.append(dict(record=index, width=width, word=0, source_span={}, section_offset=offset, primitives=1))
            offset += width
        instructions = [dict(source_item=i) for i in range(29)]
        self.replay["unit"]["bodies"][0]["contract"]["blocks"] = [dict(instructions=instructions)]
        self.replay["selection"]["source"].update(build_configuration={}, frontend_event={})
        info = dict(schema="ocore-gnu-rv64-restore-object-observation-v1", structural_report=self.ver,
                    inputs=self.replay["inputs"], build_configuration={}, frontend_event={}, code=pair.identity(data[2:106]),
                    frame=frame, instructions=words)
        file = mock.Mock(index={".text": 1})
        file.data.return_value = data
        file.symbol.return_value = (55, 18, 0, 1, 2, 104)
        with mock.patch.object(pair.syntax.assembly.jump, "cross_elf", return_value=lambda *_: file):
            def check():
                return pair.comparison("__longjmp", info, held, self.replay)
            self.assertEqual(check()["instructions"], 29)
            for obj, changes in ((words[0], dict(word=1, primitives=-1, width=1)),
                                 (frame, dict(established_cfa_offset=0, final_linked_addresses_verified=True)),
                                 (extent, dict(start=8)), (info, dict(code={}, frontend_event=None)),
                                 (strict, dict(fde_pc_verified=True, object_provenance_verified=True))):
                for k, v in changes.items():
                    with self.subTest(key=k), mock.patch.dict(obj, {k: v}), self.assertRaises(ValueError):
                        check()

    def test_changed_file_after_replay_fails(self):
        (self.root / "unit/unit.json").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "identity"):
            self.compare()


if __name__ == "__main__":
    unittest.main()
