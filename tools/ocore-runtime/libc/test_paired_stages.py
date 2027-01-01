"""Scoped paired-stage controls. No compiler, worker or target program executes."""

from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import paired as probe


class PairedStages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="paired stages ")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.root = root
        self.args = SimpleNamespace(source=root, clang=root / "clang", olangc=root / "olangc", output=root, mcp=True)
        self.args.clang.write_bytes(b"clang")
        self.args.olangc.write_bytes(b"olangc")
        self.args.olangc_sha256 = probe.info(self.args.olangc)["sha256"]

    def test_recipe_preserves_command_target_and_dependent_source(self):
        name = "src/ldso/i386/dlsym_time64.S"
        path = self.root / name
        path.parent.mkdir(parents=True)
        path.write_text('#include "dlsym.s"\n')
        path.with_name("dlsym.s").write_text(".text\n")
        flags = ["--target=i686-unknown-linux-musl", "-march=i686", "-mtune=generic"]
        argv = [*flags, "-fPIC", "-c", "-o", "obj/src/ldso/i386/dlsym_time64.lo", str(path)]
        row = dict(source=name, entry="native-source-0001", original_argv=argv, original_stage_retained=False,
                   original_problems=["CONFIGURED_ASSEMBLY_OUTPUT_MISSING"])
        manifest = probe.recipe(self.args, "i686", [row])
        policy = manifest["toolchain"]["clang_owned_cpp_assembly"]
        self.assertEqual(policy["saved_target_flags"], flags)
        self.assertEqual(policy["input_files"], [probe.info(path.with_name("dlsym.s"))])
        self.assertEqual(manifest["commands"][1]["argv"],
                         ["{cc}", "--no-default-config", *argv[:-4], "-save-temps=obj", *argv[-4:]])
        for change in (dict(original_stage_retained=True), dict(original_problems=[]), dict(original_argv=argv[:-1])):
            with self.assertRaises(ValueError):
                probe.recipe(self.args, "i686", [dict(row, **change)])

    def test_inventory_binds_one_finished_event_per_command(self):
        original = Path.cwd()
        self.addCleanup(os.chdir, original)
        os.chdir(self.root)
        (self.root / "events").mkdir()
        session = dict(source=dict(path=str(self.root)), recipe=dict(coverage=dict(required_units=[
            dict(build_step="compile", id="item", source="fixture.S", role="runtime")])))
        Path("session.json").write_text(json.dumps(session))
        event = dict(id="foo", state="finished", exit_code=0, capture_errors=[], build_step=dict(name="compile"),
                     sources=[dict(path=str(self.root / "fixture.S"))], outputs=[probe.info(self.args.clang)])
        Path("events/one.json").write_text(json.dumps(event))
        pin = probe.info(probe.SCRIPT)["sha256"]
        with self.assertRaises(ValueError):
            probe.inventory(self.root, "0" * 64)
        Path("events/two.json").write_text(json.dumps(event))
        with self.assertRaises(ValueError):
            probe.inventory(self.root, pin)
        Path("events/two.json").unlink()
        probe.inventory(self.root, pin)
        [row] = probe.read(Path("unit-inventory.json"))["units"]
        self.assertEqual(row, dict(session["recipe"]["coverage"]["required_units"][0],
                                   id="generated-item", invocation_ids=["foo"]))

    def test_bridge_refuses_different_executable(self):
        def capabilities(path):
            return json.dumps(dict(structuredContent=dict(commands=[dict(id="olangc", resolved_path=str(path))])))
        with patch.object(probe, "launch", return_value=capabilities(self.args.clang)), self.assertRaises(ValueError):
            probe.select(self.args)
        with patch.object(probe, "launch", return_value=capabilities(self.args.olangc)):
            self.assertEqual(probe.select(self.args)[-2:], ["--cli", "olangc"])
        self.args.olangc.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            probe.select(self.args)

    def test_saved_bytes_need_independent_files(self):
        first, other = self.root / "saved", self.root / "other"
        first.write_bytes(b"bytes")
        other.write_bytes(b"bytes")
        produced = self.root / "original.s"
        produced.write_bytes(b"bytes")
        pair = dict(saved_stage=probe.info(first), independent_cpp=probe.info(other))
        self.assertEqual(probe.stage_bytes(pair, produced), b"bytes")
        produced.write_bytes(b"drift")
        with self.assertRaises(ValueError):
            probe.stage_bytes(pair, produced)
        produced.write_bytes(b"bytes")
        other.write_bytes(b"other")
        with self.assertRaises(ValueError):
            probe.stage_bytes(dict(pair, independent_cpp=probe.info(other)), produced)
        other.unlink()
        os.link(first, other)
        with self.assertRaises(ValueError):
            probe.stage_bytes(pair, produced)

    def test_objects_require_three_distinct_physical_files(self):
        held, prior, build = (self.root / name for name in ("retained.lo", "prior.lo", "build.lo"))
        for path in (held, prior, build):
            path.write_bytes(b"object")
        pins = probe.info(held), probe.info(prior)
        self.assertEqual(probe.distinct_bytes(*pins, build, "objects"), b"object")
        for target, source in ((build, held), (build, prior), (prior, held)):
            for link in (os.link, os.symlink):
                target.unlink()
                link(source, target)
                with self.subTest(target=target, source=source, link=link), self.assertRaises(ValueError):
                    probe.distinct_bytes(*pins, build, "objects")
                target.unlink()
                target.write_bytes(b"object")

    def test_held_review_scope_and_qualifications_are_exact(self):
        flags = dict(source_consumption_authority=False, native_module_verified=False, native_order_meaning=False,
                     abi=False, provider_closure=False, link_performed=False, runtime_complete=False,
                     native_execution_qualified=False, all_isa_qualified=False, opaque_capture_admission=False)
        held = dict(scope="held-journal-mixed-representation-reconstruction",
                    journal_membership_order="capture_event_filename_order_not_native_order",
                    order_binding_scope="raw_prior_policy_identity_consistency_only_not_native_order_meaning",
                    qualifications=flags)
        probe.check_held_scope(held)
        for key in ("scope", "journal_membership_order", "order_binding_scope"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe.check_held_scope(dict(held, **{key: "link_order_claimed"}))
        for delta in ({"other": False}, dict(flags, extra=False), dict(flags, abi=0), dict(flags, abi=True)):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                probe.check_held_scope(dict(held, qualifications=delta))

    def test_context_rechecks_every_shared_file_and_event_membership(self):
        out = self.root / "diagnostic"
        capture = out / "capture"
        events = capture / "events"
        events.mkdir(parents=True)
        (out / "build").mkdir()
        paths = dict(session=capture / "session.json", recipe=self.root / "recipe.json",
                     capture_worker=capture / "capture-worker.py", producer_registry=capture / "ocore_producer_registry.json",
                     inventory=out / "build/unit-inventory.json", member_policy=out / "paired-members.json",
                     original_order_policy=out / "paired-commands.json")
        event = events / "id.json"
        for path in paths.values():
            path.write_bytes(b"content")
        event.write_text('{"id":"id"}')
        shared = {key: probe.info(path) for key, path in paths.items()}
        shared["journal"] = dict(path=str(capture), device=capture.stat().st_dev, inode=capture.stat().st_ino,
                                 events=[probe.info(event)])
        context = out / "paired-context.json"
        context.write_text(json.dumps(dict(schema="ocore-held-mixed-capture-context-v1", report={}, **shared)))
        held = dict(shared_inputs=shared, raw_inputs=dict(context=probe.info(context), report={}))
        report = dict(invocations=[dict(id="id")])
        probe.check_context(out, held, report)
        for path in [*paths.values(), event, context]:
            raw = path.read_bytes()
            path.write_bytes(b"{}")
            with self.subTest(path=path), self.assertRaises(ValueError):
                probe.check_context(out, held, report)
            path.write_bytes(raw)
        (events / "unlisted.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "membership"):
            probe.check_context(out, held, report)
        event.unlink()
        with self.assertRaisesRegex(ValueError, "membership"):
            probe.check_context(out, held, report)

    def test_reconstruction_requires_successful_matching_invocations_and_units(self):
        source = dict(path="fixture.S", bytes=1)
        unit = dict(id="item:0", kind="clang", producer="clang-llvm-v1", source=source,
                    representation="configured-assembly", configured_assembly=dict(configured={"path": "fixture.s"}))
        status = dict(index=0, id="item", state="finished", exit_code=0, execution=None, capture_errors=[])
        event = dict(status, kind="clang", producer="clang-llvm-v1", units=[unit])
        diagnostics = dict(issues=[], failed_required_units=[], uncaptured_outputs=[])
        partition = dict(lowering_unit_ids=["item:0"], non_lowering_unit_ids=[], unclassified_unit_ids=[])
        report = dict(diagnostics, invocations=[event], units=[unit], lowering_unit_ids=["item:0"], non_lowering_units=[],
                      unclassified_unit_ids=[], unit_inventory_complete=True, unit_roles_complete=True)
        bound = dict(index=0, id="item:0", invocation_ids=["item"], source=source, target_triple="t",
                     representation="configured-assembly", kind="clang", producer="clang-llvm-v1", disposition="checked",
                     input={"path": "fixture.s"}, input_role="configured_assembly", input_state="consumed_and_checked",
                     reasons=[])
        held = dict(capture_complete=True, reconstruction_complete=True, inventory_complete=True,
                    inventory_roles_complete=True, required_representation_complete=True, scoped_capture_complete=True,
                    input_custody_checked=True, diagnostics=diagnostics, partition=partition,
                    units=[bound], invocation_statuses=[status])
        probe.check_reconstruction(held, report, "t")
        for key, value in held.items():
            if value is True:
                with self.subTest(flag=key), self.assertRaises(ValueError):
                    probe.check_reconstruction(dict(held, **{key: False}), report, "t")
        for key in bound:
            with self.subTest(field=key), self.assertRaises(ValueError):
                probe.check_reconstruction(dict(held, units=[dict(bound, **{key: None})]), report, "t")
        for drift in (dict(exit_code=1), dict(exit_code=False), dict(state="failed"), dict(capture_errors=["error"])):
            with self.subTest(status=drift), self.assertRaises(ValueError):
                probe.check_reconstruction(dict(held, invocation_statuses=[dict(status, **drift)]), report, "t")
            with self.subTest(invocation=drift), self.assertRaises(ValueError):
                probe.check_reconstruction(held, dict(report, invocations=[dict(event, **drift)]), "t")
        for drift in (dict(partition=dict(partition, lowering_unit_ids=[])),
                      dict(diagnostics=dict(diagnostics, issues=["failed"]))):
            with self.assertRaises(ValueError):
                probe.check_reconstruction(dict(held, **drift), report, "t")

    def test_diagnostic_scope_is_typed_and_never_full_admission(self):
        frontend = dict(representation="configured-assembly", target_triple="t", captured_units=1,
                        saved_stages_checked=1, matches_requested_target=True, native_module_verified=False,
                        source_consumption_authority=False, old_assembler_consumption=False,
                        producer_attribution_proven=False)
        valid = dict(schema="ocore-source-frontend-saved-stage-diagnostic-v1", frontend=frontend,
                     requested_target="t", stage="saved_stages_verified", output_kind="frontend-diagnostic",
                     success=True, worker_capture_complete=True, scoped_capture_complete=True, capture_complete=False,
                     lowering_complete=False, artifact_complete=False, dependency_closure_complete=False,
                     link_performed=False, native_execution_qualified=False, runtime_complete=False,
                     lowering_receipt=None, lowered_directory=None)
        probe.check_scope(valid, "t", 1)
        for key, before in valid.items():
            if type(before) is bool:
                with self.assertRaises(ValueError):
                    probe.check_scope(dict(valid, **{key: not before}), "t", 1)
        for key in ("saved_stages_checked", "source_consumption_authority", "producer_attribution_proven"):
            changed = deepcopy(valid)
            changed["frontend"][key] = True
            with self.assertRaises(ValueError):
                probe.check_scope(changed, "t", 1)


if __name__ == "__main__":
    unittest.main()
