"""Exercise object routing against a tiny inert link and readmission journal."""

import copy
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

from tests.test_ocore_original_runtime_acceptance import acceptance as check, diagnostic_elf, diagnostic_target


BOUNDARY = dict(dependency_closure_complete=False, link_performed=False, artifact_complete=False,
                runtime_complete=False, native_execution_qualified=False)


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
    return check.artifact(path)


class ObjectRoutingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.product = self.root / "source-product"
        self.build = self.product / "build"
        self.capture = self.product / "capture"
        self.tools = {k: write(self.root / k, k.encode()) for k in ("ocorec", "llvm_library")}
        self.target = dict(diagnostic_target(), unit_inventory="units.json", import_profiles={},
                           programs=[dict(name="app", reference_output="app", required_units=["a", "b"])])
        self.native = self.target["native_target"]
        self.native["data_layout"] = "e-p:64:64"
        self.commands = []
        self.result = {"units": []}
        self.output = write(self.build / "app", b"reference")
        self.reference = {k: write(self.build / (k + ".o"), k.encode()) for k in ("a", "b", "external")}
        self.linker = "e" * 32
        self.actions = {}
        units = [{"id": "excluded"}]
        for name in ("a", "b"):
            ir = dict(write(self.capture / (name + ".ll"), name.encode()), format="llvm-text",
                      target_triple=self.native["triple"], data_layout=self.native["data_layout"])
            unit = {"id": name, "ir": ir}
            units.append(unit)
            self.actions[name] = self.event("compile-" + name, self.reference[name], units=[unit])

        # Reverse the capture order. Repeat the same external input on both
        # sides of the owned objects, preserving each dependency occurrence.
        providers, proofs, self.inputs = [], [], []
        for i, name in enumerate(("external", "b", "a", "external")):
            pin = self.reference[name]
            snapshot = write(self.capture / "native-inputs" / pin["sha256"], name.encode())
            provider = dict(original=pin, snapshot=snapshot, spelling=pin["path"])
            providers.append(provider)
            entry = dict(kind="external", provider_index=i, original=pin, snapshot=snapshot)
            candidates = []
            if name in self.actions:
                producer = self.actions[name]["id"]
                entry.update(kind="owned", unit=name, producer=producer)
                candidates.append(dict(invocation_id=producer, output=pin, observed_input_match=True,
                                       native_source_owned=True, llvm_replay_owned=True, llvm_replay_unit_ids=[name]))
            proofs.append(dict(provider, invocation_id=self.linker, candidate_outputs=candidates,
                               propagated_linker_invocation_ids=[]))
            self.inputs.append(entry)
        dep = write(self.capture / "units" / self.linker / "link.d", b"app: external.o b.o a.o external.o\n")
        native = dict(complete=True, providers=providers, dependency_trace=dep)
        self.direct = [{"kind": "file", "artifact": item["original"]} for item in providers]
        common = dict(kind="linker", parent_invocation_id="driver", tool="ld", link_inputs={"ordered": self.direct})
        self.child = self.event(self.linker, self.output, cwd=str(self.build), native_linkage=native,
                                expanded_argv=["ld"], effective_argv=["--dependency-file=" + dep["path"]], **common)
        trace = dict(invocation_id=self.linker, providers=providers, complete=True, ordered_argv=["ld"], **common)
        driver = self.event("driver", self.output, native_tool_invocation_ids=[self.linker])
        events = [*self.actions.values(), driver, self.child]
        membership = dict(complete=True, roots=[self.output], contributing_invocation_ids=[e["id"] for e in events])
        inventory = {"runtime_outputs": [self.output]}
        self.capture_data = dict(
            units=units, build=str(self.build), invocations=events, runtime_output_membership=membership,
            required_units=[dict(id=k, captured_unit_ids=[k]) for k in ("a", "b")], lowering_unit_ids=["a", "b"],
            native_linkage=dict(provider_identity_complete=True, actual_tool_traces=[trace],
                                provider_ownership=proofs, archive_member_ownership=[]),
            unit_inventory=dict(definition=inventory, file=write(self.build / "units.json", inventory)))
        self.links = check.reference_link_inputs(self.capture_data, self.target["programs"], inventory, self.build)
        self.rows = [{"id": "excluded"}]
        self.route = dict(schema="ocore-original-object-routing-v1", requested_target=self.target["target"],
                          programs=[dict(output=self.output, linker=self.linker, driver="driver", inputs=self.inputs)],
                          **BOUNDARY)
        self.rebind_capture()
        for i, unit in enumerate(units[1:], 1):
            self.lower(unit, i)
        for entry in self.inputs:
            if entry["kind"] == "owned":
                entry["object"] = next(r["object"] for r in self.rows if r["id"] == entry["unit"])

    @staticmethod
    def event(name, output, **fields):
        return dict(id=name, outputs=[output], state="finished", exit_code=0, capture_errors=[], **fields)

    def rebind_capture(self):
        pin = self.result["capture"] = write(self.capture / "report.json", self.capture_data)
        compiler = self.tools["ocorec"]
        replay = dict(verified=True, admitted_report=pin)
        self.route["capture_sha256"] = pin["sha256"]
        self.coverage = dict(schema="ocore-runtime-lowering-v1", output_kind="obj", capture_complete=True,
                             source_lowering_preflight_complete=True, unit_lowering_complete=True,
                             capture_reverification=replay, source_action_capture_postguard=copy.deepcopy(replay),
                             capture_report=pin["path"], capture_sha256=pin["sha256"], compiler=compiler["path"],
                             compiler_sha256=compiler["sha256"], requested_target=self.target["target"],
                             metadata_diagnostics_capability={"supported": False}, units=self.rows,
                             object_routing=self.route, **BOUNDARY)

    def lower(self, unit, ordinal):
        name = unit["id"]
        folder = self.product / "lowered" / f"unit-{ordinal:06d}"
        work = self.root / "independent" / hashlib.sha256(name.encode()).hexdigest()
        source = check.artifact(unit["ir"]["path"])
        held = write(folder / "original-input.ll", name.encode())
        module = write(folder / "module.native-ir.json", {"name": name})
        fresh = write(work / "fresh-original.native-ir.json", {"name": name})
        receipt = dict(format="ocore-native-verification-v1", verified=True, verifier="ocore-native-v1",
                       scope="structural_ir_verification", module_sha256=module["sha256"], target=self.native)
        verified = write(folder / "verification.json", receipt)
        compiler, parser = self.tools["ocorec"], self.tools["llvm_library"]
        snapshot = dict(original_llvm=source, consumed_llvm=held, compiler=compiler,
                        verification=verified, capture=self.result["capture"])
        obj = write(folder / "module.o", diagnostic_elf() + name.encode())
        diagnostic = write(work / "diagnostic.o", diagnostic_elf() + name.encode())
        flags = ["--input-kind", "native-ir", "--emit", "obj", "--target", self.target["target"], "-o"]
        emit = [module["path"], *flags, obj["path"]]
        inventory = dict(definitions=[], undefined_symbols=["external"], generated_floating_helper_requirements=[])
        lineage = dict(schema="ocore-source-action-unit-lineage-v1", final_byte_identity_stable=True,
                       original_action=self.actions[name], original_unit=unit, original_llvm=source, consumed_llvm=held,
                       compiler=compiler, verification=verified, capture={"report": self.result["capture"]},
                       imported_mir=module, imported_target=self.native, emitted_object=obj, emission_argv=emit,
                       object_inventory=copy.deepcopy(inventory))
        self.rows.append(dict(
            id=name, input=unit["ir"], verified=True, lowered=True, required_for_lowering=True,
            source_action_contract=lineage, object=obj, object_inventory=inventory, emit_argv=emit,
            generated_floating_helper_requirements=[], module=dict(module, target=self.native),
            verification_receipt=verified["path"], verification_sha256=verified["sha256"],
            verification_mode="subprocess", verify_argv=[module["path"], "--input-kind", "native-ir",
                                                       "--verify-native", "--receipt", verified["path"]],
            import_argv=[held["path"], "--input-kind", "llvm-ir", "--emit", "mir", "--target",
                         self.target["target"], "-o", module["path"], "--llvm-library", parser["path"],
                         "--llvm-sha256", parser["sha256"]]))
        proof = dict(schema="ocore-original-unit-body-readmission-v1", same_typed_module=True,
                     runtime_accepted=False, compiler=compiler, parser=parser, import_snapshot=snapshot,
                     claimed_module=module, fresh_module=fresh)
        self.result["units"].append(dict(
            id=name, status="GREEN", complete_olangc_artifact=False, import_snapshot=snapshot,
            claimed_module=module, module=fresh, original_inputs=[source], verification=write(work / "verification.json", receipt),
            original_ir_readmission=write(work / "readmission.json", proof), fresh_owned_diagnostic_object=diagnostic,
            diagnostic_object_profile=check.check_diagnostic_object(diagnostic["path"], self.target)))
        self.commands.append(dict(cwd=str(work), exit_code=0,
                                  argv=[compiler["path"], fresh["path"], *flags, diagnostic["path"]]))

    def verify(self):
        pin = self.result["lowering"] = write(self.product / "lowered/coverage.json", self.coverage)
        source = dict(schema="ocore-native-source-recipe-v1", requested_target=self.target["target"], output_kind="obj",
                      capture_report=self.result["capture"], lowering_receipt=pin, **BOUNDARY)
        self.result["source_receipt"] = write(self.product / "source-recipe.json", source)
        return check.check_object_routing(self.product, self.target, self.result, self.links, self.tools,
                                          self.commands, check.artifact(check.OBJECT_ROUTING))

    def test_original_order_with_exclusion_and_repeated_external_inputs(self):
        evidence = self.verify()
        program, = evidence["programs"]
        self.assertEqual(program["objects"], [self.rows[2]["object"], self.rows[1]["object"]])
        self.assertEqual(program["unit_order"], ["b", "a"])
        self.assertEqual(program["external_provider_indices"], [0, 3])
        self.assertEqual(evidence["owned_unit_count"], 2)
        for key in BOUNDARY:
            self.assertIs(evidence[key], False)

    def test_reordered_or_missing_repeated_input_fails(self):
        for inputs in (self.inputs[:-1], list(reversed(self.inputs))):
            with self.subTest(length=len(inputs)), self.assertRaisesRegex(check.Unmet, "reconstructed reference"):
                self.route["programs"][0]["inputs"] = inputs
                self.verify()

    def test_bool_ordinal_and_forged_completion_fail(self):
        self.inputs[0]["provider_index"] = False
        with self.assertRaisesRegex(check.Unmet, "reconstructed reference"):
            self.verify()
        self.inputs[0]["provider_index"] = 0
        self.route["runtime_complete"] = True
        with self.assertRaisesRegex(check.Unmet, "reconstructed reference"):
            self.verify()

    def test_replaced_owned_object_and_updated_pins_fail(self):
        pin = self.rows[1]["object"]
        pin.update(write(Path(pin["path"]), diagnostic_elf() + b"z"))
        with self.assertRaisesRegex(check.Unmet, "object profiles differ"):
            self.verify()

    def test_wrong_machine_rejected_despite_updated_pins(self):
        pin = self.rows[1]["object"]
        pin.update(write(Path(pin["path"]), diagnostic_elf(62, 0)))
        with self.assertRaisesRegex(check.Unmet, "diagnostic ELF"):
            self.verify()

    def test_hard_link_to_readmitted_object_fails(self):
        owned = Path(self.rows[1]["object"]["path"])
        owned.unlink()
        owned.hardlink_to(self.result["units"][0]["fresh_owned_diagnostic_object"]["path"])
        with self.assertRaisesRegex(check.Unmet, "independent files"):
            self.verify()

    def test_disconnected_linker_and_crossed_direct_order_fail(self):
        self.child["exit_code"] = False
        self.rebind_capture()
        with self.assertRaisesRegex(check.Unmet, "disconnected"):
            self.verify()
        self.child["exit_code"] = 0
        self.direct.reverse()
        self.rebind_capture()
        with self.assertRaisesRegex(check.Unmet, "ordered reference"):
            self.verify()

    def test_missing_external_snapshot_fails_even_when_original_exists(self):
        Path(self.inputs[0]["snapshot"]["path"]).unlink()
        with self.assertRaisesRegex(check.Unmet, "canonical regular file"):
            self.verify()

    def test_crossed_argv_and_inventory_fail(self):
        row = self.rows[1]
        row["emit_argv"][0] = self.rows[2]["module"]["path"]
        with self.assertRaisesRegex(check.Unmet, "object lineage"):
            self.verify()
        row["emit_argv"][0] = row["module"]["path"]
        row["object_inventory"]["undefined_symbols"].clear()
        with self.assertRaisesRegex(check.Unmet, "object lineage"):
            self.verify()

    def test_duplicate_or_unsuccessful_readmission_command_fails(self):
        self.commands.append(copy.deepcopy(self.commands[0]))
        with self.assertRaisesRegex(check.Unmet, "diagnostic object command"):
            self.verify()
        self.commands.pop()
        self.commands[0]["exit_code"] = False
        with self.assertRaisesRegex(check.Unmet, "diagnostic object command"):
            self.verify()

    def test_crossed_unit_readmission_and_capture_receipt_fail(self):
        self.result["units"].reverse()
        a, b = self.result["units"]
        a["original_ir_readmission"] = b["original_ir_readmission"]
        with self.assertRaisesRegex(check.Unmet, "file differs from pin"):
            self.verify()
        self.coverage["source_action_capture_postguard"]["verified"] = False
        with self.assertRaisesRegex(check.Unmet, "capture changed"):
            self.verify()

    def test_missing_object_route_does_not_admit_ir(self):
        del self.coverage["object_routing"]
        self.coverage["object_routing_issue"] = "missing implementation"
        with self.assertRaisesRegex(check.Unmet, "missing implementation"):
            self.verify()


class ArchiveRoutingTests(unittest.TestCase):
    """Real capture-journal reconstruction over inert ar rc / ranlib / ld inputs."""

    @classmethod
    def setUpClass(cls):
        cls.worker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/ocore_runtime_capture.py"))
        cls.archive_routes = staticmethod(runpy.run_path(str(check.OBJECT_ROUTING))["reference_archives"])

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.generated = Path(temporary.name).resolve()
        (self.generated / "capture").mkdir()
        self.build = self.generated / "build"
        tool = write(self.generated / "tool", b"inert synthetic tool")
        self.tool = dict(tool, invoked_path=tool["path"], version="fixture")
        self.events = []
        self.compile("lua", b"main")
        # Equal payloads must not collapse different input paths, ordinals or
        # compiler actions. The cold object also has to survive reconstruction.
        objects = [self.compile(name, data) for name, data in
                   (("lapi", b"same"), ("lvm", b"same"), ("cold", b"odd"))]
        names = [Path(pin["path"]).name for pin in objects]
        self.archive_path = self.build / "liblua.a"
        ordered = self.worker["observed_link_inputs"](["rc", "liblua.a", *names], self.build)
        payload = b"!<arch>\n" + self.record("/", bytes(4))
        for name, pin in zip(names, objects, strict=True):
            payload += self.record(name + "/", Path(pin["path"]).read_bytes())
        self.archive = write(self.archive_path, payload)
        self.members = self.worker["native_archive_members"](self.archive_path)
        self.ar = self.native("archive", 3, self.archive, ordered)
        self.ranlib = self.native("archive-index", 5, self.archive,
                                  self.worker["observed_link_inputs"](["liblua.a"], self.build))
        executable = write(self.build / "lua", b"reference")
        self.ld = self.native("linker", 7, executable,
                              self.worker["observed_link_inputs"](["lua.o", "liblua.a"], self.build))
        self.inventory = dict(runtime_outputs=[self.archive, executable],
                              original_archive_members=[dict(name=name, object=pin)
                                                        for name, pin in zip(names, objects, strict=True)])
        membership = self.worker["runtime_output_membership"]({"coverage": {}}, self.inventory, self.events, self.build)
        linkage = self.worker["linkage_evidence"](self.events, membership)
        self.capture = dict(build=str(self.build), invocations=self.events, runtime_output_membership=membership,
                            lowering_unit_ids=[u["id"] for e in self.events for u in e["units"]],
                            native_linkage=linkage)
        self.proofs = linkage["archive_member_ownership"]

    @staticmethod
    def record(name, data):
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n".encode()
        return header + data + (b"\n" if len(data) % 2 else b"")

    def compile(self, name, data):
        source = write(self.build / (name + ".c"), b"fixture")
        obj = write(self.build / (name + ".o"), data)
        path = self.build / (name + ".ll")
        path.write_bytes(b'target triple = "x86_64-unknown-linux-gnu"\ntarget datalayout = "e-p:64:64"\n')
        argv = ["-c", source["path"], "-o", obj["path"]]
        compiler = self.tool["path"]
        replay = [compiler, "-S", "-emit-llvm", "-MD", "-MF", str(path.with_suffix(".d")), "-o", str(path), source["path"]]
        unit = dict(id=name + ":0", kind="clang", source=source, ir=self.worker["ir_info"](path), dependencies=[source],
                    replay_argv=replay, replay_exit_code=0, frontend_version=self.tool["version"])
        self.events.append(dict(id=name, state="finished", exit_code=0, kind="clang", started_ns=1, finished_ns=2,
                                capture_worker=self.tool, frontend=self.tool, compiler=compiler, capture_errors=[],
                                cwd=str(self.build), argv=argv, expanded_argv=argv, outputs=[obj], sources=[source],
                                units=[unit], link_inputs={"files": []}))
        return obj

    def native(self, kind, start, output, ordered):
        argv = ordered["expanded_argv"]
        providers = [self.worker["preserve_native_input"](Path(pin["path"]), self.generated / "capture")
                     for pin in ordered["files"]]
        native = dict(complete=True, issues=[], providers=providers, ordered_argv=argv,
                      archive_members=[] if kind == "linker" else self.members)
        event = dict(id=kind, kind=kind, outputs=[output], cwd=str(self.build), state="finished", exit_code=0,
                     started_ns=start, finished_ns=start + 1, tool=self.tool, capture_errors=[], units=[],
                     sources=[], argv=argv, expanded_argv=argv, effective_argv=argv, link_inputs=ordered,
                     parent_invocation_id=None, native_linkage=native)
        self.events.append(event)
        return event

    def verify(self):
        return self.archive_routes(self.capture, self.inventory, self.build)

    def test_final_archive_root_keeps_each_source_without_claiming_extraction(self):
        self.assertEqual(len(self.proofs), 9)  # ranlib, ld and the finalized archive.
        route, = self.verify()
        self.assertIs(route["extraction_verified"], False)
        self.assertEqual(route["output"], self.archive)
        self.assertEqual((route["archiver"], route["indexer"]), ("archive", "archive-index"))
        self.assertEqual([m["provider_index"] for m in route["members"]], [0, 1, 2])
        self.assertEqual([m["unit"] for m in route["members"]], ["lapi:0", "lvm:0", "cold:0"])
        self.assertEqual([m["archive_member"] for m in route["members"]], self.members)

    def test_cold_member_missing_or_reordered_despite_complete_capture(self):
        self.inventory["original_archive_members"].reverse()
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.verify()
        self.inventory["original_archive_members"].reverse()
        self.inventory["original_archive_members"].pop()
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.verify()

    def test_overlapping_or_failed_native_producers_are_rejected(self):
        self.ranlib["started_ns"] = self.ar["started_ns"]
        with self.assertRaisesRegex(ValueError, "precede"):
            self.verify()
        self.ranlib["started_ns"] = 5
        self.ld["started_ns"] = 4
        with self.assertRaisesRegex(ValueError, "precede"):
            self.verify()
        self.ld["started_ns"] = 7
        self.ar["exit_code"] = False
        with self.assertRaisesRegex(ValueError, "disconnected"):
            self.verify()

    def test_partial_or_crossed_member_occurrences_fail(self):
        last = self.proofs.pop()
        with self.assertRaisesRegex(ValueError, "member observations"):
            self.verify()
        self.proofs.append(last)
        self.proofs[1]["archive_member"] = self.members[0]
        with self.assertRaisesRegex(ValueError, "member ownership"):
            self.verify()

    def test_equal_content_cannot_swap_archive_ordinals_or_replace_index_proof(self):
        edge = self.proofs[0]["observed_input_edges"][0]
        ordinal = edge["provider_index"]
        edge["provider_index"] = False
        with self.assertRaisesRegex(ValueError, "object input edge"):
            self.verify()
        edge["provider_index"] = ordinal
        self.proofs[-1]["observed_input_edges"] = self.proofs[2]["observed_input_edges"]
        with self.assertRaisesRegex(ValueError, "object input edge"):
            self.verify()

    def test_wrong_ranlib_command_or_ar_input_order_fails(self):
        self.ranlib["effective_argv"] = ["other.a"]
        with self.assertRaisesRegex(ValueError, "archive action"):
            self.verify()
        self.ranlib["effective_argv"] = self.ranlib["argv"]
        self.ar["link_inputs"]["ordered"][2:4] = self.ar["link_inputs"]["ordered"][3:1:-1]
        with self.assertRaisesRegex(ValueError, "input order"):
            self.verify()

    def test_replaced_snapshot_rejected_even_for_matching_archive_root(self):
        snapshot, = self.ranlib["native_linkage"]["providers"]
        path = Path(snapshot["snapshot"]["path"])
        path.unlink()
        path.write_bytes(b"different archive")
        with self.assertRaisesRegex(ValueError, "differs from pin"):
            self.verify()

    def test_thin_long_names_and_bad_padding_cannot_hide_members(self):
        data = self.archive_path.read_bytes()
        for changed in (b"!<thin>\n" + data[8:], data.replace(b"lapi.o/", b"//     "), data[:-1], data[:-1] + b"!"):
            self.archive.update(write(self.archive_path, changed))
            with self.subTest(size=len(changed)), self.assertRaises(ValueError):
                self.verify()

    def archive_check_inputs(self):
        # LLVM can use the same binary for ar and ranlib. Pin the canonical
        # file and keep the distinct invocation paths that select the mode.
        self.capture["native_tools"] = {}
        self.capture["required_units"] = [dict(id=u[:-2], captured_unit_ids=[u])
                                          for u in self.capture["lowering_unit_ids"]]
        tools = {}
        for role, event in (("ar", self.ar), ("ranlib", self.ranlib)):
            name = "llvm-" + role
            invoked = self.generated / name
            invoked.symlink_to(self.tool["path"])
            tools[role] = check.artifact(invoked.resolve())
            event["driver_kind"] = name
            event["tool"] = self.capture["native_tools"][name] = dict(self.tool, invoked_path=str(invoked))
            trace, = [t for t in self.capture["native_linkage"]["actual_tool_traces"] if t["invocation_id"] == event["id"]]
            trace["tool"] = event["tool"]
        target = {"programs": [
            dict(name="library", kind="library", reference_output="liblua.a", required_units=["lapi", "lvm", "cold"]),
            dict(name="lua", kind="program", reference_output="lua", required_units=["lua", "lapi", "lvm", "cold"])]}
        return target, tools, check.artifact(check.OBJECT_ROUTING)

    def test_pinned_library_membership_is_separate_from_linker_extraction(self):
        target, tools, pin = self.archive_check_inputs()
        report = check.check_reference_archives(self.capture, self.inventory, target, self.build, tools, pin)
        self.assertEqual(report["archives"], self.verify())
        for key in ("extraction_verified", "dependency_closure_complete", "complete_olangc_artifact",
                    "native_execution_qualified"):
            self.assertIs(report[key], False)
        with self.assertRaisesRegex(check.Unverified, "archive"):
            check.reference_link_inputs(self.capture, target["programs"], self.inventory, self.build)
        target["programs"][0]["required_units"].remove("cold")
        with self.assertRaisesRegex(check.Unmet, "membership differs"):
            check.check_reference_archives(self.capture, self.inventory, target, self.build, tools, pin)

    def test_wrong_indexer_invocation_fails_even_when_binary_bytes_match(self):
        target, tools, pin = self.archive_check_inputs()
        self.ranlib["tool"]["invoked_path"] = self.ar["tool"]["invoked_path"]
        with self.assertRaisesRegex(check.Unmet, "archive tool"):
            check.check_reference_archives(self.capture, self.inventory, target, self.build, tools, pin)
