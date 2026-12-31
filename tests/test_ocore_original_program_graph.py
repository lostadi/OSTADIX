"""Original link-inventory controls. The synthetic objects are never executed."""
import copy
import importlib.util
import json
import struct
from pathlib import Path
import tempfile
import unittest


PATH = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance/check_runtime.py"
SPEC = importlib.util.spec_from_file_location("reference_link_acceptance", PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class OriginalBodyEvidence(unittest.TestCase):
    def evidence(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()

        def pin(name, payload=None):
            path = root / name
            path.write_text(name if payload is None else json.dumps(payload))
            return checker.artifact(path)

        snapshot = {key: pin(key) for key in ("original_llvm", "consumed_llvm", "compiler", "capture", "verification")}
        metadata = dict(pin("raw-metadata"), validated=True)
        shared = dict(original_inputs=[snapshot["original_llvm"]], import_snapshot=snapshot,
                      claimed_module=pin("claimed"), claimed_verification=pin("claimed-verification"),
                      metadata_diagnostics=metadata, metadata_diagnostic_receipt=pin("diagnostics", {
                          "diagnostics": metadata, "capability": {"command": {"stdout": pin("discovery-log")}}}))
        proof = dict(schema="ocore-original-unit-body-readmission-v1", same_typed_module=True, runtime_accepted=False,
                     fresh_module=pin("fresh"), claimed_typed_canonical=pin("canonical"),
                     compiler=snapshot["compiler"], parser=pin("parser"),
                     fresh_import_command={"stderr": pin("import-log")}, **shared)
        obj = pin("diagnostic.o")
        result = dict(status="GREEN", complete_olangc_artifact=False, module=proof["fresh_module"],
                      original_ir_readmission=pin("proof", proof), verification=pin("fresh-verification"),
                      source_inventory=pin("inventory"), preservation=pin("preservation"),
                      fresh_owned_diagnostic_object=obj, diagnostic_object_profile=dict(obj, elf_type=1), **shared)
        return {"status": "GREEN", "evidence": {"capture": snapshot["capture"]}}, result, root

    def test_late_provider_rejection_keeps_only_body_evidence(self):
        row = {"verified": True, "lowered": False, "failure": "unresolved jump provider",
               "source_action_contract": {"final_byte_identity_stable": True}}
        unit = {"id": "control", "status": "RED"}
        checker.check_lowering_result(row)
        selection, result, _ = self.evidence()
        with self.assertRaisesRegex(checker.Unmet, "unresolved jump provider") as rejected:
            checker.record_readmission(unit, row, result)
        unit.update(error_type=type(rejected.exception).__name__, diagnostic=str(rejected.exception))
        self.assertEqual(unit["lowering_failure"], row["failure"])
        self.assertEqual(unit["status"], "RED")
        proof = checker.checked_original_bodies(selection, [unit], ["control"])
        self.assertEqual(proof["lowering_failures"], ["control"])
        self.assertIs(proof["native_execution_qualified"], False)
        with self.assertRaises(checker.Unmet):
            checker.checked_complete_units(selection, [unit])

        for fields in ({"lowering_failure": ""}, {"error_type": "ValueError"}, {"status": "GREEN"},
                       {"diagnostic": "other"}, {"status": "UNKNOWN"}, {"complete_olangc_artifact": True}):
            with self.subTest(fields=fields), self.assertRaises(checker.Unmet):
                checker.checked_original_bodies(selection, [dict(unit, **fields)], ["control"])

    def test_aggregation_rechecks_earlier_files_and_nested_readmission_pins(self):
        selection, result, root = self.evidence()
        unit = {"id": "control", "status": "RED"}
        checker.record_readmission(unit, {"lowered": True}, result)
        check = lambda: checker.checked_original_bodies(selection, [unit], ["control"])
        self.assertEqual(check()["lowering_failures"], [])
        for path in sorted(root.iterdir()):
            data = path.read_bytes()
            with self.subTest(file=path.name, change="deleted"), self.assertRaises(checker.Unmet):
                path.unlink()
                check()
            with self.subTest(file=path.name, change="modified"), self.assertRaises(checker.Unmet):
                path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
                check()
            path.write_bytes(data)
        self.assertEqual(check()["count"], 1)

    def test_missing_or_crossed_receipt_rejected_despite_positive_body_flag(self):
        selection, result, _ = self.evidence()
        unit = dict(result, id="control", body_independently_checked=True)
        for key in ("original_ir_readmission", "module", "verification", "source_inventory", "preservation",
                    "claimed_module", "metadata_diagnostic_receipt", "fresh_owned_diagnostic_object", "import_snapshot"):
            missing = dict(unit)
            del missing[key]
            with self.subTest(key=key), self.assertRaises(checker.Unmet):
                checker.checked_original_bodies(selection, [missing], ["control"])
        for fields in ({"module": unit["claimed_module"]}, {"fresh_owned_diagnostic_object": unit["module"]},
                       {"verification": dict(unit["verification"], bytes=True)}):
            with self.subTest(fields=fields), self.assertRaises(checker.Unmet):
                checker.checked_original_bodies(selection, [dict(unit, **fields)], ["control"])

    def test_contradictory_and_unverified_units_cannot_supply_body_evidence(self):
        for fields in [{"verified": False}, {"verified": 1}, {"lowered": 0}, {"lowered": None},
                       {"lowered": False}, {"failure": "late error"}, {"failure": None},
                       {"lowered": False, "failure": {}, "source_action_contract": {}},
                       {"lowered": False, "failure": " ", "source_action_contract": {}}]:
            with self.subTest(fields=fields), self.assertRaises(checker.Unmet):
                checker.check_lowering_result({"verified": True, "lowered": True, **fields})
        for result in [{"status": "RED"}, {"status": "GREEN", "complete_olangc_artifact": True}]:
            unit = {"id": "cold", "status": "RED"}
            with self.assertRaises(checker.Unmet):
                checker.record_readmission(unit, {"lowered": True}, result)
            self.assertNotIn("body_independently_checked", unit)

    def test_missing_empty_duplicate_or_reordered_unit_is_not_complete(self):
        selection = {"status": "GREEN"}
        rows = [{"id": name, "status": "GREEN", "body_independently_checked": True}
                for name in ["active", "empty"]]
        for selected, units in [(selection, []), (selection, rows[:1]), (selection, rows[::-1]),
                                (selection, rows * 2), ({"status": "RED"}, rows),
                                (selection, [rows[0], dict(rows[1], body_independently_checked=1)])]:
            with self.assertRaises(checker.Unmet):
                checker.checked_original_bodies(selected, units, ["active", "empty"])

    def test_original_lua_runtime_profile_has_all_units_and_pins(self):
        path = PATH.with_name("lua.profile.json")
        profile = checker.validate_profile(json.loads(path.read_bytes()))
        impl = checker.resolve_profile_inputs(profile, path, None)["implementation"]
        recipe = json.loads(Path(checker.checked(impl["recipe"])["path"]).read_bytes())
        self.assertEqual(recipe["source"]["revision"], impl["revision"])
        self.assertEqual(impl["kind"], "runtime")
        self.assertTrue(profile["requirements"]["compiler_output_routing"])
        self.assertEqual({t["id"] for t in profile["targets"]},
                         {"x86_64-sysv", "aarch64-aapcs64", "riscv64-lp64d"})
        for target in profile["targets"]:
            archive, program = target["programs"]
            self.assertEqual(archive["kind"], "library")
            self.assertEqual(len(archive["required_units"]), 33)
            self.assertIn("original-lua-ltests", archive["required_units"])
            self.assertIn("original-lua-ldo", archive["required_units"])
            self.assertEqual(program["required_units"], archive["required_units"] + ["original-lua-lua"])


class ReferenceLinks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.build = self.root / "build"
        self.build.mkdir()
        self.programs = []
        self.capture = {
            "build": str(self.build), "invocations": [], "required_units": [],
            "lowering_unit_ids": [], "runtime_output_membership": {"complete": True, "roots": []},
            "native_linkage": {"provider_identity_complete": True, "actual_tool_traces": [],
                               "provider_ownership": [], "archive_member_ownership": []}}
        self.inventory = {"runtime_outputs": []}
        self.linkage = self.capture["native_linkage"]
        self.events = self.capture["invocations"]
        self.objects = {}
        for unit in ("main", "cold", "shared"):
            self.objects[unit] = self.write(unit + ".o")
            self.capture["required_units"].append({"id": unit, "captured_unit_ids": [unit]})
            self.capture["lowering_unit_ids"].append(unit)
            self.events.append({"id": "compile-" + unit, "units": [{"id": unit}]})
        self.external = self.write("host input.o")
        self.link("one", ["main", "shared"])
        self.link("two", ["cold", "shared"])

    def write(self, name):
        path = self.build / name
        path.write_bytes(name.encode())
        return checker.artifact(path)

    def link(self, name, units):
        root = self.write(name)
        self.capture["runtime_output_membership"]["roots"].append(root)
        self.inventory["runtime_outputs"].append(root)
        self.programs.append({"name": name, "reference_output": name, "required_units": units})
        invocation = f"{len(self.programs):032x}"
        providers = []
        for unit in [*units, None, None]:
            pin = self.objects[unit] if unit else self.external
            provider = {"spelling": pin["path"], "original": pin, "snapshot": pin}
            providers.append(provider)
            owners = [{"observed_input_match": True, "llvm_replay_unit_ids": [unit],
                       "native_source_owned": True, "llvm_replay_owned": True,
                       "output": pin, "invocation_id": "compile-" + unit}] if unit else []
            self.linkage["provider_ownership"].append({
                **provider, "invocation_id": invocation, "candidate_outputs": owners,
                "propagated_linker_invocation_ids": []})
        dep = self.root / "capture" / "units" / invocation / "link.d"
        dep.parent.mkdir(parents=True)
        dep.write_text(name + ": " + " ".join(unit + ".o" for unit in units)
                       + " " + chr(92) + "\n  host\\ input.o host\\ input.o\n\nhost\\ input.o:\n")
        self.events.append({"id": invocation, "kind": "linker", "cwd": str(self.build),
                            "effective_argv": ["--dependency-file=" + str(dep)],
                            "outputs": [root], "state": "finished", "exit_code": 0, "capture_errors": [],
                            "native_linkage": {"providers": providers, "dependency_trace": checker.artifact(dep)}})
        self.linkage["actual_tool_traces"].append({"kind": "linker", "complete": True,
            "invocation_id": invocation, "providers": providers})

    def observed(self):
        return checker.reference_link_inputs(self.capture, self.programs, self.inventory, self.build)

    def test_ordered_shared_inputs_and_repeated_external_providers_are_retained(self):
        proof = self.observed()
        self.assertFalse(proof["dependency_closure_complete"])
        self.assertFalse(proof["native_execution_qualified"])
        for row, expected in zip(proof["programs"], self.programs, strict=True):
            self.assertEqual([edge["unit"] for edge in row["inputs"]], expected["required_units"])
            self.assertEqual(row["external_provider_indices"], [2, 3])

    def test_wrong_executable_keeps_union_but_fails_actual_link(self):
        self.programs[0]["required_units"], self.programs[1]["required_units"] = (
            self.programs[1]["required_units"], self.programs[0]["required_units"])
        self.assertEqual(checker.check_program_graph(self.capture, self.programs)["required_units_accounted"], 3)
        with self.assertRaisesRegex(checker.Unmet, "membership differs for one"):
            self.observed()

    def test_reconstructed_providers_must_match_depfile_order_and_multiplicity(self):
        providers = self.events[-1]["native_linkage"]["providers"]
        original = providers[:]
        for changed in (original[:-1], original + [original[-1]],
                        [original[1], original[0], *original[2:]]):
            with self.subTest(changed=changed), self.assertRaisesRegex(checker.Unmet, "dependenc"):
                providers[:] = changed
                self.observed()

    def test_changed_trace_wrong_target_and_extra_rules_are_rejected(self):
        trace = self.events[-1]["native_linkage"]
        path = Path(trace["dependency_trace"]["path"])
        data = path.read_text()
        path.write_text(data + "\n")
        with self.assertRaisesRegex(checker.Unmet, "bytes differ"):
            self.observed()
        for text in (data.replace("two:", "one:"), data + "\nother: extra.o\n", data + "unrelated:\n"):
            path.write_text(text)
            trace["dependency_trace"] = checker.artifact(path)
            with self.subTest(text=text), self.assertRaisesRegex(checker.Unmet, "dependency"):
                self.observed()
        del trace["dependency_trace"]
        with self.assertRaisesRegex(checker.Unmet, "lacks a dependency trace"):
            self.observed()

    def test_unobserved_ambiguous_or_unverified_source_edges_are_rejected(self):
        proof = self.linkage["provider_ownership"][0]
        owner = proof["candidate_outputs"][0]
        for candidates in ([], [owner, owner], [dict(owner, observed_input_match=False)],
                           [dict(owner, llvm_replay_owned=False)], [dict(owner, llvm_replay_unit_ids=["cold"])]):
            proof["candidate_outputs"] = candidates
            with self.subTest(candidates=candidates), self.assertRaises(checker.Unmet):
                self.observed()

    def test_disconnected_or_failed_linker_is_rejected(self):
        child = self.events[-1]
        child["parent_invocation_id"] = "driver"
        self.events.append({"id": "driver", "native_tool_invocation_ids": []})
        with self.assertRaisesRegex(checker.Unmet, "disconnected"):
            self.observed()
        self.events[-1]["native_tool_invocation_ids"].append(child["id"])
        child["exit_code"] = 1
        with self.assertRaisesRegex(checker.Unmet, "linker failed"):
            self.observed()

    def test_outputs_must_be_unique_current_and_inside_build(self):
        self.programs[1]["reference_output"] = "one"
        with self.assertRaisesRegex(checker.Unmet, "duplicated"):
            self.observed()
        self.programs[1]["reference_output"] = "two"
        path = self.build / "two"
        path.write_bytes(b"replacement")
        with self.assertRaisesRegex(checker.Unmet, "bytes differ"):
            self.observed()
        path.rename(self.root / "outside")
        path.symlink_to(self.root / "outside")
        with self.assertRaisesRegex(checker.Unmet, "outside"):
            self.observed()

    def test_inventory_may_include_metadata_but_cannot_hide_native_roots(self):
        roots = self.capture["runtime_output_membership"]["roots"]
        roots.append(self.write("plan.json"))
        self.observed()
        extra = self.build / "undeclared"
        for magic in (b"\x7fELF", b"!<arch>\n", b"!<thin>\n"):
            extra.write_bytes(magic)
            roots.append(checker.artifact(extra))
            with self.subTest(magic=magic), self.assertRaisesRegex(checker.Unmet, "native reference root"):
                self.observed()
            roots.pop()

    def test_archive_candidates_and_nested_links_are_unverified(self):
        proof = self.linkage["provider_ownership"][0]
        proof["propagated_linker_invocation_ids"] = ["partial-link"]
        with self.assertRaisesRegex(checker.Unverified, "nested"):
            self.observed()
        proof["propagated_linker_invocation_ids"] = []
        self.linkage["archive_member_ownership"].append(
            {"archive": self.external, "candidate_outputs": [proof], "observed_input_edges": []})
        with self.assertRaisesRegex(checker.Unverified, "archive"):
            self.observed()

    def test_checked_in_profile_resolves_from_its_location_and_keeps_pins(self):
        path = PATH.with_name("chibicc.profile.json")
        profile = json.loads(path.read_bytes())
        old = copy.deepcopy(profile["implementation"])
        resolved = checker.resolve_profile_inputs(profile, path, None)["implementation"]
        self.assertEqual(Path(resolved["source_checkout"]), PATH.parents[3] / "target/chibicc-source")
        self.assertEqual(checker.checked(resolved["recipe"])["sha256"], old["recipe"]["sha256"])
        override = checker.resolve_profile_inputs(profile, path, self.root)["implementation"]
        self.assertEqual(Path(override["source_checkout"]), self.root)
        self.assertEqual(override["revision"], old["revision"])
        self.assertEqual(override["upstream_url"], old["upstream_url"])

    def test_exclusions_are_preserved_but_cannot_supply_native_modules(self):
        excluded = [{"unit_id": "probe", "role": "configure_probe"}]
        capture = {"capture_complete": True, "unit_roles_complete": True,
                   "units": [{"id": "probe", "ir": {"path": "probe.ll"}}, {"id": "body"}], "lowering_unit_ids": ["body"],
                   "non_lowering_units": excluded}
        coverage = {"non_lowering_units": copy.deepcopy(excluded),
                    "units": [{"id": "probe", "required_for_lowering": False, "verified": False, "lowered": False,
                               "input": {"path": "probe.ll"},
                               "scope": "explicit non-runtime unit; retained in capture provenance"},
                              {"id": "body", "required_for_lowering": True}]}
        checker.check_selected_units(capture, coverage)
        for change in ({"module": {}}, {"required_for_lowering": True}, {"lowered": True},
                       {"input": {"path": "body.ll"}}, {"import_argv": []}, {"source_action_contract": {}},
                       {"verification_receipt": "forged"}):
            altered = copy.deepcopy(coverage)
            altered["units"][0].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(checker.Unmet, "excluded"):
                checker.check_selected_units(capture, altered)
        coverage["non_lowering_units"].clear()
        with self.assertRaisesRegex(checker.Unmet, "non-lowering"):
            checker.check_selected_units(capture, coverage)


class OriginalOutputRoles(unittest.TestCase):
    """An inert ELF envelope, plus the ordinary admitted archive/link fixture."""

    loader = "/lib/ld-linux-riscv64-lp64d.so.1"

    @classmethod
    def setUpClass(cls):
        from tests import test_ocore_object_routing as fixtures
        cls.fixtures = fixtures
        fixtures.ArchiveRoutingTests.setUpClass()
        cls.route = checker.routing_checker(checker.artifact(checker.OBJECT_ROUTING))

    @classmethod
    def pie(cls):
        data = bytearray(512)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHIQQQIHHH", data, 16, 3, 243, 1, 496, 64, 0, 5, 64, 56, 3)
        interp = cls.loader.encode() + b"\0"
        strings = b"\0libm.so.6\0libc.so.6\0"
        dynamic = [(1, 1), (1, 11), (5, 448), (10, len(strings)), (0x6ffffffb, 0x08000000), (0, 0)]
        # PT_INTERP, PT_LOAD, PT_DYNAMIC. Zero-based virtual addresses match file offsets.
        struct.pack_into("<II6Q", data, 64, 3, 4, 256, 256, 0, len(interp), len(interp), 1)
        struct.pack_into("<II6Q", data, 120, 1, 5, 0, 0, 0, 512, 528, 4096)
        struct.pack_into("<II6Q", data, 176, 2, 4, 320, 320, 0, 96, 96, 8)
        data[256:256 + len(interp)] = interp
        for i, entry in enumerate(dynamic):
            struct.pack_into("<qQ", data, 320 + 16 * i, *entry)
        data[448:448 + len(strings)] = strings
        return data

    def parse(self, data):
        return self.route.reference_pie(data, self.fixtures.diagnostic_target(),
                                        ["-m", "elf64lriscv", "-dynamic-linker", self.loader])

    def test_pie_needs_exact_target_abi_interpreter_and_type(self):
        for offset, value in [(4, 1), (5, 2), (7, 9), (8, 127), (16, 1), (18, 62),
                              (20, 0), (48, 1), (256, 65)]:
            data = self.pie()
            data[offset] = value
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.parse(data)

    def test_entry_and_dynamic_metadata_must_be_in_file_backed_loads(self):
        data = self.pie()
        struct.pack_into("<Q", data, 24, 497)
        with self.assertRaisesRegex(ValueError, "unaligned"):
            self.parse(data)
        data = self.pie()
        # Shifting both the entry and the segment by the same amount
        # preserves their relative offsets but breaks page congruence.
        for offset in (24, 80, 136, 192, 360):
            value, = struct.unpack_from("<Q", data, offset)
            struct.pack_into("<Q", data, offset, value + 2)
        struct.pack_into("<Q", data, 168, 1)
        with self.assertRaisesRegex(ValueError, "load segments"):
            self.parse(data)
        for offset, value in [(24, 0), (24, 513), (32, 512), (64, 2), (124, 4), (152, 513),
                              (160, 400), (184, 321), (208, 95), (360, 510)]:
            data = self.pie()
            struct.pack_into("<I", data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.parse(data)

    def test_shared_object_truncated_or_unterminated_dynamic_table_is_rejected(self):
        for offset, value in [(320, 14), (328, 500), (336, 5), (376, 20), (392, 0), (400, 1)]:
            data = self.pie()
            struct.pack_into("<Q", data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.parse(data)
        for size in (20, 64, 231, 511):
            with self.subTest(size=size), self.assertRaises(ValueError):
                self.parse(self.pie()[:size])

    def prepare(self):
        f = self.fixtures.ArchiveRoutingTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.instrument_link()
        output = f.ld["outputs"][0]
        output.update(self.fixtures.write(Path(output["path"]), bytes(self.pie())))
        for pin in f.capture["runtime_output_membership"]["roots"]:
            if pin["path"] == output["path"]:
                pin.update(output)
        f.capture = json.loads(json.dumps(f.capture).replace("/fixture-loader", self.loader))
        self.fixture = f
        self.links = f.link_evidence()
        self.archives = checker.check_reference_archives(
            f.capture, f.inventory, f.target, f.build, f.tools, f.pin)["archives"]

    def verify(self):
        f = self.fixture
        return self.route.reference_output_roles(
            f.capture, f.target, f.inventory["runtime_outputs"], self.links, self.archives, f.tools,
            checker.declared_program_units(f.capture, f.target["programs"]),
            read_pin=checker.pinned_isa_buffer, check_object=checker.check_diagnostic_object)

    def test_library_includes_cold_units_and_program_records_only_selected_units_as_linked(self):
        self.prepare()
        proof = self.verify()
        library, program = proof["programs"]
        self.assertEqual(library["member_units"], ["lapi:0", "lvm:0", "cold:0"])
        self.assertEqual(program["linked_units"], ["lua:0", "lapi:0", "lvm:0"])
        self.assertEqual(program["unselected_units"], ["cold:0"])
        self.assertEqual(program["interpreter"], self.loader)
        self.assertEqual(program["needed"], ["libm.so.6", "libc.so.6"])
        for gate in ("dependency_closure_complete", "complete_olangc_artifact", "native_execution_qualified"):
            self.assertIs(proof[gate], False)

    def test_role_or_reference_output_swap_cannot_preserve_acceptance(self):
        self.prepare()
        library, program = self.fixture.target["programs"]
        program["kind"] = "library"
        with self.assertRaisesRegex(ValueError, "library"):
            self.verify()
        program["kind"] = "program"
        library["reference_output"], program["reference_output"] = program["reference_output"], library["reference_output"]
        with self.assertRaisesRegex(ValueError, "library"):
            self.verify()

    def test_dropped_source_archive_cannot_hide_behind_complete_library_coverage(self):
        self.prepare()
        self.links["programs"][1].pop("source_archives")
        self.fixture.target["programs"][1]["required_units"] = ["lua"]
        with self.assertRaisesRegex(ValueError, "library occurrences"):
            self.verify()

    def test_selection_must_partition_the_complete_verified_library(self):
        self.prepare()
        source, = self.links["programs"][1]["source_archives"]
        for changes in ({"selected_units": ["lapi:0", "cold:0"], "unselected_units": ["lvm:0"]},
                        {"unselected_units": []}, {"unselected_units": ["cold:0", "lvm:0"]},
                        {"reasons": source["reasons"] * 2}):
            before = source.copy()
            source.update(changes)
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "extraction"):
                self.verify()
            source.update(before)
        self.links["programs"][0]["archive_members"].pop()
        with self.assertRaisesRegex(ValueError, "library"):
            self.verify()

    def test_missing_linker_identity_and_substituted_executable_fail(self):
        self.prepare()
        driver, = [e for e in self.fixture.capture["invocations"] if e["id"] == "driver"]
        selected = driver["selected_linker"]
        driver["selected_linker"] = {}
        with self.assertRaisesRegex(ValueError, "selected linker"):
            self.verify()
        driver["selected_linker"] = selected
        (self.fixture.build / "lua").write_bytes(bytes(self.pie()) + b"changed")
        with self.assertRaisesRegex(ValueError, "pin"):
            self.verify()
