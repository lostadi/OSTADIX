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


class ExternalArchiveSelections(unittest.TestCase):
    """Linker reasons bind to observed archive occurrences, without executing a link."""

    @classmethod
    def setUpClass(cls):
        cls.route = checker.routing_checker(checker.artifact(checker.OBJECT_ROUTING))

    def setUp(self):
        def member(name, ordinal, digit):
            return dict(member=name, member_ordinal=ordinal, data_offset=146 + 188 * ordinal,
                        bytes=128, sha256=digit * 64)

        self.gcc = "/sdk/libgcc.a"
        self.libc = "/sdk/libc_nonshared.a"
        self.archives = {
            self.gcc: dict(provider_indices=[12], members=[member("cold.o", 0, "a"),
                                                          member("trunctfsf2.o", 1, "b"),
                                                          member("sfp-exceptions.o", 2, "c")]),
            self.libc: dict(provider_indices=[17], members=[member("atexit.oS", 0, "d")]),
        }
        self.direct = {"main.o", "codegen.o"}
        self.source = [
            dict(reference="libsrc.a(entry.o)", extracted="libsrc.a(worker.o)", symbol="worker"),
            dict(reference="main.o", extracted="libsrc.a(entry.o)", symbol="entry"),
        ]
        parent = self.gcc + "(trunctfsf2.o)"
        self.child = dict(reference=parent, extracted=self.gcc + "(sfp-exceptions.o)",
                          symbol="__sfp_handle_exceptions")
        self.parent = dict(reference="codegen.o", extracted=parent, symbol="__trunctfsf2")
        self.via_source = dict(reference="libsrc.a(worker.o)", extracted=self.libc + "(atexit.oS)", symbol="atexit")
        # LLD can report a nested extraction before the archive member that requested it.
        self.rows = [self.child, self.source[0], self.via_source, self.source[1], self.parent]

    @staticmethod
    def lld(rows):
        return ("reference\textracted\tsymbol\n" + "".join(
            "{reference}\t{extracted}\t{symbol}\n".format(**row) for row in rows)).encode()

    def select(self, rows, *, source=None, archives=None):
        return self.route.external_selections(self.lld(rows), "lld", self.direct,
                                              self.source if source is None else source,
                                              self.archives if archives is None else archives)

    def test_nested_and_source_rooted_selections_keep_absolute_trace_indices_and_full_members(self):
        gcc = self.archives[self.gcc]["members"]
        libc = self.archives[self.libc]["members"]
        self.assertEqual(self.select(self.rows), [
            dict(self.child, trace_index=0, provider_index=12, archive=self.gcc, member=gcc[2]),
            dict(self.via_source, trace_index=2, provider_index=17, archive=self.libc, member=libc[0]),
            dict(self.parent, trace_index=4, provider_index=12, archive=self.gcc, member=gcc[1])])
        # An unrelated unselected archive can occur more than once.
        self.archives[self.libc]["provider_indices"] = [17, 23]
        self.assertEqual(self.select([self.parent], source=[]),
                         [dict(self.parent, trace_index=0, provider_index=12, archive=self.gcc, member=gcc[1])])

    def test_source_only_trace_is_distinct_from_no_evidence(self):
        self.assertEqual(self.select(self.source, archives={}), [])
        for source in ([], self.source):
            with self.subTest(source=source), self.assertRaises(ValueError):
                self.select([], source=source)
        self.direct.clear()
        with self.assertRaises(ValueError):
            self.select(self.source)

    def test_source_reasons_must_match_the_complete_ordered_subsequence(self):
        changed = [dict(self.source[0], symbol="other"), self.source[1]]
        for source in (self.source[::-1], self.source[1:], self.source * 2, changed):
            with self.subTest(source=source), self.assertRaises(ValueError):
                self.select(self.rows, source=source)
        with self.assertRaises(ValueError):
            self.select([*self.rows, self.source[0]])

    def test_external_reasons_cannot_use_cold_members_or_disconnected_cycles(self):
        for origin in ("missing.o", "libsrc.a(cold.o)", self.gcc + "(cold.o)",
                       self.parent["extracted"], self.child["extracted"]):
            with self.subTest(origin=origin), self.assertRaises(ValueError):
                self.select([*self.rows[:-1], dict(self.parent, reference=origin)])

    def test_extracted_member_requires_one_archive_occurrence_and_one_member_identity(self):
        for indices in ([], [False], [-1], [12, 12], [12, 19]):
            archives = copy.deepcopy(self.archives)
            archives[self.gcc]["provider_indices"] = indices
            with self.subTest(indices=indices), self.assertRaises(ValueError):
                self.select(self.rows, archives=archives)
        members = self.archives[self.gcc]["members"]
        for changed in (members[:2], [*members, dict(members[2], member_ordinal=3, data_offset=710)]):
            archives = copy.deepcopy(self.archives)
            archives[self.gcc]["members"] = changed
            with self.subTest(count=len(changed)), self.assertRaises(ValueError):
                self.select(self.rows, archives=archives)
        with self.assertRaises(ValueError):
            self.select(self.rows, archives={self.gcc: self.archives[self.gcc]})

    def test_repeated_external_extraction_fails_even_with_a_different_requester(self):
        for repeated in (self.parent, dict(self.parent, reference="main.o", symbol="alternate")):
            with self.subTest(repeated=repeated), self.assertRaises(ValueError):
                self.select([*self.rows, repeated])

    def test_external_reasons_reject_relative_archive_paths_and_unsafe_symbols(self):
        for path in ("libgcc.a", "sdk/libgcc.a", "../sdk/libgcc.a"):
            archives = {path: self.archives[self.gcc]}
            row = dict(self.parent, extracted=path + "(trunctfsf2.o)")
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.select([row], source=[], archives=archives)
        for symbol in ("", "1bad", "bad name", "a/b", "bad(symbol)", "one\ttwo", "nonascii\u00a0"):
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                self.select([dict(self.parent, symbol=symbol)], source=[])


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

    @classmethod
    def dso(cls, soname=b"libsample.so.1", needed=(b"libz.so.1", b"liba.so.1"), interpreter=None):
        data = cls.pie()
        struct.pack_into("<Q", data, 24, 0 if interpreter is None else 496)
        data[64:120] = bytes(56)  # PT_NULL unless this library also carries a PT_INTERP.
        data[256:] = bytes(256)
        if interpreter is not None:
            path = interpreter.encode() + b"\0"
            struct.pack_into("<II6Q", data, 64, 3, 4, 256, 256, 0, len(path), len(path), 1)
            data[256:256 + len(path)] = path

        strings = bytearray(b"\0" + soname + b"\0")
        # Deliberately oppose both lexical and string-table order to DT_NEEDED order.
        entries = []
        for name in reversed(needed):
            entries.insert(0, (1, len(strings)))
            strings.extend(name + b"\0")
        dynamic = [(14, 1), *entries, (5, 448), (10, len(strings)), (0, 0)]
        size = len(dynamic) * 16
        struct.pack_into("<II6Q", data, 176, 2, 4, 320, 320, 0, size, size, 8)
        for i, tag in enumerate(dynamic):
            struct.pack_into("<qQ", data, 320 + 16 * i, *tag)
        data[448:448 + len(strings)] = strings
        return data

    def read_dso(self, data):
        return self.route.reference_dso(bytes(data), self.fixtures.diagnostic_target())

    def test_dso_orders_dependencies_and_allows_a_loader_without_dependencies(self):
        data = self.dso()
        # Non-identity mapping. DT_STRTAB is a virtual address, not a file offset.
        for offset in (136, 192, 376):
            address, = struct.unpack_from("<Q", data, offset)
            struct.pack_into("<Q", data, offset, address + 4096)
        self.assertEqual(self.read_dso(data),
                         dict(elf_machine=243, elf_flags=5, interpreter=None,
                              soname="libsample.so.1", needed=["libz.so.1", "liba.so.1"]))
        data = self.dso(needed=(b"liba.so.1", b"liba.so.1"))
        self.assertEqual(self.read_dso(data)["needed"], ["liba.so.1", "liba.so.1"])
        loader = Path(self.loader).name
        data = self.dso(loader.encode(), ())
        struct.pack_into("<Q", data, 24, 496)
        self.assertEqual(self.read_dso(data),
                         dict(elf_machine=243, elf_flags=5, interpreter=None, soname=loader, needed=[]))

    def test_dso_can_carry_a_target_specific_interpreter_without_being_a_pie(self):
        for architecture, abi, machine, flags, loader in [
                ("x86_64", None, 62, 0, "/lib64/ld-linux-x86-64.so.2"),
                ("aarch64", None, 183, 0, "/lib/ld-linux-aarch64.so.1"),
                ("riscv64", "lp64d", 243, 4, self.loader)]:
            with self.subTest(architecture=architecture):
                target = self.fixtures.diagnostic_target(architecture, abi)
                dependency = Path(loader).name
                data = self.dso(b"libc.so.6", (dependency.encode(),), loader)
                data[7] = 3  # ELFOSABI_LINUX
                struct.pack_into("<H", data, 18, machine)
                struct.pack_into("<I", data, 48, flags)
                self.assertEqual(self.route.reference_dso(bytes(data), target),
                                 dict(elf_machine=machine, elf_flags=flags, interpreter=loader,
                                      soname="libc.so.6", needed=[dependency]))
                data[256] = ord("X")
                with self.assertRaises(ValueError):
                    self.route.reference_dso(bytes(data), target)

    def test_dso_needs_a_matching_elf64_linux_target(self):
        for offset, value in [(4, 1), (5, 2), (7, 9), (8, 1), (16, 2), (18, 62), (20, 0),
                              (32, 0), (48, 3), (48, 13), (52, 0), (54, 48), (56, 0)]:
            data = self.dso()
            data[offset] = value
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                self.read_dso(data)
        for key, value in [("abi", "lp64"), ("pointer_bits", 32), ("little_endian", False),
                           ("triple", "x86_64-unknown-linux-gnu")]:
            target = self.fixtures.diagnostic_target()
            target["native_target"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.route.reference_dso(bytes(self.dso()), target)
        for length in (20, 64, 231, 511):
            with self.subTest(length=length), self.assertRaises(ValueError):
                self.read_dso(self.dso()[:length])

    def test_dso_requires_consistent_file_backed_segments_and_entry(self):
        for offset, value in [(24, 497), (24, 512), (80, 257), (96, len(self.loader)), (124, 1),
                              (124, 4), (152, 513), (160, 500), (168, 3), (184, 321), (192, 319),
                              (208, 95), (216, 80), (376, 510)]:
            data = self.dso(interpreter=self.loader)
            struct.pack_into("<I", data, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                self.read_dso(data)
        for segment in (120, 176):
            data = self.dso()
            data[64:120] = data[segment:segment + 56]
            with self.subTest(duplicate=segment), self.assertRaises(ValueError):
                self.read_dso(data)

    def test_dso_rejects_pie_and_missing_duplicate_or_truncated_dynamic_tags(self):
        with self.assertRaises(ValueError):
            self.read_dso(self.pie())
        data = self.dso(interpreter=self.loader)
        # Keep the SONAME and one dependency. DF_1_NOW is valid but DF_1_PIE is not.
        struct.pack_into("<qQ", data, 336, 0x6ffffffb, 1)
        self.assertEqual(self.read_dso(data)["needed"], ["liba.so.1"])
        struct.pack_into("<Q", data, 344, 0x08000001)
        with self.assertRaises(ValueError):
            self.read_dso(data)
        with self.assertRaises(ValueError):
            self.parse(data)
        # SONAME, two NEEDED, STRTAB, STRSZ and NULL start at 320, 336, 352, 368, 384 and 400.
        for offset, value in [(320, 1), (328, 0), (328, 64), (336, 14), (336, 5), (336, 10),
                              (344, 0), (360, 64), (368, 12), (384, 12), (392, 0), (400, 1)]:
            data = self.dso()
            struct.pack_into("<Q", data, offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                self.read_dso(data)
        data = self.dso()
        data[336:352] = bytes(16)  # A DT_NULL cannot hide following tags.
        with self.assertRaises(ValueError):
            self.read_dso(data)
        string_size, = struct.unpack_from("<Q", data, 392)
        for offset in (448, 448 + string_size - 1):
            data = self.dso()
            data[offset] = 65
            with self.subTest(string_boundary=offset), self.assertRaises(ValueError):
                self.read_dso(data)

    def test_dso_rejects_unsafe_soname_and_dependency_names(self):
        for name in (b"", b".", b"..", b"../a.so", b"/lib/a.so", b"$LIB", b"a\\b", b"a b", b"a\nb", b"a\xffb"):
            for field, value in (("soname", name), ("needed", (b"liba.so.1", name))):
                with self.subTest(field=field, name=name), self.assertRaises(ValueError):
                    self.read_dso(self.dso(**{field: value}))

    def provider(self, name, data):
        f = self.fixture
        path = f.build / name
        path.write_bytes(data)
        return f.worker["preserve_native_input"](path, f.generated / "capture")

    def dynamic_fixture(self):
        self.prepare()
        f = self.fixture
        self.traces = f.capture["native_linkage"]["actual_tool_traces"]
        self.trace, = [t for t in self.traces if t["kind"] == "linker"]
        event, = [e for e in f.capture["invocations"] if e["id"] == self.trace["invocation_id"]]
        providers = self.trace["providers"]  # lua.o, liblua.a, then the shared inputs below.
        self.loader_name = Path(self.loader).name
        for name, dependencies in [
                ("libvia.so.1", ("libm.so.6", "libtail.so.1")),   # 2, cycle back to libm
                ("libunused.so.1", ("libabsent.so.1",)),          # 3, not a root
                ("libc.so.6", (self.loader_name,)),               # 4
                ("libm.so.6", ("libvia.so.1", "libvia.so.1")),    # 5
                (self.loader_name, ()),                          # 6
                ("libtail.so.1", ("libc.so.6",))]:               # 7
            interp = self.loader if name == "libc.so.6" else None
            data = self.dso(name.encode(), [n.encode() for n in dependencies], interp)
            providers.append(self.provider("captured-" + name, data))
        providers.append(copy.deepcopy(providers[2]))  # 8, same input observed twice
        event["native_linkage"]["providers"] = providers
        self.links["programs"][1]["external_provider_indices"] = list(range(2, len(providers)))
        self.roles = self.verify()
        return providers

    def dynamic_inputs(self):
        f = self.fixture
        return self.route.reference_dynamic_inputs(f.capture, f.target, self.roles, read_pin=checker.pinned_isa_buffer)

    def test_dynamic_inputs_walk_ordered_edges_once_per_soname_and_keep_unused_inputs(self):
        providers = self.dynamic_fixture()
        proof = self.dynamic_inputs()
        self.assertIs(proof["dependency_closure_complete"], False)
        self.assertIs(proof["native_execution_qualified"], False)
        program, = proof["programs"]
        self.assertEqual(program["name"], "lua")
        self.assertEqual(program["output"], self.roles["programs"][1]["output"])
        self.assertEqual(program["linker"], self.trace["invocation_id"])
        self.assertEqual(program["interpreter"], self.loader)
        self.assertEqual(program["needed"], ["libm.so.6", "libc.so.6"])
        self.assertEqual([(p["soname"], p["needed"], p["provider_indices"]) for p in program["reached"]], [
            (self.loader_name, [], [6]),
            ("libm.so.6", ["libvia.so.1", "libvia.so.1"], [5]),
            ("libc.so.6", [self.loader_name], [4]),
            ("libvia.so.1", ["libm.so.6", "libtail.so.1"], [2, 8]),
            ("libtail.so.1", ["libc.so.6"], [7])])
        unused, = program["other_shared_inputs"]
        self.assertEqual((unused["soname"], unused["needed"], unused["provider_indices"]),
                         ("libunused.so.1", ["libabsent.so.1"], [3]))
        for item in [*program["reached"], unused]:
            for i in item["provider_indices"]:
                self.assertEqual(item["original"], providers[i]["original"])
                self.assertEqual(item["snapshot"], providers[i]["snapshot"])

    def test_dynamic_inputs_do_not_borrow_missing_names_from_another_link(self):
        providers = self.dynamic_fixture()
        for index in (6, 4, 7):  # Missing loader, direct dependency, transitive dependency.
            self.traces.append(dict(copy.deepcopy(self.trace), invocation_id="b" * 32))
            missing = providers.pop(index)
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "missing captured SONAME"):
                self.dynamic_inputs()
            providers.insert(index, missing)
            self.traces.pop()

    def test_dynamic_inputs_reject_same_soname_with_different_origin_or_content(self):
        providers = self.dynamic_fixture()
        via = Path(providers[2]["original"]["path"])
        for name, data in [("same-bytes", via.read_bytes()), ("different-dependencies", self.dso(b"libvia.so.1", ()))]:
            providers.append(self.provider(name, data))
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "ambiguous captured SONAME"):
                self.dynamic_inputs()
            providers.pop()

    def test_dynamic_inputs_require_snapshot_identity_even_for_transient_or_unused_inputs(self):
        providers = self.dynamic_fixture()
        proof = self.dynamic_inputs()
        for provider in providers[2:8]:
            Path(provider["original"]["path"]).unlink()
        self.assertEqual(self.dynamic_inputs(), proof)
        for index in (3, 8):
            snapshot = providers[index]["snapshot"]
            providers[index]["snapshot"] = providers[4]["snapshot"]
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "snapshot differs"):
                self.dynamic_inputs()
            providers[index]["snapshot"] = snapshot
        path = Path(providers[3]["snapshot"]["path"])
        path.unlink()
        path.write_bytes(self.fixtures.diagnostic_elf())
        with self.assertRaisesRegex(ValueError, "file differs from pin"):
            self.dynamic_inputs()

    def test_dynamic_inputs_reject_replaced_original_and_crossed_program_evidence(self):
        providers = self.dynamic_fixture()
        role = self.roles["programs"][1]
        args = self.trace["ordered_argv"]
        event, = [e for e in self.fixture.capture["invocations"] if e["id"] == role["linker"]]
        replacement = self.fixtures.write(self.fixture.build / "other", bytes(self.pie()) + b"\x00")
        for row, key, value, reason in [
                (role, "name", "other", "crossed original program role"),
                (role, "output", replacement, "crossed original program role"),
                (event, "exit_code", 7, "failed or disconnected"),
                (event, "outputs", [replacement], "failed or disconnected"),
                (event["native_linkage"], "complete", False, "provider occurrences differ"),
                (role, "linker", "b" * 32, "missing original linker trace"),
                (self.trace, "ordered_argv", args + ["-m", "elf64lriscv"], "emulation or interpreter"),
                (self.trace, "ordered_argv", args[:args.index("-dynamic-linker") + 1], "emulation or interpreter"),
                (role, "needed", role["needed"][::-1], "metadata changed"),
                (role, "interpreter", "/wrong/ld.so", "metadata changed"),
                (self.trace, "complete", 1, "incomplete original linker trace"),
                (self.trace, "providers", providers[:-1], "provider occurrences differ"),
                (providers[8]["original"], "path", "relative.so", "noncanonical provider path")]:
            old = row[key]
            row[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, reason):
                self.dynamic_inputs()
            row[key] = old
        path = Path(role["output"]["path"])
        previous = path.read_bytes()
        original = role["output"]
        role["output"] = self.fixtures.write(path, previous + b"\x00")
        with self.assertRaisesRegex(ValueError, "failed or disconnected"):
            self.dynamic_inputs()
        role["output"] = original
        path.write_bytes(previous)
        self.traces.append(dict(self.trace, invocation_id="b" * 32))
        with self.assertRaisesRegex(ValueError, "unmatched original linker trace"):
            self.dynamic_inputs()
        self.traces[-1] = self.trace
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.dynamic_inputs()
        self.traces.pop()
        Path(providers[7]["original"]["path"]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "file differs from pin"):
            self.dynamic_inputs()

    def test_dynamic_inputs_validate_unused_elf_files_before_classification(self):
        providers = self.dynamic_fixture()
        crossed = self.dso()
        crossed[18] = 62
        for label, data in [("truncated", b"\x7fELF"), ("pie", self.pie()), ("wrong-target", crossed)]:
            providers.append(self.provider(label, data))
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.dynamic_inputs()
            providers.pop()

    def archive_fixture(self, *, repeated=False, programs=("lua",)):
        # Rebuild the inert link with a direct object and two external archives.
        # The first has a selected dependency chain and a cold member. The second
        # has no selected members. Let the capture worker build the ownership rows.
        self.prepare()
        f = self.fixture
        events = f.capture["invocations"]
        ld, = [e for e in events if e["kind"] == "linker"]
        driver, = [e for e in events if e["id"] == "driver"]
        sdk = f.generated / "sdk"
        sdk.mkdir()
        support = sdk / "libsupport.a"
        cold = sdk / "libcold.a"
        self.alias = sdk / "libalias.a"
        self.alias.symlink_to(support)
        base = self.fixtures.diagnostic_elf()
        support.write_bytes(b"!<arch>\n" + b"".join(
            f.record(name + ".o/", base + name.encode()) for name in ("entry", "nested", "unused")))
        cold.write_bytes(b"!<arch>\n" + f.record("cold.o/", base + b"cold"))
        self.entry = str(self.alias) + "(entry.o)"
        self.nested = str(self.alias) + "(nested.o)"
        reasons = [dict(reference=self.entry, extracted=self.nested, symbol="nested"),
                   dict(reference="lua.o", extracted=self.entry, symbol="entry")]
        self.symbols = {"lua.o": (["main"], ["entry"]), self.entry: (["entry"], ["nested"]),
                        self.nested: (["nested"], [])}
        paths = [self.alias, cold]
        if repeated:
            paths.append(support)
        deps = " ".join(str(p).replace(" ", "\\ ") for p in paths)
        args = ld["argv"][:-1] + ["-L" + str(sdk)] + ["-l" + p.stem[3:] for p in paths]
        f.target["programs"] = []
        f.capture["required_units"] = [u for u in f.capture["required_units"] if u["id"] == "lua"]
        f.capture["lowering_unit_ids"] = ["lua:0"]
        events[:] = [e for e in events if e["id"] == "lua"]
        outputs = []
        for i, name in enumerate(programs):
            event, parent = copy.deepcopy(ld), copy.deepcopy(driver)
            linker = f"{i + 1:032x}"
            output = self.fixtures.write(f.build / name, bytes(self.pie()) + name.encode())
            outputs.append(output)
            parent.update(id="driver-" + name, native_tool_invocation_ids=[linker], outputs=[output])
            argv = args.copy()
            argv[argv.index("-o") + 1] = name
            folder = f.generated / "capture" / "units" / linker
            native = event["native_linkage"]
            native.update(ordered_argv=argv, providers=[native["providers"][0]] + [
                f.worker["preserve_native_input"](p, f.generated / "capture") for p in paths],
                dependency_trace=self.fixtures.write(folder / "link.d", f"{name}: lua.o {deps}\n".encode()),
                archive_trace=self.fixtures.write(folder / "why-extract.tsv", ExternalArchiveSelections.lld(reasons)))
            flags = ["--dependency-file=" + str(folder / "link.d"), "--why-extract=" + str(folder / "why-extract.tsv")]
            event.update(id=linker, outputs=[output], parent_invocation_id=parent["id"],
                         argv=argv, expanded_argv=argv, effective_argv=argv + flags,
                         link_inputs=f.worker["observed_link_inputs"](argv, f.build))
            f.target["programs"].append(dict(name=name, kind="program", reference_output=name, required_units=["lua"]))
            events.extend([event, parent])
        f.inventory["runtime_outputs"] = outputs
        membership = f.capture["runtime_output_membership"]
        membership.update(roots=outputs, contributing_invocation_ids=[e["id"] for e in events])
        linkage = f.capture["native_linkage"] = f.worker["linkage_evidence"](events, membership)
        self.ownership = linkage["archive_member_ownership"]
        self.providers = linkage["actual_tool_traces"][0]["providers"]
        self.links = checker.reference_link_inputs(f.capture, f.target["programs"], f.inventory, f.build)
        self.link = self.links["programs"][0]
        self.archives = []
        self.roles = self.verify()
        self.role = self.roles["programs"][0]

    def archive_inputs(self, *, corrupt=None):
        f = self.fixture

        def inspect(linker, label, payload):
            self.assertIn(linker, {r["linker"] for r in self.roles["programs"] if r["kind"] == "program"})
            defined, undefined = self.symbols[label]
            if label == corrupt:
                payload += b"changed"
            pin = self.fixtures.write(f.generated / "inspected" / linker / Path(label).name, payload)
            return dict(object=pin, defined=defined, undefined=undefined)

        return self.route.reference_archive_inputs(f.capture, f.target, self.links, self.roles, f.tools,
                                                   read_pin=checker.pinned_isa_buffer, inspect=inspect)

    def test_archive_inputs_bind_alias_to_original_and_inspect_selected_members_only(self):
        self.archive_fixture()
        proof = self.archive_inputs()
        for key in ("source_provider_ownership_complete", "dependency_closure_complete", "native_execution_qualified"):
            self.assertIs(proof[key], False)
        program, = proof["programs"]
        self.assertEqual([(a["provider_indices"], a["member_count"]) for a in program["archives"]],
                         [([1], 3), ([2], 1)])
        self.assertEqual(program["archives"][0]["original"]["path"], str(self.alias.resolve()))
        self.assertEqual(program["archives"][0]["snapshot"], self.providers[1]["snapshot"])
        self.assertEqual(set(program["inspected"]), set(self.symbols))
        self.assertEqual([s["extracted"] for s in program["selections"]], [self.nested, self.entry])
        self.assertEqual([s["member"]["member_ordinal"] for s in program["selections"]], [1, 0])
        for row in program["selections"]:
            digest = row["member"]["sha256"]
            self.assertEqual(program["inspected"][row["extracted"]]["object"]["sha256"], digest)
            self.assertEqual(self.ownership[row["member"]["member_ordinal"]]["archive_member"]["sha256"], digest)

    def test_archive_inputs_reject_alias_redirect_and_crossed_snapshot(self):
        self.archive_fixture()
        alias = self.alias
        # Equal bytes at a different canonical path are a different original.
        other = alias.with_name("libother.a")
        other.write_bytes(alias.read_bytes())
        alias.unlink()
        alias.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "archive spelling"):
            self.archive_inputs()
        alias.unlink()
        alias.symlink_to(self.providers[1]["original"]["path"])
        self.providers[1]["snapshot"] = self.providers[2]["snapshot"]
        with self.assertRaisesRegex(ValueError, "snapshot differs"):
            self.archive_inputs()

    def test_archive_inputs_reject_selected_provider_repeated_under_its_real_name(self):
        self.archive_fixture(repeated=True)
        self.assertEqual(self.link["external_provider_indices"], [1, 2, 3])
        self.assertNotEqual(self.providers[1]["spelling"], self.providers[3]["spelling"])
        self.assertEqual(self.providers[1]["original"], self.providers[3]["original"])
        self.assertEqual(self.ownership[:3], self.ownership[4:])
        with self.assertRaises(ValueError):
            self.archive_inputs()

    def test_archive_inputs_require_every_external_occurrence_and_exact_typed_positions(self):
        self.archive_fixture()
        for indices in ([1], [2], [1, 1, 2], [2, 1], [True, 2], [1, 2, 3]):
            self.link["external_provider_indices"] = indices
            with self.subTest(indices=indices), self.assertRaises(ValueError):
                self.archive_inputs()
        self.link["external_provider_indices"] = [1, 2]
        edge, = self.link["inputs"]
        for position in (False, 1):
            edge["provider_index"] = position
            with self.subTest(direct=position), self.assertRaises(ValueError):
                self.archive_inputs()

    def test_archive_inputs_reject_crossed_dependency_or_direct_producer(self):
        self.archive_fixture()
        edge, = self.link["inputs"]
        for row, key, bad in [(edge, "producer", self.link["linker"]),
                              (self.link, "dependency_trace", self.role["archive_trace"]),
                              (self.role, "archive_trace", self.link["dependency_trace"])]:
            old = row[key]
            row[key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.archive_inputs()
            row[key] = old

    def test_archive_inputs_source_only_requires_exact_source_position_and_library_identity(self):
        self.prepare()
        self.roles = self.verify()
        program, = self.archive_inputs()["programs"]
        self.assertEqual(program["verified_source_rows"], 2)
        self.assertEqual(program["selections"], [])
        self.assertEqual(program["inspected"], {})
        library, link = self.links["programs"]
        source, = link["source_archives"]
        self.assertEqual(source["provider_index"], 1)
        for key, bad in [("provider_index", True), ("provider_index", 0),
                         ("archive", dict(library["output"], sha256="0" * 64))]:
            old = source[key]
            source[key] = bad
            with self.subTest(key=key, value=bad), self.assertRaises(ValueError):
                self.archive_inputs()
            source[key] = old

    def test_archive_inputs_bind_every_ownership_digest_including_cold_and_unselected_members(self):
        self.archive_fixture()
        for index, proof in enumerate(self.ownership):
            old = proof["archive_member"]
            proof["archive_member"] = dict(old, sha256="0" * 64)
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "membership"):
                self.archive_inputs()
            proof["archive_member"] = old
        self.ownership.pop()
        with self.assertRaisesRegex(ValueError, "membership"):
            self.archive_inputs()

    def test_archive_inputs_reject_wrong_inspected_bytes_and_symbol_contradictions(self):
        self.archive_fixture()
        for label in self.symbols:
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, "inspected archive input"):
                self.archive_inputs(corrupt=label)
        for label, wrong in [("lua.o", (["main"], [])), (self.entry, (["entry"], [])),
                             (self.nested, (["other"], [])), ("lua.o", (["main", "nested"], ["entry"]))]:
            old = self.symbols[label]
            self.symbols[label] = wrong
            with self.subTest(label=label, wrong=wrong), self.assertRaisesRegex(ValueError, "trigger differs"):
                self.archive_inputs()
            self.symbols[label] = old

    def test_archive_inputs_cannot_reuse_one_ownership_inventory_for_two_links(self):
        self.archive_fixture(programs=("lua", "lua2"))
        self.assertEqual(len(self.ownership), 8)
        self.assertEqual(self.ownership[:4], self.ownership[4:])
        self.assertEqual([p["name"] for p in self.archive_inputs()["programs"]], ["lua", "lua2"])
        del self.ownership[4:]
        with self.assertRaisesRegex(ValueError, "membership"):
            self.archive_inputs()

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
