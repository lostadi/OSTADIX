"""Original link-inventory controls. The synthetic objects are never executed."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


PATH = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance/check_runtime.py"
SPEC = importlib.util.spec_from_file_location("reference_link_acceptance", PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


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
