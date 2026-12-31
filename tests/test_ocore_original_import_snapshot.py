"""Path-sensitive LLVM readmission controls using an inert compiler double."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from tests.test_ocore_original_runtime_acceptance import acceptance, diagnostic_elf, diagnostic_target, profile


def write(path, value):
    path.write_text(json.dumps(value))
    return acceptance.artifact(path)


class OriginalImportSnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.runner = runner = acceptance.Runner.__new__(acceptance.Runner)
        runner.output = self.root
        runner.record = {"targets": []}
        runner.profile = profile()
        runner.clang_targets = {}
        runner.profile["implementation"]["recipe"] = write(self.root / "recipe", {
            "coverage": {"required_units": [{"id": "body"}]}})
        self.target = runner.profile["targets"][0]
        self.target.update(diagnostic_target())
        self.target["native_target"]["data_layout"] = "e-p:64:64"
        runner.tools = {role: write(self.root / role, role) for role in ["olangc", "ocorec", "llvm_library"]}
        runner.sibling = runner.tools["ocorec"]
        runner.source_identity = Mock(return_value={})
        runner.reader = Mock()
        runner.reader.read.return_value = {}
        runner.inventory = Mock()
        runner.inventory.check_inventory.return_value = {}
        runner.command = self.command
        self.bitcode = False
        self.mutate = None
        self.after_emit = None
        self.imports = []

    def source_product(self, generated):
        directory = generated / "lowered/unit-000001"
        directory.mkdir(parents=True)
        (generated / "capture").mkdir()
        suffix = ".bc" if self.bitcode else ".ll"
        self.source = generated / "capture" / ("unit-0" + suffix)
        self.source.write_bytes(b"BC\xc0\xdeinert" if self.bitcode else b"inert LLVM source")
        self.held = directory / ("original-input" + suffix)
        self.held.write_bytes(self.source.read_bytes())
        native = self.target["native_target"]
        ir = dict(acceptance.artifact(self.source), format="llvm-bitcode" if self.bitcode else "llvm-text",
                  target_triple=native["triple"], data_layout=native["data_layout"])
        unit = {"id": "source:0", "ir": ir}
        action = {"id": "source", "units": [unit], "argv": ["cc", "-c", "body.c"]}
        # olangc indexes every captured unit, including skipped host tools.
        host = {"id": "host:0", "ir": {"path": "unused-host-control"}}
        exclusions = [{"unit_id": host["id"], "role": "host_build_tool", "rule_id": "host-helper"}]
        capture = {"invocations": [action], "units": [host, unit], "non_lowering_units": exclusions,
                   "lowering_unit_ids": ["source:0"], "capture_complete": True, "unit_roles_complete": True,
                   "required_units": [{"id": "body", "captured_unit_ids": ["source:0"]}]}
        report = write(generated / "capture/report.json", capture)
        module = self.module(self.held)
        claimed = write(directory / "module.native-ir.json", module)
        verification = write(directory / "verification.json", {
            "format": "ocore-native-verification-v1", "verified": True, "verifier": "ocore-native-v1",
            "scope": "structural_ir_verification", "module_sha256": claimed["sha256"],
            "target": module["target"]})
        parser = self.runner.tools["llvm_library"]
        lineage = {"schema": "ocore-source-action-unit-lineage-v1", "final_byte_identity_stable": True,
                   "capture": {"report": report}, "compiler": self.runner.sibling,
                   "original_action": action, "original_unit": unit, "original_llvm": acceptance.artifact(self.source),
                   "consumed_llvm": acceptance.artifact(self.held), "imported_mir": claimed,
                   "imported_target": module["target"], "verification": verification}
        row = {"id": "source:0", "verified": True, "lowered": True, "required_for_lowering": True,
               "module": dict(claimed, target=module["target"], provenance=module["provenance"]),
               "input": ir, "source_action_contract": copy.deepcopy(lineage),
               "verification_receipt": verification["path"], "verification_sha256": verification["sha256"],
               "verification_mode": "subprocess",
               "verify_argv": [claimed["path"], "--input-kind", "native-ir", "--verify-native",
                               "--receipt", verification["path"]],
               "import_argv": [str(self.held), "--input-kind", "llvm-ir", "--emit", "mir",
                               "--target", self.target["target"], "-o", claimed["path"],
                               "--llvm-library", parser["path"], "--llvm-sha256", parser["sha256"]]}
        excluded = {"id": host["id"], "input": host["ir"], "required_for_lowering": False,
                    "verified": False, "lowered": False, "scope": "explicit non-runtime unit; retained in capture provenance"}
        coverage = {"schema": "ocore-runtime-lowering-v1", "capture_report": report["path"],
                    "requested_target": self.target["target"], "architecture": "riscv64",
                    "metadata_diagnostics_capability": {"supported": False}, "non_lowering_units": exclusions,
                    "capture_sha256": report["sha256"], "compiler": self.runner.sibling["path"],
                    "compiler_sha256": self.runner.sibling["sha256"], "units": [excluded, row]}
        if self.mutate:
            self.mutate(row)
        write(generated / "lowered/coverage.json", coverage)
        write(generated / "source-recipe.json", {"success": False})

    def module(self, path):
        return {"name": path.name, "target": self.target["native_target"],
                "provenance": {"input_sha256": acceptance.digest(path)}}

    def command(self, argv, directory, label, *, clang_flags=None):
        self.assertIsNone(clang_flags, "native snapshot fixture received cross flags")
        if label == "source-pipeline":
            self.source_product(Path(argv[argv.index("-o") + 1]))
            return {"exit_code": 1}
        if label == "metadata-diagnostics-help":
            return {"exit_code": 0, "stdout": write(directory / "help", "inert compiler")}
        if "--verify-native" in argv:
            write(Path(argv[argv.index("--receipt") + 1]),
                  {"verified": True, "module_sha256": acceptance.digest(argv[1])})
        else:
            output = Path(argv[argv.index("-o") + 1])
            if label == "canonicalize-claimed":
                output.write_bytes(Path(argv[1]).read_bytes())
            elif label == "import-original":
                self.imports.append(Path(argv[1]))
                write(output, self.module(Path(argv[1])))
            elif label == "emit-fresh":
                output.write_bytes(diagnostic_elf())
                if self.after_emit:
                    self.after_emit()
            else:
                raise AssertionError(label)
        return {"exit_code": 0}

    def run_unit(self):
        self.runner.run_target(self.target)
        target, = self.runner.record["targets"]
        self.assertEqual(target["status"], "RED")
        selection, = [stage for stage in target["stages"] if stage["name"] == "complete_original_unit_selection"]
        self.assertEqual(selection["status"], "UNVERIFIED", selection)
        unit, = target["units"]
        return unit

    def reject_before_import(self, diagnostic):
        unit = self.run_unit()
        self.assertEqual(unit["status"], "RED")
        self.assertIn(diagnostic, unit["diagnostic"])
        self.assertEqual(self.imports, [])

    def test_held_text_path_and_original_inventory_are_both_preserved(self):
        unit = self.run_unit()
        self.assertEqual(unit["status"], "GREEN", unit)
        self.assertEqual(self.imports, [self.held])
        self.runner.reader.read.assert_called_once_with(str(self.source))
        receipt = json.loads(Path(unit["original_ir_readmission"]["path"]).read_text())
        self.assertTrue(receipt["same_typed_module"])
        self.assertEqual(receipt["import_snapshot"]["original_llvm"], acceptance.artifact(self.source))
        self.assertEqual(receipt["import_snapshot"]["consumed_llvm"], acceptance.artifact(self.held))
        self.assertFalse(receipt["runtime_accepted"])

    def test_held_bitcode_path_uses_captured_representation(self):
        self.bitcode = True
        unit = self.run_unit()
        self.assertEqual(unit["status"], "GREEN", unit)
        self.assertEqual(self.imports, [self.held])
        self.assertEqual(self.held.name, "original-input.bc")

    def test_same_bytes_under_different_index_are_refused(self):
        def change_index(row):
            other = self.held.parent.parent / "unit-000000" / self.held.name
            other.parent.mkdir()
            other.write_bytes(self.held.read_bytes())
            row["source_action_contract"]["consumed_llvm"] = acceptance.artifact(other)
            row["import_argv"][0] = str(other)
        self.mutate = change_index
        self.reject_before_import("expected import path")

    def test_held_path_symlink_is_refused_even_for_equal_bytes(self):
        def redirect(row):
            self.held.unlink()
            self.held.symlink_to(self.source)
        self.mutate = redirect
        self.reject_before_import("file bytes differ from pin")

    def test_missing_lineage_does_not_revert_to_capture_filename(self):
        self.mutate = lambda row: row.pop("source_action_contract")
        self.reject_before_import("incomplete original import lineage")

    def test_forged_action_is_refused(self):
        self.mutate = lambda row: row["source_action_contract"]["original_action"]["argv"].append("-DOTHER")
        self.reject_before_import("producing action")

    def test_different_capture_report_is_refused(self):
        self.mutate = lambda row: row["source_action_contract"]["capture"]["report"].update(sha256="0" * 64)
        self.reject_before_import("different capture report")

    def test_different_import_compiler_is_refused(self):
        self.mutate = lambda row: row["source_action_contract"]["compiler"].update(sha256="0" * 64)
        self.reject_before_import("compiler identity differs")

    def test_different_import_arguments_are_refused(self):
        self.mutate = lambda row: row["import_argv"].__setitem__(6, "x86_64-unknown-none")
        self.reject_before_import("source import arguments differ")

    def test_different_import_parser_is_refused(self):
        self.mutate = lambda row: row["import_argv"].__setitem__(-1, "0" * 64)
        self.reject_before_import("source import arguments differ")

    def test_different_imported_target_is_refused(self):
        self.mutate = lambda row: row["source_action_contract"]["imported_target"].update(pointer_bits=32)
        self.reject_before_import("source import target differs")

    def test_forged_receipt_is_refused_even_with_updated_pins(self):
        def forge(row):
            path = Path(row["verification_receipt"])
            pin = write(path, dict(json.loads(path.read_text()), verified=False))
            row["source_action_contract"]["verification"] = pin
            row["verification_sha256"] = pin["sha256"]
        self.mutate = forge
        self.reject_before_import("source verification receipt does not bind")

    def test_changed_module_name_is_still_a_typed_mismatch(self):
        def rename(row):
            module = self.module(self.held)
            module["name"] = self.source.name
            claimed = write(Path(row["module"]["path"]), module)
            row["module"].update(claimed)
            lineage = row["source_action_contract"]
            lineage["imported_mir"] = claimed
            receipt = Path(row["verification_receipt"])
            lineage["verification"] = write(receipt, dict(json.loads(receipt.read_text()), module_sha256=claimed["sha256"]))
            row["verification_sha256"] = lineage["verification"]["sha256"]
        self.mutate = rename
        unit = self.run_unit()
        self.assertEqual(self.imports, [self.held])
        self.assertIn("does not match claimed typed NativeModule", unit["diagnostic"])

    def test_held_bytes_rechecked_after_emission(self):
        self.after_emit = lambda: self.held.write_bytes(b"changed")
        unit = self.run_unit()
        self.assertEqual(self.imports, [self.held])
        self.assertIn("file bytes differ from pin", unit["diagnostic"])

    def test_original_bytes_rechecked_after_emission(self):
        self.after_emit = lambda: self.source.write_bytes(b"changed")
        unit = self.run_unit()
        self.assertEqual(self.imports, [self.held])
        self.assertIn("file bytes differ from pin", unit["diagnostic"])


if __name__ == "__main__":
    unittest.main()
