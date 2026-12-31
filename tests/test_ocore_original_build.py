"""Synthetic controls for the original build stage after capture replay."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


PATH = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance/check_runtime.py"
SPEC = importlib.util.spec_from_file_location("original_build_acceptance", PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class OriginalBuildTests(unittest.TestCase):
    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))
        return checker.artifact(path)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.command = {"started_epoch": 1.0, "finished_epoch": 4.0, "exit_code": 1}
        self.recipe = {"commands": [
            {"name": "plan", "argv": ["plan", "{source}"], "cwd": "{recipe_dir}"},
            {"name": "build", "argv": ["{cc}", "engine.c", "-o", "engine"]}]}
        self.impl = {"recipe": self.write("recipe.json", self.recipe), "source_checkout": "/source",
                     "revision": "a" * 40, "upstream_url": "upstream", "build_step": "build"}
        native = {"triple": "x86_64-unknown-linux-gnu", "data_layout": "e-p:64:64"}
        self.target = {"target": "x86_64-unknown-none", "jobs": 2, "native_target": native,
                       "programs": [{"reference_output": "engine"}], "frontend_tools": {"--native-runtime-cc": "cc"}}
        frontend = self.write("clang", "clang")
        self.tools = {"cc": frontend, "olangc": {"path": "/olangc"}, "llvm_library": self.write("parser", "parser")}
        self.target.update(unit_inventory="inventory.json", import_profiles={})
        self.command["argv"] = checker.source_argv(self.impl, self.target, self.tools, self.root, "ir")
        build, capture = str(self.root / "build"), str(self.root / "capture")
        output = self.write("build/engine", "reference program")
        self.inventory = {"runtime_outputs": [output]}
        worker = self.write("driver/scripts/ocore_runtime_capture.py", "worker")
        verifier = self.write("verifier.py", "worker")
        tool = dict(frontend, invoked_path=frontend["path"])
        unit = {"id": "u", "kind": "clang", "producer": "clang-llvm-v1",
                "ir": {"target_triple": native["triple"], "data_layout": native["data_layout"]}}
        self.event = {"id": "producer", "state": "finished", "exit_code": 0, "capture_errors": [],
                      "driver_kind": "clang", "frontend": deepcopy(tool), "compiler": frontend["path"],
                      "kind": unit["kind"], "producer": unit["producer"], "units": [deepcopy(unit)],
                      "build_step": {"index": 1, "name": "build"},
                      "started_ns": 2100000000, "finished_ns": 2900000000}
        self.steps = []
        for index, (name, cwd, argv) in enumerate([
                ("plan", str(self.root), ["plan", "/source"]),
                ("build", build, [capture + "/wrappers/cc", "engine.c", "-o", "engine"])]):
            log = self.write(f"capture/build-{index}.log", name)
            self.steps.append({"name": name, "argv": argv, "cwd": cwd, "log": log["path"],
                               "log_artifact": log, "started_ns": (index + 1) * 10**9,
                               "finished_ns": (index + 2) * 10**9, "exit_code": 0})
        self.capture = {
            "capture_complete": True, "tools": {"clang": tool}, "capture_worker": {"source": worker},
            "build": build, "manifest": self.impl["recipe"], "build_steps": self.steps,
            "source": {"clean_at_start": True, "revision": self.impl["revision"], "url": "upstream", "path": "/source"},
            "lowering_unit_ids": ["u"], "units": [unit], "invocations": [self.event],
            "required_units": [{"id": "engine", "build_step": "build", "captured_unit_ids": ["u"]}],
            "unit_inventory": {"definition": self.inventory},
            "runtime_output_membership": {"complete": True, "contributing_invocation_ids": ["producer"],
                                          "roots": [deepcopy(output)]}}
        self.admission = {"status": "GREEN", "evidence": {"capture_verifier": verifier}}
        logical = [worker["path"], "capture", self.impl["recipe"]["path"], "--source", "/source",
                   "--build", build, "--output", capture, "--jobs", "2", "--unit-inventory", build + "/inventory.json",
                   "--cc", frontend["path"], "--cxx", "clang++", "--rustc", "rustc", "--cargo", "cargo",
                   "--llvm-nm", "llvm-nm", "--llvm-dis", "llvm-dis"]
        argv = ["-I", "-c", "launcher", worker["path"], str(worker["bytes"]), worker["sha256"], *logical[1:]]
        self.receipt = {
            "schema": "ocore-native-source-recipe-v1", "recipe": self.impl["recipe"], "source": "/source",
            "requested_target": self.target["target"], "output_kind": "ir", "capture_directory": capture,
            "unit_inventory": build + "/inventory.json", "build": build, "worker_capture_complete": True,
            "success": False, "stage": "lowering", "capture_worker": worker,
            "capture_invocation": {"schema": "ocore-source-capture-invocation-v1", "program": "python3",
                                   "argv": argv, "logical_worker_argv": logical, "source_root": "/source",
                                   "requested_target": self.target["target"], "requested_output_kind": "ir",
                                   "worker_execution": {"mode": "hash-bound-consumed-buffer-v1",
                                                        "launcher_sha256": hashlib.sha256(b"launcher").hexdigest()}},
            "capture_process": {"argv": argv, "program": "python3", "exit_code": 0, "success": True,
                                "input_postguards": {"success": True, "errors": []}}}

    def check(self, output_kind="ir"):
        # Re-pin the synthetic journal after mutation. The tests below check
        # consistency across independent records, in addition to file pins.
        report = self.write("capture/report.json", self.capture)
        inventory = self.write("build/inventory.json", self.inventory)
        self.admission["evidence"].update(report=report, inventory=inventory)
        self.receipt["capture_report"] = report
        pin = self.write("source-recipe.json", self.receipt)
        return checker.check_original_build(self.impl, self.target, self.tools, self.root, self.command,
                                            pin, self.capture, self.admission, output_kind=output_kind)

    def test_delivery_controls_both_driver_and_worker_output(self):
        for delivery, kind in [("native", "obj"), ("verified_ir", "ir"), ("oir", "ir")]:
            self.assertEqual(checker.lowering_kind({"requirements": {"delivery": delivery}}), kind)
        with self.assertRaisesRegex(checker.Unmet, "source invocation"):
            self.check("obj")
        argv = self.command["argv"]
        argv[argv.index("--native-runtime-output")+1] = "obj"
        self.receipt["output_kind"] = "obj"
        with self.assertRaisesRegex(checker.Unmet, "capture command"):
            self.check("obj")
        self.receipt["capture_invocation"]["requested_output_kind"] = "obj"
        self.assertEqual(self.check("obj")["reference_outputs"], self.inventory["runtime_outputs"])
        for extra in (["--native-runtime-output", "ir"], ["--native-isa", "aarch64-unknown-none"]):
            self.command["argv"] = argv + extra
            with self.assertRaisesRegex(checker.Unmet, "source invocation"):
                self.check("obj")

    def test_failed_later_lowering_keeps_bounded_build_provenance(self):
        proof = self.check()
        self.assertEqual(proof["producers"]["u"], {"invocation": "producer", "step": "build", "driver": "clang"})
        self.assertEqual(len(proof["steps"]), 2)
        for key in ("dependency_closure_complete", "runtime_complete", "native_execution_qualified"):
            self.assertIs(proof[key], False)

    def test_requires_independent_replay_and_worker_identity(self):
        self.command["argv"][0] = "/other"
        with self.assertRaisesRegex(checker.Unmet, "driver differs"):
            self.check()
        self.command["argv"][0] = "/olangc"
        self.admission["status"] = "RED"
        with self.assertRaises(checker.Unverified):
            self.check()
        self.admission["status"] = "GREEN"
        self.admission["evidence"]["capture_verifier"] = self.write("foreign.py", "foreign")
        with self.assertRaisesRegex(checker.Unmet, "worker differs"):
            self.check()

    def test_child_argv_and_postguards_are_checked_even_with_success_flags(self):
        process = self.receipt["capture_process"]
        for index in (2, 5, 11, -1):
            argv = process["argv"]
            original = argv[index]
            argv[index] = "substitution"
            with self.subTest(index=index), self.assertRaisesRegex(checker.Unmet, "capture command"):
                self.check()
            argv[index] = original
        process["exit_code"] = False
        with self.assertRaisesRegex(checker.Unmet, "capture process failed"):
            self.check()
        process["exit_code"] = 0
        process["input_postguards"]["errors"].append("recipe changed")
        with self.assertRaisesRegex(checker.Unmet, "capture process failed"):
            self.check()

    def test_steps_must_be_complete_ordered_and_within_command(self):
        for steps in (self.steps[1:], self.steps[::-1], [self.steps[0], self.steps[0]],
                      [dict(self.steps[0], started_ns=0), self.steps[1]],
                      [self.steps[0], dict(self.steps[1], started_ns=1500000000)],
                      [self.steps[0], dict(self.steps[1], finished_ns=5000000000)]):
            self.capture["build_steps"] = steps
            with self.subTest(steps=steps), self.assertRaises(checker.Unmet):
                self.check()

    def test_step_command_status_and_log_pin_are_enforced(self):
        for changes in ({"argv": ["other"]}, {"cwd": "/elsewhere"}, {"exit_code": 1},
                        {"exit_code": False}, {"log": self.steps[0]["log"], "log_artifact": self.steps[0]["log_artifact"]}):
            self.capture["build_steps"] = [self.steps[0], dict(self.steps[1], **changes)]
            with self.subTest(changes=changes), self.assertRaises(checker.Unmet):
                self.check()
        self.capture["build_steps"] = self.steps
        Path(self.steps[1]["log"]).write_text("changed")
        with self.assertRaisesRegex(checker.Unmet, "bytes differ"):
            self.check()

    def test_missing_duplicate_or_disconnected_producers_fail(self):
        for events in ([], [self.event, self.event], [dict(self.event, id="other")],
                       [dict(self.event, state="unfinished")], [dict(self.event, exit_code=False)],
                       [dict(self.event, finished_ns=3000000001)], [dict(self.event, compiler="/foreign")],
                       [dict(self.event, build_step={"name": "build", "index": True})]):
            self.capture["invocations"] = events
            with self.subTest(events=events), self.assertRaises(checker.Unmet):
                self.check()

    def test_target_and_declared_step_correspondence(self):
        self.target["native_target"]["data_layout"] = "other"
        with self.assertRaisesRegex(checker.Unmet, "data layout"):
            self.check()
        self.target["native_target"]["data_layout"] = "e-p:64:64"
        self.capture["required_units"][0]["build_step"] = "plan"
        with self.assertRaisesRegex(checker.Unmet, "different step"):
            self.check()

    def test_output_cannot_be_replaced_or_detached(self):
        roots = self.capture["runtime_output_membership"]["roots"]
        original = roots.pop()
        with self.assertRaisesRegex(checker.Unmet, "build outputs"):
            self.check()
        roots.append(original)
        Path(original["path"]).write_text("replacement")
        with self.assertRaisesRegex(checker.Unmet, "bytes differ"):
            self.check()
