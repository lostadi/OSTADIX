"""The saved-report viewer is an inspector, never an acceptance producer."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


VIEWER = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance/runtime_report.py"
SPEC = importlib.util.spec_from_file_location("runtime_report", VIEWER)
viewer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(viewer)


class FrontendViewer(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.run_dir = Path(temp.name)
        self.receipt = self.run_dir / "source-recipe.json"
        self.capture = self.run_dir / "capture/report.json"
        self.capture.parent.mkdir()
        self.replay = self.run_dir / "capture-reverification.json"
        self.target = "i686-unknown-linux-musl"
        profile = dict(target_triple=self.target, data_layout="e-p:32:32")
        units = [dict(id=name, ir=profile) for name in ("probe", "body")]
        report = dict(schema="ocore-runtime-capture-v1", capture_complete=True, unit_inventory_complete=True,
                      issues=[], failed_required_units=[], uncaptured_outputs=[], units=units)
        inventory = dict(path="/original/build/unit-inventory.json", bytes=2, sha256="f" * 64)
        worker, registry = dict(sha256="a" * 64), dict(sha256="b" * 64)
        report.update(unit_roles_complete=True, unclassified_unit_ids=[], lowering_unit_ids=["body"],
                      non_lowering_units=[{"unit_id": "probe"}], runtime_output_membership=dict(complete=True),
                      unit_inventory=dict(file=inventory), ocore_lowering_complete=False, runtime_complete=False,
                      dependency_closure_complete=False, native_execution_qualified=False,
                      capture_worker=dict(artifact=worker, producer_registry=dict(artifact=registry)))
        capture = self.write(self.capture, report)
        content = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
        self.verification = dict(schema="ocore-runtime-capture-verification-v1", verified=True,
                                 report_content_sha256=hashlib.sha256(content).hexdigest(), inventory=inventory,
                                 capture_worker_sha256=worker["sha256"], producer_registry_sha256=registry["sha256"],
                                 admitted_report=capture, provenance_unit_count=2, lowering_unit_ids=["body"],
                                 non_lowering_unit_ids=["probe"], dependency_closure_complete=False,
                                 runtime_complete=False, native_execution_qualified=False)
        invocation = dict(schema="ocore-source-capture-invocation-v1", requested_target=self.target,
                          requested_output_kind="frontend-diagnostic")
        self.saved = dict(schema="ocore-source-frontend-diagnostic-v1", output_kind="frontend-diagnostic",
                          stage="capture_verified", success=True, requested_target=self.target,
                          capture_complete=True, worker_capture_complete=True, capture_report=capture,
                          capture_process=dict(success=True, exit_code=0, input_postguards=dict(success=True, errors=[])),
                          capture_worker=worker, producer_registry=registry,
                          capture_invocation=invocation, capture_verification=self.write(self.replay, self.verification),
                          frontend=dict(profiles=[dict(profile, units=2)], captured_units=2,
                                        missing_profiles=0, matches_requested_target=True),
                          lowering_receipt=None, lowered_directory=None, lowering_complete=False,
                          artifact_complete=False, link_performed=False, dependency_closure_complete=False,
                          native_execution_qualified=False, runtime_complete=False)
        self.write(self.receipt, self.saved)

    @staticmethod
    def write(path, value):
        raw = json.dumps(value).encode()
        path.write_bytes(raw)
        return dict(path="/original/build/" + path.name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

    def test_verified_capture_is_reported_but_never_qualifies_a_runtime(self):
        result = viewer.inspect_frontend(self.receipt)
        self.assertEqual(result, viewer.inspect_frontend(self.run_dir))
        self.assertTrue(result["inspection_only"])
        self.assertIs(result["reported_capture_complete"], True)
        self.assertIs(result["runtime_accepted"], False)
        self.assertEqual(result["frontend"], self.saved["frontend"])
        cmd = [sys.executable, "-IB", str(VIEWER), str(self.run_dir), "--frontend"]
        output = subprocess.run(cmd + ["--details"], check=True, capture_output=True, text=True).stdout
        self.assertIn("2 observed LLVM units", output)
        self.assertIn("e-p:32:32", output)
        self.assertIn(self.saved["capture_report"]["sha256"], output)
        self.assertEqual(json.loads(subprocess.check_output(cmd + ["--json"])), result)
        for extra in (["--first"], ["--next"], ["--assembly"], ["--trace", "f"], ["--source", "f.c"]):
            self.assertEqual(subprocess.run(cmd + extra, capture_output=True).returncode, 2)

    def test_failed_capture_keeps_matching_observations_and_can_lack_a_report(self):
        self.saved.update(success=False, stage="capture", worker_capture_complete=False,
                          capture_complete=False, error="original build failed")
        del self.saved["capture_verification"]
        self.saved["capture_process"].update(success=False, exit_code=1)
        self.saved["capture_report"] = self.write(self.capture, {"capture_complete": False,
                                                                 "diagnostics": "x" * (2 * 1024 * 1024)})
        self.write(self.receipt, self.saved)
        with patch.object(viewer, "load", wraps=viewer.load) as reads:
            result = viewer.inspect_frontend(self.receipt)
        self.assertEqual(reads.call_count, 1)
        self.assertIs(result["reported_capture_complete"], False)
        self.assertTrue(result["frontend"]["matches_requested_target"])
        self.assertEqual(result["error"], self.saved["error"])
        self.saved["frontend"].update(matches_requested_target=False)
        self.saved["frontend"]["profiles"][0]["target_triple"] = "armv7-unknown-linux-gnueabihf"
        self.write(self.receipt, self.saved)
        cmd = [sys.executable, "-IB", str(VIEWER), str(self.run_dir), "--frontend"]
        self.assertIn("Use --details", subprocess.check_output(cmd, text=True))
        self.assertNotIn("Use --details", subprocess.check_output(cmd + ["--details"], text=True))
        self.saved.update(frontend=None, capture_report=None, capture_process=None)
        self.write(self.receipt, self.saved)
        self.assertIsNone(viewer.inspect_frontend(self.receipt)["frontend"])

    def test_profile_counts_targets_and_verification_must_agree(self):
        for keys, value in [
            (["stage"], "capture"), (["capture_complete"], 1), (["worker_capture_complete"], False),
            (["requested_target"], "armv7"), (["artifact_complete"], True),
            (["capture_process", "exit_code"], 127), (["capture_process", "input_postguards", "success"], False),
            (["frontend", "profiles", 0, "units"], True), (["frontend", "captured_units"], 3),
            (["frontend", "missing_profiles"], -1), (["frontend", "runtime_accepted"], True),
            (["frontend", "profiles", 0, "data_layout"], "e-p:64:64"),
            (["frontend", "matches_requested_target"], False),
        ]:
            with self.subTest(path=keys):
                saved = deepcopy(self.saved)
                dst = saved
                for key in keys[:-1]:
                    dst = dst[key]
                dst[keys[-1]] = value
                self.write(self.receipt, saved)
                with self.assertRaises(ValueError):
                    viewer.inspect_frontend(self.run_dir)
        for changes in [dict(non_lowering_unit_ids=["body"]),
                        dict(lowering_unit_ids=[], non_lowering_unit_ids=["body", "probe"]),
                        dict(lowering_unit_ids=["probe"], non_lowering_unit_ids=["body"]),
                        dict(capture_worker_sha256="c" * 64), dict(report_content_sha256="d" * 64)]:
            with self.subTest(changes=changes):
                verification = dict(self.verification, **changes)
                self.saved["capture_verification"] = self.write(self.replay, verification)
                self.write(self.receipt, self.saved)
                with self.assertRaises(ValueError):
                    viewer.inspect_frontend(self.run_dir)

    def test_missing_or_changed_adjacent_files_fail(self):
        for file in (self.capture, self.replay):
            raw = file.read_bytes()
            with self.subTest(file=file.name):
                file.write_bytes(b"x" + raw[1:])
                with self.assertRaisesRegex(ValueError, "changed frontend evidence"):
                    viewer.inspect_frontend(self.run_dir)
                file.unlink()
                with self.assertRaises(OSError):
                    viewer.inspect_frontend(self.run_dir)
                file.write_bytes(raw)


class ReportViewer(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.report = self.root / "report.json"
        self.capture = self.root / hashlib.sha256(b"native").hexdigest() / "source-product/capture/report.json"
        self.capture.parent.mkdir(parents=True)
        raw = json.dumps({"units": [{"id": "original", "source": {"path": "/unavailable/ldo.c"}}]}).encode()
        self.capture.write_bytes(raw)
        self.data = {
            "schema": "ocore-original-runtime-acceptance-result-v1", "name": "example",
            "status": "RED", "stage": "complete", "finished_epoch": 42,
            "complete": False, "runtime_accepted": False, "tools_stable": True, "isa_inputs_stable": True,
            "global_stages": [{"name": "inventory", "status": "RED"}],
            "isa_coverage": {"implemented_isa_ids": ["x86_64"], "required_isa_ids": ["x86_64", "armv7"]},
            "targets": [{
                "id": "native", "status": "RED",
                "capture": {"path": "/untrusted/capture", "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
                "stages": [{"name": "complete_original_unit_selection", "status": "GREEN",
                            "evidence": {"required_units": 1}},
                           {"name": "providers", "status": "UNVERIFIED", "diagnostic": "stage reason"}],
                "units": [{"id": "original", "status": "RED", "body_independently_checked": True,
                           "lowering_failure": "unresolved provider"}]}]}

    def write(self, data=None):
        self.report.write_text(json.dumps(self.data if data is None else data))

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-IB", str(VIEWER), *args], cwd=self.root,
                              text=True, capture_output=True)

    def test_report_file_and_directory_return_same_observations(self):
        self.write()
        result = self.invoke(self.root, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary, viewer.summarize(self.report))
        self.assertEqual(summary["required_isa_ids"], ["x86_64", "armv7"])
        self.assertTrue(summary["inspection_only"])
        self.assertEqual(summary["reported_status"], "RED")
        unit = summary["targets"][0]
        self.assertEqual((unit["green_units"], unit["independently_checked_bodies"]), (0, 1))
        self.assertEqual(unit["open_units"][0], {"source": "ldo.c", "id": "original",
                                                 "diagnostic": "unresolved provider"})

    def test_shared_stages_and_details_preserve_different_target_statuses(self):
        other = deepcopy(self.data["targets"][0])
        other["id"] = "other"
        other["stages"][-1]["status"] = "RED"
        self.data["targets"].append(other)
        self.write()
        brief = self.invoke(self.report)
        self.assertIn("providers  (native)", brief.stdout)
        self.assertIn("providers  (other)", brief.stdout)
        self.assertNotIn("stage reason", brief.stdout)
        self.assertEqual(self.invoke(self.report, "--details").stdout.count("stage reason"), 2)
        self.assertEqual(viewer.summarize(self.root, True)["targets"][0]["stages"][-1]["diagnostic"], "stage reason")

    def test_incomplete_empty_checkpoint_never_infers_acceptance(self):
        self.data.pop("finished_epoch")
        self.data["targets"] = []
        self.write()
        self.assertEqual(viewer.summarize(self.root)["checkpoint"], "incomplete")
        self.assertIn("No target results recorded", self.invoke(self.root).stdout)

    def test_next_groups_only_matching_scope_stage_and_status(self):
        self.data["global_stages"] = [{"name": "dynamic_isa_coverage_prerequisites", "status": "RED"}]
        first = self.data["targets"][0]
        first["stages"][-1].update(name="complete_olangc_artifact", diagnostic="do not run this")
        for name, status in (("second", "UNVERIFIED"), ("third", "RED"), ("fourth", "GREEN")):
            other = deepcopy(first)
            other["id"] = name
            other["stages"][-1]["status"] = status
            self.data["targets"].append(other)
        self.write()
        summary = viewer.summarize(self.root)
        result = self.invoke(self.root, "--next", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["schema"], "ostadix.runtime-actions/v1")
        self.assertTrue(plan["inspection_only"])
        self.assertEqual(plan["reported_status"], "RED")
        self.assertEqual(plan["report_sha256"], summary["report_sha256"])
        self.assertNotIn("actions", summary)
        self.assertNotIn("do not run this", result.stdout)
        stages = [a["evidence"] for a in plan["actions"] if a["kind"] == "stage"]
        self.assertEqual([(s["scope"], s["status"], s["targets"]) for s in stages],
                         [("global", "RED", []), ("target", "UNVERIFIED", ["native", "second"]),
                          ("target", "RED", ["third"])])
        units = [a["evidence"] for a in plan["actions"] if a["kind"] == "units"]
        self.assertEqual(units[0]["first_source"], "ldo.c")
        self.assertIsNone(units[1]["first_source"])
        text = self.invoke(self.root, "--next").stdout
        self.assertIn("native, second", text)
        self.assertIn("artifact manifest", text)
        self.assertIn("armv7", text)

    def lua_example(self):
        pin = self.data["targets"][0]["capture"]
        self.data.update(name="complete-original-lua", profile=pin,
                         tools_before=dict(olangc=pin, ocorec=pin, llvm_library=pin))
        self.data["targets"][0]["lowering"] = pin
        self.data["isa_coverage"]["profile_rows"] = [{"target_id": "native", "isa": "x86_64"}]

    def test_next_keeps_lua_replay_separate_from_read_only_examples(self):
        self.lua_example()
        self.data["targets"][0]["units"][0]["lowering_failure"] = "untrusted --flag\nrun this"
        self.write()
        self.assertFalse((self.root / "NEW_DIR").exists())
        result = self.invoke(self.root, "--next", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("untrusted", result.stdout)
        plan = json.loads(result.stdout)
        self.assertIs(plan["inspection_only"], True)
        examples = plan["examples"]
        self.assertEqual(len(examples["inspect"]), 2)
        for item, options in zip(examples["inspect"], (["--details"], ["--trace", "lua_pcallk"])):
            self.assertEqual(item["cli"], ["o", "runtime-report", "RUN", *options])
            self.assertEqual(item["mcp"], dict(tool="o_cli", arguments=dict(
                command="runtime-report", args=["RUN", *options, "--json"])))
        replay = examples["replay"]
        self.assertIs(replay["inspection_only"], False)
        self.assertIs(replay["requires_trusted_run"], True)
        self.assertEqual(replay["cli"], ["o", "lua-frames", "RUN", "--output", "NEW_DIR"])
        self.assertEqual(replay["mcp"], dict(tool="o_cli", arguments=dict(
            command="lua-frames", args=["RUN", "--output", "NEW_DIR"], background=True)))
        output = self.invoke(self.report, "--next").stdout
        self.assertIn("o runtime-report RUN --trace lua_pcallk", output)
        self.assertIn("Runs the compiler", output)
        self.assertIn("o lua-frames RUN --output NEW_DIR", output)
        self.assertFalse((self.root / "NEW_DIR").exists())

    def test_first_matches_next_order_and_preserves_read_only_boundary(self):
        self.lua_example()
        self.data["targets"][0]["units"][0]["lowering_failure"] = "never copy this"
        self.data["tools_stable"] = False
        self.data["failures"] = ["never copy this", {"diagnostic": "never copy this"}]
        self.data["finished_epoch"] = None
        for kind in ("checkpoint", "inputs", "failures", "units", "stage"):
            with self.subTest(kind=kind):
                self.write()
                plan = json.loads(self.invoke(self.root, "--next", "--json").stdout)
                short = self.invoke(self.report, "--first", "--json")
                self.assertEqual(short.returncode, 0, short.stderr)
                first = json.loads(short.stdout)
                self.assertEqual(first["schema"], "ostadix.runtime-first/v1")
                self.assertTrue(first["inspection_only"])
                self.assertEqual(first["report_sha256"], plan["report_sha256"])
                self.assertEqual(first["action"], plan["actions"][0])
                self.assertEqual(first["action"]["kind"], kind)
                self.assertEqual(first["remaining_actions"], len(plan["actions"]) - 1)
                self.assertNotIn("never copy this", short.stdout)
                self.assertNotIn("replay", short.stdout)
                if kind == "checkpoint":
                    self.assertIsNone(first["inspect"])
                    self.assertIn("original job", self.invoke(self.root, "--first").stdout)
                    self.data["finished_epoch"] = 42
                elif kind == "inputs":
                    self.data["tools_stable"] = True
                elif kind == "failures":
                    self.data["failures"] = []
                elif kind == "units":
                    self.assertEqual(first["inspect"], plan["examples"]["inspect"][0])
                    self.assertNotIn("--trace", self.invoke(self.root, "--first").stdout)
                    self.with_paths(lambda g: g["witnesses"][0].update(symbol="lua_pcallk"))
                    traced = json.loads(self.invoke(self.root, "--first", "--json").stdout)
                    self.assertEqual(traced["inspect"], plan["examples"]["inspect"][1])
                    text = self.invoke(self.root, "--first").stdout
                    self.assertIn("o runtime-report RUN --trace lua_pcallk", text)
                    self.assertIn("Additional actions", text)
                    self.assertNotIn("lua-frames", text)
                    self.data["targets"][0]["units"][0]["status"] = "GREEN"
                else:
                    self.assertEqual(first["inspect"], plan["examples"]["inspect"][0])

    def test_first_needs_a_matching_capture_and_rejects_conflicting_views(self):
        self.lua_example()
        target = self.data["targets"][0]
        del target["lowering"]
        self.write()
        def expect_details():
            result = self.invoke(self.root, "--first", "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["inspect"]["cli"][-1], "--details")
        expect_details()
        self.with_paths()  # The only recorded caller is entry.
        expect_details()
        def lua_path(graph):
            graph["witnesses"][0].update(symbol="lua_pcallk")
        self.with_paths(lua_path).write_bytes(b"{}")
        expect_details()
        self.with_paths(lua_path)
        self.capture.write_bytes(b"{}")
        first = json.loads(self.invoke(self.root, "--first", "--json").stdout)
        self.assertIsNone(first["action"]["evidence"]["first_source"])
        self.assertEqual(first["inspect"]["mcp"]["arguments"]["args"], ["RUN", "--details", "--json"])
        for flag in ("--next", "--trace=x", "--details", "--leaves", "--assembly", "--frames",
                     "--source=x", "--function=x", "--selection=x"):
            with self.subTest(flag=flag):
                self.assertEqual(self.invoke(self.root, "--first", flag).returncode, 2)
        self.write(dict(self.data, failures="interrupted"))
        self.assertEqual(self.invoke(self.root, "--first").returncode, 2)
        self.data.update(status="GREEN")
        self.write()
        bad = self.invoke(self.root, "--first", "--json")
        self.assertEqual(bad.returncode, 2)
        self.assertIn("error", json.loads(bad.stderr))

    def test_next_omits_replay_for_incomplete_or_ambiguous_input(self):
        self.lua_example()
        self.write()
        summary = viewer.summarize(self.root, suggestions=True)
        self.assertIn("replay", viewer.next_actions(summary)["examples"])
        self.write(dict(self.data, failures=False))
        with self.assertRaisesRegex(ValueError, "list of runtime failures"):
            viewer.summarize(self.root, suggestions=True)
        for change in (dict(profile=None), dict(tools_before={}), dict(failures=["stale"]),
                       dict(isa_coverage={}), dict(isa_coverage=dict(
                           self.data["isa_coverage"], profile_rows=[
                               {"target_id": "native", "isa": "x86_64"},
                               {"target_id": "missing", "isa": "aarch64"}]))):
            with self.subTest(change=change):
                self.write({**self.data, **change})
                examples = viewer.next_actions(viewer.summarize(self.root, suggestions=True))["examples"]
                self.assertNotIn("replay", examples)
                self.assertEqual(len(examples["inspect"]), 2)
        for change in (dict(status="GREEN"), dict(lowering=None), dict(lowering={"bytes": 0})):
            self.write(dict(self.data, targets=[{**self.data["targets"][0], **change}]))
            examples = viewer.next_actions(viewer.summarize(self.root, suggestions=True))["examples"]
            self.assertNotIn("replay", examples)
        for key, value in (("checkpoint", "incomplete"), ("tools_stable", False),
                           ("isa_inputs_stable", None), ("failures", ["stale"]),
                           ("name", "a different engine")):
            with self.subTest(key=key):
                examples = viewer.next_actions({**summary, key: value})["examples"]
                self.assertNotIn("replay", examples)
                self.assertEqual(len(examples["inspect"]), 1 if key == "name" else 2)
        for change in (dict(recorded_units=0), dict(independently_checked_bodies=0),
                       dict(required_units=None), dict(open_units=[])):
            other = dict(summary["targets"][0], id="second", **change)
            examples = viewer.next_actions(dict(summary, targets=summary["targets"]+[other]))["examples"]
            self.assertNotIn("replay", examples)
        summary["targets"][0]["open_units"][0]["source"] = "ldo.c --run"
        examples = viewer.next_actions(summary)["examples"]
        self.assertNotIn("replay", examples)
        self.assertNotIn("ldo.c", str(examples))
        self.assertEqual(len(examples["inspect"]), 1)

    def test_next_handles_incomplete_unknown_and_legacy_records(self):
        self.data.pop("finished_epoch")
        self.data.pop("isa_inputs_stable")
        self.data.pop("isa_coverage")
        self.data.update(targets=[], failures=[{"diagnostic": "interrupted"}],
                         global_stages=[{"name": "other\nphase", "status": "PENDING"}])
        self.write()
        plan = json.loads(self.invoke(self.report, "--next", "--json").stdout)
        self.assertEqual(plan["checkpoint"], "incomplete")
        self.assertEqual([a["kind"] for a in plan["actions"]], ["checkpoint", "failures", "targets", "stage"])
        self.assertIn("Unrecognized", plan["actions"][-1]["guidance"])
        text = self.invoke(self.report, "--next").stdout
        self.assertIn("before any retry", text)
        self.assertNotIn("other\nphase", text)
        self.assertIn("No target results", text)

    def source_pipeline(self):
        target = self.data["targets"][0]
        cwd = "/private/moved run/" + hashlib.sha256(b"native").hexdigest()
        source, recipe, compiler = "/private/input", "/private/recipe.json", "/private/olangc"
        target["requested_target"] = "riscv64-unknown-none"
        target["capture"]["path"] = cwd + "/source-product/capture/report.json"
        target["stages"] += [
            dict(name="pinned_source_and_recipe_identity", status="GREEN",
                 evidence=dict(recipe=dict(path=recipe), source=source)),
            dict(name="olangc_owned_source_pipeline", status="RED")]
        argv = [compiler, recipe, "--native-runtime", "--native-runtime-source", source,
                "--native-runtime-output", "obj", "--native-isa", target["requested_target"],
                "--native-runtime-unit-inventory", "all.json", "--native-runtime-jobs", "1",
                "--llvm-library", "/private/library", "--llvm-sha256", "a" * 64, "-o", cwd + "/source-product"]
        flags = ["--target=riscv64-unknown-linux-gnu", "--sysroot=/private/root",
                 "--gcc-install-dir=/private/gcc", "-march=rv64gc", "-mabi=lp64d", "-fsigned-char", "-fuse-ld=lld"]
        command = dict(argv=argv, clang_target_flags=flags, cwd=cwd, exit_code=1,
                       stderr=dict(path=cwd + "/source-pipeline.stderr", bytes=23, sha256="b" * 64))
        self.data.update(commands=[dict(argv=["other"], cwd=cwd), command],
                         tools_before=dict(olangc=dict(path=compiler),
                                           llvm_library=dict(path=argv[14], sha256=argv[16])),
                         selected_source_checkout=source)
        return command

    def test_saved_source_command_and_next_actions_agree_without_opening_commands_or_logs(self):
        self.source_pipeline()
        other = deepcopy(self.data["targets"][0])
        other["id"] = "other"
        other["stages"][-1]["status"] = "UNVERIFIED"
        self.data["targets"].append(other)
        self.write()
        relative = hashlib.sha256(b"native").hexdigest() + "/source-pipeline.stderr"
        expected = dict(command_index=1, exit_code=1, clang_plain_char_override="signed",
                        stderr=dict(relative_path=relative, bytes=23, sha256="b" * 64))
        with patch.object(Path, "open", side_effect=AssertionError("opened saved path")):
            self.assertEqual(viewer.source_command(self.data, self.data["targets"][0],
                                                   viewer.source_commands(self.data)), expected)
        for mode in ((), ("--next",), ("--details",)):
            output = self.invoke(self.root, *mode, "--json")
            self.assertEqual(output.returncode, 0, output.stderr)
            self.assertNotIn("/private", output.stdout)
            summary = json.loads(output.stdout)
            self.assertTrue(summary["inspection_only"])
            self.assertEqual(summary["reported_status"], "RED")
            if mode == ("--next",):
                groups = [a["evidence"]["source_commands"] for a in summary["actions"]
                          if a["evidence"].get("stage") == "olangc_owned_source_pipeline"]
                self.assertEqual(groups, [{"native": expected}, {"other": None}])
            else:
                self.assertEqual([t["source_command"] for t in summary["targets"]], [expected, None])
            text = self.invoke(self.report, *mode).stdout
            self.assertNotIn("/private", text)
            for field in ("commands[1]", "exit 1", "-fsigned-char", relative, "23 bytes"):
                self.assertIn(field, text)

    def test_source_command_does_not_guess_native_char_or_upgrade_a_zero_exit(self):
        row = self.source_pipeline()
        row.update(exit_code=0)
        row["stderr"].update(bytes=0, sha256=hashlib.sha256(b"").hexdigest())
        row["clang_target_flags"].remove("-fsigned-char")
        for override in ("none", None):
            self.write()
            summary = viewer.summarize(self.root)
            self.assertEqual(summary["reported_status"], "RED")
            command = summary["targets"][0]["source_command"]
            self.assertEqual(command["exit_code"], 0)
            self.assertEqual(command["clang_plain_char_override"], override)
            row.pop("clang_target_flags", None)

    def test_source_command_is_unavailable_for_legacy_pending_ambiguous_or_crossed_rows(self):
        row = self.source_pipeline()
        argv, flags, log = row["argv"], row["clang_target_flags"], row["stderr"]
        for bad in [dict(exit_code=True), dict(exit_code=2**100), dict(cwd="/private/other"),
                    dict(timed_out=True),
                    *(dict(argv=[*argv[:i], arg, *argv[i+1:]]) for i, arg in [
                        (10, "--native-isa"), (12, "0"), (12, "--native-isa"), (14, "/other/lib"),
                        (16, "z" * 64), (16, "b" * 64)]),
                    dict(argv=[*argv, "--atomic-profile", "-funsigned-char"]),
                    dict(argv=[*argv, "--native-runtime-cc", "--native-isa=other"]),
                    dict(clang_target_flags=[flags[0], "--sysroot=/tmp/a/../b", *flags[2:]]),
                    dict(argv=["other", *argv[1:]]), dict(argv=[*argv, "--native-isa", argv[8]]),
                    dict(argv=[*argv, "--native-isa=other", "bad"]), dict(argv=[*argv, "--other", "bad"]),
                    dict(argv=[*argv[:8], "aarch64-unknown-none", *argv[9:]]),
                    dict(argv=[*argv[:-1], "/other/source-product"]), dict(argv=[*argv, "-o", argv[-1]]),
                    dict(clang_target_flags=["--target=aarch64-unknown-linux-gnu", *flags[1:]]),
                    dict(clang_target_flags=[*flags[:-1], "-funsigned-char", flags[-1]]),
                    dict(clang_target_flags=[*flags[:-2], "-fsigned-char\n", flags[-1]]),
                    dict(stderr=dict(log, sha256="z" * 64)), dict(stderr=dict(log, bytes=False)),
                    dict(stderr=dict(log, path=row["cwd"] + "/../source-pipeline.stderr")),
                    dict(stderr=dict(log, path=log["path"] + "\x1b"))]:
            with self.subTest(fields=bad.keys()):
                self.write(dict(self.data, commands=[dict(row, **bad)]))
                self.assertIsNone(viewer.summarize(self.root)["targets"][0]["source_command"])
        for commands in ([], [row, row], [dict(cwd=row["cwd"], argv=argv)]):
            self.write(dict(self.data, commands=commands))
            self.assertIsNone(viewer.summarize(self.root)["targets"][0]["source_command"])
        self.data["targets"][0]["stages"][-1]["status"] = "UNVERIFIED"
        self.write()
        self.assertIsNone(viewer.summarize(self.root)["targets"][0]["source_command"])
        self.data["targets"][0]["stages"][-1]["status"] = "RED"
        self.data.pop("commands")
        self.write()
        self.assertIn("command unavailable", self.invoke(self.root, "--next").stdout)

    def test_next_distinguishes_jit_paths_and_does_not_mask_invalid_reports(self):
        gates = ("compiler_output_routing", "jit_generation", "jit_publication", "jit_invalidation")
        self.data["global_stages"] = []
        self.data["targets"][0]["stages"] = [dict(name=name, status="RED") for name in gates]
        self.data["tools_stable"] = False
        self.write()
        plan = viewer.next_actions(viewer.summarize(self.root))
        self.assertEqual(plan["actions"][0]["evidence"], {"tools_stable": False})
        guidance = [a["guidance"] for a in plan["actions"] if a["kind"] == "stage"]
        self.assertEqual(len(set(guidance)), len(gates))
        self.assertNotIn("Unrecognized", str(guidance))
        for flag in ("--details", "--assembly", "--frames", "--trace=x", "--source=x", "--function=x"):
            self.assertEqual(self.invoke(self.root, "--next", flag).returncode, 2)
        self.data.update(status="GREEN")
        self.write()
        self.assertEqual(self.invoke(self.root, "--next", "--json").returncode, 2)

    def test_next_reports_saved_count_gaps_without_guessing_a_missing_unit(self):
        self.data.pop("finished_epoch")
        self.data["targets"][0]["units"] = []
        self.write()
        actions = viewer.next_actions(viewer.summarize(self.root))["actions"]
        gap, = [a["evidence"] for a in actions if a["kind"] == "inventory"]
        self.assertEqual(gap, dict(target="native", recorded=0, required=1))
        self.assertIn("0 recorded, 1 required", self.invoke(self.root, "--next").stdout)

    def test_output_roles_and_transitive_provider_checks_have_distinct_guidance(self):
        for name, status in (("native", "GREEN"), ("second", "UNVERIFIED"), ("third", "RED")):
            target = deepcopy(self.data["targets"][0])
            target.update(id=name, stages=[
                {"name": "observed_reference_output_roles", "status": status},
                {"name": "original_program_graph", "status": "UNVERIFIED"},
            ])
            if name == "native":
                self.data["targets"].clear()
            self.data["targets"].append(target)
        self.write()
        actions = viewer.next_actions(viewer.summarize(self.root))["actions"]
        stages = [a for a in actions if a["kind"] == "stage" and a["evidence"]["scope"] == "target"]
        self.assertEqual(len(stages), 3)
        roles = {a["evidence"]["status"]: a["evidence"]["targets"] for a in stages
                 if "program and library roles" in a["guidance"]}
        self.assertEqual(roles, {"UNVERIFIED": ["second"], "RED": ["third"]})
        graph, = [a for a in stages if a["evidence"]["stage"] == "original_program_graph"]
        self.assertIn("transitive dependencies", graph["guidance"])
        self.assertEqual(graph["evidence"]["targets"], ["native", "second", "third"])

    def test_changed_missing_or_symlinked_capture_keeps_ids(self):
        self.write()
        saved = self.capture.with_suffix(".saved")
        self.capture.rename(saved)
        def assert_id_only():
            unit, = viewer.summarize(self.root)["targets"][0]["open_units"]
            self.assertEqual(unit["id"], "original")
            self.assertIsNone(unit["source"])
        assert_id_only()
        self.capture.write_bytes(saved.read_bytes().replace(b"ldo", b"bad"))
        assert_id_only()
        self.capture.unlink()
        self.capture.symlink_to(saved)
        assert_id_only()

    def archive_report(self):
        def pin(name):
            return {"path": "/unavailable/" + name, "sha256": "d" * 64, "bytes": 32}

        target = self.data["targets"][0]
        members = []
        symbols = {"main.o": {"unit": "original"}}
        for i, name in enumerate(("a.o", "b.o", "unused.o")):
            unit = f"member-{i}"
            target["units"].append({"id": unit, "status": "GREEN"})
            symbols[f"lib.a({name})"] = {"unit": unit}
            members.append(dict(unit=unit, provider_index=i, object=pin(name),
                                archive_member=dict(index=i, member=name, bytes=32, sha256="d" * 64)))
        target["stages"][0]["evidence"]["required_units"] = 4
        record = dict(archiver="ar", indexer="index", output=pin("lib.a"))
        library = dict(record, name="lib.a", archive_members=members)
        # The first trace row depends on a later one. Selection is in archive order.
        src = dict(archive=pin("lib.a"), archive_trace=pin("why.tsv"), style="lld", original_symbols=symbols,
                   reasons=[dict(reference="lib.a(a.o)", extracted="lib.a(b.o)", symbol="second"),
                            dict(reference="main.o", extracted="lib.a(a.o)", symbol="first")],
                   selected_units=["member-0", "member-1"], unselected_units=["member-2"])
        link = dict(name="app", inputs=[dict(unit="original", object=pin("main.o"))], source_archives=[src])
        target["stages"].extend([
            dict(name="original_archive_membership", status="GREEN",
                 evidence=dict(archives=[dict(record, members=deepcopy(members))])),
            dict(name="observed_reference_link_inputs", status="GREEN", evidence=dict(programs=[library, link]))])
        return target

    def test_reference_selection_is_reported_separately_from_acceptance(self):
        target = self.archive_report()
        self.write()
        self.assertNotIn("reference_archives", viewer.summarize(self.root)["targets"][0])
        details = json.loads(self.invoke(self.root, "--details", "--json").stdout)
        self.assertEqual(details["reported_status"], "RED")
        self.assertEqual(details["targets"][0]["reference_archives"], [
            dict(program="app", archive="lib.a", members=3, selected=2,
                 unselected_members=["unused.o"], trace_style="lld")])
        text = self.invoke(self.root, "--details").stdout
        self.assertIn("lib.a  2 of 3 members selected", text)
        self.assertIn("Unselected in archive order  unused.o", text)
        target["stages"][-1]["status"] = "UNVERIFIED"
        self.data.pop("finished_epoch")
        self.write()
        self.assertNotIn("reference_archives", viewer.summarize(self.root, True)["targets"][0])

    def test_contradictory_archive_counts_or_sources_are_rejected(self):
        self.archive_report()
        for mutate in (
            lambda lib, app, src: lib["archive_members"].pop(),
            lambda lib, app, src: app["inputs"][0].update(unit="member-0"),
            lambda lib, app, src: src["archive"].update(sha256="e" * 64),
            lambda lib, app, src: src["selected_units"].reverse(),
            lambda lib, app, src: src["unselected_units"].clear(),
            lambda lib, app, src: src["reasons"].pop(),
            lambda lib, app, src: src["reasons"][1].update(reference="lib.a(b.o)"),
            lambda lib, app, src: src["original_symbols"].pop("lib.a(unused.o)"),
        ):
            data = deepcopy(self.data)
            lib, app = data["targets"][0]["stages"][-1]["evidence"]["programs"]
            mutate(lib, app, app["source_archives"][0])
            self.write(data)
            with self.subTest(mutate=mutate), self.assertRaisesRegex(ValueError, "archive selection"):
                viewer.summarize(self.root, True)

    def external_report(self):
        target = self.dynamic_report()
        capture = Path(target["capture"]["path"]).parent
        link, role, _ = [s["evidence"]["programs"][0] for s in target["stages"][-3:]]
        direct = dict(path=str(capture.parent / "build/main.o"), bytes=128, sha256="a" * 64)
        link["inputs"][0].update(object=direct)
        link["external_provider_indices"].extend([9, 10, 11])
        role["archive_trace"] = dict(path=str(capture / "units/link/why-extract.tsv"), bytes=125, sha256="b" * 64)

        def archive(name, indices, members, digest):
            pin = dict(path="/private/lib/" + name, bytes=1200 if members else 8, sha256=digest)
            return dict(original=pin, snapshot=dict(pin, path=str(capture / "native-inputs" / digest)),
                        provider_indices=indices, member_count=members)

        archives = [archive("libdl.a", [5], 0, hashlib.sha256(b"!<arch>\n").hexdigest()),
                    archive("cold.a", [9, 11], 5, "c" * 64), archive("real-lib.a", [10], 3, "d" * 64)]
        link["empty_external_archives"][0]["original"] = deepcopy(archives[0]["original"])
        path = "/private/aliases/lib.a"
        parent = path + "(a.o)"
        selections, inspected = [], {}

        def inspect(label, digest, defined, undefined):
            obj = dict(bytes=128, sha256=digest, elf_machine=62, elf_type=1, elf_class_bits=64, little_endian=True,
                       elf_flags=0, target_abi=None)
            inspected[label] = dict(object=obj, defined=defined, undefined=undefined)

        inspect("main.o", direct["sha256"], [], ["start"])
        for ordinal, origin, name, symbol, digest in ((2, parent, "b.o", "nested", "e"), (0, "main.o", "a.o", "start", "f")):
            label = path + "(" + name + ")"
            member = dict(member=name, bytes=128, member_ordinal=ordinal, data_offset=68 + 188 * ordinal,
                          sha256=digest * 64)
            selections.append(dict(trace_index=len(selections), reference=origin, extracted=label, symbol=symbol,
                                   provider_index=10, archive=path, member=member))
            inspect(label, member["sha256"], [symbol], ["nested"] if label == parent else [])
        program = dict(name="app", output=deepcopy(role["output"]), linker="link", style="lld",
                       archive_trace=deepcopy(role["archive_trace"]), verified_source_rows=0,
                       archives=archives, selections=selections, inspected=inspected)
        target["stages"].append(dict(name="observed_reference_archive_inputs", status="GREEN",
                                     evidence=dict(dependency_closure_complete=False, native_execution_qualified=False,
                                                   source_provider_ownership_complete=False, programs=[program])))
        return target

    def test_external_reasons_preserve_trace_order_and_repeated_archive_counts(self):
        target = self.external_report()
        self.write()
        key = "reference_archive_inputs"
        self.assertNotIn(key, viewer.summarize(self.root)["targets"][0])
        with patch.object(Path, "open", side_effect=AssertionError("followed recorded path")):
            summary, = viewer.external_archive_details(target, viewer.dynamic_details(target))
        details = json.loads(self.invoke(self.root, "--details", "--json").stdout)
        self.assertEqual(details["reported_status"], "RED")
        self.assertEqual(details["targets"][0][key], [summary])
        self.assertEqual((summary["archive_occurrences"], summary["member_occurrences"]), (4, 13))
        self.assertEqual(summary["archives"][1], dict(archive="cold.a", member_count=5, provider_indices=[9, 11]))
        self.assertEqual(summary["archives"][2]["archive"], "real-lib.a")
        self.assertEqual(summary["selections"][0], dict(trace_index=0, reference="lib.a(a.o)", symbol="nested",
                         provider_index=10, archive="lib.a", member="b.o", member_ordinal=2))
        self.assertNotIn("/", json.dumps(summary))
        text = self.invoke(self.root, "--details").stdout
        self.assertNotIn("/private", text)
        self.assertLess(text.index("lib.a(a.o) needs nested"), text.index("main.o needs start"))
        self.assertIn("provider 10, member ordinal 2", text)
        self.assertIn(summary["scope"], text)
        target["stages"][-1]["status"] = "RED"
        self.write()
        self.assertNotIn(key, viewer.summarize(self.root, True)["targets"][0])

    def test_external_reasons_reject_inconsistent_saved_evidence(self):
        target = self.external_report()
        dynamic = viewer.dynamic_details(target)
        for change in (
            lambda p: p.update(linker="other"),
            lambda p: p.update(style="gnu"),
            lambda p: p["output"].update(bytes=True),
            lambda p: p["archive_trace"].update(sha256="a" * 64),
            lambda p: p.update(verified_source_rows=1),
            lambda p: p["archives"][0].update(member_count=1),
            lambda p: p["archives"][1].update(provider_indices=[1]),
            lambda p: p["archives"][1].update(provider_indices=[7]),
            lambda p: p["archives"][1].update(provider_indices=[9, 10]),
            lambda p: p["archives"][1]["snapshot"].update(path="/other"),
            lambda p: p["archives"][2].update(member_count=2),
            lambda p: p["selections"].reverse(),
            lambda p: p["selections"][0].update(provider_index=9),
            lambda p: p["selections"][0].update(symbol="start"),
            lambda p: p["selections"][0].update(reference="main.o"),
            lambda p: p["selections"][0].update(trace_index=False),
            lambda p: p["selections"][0]["member"].update(member_ordinal=0),
            lambda p: p["selections"][0]["member"].update(data_offset=1198),
            lambda p: p["selections"][0]["member"].update(member="b.o\nunsafe"),
            lambda p: p["inspected"]["main.o"]["object"].update(bytes=129),
            lambda p: p["inspected"]["main.o"]["object"].update(elf_flags=4),
            lambda p: p["inspected"]["main.o"]["defined"].append("nested"),
            lambda p: p["inspected"].pop("main.o"),
        ):
            clone = deepcopy(target)
            change(clone["stages"][-1]["evidence"]["programs"][0])
            with self.subTest(change=change), self.assertRaises(ValueError):
                viewer.external_archive_details(clone, dynamic)
        target["stages"][-1]["evidence"]["source_provider_ownership_complete"] = True
        self.write()
        self.assertEqual(self.invoke(self.report, "--json", "--details").returncode, 2)

    def dynamic_report(self):
        target = self.data["targets"][0]
        base = "/private/run/" + hashlib.sha256(b"native").hexdigest() + "/source-product"
        target["capture"]["path"] = base + "/capture/report.json"
        target["requested_target"] = "x86_64-unknown-none"
        loader = "ld-linux-x86-64.so.2"
        interpreter = "/lib64/" + loader

        def pin(path, digest):
            return dict(path=path, sha256=digest * 64, bytes=1200)

        def shared(name, digest, indices, needed):
            return dict(soname=name, elf_machine=62, elf_flags=0, provider_indices=indices, needed=needed,
                        interpreter=interpreter if name == "libc.so.6" else None,
                        original=pin("/private/system/" + name, digest),
                        snapshot=pin(base + "/capture/native-inputs/" + digest * 64, digest))

        program = dict(name="app", linker="link", output=pin(base + "/build/app", "1"))
        link = dict(program, dependency_trace=pin(base + "/capture/units/link/link.d", "2"),
                    inputs=[dict(provider_index=1, unit="app:0")], external_provider_indices=[0, 2, 3, 4, 5, 6, 7, 8],
                    empty_external_archives=[dict(provider_index=5)])
        program.update(interpreter=interpreter, needed=["libm.so.6", "libc.so.6"])
        role = dict(program, kind="program", format="elf_pie", elf_machine=62, elf_flags=0,
                    linked_units=["app:0"])
        inputs = dict(program,
                      reached=[shared(loader, "3", [6, 8], []), shared("libm.so.6", "4", [2], ["libc.so.6", loader]),
                               shared("libc.so.6", "5", [4], [loader, "extra.so"]),
                               shared("extra.so", "6", [3], ["libc.so.6"])],
                      other_shared_inputs=[shared("libgcc_s.so.1", "7", [0], ["libc.so.6"]),
                                           shared("libmvec.so.1", "8", [7], ["libm.so.6"])])
        for key, item in (("link_inputs", link), ("output_roles", role), ("dynamic_inputs", inputs)):
            evidence = dict(dependency_closure_complete=False, native_execution_qualified=False,
                            programs=[deepcopy(item)])
            if key != "dynamic_inputs":
                evidence["complete_olangc_artifact"] = False
            target["stages"].append(dict(name="observed_reference_" + key, status="GREEN", evidence=evidence))
        return target

    def test_saved_dynamic_names_preserve_needed_order_cycles_and_provider_occurrences(self):
        target = self.dynamic_report()
        self.write()
        key = "reference_dynamic_inputs"
        self.assertNotIn(key, viewer.summarize(self.root)["targets"][0])
        with patch.object(Path, "open", side_effect=AssertionError("opened a saved path")):
            graph, = viewer.dynamic_details(target)
        result = self.invoke(self.root, "--details", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        details = json.loads(result.stdout)
        self.assertEqual(details["reported_status"], "RED")
        self.assertEqual(details["targets"][0][key], [graph])
        self.assertEqual(graph["interpreter"], "ld-linux-x86-64.so.2")
        self.assertEqual(graph["needed"], ["libm.so.6", "libc.so.6"])
        self.assertEqual([s["provider_indices"] for s in graph["reached"]], [[6, 8], [2], [4], [3]])
        self.assertEqual(graph["reached"][-1]["needed"], ["libc.so.6"])
        self.assertEqual([s["soname"] for s in graph["other_shared_inputs"]], ["libgcc_s.so.1", "libmvec.so.1"])
        self.assertNotIn("/", json.dumps(graph))
        text = self.invoke(self.root, "--details").stdout
        self.assertNotIn("/private", text)
        for phrase in ("NEEDED  libm.so.6, libc.so.6", "provider indices [6, 8]",
                       "Other shared input  libgcc_s.so.1", "Loader selection and provider closure remain unverified"):
            self.assertIn(phrase, text)
        for stage in target["stages"][-3:]:
            stage["evidence"]["programs"][0]["name"] = "My app\nsecond line"
        self.write()
        self.assertIn(r"My app\nsecond line", self.invoke(self.root, "--details").stdout)
        target["stages"][-1]["status"] = "UNVERIFIED"
        self.write()
        self.assertNotIn(key, viewer.summarize(self.root, True)["targets"][0])

    def test_dynamic_details_reject_crossed_and_contradictory_saved_claims(self):
        target = self.dynamic_report()
        with self.assertRaises(ValueError):
            viewer.dynamic_details(dict(target, requested_target="aarch64-unknown-none"))
        for change in (
            lambda l, r, d: l.update(linker="other"),
            lambda l, r, d: r.update(interpreter="/lib64/other"),
            lambda l, r, d: r["needed"].reverse(),
            lambda l, r, d: r["output"].update(bytes=True),
            lambda l, r, d: l["external_provider_indices"].reverse(),
            lambda l, r, d: l.update(inputs=[], external_provider_indices=list(range(9))),
            lambda l, r, d: r.update(linked_units=["different:0"]),
            lambda l, r, d: d.update(name="other"),
            lambda l, r, d: d["reached"][0].update(provider_indices=[1]),
            lambda l, r, d: d["reached"][0].update(provider_indices=[5]),
            lambda l, r, d: d["reached"][0].update(provider_indices=[6, 6]),
            lambda l, r, d: d["reached"][0].update(provider_indices=[8, 6]),
            lambda l, r, d: d["reached"][0].update(provider_indices=[False]),
            lambda l, r, d: d["other_shared_inputs"][0].update(provider_indices=[6]),
            lambda l, r, d: d["other_shared_inputs"].reverse(),
            lambda l, r, d: d["other_shared_inputs"][0].update(soname="libc.so.6"),
            lambda l, r, d: d["other_shared_inputs"][0].update(needed=["x\nunsafe"]),
            lambda l, r, d: d["other_shared_inputs"][0]["snapshot"].update(path="/other"),
            lambda l, r, d: d["reached"][0]["original"].update(sha256="b" * 64),
            lambda l, r, d: d["reached"][0].update(elf_machine=183),
            lambda l, r, d: d["reached"][1].update(elf_flags=False),
            lambda l, r, d: d["reached"][2].update(needed=["absent.so"]),
            lambda l, r, d: d["reached"][2].update(needed=["../unsafe"]),
            lambda l, r, d: d["reached"].reverse(),
            lambda l, r, d: d["other_shared_inputs"].append(d["reached"].pop()),
        ):
            clone = deepcopy(target)
            change(*(s["evidence"]["programs"][0] for s in clone["stages"][-3:]))
            with self.subTest(change=change), self.assertRaises(ValueError):
                viewer.dynamic_details(clone)
        target["stages"][-1]["evidence"]["dependency_closure_complete"] = True
        self.write()
        self.assertEqual(self.invoke(self.report, "--json", "--details").returncode, 2)

    def save_lowering(self, modify=lambda inventory: None):
        target = self.data["targets"][0]
        target["requested_target"] = "x86_64-unknown-none"
        data = {"schema": "ocore-runtime-lowering-v1", "name": "local", "requested_target": target["requested_target"],
                "capture_sha256": target["capture"]["sha256"], "nonlocal_control_inventory": {
                    "schema": "ocore-native-nonlocal-control-inventory-v1", "module_count": 1,
                    "call_site_count": 3, "unresolved_call_site_count": 1, "failures": [],
                    "admitted": False, "provider_qualified": False, "control_closure_complete": False,
                    "modules": [{"unit": "original", "has_nonlocal_effects": True, "call_site_count": 3,
                                 "unresolved_call_site_count": 1}],
                    "calls": [{"unit": "original", "site": {"instruction": i}, "candidate_unit": provider,
                               "symbol": symbol} for i, (provider, symbol) in enumerate(
                                   [("original", "save"), (None, "resume"), (None, None)])]}}
        modify(data["nonlocal_control_inventory"])
        raw = json.dumps(data).encode()
        file = self.capture.parents[1] / "lowered/coverage.json"
        file.parent.mkdir(exist_ok=True)
        file.write_bytes(raw)
        target["lowering"] = {"path": "/untrusted/coverage", "bytes": len(raw),
                              "sha256": hashlib.sha256(raw).hexdigest()}
        self.write()
        return file

    def test_callback_argument_positions_preserve_unknowns_and_older_bindings(self):
        path = self.save_lowering()
        coverage = json.loads(path.read_bytes())
        info = coverage["nonlocal_control_inventory"]
        digest = "1" * 64
        info["source_inventory_complete"] = True
        unit = '["local","original"]'
        info["modules"][0].update(unit=unit, module_file_sha256=digest)

        def identity(index, symbol):
            return dict(unit=unit, module_file_sha256=digest, function_index=index, symbol=symbol)

        receiver, caller, target = identity(0, "receiver"), identity(1, "caller"), identity(2, "target")
        for i, call in enumerate(info["calls"]):
            call.update(unit=unit, site=dict(instruction=i, block=0, kind="call", caller_function_index=int(i == 0)),
                        same_module_effective_returns_twice=i == 1)
        direct, _, indirect = info["calls"]
        direct.update(candidate_unit=unit, candidate_function_index=0, symbol="receiver", candidate_returns_twice=False)
        pointer = dict(kind="pointer", address_space=0)
        literal, value = dict(kind="symbol", name="target"), dict(kind="value", id=23)
        functions = [dict(symbol=row["symbol"], function_index=i, definition_present=True, linkage="internal",
                          call_sites=[], canonical_signature=dict(params=[pointer, pointer]))
                     for i, row in enumerate([receiver, caller, target])]
        functions[0]["linkage"] = "external"
        callee = dict(kind="value", id=5)
        functions[0]["call_sites"].append(dict(site=indirect["site"], callee=dict(kind="non_direct_unresolved"),
                                               original_callee_operand=callee,
                                               same_module_effective_returns_twice=False,
                                               original_arguments=[value, dict(kind="null"), literal, value]))
        functions[1]["call_sites"].append(dict(site=direct["site"], same_module_effective_returns_twice=False,
                                               callee=dict(kind="direct_function", symbol="receiver"),
                                               original_arguments=[value, literal]))
        requirements = dict(unit_id="original", module_file_sha256=digest, functions=functions)
        coverage["units"] = [dict(id="original", nonlocal_control_requirements=requirements)]
        coverage["required_lowering_unit_count"] = 1
        edge = dict(caller=caller, receiver=receiver, site=direct["site"], parameter=1,
                    origin=dict(local_function_index=2), receiver_contract_sha256=digest)
        binding = dict(parameter=1, contract_sha256=digest, edges=[edge], targets=[target])
        site = dict(caller=receiver, site=indirect["site"], failure=None, binding=binding)
        encoded = json.dumps([[unit, digest]], separators=(",", ":")).encode()
        receipt = dict(schema="ocore-native-nonlocal-callback-bindings-v1", admitted=False,
                       control_closure_complete=False, provider_qualified=False, supplied_modules_intact=True,
                       sites=[site], ordered_module_identities_sha256=hashlib.sha256(encoded).hexdigest())
        coverage["nonlocal_callback_bindings"] = receipt

        def view():
            raw = json.dumps(coverage).encode()
            path.write_bytes(raw)
            self.data["targets"][0]["lowering"].update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            self.write()
            controls = viewer.summarize(self.root, True)["targets"][0]["nonlocal_control"]
            return controls["callbacks"]

        self.assertIsNone(view()["sites"][0]["argument_origins"])
        self.assertIn("origins were not recorded", self.invoke(self.root, "--details").stdout)
        origins = [dict(forwarded_parameter=0), None, dict(local_function_index=2), dict(forwarded_parameter=0)]
        binding["argument_origins"] = origins
        shown = view()
        self.assertEqual(shown["sites"][0]["argument_origins"], origins)
        self.assertFalse(shown["admitted"] or shown["independently_verified"])
        self.assertIn("parameter 0, unknown, local function 2, parameter 0", self.invoke(self.root, "--details").stdout)
        for row, key, altered in (
            (receipt, "ordered_module_identities_sha256", "a" * 64),
            (receipt, "supplied_modules_intact", False), (receipt, "provider_qualified", True),
            (coverage["units"][0], "nonlocal_control_requirements", None), (coverage, "units", []),
            (coverage, "required_lowering_unit_count", 2), (functions[2], "function_index", 999),
            (receipt, "sites", []), (receipt, "sites", [site, site]), (target, "module_file_sha256", "a" * 64),
            (binding, "argument_origins", None), (binding, "argument_origins", [dict(forwarded_parameter=False)]),
            (binding, "argument_origins", origins[:-1]), (edge, "site", dict(direct["site"], instruction=999)),
            (origins[0], "forwarded_parameter", 2), (origins[2], "local_function_index", 999),
            (origins[0], "forwarded_parameter", 1), (callee, "id", 23), (value, "id", True),
            (functions[0], "linkage", "internal"), (pointer, "address_space", False),
            (direct, "candidate_returns_twice", True), (direct, "same_module_effective_returns_twice", True),
            (functions[2], "symbol", "other"), (functions[2], "linkage", "external"),
            (binding, "edges", [edge, edge]), (edge, "origin", dict(local_function_index=1)),
            (binding, "parameter", 0), (binding, "targets", []), (site, "failure", "contradiction")):
            old, row[key] = row[key], altered
            with self.subTest(key=key), self.assertRaises(ValueError):
                view()
            row[key] = old
        # A second call from the receiver to itself requires a matching
        # incoming edge, and cannot be used to create a forwarding cycle.
        second = dict(direct, site=dict(direct["site"], caller_function_index=0, instruction=3))
        info["calls"].append(second)
        info["call_site_count"] = info["modules"][0]["call_site_count"] = 4
        local = dict(functions[1]["call_sites"][0], site=second["site"])
        functions[0]["call_sites"].append(local)
        with self.assertRaises(ValueError):
            view()
        extra = dict(edge, caller=receiver, site=second["site"])
        binding["edges"].append(extra)
        self.assertEqual(view()["sites"][0]["incoming_edges"], 2)
        extra["receiver_contract_sha256"] = "c" * 64
        with self.assertRaises(ValueError):
            view()
        extra.update(receiver_contract_sha256=digest, origin=dict(forwarded_parameter=1))
        local["original_arguments"] = [value, callee]
        with self.assertRaises(ValueError):
            view()
        site.update(failure="no candidate", binding=None)
        receipt["supplied_modules_intact"] = False
        self.assertEqual(view()["sites"][0]["failure"], "no candidate")

    def save_noreturn(self, modify=lambda unit: None, *, excluded=False):
        # There need be no returns_twice inventory at all. The three views of
        # a direct call (site, local callee and declaration) have distinct roles.
        path = self.save_lowering()
        c = json.loads(path.read_bytes())
        del c["nonlocal_control_inventory"]
        target = self.data["targets"][0]
        module, source = "1"*64, "2"*64
        target["units"][0].update(claimed_module=dict(bytes=300, sha256=module), module=dict(bytes=300, sha256=module),
                                  original_inputs=[dict(bytes=200, sha256=source)])
        ordinary = dict(returns_twice=False)
        terminal = dict(ordinary, noreturn=True)
        functions = [dict(function_index=i, symbol=name, definition_present=i == 0,
                          raw_declaration_effects=terminal if i < 2 else ordinary, call_sites=[])
                     for i, name in enumerate(("throw", "fatal", "other"))]
        for block, (callee, kind, raw) in enumerate([(1, "call", ordinary), (2, "call", terminal),
                                                     (None, "invoke", terminal), (1, "invoke", None)]):
            dest = functions[callee] if callee else None
            functions[0]["call_sites"].append(dict(
                site=dict(caller_function_index=0, block=block, kind=kind, instruction=4 if kind == "call" else None),
                callee=(dict(kind="direct_function", symbol=dest["symbol"], function_index=callee,
                             definition_present=False) if dest else dict(kind="non_direct_unresolved")),
                original_callee_operand=(dict(kind="symbol", name=dest["symbol"]) if dest else dict(kind="value", id=1)),
                raw_site_effects=raw, raw_direct_declaration_effects=dest["raw_declaration_effects"] if dest else None,
                same_module_effective_returns_twice=False))
        platform = dict(triple="x86_64-unknown-linux-gnu", data_layout="test")
        req = dict(schema="ocore-native-control-requirements-v1", unit_id="original",
                   module_file_sha256=module, input_sha256=source, source_target=platform,
                   has_nonlocal_effects=False, function_count=3, call_site_count=4, unresolved_call_site_count=1,
                   functions=functions, provider_qualified=False, library_exposure_admitted=False,
                   rust_ovalue_boundary_qualified=False, frame_or_assembly_proof_included=False)
        unit = dict(id="original", verified=True, required_for_lowering=True, nonlocal_control_requirements=req,
                    input=dict(sha256=source, bytes=200, target_triple=platform["triple"], data_layout="test"),
                    module=dict(sha256=module,
                    target=platform, provenance=dict(source_function_count=3, input_sha256=source)))
        unit["source_action_contract"] = dict(capture=dict(report=target["capture"]), original_unit=dict(id="original"),
            original_llvm=unit["input"], consumed_llvm=unit["input"], imported_target=platform,
            imported_mir=target["units"][0]["module"])
        c.update(required_lowering_unit_count=1, captured_unit_count=1, non_lowering_units=[], units=[unit])
        c = json.loads(json.dumps(c))  # Break shared dictionaries for one-sided mutations.
        modify(c["units"][0])
        if excluded:
            c.update(captured_unit_count=2, non_lowering_units=[dict(unit_id="probe")])
            c["units"].insert(0, dict(id="probe", verified=False, required_for_lowering=False))
        data = json.dumps(c).encode()
        path.write_bytes(data)
        target["lowering"].update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        self.write()
        return path

    def test_noreturn_records_keep_declarations_definitions_and_sites_distinct(self):
        path = self.save_noreturn()
        self.assertNotIn("raw_noreturn", viewer.summarize(self.report)["targets"][0])
        result = json.loads(self.invoke(self.report, "--details", "--json").stdout)
        info = result["targets"][0]["raw_noreturn"]
        self.assertEqual(info["counts"], dict(declaration=1, definition=1, call=1, invoke=1))
        self.assertEqual((info["matched"], info["omitted"], info["units"]), (4, 0, 1))
        self.assertEqual(self.root / info["record"], path)
        self.assertEqual(info["record_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(result["reported_status"], "RED")
        for example in info["examples"]:
            self.assertEqual(example["source"], "ldo.c")
            item = json.loads(path.read_bytes())
            for key in example["pointer"][1:].split("/"):
                item = item[int(key) if key.isdigit() else key]
            self.assertIs(item["noreturn"], True)
        for trace, origins in [("fatal", ["declaration"]), ("other", ["call"]),
                               ("throw", ["definition", "call", "invoke"]), ("unknown", [])]:
            target = json.loads(self.invoke(self.root, "--trace", trace, "--json").stdout)["targets"][0]
            raw = target["raw_noreturn"]
            self.assertEqual(raw["counts"], info["counts"])
            self.assertEqual(raw["matched"], len(origins))
            self.assertEqual([r["origin"] for r in raw["examples"]], origins)
        text = self.invoke(self.root, "--details").stdout
        self.assertIn("throw block 1 instruction 4 to other", text)
        self.assertIn("throw block 2 terminator to (indirect)", text)
        self.assertIn("No transfer or provider inferred", text)
        self.assertNotIn("/untrusted", text)
        self.save_noreturn(excluded=True)
        raw = viewer.summarize(self.report, True)["targets"][0]["raw_noreturn"]
        self.assertEqual((raw["units"], raw["excluded_units"]), (1, 1))
        self.assertTrue(all(x["pointer"].startswith("/units/1/") for x in raw["examples"]))
        self.data["targets"][0]["units"].append(dict(id="missing-original-rule:unbuilt", status="RED",
            diagnostic="original recipe requires this implementation even though capture omitted it"))
        self.write()
        self.assertEqual(viewer.summarize(self.report, True)["targets"][0]["raw_noreturn"], raw)
        self.save_noreturn(lambda u: u.update(verified=False))
        self.assertFalse(viewer.summarize(self.report, True)["targets"][0]["raw_noreturn"]["available"])
        path.write_bytes(b"{}")
        self.assertNotIn("raw_noreturn", viewer.summarize(self.report, True)["targets"][0])

    def test_noreturn_limits_examples_without_truncating_totals(self):
        def many(unit):
            req = unit["nonlocal_control_requirements"]
            fn = req["functions"][0]
            fn["symbol"] = "long\n" + "x"*1000
            for block in range(4, 24):
                item = deepcopy(fn["call_sites"][1])
                item["site"]["block"] = block
                fn["call_sites"].append(item)
            req["call_site_count"] = 24

        self.save_noreturn(many)
        raw = viewer.summarize(self.report, True)["targets"][0]["raw_noreturn"]
        self.assertEqual((len(raw["examples"]), raw["matched"], raw["omitted"]), (6, 24, 18))
        self.assertNotIn("x"*65, json.dumps(raw))
        self.assertNotIn("long\n", self.invoke(self.root, "--details").stdout)

    def test_noreturn_contradictions_rejected_even_when_re_pinned(self):
        for change in (
            lambda u, r, f, c: u.update(verified=1),
            lambda u, r, f, c: u.update(required_for_lowering=False),
            lambda u, r, f, c: u["source_action_contract"]["imported_mir"].update(bytes=1),
            lambda u, r, f, c: u["source_action_contract"]["capture"]["report"].update(sha256="f"*64),
            lambda u, r, f, c: u["input"].update(bytes=True),
            lambda u, r, f, c: u["input"].update(data_layout="other"),
            lambda u, r, f, c: u["module"]["provenance"].update(input_sha256="0"*64),
            lambda u, r, f, c: r.update(module_file_sha256="0"*64),
            lambda u, r, f, c: r.update(unit_id="foreign"),
            lambda u, r, f, c: r.update(function_count=3.0),
            lambda u, r, f, c: r.update(unresolved_call_site_count=True),
            lambda u, r, f, c: r.update(provider_qualified=True),
            lambda u, r, f, c: f[1]["raw_declaration_effects"].update(noreturn=1),
            lambda u, r, f, c: f[1].update(definition_present=0),
            lambda u, r, f, c: c[0]["site"].update(block=False),
            lambda u, r, f, c: c[1].update(site=c[0]["site"]),
            lambda u, r, f, c: c[1]["raw_site_effects"].update(noreturn="true"),
            lambda u, r, f, c: c[1]["raw_site_effects"].update(restore=True),
            lambda u, r, f, c: c[2]["site"].update(instruction=0),
            lambda u, r, f, c: c[2]["original_callee_operand"].update(kind="unknown"),
            lambda u, r, f, c: c[2]["callee"].update(function_index=1),
            lambda u, r, f, c: c[3].update(raw_site_effects=dict(returns_twice=False)),
            lambda u, r, f, c: (c[2]["raw_site_effects"].update(returns_twice=True),
                                c[2].update(same_module_effective_returns_twice=True), r.update(has_nonlocal_effects=True)),
            lambda u, r, f, c: c[3]["site"].update(kind="call"),
            lambda u, r, f, c: c[0]["callee"].update(function_index=2),
            lambda u, r, f, c: c[0]["raw_direct_declaration_effects"].pop("noreturn"),
            lambda u, r, f, c: c[0]["original_callee_operand"].update(name="foreign"),
            lambda u, r, f, c: c[1].update(same_module_effective_returns_twice=True),
        ):
            def modify(unit):
                req = unit["nonlocal_control_requirements"]
                fns = req["functions"]
                change(unit, req, fns, fns[0]["call_sites"])
            self.save_noreturn(modify)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "noreturn"):
                viewer.summarize(self.root, True)

    def test_details_include_only_local_nonlocal_counts(self):
        path = self.save_lowering()
        self.assertNotIn("nonlocal_control", viewer.summarize(self.root)["targets"][0])
        info = json.loads(self.invoke(self.root, "--details", "--json").stdout)["targets"][0]["nonlocal_control"]
        self.assertEqual(info, {"available": True, "admitted": False, "modules": 1, "calls": 3,
                                "unresolved_before_linking": 1, "affected_units": ["original"],
                                "affected_sources": {}, "inventory_failures": 0, "relevant_calls": 3, "incoming_candidates": 0,
                                "calls_without_candidate": 2, "symbols_without_candidate": ["resume"]})
        self.assertIn("3 calls, 1 unresolved", self.invoke(self.root, "--details").stdout)
        saved = path.with_suffix(".saved")
        path.rename(saved)
        for change in (lambda: None, lambda: path.symlink_to(saved), lambda: path.write_bytes(b"{}")):
            path.unlink(missing_ok=True)
            change()
            view = viewer.summarize(self.root, True)
            self.assertEqual(view["reported_status"], "RED")
            self.assertFalse(view["targets"][0]["nonlocal_control"]["available"])

        for component in ("local", "foreign"):
            key = json.dumps([component, "original"], separators=(",", ":"))
            def change_component(inv):
                inv["modules"][0]["unit"] = key
                for call in inv["calls"]:
                    call["unit"] = key
                    if call["candidate_unit"]:
                        call["candidate_unit"] = key
            self.save_lowering(change_component)
            info = viewer.summarize(self.root, True)["targets"][0]["nonlocal_control"]
            self.assertEqual(info["affected_sources"], {key: "ldo.c"} if component == "local" else {})

    def save_frames(self, change=lambda coverage: None, *, historical=False):
        path = self.with_paths()
        c = json.loads(path.read_bytes())
        version = 1 if historical else 2
        schema = f"ocore-native-nonlocal-frame-evidence-v{version}"
        c.update(output_kind="obj", nonlocal_frame_evidence_schema=schema, module_set_complete=False,
                 native_execution_qualified=False, artifact_complete=False, runtime_complete=False, link_performed=False,
                 unit_lowering_complete=False, lowering_complete=False, symbol_closure_complete=False,
                 provider_admission_complete=False, dependency_closure_complete=False,
                 native_module_dependency_closure_complete=False)
        c["nonlocal_control_inventory"]["provider_admission_complete"] = False
        c["nonlocal_control_inventory"]["modules"][0]["module_file_sha256"] = "a" * 64
        closed = dict(provider_qualified=False, library_exposure_admitted=False)
        location = dict(block=0, instruction=1)
        source = dict(triple="x86_64-unknown-linux-gnu")
        provider = dict(symbol="resume", function_index=1, original_definition_present=False)
        effective = [dict(caller_function_index=0, **location)]
        declarations = [dict(symbol="protected", function_index=0, definition_present=True),
                        dict(symbol="resume", function_index=1, definition_present=False)]
        req = dict(unit_id="original", module_file_sha256="a" * 64, input_sha256="b" * 64, source_target=source,
                   has_nonlocal_effects=True, frame_or_assembly_proof_included=False, functions=declarations,
                   rust_ovalue_boundary_qualified=False, returns_twice_provider_requirements=[
                       dict(provider, status="unmet", effective_local_sites=effective)], **closed)
        site = dict(callee="resume", callee_function_index=1, stack_restore_after_resume=True,
                    result_capture_after_resume=True, **location)
        caller = dict(function_index=0, function="protected", call_sites=[site])
        if not historical:
            site.update(arguments=[dict(kind="value", id=9), dict(kind="int", ty=1, bits="1")],
                        signature=dict(params=[0, 1], return_storage=None, variadic=False),
                        argument_origins=[dict(kind="fixed_original_alloca", value=9, allocation=3,
                                               allocation_offset=8, offset_from_fp=-40), dict(kind="unknown")])
            caller.update(fixed_frame_bytes=48, regions=[
                dict(role="ssa_spill", value=3, ty=0, offset_from_fp=-8, bytes=8, alignment=8),
                dict(role="ssa_spill", value=9, ty=0, offset_from_fp=-16, bytes=8, alignment=8),
                dict(role="fixed_original_alloca", value=3, ty=0, offset_from_fp=-48, bytes=32, alignment=8)])
            declarations[0]["call_sites"] = [dict(
                site=dict(kind="call", caller_function_index=0, **location),
                callee=dict(kind="direct_function", symbol="resume", function_index=1),
                canonical_signature=dict(params=[dict(kind="pointer", address_space=0), dict(kind="int", bits=64)],
                                         return_storage=None, variadic=False),
                original_arguments=deepcopy(site["arguments"]), same_module_effective_returns_twice=True)]
        mapping = dict(target=c["requested_target"], module_sha256="c" * 64, input_sha256="b" * 64,
                       assembly_sha256="d" * 64, assembly_bytes=456)
        report = dict(format=f"ocore-native-nonlocal-frame-v{version}", source_target=source, has_nonlocal_effects=True,
                      functions=[caller],
                      original_provider_obligations=[dict(provider, effective_sites=effective, **closed)], **mapping, **closed)
        frame = dict(schema=schema, report=report, object_bytes=123, object_sha256="e" * 64,
                     unit_id="original", module_file_sha256="a" * 64, rust_ovalue_boundary_qualified=False,
                     runtime_accepted=False, control_closure_complete=False, **closed)
        receipt = dict(format="ocore-independent-object-reproduction-v1", target=c["requested_target"],
                       assembly_map=dict(format="ocore-native-assembly-map-v1", **mapping), module_sha256="a" * 64,
                       frontend_target_and_profiles=source, assembly_sha256="d" * 64, supplied_object_sha256="e" * 64,
                       reproduced_object_sha256="e" * 64, assembler_stable=True, assembler_correctness_qualified=False,
                       status=0, exact_byte_identity=True, input_files_match_verified_bytes=True,
                       assembler_shared_library_closure_qualified=False, native_execution_qualified=False)
        c["units"] = [dict(id="original", verified=True, lowered=False, input=dict(sha256="b" * 64),
                           module=dict(sha256="a" * 64, target=source), object=dict(sha256="e" * 64, bytes=123),
                           nonlocal_control_requirements=req, nonlocal_frame_evidence=frame,
                           independent_object_reproduction=receipt)]
        change(c)
        raw = json.dumps(c).encode()
        path.write_bytes(raw)
        self.data["targets"][0]["lowering"].update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        self.write()

    def test_buffer_summary_binds_both_direct_calls_to_the_frame(self):
        origin = dict(kind="fixed_original_alloca", allocation=3, value=9, allocation_offset=8, offset_from_fp=-40)
        transport = dict(param=0, leaf=0, location={"Register": "rdi"})
        save = dict(function_index=0, block=0, state_parameter=0, slot=7, previous=8, publish_instruction=7,
                    call_instruction=9, callee_function_index=1, origin=deepcopy(origin), allocation_bytes=32)
        stop = dict(function_index=2, guard_block=0, state_parameter=0, slot=2, load_instruction=1,
                    loaded=3, block=1, status_parameter=1, status_offset=24, call_instruction=3,
                    argument=6, callee_function_index=3, integer_bits="1")
        row = dict(state_field_offset=88, publication=save, terminal=stop, buffer_transport=deepcopy(transport),
                   live_handler_proved=False, provider_qualified=False)
        site = dict(block=0, instruction=9, callee="resume", argument_origins=[origin],
                    abi_plan=dict(args=[transport]))
        region = dict(role="fixed_original_alloca", value=3, bytes=32)
        frames = [dict(function_index=0, call_sites=[site], regions=[region])]
        names = ["publish", "resume", "throw", "jump"]
        declarations = {name: dict(function_index=i, symbol=name, definition_present=(i % 2 == 0))
                        for i, name in enumerate(names)}
        for i, block, instruction in ((0, 0, 9), (2, 1, 3)):
            effects = dict(returns_twice=i == 0)
            if i:
                effects["noreturn"] = True
            declarations[names[i]]["call_sites"] = [dict(
                site=dict(caller_function_index=i, block=block, instruction=instruction, kind="call"),
                callee=dict(kind="direct_function", function_index=i + 1, symbol=names[i + 1]),
                same_module_effective_returns_twice=(i == 0), raw_site_effects=effects,
                raw_direct_declaration_effects=deepcopy(effects))]
        ptr, word = dict(kind="pointer", address_space=0), dict(kind="int", bits=32)
        for i, name in enumerate(names):
            declarations[name].update(source_abi={"target_cpu": "generic"},
                                      canonical_signature=dict(params=[ptr, dict(kind="int", bits=8)]))
        for i in (0, 2):
            sig = dict(abi="c", variadic=False, return_storage=None, params=[ptr] if i == 0 else [ptr, word],
                       result=word if i == 0 else dict(kind="void"))
            call, = declarations[names[i]]["call_sites"]
            declarations[names[i + 1]].update(linkage="external", canonical_signature=sig,
                                              raw_declaration_effects=deepcopy(call["raw_site_effects"]))
            call.update(canonical_signature=deepcopy(sig))
            call["callee"]["definition_present"] = False
        throw, = declarations["throw"]["call_sites"]
        throw["original_arguments"] = [dict(kind="value", id=6), dict(kind="int", ty=14, bits="1")]
        self.assertEqual(viewer.buffer_details([row], frames, declarations), [
            dict(publisher="publish", save="resume", caller="throw", terminal="jump",
                 state_field_offset=88, buffer_offset=8, status_offset=24, allocation_bytes=32,
                 live_handler_proved=False, provider_qualified=False)])
        with self.assertRaises(ValueError):
            viewer.buffer_details([row, row], frames, declarations)
        for target, key, value in [
            (row, "state_field_offset", False), (row, "live_handler_proved", True),
            (row, "provider_qualified", True), (row["buffer_transport"], "leaf", False),
            (save, "allocation_bytes", 64), (save, "publish_instruction", 9),
            (save["origin"], "allocation", 4), (save, "callee_function_index", 3),
            (stop, "load_instruction", True), (stop, "integer_bits", "2"), (stop, "argument", 5),
            (stop, "status_offset", 8), (stop, "status_offset", 32), (stop, "guard_block", 1),
            (throw["site"], "block", True), (throw["site"], "instruction", 3.0),
            (throw["canonical_signature"], "variadic", True), (throw["callee"], "definition_present", True),
            (save, "state_parameter", 2), (stop, "status_parameter", 3), (row, "state_field_offset", 2**63),
            (stop, "loaded", 6), (save, "previous", 7),
            (throw["raw_site_effects"], "noreturn", False), (throw["callee"], "symbol", "resume"),
        ]:
            before = target[key]
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                target[key] = value
                viewer.buffer_details([row], frames, declarations)
            target[key] = before

    def test_buffer_receipts_require_matching_v2_frames(self):
        def add(c):
            c["units"][0]["nonlocal_buffer_candidates"] = []
        self.save_frames(add)
        view = viewer.summarize(self.root, True)
        unit, = view["targets"][0]["nonlocal_control"]["frame_evidence"]["units"]
        self.assertEqual(unit["buffer_candidates"], [])
        self.save_frames(add, historical=True)
        with self.assertRaisesRegex(ValueError, "unmatched nonlocal buffer"):
            viewer.summarize(self.root, True)

    def test_frames_show_reported_object_and_open_provider_separately_from_admission(self):
        self.save_frames()
        view = json.loads(self.invoke(self.root, "--trace", "entry", "--json").stdout)
        self.assertEqual(view["reported_status"], "RED")
        frames = view["targets"][0]["nonlocal_control"]["frame_evidence"]
        self.assertFalse(frames["control_closure_complete"])
        record, = frames["units"]
        self.assertEqual((record["source"], record["frame_functions"], record["resume_sites"],
                          record["unqualified_providers"]), ("ldo.c", ["protected"], 1, ["resume"]))
        self.assertEqual(frames["schema"], viewer.FRAME_SCHEMA)
        self.assertEqual(record["argument_sites"], [dict(
            function="protected", block=0, instruction=1, callee="resume",
            argument_origins=[dict(kind="fixed_original_alloca", value=9, allocation=3,
                                   allocation_offset=8, offset_from_fp=-40), dict(kind="unknown")])])
        human = self.invoke(self.root, "--details").stdout
        self.assertIn("Reported object match (123 bytes)", human)
        self.assertIn("Reported frame arguments  protected block 0 instruction 1 to resume", human)
        self.assertIn("%9 from allocation %3 + 8 bytes (FP-40), unknown", human)
        self.assertIn("Unqualified returns_twice providers  resume", human)
        self.assertNotIn("Reported object match", self.invoke(self.root).stdout)
        self.save_frames(historical=True)
        frames = viewer.summarize(self.root, True)["targets"][0]["nonlocal_control"]["frame_evidence"]
        self.assertEqual(frames["schema"], "ocore-native-nonlocal-frame-evidence-v1")
        self.assertIsNone(frames["units"][0]["argument_sites"])
        self.assertIn("Frame argument origins were not recorded", self.invoke(self.root, "--details").stdout)
        self.data["targets"][0]["units"] = []
        self.write()
        self.assertIn("Missing source rows", self.invoke(self.root, "--details").stdout)

    def test_frames_missing_legacy_and_crossed_receipts(self):
        def legacy(c):
            c.pop("nonlocal_frame_evidence_schema")
            c["units"][0].pop("nonlocal_frame_evidence")
            c["units"][0].pop("independent_object_reproduction")
        self.save_frames(legacy)
        self.assertIn("No versioned nonlocal frame", self.invoke(self.root, "--trace", "entry").stdout)
        def mutate(c, change):
            unit = c["units"][0]
            fn = unit["nonlocal_frame_evidence"]["report"]["functions"][0]
            call = unit["nonlocal_control_requirements"]["functions"][0]["call_sites"][0]
            change(fn, fn["call_sites"][0], call)

        def empty(fn, site, call):
            site.update(argument_origins=[], arguments=[])
            site["signature"]["params"] = []
            call["original_arguments"] = []
            call["canonical_signature"]["params"] = []
        self.save_frames(lambda coverage: mutate(coverage, empty))
        self.assertIn("to resume  no arguments", self.invoke(self.root, "--details").stdout)

        def repeat(fn, site, call):
            site["arguments"][1] = deepcopy(site["arguments"][0])
            call["original_arguments"] = deepcopy(site["arguments"])
            call["canonical_signature"]["params"][1] = deepcopy(call["canonical_signature"]["params"][0])
            site["signature"]["params"][1] = 2  # equivalent pointer type under a distinct ID
            site["argument_origins"][1] = deepcopy(site["argument_origins"][0])

        self.save_frames(lambda coverage: mutate(coverage, repeat))
        self.assertEqual(self.invoke(self.root, "--details").stdout.count("%9 from allocation %3"), 2)

        def conflicting(fn, site, call):
            repeat(fn, site, call)
            site["argument_origins"][1].update(allocation_offset=16, offset_from_fp=-32)

        def alias(fn, site, call):
            fn["fixed_frame_bytes"] = 80
            fn["regions"].append(dict(fn["regions"][-1], value=9, offset_from_fp=-80))

        def later_site(fn, site, call):
            frame = dict(fn, call_sites=[site, dict(deepcopy(site), instruction=2)])
            decl = dict(call_sites=[call, dict(call, site=dict(call["site"], instruction=2))])
            self.assertEqual(len(viewer.frame_arguments(frame, decl, {})), 2)
            frame["call_sites"][1]["argument_origins"][0].update(allocation_offset=16, offset_from_fp=-32)
            with self.assertRaisesRegex(ValueError, "inconsistent nonlocal frame argument"):
                viewer.frame_arguments(frame, decl, {})
        self.save_frames(lambda coverage: mutate(coverage, later_site))

        for change in (
            alias, conflicting,
            lambda f, s, c: f["regions"][0].update(alignment=1),
            lambda f, s, c: s["signature"].update(params=[1, 1]),
            lambda f, s, c: s["signature"].update(params=[1, 0]),
            lambda f, s, c: f["regions"][1].update(ty=1),
            lambda f, s, c: s.pop("argument_origins"),
            lambda f, s, c: s.update(argument_origins=[]),
            lambda f, s, c: s["argument_origins"].append(dict(kind="unknown")),
            lambda f, s, c: s["argument_origins"].reverse(),
            lambda f, s, c: s["argument_origins"][1].update(value=0),
            lambda f, s, c: s["argument_origins"][0].update(kind="other"),
            lambda f, s, c: s["argument_origins"][0].update(buffer_bytes=32),
            lambda f, s, c: s["argument_origins"][0].update(allocation_offset=32, offset_from_fp=-16),
            lambda f, s, c: s["argument_origins"][0].update(allocation_offset=-1, offset_from_fp=-49),
            lambda f, s, c: s["argument_origins"][0].update(allocation_offset=True, offset_from_fp=-47),
            lambda f, s, c: s["argument_origins"][0].update(offset_from_fp=-16),
            lambda f, s, c: s["argument_origins"][0].update(value=3),
            lambda f, s, c: s["argument_origins"][0].update(allocation=9),
            lambda f, s, c: f["regions"].append(deepcopy(f["regions"][-1])),
            lambda f, s, c: f["regions"][-1].update(role="implicit_call_result"),
            lambda f, s, c: f["regions"][-1].update(bytes=33),
            lambda f, s, c: f["regions"][-1].update(alignment=3),
            lambda f, s, c: f.update(fixed_frame_bytes=32),
            lambda f, s, c: s["arguments"][0].update(id=3),
            lambda f, s, c: s["signature"].update(params=[0]),
            lambda f, s, c: s["signature"].update(variadic=True),
            lambda f, s, c: c["original_arguments"][0].update(id=9.0),
            lambda f, s, c: c["canonical_signature"]["params"][0].update(address_space=False),
            lambda f, s, c: c["callee"].update(symbol="other"),
            lambda f, s, c: c["site"].update(instruction=2),
            lambda f, s, c: s["signature"].update(return_storage={"param": 0}),
            lambda f, s, c: (s["signature"].update(return_storage={"param": 0}),
                             c["canonical_signature"].update(return_storage={"param": 0})),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                self.save_frames(lambda coverage: mutate(coverage, change))
                with self.assertRaises((KeyError, ValueError)):
                    viewer.summarize(self.root, True)

        def unexpected_origins(c):
            report = c["units"][0]["nonlocal_frame_evidence"]["report"]
            report["functions"][0]["call_sites"][0].update(argument_origins=[])
        self.save_frames(unexpected_origins, historical=True)
        self.assertEqual(self.invoke(self.root, "--json", "--details").returncode, 2)
        for change in (lambda c: c.pop("nonlocal_frame_evidence_schema"),
                       lambda c: c.update(nonlocal_frame_evidence_schema="unknown"),
                       lambda c: c.update(nonlocal_frame_evidence_schema="ocore-native-nonlocal-frame-evidence-v1"),
                       lambda c: c["units"][0]["nonlocal_frame_evidence"].update(
                           schema="ocore-native-nonlocal-frame-evidence-v1"),
                       lambda c: c["units"][0]["nonlocal_frame_evidence"]["report"].update(
                           format="ocore-native-nonlocal-frame-v1"),
                       lambda c: c.pop("nonlocal_control_inventory"),
                       lambda c: c.update(provider_admission_complete=True),
                       lambda c: c.update(symbol_closure_complete=True),
                       lambda c: c["units"][0].pop("nonlocal_frame_evidence"),
                       lambda c: c["units"][0].pop("independent_object_reproduction"),
                       lambda c: c["units"][0]["nonlocal_frame_evidence"].update(control_closure_complete=True),
                       lambda c: c["units"][0]["nonlocal_frame_evidence"]["report"].update(functions=[]),
                       lambda c: c["units"][0]["nonlocal_frame_evidence"]["report"]["functions"][0].update(function="x"),
                       lambda c: c["units"][0]["nonlocal_control_requirements"].update(rust_ovalue_boundary_qualified=True),
                       lambda c: c["units"][0]["nonlocal_frame_evidence"]["report"][
                           "original_provider_obligations"][0].update(effective_sites=[]),
                       lambda c: c["units"][0]["independent_object_reproduction"].update(status=False),
                       lambda c: c["units"][0]["independent_object_reproduction"].update(target="other"),
                       lambda c: c["units"][0]["independent_object_reproduction"].update(reproduced_object_sha256="f" * 64)):
            self.save_frames(change)
            with self.assertRaises((KeyError, ValueError)):
                viewer.summarize(self.root, trace="entry")

        self.save_frames(historical=True)
        other = deepcopy(self.data["targets"][0])
        other["id"] = "historical"
        folder = self.root / hashlib.sha256(b"historical").hexdigest() / "source-product/lowered"
        folder.mkdir(parents=True)
        (folder / "coverage.json").write_bytes((self.capture.parents[1] / "lowered/coverage.json").read_bytes())
        self.save_frames()
        self.data["targets"].append(other)
        self.write()
        with self.assertRaisesRegex(ValueError, "mixed nonlocal frame evidence"):
            viewer.summarize(self.root, True)

    def test_counts_distinguish_cross_module_calls_from_candidates_inside_a_module(self):
        def add_caller(info):
            info["modules"].append({"unit": "caller", "has_nonlocal_effects": False, "call_site_count": 1,
                                    "unresolved_call_site_count": 0})
            info["module_count"] += 1
            info["call_site_count"] += 1
            info["calls"].append({"unit": "caller", "site": {"instruction": 0},
                                  "candidate_unit": "original", "symbol": "save"})
        self.save_lowering(add_caller)
        info = viewer.summarize(self.root, True)["targets"][0]["nonlocal_control"]
        self.assertEqual((info["relevant_calls"], info["incoming_candidates"]), (4, 1))
        def switch_unit(info):
            add_caller(info)
            info["modules"][1]["has_nonlocal_effects"] = True
            info["calls"][-1].update(unit="original", site={"instruction": 4})
        self.save_lowering(switch_unit)
        self.assertRaisesRegex(ValueError, "incomplete", viewer.summarize, self.root, True)
        self.save_lowering(lambda info: info["calls"][0].update(symbol=None))
        self.assertRaisesRegex(ValueError, "unexpected", viewer.summarize, self.root, True)
        self.save_lowering(lambda info: info["modules"][0].update(has_nonlocal_effects=False))
        self.assertRaisesRegex(ValueError, "empty affected", viewer.summarize, self.root, True)
        self.save_lowering(lambda info: info["calls"].pop())
        self.assertRaisesRegex(ValueError, "incomplete", viewer.summarize, self.root, True)
        self.save_lowering(lambda info: info["calls"][0].update(candidate_unit="absent"))
        self.assertRaisesRegex(ValueError, "unexpected", viewer.summarize, self.root, True)
        self.save_lowering(lambda info: info["calls"][0].update(site={"instruction": 1}))
        self.assertRaisesRegex(ValueError, "repeated", viewer.summarize, self.root, True)

    def with_paths(self, modify=lambda graph: None):
        def paths(info):
            src = '["local","original"]'
            info["modules"][0]["unit"] = src
            for row in info["calls"]:
                row["unit"] = src
                if row["candidate_unit"]:
                    row["candidate_unit"] = src

            def step(fn, symbol, distance, dest):
                return {"unit": src, "function_index": fn, "symbol": symbol,
                        "distance": distance, "reason": "caller" if distance else "site",
                        "site": {"caller_function_index": fn, "block": 0, "instruction": 1, "kind": "call"},
                        "next_unit": src if distance else None, "next_function_index": dest}
            caller, endpoint = step(7, "entry", 1, 0), step(0, "protected", 0, None)
            info["calls"][0].update(site=deepcopy(caller["site"]), symbol="protected", candidate_function_index=0,
                                    same_module_effective_returns_twice=False)
            info["calls"][1].update(site=deepcopy(endpoint["site"]), same_module_effective_returns_twice=True)
            info["calls"][2].update(site=dict(endpoint["site"], instruction=2))
            info["exposure"] = {
                "schema": "ocore-native-nonlocal-exposure-v1",
                "admitted": False, "complete": False, "candidate_edge_count": 1,
                "unbound_sites": deepcopy(info["calls"][1:]), "conflicts": [],
                "witnesses": [caller, endpoint]}
            modify(info["exposure"])
        return self.save_lowering(paths)

    def test_trace_preserves_sites_and_terminal_without_inferring_runtime_success(self):
        self.with_paths()
        self.assertIn("entry (ldo.c) -> protected (ldo.c)", self.invoke(self.root, "--trace", "entry").stdout)
        view = json.loads(self.invoke(self.root, "--trace", "entry", "--json").stdout)
        self.assertTrue(view["inspection_only"])
        info = view["targets"][0]["nonlocal_control"]["exposure"]
        self.assertFalse(info["complete"] or info["admitted"])
        path, = info["trace"]["paths"]
        self.assertEqual([(w["symbol"], w["site"]["caller_function_index"]) for w in path],
                         [("entry", 7), ("protected", 0)])
        self.assertNotIn("trace", viewer.summarize(self.root, True)["targets"][0]["nonlocal_control"]["exposure"])
        self.assertIn("No recorded path", self.invoke(self.root, "--trace", "entr").stdout)
        self.assertNotEqual(self.invoke(self.root, "--trace", "").returncode, 0)

    def test_trace_distinguishes_unavailable_evidence_from_no_recorded_path(self):
        self.save_lowering()
        self.assertIn("No saved nonlocal paths", self.invoke(self.root, "--trace", "entry").stdout)
        self.with_paths().write_bytes(b"{}")
        target = viewer.summarize(self.root, trace="entry")["targets"][0]
        self.assertIn("trace_unavailable", target)
        self.assertFalse(target["nonlocal_control"]["available"])

    def test_trace_rejects_broken_paths_and_invalid_counts(self):
        for update in (lambda g: g.update(complete=True), lambda g: g.update(admitted=True),
                       lambda g: g.update(candidate_edge_count=True), lambda g: g["unbound_sites"].pop(),
                       lambda g: g["witnesses"].append(g["witnesses"][0]),
                       lambda g: g["witnesses"][0].update(next_function_index=7),
                       lambda g: g["witnesses"][0].update(next_unit="missing"),
                       lambda g: g["witnesses"][0].update(next_function_index=False),
                       lambda g: g["witnesses"][0]["site"].update(caller_function_index=0),
                       lambda g: g["witnesses"][0].update(distance=2),
                       lambda g: g["witnesses"][0].update(admitted=True),
                       lambda g: g["witnesses"][0]["site"].update(provider_qualified=True),
                       lambda g: g["witnesses"][1].update(symbol="unrelated"),
                       lambda g: g["witnesses"][1]["site"].update(instruction=2),
                       lambda g: g["witnesses"][1].update(next_unit="missing")):
            self.with_paths(update)
            with self.assertRaises(ValueError):
                viewer.summarize(self.root, trace="entry")

    def test_trace_refuses_redirect_to_unaffected_candidate_of_equal_depth(self):
        # The recorded first call enters an affected unit. A changed
        # witness could otherwise leave both ends outside that set.
        def site(caller):
            return dict(caller_function_index=caller, block=0, instruction=0, kind="call")

        def step(unit, fn, distance, dest=None):
            return dict(unit=unit, function_index=fn, symbol=f"f{fn}", distance=distance,
                        reason="caller" if dest else "site", site=site(fn),
                        next_unit=dest, next_function_index=fn + 1 if dest else None)
        witnesses = [step("a", 1, 2, "b"), step("b", 2, 1, "b"), step("c", 2, 1, "b"), step("b", 3, 0)]
        calls = [dict(unit=w["unit"], site=w["site"], symbol=f"f{w['function_index'] + 1}",
                      candidate_unit=w["next_unit"], candidate_function_index=w["next_function_index"],
                      same_module_effective_returns_twice=w["reason"] == "site") for w in witnesses]
        graph = dict(schema="ocore-native-nonlocal-exposure-v1", admitted=False, complete=False,
                     candidate_edge_count=3, unbound_sites=[calls[-1]], conflicts=[], witnesses=witnesses)
        args = dict(exposure=graph, calls=calls, call_site_count=4), {"a", "b", "c"}, {}, {"b"}, "f1"
        self.assertEqual(viewer.exposure_details(*args)["trace"]["paths"][0][1]["unit"], "b")
        witnesses[0]["next_unit"] = "c"
        self.assertRaisesRegex(ValueError, "binding", viewer.exposure_details, *args)

    def test_nonlocal_counts_cannot_grant_admission_or_cross_targets(self):
        for field, value in (("provider_qualified", True), ("admitted", True), ("control_closure_complete", True),
                             ("module_count", True), ("call_site_count", 4), ("unresolved_call_site_count", -1)):
            self.save_lowering(lambda info: info.update({field: value}))
            self.assertRaises(ValueError, viewer.summarize, self.root, True)
        self.save_lowering()
        self.data["targets"][0]["requested_target"] = "different"
        self.write()
        self.assertRaisesRegex(ValueError, "does not match", viewer.summarize, self.root, True)

    def test_duplicate_keys_targets_and_units_are_rejected(self):
        self.report.write_text('{"status":"RED","status":"GREEN"}')
        self.assertRaisesRegex(ValueError, "duplicate JSON key", viewer.summarize, self.root)
        for items in [self.data["targets"], self.data["targets"][0]["units"], self.data["targets"][0]["stages"]]:
            items.append(deepcopy(items[0]))
            self.write()
            self.assertRaises(ValueError, viewer.summarize, self.root)
            items.pop()

    def test_wrong_mode_hints_require_a_recognized_report_and_never_switch(self):
        frames = self.root / "frames.json"
        inventory = self.root / "inventory.json"

        def failure(*args):
            result = self.invoke(*args, "--json")
            self.assertEqual((result.returncode, result.stdout), (2, ""))
            return json.loads(result.stderr)["error"]

        frames.write_text('{"schema":"ostadix.lua-jump-frames/v1"}')
        for path in (self.root, frames):
            self.assertIn("Lua jump_frames.py", failure(path))
            self.assertNotIn("--frames", failure(path, "--frames"))
        frames.write_text('{"schema":"ostadix.chibicc-cc1-frames/v2"}')
        self.assertIn("frames.json with --frames", failure(self.root))
        self.assertIn("with --frames", failure(frames, "--assembly"))
        inventory.write_text('{"schema":"ostadix.chibicc-cc1-inventory/v1"}')
        both = failure(self.root)
        self.assertIn("inventory.json with --assembly", both)
        self.assertIn("frames.json with --frames", both)
        self.assertIn("with --assembly", failure(inventory, "--frames"))
        self.write()
        self.assertIn("without --assembly or --frames", failure(self.report, "--frames"))
        self.assertEqual(self.invoke(self.root).returncode, 0)
        self.report.unlink()
        inventory.write_text('{"schema":0,"schema":"ostadix.chibicc-cc1-inventory/v1"}')
        frames.rename(self.root / "other")
        frames.symlink_to(self.root / "other")
        self.assertNotIn("Choose", failure(self.root))
        self.assertIn("redirected", failure(frames, "--frames"))

    def test_invalid_report_errors_and_terminal_controls(self):
        self.write({"schema": "unrelated"})
        invalid = self.invoke(self.root, "--json")
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("error", json.loads(invalid.stderr))
        self.data["name"] = "\x1b[31munsafe\rrewritten"
        self.write()
        human = self.invoke(self.root).stdout
        self.assertNotIn("\x1b", human)
        self.assertIn(r"\x1b[31munsafe\rrewritten", human)

    def test_inconsistent_success_cannot_hide_missing_evidence(self):
        self.data.update(status="GREEN", complete=True, runtime_accepted=True,
                         semantic_equivalence_qualified=True, all_isa_identity_qualified=True)
        self.data["global_stages"][0]["status"] = "GREEN"
        coverage = self.data["isa_coverage"]
        coverage.update(semantic_equivalence_qualified=True, required_isa_ids=["x86_64"],
                        profile_rows=[{"target_id": "native", "isa": "x86_64", "status": "GREEN",
                                       "semantic_equivalence_qualified": True}])
        target = self.data["targets"][0]
        target["status"] = "GREEN"
        target["stages"][1]["status"] = "GREEN"
        target["units"] = [{"id": "original", "status": "GREEN", "body_independently_checked": True}]
        self.write()
        self.assertTrue(viewer.summarize(self.root)["inspection_only"])
        self.assertEqual(viewer.next_actions(viewer.summarize(self.root))["actions"], [])
        first = json.loads(self.invoke(self.root, "--first", "--json").stdout)
        self.assertIsNone(first["action"])
        self.assertIsNone(first["inspect"])
        self.assertEqual(first["remaining_actions"], 0)
        self.assertIn("does not verify acceptance", self.invoke(self.root, "--first").stdout)
        self.write(dict(self.data, failures=None))
        self.assertEqual(self.invoke(self.root, "--first").returncode, 2)
        for obj, field, value in [(coverage, "semantic_equivalence_qualified", False),
                                  (coverage, "required_isa_ids", ["x86_64", "armv7"]),
                                  (coverage, "profile_rows", []), (target, "units", []),
                                  (target["stages"][0]["evidence"], "required_units", True),
                                  (target["units"][0], "body_independently_checked", False),
                                  (self.data, "tools_stable", False), (self.data, "finished_epoch", None)]:
            with self.subTest(field=field):
                old, obj[field] = obj[field], value
                self.write()
                self.assertRaises(ValueError, viewer.summarize, self.root)
                obj[field] = old


class AssemblyViewer(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.inventory = self.root / "inventory.json"
        self.ledger = self.root / "native" / "records.jsonl"
        self.ledger.parent.mkdir()
        self.units = []
        self.cases = ["compiler.c", "test/input.c"]
        counts = dict(records=2, instructions=2, syntax_problems=1, instruction_syntax_unavailable=1,
                      isolated_lift_rejected=1, isolated_lift_supported=0)
        for kind in ("reference", "diagnostic"):
            for case in self.cases:
                differs = kind == "diagnostic" and case == "test/input.c"
                self.units.append({
                    "input": {"unit": f"native/{kind}/{case}.s",
                              "assembly": {"bytes": 36, "sha256": ("d" if differs else "a") * 64}},
                    "result": dict(**counts, profile={"architecture": "x86_64"},
                                   targets=[["native", "native", "native-unknown-none"]], categories={"Instruction": 2},
                                   coverage=True, syntax_supported=False, unit_admitted=False,
                                   runtime_accepted=False, compiler_output_routed_through_ocore=False,
                                   issues=[dict(kind="UnsupportedInstruction", token="rep", reason="unknown"),
                                           dict(kind="InstructionLift", token="call", reason="needs ABI")],
                                   sites=[[0, 0, 10, 0], [1, 16, 35, 1]])})
        self.host = dict(requests=4, recorded=4, failures=[], reader={"exit": 0},
                         counts={k: n * 4 for k, n in counts.items()})
        self.data = dict(schema="ostadix.chibicc-cc1-inventory/v1", generated_target="x86_64-sysv",
                         status="INVENTORIED", inventory_complete=True, plain_char_profile="target-default",
                         unit_admitted=False, runtime_accepted=False, all_isa_identity_qualified=False,
                         generated_program_lowered=False, native_execution_qualified=False, failures=[],
                         compiler_output_routed_through_ocore=False, recorded=4, expected_outputs=4,
                         comparison_status="FAILED", comparison_failures=["assembly differs"],
                         comparisons=[dict(left=["native", "reference"], right=["native", "diagnostic"],
                                           cases=2, differences={"test/input.c": ["assembly"]})],
                         case_order=self.cases, lanes={"native": self.host})
        self.write()

    def write(self):
        raw = b"".join(json.dumps(row).encode() + b"\n" for row in self.units)
        self.ledger.write_bytes(raw)
        self.host["reader"]["stdout"] = dict(path="/not/read/records.jsonl", bytes=len(raw),
                                               sha256=hashlib.sha256(raw).hexdigest())
        self.inventory.write_text(json.dumps(self.data))

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-IB", str(VIEWER), str(self.root), *args],
                              cwd=self.root, text=True, capture_output=True)

    def test_source_filter_preserves_original_failed_comparison(self):
        cli = self.invoke("--assembly", "--source", "compiler.c", "--json")
        self.assertEqual(cli.returncode, 0, cli.stderr)
        value = json.loads(cli.stdout)
        self.assertEqual(value, viewer.inspect_assembly(self.inventory, "compiler.c"))
        self.assertTrue(value["inspection_only"])
        self.assertFalse(value["unit_admitted"] or value["compiler_output_routed_through_ocore"])
        self.assertEqual((value["all_files"], value["selected_files"], value["typed_files"]), (4, 2, 0))
        self.assertEqual(value["comparison_status"], "FAILED")
        self.assertEqual(value["comparison_differences"], 1)
        self.assertEqual([(g["token"], g["sites"]) for g in value["issues"]], [("call", 2), ("rep", 2)])
        self.assertEqual(value["issues"][0]["first"]["unit"], "native/reference/compiler.c.s")
        self.assertNotIn("/not/read", cli.stdout)
        text = self.invoke("--assembly", "--details").stdout
        self.assertIn("FAILED", text)
        self.assertIn("bytes [16, 35)", text)
        self.assertIn("No complete unit was admitted", text)

    def test_disagreeing_verdict_and_missing_pairs_cannot_erase_differences(self):
        saved = self.data["comparisons"][0]
        for rows in [[], [saved, saved], [dict(saved, cases=1)], [dict(saved, differences={})],
                     [dict(saved, right=saved["left"])], [dict(saved, differences={"compiler.c": ["assembly"]})]]:
            self.data["comparisons"] = rows
            self.write()
            self.assertRaises(ValueError, viewer.inspect_assembly, self.root)
        self.data.update(comparisons=[dict(saved, differences={})], comparison_status="HOSTED_MATCH",
                         comparison_failures=[])
        self.write()
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)
        self.units[-1]["input"]["assembly"]["sha256"] = "a" * 64
        self.write()
        self.assertEqual(viewer.inspect_assembly(self.root)["comparison_status"], "HOSTED_MATCH")

    def test_invalid_sites_in_unselected_units_and_false_admission(self):
        row = self.units[-1]["result"]
        for key, value in [
                ("sites", [[0, 0, 10, 0], [0, 0, 10, 0]]),
                ("sites", [[0, 0, 10, 1], [1, 11, 37, 0]]),
                ("sites", [[0, 0, 10, 0], [1, 11, 33, 0]]),
                ("sites", [[0, 0, 10, 0], [1, 11, 33, -1]]),
                ("isolated_lift_supported", False), ("profile", {"architecture": "rv64"}),
                ("categories", {"Instruction": 1, "Data": 1}), ("targets", []),
                ("unit_admitted", True), ("coverage", False), ("runtime_accepted", True)]:
            with self.subTest(key=key, value=value):
                old, row[key] = row[key], value
                self.write()
                self.assertRaises(ValueError, viewer.inspect_assembly, self.root, "compiler.c")
                row[key] = old

    def symbolic_inventory(self):
        self.data["schema"] = "ostadix.chibicc-cc1-inventory/v2"
        self.host["counts"]["symbolic_lift_unresolved"] = 4
        self.host["issues"] = [dict(kind="InstructionLift", reason=viewer.SYMBOL_REASON, sites=4),
                               dict(kind="UnsupportedInstruction", reason="unknown", sites=4)]
        for i, item in enumerate(self.units):
            got = i >= 2
            row = item["result"]
            item["input"]["assembly"].update(path="/never/read/source.s", bytes=80)
            row["profile"].update(abi="sysv_amd64", address_bits=64, byte_order="little")
            row.update(required_features=[], floor=dict(bytes=48, sha256="c" * 64))
            row["sites"][1][2] = 64
            row["issues"][1].update(token="movq" if got else "lea", reason=viewer.SYMBOL_REASON)
            row.update(symbolic_lift_unresolved=1, symbolic_references=[
                dict(record=1, start=16, end=64, operand=0, atom=0, destination="r15" if got else "rbp",
                     symbol="api" if got else ".L..3", kind="got_slot_pc_rel32" if got else "direct_pc_rel32")])
        self.write()

    def test_symbolic_sites_are_a_subset_of_rejections(self):
        self.assertIsNone(viewer.inspect_assembly(self.root)["symbolic_references"])
        self.assertIn("not inventoried", self.invoke("--assembly").stdout)
        self.symbolic_inventory()
        value = json.loads(self.invoke("--assembly", "--source", "compiler.c", "--json").stdout)
        self.assertEqual(value["comparison_status"], "FAILED")
        host, = value["hosts"]
        self.assertEqual((host["instructions"], host["isolated_lift_rejected"],
                          host["symbolic_lift_unresolved"]), (4, 2, 2))
        groups = value["symbolic_references"]
        self.assertEqual([(g["kind"], g["sites"], g["first"]["symbol"]) for g in groups],
                         [("direct_pc_rel32", 1, ".L..3"), ("got_slot_pc_rel32", 1, "api")])
        self.assertEqual(groups[1]["first"]["unit"], "native/diagnostic/compiler.c.s")
        text = self.invoke("--assembly").stdout
        self.assertIn("4 rejected (4 unresolved references)", text)
        self.assertIn("api to %r15", text)
        self.assertNotIn("/never/read", text)

    def test_symbolic_sites_in_unselected_units_must_match_rejections(self):
        self.symbolic_inventory()
        row = self.units[-1]["result"]
        ref, = row["symbolic_references"]
        for update in (dict(operand=False), dict(atom=1), dict(start=17), dict(end=65), dict(record=True),
                       dict(symbol="."), dict(symbol="a+4"), dict(symbol="_GLOBAL_OFFSET_TABLE_"),
                       dict(symbol="x\n"), dict(destination="rsp"), dict(destination="r16"),
                       dict(kind="direct_pc_rel32"), dict(resolved=True)):
            with self.subTest(update=update):
                row["symbolic_references"] = [dict(ref, **update)]
                self.write()
                self.assertRaises(ValueError, viewer.inspect_assembly, self.root, "compiler.c")
        row["symbolic_references"] = [ref]
        for obj, key, value in [
                (row, "symbolic_lift_unresolved", True), (row, "symbolic_lift_unresolved", 2),
                (row, "symbolic_references", []), (row, "symbolic_references", [ref, ref]),
                (row["issues"][1], "token", "MOVQ"), (row["issues"][1], "token", "movl"), (row["issues"][1], "reason", "other"),
                (self.host["counts"], "symbolic_lift_unresolved", 3), (self.host["issues"][0], "sites", 3),
                (self.data, "schema", "ostadix.chibicc-cc1-inventory/v1")]:
            with self.subTest(key=key, value=value):
                old, obj[key] = obj[key], value
                self.write()
                self.assertRaises(ValueError, viewer.inspect_assembly, self.root, "compiler.c")
                obj[key] = old

    def test_v2_symbolic_references_require_the_generated_abi_and_closed_fields(self):
        self.symbolic_inventory()
        row = self.units[-1]["result"]
        for obj, change in [(row["profile"], dict(abi="win64")), (row["profile"], dict(address_bits=32)),
                            (row["profile"], dict(byte_order="big")), (row, dict(native_execution_qualified=True)),
                            (row["issues"][1], dict(qualified=True))]:
            with self.subTest(change=change):
                old = obj.copy()
                obj.update(change)
                self.write()
                self.assertRaises(ValueError, viewer.inspect_assembly, self.root, "compiler.c")
                obj.clear()
                obj.update(old)

    def test_symbolic_rejections_cannot_be_downgraded_by_stripping_fields(self):
        self.symbolic_inventory()
        for item in self.units:
            item["result"].pop("symbolic_lift_unresolved")
            item["result"].pop("symbolic_references")
        self.host["counts"].pop("symbolic_lift_unresolved")
        self.write()
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)
        self.data["schema"] = "ostadix.chibicc-cc1-inventory/v1"
        self.write()
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)

    def test_empty_v2_counts_are_distinct_from_legacy(self):
        self.symbolic_inventory()
        self.host["counts"]["symbolic_lift_unresolved"] = 0
        self.host["issues"][0]["reason"] = "needs ABI"
        for item in self.units:
            row = item["result"]
            row.update(symbolic_lift_unresolved=0, symbolic_references=[])
            row["issues"][1]["reason"] = "needs ABI"
        self.write()
        value = viewer.inspect_assembly(self.root)
        self.assertEqual(value["symbolic_references"], [])
        self.assertEqual(value["hosts"][0]["symbolic_lift_unresolved"], 0)
        self.host["counts"].pop("symbolic_lift_unresolved")
        self.write()
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)

    def test_symbolic_rejection_cannot_also_be_a_syntax_failure(self):
        self.symbolic_inventory()
        row = self.units[-1]["result"]
        row["issues"][0]["token"] = "movq"
        row["sites"][0] = [1, 16, 64, 0]
        self.write()
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root, "compiler.c")

    def object_inventory(self):
        self.symbolic_inventory()

        def pin(path, data=b"sample"):
            return dict(path=path, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

        self.data.update(reference_assembler=pin("/never/open/as"), object_checker=pin("/never/open/check.py"),
                         reference_scope="GNU as x86-64 objects only. No O-core output routing or execution.",
                         reference_objects_checked=4, selected_reference_sites=4, unselected_text_relocations=6)
        self.units[1]["input"]["assembly"]["sha256"] = "b" * 64
        self.units[2]["result"] = deepcopy(self.units[0]["result"])
        self.host["reader"]["cwd"] = "/not/read"
        objects = self.host["reference_objects"] = []
        for index, item in enumerate(self.units):
            folder = f"/not/read/object-{index:03d}"
            argv = ["/never/open/as", "--64", "-L", "-mrelax-relocations=no", "-aln", "--debug-prefix-map",
                    folder + "=.", "--listing-lhs-width=4", "--listing-cont-lines=0", "-o", "original.o", "-"]
            content = item["input"]["assembly"]["sha256"].encode()
            objects.append(dict(unit=item["input"]["unit"], status="REFERENCE_OBJECT_MATCH", exit=0,
                argv=argv, cwd=folder, stdin=dict(item["input"]["assembly"]),
                environment={"PATH": "/usr/bin:/bin", "TZ": "UTC", "LC_ALL": "C", "GIT_NO_REPLACE_OBJECTS": "1"},
                stdout=pin(folder + "/listing", content), stderr=pin(folder + "/stderr", b""),
                object=pin(folder + "/original.o", content * 4), bindings=pin(folder + "/references.json", content),
                forms={"same_section" if index < 3 else "gotpcrel": 1}, selected=1,
                unselected_text_relocations=1 + index % 2))
        self.write()

    def test_saved_reference_objects_are_filtered_and_inspection_only(self):
        self.assertNotIn("reference_objects", viewer.inspect_assembly(self.root))
        self.symbolic_inventory()
        self.assertNotIn("reference_objects", viewer.inspect_assembly(self.root))
        self.object_inventory()
        summary = viewer.inspect_assembly(self.root)
        self.assertEqual(summary["reference_objects"]["objects"], 4)
        self.assertEqual(summary["reference_objects"]["unselected_text_relocations"], 6)
        cli = self.invoke("--assembly", "--source", "compiler.c", "--json")
        value = json.loads(cli.stdout)
        self.assertEqual(value["reference_objects"], dict(objects=2, independently_verified=False,
            selected_reference_sites=2, unselected_text_relocations=2,
            forms=dict(same_section=2, pc32_section=0, pc32_symbol=0, gotpcrel=0)))
        self.assertEqual(value["comparison_status"], "FAILED")
        self.assertEqual(value["hosts"][0]["symbolic_lift_unresolved"], 2)
        self.assertFalse(value["compiler_output_routed_through_ocore"])
        self.assertNotIn("/never/open", cli.stdout)
        human = self.invoke("--assembly", "--source", "test/input.c").stdout
        self.assertIn("2 objects, 2 symbolic sites, 4 other .text relocations", human)
        self.assertIn("Objects were not rechecked", human)

    def test_unselected_reference_objects_still_have_to_match(self):
        self.object_inventory()
        observations = self.host["reference_objects"]
        row = observations[-1]
        for owner, key, value in [
                (self.data, "reference_objects_checked", 3), (self.data, "selected_reference_sites", 5),
                (self.data, "unselected_text_relocations", 5), (self.data, "reference_scope", "qualified"),
                (self.data["reference_assembler"], "bytes", True), (self.data["object_checker"], "sha256", "x"),
                (self.host, "reference_objects", observations[:-1]),
                (self.host, "reference_objects", observations[::-1]), (row, "exit", False),
                (row, "status", "FAILED"), (row, "selected", True), (row, "selected", 2),
                (row, "forms", {"gotpcrel": True}), (row, "forms", {"pc32_symbol": 1}),
                (row, "forms", {"gotpcrel": 1, "other": 0}), (row, "unselected_text_relocations", -1),
                (row, "argv", row["argv"] + ["--32"]), (row, "environment", {}),
                (row, "stdin", observations[0]["stdin"]), (row, "cwd", observations[0]["cwd"]),
                (row, "object", observations[0]["object"]), (row["bindings"], "bytes", 0),
                (row["object"], "bytes", 135), (row["stdout"], "sha256", ""), (row["stderr"], "sha256", "a" * 64)]:
            with self.subTest(key=key, value=value):
                old, owner[key] = owner[key], value
                self.write()
                self.assertRaises(ValueError, viewer.inspect_assembly, self.root, "compiler.c")
                owner[key] = old
        row["unit_admitted"] = True
        self.write()
        self.assertEqual(self.invoke("--assembly", "--source", "compiler.c", "--json").returncode, 2)

    def test_identical_assembly_requires_identical_saved_observations(self):
        self.object_inventory()
        row = self.host["reference_objects"][2]
        for owner, key, value in [(row, "forms", {"pc32_section": 1}), (row["object"], "bytes", 257),
                                  (row["stdout"], "sha256", "a" * 64), (row["bindings"], "bytes", 65),
                                  (self.units[2]["result"]["symbolic_references"][0], "symbol", "other")]:
            with self.subTest(key=key, value=value):
                old, owner[key] = owner[key], value
                self.write()
                with self.assertRaisesRegex(ValueError, "identical assembly"):
                    viewer.inspect_assembly(self.root, "test/input.c")
                owner[key] = old

    def test_partial_reference_observations_cannot_be_silently_ignored(self):
        self.data["selected_reference_sites"] = 1
        self.write()
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)
        self.object_inventory()
        for owner, key in [(self.host, "reference_objects"), (self.data, "reference_assembler"),
                           (self.data, "object_checker"), (self.data, "selected_reference_sites"),
                           (self.host["reference_objects"][1], "bindings")]:
            with self.subTest(key=key):
                saved = owner.pop(key)
                self.write()
                self.assertRaises((KeyError, ValueError), viewer.inspect_assembly, self.root, "compiler.c")
                owner[key] = saved

    def test_saved_assembly_rejects_unpinned_and_redirected_data(self):
        self.ledger.write_bytes(self.ledger.read_bytes() + b" ")
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)
        self.write()
        elsewhere = self.ledger.rename(self.root / "other")
        self.ledger.symlink_to(elsewhere)
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)
        self.data["lanes"] = {"../native": self.host}
        self.inventory.write_text(json.dumps(self.data))
        self.assertRaises(ValueError, viewer.inspect_assembly, self.root)

    def test_malformed_assembly_modes_fail_even_with_json(self):
        for args in [("--assembly", "--trace", "f"), ("--source", "compiler.c"),
                     ("--assembly", "--source", "missing.c")]:
            rejected = self.invoke("--json", *args)
            self.assertEqual(rejected.returncode, 2)
            self.assertNotIn("Traceback", rejected.stderr)
            self.assertEqual(rejected.stdout, "")


class FrameViewer(unittest.TestCase):
    @staticmethod
    def pin(name, data):
        return dict(path="/unavailable/" + name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.lane = self.root / "native"
        self.lane.mkdir()
        self.rows = []
        self.data = dict(schema="ostadix.chibicc-cc1-frames/v1", status="FRAME_PROBES_RECORDED",
                         failures=[], comparison_status="FAILED", plain_char_profile="target-default",
                         comparison_differences=1, expected=4, recorded=4, case_order=["a.c", "b.c"],
                         comparisons=[dict(left=["native", "reference"], right=["native", "diagnostic"],
                                           cases=2, differences={"b.c": ["assembly"]})],
                         example=self.pin("probe", b"probe"), **dict.fromkeys(viewer.FRAME_GATES, False))
        for kind in ("reference", "diagnostic"):
            for case in self.data["case_order"]:
                unit = f"native/{kind}/{case}.s"
                source = (case if case == "a.c" else unit).encode() * 10
                identity = dict(bytes=10, sha256="a" * 64)
                event = dict(unit=unit, assembly=self.pin(unit, source), configuration=identity, event=identity)
                function = dict(name=case[0], start=5, end=len(source), sha256=hashlib.sha256(source[5:]).hexdigest(),
                                broad=dict(stage="rejected", reason="syntax",
                                           detail=[dict(reason="unsupported instruction", record=1,
                                                        kind="UnsupportedInstruction")]),
                                integer=dict(stage="constructed", format="ocore-machine-body-contract-v7",
                                             records=9, locations=1, unresolved=0, digest=identity))
                self.rows.append(dict(input=event, result=dict(functions=[function], unit_admitted=False,
                                      compiler_output_routed_through_ocore=False, runtime_accepted=False)))
        counts = dict(functions=4, broad_rejected=4, integer_constructed=4)
        self.command = dict(exit=0, stderr=self.pin("stderr", b""), argv=["/unavailable/probe", "--stdin-jsonl"])
        (self.lane / "stderr").write_bytes(b"")
        self.data.update(counts=counts, lanes=dict(native=dict(counts=counts.copy(), command=self.command,
                                                               requested=4, recorded=4)))
        self.write()

    def write(self):
        for key, name in (("stdin", "requests.jsonl"), ("stdout", "records.jsonl")):
            data = b"".join(json.dumps(row if key == "stdout" else row["input"]).encode() + b"\n"
                            for row in self.rows)
            self.command[key] = self.pin(name, data)
            (self.lane / name).write_bytes(data)
        (self.root / "frames.json").write_text(json.dumps(self.data))

    def test_frame_filter_preserves_whole_comparison_and_both_profiles(self):
        result = subprocess.run([sys.executable, "-IB", str(VIEWER), str(self.root), "--frames", "--source",
                                 "a.c", "--function", "a", "--json"], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value, viewer.inspect_frames(self.root / "frames.json", "a.c", "a"))
        self.assertEqual(value["counts"]["functions"], 2)
        self.assertEqual(value["counts"]["integer_constructed"], 2)
        self.assertEqual(value["counts"]["broad_rejected"], 2)
        self.assertEqual(value["comparison_status"], "FAILED")
        self.assertFalse(value["runtime_accepted"])
        self.assertFalse(value["independently_verified"])
        with self.assertRaises(ValueError):
            viewer.inspect_frames(self.root, "a.c", "b")

    def test_frame_filter_cannot_hide_invalid_observations(self):
        result = self.rows[-1]["result"]
        fn = result["functions"][0]
        for obj, key, bad in [(fn, "end", 6), (fn, "start", True), (fn, "broad", fn["integer"]),
                              (fn["broad"], "detail", []), (fn["integer"], "unresolved", -1),
                              (result, "unit_admitted", True), (self.data, "comparison_differences", 0),
                              (self.command, "exit", False), (self.data["counts"], "functions", 3)]:
            with self.subTest(key=key):
                old, obj[key] = obj[key], bad
                self.write()
                self.assertRaises(ValueError, viewer.inspect_frames, self.root, "a.c")
                obj[key] = old

    def test_frame_ledger_cannot_redirect_or_change_saved_inputs(self):
        metadata = self.root / "frames.json"
        original = metadata.rename(self.root / "moved")
        metadata.symlink_to(original)
        self.assertRaises(ValueError, viewer.inspect_frames, self.root)
        metadata.unlink()
        original.rename(metadata)
        (self.lane / "stderr").write_bytes(b"fatal\n")
        self.assertRaises(ValueError, viewer.inspect_frames, self.root)
        (self.lane / "stderr").write_bytes(b"")
        ledger = self.lane / "records.jsonl"
        original = ledger.rename(self.root / "external")
        ledger.symlink_to(original)
        self.assertRaises(ValueError, viewer.inspect_frames, self.root)
        ledger.unlink()
        original.rename(ledger)
        (self.lane / "requests.jsonl").write_bytes(b"{}\n")
        self.assertRaises(ValueError, viewer.inspect_frames, self.root)

    def test_frame_duplicate_source_requires_same_observations(self):
        self.rows[2]["result"]["functions"][0]["integer"]["locations"] = 2
        self.write()
        self.assertRaises(ValueError, viewer.inspect_frames, self.root)

    def test_v2_divide_sites_are_counted_within_the_filter_and_stay_unresolved(self):
        self.data["schema"] = "ostadix.chibicc-cc1-frames/v2"
        site = dict(body=0, record=5, signed=True, bits=32, span=dict(start=11, end=20))
        integer = self.rows[-1]["result"]["functions"][0]["integer"]
        integer.update(format="ocore-machine-body-contract-v8", unresolved_x86_divide_faults=[site])
        for counts in [self.data["counts"], self.data["lanes"]["native"]["counts"]]:
            counts["unresolved_x86_divide_faults"] = 1
        self.write()
        report = viewer.inspect_frames(self.root)
        self.assertEqual(report["schema"], "ostadix.frame-report/v2")
        self.assertEqual(report["counts"]["unresolved_x86_divide_faults"], 1)
        self.assertEqual(report["first"]["unresolved_x86_divide_faults"]["start"], 16)
        self.assertEqual(viewer.inspect_frames(self.root, "a.c")["counts"]["unresolved_x86_divide_faults"], 0)
        for obj, key, bad in [(site, "bits", 16), (site, "signed", 1), (site, "body", False),
                              (site, "record", 3), (site, "record", 8), (site["span"], "end", 19),
                              (site, "record", 9), (site["span"], "end", 999), (site["span"], "start", 20),
                              (integer, "format", "ocore-machine-body-contract-v7"),
                              (integer, "unresolved_x86_divide_faults", []),
                              (integer, "unresolved_x86_divide_faults", [site, site]),
                              (self.data, "schema", "ostadix.chibicc-cc1-frames/v1"),
                              (self.data["counts"], "unresolved_x86_divide_faults", False)]:
            with self.subTest(key=key):
                old, obj[key] = obj[key], bad
                self.write()
                self.assertRaises(ValueError, viewer.inspect_frames, self.root, "a.c")
                obj[key] = old

    def test_isolated_jumps_keep_order_and_never_become_selected_leaves(self):
        self.data["schema"] = "ostadix.chibicc-cc1-frames/v3"
        field = "isolated_x86_jumps"
        for counts in (self.data["counts"], self.data["lanes"]["native"]["counts"]):
            counts.update(unresolved_x86_repeat_stores=0, unresolved_x86_divide_faults=0)
        body = self.rows[-1]["result"]["functions"][0]["integer"]
        forward = dict(record=12, target_record=14)
        backward = dict(record=20, target_record=14)
        body.update(records=25, isolated_x86_jumps=[forward, backward])
        self.write()
        report = viewer.inspect_frames(self.root)
        self.assertEqual(report[field], [dict(unit="native/diagnostic/b.c.s", function="b", **site)
                                         for site in (forward, backward)])
        self.assertNotIn(field, viewer.inspect_frames(self.root, "a.c"))
        leaf = dict(state="selected", assembly="", records=[{}] * body["records"])
        with self.assertRaisesRegex(ValueError, "invalid selected integer leaf"):
            viewer.selected_leaf({}, dict(integer=body, leaf=leaf), {})
        refusal = dict(state="refused", reason="isolated jumps are reconstruction only")
        self.assertEqual(viewer.selected_leaf({}, dict(integer=body, leaf=refusal), {}), "refused")
        with self.assertRaises(ValueError):
            viewer.selected_leaf({}, dict(integer=body, leaf=dict(refusal, reason="unknown")), {})
        with self.assertRaises(ValueError):
            viewer.selected_leaf({}, dict(integer={k: v for k, v in body.items() if k != field}, leaf=refusal), {})
        for invalid in ([], [backward, forward], [forward] * 2, [dict(forward, record=True)],
                        [dict(forward, record=5)], [dict(forward, target_record=4)],
                        [dict(forward, target_record=11)], [dict(forward, target_record=23)],
                        [dict(forward, target_record=19), backward],
                        [dict(forward, target_record=12)], [dict(forward, target_record=24)],
                        [dict(forward, unexpected=True)], [forward, dict(backward, target_record=12)]):
            body[field] = invalid
            self.write()
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                viewer.inspect_frames(self.root, "a.c")

    def test_v3_private_frame_retains_repeat_and_divide_sites(self):
        self.data["schema"] = "ostadix.chibicc-cc1-frames/v3"
        setup = dict(count=12, rbp_offset=-12, byte=0)
        store = dict(body=0, record=16, span=dict(start=60, end=69), setup=setup)
        divide = dict(body=0, record=20, signed=True, bits=32, span=dict(start=80, end=89))
        result = self.rows[-1]["result"]["functions"][0]["integer"]
        result.update(format="ocore-machine-body-contract-v9", records=25,
                      entry_policy="sysv_df_clear_private_frame", unresolved_x86_repeat_stores=[store])
        counts = [self.data["counts"], self.data["lanes"]["native"]["counts"]]
        for row in counts:
            row.update(unresolved_x86_repeat_stores=1, unresolved_x86_divide_faults=0)
        self.write()
        report = viewer.inspect_frames(self.root)
        self.assertEqual(report["schema"], "ostadix.frame-report/v3")
        self.assertEqual(report["first"]["unresolved_x86_repeat_stores"]["start"], 65)
        self.assertFalse(report["unit_admitted"])
        self.assertEqual(viewer.inspect_frames(self.root, "a.c")["counts"]["unresolved_x86_repeat_stores"], 0)
        result["unresolved_x86_divide_faults"] = [divide]
        for row in counts:
            row["unresolved_x86_divide_faults"] = 1
        self.write()
        self.assertEqual(viewer.inspect_frames(self.root)["counts"]["unresolved_x86_divide_faults"], 1)
        for obj, key, bad in [(setup, "rbp_offset", 0), (setup, "rbp_offset", -(1 << 31)),
                              (setup, "count", 13), (setup, "count", True), (setup, "count", 0),
                              (setup, "byte", 256), (setup, "byte", -1), (setup, "byte", False),
                              (result, "entry_policy", "unknown"), (store, "record", 20), (store, "record", 9),
                              (store["span"], "end", 68), (store["span"], "end", 81),
                              (result, "unresolved_x86_repeat_stores", []), (counts[1], "unresolved_x86_repeat_stores", 2),
                              (self.data, "schema", "ostadix.chibicc-cc1-frames/v2")]:
            with self.subTest(key=key):
                old, obj[key] = obj[key], bad
                self.write()
                self.assertRaises(ValueError, viewer.inspect_frames, self.root, "a.c")
                obj[key] = old


class LeafViewer(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.report = self.root / "report.json"
        pin = FrameViewer.pin
        self.data = dict(schema=viewer.LEAF_SCHEMA, status="MANIFEST_TEXT_MATCH", failures=[], matched=2,
                         required_occurrences=2, comparison_status="FAILED", comparison_differences=24,
                         plain_char_profile="target-default", occurrences=[], units=[],
                         **dict.fromkeys(viewer.FRAME_GATES, False))
        for key in ("required", "proposals", "inventory", "assembler", "comparison"):
            self.data[key] = pin(key, key.encode())
        for index, case in enumerate(("a.c", "test/b.c"), 1):
            unit = f"host/reference/{case}.s"

            def command(role):
                folder = f"{role}-{index:04}"
                cwd = "/unavailable/" + folder
                stdin = case if role == "object" else folder + "/input.s"
                cmd = dict(exit=0, stdin=pin(stdin, b"*" * 100), stdout=pin(folder + "/listing", b"log"),
                           stderr=pin(folder + "/stderr", b""), object=pin(folder + "/original.o", b"obj" * 10),
                           cwd=cwd, argv=["/unavailable/assembler", "--64", "-L", "-mrelax-relocations=no", "-aln",
                                          "--debug-prefix-map", cwd + "=.", "--listing-lhs-width=4",
                                          "--listing-cont-lines=0", "-o", "original.o", "-"],
                           environment=dict(PATH="/usr/bin:/bin", TZ="UTC", LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1"))
                if role != "object" and case == "a.c":  # Older replay identities omit the paths.
                    for key in ("stdin", "object"):
                        del cmd[key]["path"]
                return cmd

            saved = dict(command("object"), unit=unit, status="REFERENCE_OBJECT_MATCH",
                         bindings=pin(f"object-{index:04}/references.json", b"symbols"))
            self.data["units"].append(dict(unit=unit, status="REASSEMBLED", command=command("source"), saved=saved,
                                           input=dict(unit=unit, assembly=saved["stdin"])))
            original = dict(text=dict(bytes=4, sha256="a"*64), instructions=[0, 3], labels=[3])
            self.data["occurrences"].append(dict(unit=unit, function="sum", status="TEXT_MATCH", start=3, end=99,
                                                 source_sha256="b"*64, binding="global", command=command("proposal"),
                                                 original=original, proposed=deepcopy(original),
                                                 original_text_start=8, original_text_end=12, original_first_line=2))

    def read(self, *args, code=0):
        self.report.write_text(json.dumps(self.data))
        proc = subprocess.run([sys.executable, "-IB", VIEWER, self.root, "--leaves", *args],
                              capture_output=True, text=True, timeout=8)
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        return proc.stderr if code else proc.stdout

    def test_saved_manifest_is_separate_from_comparison_and_qualification(self):
        data = json.loads(self.read("--json"))
        self.assertEqual(data, viewer.inspect_leaves(self.report))
        self.assertEqual(data["reported_status"], "MANIFEST_TEXT_MATCH")
        self.assertEqual((data["comparison_status"], data["comparison_differences"]), ("FAILED", 24))
        self.assertTrue(data["inspection_only"])
        self.assertFalse(data["independently_verified"])
        self.assertTrue(all(data[k] is False for k in viewer.FRAME_GATES))
        self.assertNotIn("functions", data)
        text = self.read("--details")
        for word in ("2 selected", "2 matched", "FAILED", "manifest only", "routing", "test/b.c", "sum"):
            self.assertIn(word, text)
        self.assertNotIn("/unavailable", text)
        filtered = json.loads(self.read("--source", "a.c", "--function", "sum", "--json"))
        self.assertEqual(filtered["matched"], 2)
        self.assertEqual(filtered["functions"], [dict(source="a.c", function="sum", recorded=1, matched=1)])

    def test_failed_check_stays_failed_even_after_matching_every_occurrence(self):
        self.data.update(status="FAILED", failures=[dict(location="manifest", error="Unmet", detail="changed\x1b")])
        self.assertEqual(json.loads(self.read("--json"))["reported_status"], "FAILED")
        self.assertNotIn("\x1b", self.read("--details"))
        self.data["occurrences"][0].update(status="FAILED")
        del self.data["occurrences"][0]["command"]
        self.data.update(matched=1)
        self.assertIn("1 matched", self.read())
        for key in ("comparison_status", "plain_char_profile", "comparison_differences", "required_occurrences"):
            del self.data[key]
        self.data.update(units=[], occurrences=[], matched=0)
        self.assertIsNone(json.loads(self.read("--json"))["required_occurrences"])

    def test_filter_never_hides_invalid_counts_flags_or_text_evidence(self):
        original = self.data
        for mutate in (
            lambda d: d.update(matched=True), lambda d: d.update(required_occurrences=1),
            lambda d: d.update(status="FAILED"), lambda d: d.update(comparison_status="HOSTED_MATCH"),
            lambda d: d.update(compiler_output_routed_through_ocore=0),
            lambda d: d["units"][1]["command"].update(exit=False),
            lambda d: d["occurrences"][1]["proposed"].update(labels=[0]),
            lambda d: d["occurrences"][1]["proposed"]["text"].update(sha256="c"*64),
            lambda d: d["occurrences"][1].update(original_text_end=13),
            lambda d: d["occurrences"].append(d["occurrences"][1]),
        ):
            self.data = deepcopy(original)
            mutate(self.data)
            self.assertIn("error", json.loads(self.read("--source", "a.c", "--json", code=2)))

    def test_incompatible_modes_and_redirected_reports(self):
        for args in (("--next",), ("--assembly",), ("--frames",), ("--trace", "name"), ("--source", "unknown")):
            self.read(*args, code=2)
        with self.assertRaisesRegex(ValueError, "--leaves"):
            viewer.summarize(self.root)
        self.report.rename(self.root / "other")
        self.report.symlink_to("other")
        with self.assertRaisesRegex(ValueError, "redirected"):
            viewer.inspect_leaves(self.root)

    def pair(self, binding="global", effect=None):
        pin = FrameViewer.pin
        folder = self.root / "selector"
        lane = folder / "host"
        lane.mkdir(parents=True)
        (lane / "stderr").write_bytes(b"")
        self.selection = folder / "selection.json"
        self.data["comparison_differences"] = 2
        counts = dict(functions=4, broad_rejected=4, integer_rejected=1, integer_constructed=3,
                      unresolved_x86_divide_faults=0, unresolved_x86_repeat_stores=0,
                      selected=2, unavailable=1, refused=1)
        argv = ["/unavailable/example", "--stdin-jsonl", "--select-x86-leaves"]
        command = dict(exit=0, argv=argv, stderr=pin("stderr", b""))
        cases = ["a.c", "test/b.c"]
        pair = dict(left=["host", "reference"], right=["host", "diagnostic"], cases=2,
                    differences={k: ["assembly"] for k in cases})
        self.selector = dict(schema="ostadix.chibicc-leaf-selection/v1", status="SELECTIONS_RECORDED",
            expected=4, recorded=4, case_order=cases, comparisons=[pair], comparison_status="FAILED",
            comparison_differences=2, plain_char_profile="target-default", distinct_selected_ranges=1,
            failures=[], counts=counts, example=pin("example", b"exe"), inventory=self.data["inventory"],
            comparison=self.data["comparison"], lanes=dict(host=dict(command=command, counts=counts.copy(),
            requested=4, recorded=4)), **dict.fromkeys(viewer.FRAME_GATES, False))

        def save(path, rows):
            raw = b"".join(json.dumps(r, sort_keys=True, separators=(",", ":")).encode() + b"\n" for r in rows)
            path.write_bytes(raw)
            return pin(path.name, raw)

        records, required, proposed = [], [], []
        directive = ".local" if binding == "local" else ".globl"
        assembly = directive + " sum\n.text\n.type sum, @function\nsum:\nmovq $1, %rax\nret\n"
        mapping = []
        cursor = 0
        for line in assembly.splitlines(True):
            mapping.append(dict(start=cursor, end=cursor + len(line), source=dict(kind="instruction")))
            cursor += len(line)
        mapping[0]["source"] = dict(kind="symbol", effects=[dict(effect="binding", symbol=0, binding=effect or binding)])
        identity = dict(bytes=10, sha256="c"*64)
        rejected = dict(stage="rejected", reason="syntax",
                        detail=[dict(record=1, kind="Operand", reason="unsupported")])
        body = dict(stage="constructed", format="ocore-machine-body-contract-v7",
                    records=len(mapping), locations=0, unresolved=0, digest=identity)
        for i, (unit, occ) in enumerate(zip(self.data["units"], self.data["occurrences"])):
            event = unit["input"]
            event.update(configuration=identity, event=identity)
            occ["end"] = 100
            occ["binding"] = binding
            stdin = occ["command"]["stdin"]
            stdin.update(bytes=len(assembly), sha256=hashlib.sha256(assembly.encode()).hexdigest())
            for field in ("original", "proposed"):
                occ[field]["labels"] = []
            fields = dict(input=event, start=3, end=100, function="sum", source_sha256=occ["source_sha256"])
            proposed.append(dict(fields, assembly=assembly))
            required.append(dict(fields, assembly_sha256=occ["command"]["stdin"]["sha256"]))
            fn = dict(name="sum", start=3, end=100, sha256=occ["source_sha256"], integer=body, broad=rejected,
                      leaf=dict(state="selected", assembly=assembly, records=mapping))
            records.append(dict(input=event, result=dict(functions=[fn], unit_admitted=False,
                                compiler_output_routed_through_ocore=False, runtime_accepted=False)))
        for i, item in enumerate(deepcopy(records)):
            event = item["input"]
            event.update(unit=f"host/diagnostic/{cases[i]}.s", assembly=pin("asm", bytes([i])*100))
            fn = item["result"]["functions"][0]
            fn.update(sha256=str(i)*64, integer=rejected if i else body,
                      leaf=dict(state="unavailable") if i else dict(state="refused", reason="unsupported"))
            records.append(item)
        command["stdin"] = save(lane / "requests.jsonl", [r["input"] for r in records])
        command["stdout"] = save(lane / "records.jsonl", records)
        for key, rows in (("required", required), ("proposals", proposed)):
            self.selector[key] = self.data[key] = save(folder / (key + ".jsonl"), rows)
        self.selection.write_text(json.dumps(self.selector))

    def test_paired_local_definition_cannot_be_promoted(self):
        self.pair("local")
        args = ("--selection", self.selection, "--json")
        self.assertEqual(json.loads(self.read(*args))["matched"], 2)
        for occ in self.data["occurrences"]:
            occ["binding"] = "global"
        self.assertIn("function declaration", self.read(*args, code=2))

    def test_paired_binding_must_match_the_selected_source(self):
        self.pair("local", effect="global")
        self.assertIn("function binding", self.read("--selection", self.selection, "--json", code=2))

    def test_paired_counts_are_global_and_preserve_both_results(self):
        self.pair()
        args = ("--selection", self.selection, "--source", "a.c")
        result = json.loads(self.read(*args, "--json"))
        pair = result["selection"]
        self.assertEqual((pair["all_files"], pair["distinct_selected_ranges"]), (4, 1))
        self.assertEqual(pair["counts"], dict(self.selector["counts"], broad_constructed=0))
        self.assertEqual(result["comparison_status"], "FAILED")
        self.assertEqual((result["matched"], len(result["functions"])), (2, 1))
        self.assertFalse(result["independently_verified"])
        text = self.read("--selection", self.selection.parent)
        self.assertIn("4 functions   1 unavailable   1 refused   2 selected", text)
        self.assertNotIn("/unavailable/", text)
        self.data.update(status="FAILED", failures=[dict(location="manifest", error="Unmet", detail="changed")])
        self.assertEqual(json.loads(self.read(*args, "--json"))["reported_status"], "FAILED")
        self.assertNotIn("selection", json.loads(self.read("--json")))

    def test_paired_rejects_crosses_and_inconsistent_totals_even_outside_filter(self):
        self.pair()
        lane = self.selector["lanes"]["host"]
        for owner, key, bad in (
            (self.selector, "plain_char_profile", "signed"), (self.selector, "inventory", self.data["comparison"]),
            (self.selector, "distinct_selected_ranges", True), (self.selector, "runtime_accepted", True),
            (self.selector["counts"], "selected", 1), (lane["counts"], "refused", 0),
            (lane["command"], "argv", ["/unavailable/example", "--stdin-jsonl"]),
            (self.data["units"][1]["input"], "event", dict(bytes=10, sha256="f"*64)),
            (self.data["occurrences"][1], "function", "other"),
            (self.data["occurrences"][1]["command"], "stdin", FrameViewer.pin("input.s", b"changed")),
        ):
            with self.subTest(key=key):
                old, owner[key] = owner[key], bad
                self.selection.write_text(json.dumps(self.selector))
                self.assertIn("error", json.loads(self.read("--json", "--source", "a.c",
                                                            "--selection", self.selection, code=2)))
                owner[key] = old

    def test_repeated_originals_keep_binding_evidence_and_source_lines(self):
        bindings = self.data["units"][1]["saved"]["bindings"]
        digest = bindings["sha256"]
        bindings["sha256"] = "f" * 64
        self.read("--json", code=2)
        bindings["sha256"] = digest
        for line in (False, 0):
            self.data["occurrences"][1]["original_first_line"] = line
            self.read("--json", code=2)

    def test_identical_inputs_require_identical_assembly_outputs(self):
        self.pair()
        original = self.data
        for key, value in (("stdout", FrameViewer.pin("proposal-0002/listing", b"other")),
                           ("object", FrameViewer.pin("proposal-0002/original.o", b"other")),
                           ("argv", []), ("environment", {}), ("cwd", "/crossed")):
            self.data = deepcopy(original)
            self.data["occurrences"][1]["command"][key] = value
            with self.subTest(key=key):
                self.read("--selection", self.selection, "--source", "a.c", "--json", code=2)

    def test_replay_receipts_belong_to_their_own_command(self):
        self.pair()
        original = self.data
        for edit in ("source", "proposal", "redirect", "listing", "input", "mixed"):
            self.data = deepcopy(original)
            rows = self.data["units" if edit == "source" else "occurrences"]
            command = rows[1]["command"]
            if edit in ("source", "proposal"):
                rows[1]["command"] = rows[0]["command"]
            elif edit == "redirect":
                command["cwd"] = "/other/proposal-0002"
                command["argv"][6] = command["cwd"] + "=."
                for key in ("stdin", "stdout", "stderr", "object"):
                    command[key]["path"] = command[key]["path"].replace("/unavailable/", "/other/")
            elif edit == "mixed":
                del command["object"]["path"]
            else:
                command["stdout" if edit == "listing" else "stdin"]["path"] = "/wrong"
            with self.subTest(edit=edit):
                self.read("--selection", self.selection, "--source", "a.c", "--json", code=2)

    def test_original_leaf_origins_and_adjacent_ranges(self):
        left, right = self.data["occurrences"]
        right.update(original_text_start=9, original_text_end=13)
        self.assertIn("original leaf location", self.read("--json", code=2))
        right.update(original_text_start=8, original_text_end=12, original_first_line=3)
        self.assertIn("original leaf location", self.read("--json", code=2))
        self.data["units"].pop()
        left.update(end=51)
        right.update(unit=left["unit"], start=51, original_text_start=12, original_text_end=16,
                     original_first_line=8, source_sha256="c" * 64, function="next")
        self.read("--json")
        for changed in (dict(original_first_line=2), dict(original_text_start=13, original_text_end=17),
                        dict(start=52)):
            with self.subTest(changed=changed):
                old = right.copy()
                right.update(changed)
                self.assertIn("leaf lines or text ranges", self.read("--json", code=2))
                right.update(old)

    def test_repeated_claims_must_still_match_the_selected_instructions(self):
        self.pair()
        original = self.data
        for edit in ("short", "label", "outside"):
            self.data = deepcopy(original)
            for row in self.data["occurrences"]:
                if edit == "outside":
                    row.update(original_text_start=100, original_text_end=104)
                elif edit == "label":
                    row["original"].update(labels=[3])
                else:
                    row["original"].update(instructions=[0], text=dict(bytes=1, sha256="a" * 64))
                    row["original_text_end"] = row["original_text_start"] + 1
                row["proposed"] = deepcopy(row["original"])
            with self.subTest(edit=edit):
                self.read("--selection", self.selection, "--json", code=2)

    def diagnostic_rows(self):
        path = self.selection.parent / "host/records.jsonl"
        return [json.loads(line) for line in path.read_bytes().splitlines()]

    def save_diagnostics(self, rows):
        path = self.selection.parent / "host/records.jsonl"
        raw = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
        path.write_bytes(raw)
        self.selector["lanes"]["host"]["command"]["stdout"] = FrameViewer.pin(path.name, raw)
        self.selection.write_text(json.dumps(self.selector))

    def test_selection_groups_count_one_reason_per_occurrence(self):
        self.pair()
        rows = self.diagnostic_rows()
        functions = rows[-1]["result"]["functions"]
        first = functions[0]
        first["end"] = 50
        second = dict(deepcopy(first), name="other", start=50, end=100, sha256="d"*64)
        second["integer"]["detail"][0]["record"] = 3
        first["integer"]["detail"].append(dict(record=2, kind="Operand", reason="another issue"))
        functions.append(second)
        for counts in (self.selector["counts"], self.selector["lanes"]["host"]["counts"]):
            for key in ("functions", "unavailable", "broad_rejected", "integer_rejected"):
                counts[key] += 1
        self.save_diagnostics(rows)
        args = ("--selection", self.selection, "--json")
        self.assertNotIn("diagnostics", json.loads(self.read(*args))["selection"])
        details = json.loads(self.read(*args, "--details"))["selection"]["diagnostics"]
        self.assertEqual(details["counts"], dict(functions=5, unavailable=2, refused=1, selected=2))
        self.assertEqual(details["multiple_issues"], 1)
        self.assertEqual([(g["state"], g["count"], g["stage"], g["reason"]) for g in details["groups"]],
                         [("unavailable", 2, "syntax", "unsupported"), ("refused", 1, "selector", "unsupported")])
        self.assertEqual(details["groups"][0]["first"],
                         dict(source="test/b.c", function="sum", unit="host/diagnostic/test/b.c.s",
                              start=3, end=50, issue=first["integer"]["detail"][0]))

    def test_unselected_only_filters_preserve_global_counts_and_comparison(self):
        self.pair()
        rows = self.diagnostic_rows()
        rows[-2]["result"]["functions"][0]["name"] = "refused"
        rows[-1]["result"]["functions"][0]["name"] = "unavailable"
        self.save_diagnostics(rows)
        args = ("--selection", self.selection, "--json")
        for name, case in (("unavailable", "test/b.c"), ("refused", "a.c")):
            result = json.loads(self.read(*args, "--function", name, "--source", case))
            self.assertEqual((result["functions"], result["matched"], result["comparison_status"]), ([], 2, "FAILED"))
            self.assertEqual(result["selection"]["counts"]["functions"], 4)
            diag = result["selection"]["diagnostics"]
            self.assertEqual((diag["function"], diag["source"]), (name, case))
            self.assertEqual((diag["counts"][name], diag["counts"]["functions"], diag["counts"]["selected"]), (1, 1, 0))
            self.assertEqual([g["state"] for g in diag["groups"]], [name])
        self.read(*args, "--source", "a.c", "--function", "unavailable", code=2)
        self.read("--function", "unavailable", code=2)
        selected = json.loads(self.read(*args, "--function", "sum"))
        self.assertEqual(selected["selection"]["diagnostics"]["groups"], [])

    def test_selection_reasons_are_inert_and_filters_cannot_hide_invalid_rows(self):
        self.pair()
        rows = self.diagnostic_rows()
        leaf = rows[-2]["result"]["functions"][0]["leaf"]
        leaf["reason"] = "refusal\x1b\nline"
        self.save_diagnostics(rows)
        args = ("--selection", self.selection, "--details")
        text = self.read(*args, "--source", "a.c")
        self.assertIn("Whole report totals", text)
        self.assertIn("Filtered details", text)
        self.assertIn("refusal", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("/unavailable/", text)
        data = json.loads(self.read(*args, "--json", "--source", "a.c"))
        self.assertEqual(data["selection"]["diagnostics"]["groups"][0]["reason"], leaf["reason"])
        leaf["reason"] = ""
        self.save_diagnostics(rows)
        self.assertIn("missing leaf refusal", self.read(*args, "--source", "test/b.c", "--json", code=2))

    def test_paired_requires_local_intact_ledgers(self):
        self.pair()
        folder = self.selection.parent
        args = ("--selection", folder, "--json")
        self.read(*args)
        for name in ("selection.json", "required.jsonl", "proposals.jsonl", "host/requests.jsonl", "host/records.jsonl"):
            path = folder / name
            original = path.rename(self.root / "other")
            self.assertIn("error", json.loads(self.read(*args, code=2)))
            path.symlink_to(original)
            self.assertIn("error", json.loads(self.read(*args, code=2)))
            path.unlink()
            original.rename(path)
        path = folder / "proposals.jsonl"
        raw = path.read_bytes().replace(b"movq", b"addq")
        path.write_bytes(raw)
        self.read(*args, code=2)
        self.selector["proposals"] = self.data["proposals"] = FrameViewer.pin(path.name, raw)
        self.selection.write_text(json.dumps(self.selector))
        self.assertIn("selection differs", self.read(*args, code=2))
        proc = subprocess.run([sys.executable, "-IB", VIEWER, self.root, "--selection", folder], capture_output=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"requires --leaves", proc.stderr)
