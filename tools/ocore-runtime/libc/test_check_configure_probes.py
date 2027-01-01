"""Controls for retrospective, non-admitting musl configure classification."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("musl_roles", Path(__file__).with_name("check_configure_probes.py"))
roles = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(roles)


class ConfigureRolesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.build = Path(temporary.name)
        self.log = self.build / "configure.stdout"
        self.log.write_bytes(b"checking whether C compiler works... yes\n")
        self.step = {"name": "configure-original-libc", "started_ns": 1, "finished_ns": 8,
                     "cwd": str(self.build), "exit_code": 0, "log": str(self.log), "argv": ["configure"]}
        self.prefix = ["--target=i686-unknown-linux-musl", "-march=i686"]

    def event(self, key="a", link=False):
        source = {"path": str(self.build / "conf67-50-1.c"), "bytes": 15, "sha256": key * 64}
        args = self.prefix + (["-nostdlib", "-shared", "-Wl,--gc-sections"] if link else ["-c"])
        args += ["-o", "/dev/null", "./conf67-50-1.c"]
        unit = {"id": key + ":0", "kind": "clang", "producer": "clang-llvm-v1",
                "source": source, "dependencies": [source], "replay_exit_code": 0, "ir": {}}
        return {"id": key, "kind": "clang", "producer": "clang-llvm-v1", "units": [unit],
                "sources": [source], "classification": "compile", "state": "finished", "exit_code": 0,
                "build_step": {"index": 0, "name": self.step["name"]}, "cwd": str(self.build),
                "started_ns": 2, "finished_ns": 3, "argv": args, "expanded_argv": args,
                "capture_errors": [], "outputs": [], "response_files": []}

    def classify(self, events):
        return roles.configure_rule(events, self.step, self.build, self.prefix, [roles.musl.info(self.log)])

    def test_exact_invocations_cover_overwritten_compile_and_link_inputs(self):
        first, second = self.event(), self.event("b", link=True)
        result = self.classify([first, second, {"units": []}])
        self.assertEqual(result["role"], "configure_probe")
        self.assertEqual(result["unit_ids"], ["a:0", "b:0"])
        self.assertNotIn("source", result)
        for events in ([], [first, first], [dict(first, units=first["units"] * 2)]):
            with self.assertRaises(ValueError):
                self.classify(events)

    def test_untrusted_stage_output_and_changed_commands_fail_closed(self):
        event = self.event()
        for field, value in [
                ("outputs", [{"path": "helper.o"}]), ("capture_errors", ["interrupted"]),
                ("exit_code", 1), ("state", "running"), ("started_ns", 0), ("finished_ns", 10),
                ("build_step", {"index": 0, "name": "build-original-libc"}),
                ("build_step", {"index": 1, "name": "configure-original-libc"}),
                ("cwd", "/"), ("response_files", ["args"]), ("producer", "unknown"),
                ("sources", [dict(event["sources"][0], sha256="0"*64)])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.classify([dict(event, **{field: value})])
        for index, replacement in [(0, "--target=other"), (1, "-oextra.o"), (-4, "-S"),
                                   (-2, "tool.o"), (-1, "src/thread/pthread_create.c")]:
            changed = copy.deepcopy(event)
            changed["argv"][index] = replacement
            with self.assertRaises(ValueError):
                self.classify([changed])

    def test_source_dependency_is_unique_even_across_repeated_path_hashes(self):
        event = self.event()
        [source] = event["sources"]
        dependencies = event["units"][0]["dependencies"]
        dependencies.append(dict(source, path=str(self.build / "float.h")))
        self.assertEqual(self.classify([event])["unit_ids"], ["a:0"])
        for duplicate in (source, dict(source, sha256="0" * 64)):
            dependencies.append(duplicate)
            with self.assertRaisesRegex(ValueError, "invalid configure source"):
                self.classify([event])
            dependencies.pop()

    def test_compiler_and_replay_must_match_the_selected_clang(self):
        frontend = {"invoked_path": "/sdk/clang", "version": "clang 22"}
        event = dict(self.event(), frontend=frontend, compiler="/sdk/clang")
        unit = dict(event["units"][0], frontend_version="clang 22", replay_argv=["/sdk/clang", "-S"])
        roles.check_compiler(event, unit, frontend)
        with self.assertRaisesRegex(ValueError, "compiler differs"):
            roles.check_compiler(dict(event, compiler="/other/clang"),
                                 dict(unit, replay_argv=["/other/clang", "-S"]), frontend)
        for changed in (dict(unit, replay_argv=["/other/clang"]), dict(unit, frontend_version="clang 21")):
            with self.assertRaisesRegex(ValueError, "compiler differs"):
                roles.check_compiler(event, changed, frontend)

    def test_membership_and_conflicting_role_rejections_use_the_real_worker(self):
        event = self.event()
        rule = self.classify([event])
        for complete, reached, required, expected in [
                (True, [], [], True), (False, [], [], False),
                (True, ["a"], [], False), (True, [], [{"captured_unit_ids": ["a:0"]}], False)]:
            partition = roles.worker.partition_units(event["units"], required,
                {"non_lowering_units": [rule]}, {}, [event], [self.step], self.build,
                membership={"complete": complete, "contributing_invocation_ids": reached})
            self.assertIs(partition["complete"], expected)
        self.log.write_bytes(b"changed")
        partition = roles.worker.partition_units(event["units"], [], {"non_lowering_units": [rule]},
            {}, [event], [self.step], self.build, membership={"complete": True, "contributing_invocation_ids": []})
        self.assertFalse(partition["complete"])
        self.assertIn("artifact hash", partition["issues"][0])

    def test_runtime_failures_cannot_hide_in_the_original_assembly_debt(self):
        item = {"id": "asm", "source": "crt1.s", "invocation_ids": ["a"], "failed_invocation_ids": ["a"]}
        report = {"failed_required_units": [item], "invocations": [{"id": "a", "capture_errors": ["assembly"]}],
                  "issues": ["1 captured LLVM units have no explicit lowering/non-lowering role",
                             "invocation a: assembly", "required unit incomplete: asm (crt1.s)"]}
        roles.check_failed_requirements(report, ["probe"], {"asm": ["assembly"]})
        with self.assertRaises(ValueError):
            roles.check_failed_requirements(report, ["probe"], {})
        report["issues"].append("compiler failed")
        with self.assertRaises(ValueError):
            roles.check_failed_requirements(report, ["probe"], {"asm": ["assembly"]})

    def test_original_report_bytes_are_bound_even_when_reconstruction_is_incomplete(self):
        record = {"units": [], "capture_complete": False, "issues": ["unsupported"]}
        self.log.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        identity = roles.musl.info(self.log)
        with patch.object(roles.worker, "make_report", return_value=record):
            self.assertEqual(roles.recheck_report(self.build, identity), record)
            record["issues"] = []
            with self.assertRaisesRegex(ValueError, "reconstruction differs"):
                roles.recheck_report(self.build, identity)


if __name__ == "__main__":
    unittest.main()
