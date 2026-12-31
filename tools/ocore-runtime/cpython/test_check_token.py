#!/usr/bin/env python3
"""Local replay guards. The original-source comparison runs in check_token.py."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("token_replay", Path(__file__).with_name("check_token.py"))
token = importlib.util.module_from_spec(spec)
spec.loader.exec_module(token)


class TokenReplay(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.source, self.out = root / "src", root / "out"
        self.recipe = token.token_recipe()

    def test_only_the_build_goal_changes(self):
        original = json.loads(token.RECIPE.read_bytes())
        self.assertEqual(self.recipe["commands"][1]["argv"], ["make", "-j{jobs}", "Parser/token.o"])
        self.recipe["commands"][1] = original["commands"][1]
        self.assertEqual(self.recipe, original)

    def test_mismatched_inputs_never_start_a_build(self):
        path = self.source / token.TOKEN
        path.parent.mkdir(parents=True)
        path.write_text("wrong source")
        args = argparse.Namespace(source=self.source, llvm_bin=self.source, ocorec=path, llvm_library=path,
                                  llvm_sha256="0" * 64, output=self.out)
        with patch.object(token.subprocess, "run", side_effect=AssertionError("unexpected dispatch")), \
                patch.object(token.platform, "system", return_value="Linux"), \
                patch.object(token.platform, "machine", return_value="x86_64") as machine:
            with self.assertRaisesRegex(ValueError, "token.c SHA-256"):
                token.replay(args)
            with patch.object(token, "TOKEN_SHA256", token.info(path)["sha256"]):
                with self.assertRaisesRegex(ValueError, "LLVM library SHA-256"):
                    token.replay(args)
            args.output = self.source / "nested"
            with self.assertRaisesRegex(ValueError, "outside"):
                token.replay(args)
            machine.return_value = "aarch64"
            with self.assertRaisesRegex(ValueError, "x86-64 Linux"):
                token.replay(args)
        self.assertFalse(self.out.exists())

    def test_capture_exit_one_requires_successful_steps_and_bound_inputs(self):
        def artifact(path, data="test"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
            return token.info(path)

        build = self.out / "build"
        values = {"source": self.source, "build": build, "jobs": 1}
        steps = [{"cwd": str(build), "name": cmd["name"], "argv": [arg.format_map(values) for arg in cmd["argv"]], "exit_code": 0}
                 for cmd in self.recipe["commands"]]
        llvm = self.out / "capture/units/original/unit-0.ll"
        ir = artifact(llvm, 'target triple = "x86_64-unknown-linux-gnu"\ntarget datalayout = "e"\n')
        main, depfile = self.source / token.TOKEN, llvm.with_suffix(".d")
        config = artifact(build / "pyconfig.h")
        headers = [self.source / f"Include/{name}" for name in ("Python.h", "internal/pycore_token.h", "extra.h")]
        deps = [config, *[artifact(path) for path in sorted([main, *headers])]]
        rule = f"{llvm}: {main} pyconfig.h \\\n " + " ".join(map(str, headers))
        depfile.write_text(rule)
        clang = self.out / "clang"
        frontend = dict(artifact(clang), invoked_path=str(clang), llvm_version="22.1.6", version="clang test")
        worker = self.out / "capture/capture-worker.py"
        worker.write_bytes((token.SCRIPTS / "ocore_runtime_capture.py").read_bytes())
        unit = dict(source=token.info(main), replay_exit_code=0, id="original:0", producer="clang-llvm-v1", kind="clang",
                    ir=dict(ir, format="llvm-text", data_layout="e", target_triple="x86_64-unknown-linux-gnu"),
                    dependencies=deps, frontend_version=frontend["version"],
                    replay_argv=[str(clang), "-S", "-emit-llvm", "-MD", "-MF", str(depfile), "-o", str(llvm), str(main)])
        argv = ["-c", "-o", "Parser/token.o", str(main)]
        event = dict(id="original", compiler=str(clang), cwd=str(build), argv=argv, expanded_argv=argv,
                     state="finished", kind="clang", driver_kind="clang", producer="clang-llvm-v1", classification="compile",
                     capture_worker=token.info(worker), frontend=frontend, response_files=[], sources=[unit["source"]],
                     exit_code=0, capture_errors=[], units=[unit], outputs=[artifact(build / "Parser/token.o")],
                     build_step={"index": 1, "name": steps[1]["name"]})
        artifact(self.out / "capture/events/original.json", json.dumps(event))
        report = dict(schema="ocore-runtime-capture-v1", capture_complete=False, runtime_complete=False,
                      ocore_lowering_complete=False, dependency_closure_complete=False, native_execution_qualified=False,
                      tools={"clang": frontend}, capture_worker={"artifact": token.info(worker)},
                      source=dict(self.recipe["source"], path=str(self.source), clean_at_start=True),
                      manifest=artifact(self.out / "token.recipe.json", json.dumps(self.recipe)),
                      build_steps=steps, invocations=[event])

        def read(data):
            (self.out / "capture/report.json").write_text(json.dumps(data))
            return token.capture_input(self.out, self.source, self.recipe, clang)

        with patch.object(token, "TOKEN_SHA256", unit["source"]["sha256"]):
            self.assertEqual(str(read(report)), ir["path"])
            for keys, value in [
                (("source", "revision"), "0" * 40), (("runtime_complete",), True),
                (("native_execution_qualified",), True), (("dependency_closure_complete",), True),
                (("build_steps", 0, "exit_code"), 1), (("build_steps", 1, "exit_code"), False),
                (("build_steps", 1, "argv"), ["make"]), (("invocations",), [event, event]),
                (("build_steps", 1, "cwd"), "/wrong"),
                (("invocations", 0, "classification"), "link"), (("invocations", 0, "sources"), []),
                (("invocations", 0, "capture_worker"), {}), (("invocations", 0, "frontend"), {}),
                (("invocations", 0, "units", 0, "id"), "crossed:0"),
                (("invocations", 0, "units", 0, "producer"), "rust"),
                (("invocations", 0, "capture_errors"), ["broken"]),
                (("invocations", 0, "exit_code"), False), (("invocations", 0, "exit_code"), 0.0),
                (("invocations", 0, "build_step", "index"), True), (("invocations", 0, "build_step", "index"), 1.0),
                (("invocations", 0, "units", 0, "replay_exit_code"), False),
                (("invocations", 0, "units", 0, "replay_exit_code"), 0.0),
                (("invocations", 0, "units", 0, "replay_argv"), ["clang"]),
                (("invocations", 0, "units", 0, "ir", "target_triple"), "aarch64-unknown-linux-gnu"),
                (("invocations", 0, "units", 0, "dependencies"), [config]),
                (("invocations", 0, "units", 0, "dependencies"), [d for d in deps if not d["path"].endswith("extra.h")]),
            ]:
                changed = node = copy.deepcopy(report)
                for key in keys[:-1]:
                    node = node[key]
                node[keys[-1]] = value
                with self.subTest(keys=keys), self.assertRaises(ValueError):
                    read(changed)
            for args in (["-c", "-o", "Parser/other.o", str(main)], argv + ["-o", "wrong.o"],
                         ["-owrong.o", *argv], ["-o", "wrong.o", *argv]):
                crossed = dict(event, argv=args, expanded_argv=args)
                with self.subTest(argv=args), self.assertRaisesRegex(ValueError, "compile command"):
                    read(dict(report, invocations=[crossed]))
            other = dict(unit, replay_argv=["/other/clang", *unit["replay_argv"][1:]])
            with self.assertRaisesRegex(ValueError, "compile command"):
                read(dict(report, invocations=[dict(event, compiler="/other/clang", units=[other])]))
            with self.assertRaisesRegex(ValueError, "common source command"):
                read(dict(report, invocations=[dict(event, state="failed")]))
            for change in (f"{llvm}: pyconfig.h", rule.replace(str(llvm), "wrong"), rule + "\nother: pyconfig.h"):
                depfile.write_text(change)
                with self.assertRaises(ValueError):
                    read(report)
            depfile.write_text(rule)
            (build / "pyconfig.h").write_text("changed")
            with self.assertRaisesRegex(ValueError, "artifact changed"):
                read(report)

    def test_reject_missing_corruption_control_or_scope_change(self):
        result = dict(schema="ocore-cpython-token-development-proof-v1",
                      scope="whole-upstream-token-source-hosted-x86-compiler-development-gate",
                      function_definitions=3, globals=69, token_name_count=67, int32_boundary_cases=12719,
                      exhaustive_byte_cases={"one": 256, "two": 65536, "three": 16777216},
                      output=token.EXPECTED, independently_corrupted_oracle_rejected=True,
                      matched_original_object=True, reproducible_own_object=True,
                      runtime_complete=False, full_runtime_capture_complete=False, all_three_equivalent=False,
                      dependency_closure_complete=False, native_execution_qualified=False)
        result["harness"] = token.info(token.ROOT / "tests/fixtures/ocore_cpython_token_harness.c")
        for key, name in (("own_object", "token.o"), ("native_module", "token.native.json"), ("source", token.TOKEN),
                          ("llvm", "token.ll"), ("compiler", "ocorec"), ("independent_verification", "oracle/verification.json"),
                          ("oracle_copy", "oracle/oracle.o"), ("executable", "oracle/token.elf"),
                          ("capture", "capture/report.json"), ("original_oracle_object", "build/Parser/token.o")):
            path = self.out / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(key)
            result[key] = token.info(path)
        inputs = self.out, self.out, self.out / "token.ll", self.out / "ocorec"
        token.check_result(result, *inputs)
        for key, value in result.items():
            with self.subTest(field=key), self.assertRaises(ValueError):
                token.check_result({**result, key: float(value) if type(value) is int else not value}, *inputs)


if __name__ == "__main__":
    unittest.main()
