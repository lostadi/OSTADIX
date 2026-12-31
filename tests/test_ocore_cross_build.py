"""Controls for per-target Clang configuration and retained cross-build evidence."""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


PATH = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance/check_runtime.py"
SPEC = importlib.util.spec_from_file_location("cross_build_checker", PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)
VARIABLE = "OCORE_CLANG_TARGET_FLAGS"


class CrossBuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.gcc = self.root / "gcc"
        self.gcc.mkdir()
        self.settings = {"sysroot": str(self.root), "gcc_install_dir": str(self.gcc),
                         "march": "rv64gc", "mabi": "lp64d"}
        path = PATH.with_name("chibicc.profile.json")
        self.profile = checker.resolve_profile_inputs(json.loads(path.read_bytes()), path, None)
        self.targets = {target["id"]: target for target in self.profile["targets"]}
        self.rv = self.targets["riscv64-lp64d"]
        self.flags = ["--target=riscv64-unknown-linux-gnu", "--sysroot=" + str(self.root),
                      "--gcc-install-dir=" + str(self.gcc), "-march=rv64gc", "-mabi=lp64d", "-fuse-ld=lld"]

    def test_explicit_target_flags_include_original_abi(self):
        self.assertEqual(checker.clang_target_flags(self.rv, self.settings), self.flags)
        settings = {"sysroot": str(self.root), "gcc_install_dir": str(self.gcc)}
        self.assertEqual(checker.clang_target_flags(self.targets["aarch64-aapcs64"], settings),
                         ["--target=aarch64-unknown-linux-gnu", *self.flags[1:3], "-fuse-ld=lld"])

    def test_signed_char_requires_explicit_replay_and_rejects_overrides(self):
        for flag in ("unsigned", True, "-fsigned-char", "signed -O3"):
            with self.assertRaises(checker.Unmet):
                checker.clang_target_flags(self.rv, dict(self.settings, plain_char=flag))
        self.flags = checker.clang_target_flags(self.rv, dict(self.settings, plain_char="signed"))
        self.assertEqual(self.flags[-2:], ["-fsigned-char", "-fuse-ld=lld"])
        checker.check_cross_commands(*self.captured())
        for change in ([], ["-funsigned-char"], ["-fsigned-char", "-fno-signed-char"]):
            args = self.captured()
            replay = args[0]["units"][1]["replay_argv"]
            index = replay.index("-fsigned-char")
            replay[index:index+1] = change
            with self.assertRaises(checker.Unmet):
                checker.check_cross_commands(*args)

    def test_checkpoint_write_failure_preserves_last_report(self):
        runner = checker.Runner(self.profile, self.toolchain(), self.root / "out")
        runner.save()
        path = runner.output / "report.json"
        first = path.read_bytes()
        runner.record["extra"] = "incomplete"
        with patch.object(Path, "replace", side_effect=OSError("disk quota exceeded")):
            with self.assertRaises(OSError):
                runner.save()
        self.assertEqual(path.read_bytes(), first)
        runner.save()
        self.assertEqual(json.loads(path.read_bytes())["extra"], "incomplete")

    def test_failed_pid_checkpoint_still_supervises_child(self):
        runner = checker.Runner(self.profile, self.toolchain(), self.root / "out")
        probe = [sys.executable, "-I", "-c", "print('finished')"]
        with patch.object(runner, "save", side_effect=[None, OSError("disk quota exceeded")]):
            with self.assertRaisesRegex(OSError, "disk quota"):
                runner.command(probe, runner.output, "retained", timeout=5)
        row = runner.record["commands"][-1]
        self.assertEqual(row["exit_code"], 0)
        self.assertEqual(Path(row["stdout"]["path"]).read_text(), "finished\n")

    def test_unknown_abi_architecture_and_partial_options_fail(self):
        for settings in [None, [], {}, dict(self.settings, mabi="lp64"), dict(self.settings, extra=True),
                         *(self.settings_without(k) for k in self.settings),
                         self.settings_without("march", "mabi")]:
            with self.subTest(settings=settings), self.assertRaises(checker.Unmet):
                checker.clang_target_flags(self.rv, settings)
        for native in [None, {"triple": "aarch64-unknown-linux-gnu"},
                       {"triple": "riscv64-unknown-linux-gnu$(shell id)"}]:
            with self.subTest(native=native), self.assertRaises(checker.Unmet):
                checker.clang_target_flags(dict(self.rv, native_target=native), self.settings)

    def settings_without(self, *keys):
        return {k: v for k, v in self.settings.items() if k not in keys}

    def test_make_shell_and_noncanonical_directory_names_are_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.gcc, target_is_directory=True)
        # Create real unsafe directories so a rejected name cannot be attributed to absence.
        names = ["$(shell id)", "gcc x", "gcc;true", "gcc\nx", "gcc#x", "gcc:target"]
        for name in names:
            (self.root / name).mkdir()
        for key in ("sysroot", "gcc_install_dir"):
            for value in ["gcc", str(alias), str(PATH), str(self.gcc) + "/..", str(self.gcc) + "/",
                          *(str(self.root / name) for name in names)]:
                with self.subTest(key=key, value=value), self.assertRaises(checker.Unmet):
                    checker.clang_target_flags(self.rv, dict(self.settings, **{key: value}))
        for key in ("march", "mabi"):
            for value in ["rv64gc -O3", "x;false", "$(shell id)", "-B/tool", "x\n", True]:
                with self.subTest(key=key, value=value), self.assertRaises(checker.Unmet):
                    checker.clang_target_flags(self.rv, dict(self.settings, **{key: value}))

    def captured(self):
        linker = {"path": "/sdk/bin/lld", "bytes": 123, "sha256": "1" * 64}
        tool = dict(linker, invoked_path="/sdk/bin/ld.lld")
        producers, events, units = {}, [], []
        for name in ("entry", "cold"):
            compile_args = ["-std=c11", *self.flags[:-1]]
            event = {"kind": "clang", "id": name, "driver_kind": "clang",
                     "expanded_argv": [*compile_args, "-c", name + ".c"]}
            event["argv"] = event["expanded_argv"][:]
            events.append(event)
            units.append({"id": name + ":0", "replay_argv": ["/sdk/bin/clang", *compile_args,
                                                             "-S", "-emit-llvm", name + ".c"]})
            producers[name + ":0"] = {"invocation": name, "driver": "clang"}
        driver = {"id": "driver", "kind": "clang", "driver_kind": "clang",
                  "expanded_argv": [*self.flags[:-1], "entry.o", "cold.o", self.flags[-1]],
                  "selected_linker": deepcopy(tool), "native_tool_invocation_ids": ["child"],
                  "state": "finished", "exit_code": 0, "capture_errors": []}
        driver["argv"] = driver["expanded_argv"][:]
        child = {"id": "child", "kind": "linker", "driver_kind": "ld.lld", "tool": tool,
                 "parent_invocation_id": "driver", "state": "finished", "exit_code": 0,
                 "capture_errors": [], "effective_argv": [self.flags[1], "-m", "elf64lriscv", "entry.o", "cold.o"]}
        child["argv"] = child["expanded_argv"] = child["effective_argv"][:]
        events.extend([driver, child])
        capture = {"units": units, "invocations": events, "runtime_output_membership": {
            "contributing_invocation_ids": [event["id"] for event in events]}}
        return capture, producers, self.flags, linker

    def test_every_compile_replay_and_link_requires_one_ordered_profile(self):
        checker.check_cross_commands(*self.captured())
        for location in ("compile", "replay", "driver"):
            expected = self.flags if location == "driver" else self.flags[:-1]
            for flag in expected:
                for action in ("omit", "duplicate", "reorder"):
                    args = self.captured()
                    capture = args[0]
                    argv = {"compile": capture["invocations"][1]["expanded_argv"],
                            "replay": capture["units"][1]["replay_argv"],
                            "driver": capture["invocations"][2]["expanded_argv"]}[location]
                    if action == "omit":
                        argv.remove(flag)
                    elif action == "duplicate":
                        argv.append(flag)
                    else:
                        a, b = argv.index(flag), argv.index(expected[(expected.index(flag) + 1) % len(expected)])
                        argv[a], argv[b] = argv[b], argv[a]
                    with self.subTest(location=location, flag=flag, action=action), self.assertRaises(checker.Unmet):
                        checker.check_cross_commands(*args)

    def test_overriding_options_cannot_hide_in_the_replay(self):
        for option in [["-target", "aarch64-unknown-linux-gnu"], ["-isysroot", "/host"],
                       ["--gcc-toolchain=/host"], ["-fuse-ld=lld"], ["--ld-path=/host/ld"]]:
            args = self.captured()
            args[0]["units"][1]["replay_argv"].extend(option)
            with self.subTest(option=option), self.assertRaises(checker.Unmet):
                checker.check_cross_commands(*args)

    def test_driver_and_linker_must_match_the_pinned_tool(self):
        for index, field in [(2, "selected_linker"), (3, "tool")]:
            for key, value in [("path", "/foreign/lld"), ("bytes", 122), ("sha256", "2" * 64)]:
                args = self.captured()
                args[0]["invocations"][index][field][key] = value
                with self.subTest(record=field, key=key), self.assertRaises(checker.Unmet):
                    checker.check_cross_commands(*args)
        for detached in ("child", "driver"):
            args = self.captured()
            if detached == "child":
                args[0]["runtime_output_membership"]["contributing_invocation_ids"].remove("child")
            else:
                args[0]["invocations"][2]["native_tool_invocation_ids"] = []
            with self.subTest(detached=detached), self.assertRaises(checker.Unmet):
                checker.check_cross_commands(*args)

    def test_actual_linker_requires_exactly_one_matching_sysroot(self):
        for leading in [[], ["--sysroot=/host"], [self.flags[1], self.flags[1]],
                        [self.flags[1], "--sysroot=/host"]]:
            args = self.captured()
            args[0]["invocations"][3]["effective_argv"][:1] = leading
            with self.subTest(leading=leading), self.assertRaises(checker.Unmet):
                checker.check_cross_commands(*args)

    def test_successful_driver_and_actual_lld_are_required(self):
        for index in (2, 3):
            for field, value in [("state", "running"), ("exit_code", 1), ("exit_code", False),
                                 ("capture_errors", ["failed trace"])]:
                args = self.captured()
                args[0]["invocations"][index][field] = value
                with self.subTest(index=index, field=field, value=value), self.assertRaises(checker.Unmet):
                    checker.check_cross_commands(*args)
        for field, value in [("driver_kind", "ld"), ("parent_invocation_id", "unknown")]:
            args = self.captured()
            args[0]["invocations"][3][field] = value
            with self.subTest(field=field), self.assertRaises(checker.Unmet):
                checker.check_cross_commands(*args)
        args = self.captured()
        args[0]["runtime_output_membership"]["contributing_invocation_ids"].remove("driver")
        with self.assertRaises(checker.Unmet):
            checker.check_cross_commands(*args)

    def test_actual_linker_requires_exactly_one_target_emulation(self):
        rv = ["-m", "elf64lriscv"]
        for options in [[], ["-m"], ["-m", "elf_x86_64"], rv * 2, [*rv, "-m", "aarch64linux"],
                        [*rv, "-melf_x86_64"], [*rv, "--emulation=elf_x86_64"]]:
            args = self.captured()
            args[0]["invocations"][3]["effective_argv"][1:3] = options
            with self.subTest(options=options), self.assertRaises(checker.Unmet):
                checker.check_cross_commands(*args)
        self.flags = ["--target=aarch64-unknown-linux-gnu", *self.flags[1:3], "-fuse-ld=lld"]
        args = self.captured()
        with self.assertRaisesRegex(checker.Unmet, "emulation"):
            checker.check_cross_commands(*args)
        args[0]["invocations"][3]["effective_argv"][2] = "aarch64linux"
        checker.check_cross_commands(*args)

    def toolchain(self):
        tools = {}
        for key in ("olangc", "ocorec", "llvm_library", "inventory_helper"):
            path = self.root / (key + ".py" if key == "inventory_helper" else key)
            path.write_text("# fixture\n")
            tools[key] = checker.artifact(path)
        return {"schema": checker.TOOL_SCHEMA, "tools": tools, "environment": {},
                "clang_targets": {self.rv["id"]: self.settings}}

    def test_rejects_unknown_target_and_toolchain_wide_override(self):
        for changes in [{"clang_targets": {"unknown": self.settings}}, {"environment": {VARIABLE: "[]"}}]:
            with self.subTest(changes=changes), self.assertRaises(checker.Unmet):
                checker.Runner(self.profile, dict(self.toolchain(), **changes), self.root / "out")

    def test_target_flags_are_isolated_between_subprocesses(self):
        with patch.dict(os.environ, {VARIABLE: "ambient"}):
            runner = checker.Runner(self.profile, self.toolchain(), self.root / "out")
            probe = [sys.executable, "-I", "-c", f"import os; print(os.getenv('{VARIABLE}', 'null'))"]
            aarch64 = ["--target=aarch64-unknown-linux-gnu", *self.flags[1:3], "-fuse-ld=lld"]
            for label, flags in (("cross", self.flags), ("native", None), ("second", aarch64)):
                row = runner.command(probe, runner.output, label, clang_flags=flags)
                self.assertEqual(row["exit_code"], 0)
                self.assertEqual(json.loads(Path(row["stdout"]["path"]).read_bytes()), flags)
                self.assertEqual(row.get("clang_target_flags"), flags)
            self.assertNotIn(VARIABLE, runner.environment)
            self.assertEqual(os.environ[VARIABLE], "ambient")


class ObjectSymbolTests(unittest.TestCase):
    def setUp(self):
        self.inventory = {"definitions": [{"name": "export", "binding": 1}, {"name": "local", "binding": 0}],
                          "undefined_symbols": ["__trunctfdf2", "weak"],
                          "generated_floating_helper_requirements": [{"name": "__trunctfdf2"}]}
        self.symbols = b"export T 1a 20\n__trunctfdf2 U 0 0\nweak w 0 0\n"

    def test_local_symbols_and_implicit_helpers_are_distinct(self):
        self.assertEqual(checker.external_symbols(self.symbols, self.inventory),
                         {"defined": ["export"], "undefined": ["__trunctfdf2", "weak"],
                          "generated_helpers": ["__trunctfdf2"]})

    def test_incomplete_duplicate_and_malformed_symbol_output_fail(self):
        for data in (b"", self.symbols + b"weak w 0 0\n", self.symbols.replace(b" w ", b" W "),
                     self.symbols.replace(b" T ", b" ? "), self.symbols.replace(b"1a", b"bad!"),
                     self.symbols.replace(b"export", b"local")):
            with self.subTest(data=data), self.assertRaises(checker.Unmet):
                checker.external_symbols(data, self.inventory)

    def test_hidden_helper_does_not_disappear_with_undefined_name(self):
        self.inventory["undefined_symbols"] = ["weak"]
        with self.assertRaisesRegex(checker.Unmet, "generated floating helper"):
            checker.external_symbols(b"export T 1a 20\nweak w 0 0\n", self.inventory)
