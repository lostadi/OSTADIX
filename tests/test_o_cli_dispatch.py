"""Process-level tests for the repository-owned lowercase ``o`` dispatcher."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
O_CLI = PROJECT_ROOT / "scripts" / "o-cli.sh"
O_KERNEL_CLI = PROJECT_ROOT / "scripts" / "o-kernel.sh"
QUICKSTART = PROJECT_ROOT / "o-node-quickstart.sh"


class LowercaseCliDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fake = Path(self.temporary.name) / "capture"
        self.fake.write_text(
            "#!/bin/sh\nfor arg in \"$@\"; do printf 'arg=<%s>\\n' \"$arg\"; done\n",
            encoding="utf-8",
        )
        self.fake.chmod(0o755)
        self.environment = os.environ.copy()
        for variable in (
            "O_LANG_OCLI_BIN",
            "O_LANG_OLANGC_BIN",
            "O_LANG_EVALUATOR_BIN",
            "O_LANG_OCOREC_BIN",
            "O_LANG_DEVICE_BIN",
            "O_LANG_CAPACITY_BIN",
            "O_LANG_LIVE_BIN",
            "O_LANG_OGIT_BIN",
            "O_LANG_NODE_BIN",
            "O_LANG_OCTL_BIN",
            "O_LANG_REGISTRY_BIN",
            "O_LANG_INFO_BIN",
        ):
            self.environment[variable] = str(self.fake)

    def run_cli(
        self,
        *arguments: str,
        environment: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        environment = (environment or self.environment).copy()
        # The compatibility script has no command parser: intent forms can test
        # its exact forwarding with a capture tool, while operational routes are
        # exercised through the actual compiled native dispatcher.
        intent = {"run", "routes", "optimize", "plan", "explain", "inspect", "computation", "object", "operation", "realizations", "observe", "replan", "help", "--help", "-h"}
        if arguments and arguments[0] not in intent:
            native = os.environ.get("O_LANG_NATIVE_CLI_BIN")
            if native is None:
                native = str(PROJECT_ROOT / "target" / "debug" / "o-cli")
            if not Path(native).is_file():
                self.fail("build native o-cli or set O_LANG_NATIVE_CLI_BIN before testing native dispatch")
            environment["O_LANG_OCLI_BIN"] = native
        return subprocess.run(
            [str(O_CLI), *arguments],
            cwd=PROJECT_ROOT,
            env=environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def assert_dispatch(
        self,
        arguments: tuple[str, ...],
        expected: list[str],
        environment: dict[str, str] | None = None,
    ) -> None:
        result = self.run_cli(*arguments, environment=environment)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [f"arg=<{arg}>" for arg in expected])

    def test_runtime_commands_reach_catalog_without_evaluator_or_build(self) -> None:
        self.environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        for name, flag in [
            ("runtime-check", "--source-checkout"),
            ("runtime-report", "--details"),
            ("cpython-token", "--llvm-sha256"),
            ("lua-frames", "--require-buffer-layout"),
            ("lua-provider-stage", "--olangc"),
            ("glibc-jumps", "--cross-archives"),
            ("glibc-jump-asm", "--host-archives"),
            ("glibc-jump-syntax", "--ocorec-sha256"),
            ("glibc-jump-csel", "--jump-asm"),
            ("glibc-jump-rv64", "--jump-asm"),
            ("glibc-jump-trace", "--jumps"),
            ("glibc-sighold", "--host-archives"),
            ("glibc-sighold-trace", "--sighold"),
            ("glibc-pthread-sigmask", "--cross-archives"),
            ("glibc-sigmask-kernels", "--linux-archive"),
            ("glibc-sigmask-guests", "--opensbi"),
            ("glibc-pthread-sigmask-trace", "--pthread-sigmask"),
            ("musl-abi", "--llvm-sha256"),
            ("musl-cookie", "--llvm-ir-sha256"),
            ("musl-errno", "--reference-only"),
            ("musl-fnmatch", "--reader-root"),
            ("musl-memcpy", "--event-sha256"),
            ("musl-assembly", "--audit REPORT_SHA256"),
            ("musl-paired", "--olangc-sha256"),
            ("musl-wcscmp", "--audit-sha256"),
            ("musl-wmem", "--ocorec-sha256"),
            ("musl-cttz", "--ocorec-sha256"),
            ("musl-literal", "--ocorec-sha256"),
            ("musl-catgets", "--ocorec-sha256"),
            ("musl-reimport", "--tls-profile"),
            ("musl-atomic-controls", "--pilot"),
            ("musl-reimport-check", "--compare-default"),
            ("musl-process", "--previous-ocorec"),
            ("cxa-providers", "--readmission"),
        ]:
            help_text = self.run_cli(name, "--help")
            self.assertEqual(help_text.returncode, 0, help_text.stderr)
            self.assertIn(flag, help_text.stdout)
            self.assertEqual(help_text.stdout, self.run_cli("tool", name, "--help").stdout)
        run = Path(self.temporary.name) / "an interrupted run"
        run.mkdir()
        (run / "report.json").write_text(json.dumps({
            "schema": "ocore-original-runtime-acceptance-result-v1",
            "name": "interrupted", "status": "RED", "targets": [],
        }))
        result = self.run_cli("runtime-report", str(run), "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["checkpoint"], "incomplete")
        self.assertEqual(summary["reported_status"], "RED")
        self.assertTrue(summary["inspection_only"])
        self.assertEqual([item.name for item in run.iterdir()], ["report.json"])

    def test_discovery_tolerates_a_reader_that_has_already_closed(self) -> None:
        cli = os.environ.get("O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target/debug/o-cli"))
        for command in (["guide", "all"], ["capabilities"]):
            for flags in ([], ["--json"]):
                with self.subTest(command=command, flags=flags):
                    read_end, write_end = os.pipe()
                    os.close(read_end)
                    with os.fdopen(write_end, "wb") as output:
                        result = subprocess.run(
                            [cli, *command, *flags], cwd=PROJECT_ROOT, stdout=output,
                            stderr=subprocess.PIPE, timeout=20, text=True,
                        )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")

    def test_musl_help_and_incomplete_requests_do_not_create_output(self) -> None:
        environment = self.environment.copy()
        environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        environment["O_LANG_OCLI_BIN"] = os.environ.get(
            "O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target/debug/o-cli")
        )
        output = Path(self.temporary.name) / "new output"
        for command in ("musl-abi", "musl-cookie", "musl-errno", "musl-fnmatch", "musl-memcpy",
                        "musl-assembly", "musl-paired", "musl-reimport", "musl-reimport-check", "musl-wcscmp", "musl-catgets", "musl-cttz", "musl-literal", "musl-wmem", "musl-atomic-controls"):
            with self.subTest(command=command):
                help_text = self.run_cli("help", command, environment=environment)
                self.assertEqual(help_text.returncode, 0, help_text.stderr)
                self.assertEqual(help_text.stdout, self.run_cli(command, "--help", environment=environment).stdout)
                if command == "musl-fnmatch":
                    self.assertIn("--with-providers", help_text.stdout)
                    missing = self.run_cli(command, "--with-providers", "--output", str(output), environment=environment)
                    self.assertEqual(missing.returncode, 2)
                    self.assertIn("--source", missing.stderr)
                    self.assertFalse(output.exists())
                for prefix in (["help", command], [command], ["tool", command]):
                    response = self.run_cli(*prefix, "--output", str(output), environment=environment)
                    self.assertNotEqual(response.returncode, 0)
                    self.assertIn("usage", response.stderr.lower())
                    self.assertFalse(output.exists())

    def test_musl_assembly_rejects_malformed_modes_before_output(self) -> None:
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT))
        output = Path(self.temporary.name) / "new replay"
        common = ("--source", "missing", "--abi-dir", "missing", "--trust", "missing", "--output", str(output))
        for args in ([], ["--audit", "F" * 64], ["--replay", "--audit", "a" * 64]):
            with self.subTest(args=args):
                result = self.run_cli("musl-assembly", *args, *common, environment=environment)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("--audit", result.stderr)
                self.assertFalse(output.exists())

    def test_musl_paired_rejects_a_missing_checkout_before_output(self) -> None:
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT))
        source = Path(self.temporary.name) / "missing musl λ"
        output = Path(self.temporary.name) / "new results"
        args = ("--source", str(source), "--abi-dir", "ledgers", "--trust", "trusted.json",
                "--olangc", "compiler bin/olangc", "--olangc-sha256", "0" * 64, "--output", str(output))
        for prefix in (["musl-paired"], ["tool", "musl-paired"]):
            with self.subTest(prefix=prefix):
                result = self.run_cli(*prefix, *args, environment=environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(str(source), result.stderr)
                self.assertFalse(output.exists())

    def test_musl_wcscmp_requires_audit_pin_and_fresh_output(self) -> None:
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT))
        work = Path(self.temporary.name)
        audit = work / "checked λ.json"
        audit.write_text("{}", encoding="utf-8")
        output = work / "new results"
        args = ("--run", "complete run", "--audit", str(audit), "--llvm-bin", "LLVM bin", "--output", str(output))
        for prefix in (["musl-wcscmp"], ["tool", "musl-wcscmp"]):
            with self.subTest(prefix=prefix):
                missing = self.run_cli(*prefix, *args, environment=environment)
                self.assertEqual(missing.returncode, 2)
                self.assertIn("--audit-sha256", missing.stderr)
                self.assertFalse(output.exists())
        output.mkdir()
        marker = output / "report.json"
        marker.write_bytes(b"prior results")
        prior = self.run_cli("musl-wcscmp", *args, "--audit-sha256", hashlib.sha256(audit.read_bytes()).hexdigest(),
                             environment=environment)
        self.assertNotEqual(prior.returncode, 0)
        self.assertEqual(marker.read_bytes(), b"prior results")
        self.assertEqual(list(output.iterdir()), [marker])

    def test_musl_cttz_requires_compiler_pin_and_fresh_output(self) -> None:
        self.check_musl_output("musl-cttz", "--source", "musl tree", "--build-root", "old build")

    def test_musl_literal_requires_compiler_pin_and_fresh_output(self) -> None:
        self.check_musl_output("musl-literal", "--source", "musl tree", "--build-root", "old build")

    def test_musl_catgets_requires_compiler_pin_and_fresh_output(self) -> None:
        self.check_musl_output("musl-catgets", "--source", "musl tree", "--build-root", "old build")

    def test_musl_wmem_requires_compiler_pin_and_fresh_output(self) -> None:
        self.check_musl_output("musl-wmem")

    def check_musl_output(self, name: str, *inputs: str) -> None:
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT))
        work = Path(self.temporary.name)
        audit = work / "checked λ.json"
        audit.write_text("{}", encoding="utf-8")
        output = work / "new results"
        args = (*inputs, "--audit-sha256", "b" * 64,
                "--run", "complete run", "--audit", str(audit), "--llvm-bin", "LLVM bin", "--output", str(output))
        for prefix in ([name], ["tool", name]):
            with self.subTest(prefix=prefix):
                missing = self.run_cli(*prefix, *args, environment=environment)
                self.assertEqual(missing.returncode, 2)
                self.assertIn("--ocorec-sha256", missing.stderr)
                self.assertFalse(output.exists())
        output.mkdir()
        marker = output / "report.json"
        marker.write_bytes(b"prior results")
        prior = self.run_cli(name, *args, "--ocorec-sha256", "a" * 64,
                             environment=environment)
        self.assertNotEqual(prior.returncode, 0)
        self.assertEqual(marker.read_bytes(), b"prior results")
        self.assertEqual(list(output.iterdir()), [marker])

    def test_musl_atomic_profile_requires_a_separate_replay(self) -> None:
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT))
        output = Path(self.temporary.name) / "new pilot"
        common = ("--source", "missing", "--abi-dir", "missing", "--trust", "missing",
                  "--ocorec", "missing", "--llvm-library", "missing", "--llvm-sha256", "0" * 64,
                  "--output", str(output), "--atomic-profile", "coherent-ram-v1", "--probe")
        for flag, value in (("--tls-profile", "linux-elf-static-nonpreemptive-v1"),
                            ("--linux-syscall-profile", "linux-user-raw-v1"),
                            ("--atomic-profile", "coherent-ram-v1")):
            with self.subTest(flag=flag):
                result = self.run_cli("musl-reimport", *common, flag, value, environment=environment)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("atomic", result.stderr)
                self.assertFalse(output.exists())

    def test_musl_audit_summary_requires_all_targets(self) -> None:
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT))
        output = Path(self.temporary.name) / "new audit.json"
        for fmt in ("text", "json"):
            result = self.run_cli("musl-reimport-check", "missing", str(output), "x86_64",
                                  "--trust", "missing", "--summary", fmt, environment=environment)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("--summary requires all targets", result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertFalse(output.exists())

    def test_musl_replay_help_outside_the_checkout(self) -> None:
        cli = os.environ.get("O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target/debug/o-cli"))
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT), O_LANG_OCLI_BIN=cli)
        caller = Path(self.temporary.name) / "outside checkout"
        caller.mkdir()
        for command in ("musl-assembly", "musl-paired", "musl-reimport", "musl-reimport-check", "musl-wcscmp", "musl-catgets", "musl-cttz", "musl-literal", "musl-wmem", "musl-atomic-controls"):
            expected = self.run_cli(command, "--help", environment=environment)
            self.assertEqual(expected.returncode, 0, expected.stderr)
            for args in ([command, "--help"], ["tool", command, "-h"], ["help", command]):
                with self.subTest(args=args):
                    result = subprocess.run(
                        [cli, *args], cwd=caller, env=environment, timeout=20,
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected.stdout)
        self.assertEqual(list(caller.iterdir()), [])

    def test_musl_comparisons_explain_the_recorded_checkout(self) -> None:
        cli = os.environ.get("O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target/debug/o-cli"))
        environment = dict(self.environment, O_LANG_ROOT=str(PROJECT_ROOT), O_LANG_OCLI_BIN=cli)
        caller = Path(self.temporary.name) / "other folder"
        caller.mkdir()
        for command in ("musl-reimport-check", "musl-wcscmp", "musl-catgets", "musl-cttz", "musl-literal", "musl-wmem"):
            with self.subTest(command=command):
                result = subprocess.run([cli, command], cwd=caller, env=environment, timeout=20,
                                        capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("inputs.json", result.stderr)
                self.assertIn("o_cli.cwd", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(result.stdout, "")
        self.assertEqual(list(caller.iterdir()), [])

    def test_lua_frames_accepts_a_run_or_report_and_never_reuses_output(self) -> None:
        self.environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        run = Path(self.temporary.name) / "an interrupted Lua run"
        run.mkdir()
        report, output = run / "report.json", run / "expected"
        missing = self.run_cli("lua-frames", str(run), "--output", str(output))
        self.assertEqual(missing.returncode, 2)
        self.assertIn(str(report), missing.stderr)
        self.assertFalse(output.exists())
        report.write_text("{}")
        for number, args in enumerate(([str(run)], [str(report)], ["--report", str(report)])):
            out = run / f"frame checks {number}"
            response = self.run_cli("lua-frames", *args, "--output", str(out))
            self.assertEqual(response.returncode, 1, response.stderr)
            saved = out / "frames.json"
            raw = saved.read_bytes()
            record = json.loads(raw)
            self.assertEqual(record["status"], "FAILED")
            self.assertIs(record["runtime_accepted"], False)
            self.assertEqual(record["report"]["path"], str(report.resolve()))
            self.assertIs(record["require_buffer_layout"], number < 2)
            self.assertIs(record["require_buffer_candidates"], number < 2)
            self.assertIs(record["require_frame_origins"], number < 2)
            self.assertIs(record["require_frame_receipt"], number < 2)
            if number < 2:
                summary = json.loads(response.stdout)
                self.assertIs(summary["runtime_accepted"], False)
                self.assertEqual(summary["frames"], str(saved.resolve()))
                self.assertNotIn("buffer_layouts", summary)
            repeat = self.run_cli("lua-frames", *args, "--output", str(out))
            self.assertEqual(repeat.returncode, 2)
            self.assertNotIn("Traceback", repeat.stderr)
            self.assertEqual(raw, saved.read_bytes())
        for fields in ([str(run), "--report", str(report)], ["--rep", str(report)]):
            crossed = self.run_cli("lua-frames", *fields, "--output", str(output))
            self.assertEqual(crossed.returncode, 2)
            self.assertFalse(output.exists())
        if os.name == "posix":
            if os.geteuid() != 0:
                report.chmod(0)
                try:
                    denied = self.run_cli("lua-frames", str(run), "--output", str(output))
                    self.assertEqual(denied.returncode, 2)
                    self.assertIn("cannot read report", denied.stderr)
                    self.assertNotIn("Traceback", denied.stderr)
                    self.assertFalse(output.exists())
                finally:
                    report.chmod(0o600)
            alias = run / "existing link"
            alias.symlink_to(output, target_is_directory=True)
            refused = self.run_cli("lua-frames", str(run), "--output", str(alias))
            self.assertEqual(refused.returncode, 2)
            self.assertFalse(output.exists())
            self.assertTrue(alias.is_symlink())
        report.write_text(json.dumps({"tools_stable": True, "isa_inputs_stable": True,
                                      "finished_epoch": 1, "profile": {"path": "other checkout"}}))
        mismatch = self.run_cli("lua-frames", str(run), "--output", str(output))
        self.assertEqual(mismatch.returncode, 1, mismatch.stderr)
        self.assertIn("original checkout", json.loads(mismatch.stdout)["failures"][0])

    def test_configured_jump_assembly_rejects_missing_inputs(self) -> None:
        self.environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        root = Path(self.temporary.name)
        missing = str(root / "missing input.json")
        for command, report, args in [
            ("glibc-jump-asm", "jump-asm.json",
             ["--provider", missing, "--tools", missing, "--host-archives", "host", "--cross-archives", "cross"]),
            ("glibc-jump-syntax", "syntax.json",
             ["--jump-asm", missing, "--ocorec", str(self.fake), "--ocorec-sha256", "ab" * 32]),
        ]:
            with self.subTest(command=command):
                out = root / (command + " output")
                result = self.run_cli(command, *args, "--output", str(out))
                self.assertEqual(result.returncode, 2, result.stderr)
                summary = json.loads(result.stdout)
                saved = json.loads((out / report).read_text())
                self.assertEqual(summary["status"], "FAILED")
                self.assertEqual(saved["status"], summary["status"])
                self.assertEqual(saved["failures"], summary["failures"])
                self.assertIn("missing input.json", saved["failures"][0])
                self.assertEqual(saved["lanes"], {})
                self.assertIs(saved["provider_qualified"], False)

    def test_jump_observations_report_missing_capture_and_preserve_existing_output(self) -> None:
        self.environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        directory = Path(self.temporary.name)
        for command, filename in [("glibc-jump-csel", "report.json"), ("glibc-jump-rv64", "reference.json")]:
            with self.subTest(command=command):
                output = directory / (command + " output")
                args = [command, "--jump-asm", str(directory / "missing capture.json"), "--output", str(output)]
                failed = self.run_cli(*args)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                path = output / filename
                raw = path.read_bytes()
                saved = json.loads(raw)
                self.assertEqual(saved["status"], "FAILED")
                self.assertTrue(saved["failures"])
                self.assertEqual(saved["commands"], [])
                self.assertIs(saved["machine_body_admitted"], False)
                self.assertIs(saved["native_execution_qualified"], False)
                receipt, digest = failed.stdout.strip().rsplit(" ", 1)
                status, reported = receipt.split(" ", 1)
                self.assertEqual(status, "FAILED")
                self.assertEqual(Path(reported).resolve(), path.resolve())
                self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
                refused = self.run_cli(*args)
                self.assertEqual(refused.returncode, 2, refused.stderr)
                self.assertIn("new writable output directory", refused.stderr)
                self.assertEqual(path.read_bytes(), raw)

    def test_jump_trace_rejects_signal_profile_before_building(self) -> None:
        self.environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        root = Path(self.temporary.name)
        jumps, tools, out = root / "signal jumps.json", root / "tools.json", root / "trace dir"
        jumps.write_text(json.dumps({"schema": "ostadix.glibc-jump-signal-probe/v1"}))
        tools.write_text("{}")
        result = self.run_cli("glibc-jump-trace", "--jumps", str(jumps), "--tools", str(tools), "--output", str(out))
        self.assertEqual(result.returncode, 1, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["status"], "FAILED")
        expected = ("without --with-sigprocmask" if (platform.system(), platform.machine()) == ("Linux", "x86_64")
                    else "requires x86-64 Linux")
        self.assertIn(expected, summary["failures"][0])
        self.assertEqual([p.name for p in out.iterdir()], ["traces.json"])

    def test_jump_profiles_require_explicit_compatible_receipts(self) -> None:
        self.environment["O_LANG_ROOT"] = str(PROJECT_ROOT)
        root = Path(self.temporary.name)
        jumps, tools = root / "trusted jumps.json", root / "tools.json"
        jumps.write_text(json.dumps({"schema": "ostadix.glibc-jump-probe/v1"}))
        tools.write_text("{}")
        for name in ("errno", "unwind", "cleanup", "cross-errno", "cross-unwind", "cross-cleanup"):
            with self.subTest(profile=name):
                out = root / (name + " traces")
                result = self.run_cli("glibc-jump-trace", "--with-" + name, "--jumps", str(jumps),
                                      "--tools", str(tools), "--output", str(out))
                self.assertEqual(result.returncode, 1, result.stderr)
                summary = json.loads(result.stdout)
                self.assertEqual(summary["status"], "FAILED")
                self.assertTrue(summary["failures"])
                self.assertEqual([p.name for p in out.iterdir()], ["traces.json"])
                report = json.loads((out / "traces.json").read_text())
                self.assertEqual(report["schema"], f"ostadix.glibc-{name}-traces/v1")
                self.assertEqual(report["commands"], [])
        for flags in (["--with-errno", "--with-unwind"], ["--with-err"], ["--with-cle"],
                      ["--with-cleanup", "--with-errno"], ["--with-unwind", "--with-cleanup"],
                      ["--with-errno", "--with-cross-errno"], ["--with-cross-errno", "--with-cross-unwind"],
                      ["--with-cross-cleanup", "--with-cleanup"], ["--with-cross-cleanup", "--with-cross-unwind"],
                      ["--with-cross-cle"], ["--with-cross"]):
            out = root / "invalid profile"
            result = self.run_cli("glibc-jump-trace", *flags, "--jumps", str(jumps), "--tools", str(tools),
                                  "--output", str(out))
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(out.exists())

    def test_intent_commands_route_whole_argv_to_the_compiled_front_door(self) -> None:
        for arguments in (
            ("run", "program.O", "backends"),
            ("run", "project", "--parallel", "auto"),
            ("routes", "project", "--json"),
            ("optimize", "project", "--route", "main", "--json"),
            ("plan", "--parallel", "auto", "project", "--live"),
            ("explain", "last-run"),
            ("inspect", "last-run", "--trace"),
            ("computation", "inspect", "artifact with spaces.cbor", "--json"),
            ("operation", "inspect", "set", "set.cbor", "--json"),
            ("operation", "normalize", "--json"),
            ("realizations", "normalize", "--json"),
            ("observe", "normalize", "--run", "last-run", "--json"),
            ("replan", "normalize", "--without-target", "gpu-1", "--json"),
        ):
            with self.subTest(arguments=arguments):
                self.assert_dispatch(arguments, list(arguments))

    def test_android_commands_use_the_explicit_device_namespace(self) -> None:
        non_device_environment = self.environment.copy()
        non_device_environment["O_LANG_DEVICE_BIN"] = str(
            Path(self.temporary.name) / "missing-device-controller"
        )
        result = self.run_cli("doctor", "--json", environment=non_device_environment)
        self.assertEqual(result.returncode, 1)
        import json
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "ostadix.installation-check/v1")
        self.assertFalse(report["ready"])
        self.assert_dispatch(
            ("device", "doctor", "--json"),
            ["doctor", "--json"],
        )

    def test_why_preserves_arguments_under_posix_sh(self) -> None:
        self.assert_dispatch(
            ("why", "program.O", "P7", "--json"),
            ["program.O", "--target", "ir", "--why", "P7", "--json"],
        )

    def test_hosted_client_and_service_have_unambiguous_routes(self) -> None:
        self.assert_dispatch(("node", "doctor", "--address", "node:7337"), [
            "node",
            "doctor",
            "--address",
            "node:7337",
        ])
        self.assert_dispatch(("node", "start"), ["start"])
        self.assert_dispatch(
            (
                "node",
                "start",
                "--startup-timeout-seconds",
                "30",
                "--fresh-pki-key-algorithm",
                "ec-p256",
            ),
            [
                "start",
                "--startup-timeout-seconds",
                "30",
                "--fresh-pki-key-algorithm",
                "ec-p256",
            ],
        )
        self.assert_dispatch(("node", "status"), ["status"])
        self.assert_dispatch(("node-host", "serve", "--bind", "127.0.0.1:7337"), [
            "serve",
            "--bind",
            "127.0.0.1:7337",
        ])
        self.assert_dispatch(("node", "session", "status", "--capability", "session.json"), [
            "node",
            "session",
            "status",
            "--capability",
            "session.json",
        ])

    def test_node_pairing_routes_all_arguments_to_the_service_cli(self) -> None:
        self.assert_dispatch(("node", "pair"), ["pair"])
        self.assert_dispatch(
            (
                "node",
                "pair",
                "ostadix-peer",
                "--passcode-stdin",
                "--replace",
                "--address",
                "203.0.113.8:7340",
            ),
            [
                "pair",
                "ostadix-peer",
                "--passcode-stdin",
                "--replace",
                "--address",
                "203.0.113.8:7340",
            ],
        )

    def test_help_spellings_share_the_compiled_front_door(self) -> None:
        self.assert_dispatch(("help",), ["help"])
        self.assert_dispatch(("--help",), ["--help"])
        self.assert_dispatch(("-h",), ["-h"])

    def test_evaluator_shortcuts_have_their_own_help_without_running_tools(self) -> None:
        environment = self.environment.copy()
        environment["O_LANG_OCLI_BIN"] = os.environ.get(
            "O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target/debug/o-cli")
        )
        for command, example in (
            ("check", "o check FILE.oc"),
            ("eval", "o eval 'python^(1 + 1)_python'"),
            ("e", "o e EXPR"),
            ("repl", ":q to quit"),
        ):
            with self.subTest(command=command):
                result = self.run_cli(command, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(example, result.stdout)
                for args in [(command, "-h"), ("help", command)]:
                    alias = self.run_cli(*args, environment=environment)
                    self.assertEqual(alias.returncode, 0, alias.stderr)
                    self.assertEqual(alias.stdout, result.stdout)

    def test_guide_suggests_read_only_corrections_and_still_fails(self) -> None:
        environment = self.environment.copy()
        environment["O_LANG_LINK_BIN"] = str(self.fake)
        for name, corrected in (("muls", "musl"), ("musl-wccsmp", "musl-wcscmp"), ("O_LINK", "o-link")):
            for options in ((), ("--json",)):
                result = self.run_cli("guide", name, *options, environment=environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn(f"Try `o guide {corrected}`.", result.stderr)
                self.assertIn("o capabilities", result.stderr)
                self.assertNotIn("arg=<", result.stderr)
        result = self.run_cli("guide", "o-link --help", environment=environment)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("Try `o guide", result.stderr)

    def test_guide_accepts_exact_command_ids_without_invoking_them(self) -> None:
        environment = self.environment.copy()
        environment["O_LANG_LINK_BIN"] = str(self.fake)
        for name, topic in (("o-link", "projects"), ("ocorec", "core"), ("musl-abi", "musl"),
                            ("musl-errno", "musl"), ("musl-fnmatch", "musl"), ("musl-memcpy", "musl"),
                            ("musl-assembly", "musl"), ("musl-paired", "musl"), ("musl-wcscmp", "musl"),
                            ("musl-wmem", "musl"),
                            ("musl-cttz", "musl"),
                            ("musl-literal", "musl"),
                            ("musl-catgets", "musl"),
                            ("musl-reimport", "musl"), ("musl-reimport-check", "musl"),
                            ("musl-atomic-controls", "musl"), ("o", "all"), ("O", "runtime"), ("ostadix-lsp", "agents")):
            with self.subTest(command=name):
                result = self.run_cli("guide", name, "--json", environment=environment)
                self.assertEqual(result.returncode, 0, result.stderr)
                found = json.loads(result.stdout)
                self.assertEqual(found["command"], name)
                self.assertEqual(found["guide_topic"], topic)
                plain = self.run_cli("guide", name, environment=environment)
                self.assertEqual(plain.stdout, found["guide"] + "\n")
                self.assertNotIn("arg=<", plain.stdout)
                if name == "ostadix-lsp":
                    self.assertIsNone(found["help"])
                else:
                    self.assertEqual(found["help"]["mcp"]["arguments"],
                                     {"command": name, "args": ["--help"]})
        for invalid in ("ocorec --help", "OCOREC", "o-link extra"):
            error = self.run_cli("guide", invalid, environment=environment)
            self.assertNotEqual(error.returncode, 0)
            self.assertEqual(error.stdout, "")
            self.assertIn("o capabilities", error.stderr)

    def test_help_finds_guides_and_keeps_compiler_tools_idle(self) -> None:
        environment = self.environment.copy()
        environment["O_LANG_KERNEL_CLI_BIN"] = str(self.fake)
        environment["O_LANG_LINK_BIN"] = str(self.fake)
        environment["O_LANG_OCLI_BIN"] = os.environ.get(
            "O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target/debug/o-cli")
        )
        for topic in ("start", "reports", "jobs", "compiler", "musl", "agents"):
            for options in ((), ("--json",)):
                with self.subTest(topic=topic, options=options):
                    guide = self.run_cli("guide", topic, *options)
                    result = self.run_cli("help", topic, *options, environment=environment)
                    self.assertEqual(guide.returncode, 0, guide.stderr)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, guide.stdout)
                    self.assertNotIn("arg=<", result.stdout)
        for command in ("root", "smoke", "why", "demo", "arena", "banner"):
            result = self.run_cli("help", command, environment=environment)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Usage: o " + command, result.stdout)
        for args in (("help", "statr"), ("help", "hello.O"), ("help", "eval", "hello.O"),
                     ("help", "why", "hello.O"), ("help", "demo", "hello.O"),
                     ("help", "kernel", "media")):
            with self.subTest(args=args):
                result = self.run_cli(*args, environment=environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("help", result.stderr)
        # 'core' names both a topic and a command. Keep its existing tool help.
        for command, prefix in (("core", []), ("node", ["node"]), ("receipt", []),
                                ("link-run", ["--run"])):
            with self.subTest(command=command):
                result = self.run_cli("help", command, environment=environment)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "".join(f"arg=<{arg}>\n" for arg in [*prefix, "--help"]))

    def test_missing_input_shows_usage_without_opening_a_session(self) -> None:
        for args in [("check",), ("check", "--json"), ("eval",), ("e",)]:
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("Usage: o ", result.stderr)
        self.assert_dispatch(("repl",), ["--repl"])

    def test_check_and_eval_forward_the_original_arguments(self) -> None:
        self.assert_dispatch(("tags",), ["--tags"])
        self.assert_dispatch(("tags", "--json"), ["--tags", "--json"])
        self.assert_dispatch(("check", "--json", "a b.O"), ["--check", "--json", "a b.O"])
        missing = str(self.fake.with_name("missing"))
        self.assert_dispatch(
            ("check", "a b.oc"), ["--check", "a b.oc"],
            {**self.environment, "O_LANG_EVALUATOR_BIN": missing},
        )
        self.assert_dispatch(
            ("check", "--eval", "file.oc"), ["--check", "--eval", "file.oc"],
            {**self.environment, "O_LANG_OCOREC_BIN": missing},
        )
        expression = "python^(1 + 1)_python"
        self.assert_dispatch(("check", "--eval", expression), ["--check", "--eval", expression])
        self.assert_dispatch(("eval", expression, "--json"), ["--eval", expression, "--json"])

    def test_eval_options_wrap_one_expression_or_stdin(self) -> None:
        source = "python^(1 + 1)_python"
        for verb in ("eval", "e"):
            for args, expected in [
                (["--json", source], ["--json", "--eval", source]),
                (["--json", "--stdin"], ["--json", "--stdin"]),
                (["--stdin", "--json"], ["--stdin", "--json"]),
                (["-1"], ["--eval", "-1"]),
                (["--", "--help"], ["--eval", "--help"]),
                (["--json", "--", "--stdin"], ["--json", "--eval", "--stdin"]),
                (["--", "--json"], ["--eval", "--json"]),
                (["--workers", "2", source, "--executor", "graph"],
                 ["--workers", "2", "--eval", source, "--executor", "graph"]),
                (["--check", source, "--quiet"], ["--check", "--eval", source, "--quiet"]),
            ]:
                with self.subTest(command=verb, args=args):
                    self.assert_dispatch((verb, *args), expected)

    def test_eval_rejects_unknown_options_and_multiple_inputs_before_dispatch(self) -> None:
        source = "private_expression"
        for args in [("--json",), ("--",), ("--json", "--"), ("--", source, "second"),
                     (source, "second"), (source, "--", "second"), (source, "--stdin"),
                     ("--stdin", source), ("--stdin", "--stdin"), ("--oops", source),
                     (source, "--oops"), ("-x",), ("--eval=" + source,), ("-text^(" + source + ")_text",),
                     (source, "--eval", "second"), (source, "--workers"), ("--workers", "--", source),
                     ("--check", source, "--backend-grant", "--json"), (source, "--backend-grant", "--check"),
                     ("--backend-grant", "", source)]:
            with self.subTest(args=args):
                result = self.run_cli("eval", *args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("Usage: o eval", result.stderr)
                self.assertNotIn(source, result.stderr)
                if "--stdin" in args:
                    self.assertIn("--stdin takes one", result.stderr)

    def test_registry_and_live_commands_forward_exact_arguments(self) -> None:
        self.assert_dispatch(("registry", "verify", "--state", "store.cbor"), [
            "verify",
            "--state",
            "store.cbor",
        ])
        self.assert_dispatch(("live", "demo", "--state", "state"), [
            "demo",
            "--state",
            "state",
        ])

    def test_absorbed_capacity_commands_forward_exact_arguments(self) -> None:
        self.assert_dispatch(("capacity", "install", "guix-system"), [
            "install",
            "guix-system",
        ])
        self.assert_dispatch(("capacity", "plan", "guix-system", "openbsd"), [
            "plan",
            "guix-system",
            "openbsd",
        ])

    def test_information_command_forwards_exact_local_cli_arguments(self) -> None:
        self.assert_dispatch(("info", "head", "--state", "facts"), [
            "head",
            "--state",
            "facts",
        ])

    def test_receipt_default_is_explicit_and_custom_ogit_commands_remain_available(self) -> None:
        self.assert_dispatch(("receipt",), ["demo", "semantic-receipt"])
        self.assert_dispatch(("receipt", "log", "--limit", "2"), [
            "log",
            "--limit",
            "2",
        ])

    def test_unknown_command_forms_still_fall_through_to_the_evaluator(self) -> None:
        self.assert_dispatch(("program.O", "backends"), ["program.O", "backends"])

    def test_packaged_dispatchers_route_optimize_to_the_compiled_front_door(self) -> None:
        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        capacity_host = (
            PROJECT_ROOT / "scripts" / "prepare-x86_64-capacity-host.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("COPY --from=builder /src/target/release/o-cli /usr/local/bin/o", dockerfile)
        self.assertIn('ENTRYPOINT ["o"]', dockerfile)
        self.assertIn('"$HOSTED_BIN_DIR/o-cli" "$STAGE/usr/local/bin/o"', capacity_host)
        self.assertNotIn('case "${1:-}" in', dockerfile)

    def test_docker_builder_copies_olangc_browser_asset_closure(self) -> None:
        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn(
            "COPY apps/olang-browser-wasi ./apps/olang-browser-wasi", dockerfile
        )


class KernelCapacityCliDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fake = Path(self.temporary.name) / "capture"
        self.fake.write_text(
            "#!/bin/sh\nfor arg in \"$@\"; do printf 'arg=<%s>\\n' \"$arg\"; done\n",
            encoding="utf-8",
        )
        self.fake.chmod(0o755)
        self.environment = os.environ.copy()
        for variable in (
            "O_KERNEL_CAPACITY_ISO_BUILD_SCRIPT",
            "O_KERNEL_CAPACITY_ISO_BOOT_SCRIPT",
            "O_KERNEL_CAPACITY_ISO_INSPECT_SCRIPT",
            "O_KERNEL_HOSTED_LIVE_RELEASE_SCRIPT",
            "O_KERNEL_HOSTED_LIVE_SMOKE_SCRIPT",
            "O_KERNEL_VENTOY_INSTALLER_SCRIPT",
        ):
            self.environment[variable] = str(self.fake)

    def run_kernel(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/bash", str(O_KERNEL_CLI), *arguments],
            cwd=PROJECT_ROOT,
            env=self.environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def assert_dispatch(self, arguments: tuple[str, ...], expected: list[str]) -> None:
        result = self.run_kernel(*arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [f"arg=<{arg}>" for arg in expected])

    def test_capacity_iso_commands_forward_exact_arguments(self) -> None:
        explicit = "/tmp/capacity.iso"
        default = str(
            PROJECT_ROOT
            / "target/ostadix-capacity-iso/x86_64/ostadix-absorbed-capacity-x86_64-uefi.iso"
        )
        for arguments, expected in (
            (("capacity-iso",), []),
            (("capacity-iso", explicit), [explicit]),
            (("inspect-capacity-iso",), ["inspect", default]),
            (("inspect-capacity-iso", explicit), ["inspect", explicit]),
            (("boot-capacity-iso",), []),
            (("boot-capacity-iso", explicit), [explicit]),
        ):
            with self.subTest(arguments=arguments):
                self.assert_dispatch(arguments, expected)

    def test_capacity_iso_commands_reject_extra_paths(self) -> None:
        for command in ("capacity-iso", "inspect-capacity-iso", "boot-capacity-iso"):
            with self.subTest(command=command):
                result = self.run_kernel(command, "one.iso", "two.iso")
                self.assertEqual(result.returncode, 2)
                self.assertIn("accepts at most one path argument", result.stderr)

    def test_hosted_live_release_forwards_arbitrary_options(self) -> None:
        output = "/tmp/ostadix-hosted-live-x86_64-uefi-0123456789ab_VTGRUB2.iso"
        self.assert_dispatch(("hosted-live-release",), [])
        self.assert_dispatch(
            ("hosted-live-release", "--vm", "moral-gaur", "--output", output),
            ["--vm", "moral-gaur", "--output", output],
        )

    def test_hosted_live_smoke_accepts_at_most_one_iso_path(self) -> None:
        image = "/tmp/ostadix-hosted-live-x86_64-uefi-0123456789ab_VTGRUB2.iso"
        self.assert_dispatch(("smoke-hosted-live",), [])
        self.assert_dispatch(("smoke-hosted-live", image), [image])

        result = self.run_kernel("smoke-hosted-live", image, "unexpected.iso")
        self.assertEqual(result.returncode, 2)
        self.assertIn("accepts at most one path argument", result.stderr)

    def test_ventoy_commands_preserve_the_bound_target_arguments(self) -> None:
        image = "/tmp/ostadix-hosted-live-x86_64-uefi-0123456789ab_VTGRUB2.iso"
        target = [
            "--iso",
            image,
            "--device",
            "/dev/disk4",
            "--volume",
            "/Volumes/Ventoy",
            "--name",
            "OSTADIX-Hosted-Live-x86_64-UEFI_VTGRUB2.iso",
        ]
        self.assert_dispatch(("prepare-ventoy", *target), ["prepare", *target])
        self.assert_dispatch(
            ("install-ventoy", *target, "--confirm", "exact-token", "--eject"),
            ["install", *target, "--confirm", "exact-token", "--eject"],
        )
        self.assert_dispatch(("verify-ventoy", *target), ["verify", *target])


class NodeQuickstartDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "repo"
        (self.root / "scripts").mkdir(parents=True)
        (self.root / "target" / "release").mkdir(parents=True)
        (self.root / "backends").mkdir()
        self.quickstart = self.root / "o-node-quickstart.sh"
        self.quickstart.write_text(QUICKSTART.read_text(encoding="utf-8"), encoding="utf-8")
        self.quickstart.chmod(0o755)
        self.capture = self.root / "capture.txt"
        dispatcher = self.root / "scripts" / "o-cli.sh"
        dispatcher.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$CAPTURE\"\n",
            encoding="utf-8",
        )
        dispatcher.chmod(0o755)
        for name in ("O", "o-node", "octl"):
            binary = self.root / "target" / "release" / name
            binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            binary.chmod(0o755)
        setup = self.root / "setup.sh"
        setup.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        setup.chmod(0o755)
        self.environment = os.environ.copy()
        self.environment["CAPTURE"] = str(self.capture)

    def run_quickstart(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        self.capture.unlink(missing_ok=True)
        return subprocess.run(
            ["/bin/bash", str(self.quickstart), *arguments],
            cwd=self.root,
            env=self.environment,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def captured(self) -> list[str]:
        if not self.capture.exists():
            return []
        return self.capture.read_text(encoding="utf-8").splitlines()

    def test_default_start_and_managed_run_expose_only_user_intent(self) -> None:
        result = self.run_quickstart()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.captured(), ["node start", "node status"])

        result = self.run_quickstart("--run", "program.O")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.captured(), ["node session run program.O"])

    def test_manual_surface_requires_the_explicit_manual_switch(self) -> None:
        result = self.run_quickstart("--manual", "serve", "--bind", "127.0.0.1:7337")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.captured(),
            ["node-host serve --bind 127.0.0.1:7337"],
        )

    def test_ordinary_quickstart_contains_no_embedded_transport_coordinates(self) -> None:
        source = QUICKSTART.read_text(encoding="utf-8")
        for forbidden in (
            "--address",
            "--server-name",
            "--ca",
            "--cert",
            "--key",
            "--signing-key",
            "--capability",
            "--lease",
            "PKI=",
            "AUTH=",
            "BIND=",
            "NODE_ID=",
        ):
            self.assertNotIn(forbidden, source)


class InstalledWrapperDispatchTests(unittest.TestCase):
    def test_installed_native_front_door_does_not_depend_on_invocation_case(self) -> None:
        native = Path(os.environ.get("O_LANG_NATIVE_CLI_BIN", str(PROJECT_ROOT / "target" / "debug" / "o-cli")))
        self.assertTrue(native.is_file(), "build native o-cli before installed dispatch checks")
        with tempfile.TemporaryDirectory() as temporary:
            for name in ("o", "O"):
                destination = Path(temporary) / name
                shutil.copy2(native, destination)
                result = subprocess.run([str(destination), "--help"], text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Ostadix", result.stdout)
                self.assertFalse(destination.read_bytes().startswith(b"#!"))

    def test_repository_dispatcher_has_an_android_safe_interpreter(self) -> None:
        source = O_CLI.read_text(encoding="utf-8")
        self.assertTrue(source.startswith("#!/bin/sh\n"))
        self.assertNotIn("/usr/bin/env", source)


if __name__ == "__main__":
    unittest.main()
