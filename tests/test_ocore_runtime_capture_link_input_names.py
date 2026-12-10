"""Actual original builds retain binary link inputs independently of suffixes.

These controls compare native reference outputs and captured original builds.
They do not qualify O-core lowering, thin archives, or mixed LLVM IR inputs.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
WORKER = Path(os.environ.get("OCORE_LINK_INPUT_WORKER", ROOT / "scripts/ocore_runtime_capture.py"))
SPEC = importlib.util.spec_from_file_location("link_input_name_capture", WORKER)
capture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capture)


def pin(path):
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class NativeLinkInputNameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which("clang-19") or shutil.which("clang")
        cls.cxx = shutil.which("clang++-19") or shutil.which("clang++")
        cls.nm = shutil.which("llvm-nm-19") or shutil.which("llvm-nm")
        cls.ar = shutil.which("llvm-ar-19") or shutil.which("llvm-ar")
        if not all((cls.cc, cls.cxx, cls.nm, cls.ar, shutil.which("make"),
                    shutil.which("git"), shutil.which("ld.lld"))):
            raise unittest.SkipTest("actual matching Clang/LLVM, LLD, Git and Make required")
        versions = [capture.tool_info(path, kind)["llvm_version"] for path, kind in
                    ((cls.cc, "clang"), (cls.cxx, "clang"), (cls.nm, "llvm-nm"))]
        if not versions[0] or len(set(versions)) != 1:
            raise RuntimeError("fixture requires matching Clang/C++/LLVM nm versions")
        cls.version = versions[0]

    def setUp(self):
        retained = os.environ.get("OCORE_LINK_INPUT_EVIDENCE")
        if retained:
            Path(retained).mkdir(parents=True, exist_ok=True)
            self.root = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=retained))
        else:
            temporary = tempfile.TemporaryDirectory(prefix="ocore-link-input-")
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name)
        self.worker_before = pin(WORKER)

    def command(self, argv, cwd, name, expected=0, env=None):
        result = subprocess.run(list(map(str, argv)), cwd=cwd, env=env,
                                capture_output=True, timeout=90)
        (self.root / (name + ".stdout")).write_bytes(result.stdout)
        (self.root / (name + ".stderr")).write_bytes(result.stderr)
        (self.root / (name + ".json")).write_text(json.dumps({
            "argv": list(map(str, argv)), "cwd": str(cwd), "returncode": result.returncode,
        }, indent=2) + "\n")
        if expected is not None:
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def original_build(self, kind, name, *, repeat=False, map_operand=False, bad_input=False):
        source = self.root / "source"
        source.mkdir()
        (source / "provider.c").write_text("int provider(void) { return 42; }\n")
        (source / "main.c").write_text("extern int provider(void); int answer(void) { return provider(); }\n")
        commands = []
        if kind in {"bitcode", "llvm-text"}:
            mode = "-S" if kind == "llvm-text" else "-c"
            commands.append(f"$(CC) -fPIC -Werror {mode} -emit-llvm $(SOURCE)/provider.c -o {name}")
        else:
            commands.append("$(CC) -fPIC -Werror -c $(SOURCE)/provider.c -o provider.o")
            if kind in {"archive", "thin-archive"}:
                mode = "rcsT" if kind == "thin-archive" else "rcs"
                commands.append(f"$(AR) {mode} {name} provider.o")
            elif kind == "shared":
                commands.append(f"$(CC) -nostdlib -shared -fuse-ld=lld -Wl,-soname,{name} provider.o -o {name}")
            else:
                commands.append(f"cp provider.o {name}")
        if bad_input:
            (source / "invalid-input").write_bytes(b"\x7fELF")
            commands.append(f"cp $(SOURCE)/invalid-input {name}")
        options = ""
        if map_operand:
            commands.append("cp provider.o option-map")
            options = " -Wl,-Map,option-map -Wl,--dynamic-linker,provider.o"
        inputs = f"-Wl,--start-group {name} {name} -Wl,--end-group" if repeat else name
        commands.append("$(CC) -fPIC -Werror -nostdlib -shared -fuse-ld=lld -Wl,--no-undefined "
                        f"$(SOURCE)/main.c {inputs}{options} -o result.so")
        (source / "Makefile").write_text("all:\n" + "".join("\t" + line + "\n" for line in commands))
        for index, argv in enumerate((
                ["git", "init", "-q"], ["git", "add", "."],
                ["git", "-c", "user.name=Input fixture", "-c", "user.email=capture@example.invalid",
                 "commit", "-qm", "Pinned original input fixture"])):
            self.command(argv, source, f"git-{index}")
        revision = self.command(["git", "rev-parse", "HEAD"], source, "revision").stdout.decode().strip()
        source_before = {path.name: pin(path) for path in source.iterdir() if path.is_file()}
        reference = self.root / "reference"
        reference.mkdir()
        make = ["make", "-f", str(source / "Makefile"), "SOURCE=" + str(source)]
        baseline = self.command([*make, "CC=" + self.cc, "AR=" + self.ar], reference, "reference",
                                expected=None if bad_input else 0)
        recipe = {"schema": capture.RECIPE_SCHEMA, "name": "original-link-input-fixture",
                  "source": {"url": source.as_uri(), "revision": revision},
                  "toolchain": {"llvm_version": self.version},
                  "commands": [{"name": "original-build", "argv": make}],
                  "coverage": {"required_units": [
                      {"id": "provider", "source": "provider.c", "kind": "clang"},
                      {"id": "main", "source": "main.c", "kind": "clang"}],
                      "required_outputs": ["result.so"]}}
        manifest = self.root / "recipe.json"
        manifest.write_text(json.dumps(recipe, indent=2) + "\n")
        build, output = self.root / "build", self.root / "capture"
        process = self.command([sys.executable, "-B", WORKER, "capture", manifest,
                                "--source", source, "--build", build, "--output", output,
                                "--cc", self.cc, "--cxx", self.cxx, "--llvm-nm", self.nm],
                               self.root, "actual", expected=None)
        report = json.loads((output / "report.json").read_text())
        self.assertEqual(report["build_steps"][0]["exit_code"], baseline.returncode)
        self.assertEqual(pin(WORKER), self.worker_before)
        self.assertEqual({path.name: pin(path) for path in source.iterdir() if path.is_file()}, source_before)
        self.assertEqual(self.command(["git", "status", "--porcelain"], source, "source-final").stdout, b"")
        self.assertFalse(report["runtime_complete"])
        if not bad_input:
            self.assertEqual(pin(reference / "result.so"), pin(build / "result.so"))
            for label, directory in (("reference", reference), ("actual", build)):
                env = {**os.environ, "LD_LIBRARY_PATH": str(directory)}
                executed = self.command([sys.executable, "-c",
                    "import ctypes,sys; x=ctypes.CDLL(sys.argv[1]); x.answer.restype=ctypes.c_int; print(x.answer())",
                    directory / "result.so"], directory, label + "-execution", env=env)
                self.assertEqual(executed.stdout, b"42\n")
        return process, report, build

    def assert_recorded_inputs(self, report, build, name, count=1):
        selected = [event for event in report["invocations"]
                    if event["kind"] in {"clang", "linker"}
                    and "result.so" in event.get("expanded_argv", [])
                    and name in event.get("expanded_argv", [])]
        self.assertEqual({event["kind"] for event in selected}, {"clang", "linker"})
        expected = {"path": str((build / name).resolve()), **pin(build / name)}
        for event in selected:
            ordered = [row for row in event["link_inputs"]["ordered"]
                       if row["kind"] == "file" and row["spelling"] == name]
            self.assertEqual([row["artifact"] for row in ordered], [expected] * count)
            self.assertEqual([row["index"] for row in ordered], sorted(row["index"] for row in ordered))
            self.assertEqual([row for row in event["link_inputs"]["files"] if row["path"] == expected["path"]],
                             [expected] * count)
            if event["kind"] == "clang":
                self.assertEqual(len(event["units"]), 1)
                self.assertEqual(event["units"][0]["replay_exit_code"], 0)
                self.assertNotIn(name, event["units"][0]["replay_argv"])
            else:
                providers = event["native_linkage"]["providers"]
                self.assertTrue(any(row["original"] == expected for row in providers))

    def test_actual_os_object_replays_and_is_recorded(self):
        process, report, build = self.original_build("object", "selected.os")
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "selected.os")

    def test_actual_oS_object_replays_and_is_recorded(self):
        process, report, build = self.original_build("object", "selected.oS")
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "selected.oS")

    def test_actual_extensionless_object_replays_and_is_recorded(self):
        process, report, build = self.original_build("object", "selected")
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "selected")

    def test_actual_renamed_archive_preserves_duplicate_input_order(self):
        process, report, build = self.original_build("archive", "selected-archive", repeat=True)
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "selected-archive", count=2)
        for event in report["invocations"]:
            if event["kind"] in {"clang", "linker"} and "result.so" in event.get("expanded_argv", []):
                kept = [row for row in event["link_inputs"]["ordered"]
                        if row.get("spelling") == "selected-archive" or row.get("value") in {"--start-group", "--end-group"}]
                self.assertEqual([row["kind"] for row in kept], ["transition", "file", "file", "transition"])

    def test_actual_thin_archive_input_does_not_waive_unsupported_membership(self):
        process, report, build = self.original_build("thin-archive", "selected-thin")
        self.assertEqual(process.returncode, 1)
        self.assertFalse(report["capture_complete"])
        self.assertTrue(any("thin archive" in issue or "supported ordinary archive" in issue
                            for issue in report["issues"]))
        self.assert_recorded_inputs(report, build, "selected-thin")

    def test_actual_versioned_shared_library_replays_and_is_recorded(self):
        process, report, build = self.original_build("shared", "libselected.so.1")
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "libselected.so.1")

    def test_actual_extensionless_shared_library_replays_and_is_recorded(self):
        process, report, build = self.original_build("shared", "shared-provider")
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "shared-provider")

    def test_actual_map_and_interpreter_option_operands_are_not_positional_inputs(self):
        process, report, build = self.original_build("object", "selected.os", map_operand=True)
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assert_recorded_inputs(report, build, "selected.os")
        for event in report["invocations"]:
            if event["kind"] in {"clang", "linker"} and "result.so" in event.get("expanded_argv", []):
                names = [Path(row["path"]).name for row in event["link_inputs"]["files"]]
                self.assertNotIn("option-map", names)
                self.assertNotIn("provider.o", names)

    def test_actual_bc_frontend_input_retains_mixed_replay_refusal(self):
        self.assert_mixed_ir_refusal("bitcode", "selected.bc")

    def test_actual_ll_frontend_input_retains_mixed_replay_refusal(self):
        self.assert_mixed_ir_refusal("llvm-text", "selected.ll")

    def assert_mixed_ir_refusal(self, kind, name):
        process, report, build = self.original_build(kind, name)
        self.assertEqual(process.returncode, 1)
        self.assertFalse(report["capture_complete"])
        self.assertFalse(capture.native_binary_link_input(build / name))
        events = [event for event in report["invocations"] if event["kind"] == "clang"
                  and "result.so" in event.get("expanded_argv", [])]
        self.assertEqual(len(events), 1)
        unit = events[0]["units"][0]
        self.assertEqual(unit["replay_exit_code"], 1)
        self.assertIn(name, unit["replay_argv"])
        stderr = self.root / "capture/units" / events[0]["id"] / "unit-0.stderr"
        self.assertIn("cannot specify -o when generating multiple output files", stderr.read_text())

    def test_actual_native_failure_status_is_preserved(self):
        process, report, _ = self.original_build("object", "invalid-object", bad_input=True)
        self.assertEqual(process.returncode, 1)
        self.assertFalse(report["capture_complete"])
        events = [event for event in report["invocations"] if event["kind"] == "clang"
                  and "result.so" in event.get("expanded_argv", [])]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["exit_code"], 1)
        self.assertEqual(events[0]["units"], [])
        reference = (self.root / "reference.stderr").read_text().splitlines()
        actual = Path(report["build_steps"][0]["log"]).read_text().splitlines()
        # Compare the real linker's diagnostic, rather than imposing wording
        # from another linker version. Make appends its own recipe location.
        diagnostic = next(line for line in reference if "ld.lld: error:" in line)
        self.assertIn("invalid-object", diagnostic)
        self.assertIn(diagnostic, actual)

    def test_forwarded_linker_pairs_preserve_literal_operands_and_order(self):
        binary = self.root / "binary"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 16)
        expected = {"path": str(binary), **pin(binary)}
        for forwarding in ("direct", "wl", "xlinker"):
            with self.subTest(forwarding=forwarding):
                args = ["--dynamic-linker", "binary", "-Map", "binary",
                        "--start-group", "binary", "binary", "--end-group"]
                if forwarding == "wl":
                    args = ["-Wl," + ",".join(args)]
                elif forwarding == "xlinker":
                    args = [item for value in args for item in ("-Xlinker", value)]
                result = capture.observed_link_inputs(args, self.root)
                self.assertEqual(result["files"], [expected, expected])
                self.assertEqual([row["kind"] for row in result["ordered"]],
                                 ["option", "option", "transition", "file", "file", "transition"])
                self.assertEqual([row["index"] for row in result["ordered"]], [0, 2, 4, 5, 6, 7])
                self.assertFalse(result["dependency_closure_complete"])
        # Forwarding is a single pass: the forwarded string is one literal
        # linker argument, not a second driver command to recursively unwrap.
        for args in (["-Xlinker", "-Wl,--dynamic-linker,binary"],
                     ["-I", "-Wl,--dynamic-linker,binary"],
                     ["-include", "binary"]):
            self.assertEqual(capture.observed_link_inputs(args, self.root)["files"], [])
        for args in (["-Xlinker"], ["-Wl,--dynamic-linker"], ["-Map"], ["-I"]):
            self.assertEqual(capture.observed_link_inputs(args, self.root)["files"], [])

    def test_input_bearing_linker_operands_and_bitcode_boundaries_are_retained(self):
        binary = self.root / "symbols"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 16)
        for option in ("--just-symbols", "-R", "-T", "--script"):
            with self.subTest(option=option):
                result = capture.observed_link_inputs([option, "symbols"], self.root)
                self.assertEqual(result["files"], [{"path": str(binary), **pin(binary)}])
                self.assertFalse(result["dependency_closure_complete"])
        for name, content in (("raw", b"BC\xc0\xde"), ("wrapped", b"\xde\xc0\x17\x0b"),
                              ("text", b"; ModuleID = 'original'")):
            path = self.root / name
            path.write_bytes(content + b"\x00" * 16)
            self.assertFalse(capture.native_binary_link_input(path))

    def test_probe_errors_and_compiler_option_operands_remain_non_destructive(self):
        path = self.root / "probe"
        path.write_bytes(b"\x7fELF" + b"\x00" * 16)
        with mock.patch.object(Path, "open", side_effect=PermissionError("unreadable probe")):
            self.assertFalse(capture.native_binary_link_input(path))
        with mock.patch.object(Path, "is_file", side_effect=PermissionError("unstatable probe")):
            self.assertFalse(capture.native_binary_link_input(path))
        source = self.root / "source.c"
        source.write_text("int value(void) { return 1; }\n")
        args = ["-I", "header.os", "-include", "header-extensionless", "-c", "source.c", "-o", "value.o"]
        with mock.patch.object(capture, "native_binary_link_input", side_effect=AssertionError("option operand probed")):
            replay = capture.clang_replay(args, source, [source], self.root,
                                          self.root / "value.ll", self.root / "value.d")
        self.assertEqual(replay[:4], args[:4])


if __name__ == "__main__":
    unittest.main()
