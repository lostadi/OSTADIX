"""Offline guard tests for compare_cookie.py. No compiler or musl tree required."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("compare_cookie.py")
SPEC = importlib.util.spec_from_file_location("compare_cookie", SCRIPT)
cookie = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cookie)


class CompareCookieTests(unittest.TestCase):
    def test_assembler_and_python_paths_are_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sdk, host = root / "LLVM bin", root / "system"
            sdk.mkdir()
            host.mkdir()
            for program in [sdk / "clang", *(host / name for name in ("clang", "ld.bfd", "gcc", "python3"))]:
                program.touch(mode=0o700)
            args = SimpleNamespace(llvm_bin=sdk, llvm_library=root / "libLLVM.so",
                                   ocorec=root / "ocorec", output=root)
            with mock.patch.dict(os.environ, PATH=str(host)):
                cookie.toolchain(args)
                trial = cookie.Trial(args)
                success = subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
                with mock.patch.object(subprocess, "run", return_value=success) as run:
                    trial.run([args.ocorec])
                    search = run.call_args.kwargs["env"]["PATH"]
                self.assertEqual(shutil.which("clang", path=search), str(sdk / "clang"))
                self.assertEqual(shutil.which("python3", path=search), str(args.tools["python3"]))
                (sdk / "clang").unlink()
                with self.assertRaisesRegex(ValueError, "assembler"):
                    cookie.toolchain(args)

    def test_probe_slot_controls_and_exact_raw_trace(self):
        self.assertEqual(cookie.pin(cookie.PROBE), "ff20dc6c74820232265f5070202a5b3ba978f401a5181e42c62d0d108f3b8cc9")
        self.assertEqual(cookie.sha(cookie.EXPECTED), "a1831dcabd93fb2e74aadd23c07e6e7ee584a8df930b55fb7a4b2bf11207b435")
        traces = {"": cookie.EXPECTED}
        for case, (event, failed) in cookie.CONTROL.items():
            traces[case] = (event if case == "r" else cookie.EXPECTED.partition(event)[0] + event) + failed
        self.assertEqual(set(traces), {"", "r", "w", "s", "c"})
        for case, data in traces.items():
            cookie.observation(case, data)
            for changed in (data[:-1], data + b"\n", *(v for k, v in traces.items() if k != case)):
                with self.assertRaises(ValueError):
                    cookie.observation(case, changed)

    def test_module_binds_original_callback_storage_and_calls(self):
        names = ("fopencookie", "cookieread", "cookiewrite", "cookieseek", "cookieclose")
        indirect = {"operation": {"op": "call", "callee": {"kind": "value"}}}
        functions = [{"name": name, "entry": 0, "blocks": [{"instructions": [indirect] * n}]}
                     for name, n in zip(names, (0, 2, 1, 1, 1))]
        functions.extend({"name": name, "entry": None, "blocks": []} for name in
                         ("malloc", "memset", "strchr", "___errno_location", "__ofl_add", "llvm.memcpy.p0.p0.i64"))
        functions[0]["signature"] = {"params": [0, 0, 0], "param_attributes": [[], [], []], "abi": "c",
                                     "variadic": False, "result": 0, "return_storage": None,
                                     "argument_storage": [{"param": 2, "ty": 1, "alignment": 8}]}
        fixture = {"format": "ocore-native-module-v1", "provenance": {"input_sha256": "expected"},
                   "target": {"triple": cookie.TARGET, "pointer_bits": 64, "little_endian": True,
                              "strict_fp_profile": "integer_only_v1"},
                   "functions": functions, "types": [{"kind": "pointer", "address_space": 0},
                                                     {"kind": "struct", "packed": False, "fields": [0] * 4}]}
        self.assertEqual(cookie.check_module(fixture, "expected")["functions"], 11)
        with self.assertRaises(ValueError):
            cookie.check_module(fixture, "other")
        for mutate in (
            lambda m: m["target"].update(strict_fp_profile=None),
            lambda m: m["target"].update(triple="aarch64-unknown-linux-musl"),
            lambda m: m["types"][1].update(packed=True),
            lambda m: m["types"][1]["fields"].pop(),
            lambda m: m["functions"][0]["signature"]["argument_storage"].clear(),
            lambda m: m["functions"][0]["signature"]["argument_storage"][0].update(param=1),
            lambda m: m["functions"][0]["signature"]["argument_storage"][0].update(alignment=4),
            lambda m: m["functions"][1]["blocks"][0]["instructions"].pop(),
            lambda m: m["functions"].pop(),
        ):
            changed = copy.deepcopy(fixture)
            mutate(changed)
            with self.assertRaises(ValueError):
                cookie.check_module(changed, "expected")

    def test_link_owner_and_image(self):
        owned = "owned.o: definition of fopencookie"
        for good in (owned, "ld.bfd: " + owned):
            cookie.check_link(good, "owned.o")
        for trace in ("", "dis" + owned, owned + "\n" + owned, "original.lo: definition of fopencookie"):
            with self.assertRaises(ValueError):
                cookie.check_link(trace, "owned.o")
        image = "Class: ELF64\nMachine: Advanced Micro Devices X86-64\nType: EXEC\n"
        image += "".join(f"{i} FUNC LOCAL DEFAULT 1 {name}\n" for i, name in enumerate(
            ("fopencookie", "cookieread", "cookiewrite", "cookieseek", "cookieclose")))
        cookie.check_image(image)
        for changed in (image.replace("X86-64", "ARM"), image + " INTERP 0\n", image * 2,
                        image.replace("cookieseek", "other"), image.replace("DEFAULT 1", "DEFAULT UND")):
            with self.assertRaises(ValueError):
                cookie.check_image(changed)

    def test_inputs_and_output_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = [sys.executable, "-IB", str(SCRIPT), "--source", directory, "--build", directory,
                    "--llvm-bin", directory, "--ocorec", str(root / "missing")]
            out = root / "new"
            for extra in (["--llvm-ir", "old.ll"], ["--llvm-ir-sha256", "a" * 64]):
                result = subprocess.run([*args, "--output", out, *extra], capture_output=True)
                self.assertEqual(result.returncode, 2)
                self.assertIn(b"provide both", result.stderr)
                self.assertFalse(out.exists())
            result = subprocess.run([*args, "--output", out], capture_output=True)
            self.assertEqual(result.returncode, 1)
            summary = out / "summary.json"
            self.assertEqual(json.loads(summary.read_bytes())["status"], "FAILED")
            receipt = json.loads((out / "report.json").read_bytes())
            self.assertEqual(receipt["commands"], [])
            result = subprocess.run([*args, "--output", out], capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(cookie.pin(summary), receipt["summary_sha256"])


if __name__ == "__main__":
    unittest.main()
