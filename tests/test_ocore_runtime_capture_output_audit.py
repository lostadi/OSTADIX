"""Real compiler capture must retain unobserved objects with any filename.

The fixture uses a pinned Git source and its original Make recipe. Deliberately
unwrapped compiler/archive actions reproduce missing capture evidence; no
journal, output hash or report is manufactured to make that negative pass.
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


ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "scripts/ocore_runtime_capture.py"
SPEC = importlib.util.spec_from_file_location("output_audit_capture", WORKER)
capture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capture)


class OutputAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which("clang-19") or shutil.which("clang")
        cls.cxx = shutil.which("clang++-19") or shutil.which("clang++")
        cls.nm = shutil.which("llvm-nm-19") or shutil.which("llvm-nm")
        cls.ar = shutil.which("llvm-ar-19") or shutil.which("ar")
        if not all((cls.cc, cls.cxx, cls.nm, cls.ar, shutil.which("git"), shutil.which("make"))):
            raise unittest.SkipTest("actual Clang, C++, LLVM nm, ar, Git and Make required")
        versions = [capture.tool_info(path, kind)["llvm_version"] for path, kind in
                    ((cls.cc, "clang"), (cls.cxx, "clang"), (cls.nm, "llvm-nm"))]
        if not versions[0] or len(set(versions)) != 1:
            raise RuntimeError("fixture requires matching selected Clang/C++/LLVM nm versions")
        cls.version = versions[0]

    def setUp(self):
        retained = os.environ.get("OCORE_OUTPUT_AUDIT_EVIDENCE")
        if retained:
            Path(retained).mkdir(parents=True, exist_ok=True)
            self.root = Path(tempfile.mkdtemp(prefix=self._testMethodName + "-", dir=retained))
        else:
            temporary = tempfile.TemporaryDirectory(prefix="ocore-output-audit-")
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name)
        self.worker_before = capture.file_info(WORKER)

    def command(self, argv, **kwargs):
        result = subprocess.run(list(map(str, argv)), capture_output=True, timeout=90, **kwargs)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def original_capture(self, missed):
        source = self.root / "source"
        source.mkdir()
        (source / "owned.c").write_text("int owned(void) { return 42; }\n")
        (source / "missed.c").write_text("int missed(void) { return 19; }\n")
        recipe = "all:\n\t$(CC) -c $(SOURCE)/owned.c -o owned.os\n\tcp owned.os exact-copy\n"
        if missed:
            recipe += "\t$(RAW_CC) -c $(SOURCE)/missed.c -o missed.os\n"
            recipe += "\t$(RAW_CC) -c $(SOURCE)/missed.c -o missed.oS\n"
            recipe += "\t$(RAW_CC) -c $(SOURCE)/missed.c -o extensionless\n"
            recipe += "\t$(RAW_CC) -flto -c $(SOURCE)/missed.c -o opaque-lto\n"
            recipe += "\t$(RAW_AR) rcs opaque-archive missed.os\n"
            recipe += "\t$(RAW_AR) rcsT opaque-thin missed.os\n"
        (source / "Makefile").write_text(recipe)
        self.command(["git", "init", "-q", source])
        self.command(["git", "-C", source, "add", "."])
        self.command(["git", "-C", source, "-c", "user.name=Capture fixture",
                      "-c", "user.email=capture@example.invalid", "commit", "-qm", "Pin original fixture"])
        revision = self.command(["git", "-C", source, "rev-parse", "HEAD"]).stdout.decode().strip()
        manifest = self.root / "recipe.json"
        manifest.write_text(json.dumps({
            "schema": capture.RECIPE_SCHEMA, "name": "original-output-audit-fixture",
            "source": {"url": source.as_uri(), "revision": revision},
            "toolchain": {"llvm_version": self.version},
            "commands": [{"name": "original-build", "argv": ["make", "-f", "{source}/Makefile",
                          "SOURCE={source}", "RAW_CC=" + self.cc, "RAW_AR=" + self.ar]}],
            "coverage": {"audit_roots": ["{build}"], "required_units": [
                {"id": "owned", "source": "owned.c", "kind": "clang"}], "required_outputs": ["owned.os"]},
        }))
        argv = [sys.executable, WORKER, "capture", manifest, "--source", source,
                "--build", self.root / "build", "--output", self.root / "capture",
                "--cc", self.cc, "--cxx", self.cxx, "--llvm-nm", self.nm]
        result = subprocess.run(list(map(str, argv)), capture_output=True, timeout=90)
        (self.root / "capture.stdout").write_bytes(result.stdout)
        (self.root / "capture.stderr").write_bytes(result.stderr)
        report = json.loads((self.root / "capture/report.json").read_text())
        self.assertEqual(report["build_steps"][0]["exit_code"], 0)
        self.assertEqual(capture.file_info(WORKER), self.worker_before)
        self.assertFalse(report["runtime_complete"])
        return result, report

    def test_actual_unwrapped_objects_bitcode_and_archives_fail_whole_capture(self):
        process, report = self.original_capture(missed=True)
        self.assertEqual(process.returncode, 1)
        self.assertFalse(report["capture_complete"])
        expected = {"missed.os", "missed.oS", "extensionless", "opaque-lto", "opaque-archive", "opaque-thin"}
        self.assertEqual({Path(x["path"]).name for x in report["uncaptured_outputs"]}, expected)
        for row in report["uncaptured_outputs"]:
            self.assertEqual(hashlib.sha256(Path(row["path"]).read_bytes()).hexdigest(), row["sha256"])
        self.assertTrue(any("6 native object/archive outputs" in x for x in report["issues"]))

    def test_actual_captured_nonstandard_object_remains_owned(self):
        process, report = self.original_capture(missed=False)
        self.assertEqual(process.returncode, 0, report["issues"])
        self.assertTrue(report["capture_complete"])
        self.assertEqual(report["uncaptured_outputs"], [])
        self.assertEqual(report["issues"], [])
        self.assertTrue(any(Path(x["path"]).name == "owned.os"
                            for event in report["invocations"] for x in event.get("outputs", [])))
        self.assertEqual([Path(x["path"]).name for x in report["copies_of_captured_outputs"]], ["exact-copy"])

    def test_unclassifiable_new_output_refuses_report_reconstruction(self):
        process, _ = self.original_capture(missed=False)
        self.assertEqual(process.returncode, 0)
        (self.root / "build/unknown-format").write_bytes(b"\x7fELF")
        (self.root / "build/ordinary-text").write_text("ordinary build text\n")
        report = capture.make_report(self.root / "capture", persist=False)
        self.assertFalse(report["capture_complete"])
        self.assertTrue(any("unclassifiable ELF output:" in x and "unknown-format" in x
                            for x in report["issues"]))

    def test_selector_preserves_legacy_and_refuses_unclassifiable_elf(self):
        path = self.root / "arbitrary"
        path.write_bytes(b"ordinary build text\n")
        self.assertFalse(capture.native_object_audit_candidate(path))
        for header in (b"\x7fELF", b"\x7fELF\x02\x03\x01" + bytes(13)):
            path.write_bytes(header)
            with self.assertRaises(capture.CaptureError):
                capture.native_object_audit_candidate(path)
        for elf_class in (1, 2):
            for encoding, endian in ((1, "little"), (2, "big")):
                header = bytearray(20)
                header[:7] = b"\x7fELF" + bytes((elf_class, encoding, 1))
                header[16:18] = (1).to_bytes(2, endian)
                path.write_bytes(header)
                self.assertTrue(capture.native_object_audit_candidate(path))
                header[16:18] = (3).to_bytes(2, endian)
                path.write_bytes(header)
                self.assertFalse(capture.native_object_audit_candidate(path))
        legacy = self.root / "malformed.o"
        legacy.write_bytes(b"still requires producer evidence")
        self.assertTrue(capture.native_object_audit_candidate(legacy))


if __name__ == "__main__":
    unittest.main()
