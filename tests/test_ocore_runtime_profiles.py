"""Exercise both profile discovery surfaces in isolated mode, without a build."""

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest


ACCEPTANCE = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance"


class RuntimeProfiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name).resolve()
        self.root = self.cwd / "clean checkout"
        self.root.mkdir()
        for filename in ("check_runtime.py", "runtime_profiles.py"):
            shutil.copyfile(ACCEPTANCE / filename, self.root / filename)
        self.file = self.root / "new profile.profile.json"
        self.profile = json.loads(next(ACCEPTANCE.glob("*.profile.json")).read_bytes())
        self.profile["name"] = "additional-engine"
        self.profile["implementation"]["kind"] = "runtime"
        self.file.write_text(json.dumps(self.profile))

    def call(self, *args, code=0):
        proc = subprocess.run([sys.executable, "-IB", self.root / "check_runtime.py", *args],
                              cwd=self.cwd, capture_output=True, text=True, timeout=8)
        self.assertEqual(proc.returncode, code, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        if code:
            self.assertEqual(proc.stdout, "")
            return proc.stderr
        self.assertEqual(proc.stderr, "")
        return proc.stdout

    def test_help_distinguishes_discovery_build_and_readmission(self):
        self.file.write_text("not a profile")
        text = self.call("--help")
        first = text.splitlines()[0]
        self.assertIn("o runtime-check --list-profiles [--json]", first)
        self.assertNotIn("--tools", first)
        self.assertNotIn("--output", first)
        self.assertIn("o runtime-check PROFILE.json --tools TOOLS.json --output NEW_DIR", text)
        self.assertIn("o runtime-check readmit-unit --help", text)
        self.assertIn("ostadix-mcp-client --cli runtime-check --list-profiles --json", text)
        self.assertIn("o runtime-report NEW_DIR --next", text)
        self.assertIn("tools/ocore-runtime/acceptance/check_runtime.py", text)
        self.assertIn("o runtime-check", self.call("--list-profiles", "--help").splitlines()[0])
        self.assertIn("o runtime-check readmit-unit", self.call("readmit-unit", "--help").splitlines()[0])
        self.call(self.file, "--output", "NEW_DIR", code=2)
        self.call(self.file, "--tools", "TOOLS.json", code=2)
        self.assertFalse((self.cwd / "NEW_DIR").exists())

    def test_report_help_separates_saved_inputs_without_opening_them(self):
        viewer = ACCEPTANCE / "runtime_report.py"
        result = subprocess.run([sys.executable, "-IB", viewer, "--help"],
                                cwd=self.cwd, capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        for mode in ("RUN [--next | --details]", "RUN --trace SYMBOL", "INVENTORY --assembly",
                     "FRAMES --frames", "CHECK --leaves [--selection SELECTION]"):
            self.assertIn("o runtime-report " + mode, result.stdout)
        self.assertIn("ostadix-mcp-client --cli runtime-report RUN --next --json", result.stdout)
        self.assertIn("tools/ocore-runtime/acceptance/runtime_report.py", result.stdout)

    def test_fresh_checkout_from_unrelated_directory(self):
        (self.cwd / "outside.profile.json").write_text("{}")
        (self.root / "nested").mkdir()
        (self.root / "nested/bad.profile.json").write_text("{}")
        self.assertIn("--list-profiles", self.call("--help"))
        data = json.loads(self.call("--list-profiles", "--json"))
        self.assertTrue(data["inspection_only"])
        self.assertEqual(data["schema"], "ostadix.runtime-profiles/v1")
        entry, = data["profiles"]
        self.assertEqual((entry["name"], entry["kind"]), ("additional-engine", "runtime"))
        self.assertEqual(entry["path"], str(self.file))
        self.assertEqual(entry["revision"], self.profile["implementation"]["revision"])
        self.assertEqual([t["id"] for t in entry["targets"]], [t["id"] for t in self.profile["targets"]])
        args = [str(self.file), "--source-checkout", "CHECKOUT", "--tools", "TOOLS.json",
                "--output", "NEW_DIR"]
        self.assertEqual(entry["cli"], ["o", "runtime-check", *args])
        self.assertEqual(entry["mcp"], {"tool": "o_cli", "arguments": {
            "command": "runtime-check", "args": args, "background": True}})
        text = self.call("--list-profiles")
        self.assertIn(shlex.join(entry["cli"]), text)
        self.assertIn("o runtime-report NEW_DIR", text)

    def test_lists_checked_in_profiles_with_archive_hint(self):
        self.file.unlink()
        files = sorted(ACCEPTANCE.glob("*.profile.json"))
        for path in files:
            shutil.copyfile(path, self.root / path.name)
        rows = json.loads(self.call("--json", "--list-profiles"))["profiles"]
        self.assertEqual([Path(row["path"]).name for row in rows], [p.name for p in files])
        for path, row in zip(files, rows):
            profile = json.loads(path.read_bytes())
            self.assertEqual(row["upstream_url"], profile["implementation"]["upstream_url"])
            self.assertEqual(row["linux_archive_tools"], any(
                p["kind"] == "library" and p["reference_output"].endswith(".a")
                for t in profile["targets"] for p in t["programs"]))

    def test_never_opens_declared_files_but_builds_check_drivers(self):
        pin = {"path": str(self.cwd / "unknown-driver"), "sha256": "c" * 64}
        self.profile["implementation"]["recipe"] = pin
        self.profile["targets"][0]["programs"][0]["behavior_driver"] = pin
        self.file.write_text(json.dumps(self.profile))
        self.call("--list-profiles")
        tools = self.cwd / "tools.json"
        tools.write_text("{}")
        output = self.cwd / "build"
        message = self.call(self.file, "--tools", tools, "--output", output, code=1)
        self.assertIn("unknown-driver", message)
        self.assertFalse(output.exists())

    def test_invalid_declarations_cannot_produce_partial_catalog(self):
        other = self.root / "second.profile.json"
        for value in ('{"name":"a","name":"b"}', '{}', '{', self.file.read_text(),
                      json.dumps(dict(self.profile, name="bad\x1b[2J")),
                      json.dumps(dict(self.profile, name="bad", isa_coverage={"path": "unpinned"}))):
            with self.subTest(value=value[:50]):
                other.write_text(value)
                message = json.loads(self.call("--list-profiles", "--json", code=2))
                self.assertIn(other.name, message["error"])
                self.assertNotIn("profiles", message)

    def test_absent_or_redirected_profiles(self):
        self.file.unlink()
        self.assertIn("no *.profile.json", self.call("--list-profiles", code=2))
        self.file.symlink_to(self.cwd / "outside")
        self.assertIn("regular profile file", self.call("--list-profiles", code=2))
        if hasattr(os, "mkfifo"):
            self.file.unlink()
            os.mkfifo(self.file)
            self.assertIn("regular profile file", self.call("--list-profiles", code=2))

    def test_discovery_rejects_build_arguments_and_extra_input(self):
        for extra in (["--output", "build"], ["--tools", "tools"], ["--list-profiles"], [self.file]):
            with self.subTest(extra=extra):
                self.call("--list-profiles", *extra, code=2)
        self.assertFalse((self.cwd / "build").exists())
        self.assertIn("request", self.call("readmit-unit", "--help"))
        self.assertIn("--tools", self.call(self.file, code=2))


if __name__ == "__main__":
    unittest.main()
