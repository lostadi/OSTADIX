import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


HELPER = Path(__file__).with_name("export_glibc_make_graph.py")
SPEC = importlib.util.spec_from_file_location("glibc_make_graph", HELPER)
GRAPH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GRAPH)


class GraphTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.build = self.root / "build"
        self.source.mkdir()
        self.build.mkdir()
        (self.source / "Makefile").write_text(
            "subdirs = alpha beta\nall:\n\t@touch root-target-ran\n")
        for name in ("alpha", "beta"):
            directory = self.source / name
            directory.mkdir()
            (directory / "Makefile").write_text(
                "sources = " + name + ".c\nall:\n\t@touch target-ran\n")

    def test_relative_output_retains_every_subdirectory_without_running_recipes(self):
        process = subprocess.run(
            [sys.executable, str(HELPER), "--source", str(self.source),
             "--build", str(self.build), "--output", "relative-output"],
            cwd=self.root, text=True, capture_output=True)
        self.assertEqual(process.returncode, 0, process.stderr)
        result = json.loads((self.root / "relative-output/graph.json").read_text())
        self.assertEqual([row["subdir"] for row in result["rows"]], [None, "alpha", "beta"])
        self.assertEqual(len(result["discovery_rows"]), 3)
        self.assertFalse(result["unit_inventory_complete"])
        self.assertTrue(result["make_expansion_complete"])
        self.assertTrue(result["make"]["sha256"])
        self.assertIn("GNU Make", result["make"]["version"])
        self.assertEqual(len(result["bound_makefiles"]), 4)
        self.assertFalse(list(self.source.rglob("*target-ran")))

    def test_missing_required_include_fails_without_running_its_remake(self):
        with (self.source / "Makefile").open("a") as stream:
            stream.write("include missing.mk\nmissing.mk:\n\t@touch remake-ran missing.mk\n")
        with self.assertRaisesRegex(ValueError, "required make include was not parsed"):
            GRAPH.export(self.source, self.build, self.root / "output", "make")
        self.assertFalse((self.source / "remake-ran").exists())
        self.assertFalse((self.source / "missing.mk").exists())
        self.assertFalse((self.root / "output/graph.json").exists())

    def test_makefile_mutation_between_bound_rows_is_rejected(self):
        # The discovery pass runs three commands. The first bound command then
        # changes a previously discovered makefile without changing its fields.
        wrapper = self.root / "make-wrapper.py"
        wrapper.write_text(
            "#!/usr/bin/env python3\nimport os, pathlib, sys\n"
            "count = pathlib.Path(" + repr(str(self.root / "count")) + ")\n"
            "if sys.argv[1:] != ['--version']:\n"
            " n = int(count.read_text()) + 1 if count.exists() else 1\n"
            " count.write_text(str(n))\n"
            " if n == 4:\n"
            "  with pathlib.Path(" + repr(str(self.source / "Makefile")) + ").open('a') as f: f.write('# mutation\\n')\n"
            "os.execv(" + repr(shutil.which("make")) + ", ['make', *sys.argv[1:]])\n")
        wrapper.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "makefile bytes changed"):
            GRAPH.export(self.source, self.build, self.root / "output", str(wrapper))
        self.assertFalse((self.root / "output/graph.json").exists())

    def test_absent_optional_include_is_recorded_without_running_its_recipe(self):
        with (self.source / "Makefile").open("a") as stream:
            stream.write("-include optional.mk\noptional.mk:\n\t@touch optional-ran optional.mk\n")
        result = GRAPH.export(self.source, self.build, self.root / "output", "make")
        self.assertIn({"path": "optional.mk", "required": False, "parsed": False},
                      result["rows"][0]["include_attempts"])
        self.assertFalse((self.source / "optional-ran").exists())
        self.assertFalse((self.source / "optional.mk").exists())

    def test_duplicate_subdirectory_fails(self):
        (self.source / "Makefile").write_text("subdirs = alpha alpha\n")
        with self.assertRaisesRegex(ValueError, "membership is absent or repeated"):
            GRAPH.export(self.source, self.build, self.root / "output", "make")


if __name__ == "__main__":
    unittest.main()
