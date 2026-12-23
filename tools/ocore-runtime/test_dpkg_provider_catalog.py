"""Local package-candidate controls with an inert dpkg database double."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("dpkg_provider_catalog.py")
spec = importlib.util.spec_from_file_location("dpkg_provider_catalog", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class PackageCatalogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        tool = self.root / "dpkg-query"
        tool.write_text("inert test double")
        self.enterContext(patch.object(module, "DPKG", tool))
        self.file = self.root / "lib.a"
        self.file.write_bytes(b"archive")
        self.pin = module.sources.artifact(self.file)
        self.report = self.root / "report.json"
        self.write([{"original": self.pin}, {"archive": self.pin}])
        self.search = f"lib-dev:riscv64: {self.file}\n"
        self.show = ["lib-dev:riscv64", "lib-dev", "riscv64", "2:1.2-3+b1",
                     "libsrc (2:1.2-3)", "libsrc", "2:1.2-3", "install ok installed"]

    def write(self, rows):
        self.report.write_text(json.dumps({"schema": "ocore-runtime-capture-v1",
            "native_linkage": {"unowned_native_providers": rows}}))

    def run_catalog(self, *reports):
        def run(argv, **kwargs):
            self.assertEqual(kwargs["env"]["LC_ALL"], "C")
            self.assertEqual(argv[-2], "--")
            value = self.search if argv[1] == "--search" else "\t".join(self.show) + "\n"
            return subprocess.CompletedProcess(argv, 0, value, "")
        with patch.object(module.subprocess, "run", side_effect=run):
            return module.catalog(list(reports) or [self.report])

    def test_deduplicates_original_and_archive_across_reports_and_retains_exact_source(self):
        result = self.run_catalog(self.report, self.report)
        self.assertEqual(len(result["input_artifacts"]), 2)
        self.assertEqual(len(result["queries"]), 2)
        self.assertEqual(result["gaps"], [])
        item, = result["packages"]
        self.assertEqual((item["binary_version"], item["source_version"]), ("2:1.2-3+b1", "2:1.2-3"))
        claim, = item["providers"]
        self.assertEqual(claim["sha256"], self.pin["sha256"])
        self.assertFalse(result["complete"])
        path = self.root / "catalog.json"
        path.write_text(json.dumps(result))
        mapped = module.sources.inventory([self.report], path, [])
        self.assertEqual(mapped["source_packages"][0]["version"], "2:1.2-3")
        self.assertFalse(mapped["dependency_closure_complete"])

    def test_output_roots_and_unidentified_rows_do_not_query_dpkg(self):
        self.write([{"root": self.pin}, {}, None])
        result = self.run_catalog()
        self.assertEqual(result["queries"], [])
        self.assertEqual([gap["kind"] for gap in result["gaps"]],
                         ["unowned_capture_root", "unidentified_provider", "unidentified_provider",
                          "no_identified_providers"])

    def test_malformed_original_never_falls_back_to_valid_archive(self):
        self.write([{"original": value, "archive": self.pin} for value in
                    (False, {}, dict(self.pin, bytes=True), dict(self.pin, sha256=12))])
        result = self.run_catalog()
        self.assertEqual(result["queries"], [])
        self.assertEqual(sum(gap["kind"] == "unidentified_provider" for gap in result["gaps"]), 4)

    def test_ambiguous_diverted_and_wrong_path_lookups_are_rejected(self):
        for reply in [self.search * 2, "diversion by other from: /lib.a\n" + self.search,
                      "other, " + self.search, self.search.replace("lib.a", "other.a")]:
            with self.subTest(reply=reply):
                self.search = reply
                result = self.run_catalog()
                self.assertFalse(result["packages"])
                self.assertEqual(len(result["queries"]), 1)
                self.assertEqual(len(result["gaps"]), 1)

    def test_package_architecture_status_and_version_mismatches_are_rejected(self):
        for index, value in [(0, "another"), (2, "i386"), (3, "invalid"), (5, "other"),
                             (6, "2:1.2-4"), (7, "deinstall ok config-files")]:
            with self.subTest(field=index), patch.object(self, "show", list(self.show)):
                self.show[index] = value
                self.assertFalse(self.run_catalog()["packages"])

    def test_pattern_and_changed_bytes_are_rejected_before_lookup(self):
        star = self.root / "lib*.a"
        star.write_bytes(self.file.read_bytes())
        self.write([{"original": self.pin}, {"original": module.sources.artifact(star)}])
        self.file.write_bytes(b"changed")
        result = self.run_catalog()
        self.assertFalse(result["queries"])
        self.assertEqual(len(result["gaps"]), 2)

    def test_mutation_during_query_and_failed_lookup_cannot_publish_claims(self):
        def mutate(argv, **kwargs):
            self.file.write_bytes(b"changed")
            return subprocess.CompletedProcess(argv, 0, self.search if argv[1] == "--search" else "\t".join(self.show), "")
        with patch.object(module.subprocess, "run", side_effect=mutate):
            self.assertFalse(module.catalog([self.report])["packages"])
        self.file.write_bytes(b"archive")
        with patch.object(module.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, self.search, "error")):
            self.assertFalse(module.catalog([self.report])["packages"])

    def test_isolated_cli_never_replaces_existing_output(self):
        self.write([{"root": self.pin}])
        out = self.root / "result.json"
        argv = [sys.executable, "-I", "-B", str(SCRIPT), "--report", str(self.report), "--output", str(out)]
        subprocess.run(argv, check=True, capture_output=True)
        out.write_text("preserve")
        self.assertNotEqual(subprocess.run(argv, capture_output=True).returncode, 0)
        self.assertEqual(out.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
