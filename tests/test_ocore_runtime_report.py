"""The saved-report viewer is an inspector, never an acceptance producer."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


VIEWER = Path(__file__).resolve().parents[1] / "tools/ocore-runtime/acceptance/runtime_report.py"
SPEC = importlib.util.spec_from_file_location("runtime_report", VIEWER)
viewer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(viewer)


class ReportViewer(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.report = self.root / "report.json"
        self.capture = self.root / hashlib.sha256(b"native").hexdigest() / "source-product/capture/report.json"
        self.capture.parent.mkdir(parents=True)
        raw = json.dumps({"units": [{"id": "original", "source": {"path": "/unavailable/ldo.c"}}]}).encode()
        self.capture.write_bytes(raw)
        self.data = {
            "schema": "ocore-original-runtime-acceptance-result-v1", "name": "example",
            "status": "RED", "stage": "complete", "finished_epoch": 42,
            "complete": False, "runtime_accepted": False, "tools_stable": True, "isa_inputs_stable": True,
            "global_stages": [{"name": "inventory", "status": "RED"}],
            "isa_coverage": {"implemented_isa_ids": ["x86_64"], "required_isa_ids": ["x86_64", "armv7"]},
            "targets": [{
                "id": "native", "status": "RED",
                "capture": {"path": "/untrusted/capture", "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
                "stages": [{"name": "complete_original_unit_selection", "status": "GREEN",
                            "evidence": {"required_units": 1}},
                           {"name": "providers", "status": "UNVERIFIED", "diagnostic": "stage reason"}],
                "units": [{"id": "original", "status": "RED", "body_independently_checked": True,
                           "lowering_failure": "unresolved provider"}]}]}

    def write(self, data=None):
        self.report.write_text(json.dumps(self.data if data is None else data))

    def invoke(self, *args):
        return subprocess.run([sys.executable, "-IB", str(VIEWER), *args], cwd=self.root,
                              text=True, capture_output=True)

    def test_report_file_and_directory_return_same_observations(self):
        self.write()
        result = self.invoke(self.root, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary, viewer.summarize(self.report))
        self.assertEqual(summary["required_isa_ids"], ["x86_64", "armv7"])
        self.assertTrue(summary["inspection_only"])
        self.assertEqual(summary["reported_status"], "RED")
        unit = summary["targets"][0]
        self.assertEqual((unit["green_units"], unit["independently_checked_bodies"]), (0, 1))
        self.assertEqual(unit["open_units"][0], {"source": "ldo.c", "id": "original",
                                                 "diagnostic": "unresolved provider"})

    def test_shared_stages_and_details_preserve_different_target_statuses(self):
        other = deepcopy(self.data["targets"][0])
        other["id"] = "other"
        other["stages"][-1]["status"] = "RED"
        self.data["targets"].append(other)
        self.write()
        brief = self.invoke(self.report)
        self.assertIn("providers  (native)", brief.stdout)
        self.assertIn("providers  (other)", brief.stdout)
        self.assertNotIn("stage reason", brief.stdout)
        self.assertEqual(self.invoke(self.report, "--details").stdout.count("stage reason"), 2)
        self.assertEqual(viewer.summarize(self.root, True)["targets"][0]["stages"][-1]["diagnostic"], "stage reason")

    def test_incomplete_empty_checkpoint_never_infers_acceptance(self):
        self.data.pop("finished_epoch")
        self.data["targets"] = []
        self.write()
        self.assertEqual(viewer.summarize(self.root)["checkpoint"], "incomplete")
        self.assertIn("No target results recorded", self.invoke(self.root).stdout)

    def test_changed_missing_or_symlinked_capture_keeps_ids(self):
        self.write()
        saved = self.capture.with_suffix(".saved")
        self.capture.rename(saved)
        def assert_id_only():
            unit, = viewer.summarize(self.root)["targets"][0]["open_units"]
            self.assertEqual(unit["id"], "original")
            self.assertIsNone(unit["source"])
        assert_id_only()
        self.capture.write_bytes(saved.read_bytes().replace(b"ldo", b"bad"))
        assert_id_only()
        self.capture.unlink()
        self.capture.symlink_to(saved)
        assert_id_only()

    def test_duplicate_keys_targets_and_units_are_rejected(self):
        self.report.write_text('{"status":"RED","status":"GREEN"}')
        self.assertRaisesRegex(ValueError, "duplicate JSON key", viewer.summarize, self.root)
        for items in [self.data["targets"], self.data["targets"][0]["units"], self.data["targets"][0]["stages"]]:
            items.append(deepcopy(items[0]))
            self.write()
            self.assertRaises(ValueError, viewer.summarize, self.root)
            items.pop()

    def test_invalid_report_errors_and_terminal_controls(self):
        self.write({"schema": "unrelated"})
        invalid = self.invoke(self.root, "--json")
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("error", json.loads(invalid.stderr))
        self.data["name"] = "\x1b[31munsafe\rrewritten"
        self.write()
        human = self.invoke(self.root).stdout
        self.assertNotIn("\x1b", human)
        self.assertIn(r"\x1b[31munsafe\rrewritten", human)

    def test_inconsistent_success_cannot_hide_missing_evidence(self):
        self.data.update(status="GREEN", complete=True, runtime_accepted=True,
                         semantic_equivalence_qualified=True, all_isa_identity_qualified=True)
        self.data["global_stages"][0]["status"] = "GREEN"
        coverage = self.data["isa_coverage"]
        coverage.update(semantic_equivalence_qualified=True, required_isa_ids=["x86_64"],
                        profile_rows=[{"target_id": "native", "isa": "x86_64", "status": "GREEN",
                                       "semantic_equivalence_qualified": True}])
        target = self.data["targets"][0]
        target["status"] = "GREEN"
        target["stages"][1]["status"] = "GREEN"
        target["units"] = [{"id": "original", "status": "GREEN", "body_independently_checked": True}]
        self.write()
        self.assertTrue(viewer.summarize(self.root)["inspection_only"])
        for obj, field, value in [(coverage, "semantic_equivalence_qualified", False),
                                  (coverage, "required_isa_ids", ["x86_64", "armv7"]),
                                  (coverage, "profile_rows", []), (target, "units", []),
                                  (target["stages"][0]["evidence"], "required_units", True),
                                  (target["units"][0], "body_independently_checked", False),
                                  (self.data, "tools_stable", False), (self.data, "finished_epoch", None)]:
            with self.subTest(field=field):
                old, obj[field] = obj[field], value
                self.write()
                self.assertRaises(ValueError, viewer.summarize, self.root)
                obj[field] = old
