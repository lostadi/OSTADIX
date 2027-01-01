"""Compact musl audit output keeps unit outcomes separate from overlapping stage counters."""

from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


SPEC = importlib.util.spec_from_file_location("musl_audit", Path(__file__).resolve().parent / "reimport/check.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


class ReimportSummary(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(run=Path.cwd() / "a replay", out=Path("new audit λ.json"), compare_default=None)
        self.audit = {
            "aarch64": dict(counts={"VERIFIED": 1, "reader_RECORDED": 1}, elf_count=1, reader_errors=[]),
            "x86_64": dict(counts={"INVENTORY_REFUSED": 1, "IMPORT_REFUSED": 2, "object_exit_0": 1},
                           elf_count=1, reader_errors=[]),
            "armv7": dict(counts={"UNSUPPORTED_ASSEMBLY": 1}, elf_count=0, reader_errors=[]),
        }
        self.report = dict(
            argv=["reimport.py"], units=5, probe=False, status="RED", runtime_accepted=False,
            target_program_executed=False, lanes={
                "aarch64": {"required": 1}, "x86_64": {"required": 3}, "armv7": {"required": 1},
            },
        )

    def summary(self, default_status=None):
        original = deepcopy(self.audit)
        result = check.audit_summary(self.args, self.report, self.audit, default_status)
        self.assertEqual(self.audit, original)
        return result

    def test_red_replay_distinguishes_elf_from_verified_and_preserves_paths(self):
        result = self.summary()
        total = result["totals"]
        self.assertEqual((total["units"], total["counts"]["VERIFIED"], total["elf_count"]), (5, 1, 2))
        self.assertEqual(sum(total["counts"].values()), 5)
        self.assertEqual(result["profile"], "default")
        self.assertNotIn("status_change_count", total)
        self.assertIs(result["runtime_accepted"], False)
        self.assertIs(result["target_program_executed"], False)
        self.assertEqual(result["report"], str(self.args.run / "report.json"))
        self.assertEqual(result["audit"], str(self.args.out.resolve()))
        text = check.summary_text(result)
        for part in ("RED", "new audit λ.json", "x86_64/results.jsonl", "IMPORT_REFUSED 2", "UNSUPPORTED_ASSEMBLY 1"):
            self.assertIn(part, text)

    def test_probe_is_not_a_full_run(self):
        self.report.update(probe=True, status="PROBE", atomic_profile=check.ATOMIC,
                           argv=["reimport.py", "--probe", "--atomic-profile=" + check.ATOMIC])
        result = self.summary()
        self.assertEqual(result["profile"], check.ATOMIC)
        self.assertEqual(result["replay_status"], "PROBE")
        self.assertIn("omit --probe", check.summary_text(result))

    def test_diagnostic_errors_take_priority_over_pilot_guidance(self):
        self.report.update(probe=True, status="DIAGNOSTIC_ERRORS")
        self.audit["armv7"].update(counts={"OBJECT_REFUSED": 1}, reader_errors=[{"entry": "one"}])
        result = self.summary()
        self.assertEqual(result["totals"]["reader_error_count"], 1)
        text = check.summary_text(result)
        self.assertIn("DIAGNOSTIC_ERRORS", text)
        self.assertIn("armv7/results.jsonl", text)
        self.assertNotIn("omit --probe", text)

    def test_comparison_counts_changed_units_even_if_verified_total_is_unchanged(self):
        self.args.compare_default = Path("default run")
        self.report.update(tls_profile=check.TLS, argv=["reimport.py", "--tls-profile", check.TLS])
        for isa, row in self.audit.items():
            changes = {"aarch64": [{"default": "IMPORT_REFUSED", "selected": "VERIFIED"}],
                       "x86_64": [{"default": "VERIFIED", "selected": "INVENTORY_REFUSED"}]}
            row["compared_with_default"] = {"status_changes": changes.get(isa, [])}
        result = self.summary("RED")
        self.assertEqual(result["compared_with_default"]["replay_status"], "RED")
        self.assertEqual(result["totals"]["status_change_count"], 2)
        self.assertEqual(result["targets"]["armv7"]["status_change_count"], 0)
        self.assertIn("compared_with_default.status_changes", check.summary_text(result))
        self.assertIn("Default replay DIAGNOSTIC_ERRORS", check.summary_text(self.summary("DIAGNOSTIC_ERRORS")))

    def test_no_partial_or_unknown_unit_outcomes(self):
        self.audit["armv7"]["counts"] = {"NEW_OUTCOME": 1}
        with self.assertRaises(ValueError):
            self.summary()
        del self.audit["armv7"]
        with self.assertRaises(ValueError):
            self.summary()


if __name__ == "__main__":
    unittest.main()
