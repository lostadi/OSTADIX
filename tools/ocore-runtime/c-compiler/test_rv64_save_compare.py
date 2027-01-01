"""Offline save diagnostic controls. No native or guest code runs."""
from argparse import Namespace
from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("compare", Path(__file__).with_name("rv64_save_compare.py"))
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)


class SaveTests(unittest.TestCase):
    def test_wrong_receipt_or_source_pin_stops_before_invocation(self):
        with tempfile.TemporaryDirectory(prefix="save λ ") as tmp:
            root = Path(tmp).resolve()
            reference = root / "reference.json"
            selection = root / "selection.json"
            reference.write_bytes(b"reference")
            selection.write_bytes(b"selection")
            for path in (selection, reference):
                args = Namespace(selection=selection, reference=reference, output=root,
                                 selection_sha256=compare.pin(selection)["sha256"],
                                 reference_sha256=compare.pin(reference)["sha256"])
                path.write_bytes(b"changed")
                with patch.object(compare.subprocess, "run") as run:
                    with self.assertRaisesRegex(ValueError, "sha256"):
                        compare.run(args, {})
                    run.assert_not_called()

    def test_preserve_verified_inputs_and_all_open_edges(self):
        replay = dict(format="ocore-configured-machine-unit-construction-v1", verification={"pending": True})
        data = b"save instructions"
        candidate = dict(replay, format=compare.FORMAT, save=dict(
            assembly=data.decode(), assembly_identity=compare.identity(data),
            instruction_records=[114, 115, 123, *range(131, 157), 158],
            live_handler_proved=False, control_closure_complete=False, provider_qualified=False, unwind_qualified=False))
        with patch.object(compare.pair, "open_edges") as check:
            self.assertEqual(compare.diagnostic(replay, candidate), data)
            check.assert_called_once_with(True, replay["verification"])
            with self.assertRaisesRegex(ValueError, "reconstruction"):
                compare.diagnostic(replay, dict(candidate, verification={}))
            for k, value in (("instruction_records", [114]), ("assembly", "other"), ("assembly_identity", {}),
                             ("live_handler_proved", True), ("provider_qualified", True),
                             ("control_closure_complete", True), ("unwind_qualified", True), ("extra", False)):
                changed = deepcopy(candidate)
                changed["save"][k] = value
                with self.assertRaisesRegex(ValueError, "save coverage"):
                    compare.diagnostic(replay, changed)

    def test_reconstruction_claims_are_bound(self):
        report = dict(schema="ocore-native-assembly-unit-report-v1", target=compare.pair.TARGET,
                      status="RECONSTRUCTED", records=165, syntax_problems=[], declaration_issues=[], failures=[],
                      original_source_authenticated=False, frontend_invoked=False,
                      original_unit_completeness_qualified=False, selected_floor_authority_authenticated=False,
                      dependency_closure_complete=False, **compare.pair.GATES)
        compare.check_report(report)
        for key, value in report.items():
            changed = True if value is False else ["changed"] if value == [] else "changed"
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare.check_report({**report, key: changed})

    def test_prior_replay_is_the_checked_replay(self):
        with tempfile.TemporaryDirectory() as folder:
            unit = Path(folder).resolve() / "unit"
            unit.mkdir()
            previous = unit.parent / "replay.json"
            fresh = b'{"records":165}'
            previous.write_bytes(b'{}')
            with patch.object(compare.pair, "compare") as verify:
                with self.assertRaisesRegex(ValueError, "replay bytes differ"):
                    compare.checked_summary(unit, {}, {}, fresh)
                verify.assert_not_called()
                previous.write_bytes(fresh)
                verify.return_value = {"replay": compare.pin(previous)}
                compare.checked_summary(unit, {}, {}, fresh)
                verify.assert_called_once_with("setjmp", unit.parent, {}, {}, {"records": 165})
                verify.reset_mock()
                compare.checked_summary(unit, {}, {}, fresh, name="__longjmp")
                verify.assert_called_once_with("__longjmp", unit.parent, {}, {}, {"records": 165})
                def changed(*args):
                    previous.write_bytes(b'{}')
                    return {"replay": compare.pin(previous)}
                verify.side_effect = changed
                with self.assertRaisesRegex(ValueError, "replay changed"):
                    compare.checked_summary(unit, {}, {}, fresh)

    def test_wrong_abi_identity_or_nonzero_relocatable_entry_on_either_side(self):
        baseline = bytes(128)
        for offset in (*range(7, 16), *range(24, 32)):
            changed = bytearray(baseline)
            changed[offset] = 1
            for pair in ((baseline, changed), (changed, baseline), (changed, changed)):
                with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, "ELF ABI identification"):
                    compare.compare_objects(*pair)

    def test_unbound_elf_is_rejected(self):
        with self.assertRaises((ValueError, IndexError)):
            compare.compare_objects(bytes(128), bytes(128))


if __name__ == "__main__":
    unittest.main()
