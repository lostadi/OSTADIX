#!/usr/bin/env python3
"""Repeat the hosted input checks on a real local report with in-memory mutations.

Run with --report PATH/TO/report.json after the chibicc acceptance run.
No reported binaries are executed and the supplied evidence remains unchanged.
"""
import argparse
from copy import deepcopy
import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("compare_hosted", Path(__file__).with_name("compare_hosted.py"))
hosted = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hosted)


class ExecutableProfileTests(unittest.TestCase):
    def test_foreign_machine_and_abi_flags_rejected(self):
        # Synthetic headers exercise only the gate. Nothing is executed.
        with TemporaryDirectory() as tmp:
            sample = Path(tmp) / "elf"
            header = bytearray(64)
            header[:7] = b"\x7fELF\x02\x01\x01"
            header[16], header[20], header[24], header[52] = 2, 1, 1, 64
            for machine in hosted.MACHINES.values():
                for flags in (0, 1, 2, 4, 5, 6, 12):
                    header[18], header[48] = machine, flags
                    sample.write_bytes(header)
                    sample.chmod(0o700)
                    for requested in hosted.MACHINES.values():
                        with self.subTest(machine=machine, flags=flags, requested=requested):
                            allowed = flags in ((4, 5) if machine == 243 else (0,))
                            if machine == requested and allowed:
                                self.assertEqual(hosted.executable(sample, requested), hosted.pin(sample))
                                with self.assertRaises(hosted.check.Unmet):
                                    hosted.executable(sample, requested, require_dyn=True)
                            else:
                                with self.assertRaises(hosted.check.Unmet):
                                    hosted.executable(sample, requested)


def controls(report_path, target_id):
    report_pin = hosted.pin(report_path)
    baseline = hosted.inputs(report_pin, target_id)
    read_json = hosted.read_json
    report = read_json(report_pin)
    first, second = baseline["unit_order"][:2]

    def reject(label, mutate, message):
        candidate = deepcopy(report)
        target = hosted.one(t for t in candidate["targets"] if t["id"] == target_id)
        units = {unit["id"]: unit for unit in target["units"]}
        mutate(candidate, target, units[first], units[second])

        def substitute(item):
            return candidate if item == report_pin else read_json(item)

        with patch.object(hosted, "read_json", substitute):
            try:
                hosted.inputs(report_pin, target_id)
            except hosted.check.Unmet as error:
                if message not in str(error):
                    raise AssertionError(f"{label} rejected for the wrong reason: {error}") from error
            else:
                raise AssertionError(f"{label} admitted")
        print(f"rejected {label}")

    def crossed_inputs(report, target, a, b):
        for key in ("import_snapshot", "original_inputs"):
            a[key] = b[key]

    def boolean_status(report, target, a, b):
        output = a["fresh_owned_diagnostic_object"]["path"]
        hosted.one(c for c in report["commands"] if c["argv"][-1] == output)["exit_code"] = False

    def duplicate_producer(report, target, a, b):
        output = a["fresh_owned_diagnostic_object"]["path"]
        command = deepcopy(hosted.one(c for c in report["commands"] if c["argv"][-1] == output))
        command["argv"][1] = b["module"]["path"]
        report["commands"].append(command)

    def wrong_driver(report, target, a, b):
        path = str(Path(target["source_receipt"]["path"]).parent)
        command = hosted.one(c for c in report["commands"] if path in c["argv"] and "--native-runtime" in c["argv"])
        command["argv"][0] = report["tools_before"]["ocorec"]["path"]

    def change_order(report, target, a, b):
        stage = hosted.one(s for s in target["stages"] if s["name"] == "ordered_olangc_object_inputs")
        stage["evidence"]["programs"][0]["objects"].reverse()

    def drop_symbols(report, target, a, b):
        stage = hosted.one(s for s in target["stages"] if s["name"] == "emitted_object_symbol_inventory")
        stage["evidence"]["programs"][0]["external_names"] = []

    def admission(target):
        return hosted.one(s for s in target["stages"] if s["name"] == "independent_capture_admission")["evidence"]

    def missing_verify(report, target, a, b):
        report["commands"].remove(admission(target)["command"])

    def failed_verify(report, target, a, b):
        verify = admission(target)["command"]
        observed = hosted.one(c for c in report["commands"] if c["argv"] == verify["argv"])
        observed["exit_code"] = verify["exit_code"] = 1

    def crossed_logs(report, target, a, b):
        path = str(Path(target["source_receipt"]["path"]).parent)
        source = hosted.one(c for c in report["commands"] if path in c["argv"] and "--native-runtime" in c["argv"])
        source["stdout"] = source["stderr"]

    for field in ("tools_stable", "isa_inputs_stable"):
        reject("unfinished report missing " + field, lambda r, *_: r.pop(field),
               "finalized stable original-runtime report")
    reject("missing verification command", missing_verify, "capture verification command")
    reject("failed verification", failed_verify, "capture verification command")
    reject("changed verification interpreter", lambda r, *_: r.update(capture_verifier_python_after={}),
           "capture Python identity changed")
    reject("crossed source logs", crossed_logs, "source-pipeline log identity differs")
    reject("changed compiler sibling", lambda r, *_: r.update(actual_olangc_sibling_ocorec={}),
           "unexpected source compiler sibling")
    reject("substituted object order", change_order, "object inputs differ")
    reject("omitted external names", drop_symbols, "symbol evidence differs")
    reject("crossed LLVM snapshots", crossed_inputs, "LLVM snapshot differs")
    reject("boolean object exit status", boolean_status, "unsuccessful or misplaced diagnostic command")
    reject("second object producer", duplicate_producer, "ambiguous or different producer")
    reject("substituted source driver", wrong_driver, "unexpected source pipeline compiler")
    reject("omitted lowering", lambda r, t, a, b: t.pop("lowering"), "lowering pin differs")
    for field in ("original_ir_readmission", "source_inventory", "preservation", "claimed_verification"):
        message = "independent readmission differs" if field == "claimed_verification" else "independent file pin differs"
        reject("crossed " + field, lambda r, t, a, b: a.update({field: b[field]}), message)
    hosted.check.checked(report_pin)
    print("verified 9 original inputs and rejected all 18 altered reports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--target-id", choices=hosted.MACHINES, default=hosted.TARGET)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ExecutableProfileTests)
    if not unittest.TextTestRunner().run(suite).wasSuccessful():
        raise SystemExit(1)
    controls(args.report, args.target_id)
