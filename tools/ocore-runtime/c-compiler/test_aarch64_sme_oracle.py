"""Offline controls for the opt-in GNU AArch64 guest. No tool or guest dispatch."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("sme", Path(__file__).with_name("aarch64_sme_oracle.py"))
sme = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sme)


class SmeObserverTests(unittest.TestCase):
    labels = dict(descriptor=0x2010, packet=0x2000, trace=0x3000, fixture_stack_end=0x90000,
                  save_area=0x4000, returned=0x1000, __libc_arm_za_disable=0x1100, message=0x1800)

    def test_independent_named_grid_and_unsupported_fields(self):
        forms = set(sme.mnemonics())
        self.assertEqual(len(forms), 76355)
        for line in ("addsvl sp, x30, #-32", "addsvl x0, sp, #31", "cntd xzr, all, mul #16",
                     "msr tpidr2_el0, xzr", "mrs xzr, tpidr2_el0", "str za[w15,15], [sp, #15, mul vl]"):
            self.assertIn(line, forms)
        for line in ("addsvl x0, x1, #32", "addsvl x0, xzr, #1", "cntd x0, #14, mul #1",
                     "msr tpidr2_el0, sp", "str za[w11,0], [x0, #0, mul vl]"):
            self.assertNotIn(line, forms)

    def test_every_directive_must_match_the_selected_object(self):
        raw = bytearray(184)
        source = ""
        for i, (off, _, _) in enumerate(sme.SITES):
            struct.pack_into("<I", raw, off, sme.WORDS[i])
            source += f" .inst 0x{sme.WORDS[i]:08x}\n"
        lines = sme.subject(source, raw, None)
        self.assertNotIn(".inst", lines)
        for index in range(len(sme.CONTROLS)):
            changed = sme.subject(source, raw, index)
            self.assertEqual(sum(x != y for x, y in zip(changed.splitlines(), lines.splitlines())), 1)
        for bad in (source.split("\n", 1)[1], source.replace("0xd53bd0ae", "0xe1206200"),
                    source + " .inst 0xd503201f\n", source.replace("0xd53bd0ae", "0x12345678")):
            with self.assertRaises(ValueError):
                sme.subject(bad, raw, None)

    def test_mismatched_got_and_message_operands(self):
        body = bytearray(184)
        struct.pack_into("<II", body, 4, 0xb000000e, 0xf94011ce)
        struct.pack_into("<II", body, 172, 0xf0ffffe0, 0x91004800)
        self.assertEqual(sme.page_targets(body, 0x3000, 0x2012), 0x4020)
        for offset in (4, 8, 172, 176):
            changed = bytearray(body)
            changed[offset] ^= 1
            with self.assertRaises(ValueError):
                sme.page_targets(changed, 0x3000, 0x2012)
        with self.assertRaises(ValueError):
            sme.page_targets(body, 0x3000, 0x2013)

    def test_distinct_lengths_and_all_changed_controls(self):
        self.assertEqual(len(set(sme.cases())), 92)
        baseline = [sme.expected(self.labels, case, None) for case in sme.CONTROL_CASES]
        self.assertTrue(all(len(row) == sme.TRACE_BYTES for row in baseline))
        self.assertEqual(baseline[1][25408:25408+4096], sme.SEED[:4096])
        self.assertEqual(struct.unpack_from("<Q", baseline[2], len(baseline[2])-16), (4,))
        self.assertEqual(struct.unpack_from("<Q", baseline[3], len(baseline[3])-16), (4,))
        counts = [sum(before != sme.expected(self.labels, case, index)
                      for before, case in zip(baseline, sme.CONTROL_CASES))
                  for index in range(len(sme.CONTROLS))]
        self.assertEqual(counts, [4] + [2]*20 + [1, 1])
        # ADDVL and ADDSVL coincide in streaming mode, diverge in this non-streaming case.
        self.assertEqual(baseline[0], sme.expected(self.labels, sme.CONTROL_CASES[0], 22))
        self.assertNotEqual(baseline[1], sme.expected(self.labels, sme.CONTROL_CASES[1], 22))

    def test_every_observed_bank_and_streaming_switch_remain_exact(self):
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "row"
            expected = sme.expected(self.labels, sme.CONTROL_CASES[2], None)
            self.assertEqual(struct.unpack_from("<Q", expected, 640), (0x0800009f,))
            output.write_bytes(expected)
            sme.compare(sme.pin(output), expected)
            for offset in (0, 16, 32, 352, 600, 608, 616, 624, 632, 640, 672, 680, 768,
                           8960, 13056, 21248, 25407, 25408, 91008, len(expected)-16):
                row = bytearray(expected)
                row[offset] ^= 1
                output.write_bytes(row)
                with self.assertRaisesRegex(ValueError, f"byte {offset} "):
                    sme.compare(sme.pin(output), expected)
            output.write_bytes(sme.transitions()[:-1])
            with self.assertRaisesRegex(ValueError, "length"):
                sme.compare(sme.pin(output), sme.transitions())

    def test_missing_held_capture_fails_before_tools_and_reused_output_is_rejected(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.object(sme.probe, "execute") as run:
            root = Path(td) / "new"
            args = ["sme", "--jump-asm", str(root.parent / "absent"), "--output", str(root)]
            with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(sme.main(), 1)
                report = json.loads((root / "report.json").read_text())
                self.assertEqual((report["status"], report["commands"]), ("FAILED", []))
                self.assertTrue(report["failures"])
                with self.assertRaises(SystemExit):
                    sme.main()
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
