"""Exercise the original wcscmp comparison controls without running target images."""

import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "reimport"))
import wcscmp as probe


class WideComparison(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="wide comparison ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_terminators_order_before_positive_and_after_negative_words(self):
        signed = list(struct.iter_unpack("<4i", probe.expect(True)))
        unsigned = list(struct.iter_unpack("<4i", probe.expect(False)))
        self.assertEqual(len(signed), 2048)
        self.assertEqual(signed[:1152], unsigned[:1152])
        self.assertEqual(sum(a != b for a, b in zip(signed, unsigned, strict=True)), 768)
        for (_, a, b), s, u in zip(probe.corpus(), signed, unsigned, strict=True):
            # The first unequal word decides. Equal nonzero words lead to
            # tails 1 and 2, and equal NULs stop immediately.
            for key, row in ((lambda n: n, u), (lambda n: (n ^ 0x80000000), s)):
                order = (key(a) > key(b)) - (key(a) < key(b)) if a != b else -int(bool(a))
                self.assertEqual(row, (order, -order, 0, 0))

    def test_all_audited_summaries_are_required_even_for_unexecuted_targets(self):
        audit, report = {}, {"lanes": {}}
        for isa in probe.PROFILES:
            path = self.root / isa / "summary.json"
            path.parent.mkdir()
            report["lanes"][isa] = {"name": isa}
            path.write_text(json.dumps(report["lanes"][isa]))
            audit[isa] = {"summary": probe.info(path)}
        probe.check_summaries(self.root, audit, report)
        report["lanes"]["armv7"]["name"] = "other"
        with self.assertRaisesRegex(ValueError, "summary drift"):
            probe.check_summaries(self.root, audit, report)
        with self.assertRaisesRegex(ValueError, "incomplete inventory"):
            probe.check_summaries(self.root, {}, report)

    def test_owned_object_must_match_the_previously_checked_bytes(self):
        for name in ("clang", "ld.lld", "module.o"):
            (self.root / name).write_bytes(b"before")
        obj = self.root / "module.o"
        original = probe.info(obj)
        obj.write_bytes(b"other")
        with patch.object(probe, "command") as invoke, self.assertRaisesRegex(ValueError, "wrong file identity"):
            probe.lane_test("x86_64", {"owned": original}, self.root, self.root / "unused", self.root / "out")
        invoke.assert_not_called()

    def test_timeout_retains_output_without_claiming_an_exit_code(self):
        timeout = subprocess.TimeoutExpired(["tool"], 1, output=b"partial")
        with patch.object(probe.subprocess, "run", side_effect=timeout), self.assertRaises(subprocess.TimeoutExpired):
            probe.command(["tool"], self.root, self.root / "trial", timeout=1)
        receipt = probe.read(self.root / "trial.json")
        self.assertTrue(receipt["timed_out"])
        self.assertIsNone(receipt["exit_code"])
        self.assertEqual((self.root / "trial.stdout").read_bytes(), b"partial")
