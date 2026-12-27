"""Check the planner independently of timing noise, using O_BIN or O on PATH."""
import hashlib
import json
import os
import unittest
from unittest.mock import patch

from variance_scheduler import CASES, plan

O_BIN = os.environ.get("O_BIN", "O")


class SchedulerPlan(unittest.TestCase):
    def test_reference(self):
        # SHA-256 of json.dumps([[source, expected, workers], orders] for each
        # case) from the Python generator at d7f073cc, including all 24 orders.
        for cases, seed, expected in (
            (CASES, 27, "2c9fc268e3c6af3130f45b30d130c9c70fc03d3703fb6635c8bc98428cde2da1"),
            (["inline-join", "wide", "inline-join"], -4,
             "e161f61c519e7dc3b54a680f863df6d55dc97ee1b4e6ca06355d313652691036"),
        ):
            with self.subTest(seed=seed):
                rows = plan(O_BIN, cases, seed)
                self.assertEqual(hashlib.sha256(json.dumps(rows).encode()).hexdigest(), expected)

    def test_reject_bad_plans(self):
        valid = plan(O_BIN, ["join"], 27)
        (source, expected, workers), orders = valid[0]
        for bad in ([], valid * 2, [[["", expected, workers], orders]],
                    [[[source, [], workers], orders]], [[[source, expected, 4], orders]],
                    [[valid[0][0], orders[::-1]]], [[valid[0][0], orders[:-1]]]):
            with patch("subprocess.check_output", return_value=json.dumps(bad)):
                with self.assertRaises(ValueError):
                    plan(O_BIN, ["join"], 27)


if __name__ == "__main__":
    unittest.main()
