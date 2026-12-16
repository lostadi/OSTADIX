"""From this directory run python3 -m unittest -v test_cpu."""
import unittest

import cpu


class ProbeTests(unittest.TestCase):
    def test_oracles(self):
        # First mask forces bit zero. Second mask keeps bit three and forces bit one.
        data = bytes(16) + (8).to_bytes(8, "little") + bytes(8)
        self.assertEqual(cpu.oracles(data)["masks"], 64 + 128 + 1)
        self.assertEqual(cpu.oracles(cpu.INPUT),
                         {"masks": 4399595, "fnv1a": 0xeb7e888b6190f2e7})

    def test_reject_corrupt_trial(self):
        expected = {"value": "0000000000000001", "checksum": "0000000000000100"}
        row = dict(expected, cpu_before=4, cpu_after=4, ns=42)
        cpu.validate(row, 4, expected)
        for key, bad in (("cpu_before", 3), ("cpu_after", 0), ("ns", 0),
                         ("checksum", "0000000000000101"), ("value", "8000000000000001")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                cpu.validate({**row, key: bad}, 4, expected)

    def test_paired_change(self):
        summary = cpu.summarize([{"generic": 100, "native": 50},
                                 {"generic": 400, "native": 500}])
        self.assertEqual(summary["native_wins"], 1)
        self.assertEqual(summary["median_paired_change_pct"], -12.5)
        self.assertEqual(summary["generic"]["mad_ns"], 150)


if __name__ == "__main__":
    unittest.main()
