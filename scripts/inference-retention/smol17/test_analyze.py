"""Run python3 -B test_analyze.py."""
import json
from math import exp, log, sqrt
from statistics import mean, stdev
import unittest

from analyze import _critical, analyze


def group(reverse=False, speed=.8, candidate="trim"):
    order = ["base", candidate, candidate, "base"]
    if reverse:
        order = [candidate, "base", "base", candidate]
    return [dict(plan=p, prompt=38, steps=2, tokens=[4, 5, 6], logit_sha256="a"*64,
                 model_load_ms=3, setup_ms=4, process_ms=40,
                 prefill_ms=10*(1 if p=="base" else speed),
                 decode_ms=20*(1 if p=="base" else speed),
                 peak_kib=8192 if p=="base" else 4096,
                 anon_kib=1024 if p=="base" else 2048, file_kib=3072,
                 pss_anon_kib=1024, pss_file_kib=None, swap_pss_kib=0)
            for p in order]


class AnalysisTests(unittest.TestCase):
    def test_quantiles(self):
        for df, q in [(1,6.313752), (2,2.919986), (5,2.015048),
                      (11,1.795885), (23,1.713872), (40,1.683851)]:
            self.assertAlmostEqual(_critical(df), q, places=5)

    def test_single_group(self):
        r = analyze([group()])
        self.assertIsNone(r["t95"])
        self.assertIsNone(r["latency"]["setup_ms"]["upper95"])
        self.assertFalse(r["pass_warm"])
        self.assertEqual(r["peak_saved_mib"]["mean"], 4)
        self.assertEqual(r["mean_peak_saved_pct"], 50)
        self.assertEqual(r["end_saved_mib"]["anon"], -1)
        self.assertEqual(r["end_saved_mib"]["swap_pss"], 0)
        self.assertIsNone(r["end_saved_mib"]["pss_file"])
        self.assertEqual(r["medians"]["base"]["decode_tps"], 100)
        self.assertEqual(r["medians"]["trim"]["warm_tps"], 125)
        json.dumps(r, allow_nan=False)

    def test_reversal(self):
        groups = [group(i%2, s) for i,s in enumerate([.8,.9,.9,1.,.8,.9])]
        for g in groups:
            for i,x in enumerate(g):
                x['decode_ms'] *= 1.1**i
        r = analyze(groups)
        logs = list(map(log,[.8,.9,.9,1.,.8,.9]))
        expected = exp(mean(logs)+2.015048373333*stdev(logs)/sqrt(6))
        self.assertAlmostEqual(r["latency"]["decode_ms"]["upper95"],expected)
        self.assertTrue(r["pass_warm"] and r["pass_with_startup"])
        self.assertFalse(analyze(groups[:5])["pass_warm"])

    def test_gates(self):
        g = group(candidate="bounded")
        g[1]["setup_ms"] *= 3
        r = analyze([g]*6)
        self.assertTrue(r["pass_warm"])
        self.assertFalse(r["pass_with_startup"])
        g[1]["prefill_ms"] *= 2
        self.assertFalse(analyze([g]*6)["pass_warm"])
        g[1]["prefill_ms"] /= 2
        g[1]["peak_kib"] = 16384
        self.assertFalse(analyze([g]*6)["pass_warm"])

    def test_rejections(self):
        for field, bad in [("plan","base"), ("prompt",39), ("steps",0),
                           ("decode_ms",float('nan')), ("file_kib",-1),
                           ("logit_sha256","b"*64), ("logit_sha256","zzz"),
                           ("tokens",[4,5,7]), ("tokens",[])]:
            g = group()
            g[1][field] = bad
            with self.assertRaises(ValueError):
                analyze([g])
        for bad in [[],[group()[:-1]],[group(),group(candidate="bounded")]]:
            with self.assertRaises(ValueError):
                analyze(bad)
        other = group()
        for r in other:
            r["tokens"] = [1,2,3]
        with self.assertRaises(ValueError):
            analyze([group(),other])


if __name__ == "__main__":
    unittest.main()
