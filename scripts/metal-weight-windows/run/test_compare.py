import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from compare import compare, GIB, MODEL_BYTES, pins


def fixture(n=1, ratio=0.98):
    out = []
    for pair in range(n):
        for order in range(2):
            sched = (pair + order) % 2
            uid = 2*pair + order + 1
            def row(step):
                scan = step % 11 == 0 or step in (-1, 61)
                return dict(t_ns=uid*10**11+step*500_000_000, pid=uid, start_id=uid,
                            ram=64*GIB, model_bytes=MODEL_BYTES, page_size=16384,
                            free=(2+sched)*GIB, speculative=GIB, pressure=1,
                            model_cached=(0 if step <= 0 else (42-sched*5)*GIB) if scan else None,
                            probe_ns=100_000_000 if scan else None,
                            swap_used=GIB, swapouts=0, wired=3*GIB, compressor=GIB, external=48*GIB,
                            rss=3*GIB, phys_footprint=GIB, peak_phys_footprint=GIB,
                            read_bytes=GIB*(step+1), write_bytes=16384*(step+1))
            seconds = [t * (ratio if sched else 1) for t in [12., 5., 6.]]
            tokens = [10, 25, 33]
            steps = [dict(sec=t, token=tokens[i-1], cuts=sched*i*4, rows=sched*i*6,
                          metal_checks=100*i, timed_checks=90*i, metal_bytes=MODEL_BYTES*i,
                          advised=sched*i*36*GIB) for i,t in enumerate(seconds, start=1)]
            out.append(dict(mode='scheduled' if sched else 'direct', pair=pair, order=order,
                            model_sha=[sha for size,sha in pins], build_sha='c'*64, prompt='Hello',
                            shape=[512, 64, 8], tokens=tokens, hashes=['d'*64]*3, seconds=seconds,
                            before=row(-1), samples=[row(j) for j in range(61)], after=row(61),
                            ok=True, cuts=12*sched, keep_gib=32, elapsed=31, placement='Metal',
                            group_bytes=512<<20, staging='matched HGraph fences', steps=steps,
                            header=dict(params=122610069504, layers=88, vocab=32768, prompt_tokens=9)))
    return out


class TestCompare(unittest.TestCase):
    def test_pilot(self):
        r = compare(fixture())
        self.assertFalse(r['no_slowdown_supported'])
        self.assertTrue(r['pilot'])
        self.assertIsNone(r['sampled_cache_lower95_bytes'])
        self.assertEqual(r['sampled_cache_saving_bytes'], 5*GIB)
        self.assertEqual(r['means']['direct']['worker_read_bytes'], 61*GIB)
        self.assertEqual(r['means']['direct']['worker_io_bytes'], 61*(GIB+16384))
        self.assertEqual(r['means']['direct']['host_peak_occupied'], 62*GIB)
        self.assertEqual(r['sampled_host_saving_bytes'], GIB)
        self.assertEqual(r['means']['direct']['staged_bytes'], 3*MODEL_BYTES)
        self.assertEqual(r['means']['direct']['peak_phys_footprint'], GIB)
        self.assertEqual(r['means']['scheduled']['cache_probes'], 6)
        self.assertEqual(r['means']['direct']['decode_tok_s'], 1/5.5)

    def test_measured_speed(self):
        self.assertTrue(compare(fixture(6))['no_slowdown_supported'])
        self.assertFalse(compare(fixture(4))['no_slowdown_supported'])
        self.assertFalse(compare(fixture(7))['no_slowdown_supported'])
        self.assertFalse(compare(fixture(6, 1.03))['no_slowdown_supported'])

    def test_one_bad_phase(self):
        rows = fixture(6, .8)
        for r in rows:
            if r['mode'] == 'scheduled':
                r['seconds'][0] = r['steps'][0]['sec'] = 12.6
        result = compare(rows)
        self.assertLess(result['phase_seconds']['inference_s']['upper95'], 1.)
        self.assertFalse(result['no_slowdown_supported'])

    def test_uncertainty(self):
        rows = fixture(6, .95)
        rows[1]['seconds'][0] = rows[1]['steps'][0]['sec'] = 14.52
        result = compare(rows)
        bound = result['phase_seconds']['prefill_s']
        self.assertLess(bound['ratio'], 1.)
        self.assertGreater(bound['upper95'], 1.)
        self.assertFalse(result['no_slowdown_supported'])

    def test_broken_pairs(self):
        for k, v in dict(build_sha='f'*64, prompt='Goodbye', cuts=0, ok=False,
                         hashes=['f'*64]*3, order=0, seconds=[1., 0., 1.],
                         tokens=[10, 25, 34], model_sha=['d'*64, 'e'*64]).items():
            rows = fixture()
            rows[1][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                compare(rows)
        for rows in [[], fixture()[:1], fixture()*2]:
            with self.assertRaises(ValueError):
                compare(rows)

    def test_probes(self):
        rows = fixture()
        for s in rows[1]['samples']:
            s['model_cached'] = None
        with self.assertRaises(ValueError):
            compare(rows)
        rows = fixture()
        rows[0]['seconds'][0] = rows[0]['steps'][0]['sec'] = 100
        with self.assertRaises(ValueError):
            compare(rows)

    def test_pressure_codes(self):
        for pos in ('before', 'samples', 'after'):
            rows = fixture()
            x = rows[0][pos] if pos != 'samples' else rows[0]['samples'][15]
            x['pressure'] = 2
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, 'pressure'):
                compare(rows)

    def test_settings(self):
        for k, v in dict(placement='CPU', staging='plain', group_bytes=1, keep_gib=8,
                         shape=[512, 12, 8], header=dict(params=122610069504, layers=88,
                         vocab=32768, prompt_tokens=10)).items():
            rows = fixture()
            rows[1][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                compare(rows)

    def test_incomplete_metal_steps(self):
        for k,v in dict(metal_checks=160, timed_checks=90, metal_bytes=MODEL_BYTES*1.90,
                        cuts=4, rows=6, advised=36*GIB, sec=15, token=234).items():
            rows = fixture()
            rows[1]['steps'][1][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                compare(rows)
        rows = fixture()
        rows[0]['steps'][1]['rows'] = 1
        with self.assertRaisesRegex(ValueError, 'direct arm'):
            compare(rows)

    def test_sparse_or_failed_probes(self):
        for n in [1,2,3,4]:
            rows = fixture()
            s = rows[1]['samples']
            if n == 1:
                for row in s[12:]:
                    row.update(probe_ns=None, model_cached=None)
            elif n == 2:
                del s[20:35]
            elif n == 3:
                s[11]['model_cached'] = None
            else:
                for row in s[12:]:
                    if row['model_cached']:
                        row['model_cached'] = 0
            with self.subTest(n=n), self.assertRaises(ValueError):
                compare(rows)

    def test_telemetry(self):
        for k,v in dict(read_bytes=0, write_bytes=0, pid=5, start_id=0, model_bytes=1,
                        speculative=8*GIB, free=0, page_size=4096, swapouts=100_000,
                        swap_used=3*GIB, ram=2*GIB, external=None, wired=40*GIB).items():
            rows = fixture()
            rows[0]['samples'][20][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                compare(rows)
        rows = fixture()
        rows[0]['before']['model_cached'] = 8*GIB
        with self.assertRaisesRegex(ValueError, 'cold reset'):
            compare(rows)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            for i, r in enumerate(fixture()):
                f = Path(tmp)/str(i)/'record.json'
                f.parent.mkdir()
                f.write_text(json.dumps(r))
            cmd = [sys.executable, '-B', str(Path(__file__).with_name('compare.py')), tmp]
            self.assertIn('Pilot', subprocess.check_output(cmd, text=True))
            self.assertTrue(json.loads(subprocess.check_output(cmd+['--json']))['pilot'])


if __name__ == '__main__':
    unittest.main()
