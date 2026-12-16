"""Recompute the December tables from checked-in measurements, without a VM."""
import json
from pathlib import Path
from statistics import median
import unittest

import cpu
import kernel
import replay

RESULTS = Path(__file__).resolve().parent / 'results'


def read(name):
    return json.loads((RESULTS / (name + '.json')).read_text())


class Receipts(unittest.TestCase):
    def test_kernel(self):
        runs = [read('kernel-a'), read('kernel-b')]
        self.assertEqual(runs[1]['status'], 'complete')
        for r in runs:
            self.assertFalse(r['smoke'])
            self.assertEqual(len(r['pairs']), 8)
            self.assertEqual(r['counts'], kernel.COUNTS)
            self.assertEqual(r['images'], {k: list(v) for k, v in kernel.IMAGES.items()})
            for name in ('rd.gz', 'init'):
                self.assertEqual(r['sha256'][name], runs[0]['sha256'][name])
            for n, pair in enumerate(r['pairs']):
                self.assertEqual(list(pair), list(kernel.IMAGES)[::1 if n % 2 == 0 else -1])
                for key, boot in pair.items():
                    self.assertEqual(boot['release'], kernel.IMAGES[key][0])
                    self.assertEqual(len(boot['batches_ns']), 6)
                    for k, count in kernel.COUNTS.items():
                        samples = [row[k] for row in boot['batches_ns']]
                        self.assertGreater(min(samples), 0)
                        self.assertEqual(median(samples[1:]) / count, boot['ns_per_op'][k])
            self.assertEqual(kernel.summarize(r['pairs']), r['summary'])
        combined = kernel.summarize(runs[0]['pairs'] + runs[1]['pairs'])
        for k, expected in {'affinity': (267.46, 212.65, -19.48, 16),
                            'map16': (19675.64, 18702.83, -4.78, 16),
                            'pipe': (475.63, 455.05, -2.27, 13),
                            'gettid': (141.48, 136.98, -0.75, 13)}.items():
            row = combined[k]
            self.assertEqual((*[round(row[f], 2) for f in ('generic_ns', 'custom_ns', 'median_pct')],
                              row['faster_pairs']), expected)

    def test_cpu(self):
        r = read('cpu')
        self.assertEqual(r['status'], 'ok')
        self.assertFalse(r['smoke'])
        self.assertEqual(r['loops'], cpu.LOOPS)
        self.assertEqual(r['input_sha256'], cpu.sha(cpu.INPUT))
        self.assertEqual(len(r['trials']), 112)
        self.assertEqual(len(r['summary']), 4)
        expected = cpu.oracles(cpu.INPUT)
        for summary in r['summary']:
            ident, name = summary['cpu'], summary['workload']
            trials = [t for t in r['trials'] if (t['cpu'], t['workload']) == (ident, name)]
            self.assertEqual(len(trials), 28)
            pairs = []
            for i in range(14):
                a, b = trials[2*i:2*i+2]
                self.assertEqual([a['variant'], b['variant']], list(cpu.FLAGS)[::1 if i % 2 == 0 else -1])
                for row in (a, b):
                    self.assertEqual(row['phase'], 'warmup' if i < 2 else 'measured')
                    self.assertEqual(int(row['value'], 16), expected[name])
                    self.assertEqual(int(row['checksum'], 16), (expected[name]*cpu.LOOPS[name]) & cpu.U64)
                    cpu.validate(row, ident, r['expected'][name])
                if i >= 2:
                    pairs.append({row['variant']: row['ns'] for row in (a, b)})
            self.assertEqual(summary, dict(cpu=ident, workload=name, **cpu.summarize(pairs)))

    def test_replay(self):
        r = read('replay')
        self.assertEqual(r['status'], 'complete')
        self.assertEqual(len(r['trials']), 73)
        for k, v in replay.HASHES.items():
            self.assertEqual(r['sha256'][k], v)
        for t in r['trials']:
            self.assertTrue(t['valid'])
            self.assertEqual(t['exit'], 0)
            self.assertFalse(t['throttle_changed'])
            self.assertLess(t['peak_c'], r['stop_c'])
        self.assertEqual([t['label'] for t in r['trials'][:4]], replay.CHECKS)
        for key, name in replay.BENCH.items():
            trials = [t['seconds'] for t in r['trials'] if t['label'] == name]
            self.assertEqual(len(trials), 3)
            for f in replay.FIELDS[key]:
                self.assertEqual(replay.describe([t[f] for t in trials]), r['summary'][key][f])
        for key in replay.EXPECTED:
            rows = [t for t in r['trials'] if t['label'].startswith(key + '/')]
            self.assertEqual(len(rows), 20)
            changes = []
            for i in range(-2, 8):
                pair = [t for t in rows if t['pair'] == i]
                order = ['stock', 'native'][::1 if i % 2 == 0 else -1]
                self.assertEqual([t['label'] for t in pair], [f'{key}/{i}/{v}' for v in order])
                self.assertEqual([t['warmup'] for t in pair], [i < 0, i < 0])
                if i >= 0:
                    times = dict(zip(order, [t['elapsed_s'] for t in pair]))
                    changes.append(100 * (times['native']/times['stock'] - 1))
            stats = r['summary'][key]
            self.assertEqual(stats['median_paired_change_pct'], median(changes))
            self.assertEqual(stats['native_faster_pairs'], sum(v < 0 for v in changes))
            for variant in ('stock', 'native'):
                elapsed = [t['elapsed_s'] for t in rows if not t['warmup'] and t['label'].endswith(variant)]
                self.assertEqual(replay.describe(elapsed), stats[variant])

    def test_runtime_logs(self):
        for name, passed, ignored in [('runtime', 80, 1), ('supervisor', 14, 6), ('freezer', 6, 0)]:
            lines = (RESULTS / f'{name}-tests.log').read_text().splitlines()
            self.assertEqual(sum(line.endswith(' ... ok') for line in lines), passed)
            self.assertIn(f'test result: ok. {passed} passed; 0 failed; {ignored} ignored;', '\n'.join(lines))

    def test_environment(self):
        for key in ('cpu', 'kernel-a', 'kernel-b', 'replay'):
            r = read(key)
            self.assertEqual(r['before']['core_throttles'], r['after']['core_throttles'])
            for stage in ('before', 'after'):
                self.assertEqual(r[stage]['kernel'], kernel.IMAGES['custom'][0])
                self.assertEqual(r[stage]['ac_online'], ['1'])
                for policy in r[stage]['policies'].values():
                    self.assertEqual(policy['energy_performance_preference'], 'performance')

    def test_bad_rust_receipts(self):
        name = replay.BENCH['scheduler']
        good = (f'test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n'
                'request batch: 10000 requests with 8192-byte sources in 69ms')
        self.assertAlmostEqual(replay.parse_rust(good, name, 'scheduler')['batch'], .069)
        for old, new in [('1 passed', '0 passed'), ('69ms', '0ms'), ('8192', '10'), (name, 'other')]:
            with self.subTest(old=old), self.assertRaises(RuntimeError):
                replay.parse_rust(good.replace(old, new), name, 'scheduler')

    def test_host(self):
        import compare
        r = read('host')
        rows, warnings = compare.compare(r, read('host'))
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(row[-1] == 0 for row in rows))
        self.assertEqual(warnings, [])
        self.assertEqual(r['peak_c'], 85)
        self.assertEqual(round(r['summary']['0']['affinity'], 2), 89.86)
        self.assertEqual(round(r['summary']['4']['affinity'], 2), 137.04)
        changed = read('host')
        for t in changed['trials']:
            if t['cpu'] == 4:
                for batch in t['batches_ns']:
                    batch['pipe'] *= 2
                t['ns_per_op']['pipe'] *= 2
        changed['summary']['4']['pipe'] *= 2
        rows, _ = compare.compare(r, changed)
        self.assertEqual([x[-1] for x in rows if x[:2] == ('4', 'pipe')], [100])

    def test_invalid_comparisons(self):
        import compare
        for key, value in [('status', 'incomplete'), ('pmu_cpus', {}),
                           ('sha256', {'binary': '0'*64}), ('summary', {})]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                compare.compare(read('host'), {**read('host'), key: value})
