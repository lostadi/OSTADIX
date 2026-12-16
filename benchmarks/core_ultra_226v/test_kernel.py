"""Check the guest protocol and pairing without requiring /dev/kvm."""
import tempfile
import unittest
from pathlib import Path

import kernel


def console():
    return '\r\n'.join(['Kernel messages', '226V_BEGIN test', '226V_COUNTS 200000 100000 30000 512',
                        *(f'226V_ROW {i} 100 200 300 400' for i in range(6)), '226V_DONE', ''])


class KernelTests(unittest.TestCase):
    def test_protocol(self):
        batches = kernel.parse(console(), 'test')
        self.assertEqual(len(batches), 6)
        self.assertEqual(batches[-1]['map16'], 400)

    def test_reject_invalid_transcripts(self):
        for old, new in [('BEGIN test', 'BEGIN other'), ('200000', '1'), ('ROW 1', 'ROW 0'),
                         ('100 200', '0 200'), ('300 400', '300'),
                         ('226V_DONE', ''), ('226V_DONE', '226V_FAILED')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                kernel.parse(console().replace(old, new), 'test')

    def test_image_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'image'
            image.write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError, 'SHA-256'):
                kernel.check_image(image, 'generic')

    def test_reversed_order_and_median_of_ratios(self):
        def record(n):
            return {'ns_per_op': dict.fromkeys(kernel.COUNTS, n)}
        summary = kernel.summarize([{'generic': record(100), 'custom': record(50)},
                                    {'custom': record(500), 'generic': record(400)}])
        self.assertEqual(summary['affinity']['median_pct'], -12.5)
        self.assertEqual(summary['gettid']['faster_pairs'], 1)

    def test_retain_partial_pair_without_private_error_text(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        import json
        import contextlib
        import io
        first = {'ns_per_op': {}, 'peak_sample_c': 65}
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(generic='', custom='', smoke=True, output=Path(tmp) / 'results.json')
            with patch.object(kernel, 'boot', side_effect=[first, RuntimeError('private')]), \
                 patch.object(kernel, 'snapshot', return_value={}), \
                 contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
                kernel.run_pairs(args, None, {'pairs': []})
            text = args.output.read_text()
            report = json.loads(text)
            self.assertNotIn('private', text)
            self.assertEqual(report['status'], 'incomplete')
            self.assertEqual(report['stage'], {'pair': 1, 'variant': 'custom'})
            self.assertEqual(report['pairs'], [{'generic': first}])
            self.assertNotIn('summary', report)
