"""Hardware-free tests for the native baseline. No external processes are launched."""
import contextlib
import hashlib
import io
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import host


class HostTests(unittest.TestCase):
    def test_temperature_limit(self):
        hot = SimpleNamespace(read_text=lambda: '95000')
        row = {'temperatures_c': []}
        with self.assertRaisesRegex(RuntimeError, '95 C'):
            host.launch(None, [hot], row)
        self.assertEqual(row['temperatures_c'], [95])

    @patch.object(host, 'sensors', return_value=[])
    @patch.object(host.os, 'sched_getaffinity', return_value={0, 4})
    @patch.object(host.os, 'uname', return_value=SimpleNamespace(machine='x86_64'))
    @patch.object(host.context226, 'snapshot', return_value={})
    @patch.object(host.context226, 'read', return_value=None)
    def test_rounds_and_digest(self, *mocks):
        binary = Path(__file__)
        args = SimpleNamespace(binary=binary, sha256='0' * 64)
        report = {'trials': [], 'sha256': {}}
        with patch.object(host, 'launch') as launch:
            with self.assertRaisesRegex(RuntimeError, 'SHA-256'):
                host.run(args, report)
            launch.assert_not_called()

        def simulate(binary, paths, row):
            ns = row['cpu'] + [100, 1, 3][row['round'] - 1]
            row['ns_per_op'] = dict.fromkeys(host.kernel.COUNTS, ns)

        args.sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
        with patch.object(host, 'launch', side_effect=simulate), contextlib.redirect_stdout(io.StringIO()):
            host.run(args, report)
        self.assertEqual([row['cpu'] for row in report['trials']], [0, 4, 4, 0, 0, 4])
        self.assertEqual(report['summary']['0']['map16'], 3)
        self.assertEqual(report['summary']['4']['pipe'], 7)

    def test_exclude_warmup(self):
        lines = ['226V_BEGIN test', '226V_COUNTS 200000 100000 30000 512']
        for i, ns in enumerate([900, 1, 2, 3, 4, 5]):
            batch = ' '.join(str(ns * n) for n in host.kernel.COUNTS.values())
            lines.append(f'226V_ROW {i} {batch}')
        lines.append('226V_DONE')
        row = {'cpu': 0, 'temperatures_c': []}
        cold = SimpleNamespace(read_text=lambda: '65000')
        fake_binary = SimpleNamespace(fileno=lambda: 100)
        with patch.object(host.subprocess, 'Popen') as popen, \
                patch.object(host.os, 'uname', return_value=SimpleNamespace(release='test')):
            child = popen.return_value.__enter__.return_value
            child.communicate.return_value = ('\n'.join(lines).encode(), None)
            child.poll.return_value = child.wait.return_value = 0
            host.launch(fake_binary, [cold], row)
        self.assertEqual(row['ns_per_op'], dict.fromkeys(host.kernel.COUNTS, 3))
        self.assertEqual(len(row['batches_ns']), 6)
