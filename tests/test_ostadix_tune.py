"""Contract and real local smoke checks for the portable O tuning program."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import ModuleType
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/ostadix_tune.O'


def load():
    prefix, code = SCRIPT.read_text().split('python^(\n', 1)
    body, entry, rest = code.split('\n)_python', 1)[0].rpartition('__oval_result__ = main()')
    if not entry or rest.strip():
        raise ValueError('Unexpected O entry point')
    module = ModuleType('tune')
    exec(compile('\n'* (1 + prefix.count('\n')) + body, str(SCRIPT), 'exec'), vars(module))
    return module


tune = load()


class TuneTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        mock_env = patch.dict(os.environ, dict(PATH=os.environ['PATH'], OSTADIX_TUNE_DIR=str(self.base/'out')),
                              clear=True)
        mock_env.start()
        self.addCleanup(mock_env.stop)
        for name, path in [('SYS', self.base), ('CPU', self.base/'devices/system/cpu')]:
            value = patch.object(tune, name, path)
            value.start()
            self.addCleanup(value.stop)
        mask = patch.object(tune.os, 'sched_getaffinity', return_value={2, 9, 11}, create=True)
        mask.start()
        self.addCleanup(mask.stop)

    def write(self, name, value):
        p = self.base / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value)

    def test_audit_is_read_only_and_uses_possible_ids_for_kernel(self):
        self.write('devices/system/cpu/possible', '0-2,8-15')
        self.write('bus/event_source/devices/cpu_core/cpus', '0-3')
        self.write('bus/event_source/devices/cpu_atom/cpus', '8,9,11')
        os.environ['OSTADIX_TUNE'] = 'audit'
        with patch.object(tune.platform, 'system', return_value='Linux'), \
                patch.object(tune.platform, 'machine', return_value='x86_64'):
            text = tune.main()
        self.assertIn('"kernel_cpu_slots": 16', text)
        self.assertEqual(tune.topology()['selected'], [2, 9])
        self.assertFalse((self.base/'out').exists())

    def test_capacity_and_explicit_cpu_selection(self):
        for c, cap in [(2, 100), (9, 100), (11, 500)]:
            self.write(f'devices/system/cpu/cpu{c}/cpu_capacity', str(cap))
        self.assertEqual(tune.topology()['selected'], [2, 11])
        os.environ['OSTADIX_TUNE_CPUS'] = '9,11'
        self.assertEqual(tune.topology()['selected'], [9, 11])
        for value in ('3', '0-999999999999', '2-', '11-9', '-1'):
            os.environ['OSTADIX_TUNE_CPUS'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                tune.topology()

    def test_architectures(self):
        for triple, name in [('arm64-apple-darwin', 'aarch64'), ('aarch64-linux-gnu', 'aarch64'),
                             ('riscv64-linux-gnu', 'riscv64'), ('armv7l', 'arm'),
                             ('i686-linux', 'x86'), ('AMD64', 'x86_64')]:
            self.assertEqual(tune.architecture(triple), name)

    def test_reject_cross_compiler_before_build(self):
        def cc(args, **kw):
            self.assertIn(args[1], ('--version', '-dumpmachine'))
            return subprocess.CompletedProcess(args, 0, b'foreign-os\n')
        with patch.object(tune.shutil, 'which', return_value='/usr/bin/cc'), \
                patch.object(tune.subprocess, 'run', side_effect=cc), self.assertRaisesRegex(RuntimeError, 'CC target'):
            tune.benchmark(self.base, {}, [2])

    def test_reject_bad_result(self):
        def cc(args, **kw):
            if args[1] == '-dumpmachine':
                data = (tune.platform.machine() + '-test\n').encode()
            elif '-o' in args:
                Path(args[-1]).write_bytes(b'fixture')
                data = b''
            elif args[1] == '2':
                data = b'2 2 100 broken broken'
            else:
                data = b'compiler'
            return subprocess.CompletedProcess(args, 0, data, b'')
        r = {}
        with patch.object(tune.shutil, 'which', return_value='/usr/bin/cc'), \
                patch.object(tune.subprocess, 'run', side_effect=cc), self.assertRaisesRegex(RuntimeError, 'checksum'):
            tune.benchmark(self.base, r, [2])
        self.assertEqual(r['benchmark']['status'], 'incomplete')
        self.assertFalse((self.base / 'cc-native').exists())

    def test_failed_runs_have_separate_receipts(self):
        os.environ['CC'] = '/this/path/does/not/exist'
        for _ in range(2):
            with self.assertRaisesRegex(RuntimeError, 'partial report'):
                tune.main()
        files = list(self.base.glob('out/*/report.json'))
        self.assertEqual(len(files), 2)
        for p in files:
            self.assertEqual(json.loads(p.read_text())['status'], 'incomplete')
            self.assertEqual(p.parent.stat().st_mode & 0o777, 0o700)

    def test_temperature_cutoff(self):
        self.assertIsNone(tune.thermal_check())
        self.write('class/hwmon/hwmon1/name', 'coretemp')
        self.write('class/hwmon/hwmon1/temp1_input', '95000')
        with self.assertRaisesRegex(RuntimeError, '95 C'):
            tune.thermal_check()

    def test_kernel_guard_and_explicit_mode(self):
        host = dict(os='Linux', machine='x86_64', online='0-11', allowed=[2, 9])
        report = dict(host=host)
        with patch.object(tune.subprocess, 'run') as run, patch.object(tune.shutil, 'which', return_value='O'):
            with self.assertRaisesRegex(RuntimeError, 'all online'):
                tune.kernel_mode(ROOT, 'kernel-build', self.base, report)
            run.assert_not_called()
            host['allowed'] = list(range(12))
            os.environ.update(OSTADIX_KERNEL_SRC='/src', OSTADIX_BUILD_ROOT='/out', OSTADIX_BATTERY_MODE='build')
            text = 'Configuration only. Nothing installed.'
            stdout = json.dumps(dict(ok=True, value=dict(t='text', v={'utf8': text})))
            run.return_value = subprocess.CompletedProcess([], 0, stdout, '')
            self.assertEqual(tune.kernel_mode(ROOT, 'kernel-prepare', self.base, report), [text])
            self.assertEqual(run.call_args.kwargs['env']['OSTADIX_BATTERY_MODE'], 'prepare')
            with self.assertRaisesRegex(RuntimeError, 'requested step'):
                tune.kernel_mode(ROOT, 'kernel-build', self.base, report)


class RuntimeSmoke(unittest.TestCase):
    @unittest.skipUnless(shutil.which('O') and shutil.which('cc'), 'requires installed O and cc')
    def test_real_o_and_compiler(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, OSTADIX_TUNE='bench', OSTADIX_TUNE_DIR=tmp, CC='cc')
            env.pop('OSTADIX_TUNE_CPUS', None)
            if hasattr(os, 'sched_getaffinity'):
                env['OSTADIX_TUNE_CPUS'] = str(min(os.sched_getaffinity(0)))
            result = subprocess.run(['O', str(SCRIPT), str(ROOT / 'backends')], cwd=tmp, env=env,
                                    capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 0, result.stderr)
            receipt, = Path(tmp).glob('*/report.json')
            r = json.loads(receipt.read_text())
            self.assertEqual(r['status'], 'complete')
            bench = r['benchmark']
            self.assertEqual(len(bench['trials']), 36)
            self.assertEqual(bench['expected']['masks'][0], '00000000004321eb')
            self.assertEqual(bench['expected']['fnv1a'][0], 'eb7e888b6190f2e7')
            for row in bench['trials']:
                self.assertEqual([row['value'], row['checksum']], bench['expected'][row['workload']])
                self.assertEqual(row['first'], row['last'])
                self.assertGreater(row['ns'], 0)
            wrapper = receipt.parent / 'cc-native'
            subprocess.run([wrapper, '-O2', 'cpu.c', '-o', 'rebuilt'], cwd=receipt.parent, check=True)


if __name__ == '__main__':
    unittest.main()
