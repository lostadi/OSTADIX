import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import run_capture
from stage_linux_headers import stage, verify


class PortableCaptureTests(unittest.TestCase):
    def test_plan_pins_original_providers_without_claiming_closure(self):
        plan = run_capture.plan()
        self.assertEqual({r['package'] for r in plan['inputs']['original_sources']}, {'glibc', 'gcc-14'})
        self.assertEqual(len(plan['inputs']['original_sources']), 6)
        self.assertFalse(plan['dependency_closure_complete'])
        self.assertIn('unresolved', plan['inputs']['gcc_capture_status'])
        self.assertNotIn('/root/', json.dumps(plan))

    def test_cached_artifact_byte_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache, output = root / 'cache', root / 'output'
            cache.mkdir(); output.mkdir()
            (cache / 'source.tar.xz').write_bytes(b'changed')
            selected = {'file': 'source.tar.xz', 'uri': 'https://example.invalid/source.tar.xz',
                        'bytes': 8, 'sha256': hashlib.sha256(b'original').hexdigest()}
            with self.assertRaisesRegex(ValueError, 'artifact differs'):
                run_capture.acquire(selected, output, cache)
            self.assertFalse(list(output.iterdir()))

    def test_artifact_filename_cannot_escape_output(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'one component'):
                run_capture.acquire({'file': '../escape', 'uri': 'https://example.invalid/x'},
                                    Path(directory), Path(directory))

    def test_oversized_download_is_bounded_and_retained_as_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            selected = {'file': 'source.tar.xz', 'uri': 'https://example.invalid/source.tar.xz',
                        'bytes': 8, 'sha256': hashlib.sha256(b'original').hexdigest()}
            with patch('run_capture.urllib.request.urlopen', return_value=io.BytesIO(b'originalEXTRA')):
                with self.assertRaisesRegex(ValueError, 'exceeds selected artifact size'):
                    run_capture.acquire(selected, output, None)
            self.assertEqual((output / 'source.tar.xz.partial').read_bytes(), b'originalE')
            self.assertFalse((output / 'source.tar.xz').exists())

    def test_truncated_download_is_not_admitted(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            selected = {'file': 'source.tar.xz', 'uri': 'https://example.invalid/source.tar.xz',
                        'bytes': 8, 'sha256': hashlib.sha256(b'original').hexdigest()}
            with patch('run_capture.urllib.request.urlopen', return_value=io.BytesIO(b'orig')):
                with self.assertRaisesRegex(ValueError, 'artifact differs'):
                    run_capture.acquire(selected, output, None)
            self.assertEqual((output / 'source.tar.xz.partial').read_bytes(), b'orig')
            self.assertFalse((output / 'source.tar.xz').exists())

    def test_copy_reserves_disk_before_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cache, output = root / 'cache', root / 'output'
            cache.mkdir(); output.mkdir()
            (cache / 'source.tar.xz').write_bytes(b'original')
            selected = {'file': 'source.tar.xz', 'uri': 'https://example.invalid/source.tar.xz',
                        'bytes': 8, 'sha256': hashlib.sha256(b'original').hexdigest()}
            with patch('run_capture.shutil.disk_usage', return_value=SimpleNamespace(free=107)):
                with self.assertRaisesRegex(RuntimeError, 'insufficient free disk'):
                    run_capture.acquire(selected, output, cache, min_free_bytes=100)
            self.assertFalse(list(output.iterdir()))

    def test_failure_receipt_rejects_helper_changed_during_command(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helpers, repository = root / 'helpers', root / 'repository'
            helpers.mkdir(); (repository / 'scripts').mkdir(parents=True)
            helper = helpers / 'helper.py'
            helper.write_text('original helper')
            (repository / 'scripts/ocore_runtime_capture.py').write_text('selector')
            for name in ('ocore_llvm_import.py', 'ocore_llvm_bitcode.py', 'ocore_producer_registry.json'):
                (repository / 'scripts' / name).write_text('pipeline helper')
            tool = root / 'tool'
            tool.write_bytes(b'pinned tool')
            (root / 'ocorec').write_bytes(tool.read_bytes())
            digest = hashlib.sha256(tool.read_bytes()).hexdigest()
            selected_tools = {name: digest for name in ('cc', 'cxx', 'llvm_nm', 'extractor', 'llvm_library')}
            args = SimpleNamespace(output=root / 'result', olangc=tool, expected_olangc_sha256=digest,
                                   expected_ocorec_sha256=digest,
                                   min_free_bytes=1, **{name: tool for name in selected_tools})
            process = Mock(pid=12345)
            process.wait.return_value = 2
            def changed_helper(*_args, **_kwargs):
                helper.write_text('changed helper')
                return process
            with patch.multiple(run_capture, HERE=helpers, REPOSITORY=repository), \
                    patch('run_capture.platform.system', return_value='Linux'), \
                    patch('run_capture.platform.machine', return_value='aarch64'), \
                    patch('run_capture.platform.uname', return_value=('Linux', 'fixture', '1', '1', 'aarch64', '')), \
                    patch('run_capture.plan', return_value={'inputs': {'tools': selected_tools}}), \
                    patch('run_capture.shutil.which', return_value=str(tool)), \
                    patch('run_capture.subprocess.Popen', side_effect=changed_helper):
                self.assertEqual(run_capture.execute(args), 1)
            result = json.loads((args.output / 'result.json').read_text())
            self.assertEqual(result['status'], 'failed-input-mutation')
            self.assertEqual(result['steps'][0]['exit_code'], 2)
            self.assertFalse(result['final_identity_check']['unchanged'])
            self.assertEqual(result['final_identity_check']['differences'][0]['expected']['path'], str(helper))
            self.assertFalse(result['provider_closure_qualified'])

    def test_disk_interruption_stays_failure_when_child_exits_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            helpers, repository = root / 'helpers', root / 'repository'
            helpers.mkdir(); (repository / 'scripts').mkdir(parents=True)
            for name in ('ocore_runtime_capture.py', 'ocore_llvm_import.py',
                         'ocore_llvm_bitcode.py', 'ocore_producer_registry.json'):
                (repository / 'scripts' / name).write_text('pipeline helper')
            tool = root / 'tool'
            tool.write_bytes(b'pinned tool')
            (root / 'ocorec').write_bytes(tool.read_bytes())
            digest = hashlib.sha256(tool.read_bytes()).hexdigest()
            selected_tools = {name: digest for name in ('cc', 'cxx', 'llvm_nm', 'extractor', 'llvm_library')}
            args = SimpleNamespace(output=root / 'result', olangc=tool, expected_olangc_sha256=digest,
                                   expected_ocorec_sha256=digest, min_free_bytes=100,
                                   **{name: tool for name in selected_tools})
            process = Mock(pid=12345)
            process.wait.side_effect = [subprocess.TimeoutExpired('fixture', 2), 0]
            process.poll.return_value = None
            with patch.multiple(run_capture, HERE=helpers, REPOSITORY=repository), \
                    patch('run_capture.platform.system', return_value='Linux'), \
                    patch('run_capture.platform.machine', return_value='aarch64'), \
                    patch('run_capture.platform.uname', return_value=('Linux', 'fixture', '1', '1', 'aarch64', '')), \
                    patch('run_capture.plan', return_value={'inputs': {'tools': selected_tools}}), \
                    patch('run_capture.shutil.which', return_value=str(tool)), \
                    patch('run_capture.subprocess.Popen', return_value=process), \
                    patch('run_capture.os.killpg') as killpg, \
                    patch('run_capture.shutil.disk_usage', side_effect=[SimpleNamespace(free=200), SimpleNamespace(free=99)]):
                self.assertEqual(run_capture.execute(args), 1)
                killpg.assert_called_once_with(12345, run_capture.signal.SIGTERM)
            result = json.loads((args.output / 'result.json').read_text())
            self.assertEqual(result['status'], 'failed')
            self.assertEqual(result['steps'][0]['exit_code'], 0)
            self.assertIn('disk reserve reached', result['error'])
            self.assertTrue(result['final_identity_check']['unchanged'])
            self.assertFalse(result['provider_closure_qualified'])

    def test_portable_header_manifest_is_independent_of_staging_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hashes = []
            for name in ('first', 'second'):
                sysroot, output = root / name, root / (name + '-staged')
                for relative, content in [('linux/version.h', b'linux'),
                                          ('aarch64-linux-gnu/asm/errno.h', b'arch'),
                                          ('asm-generic/errno.h', b'generic')]:
                    path = sysroot / 'usr/include' / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                stage(sysroot, 'aarch64-linux-gnu', output, portable_manifest=True)
                hashes.append(verify(output)['manifest_sha256'])
                self.assertNotIn(str(root), (output / 'headers-manifest.json').read_text())
            self.assertEqual(hashes[0], hashes[1])


if __name__ == '__main__':
    unittest.main()
