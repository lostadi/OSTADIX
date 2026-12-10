"""Unsigned envelope validation controls; no tools, kernel or device execution."""
from contextlib import contextmanager
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import package_boot as boot


class EnvelopeTests(unittest.TestCase):
    def image(self):
        payload = b'\x02\x21\x4c\x18payload'
        header = bytearray(4096)
        header[:8] = b'ANDROID!'
        struct.pack_into('<4I', header, 8, len(payload), 0, 0, 1584)
        struct.pack_into('<I', header, 40, 4)
        return header + payload + bytes((-len(payload)) % 4096), payload

    def test_exact_payload_and_padding(self):
        image, payload = self.image()
        self.assertEqual(boot.validate_envelope(image, payload)['kernel_bytes'], len(payload))

    def test_rejects_unselected_header_profiles(self):
        image, payload = self.image()
        for at, value in [(8, 1), (12, 1), (16, 1), (20, 1580), (24, 1),
                          (40, 3), (44, 1), (1580, 4096), (1584, 1)]:
            changed = bytearray(image)
            struct.pack_into('<I', changed, at, value)
            with self.subTest(offset=at), self.assertRaises(ValueError):
                boot.validate_envelope(changed, payload)

    def test_rejects_reused_certificate_tail_and_corrupt_payload(self):
        image, payload = self.image()
        for data in (image + b'AVB0' + bytes(4092), image[:-1],
                     image[:4096] + b'x' + image[4097:], image[:-1] + b'x'):
            with self.assertRaises(ValueError):
                boot.validate_envelope(data, payload)


class FailureReceiptTests(unittest.TestCase):
    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kernel = root / 'Image'
            image = bytearray(64)
            image[56:60] = b'ARM\x64'
            kernel.write_bytes(image)
            candidate = root / 'candidate-build.json'
            candidate.write_text(json.dumps({
                'artifacts': {'Image': boot.pin(kernel)},
                'kernel_source_commit': '91d825611104e75e1a9e0e0f6b25580eddb68828',
                'kernel_release': '6.6.127-android15-8-g91d825611104-ab16252310-4k',
            }))
            lz4 = root / 'lz4'
            lz4.write_bytes(b'fixture; never executed')
            tools = root / 'tools'
            tools.mkdir()
            tool = tools / 'mkbootimg.py'
            tool.write_bytes(b'fixture; never executed')
            args = SimpleNamespace(kernel=kernel, candidate_build=candidate, lz4=lz4,
                                   tools=tools, output=root / 'output')
            with patch.dict(boot.TOOLS, {'mkbootimg.py': boot.pin(tool)['sha256']}, clear=True), \
                    patch('package_boot.shutil.disk_usage', return_value=SimpleNamespace(free=2 * 1024**3)):
                yield args

    def test_receipt_change_after_parse_is_rejected_before_command(self):
        with self.fixture() as args:
            original_pin = boot.pin
            changed = False
            def pin_after_change(path):
                nonlocal changed
                if path == args.kernel and not changed:
                    changed = True
                    args.candidate_build.write_text('{"changed": true}')
                return original_pin(path)
            with patch('package_boot.pin', side_effect=pin_after_change), \
                    patch('package_boot.subprocess.run') as run:
                with self.assertRaisesRegex(ValueError, 'receipt changed before packaging'):
                    boot.package(args)
                run.assert_not_called()
            self.assertFalse(args.output.exists())

    def test_timeout_retains_attempted_command_and_failure(self):
        with self.fixture() as args:
            command = [str(args.lz4), '--version']
            with patch('package_boot.subprocess.run', side_effect=subprocess.TimeoutExpired(command, 120)):
                with self.assertRaises(subprocess.TimeoutExpired):
                    boot.package(args)
            result = json.loads((args.output / 'result.json').read_text())
            self.assertFalse(result['passed'])
            self.assertEqual(result['commands'][0]['argv'], command)
            self.assertTrue(result['commands'][0]['timed_out'])
            self.assertIsNone(result['commands'][0]['exit_code'])
            self.assertTrue(result['final_identity_check']['unchanged'])
            self.assertTrue((args.output / 'lz4-version.stderr').is_file())

    def test_timeout_also_retains_input_mutation(self):
        with self.fixture() as args:
            def timeout_after_change(command, **_kwargs):
                args.candidate_build.write_text('{"changed": true}')
                raise subprocess.TimeoutExpired(command, 120)
            with patch('package_boot.subprocess.run', side_effect=timeout_after_change):
                with self.assertRaisesRegex(ValueError, 'Packaging inputs changed'):
                    boot.package(args)
            result = json.loads((args.output / 'result.json').read_text())
            self.assertFalse(result['passed'])
            self.assertTrue(result['commands'][0]['timed_out'])
            self.assertIn('timed out', result['error'])
            self.assertFalse(result['final_identity_check']['unchanged'])
            self.assertEqual(result['final_identity_check']['changed_files'], [str(args.candidate_build)])
            self.assertFalse(result['device_partition_writes_performed'])
            self.assertFalse(result['device_boot_qualified'])


if __name__ == '__main__':
    unittest.main()
