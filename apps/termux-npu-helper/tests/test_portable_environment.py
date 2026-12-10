"""Host fixtures must not probe another Android app's private installation."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_runtime
from gemini_client import GeminiClient

class PortableEnvironmentTests(unittest.TestCase):
    def test_linux_runtime_does_not_probe_android_private_preload(self):
        with patch.object(sys, 'prefix', '/usr'), patch.object(sys, 'executable', '/usr/bin/python3'), \
                patch.object(Path, 'exists', side_effect=AssertionError('No app-private probe allowed')):
            env = local_runtime._environment()
        self.assertNotIn('PREFIX', env)
        self.assertNotIn('LD_PRELOAD', env)
        self.assertEqual(env['PATH'], '/usr/bin:' + os.defpath)

    def test_termux_runtime_preserves_its_actual_child_environment(self):
        prefix = '/data/data/com.termux/files/usr'
        with patch.object(sys, 'prefix', prefix), patch.object(sys, 'executable', prefix+'/bin/python'), \
                patch.object(Path, 'exists', return_value=True):
            env = local_runtime._environment()
        self.assertEqual(env['PREFIX'], prefix)
        self.assertEqual(env['PATH'], prefix+'/bin:/usr/bin:/bin')
        self.assertEqual(env['LD_PRELOAD'], prefix+'/lib/libtermux-exec.so')

    def test_linux_gemini_client_uses_path_without_termux_probe(self):
        with patch.object(sys, 'prefix', '/usr'), \
                patch.object(Path, 'is_file', side_effect=AssertionError('No app-private probe allowed')), \
                patch('gemini_client.shutil.which', return_value='/fixture/node'):
            client = GeminiClient()
        try:
            self.assertEqual(client.node, '/fixture/node')
        finally:
            client.close()

if __name__ == '__main__':
    unittest.main()
