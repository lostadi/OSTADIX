"""Install closure and preservation checks without Gentoo or network access."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("omerge_install", ROOT / "tools/omerge/install.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallTests(unittest.TestCase):
    def test_complete_isolated_install_help_and_import_help(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(installer.os, "getresuid", return_value=(12345, 12345, 12345)):
            prefix = Path(work) / "prefix"
            receipt = installer.install(prefix)
            command = prefix / "bin/omerge"
            self.assertTrue(command.is_symlink())
            for args, expected in ((["--help"], "userspace"), (["import-deb", "--help"], "--keyring"), (["doctor"], "minimum_free_bytes")):
                result = subprocess.run([str(command), *args], capture_output=True, text=True,
                                        cwd=work, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected, result.stdout)
            self.assertEqual(installer.install(prefix)["source_sha256"], receipt["source_sha256"])
            self.assertTrue((Path(receipt["source_root"]) / "LICENSE").is_file())

    def test_unmanaged_command_preserved(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(installer.os, "getresuid", return_value=(12345, 12345, 12345)):
            prefix = Path(work)
            (prefix / "bin").mkdir()
            command = prefix / "bin/omerge"
            command.write_bytes(b"keep me")
            with self.assertRaisesRegex(ValueError, "preserving existing unmanaged"):
                installer.install(prefix)
            self.assertEqual(command.read_bytes(), b"keep me")

    def test_root_install_rejected(self):
        with mock.patch.object(installer.os, "getresuid", return_value=(0, 12345, 0)):
            with self.assertRaisesRegex(ValueError, "ordinary user"):
                installer.install(Path("/not-created"))

    def test_missing_shared_dependency_fails_closed(self):
        with tempfile.TemporaryDirectory() as work, mock.patch.object(installer.os, "getresuid", return_value=(12345, 12345, 12345)):
            source = Path(work) / "source"
            for name, data in installer.closure(ROOT).items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            (source / "scripts/build_okernel_x12_iso.py").unlink()
            with self.assertRaisesRegex(ValueError, "required regular source"):
                installer.install(Path(work) / "install", source)
            self.assertFalse((Path(work) / "install").exists())


if __name__ == "__main__":
    unittest.main()
