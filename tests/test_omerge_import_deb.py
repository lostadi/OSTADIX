"""Offline controls for omerge's user-facing Debian package import."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import omerge_import_deb as deb
from test_okernel_debian_carrier import build_deb


CLI = ROOT / "tools/omerge/omerge.py"


class ImportDebTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.keyring = self.work / "archive.gpg"
        self.keyring.write_bytes(b"offline fixture")
        self.output = self.work / "import"

    def argv(self, arch):
        return ["--package", "sample",
                "--architecture", arch, "--keyring", str(self.keyring), "--output", str(self.output)]

    def public_cli(self, *args):
        environment = dict(os.environ, OMERGE_HOME=str(self.work / "unused-portage"))
        return subprocess.run([sys.executable, str(CLI), "import-deb", *args],
                              env=environment, capture_output=True, timeout=30)

    def test_public_cli_routes_import_help_without_a_portage_root(self):
        result = self.public_cli("--help")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        for option in (b"--package", b"--architecture", b"--keyring", b"--output", b"--security-mirror"):
            self.assertIn(option, result.stdout)
        self.assertFalse((self.work / "unused-portage").exists())

    def test_existing_destination_is_preserved(self):
        self.output.mkdir()
        marker = self.output / "keep"
        marker.write_bytes(b"existing output")
        result = self.public_cli(*self.argv("riscv64"))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.output.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b"existing output")

    def test_untrusted_keyring_produces_no_success_receipt(self):
        result = self.public_cli(*self.argv("riscv64"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("key", result.stderr.decode().lower())
        receipt = self.output / "receipt.json"
        self.assertFalse(receipt.exists() and json.loads(receipt.read_bytes()).get("ok"))
        self.assertFalse((self.output / "root").exists())

    def run_with_local_package(self, requested_arch, *, alter_index=False, release_arch="amd64", index_version="1", suite="trixie"):
        package = build_deb(self.work, "sample", {"bin/value": b"local fixture\n"})
        path = Path(package["path"])
        package.update(version="1", architecture="amd64", bytes=path.stat().st_size,
                       sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                       uri="https://example.invalid/pool/sample.deb")
        index_key = f"main/binary-{requested_arch}/Packages"

        def download(apt, packages, output, record):
            self.assertEqual(packages, ["sample"])
            self.assertIn(f'APT::Architecture "{requested_arch}"', (apt / "apt.conf").read_text())
            self.assertEqual((apt / "var/lib/dpkg/status").read_bytes(), b"")
            lists = apt / "var/lib/apt/lists"
            index = lists / "Packages"
            index.write_text(f"Package: sample\nVersion: {index_version}\nArchitecture: amd64\nFilename: pool/sample.deb\n"
                             f"Size: {package['bytes']}\nSHA256: {package['sha256']}\n\n")
            index_sha = hashlib.sha256(index.read_bytes()).hexdigest()
            release = lists / f"{suite}_InRelease"
            release.write_text(f"Codename: {suite}\nArchitectures: {release_arch}\nSHA256:\n {index_sha} {index.stat().st_size} {index_key}\n")
            record["release_files"] = [{"file": release.name, "sha256": hashlib.sha256(release.read_bytes()).hexdigest()}]
            if alter_index:
                with index.open("ab") as appended:
                    appended.write(b"\n")
            return [package]

        def indextargets(argv, *, env, cwd, text):
            self.assertEqual(argv[:2], ["apt-get", "indextargets"])
            index = Path(env["APT_CONFIG"]).parent / "var/lib/apt/lists/Packages"
            return f"{suite}\t{index_key}\t{index}\thttps://example.invalid/\tyes\n"

        stderr = io.StringIO()
        with mock.patch.object(deb.carrier, "keyring_fingerprints", return_value=deb.carrier.KEY_FINGERPRINTS), \
             mock.patch.object(deb.carrier, "resolve_and_download", side_effect=download), \
             mock.patch.object(deb.origins.subprocess, "check_output", side_effect=indextargets), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            try:
                status = deb.main(self.argv(requested_arch))
            except SystemExit as error:
                status = error.code
        return status, package, stderr.getvalue()

    @unittest.skipUnless(shutil.which("dpkg-deb") and Path("/usr/lib/apt/apt-helper").exists(), "requires APT tools")
    def test_cli_receipt_matches_payload_and_package(self):
        status, package, stderr = self.run_with_local_package("amd64")
        self.assertEqual(status, 0, stderr)
        receipt = json.loads((self.output / "receipt.json").read_bytes())
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["schema"], "omerge-deb-import-v1")
        self.assertEqual(receipt["architecture"], "amd64")
        self.assertEqual(receipt["requested_packages"], ["sample"])
        self.assertEqual(receipt["packages"][0]["sha256"], package["sha256"])
        self.assertEqual(receipt["packages"][0]["signed_origins"][0]["release_sha256"],
                         receipt["release_files"][0]["sha256"])
        self.assertFalse(receipt["maintainer_scripts_run"])
        payload = (self.output / "root/usr/bin/value").read_bytes()
        self.assertEqual(payload, b"local fixture\n")
        self.assertEqual(receipt["root_inventory"]["usr/bin/value"]["sha256"], hashlib.sha256(payload).hexdigest())

    @unittest.skipUnless(shutil.which("dpkg-deb") and Path("/usr/lib/apt/apt-helper").exists(), "requires APT tools")
    def test_changed_package_index_is_rejected_before_unpack(self):
        status, _, stderr = self.run_with_local_package("amd64", alter_index=True)
        self.assertIn("Packages index differs", stderr)
        self.assertNotEqual(status, 0)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(shutil.which("dpkg-deb") and Path("/usr/lib/apt/apt-helper").exists(), "requires APT tools")
    def test_index_must_attest_the_selected_package_version(self):
        status, _, stderr = self.run_with_local_package("amd64", index_version="2")
        self.assertNotEqual(status, 0)
        self.assertIn("no signed package index attests", stderr)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(shutil.which("dpkg-deb"), "requires dpkg-deb")
    def test_release_must_publish_requested_architecture(self):
        status, _, stderr = self.run_with_local_package("amd64", release_arch="arm64")
        self.assertNotEqual(status, 0)
        self.assertIn("does not publish architecture amd64", stderr)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(shutil.which("dpkg-deb"), "requires dpkg-deb")
    def test_release_from_another_suite_is_rejected(self):
        status, _, stderr = self.run_with_local_package("amd64", suite="bookworm")
        self.assertNotEqual(status, 0)
        self.assertIn("unexpected Debian suite", stderr)
        self.assertFalse(self.output.exists())

    @unittest.skipUnless(shutil.which("dpkg-deb"), "requires dpkg-deb")
    def test_foreign_deb_cannot_publish_requested_architecture(self):
        status, _, stderr = self.run_with_local_package("riscv64")
        self.assertIn("unexpected architecture amd64", stderr)
        self.assertNotEqual(status, 0)
        receipt = self.output / "receipt.json"
        self.assertFalse(receipt.exists() and json.loads(receipt.read_bytes()).get("ok"))
        self.assertFalse((self.output / "root/usr/bin/value").exists())


if __name__ == "__main__":
    unittest.main()
