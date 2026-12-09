"""ARM64 selection, unprivileged execution and storage admission controls."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("omerge_arm64", ROOT / "tools/omerge/omerge.py")
omerge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(omerge)


class Arm64Tests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("gpg"), "requires GnuPG")
    def test_plaintext_cannot_forge_gpg_status(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            gpg = ["gpg", "--homedir", work, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
            subprocess.run([*gpg, "--quick-generate-key", "Omerge offline fixture", "ed25519", "sign", "0"],
                           check=True, capture_output=True)
            listing = subprocess.check_output([*gpg, "--with-colons", "--list-keys"], text=True, stderr=subprocess.DEVNULL)
            signer = next(line.split(":")[9] for line in listing.splitlines() if line.startswith("fpr:"))
            fake = "A" * 40
            plaintext = base / "payload"
            plaintext.write_text("[GNUPG:] VALIDSIG " + fake + "\nreal payload\n")
            subprocess.run([*gpg, "--clearsign", str(plaintext)], check=True, capture_output=True)
            signature = base / "payload.asc"
            with self.assertRaisesRegex(SystemExit, "signature check failed"):
                omerge.gpg_verify(base, signature, None, fake)
            self.assertEqual(omerge.gpg_verify(base, signature, None, signer), plaintext.read_text())

    def test_native_stage_and_elf(self):
        with mock.patch.object(omerge.platform, "machine", return_value="aarch64"):
            self.assertEqual(omerge.host_arch(), "aarch64")
        date = "20261129T234603Z"
        self.assertTrue(omerge.matches_stage(f"{date}/stage3-arm64-openrc-{date}.tar.xz", "aarch64"))
        for variant in ("amd64-openrc", "arm64-systemd", "arm64-musl-openrc"):
            self.assertFalse(omerge.matches_stage(f"{date}/stage3-{variant}-{date}.tar.xz", "aarch64"))
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "bin").mkdir()
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            header[18] = 183
            (root / "bin/bash").write_bytes(header)
            omerge.validate_root(root, "aarch64")
            for machine in (62, 243):
                header[18] = machine
                (root / "bin/bash").write_bytes(header)
                with self.assertRaisesRegex(SystemExit, "wrong ELF"):
                    omerge.validate_root(root, "aarch64")

    def test_root_cannot_run_or_initialize_guest(self):
        with mock.patch.object(omerge.os, "getresuid", return_value=(0, 12345, 12345)), \
             mock.patch.object(omerge, "root", side_effect=AssertionError("must reject before writes")):
            for args in (["setup"], ["profile"], ["exec", "id"], ["shell"], ["--version"]):
                with self.assertRaisesRegex(SystemExit, "ordinary user"):
                    omerge.main(args)

    def test_termux_backend_native_and_environment(self):
        with mock.patch.object(omerge.sys, "prefix", "/data/data/com.termux/files/usr"), \
             mock.patch.object(omerge.os, "getresuid", return_value=(10402, 10402, 10402)), \
             mock.patch.object(omerge.shutil, "which", return_value="/prefix/bin/proot"), \
             mock.patch.dict(os.environ, {"OMERGE_BACKEND": "auto", "LD_PRELOAD": "android.so", "FEATURES": "test"}):
            self.assertEqual(omerge.execution_backend(), "proot")
            argv = omerge.guest_command(["/usr/bin/hello"])
            self.assertEqual(argv[0], "proot")
            self.assertIn("--kill-on-exit", argv)
            self.assertNotIn("qemu", " ".join(argv))
            self.assertNotIn("su", argv)
            self.assertIn("FEATURES=test", argv)
            self.assertNotIn("LD_PRELOAD", omerge.guest_environment())
        with mock.patch.dict(os.environ, {"OMERGE_BACKEND": "unsupported"}):
            with self.assertRaises(SystemExit):
                omerge.execution_backend()

    def test_arm_profile_uses_verified_explicit_gcc_flags(self):
        with tempfile.TemporaryDirectory() as work, \
             mock.patch.object(omerge, "root", return_value=Path(work)), \
             mock.patch.object(omerge, "resolve_native_flags", return_value=["-march=armv8.2-a+crypto", "-mtune=cortex-a76"]), \
             mock.patch.object(omerge, "bwrap", return_value=0) as compile_probe, \
             mock.patch.object(omerge, "cpu_flags_x86", side_effect=AssertionError), \
             mock.patch.dict(os.environ, {"OMERGE_JOBS": "1", "OMERGE_BACKEND": "proot"}):
            etc = Path(work) / "etc/portage"
            etc.mkdir(parents=True)
            omerge.ensure_overlay("aarch64")
            omerge.profile("aarch64")
            data = json.loads((etc / "omerge-machine.json").read_text())
            self.assertEqual(data["execution_backend"], "proot")
            self.assertEqual(data["chost"], "aarch64-unknown-linux-gnu")
            self.assertEqual(data["rustflags"], ["-C", "target-cpu=generic"])
            self.assertNotIn("native", (etc / "omerge-machine.conf").read_text())
            compile_probe.assert_called_once_with(["gcc", *data["cflags"], "-c", "-x", "c", "/dev/null", "-o", "/dev/null"])

    def test_storage_rejects_before_unpack_and_keeps_verified_inputs(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            archive = base / "stage.tar.xz"
            with tarfile.open(archive, "w:xz") as output:
                item = tarfile.TarInfo("small")
                item.size = 1
                output.addfile(item, io.BytesIO(b"x"))
            with mock.patch.object(omerge.shutil, "disk_usage", return_value=types.SimpleNamespace(free=1 << 30)):
                with self.assertRaisesRegex(SystemExit, "insufficient space"):
                    omerge.storage_preflight(base, [archive])
            self.assertTrue(archive.is_file())
            self.assertFalse((base / "root").exists())
            record = json.loads((base / "setup-preflight.json").read_text())
            self.assertFalse(record["ok"])
            self.assertEqual(record["verified_archives"][0]["sha256"], omerge.sha256(archive))


if __name__ == "__main__":
    unittest.main()
