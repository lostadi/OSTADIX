"""Native stage and profile selection for omerge."""
import importlib.util
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("omerge_rv64", ROOT / "tools/omerge/omerge.py")
omerge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(omerge)


def stage(variant):
    date = "20261130T170103Z"
    return f"{date}/stage3-{variant}-{date}.tar.xz"


class NativeStage(unittest.TestCase):
    def test_rv2_selects_native_lp64d_openrc(self):
        with mock.patch.object(omerge.platform, "machine", return_value="riscv64"), \
             mock.patch.object(Path, "exists", return_value=True), \
             mock.patch.object(Path, "read_bytes", return_value=b"ky,orangepi-rv2\0ky,x1\0"):
            self.assertEqual(omerge.STAGE_TARGETS[omerge.host_arch()], ("riscv", "rv64_lp64d-openrc"))
        self.assertTrue(omerge.matches_stage(stage("rv64_lp64d-openrc"), "riscv64"))
        for variant in ("amd64-openrc", "rv64_lp64-openrc", "rv64_lp64d_musl-openrc", "rv64_lp64d-systemd"):
            self.assertFalse(omerge.matches_stage(stage(variant), "riscv64"))
        self.assertTrue(omerge.matches_stage(stage("amd64-openrc"), "x86_64"))

    def test_unmatched_board_cannot_receive_rv2_extensions(self):
        with mock.patch.object(omerge.platform, "machine", return_value="riscv64"), \
             mock.patch.object(Path, "exists", return_value=True), \
             mock.patch.object(Path, "read_bytes", return_value=b"other-board\0"):
            with self.assertRaisesRegex(SystemExit, "requires an Orange Pi RV2"):
                omerge.host_arch()

    def test_existing_roots_check_elf_and_legacy_receipt(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            shell = root / "bin/bash"
            shell.parent.mkdir()
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            header[18] = 243
            header[48] = 5   # RVC, double-float ABI
            shell.write_bytes(header)
            omerge.validate_root(root, "riscv64")
            with self.assertRaisesRegex(SystemExit, "wrong ELF"):
                omerge.validate_root(root, "x86_64")
            header[48] = 1
            shell.write_bytes(header)
            with self.assertRaisesRegex(SystemExit, "wrong ELF"):
                omerge.validate_root(root, "riscv64")
            header[18] = 62
            header[48] = 0
            shell.write_bytes(header)
            receipt = root / "etc/portage/omerge-root.json"
            receipt.parent.mkdir(parents=True)
            receipt.write_text(json.dumps({"stage3": stage("amd64-openrc")}))
            omerge.validate_root(root, "x86_64")
            with self.assertRaisesRegex(SystemExit, "stage3 does not match"):
                omerge.validate_root(root, "riscv64")

    def test_rv2_profile_is_checked_by_root_gcc_and_recorded(self):
        with TemporaryDirectory() as work, mock.patch.object(omerge, "root", return_value=Path(work)), \
             mock.patch.object(omerge, "bwrap", return_value=0) as probe, \
             mock.patch.object(omerge, "cpu_flags_x86", side_effect=AssertionError):
            etc = Path(work) / "etc/portage"
            etc.mkdir(parents=True)
            omerge.ensure_overlay("riscv64")
            omerge.profile("riscv64")
            machine = json.loads((etc / "omerge-machine.json").read_text())
            conf = (etc / "omerge-machine.conf").read_text()
            self.assertEqual(machine["board"], "ky,orangepi-rv2")
            self.assertIn("-mabi=lp64d", machine["march_flags"])
            self.assertIn("target-cpu=generic-rv64", machine["rustflags"])
            self.assertIn(f'PKGDIR="/var/cache/binpkgs/{machine["hash"]}"', conf)
            self.assertNotIn("CPU_FLAGS_X86", conf)
            self.assertNotIn("amd64", (etc / "package.accept_keywords/ostadix").read_text())
            probe.assert_called_once_with(["gcc", *machine["cflags"], "-c", "-x", "c", "/dev/null", "-o", "/dev/null"])

    def test_root_gcc_rejection_does_not_create_success_receipt(self):
        with TemporaryDirectory() as work, mock.patch.object(omerge, "root", return_value=Path(work)), \
             mock.patch.object(omerge, "bwrap", return_value=1):
            with self.assertRaisesRegex(SystemExit, "GCC does not accept"):
                omerge.profile("riscv64")
            self.assertFalse((Path(work) / "etc/portage/omerge-machine.json").exists())


if __name__ == "__main__":
    unittest.main()
