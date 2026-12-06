"""Offline controls for the package binding and serial evidence of the RV64 personality gate."""
import hashlib
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import check_omerge_rv64_personality as gate
from test_okernel_debian_carrier import build_deb


class PackageBinding(unittest.TestCase):
    @unittest.skipUnless(shutil.which("dpkg-deb"), "requires dpkg-deb")
    def test_staged_bytes_must_match_both_inventory_and_real_deb(self):
        # Minimal static RISC-V ELF header and one load segment for the structural check.
        elf = bytearray(120)
        elf[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<HH", elf, 16, 2, 243)
        struct.pack_into("<Q", elf, 32, 64)
        struct.pack_into("<I", elf, 48, 4)
        struct.pack_into("<HH", elf, 54, 56, 1)
        struct.pack_into("<I", elf, 64, 1)
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            archive = build_deb(work, "sample", {"usr/bin/busybox": elf})
            original = gate.archive_binary(Path(archive["path"]))
            staged = work / "busybox"
            staged.write_bytes(elf)
            inventory = {"type": "file", "sha256": hashlib.sha256(elf).hexdigest(), "bytes": len(elf)}
            gate.validate_elf(staged, inventory, original)
            altered = bytes(elf) + b"changed"
            staged.write_bytes(altered)
            inventory.update(sha256=hashlib.sha256(altered).hexdigest(), bytes=len(altered))
            with self.assertRaisesRegex(ValueError, "signed package payload differ"):
                gate.validate_elf(staged, inventory, original)


class SerialEvidence(unittest.TestCase):
    def test_requires_firmware_and_exact_ordered_unique_records(self):
        lines = ["OpenSBI v1.7", *gate.MARKERS]
        gate.check_serial("\r\n".join(lines).encode())
        for wrong in (lines[1:], lines[:-1], [*lines, lines[-1]], [*lines, "RV64 Linux personality FAIL: fault"], [lines[0], *reversed(lines[1:])],
                      [*lines[:-1], lines[-1] + " through fallback"]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                gate.check_serial("\n".join(wrong).encode())


if __name__ == "__main__":
    unittest.main()
