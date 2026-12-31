"""The Linux SDK evidence must include every file and link, independent of location."""
import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("prepare", Path(__file__).with_name("prepare_linux_tools.py"))
linux = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(linux)


class SysrootTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        root = self.root = base / "sdk"
        for arch, loader in [("riscv64", "ld-linux-riscv64-lp64d.so.1"), ("aarch64", "ld-linux-aarch64.so.1")]:
            triple = arch + "-linux-gnu"
            for name in ["include/stdio.h", "lib/libc.so", "lib/libc.so.6", "lib/" + loader]:
                file = root / "usr" / triple / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b"abc")
            self.lib = root / "usr/lib/gcc-cross" / triple / "15/libgcc.a"
            self.lib.parent.mkdir(parents=True)
            self.lib.write_bytes(b"def")
        (root / "link").symlink_to("usr")
        self.manifest = base / "manifest.json"
        self.manifest.write_bytes(linux.sysroot_manifest(root))
        self.tools = {"tools": {"sysroot_manifest": linux.pin(self.manifest)},
                      "clang_targets": linux.clang_targets(root)}

    def test_relocation_and_signed_profile(self):
        relocated = self.root.with_name("copy")
        shutil.copytree(self.root, relocated, symlinks=True)
        self.assertEqual(linux.sysroot_manifest(relocated), self.manifest.read_bytes())
        for signed in (False, True):
            self.tools["clang_targets"] = linux.clang_targets(relocated, signed)
            self.assertEqual(linux.verify_sysroot(self.tools), linux.pin(self.manifest))

    def test_file_changes(self):
        self.lib.write_bytes(b"xyz")
        with self.assertRaises(ValueError):
            linux.verify_sysroot(self.tools)
        self.lib.write_bytes(b"def")
        (self.root / "extra").touch()
        with self.assertRaises(ValueError):
            linux.verify_sysroot(self.tools)

    def test_escaping_link_and_special_file(self):
        link = self.root / "link"
        for destination in ["usr/absent", "../sdk2", "/usr"]:
            link.unlink()
            link.symlink_to(destination)
            with self.assertRaises(ValueError):
                linux.verify_sysroot(self.tools)
        link.unlink()
        os.mkfifo(link)
        with self.assertRaises(ValueError):
            linux.sysroot_manifest(self.root)

    def test_pins_and_profile_cannot_be_crossed(self):
        for key, value in [("sysroot", "/usr"), ("mabi", "lp64"), ("plain_char", "signed")]:
            self.tools["clang_targets"] = linux.clang_targets(self.root)
            self.tools["clang_targets"]["riscv64-lp64d"][key] = value
            with self.assertRaises(ValueError):
                linux.verify_sysroot(self.tools)
        self.tools["clang_targets"] = linux.clang_targets(self.root)
        self.tools["tools"]["sysroot_manifest"]["bytes"] = True
        with self.assertRaises(ValueError):
            linux.verify_sysroot(self.tools)
        self.tools["tools"]["sysroot_manifest"] = linux.pin(self.manifest)
        self.manifest.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            linux.verify_sysroot(self.tools)


if __name__ == "__main__":
    unittest.main()
