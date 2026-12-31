"""The Linux SDK evidence must include every file and link, independent of location."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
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

    def test_archive_tools_opt_in_preserves_invocation_roles(self):
        base = self.root.parent
        llvm = base / "llvm" / "bin"
        llvm.mkdir(parents=True)
        for name in ("clang", "clang++", "llvm-nm", "llvm-dis", "ld.lld", "libLLVM.so",
                     "olangc", "ocorec", "qemu-aarch64", "qemu-riscv64"):
            (llvm / name).write_text(name)
        command = [sys.executable, "-I", "-B", linux.__file__, "--llvm-root", llvm.parent,
                   "--llvm-library", llvm / "libLLVM.so", "--bin-dir", llvm,
                   "--qemu-bin", llvm, "--sysroot", self.root]
        original = base / "original.json"
        subprocess.run([*command, "--output", original], capture_output=True, check=True)
        default = json.loads(original.read_bytes())
        self.assertTrue({"ar", "ranlib"}.isdisjoint(default["tools"]))
        ar = llvm / "llvm-ar"
        ar.write_text("#!/bin/sh\nexit 99\n")
        ar.chmod(0o755)
        output = base / "archive.json"
        result = subprocess.run([*command, "--output", output, "--archive-tools"], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"llvm-ranlib", result.stderr)
        self.assertFalse(output.exists())
        self.assertFalse(output.with_name(output.name + ".sysroot.json").exists())
        (llvm / "llvm-ranlib").symlink_to(ar.name)
        subprocess.run([*command, "--output", output, "--archive-tools"], capture_output=True, check=True)
        archive = json.loads(output.read_bytes())
        self.assertEqual(archive["tools"]["ar"], linux.pin(ar))
        self.assertEqual(archive["tools"]["ranlib"], linux.pin(ar))
        self.assertEqual(archive["tools"]["inventory_helper"], default["tools"]["inventory_helper"])
        self.assertEqual(archive["clang_targets"], default["clang_targets"])
        linux.verify_sysroot(archive)

    def test_archive_tools_reject_missing_and_shadowed_sdk_commands(self):
        sdk, other = self.root.parent / "bin", self.root.parent / "other"
        sdk.mkdir()
        other.mkdir()
        for directory in (sdk, other):
            for name in ("llvm-ar", "llvm-ranlib"):
                (directory / name).write_text(name)
                (directory / name).chmod(0o755)
        search = os.pathsep.join(map(str, (sdk, other)))
        pins = linux.archive_tools(sdk, search)
        self.assertEqual(pins["ranlib"], linux.pin(sdk / "llvm-ranlib"))
        self.assertNotEqual(pins["ar"], pins["ranlib"])
        for name in ("llvm-ar", "llvm-ranlib"):
            (sdk / name).chmod(0o644)
            for path in (str(sdk), search):
                with self.assertRaisesRegex(ValueError, name):
                    linux.archive_tools(sdk, path)
            (sdk / name).chmod(0o755)


if __name__ == "__main__":
    unittest.main()
