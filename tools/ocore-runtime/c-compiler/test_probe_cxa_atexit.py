"""Synthetic controls for the original glibc __cxa_atexit provider diagnostic."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("probe_cxa_atexit", Path(__file__).with_name("probe_cxa_atexit.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class ProviderVersionTests(unittest.TestCase):
    @staticmethod
    def binding(version="GLIBC_2.2.5", kind=7, relocation="R_X86_64_JUMP_SLOT"):
        program = (f"3: 0 0 FUNC GLOBAL DEFAULT UND __cxa_atexit@{version} (2)\n"
                   f"1000 {3 << 32 | kind:x} {relocation} 0 __cxa_atexit@{version} + 0\n"
                   "File: libc.so.6 Cnt: 1\n"
                   f"Name: {version} Flags: none Version: 2\n")
        return program, f"6: 4000 32 FUNC GLOBAL DEFAULT 12 __cxa_atexit@@{version}\n"

    def test_all_selected_versioned_slots(self):
        for arch, version, kind, name in (("x86_64", "GLIBC_2.2.5", 7, "R_X86_64_JUMP_SLOT"),
                                          ("aarch64", "GLIBC_2.17", 1026, "R_AARCH64_JUMP_SLOT"),
                                          ("riscv64", "GLIBC_2.27", 5, "R_RISCV_JUMP_SLOT")):
            with self.subTest(arch=arch):
                self.assertEqual(probe.versioned_edge(arch, *self.binding(version, kind, name)),
                                 dict(version=version, slot=4096, import_index=3, export_index=6,
                                      libc_address=16384, libc_size=32))

    def test_wrong_provider_or_ambiguous_export(self):
        program, libc = self.binding()
        for bad in (libc * 2, libc.replace("@@", "@"), libc.split("@")[0],
                    libc.replace("DEFAULT", "HIDDEN"), libc.replace("GLIBC_2.2.5", "GLIBC_2.17"),
                    libc.replace("6:", "0:"), libc.replace(" 12 ", " UND ")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.versioned_edge("x86_64", program, bad)
        self.assertTrue(probe.candidates([libc.split("@")[0].split()]))

    def test_crossed_version_owner_or_index(self):
        program, libc = self.binding()
        for bad in (program.replace("libc.so.6", "libbad.so"), program.replace("Flags: none", "Flags: WEAK"),
                    program + program.splitlines()[-1], program.replace("Version: 2", "Version: 3"),
                    program.replace("(2)", "(0)").replace("Version: 2", "Version: 0")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.versioned_edge("x86_64", bad, libc)

    def test_wrong_or_aliased_relocation(self):
        program, libc = self.binding()
        for bad in (program.replace("3:", "4:"), program.replace("300000007", "300000006"),
                    program.replace("+ 0", "+ 8"), program.replace("JUMP_SLOT", "GLOB_DAT"),
                    program.replace("1000", "1004"), program + program.splitlines()[1],
                    program + "1004 8 R_X86_64_RELATIVE 20\n"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.versioned_edge("x86_64", bad, libc)


class ProviderInputTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.stderr = self.root / "stderr"

    def diagnostic(self, stage, text, status=1):
        self.stderr.write_text(text + "\n")
        return probe.rejection(self.lane, stage, dict(status=status, stderr=probe.pin(self.stderr)))

    def test_first_source_blocker_and_broken_driver(self):
        self.lane = {}
        first = "../include/stdlib.h:272:20: error: cannot apply asm label"
        self.assertTrue(self.diagnostic("clang", first + "\nother.c:3:1: error: second"))
        self.assertEqual(self.lane["blocked"]["message"], first)
        self.assertEqual(self.lane["blocked"]["stderr"], probe.pin(self.stderr))
        for text, status in ((first, True), (first, -11), ("clang: error: unable to execute command", 1),
                             ("cxa_atexit.c:1:1: fatal error: missing input", 1)):
            with self.subTest(text=text, status=status), self.assertRaises(ValueError):
                self.diagnostic("clang", text, status)

    def test_import_rejection_requires_bound_diagnostic(self):
        error = dict(stage="import", symbol="__internal_atexit", message="unsupported required operation")
        data = json.dumps(dict(error=error))
        metadata = self.root / "metadata.json"
        metadata.write_text(data)
        self.lane = dict(metadata=probe.pin(metadata))
        marker = "cause: LLVM import failed: child exit status: 1; "
        self.assertTrue(self.diagnostic("import", marker + data))
        self.assertEqual(self.lane["blocked"]["stage"], "import")
        for text in (marker + "Traceback", marker + data.replace("import", "parser"),
                     marker + data.replace("__internal_atexit", "unrelated")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.diagnostic("import", text)

    def test_private_header_mapping_and_ordered_flags(self):
        source, build, sdk, sysroot, mirror = [self.root / name for name in ("src", "build", "sdk", "root", "copy")]
        roots = source, build, sdk, sysroot
        (source / "stdlib").mkdir(parents=True)
        mirror.mkdir()
        unit = source / "stdlib" / probe.SOURCE
        unit.write_bytes(b"unit")
        header = mirror / "config.h"
        header.write_bytes(b"header")
        dep = mirror / "deps.d"
        dep.write_bytes(b"deps")
        argv = ["/usr/bin/cc", probe.SOURCE, "-DSHARED", "-fstack-protector-strong"]
        fields = ["unit.os:", probe.SOURCE, str(build / "config.h")]
        logical = dict(argv=argv, source=probe.pin(unit), includes=[dict(path=fields[2])])
        digest = probe.glibc.action_digest({probe.SOURCE: logical}, *roots)
        with patch.dict(probe.ACTIONS, test=(digest, "distinct-clang-action")):
            matched = probe.action("test", roots, mirror, argv, fields, dep, False)
            self.assertEqual(matched["includes"], [probe.pin(header)])
            for args, files, clang in ((argv, fields, True), (argv[:-1], fields, False),
                                       (argv + ["-fno-inline"], fields, False), (argv, fields[:-1], False),
                                       (argv, fields + fields[2:], False)):
                with self.subTest(args=args, files=files, clang=clang), self.assertRaises(ValueError):
                    probe.action("test", roots, mirror, args, files, dep, clang)

    def test_changed_held_provider_files(self):
        original, mirror = self.root / "original", self.root / "copy"
        original.mkdir()
        mirror.mkdir()
        unit = self.root / "source.c"
        output = mirror / probe.OBJECT
        dep = mirror / "unit.dt"
        meta = self.root / "metadata.json"
        for path in (unit, dep, meta, output):
            path.write_bytes(b"old")
        action = dict(source=probe.pin(unit), includes=[], dependencies=probe.pin(dep))
        lane = dict(gcc=dict(action, object=probe.pin(output)), clang=action, metadata=probe.pin(meta),
                    build_before=probe.glibc.tree_identity(original), private_build=probe.glibc.tree_identity(mirror))
        probe.recheck(lane, original, mirror)
        for path in (unit, dep, meta, output):
            path.write_bytes(b"new")
            with self.subTest(path=path), self.assertRaises(ValueError):
                probe.recheck(lane, original, mirror)
            path.write_bytes(b"old")


if __name__ == "__main__":
    unittest.main()
