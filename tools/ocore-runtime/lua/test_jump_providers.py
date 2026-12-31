"""Parser and input substitution controls for the hosted Lua jump inventory."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("jump_providers", Path(__file__).with_name("jump_providers.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)
VERSION = "GLIBC_2.17"
LOADER = "/lib/ld-linux-aarch64.so.1"
IMPORTS = """
  0x0001 (NEEDED) Shared library: [libc.so.6]
  12: 0000000000000000 0 FUNC GLOBAL DEFAULT UND _setjmp@GLIBC_2.17 (2)
  13: 0000000000000000 0 FUNC GLOBAL DEFAULT UND _longjmp@GLIBC_2.17 (2)
  0x0010: Version: 1 File: libc.so.6 Cnt: 1
  0x0030: Name: GLIBC_2.17 Flags: none Version: 2
  0x0040: Version: 1 File: libm.so.6 Cnt: 1
  0x0050: Name: GLIBC_2.17 Flags: none Version: 4
"""
EXPORTS = """
  0x000e (SONAME) Library soname: [libc.so.6]
  266: 000000000003c740 12 FUNC GLOBAL DEFAULT 12 _setjmp@@GLIBC_2.17
  1226: 000000000003c840 68 FUNC WEAK DEFAULT 12 _longjmp@@GLIBC_2.17
"""
TRACE = """
  5: calling init: /lib/ld-linux-aarch64.so.1
  5: calling init: /lib/libc.so.6
  5: binding file /build/lua [0] to /lib/libc.so.6 [0]: normal symbol \x60_setjmp' [GLIBC_2.17]
  5: binding file /build/lua [0] to /lib/libc.so.6 [0]: normal symbol \x60_longjmp' [GLIBC_2.17]
"""


class JumpProviders(unittest.TestCase):
    def test_version_owner_and_index(self):
        self.assertEqual(set(jump.symbols(IMPORTS, VERSION)), {"_longjmp", "_setjmp"})
        for wrong in (IMPORTS.replace("(2)", "(4)"), IMPORTS.replace("UND", "12"),
                      IMPORTS.replace("GLOBAL", "WEAK"), IMPORTS.replace("_longjmp", "longjmp"),
                      IMPORTS.replace("Version: 4", "Version: 2"), IMPORTS.replace(VERSION, "GLIBC_2.27")):
            with self.subTest(wrong=wrong), self.assertRaises(jump.check.Unmet):
                jump.symbols(wrong, VERSION)

    def test_default_exports(self):
        self.assertEqual(set(jump.symbols(EXPORTS, VERSION, exports=True)), set(jump.EXPORTS))
        for wrong in (EXPORTS.replace("@@", "@"), EXPORTS.replace("WEAK", "GLOBAL"),
                      EXPORTS.replace("DEFAULT", "HIDDEN"), EXPORTS.replace("12 _setjmp", "UND _setjmp"),
                      EXPORTS.replace("libc.so.6", "other"), EXPORTS + EXPORTS.splitlines()[-1]):
            with self.subTest(wrong=wrong), self.assertRaises(jump.check.Unmet):
                jump.symbols(wrong, VERSION, exports=True)

    def test_loader_trace_requires_actual_consumer_provider_and_version(self):
        self.assertEqual(jump.bindings(TRACE, "/build/lua", LOADER, VERSION), "/lib/libc.so.6")
        for wrong in (TRACE.replace("/build/lua", "/other"), TRACE.replace("to /lib", "to /alt"),
                      TRACE.replace(LOADER, "/other"), TRACE.replace(VERSION, "GLIBC_2.27"),
                      TRACE.replace("_setjmp", "setjmp"), TRACE + TRACE.splitlines()[-1]):
            with self.subTest(wrong=wrong), self.assertRaises(jump.check.Unmet):
                jump.bindings(wrong, "/build/lua", LOADER, VERSION)

    def test_layout_checks_all_fields_and_target(self):
        for width in (64, 176, 208):
            values = [width + 136, 8, width, width, width + 8, 128]
            self.assertEqual(jump.layout(" ".join(map(str, values)) + "\n", width)["machine_bytes"], width)
            for i in range(len(values)):
                changed = values.copy()
                changed[i] += 1
                with self.subTest(width=width, index=i), self.assertRaises(jump.check.Unmet):
                    jump.layout(" ".join(map(str, changed)) + "\n", width)

    def test_target_root_must_contain_resolved_library(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            real = root.parent / "other"
            real.write_bytes(b"lib")
            (root / "libc.so.6").symlink_to(real)
            for bad in ("/libc.so.6", "/../other", "libc.so.6"):
                with self.subTest(path=bad), self.assertRaises(jump.check.Unmet):
                    jump.library(root, bad)

    def test_capture_rechecks_repeated_occurrences_and_snapshot_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "libc.so.6"
            original.write_bytes(b"original")
            snapshot = root / "native-inputs" / jump.pin(original)["sha256"]
            snapshot.parent.mkdir()
            snapshot.write_bytes(original.read_bytes())
            provider = {"original": jump.pin(original), "snapshot": jump.pin(snapshot)}
            report = root / "report.json"
            trace = {"kind": "linker", "providers": [provider, provider]}
            report.write_text(json.dumps({"native_linkage": {"actual_tool_traces": [trace]}}))
            capture = jump.pin(report)
            self.assertEqual([item["index"] for item in jump.captured_library(capture, original.name)], [0, 1])
            for path in (original, snapshot):
                path.write_bytes(b"changed")
                with self.subTest(path=path), self.assertRaises(jump.check.Unmet):
                    jump.captured_library(capture, original.name)
                path.write_bytes(b"original")


if __name__ == "__main__":
    unittest.main()
