"""Offline checks for the RV64 hosted jump comparison. No guest tools required."""
from contextlib import redirect_stderr
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("handlers", Path(__file__).with_name("check_lua_handlers.py"))
handlers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(handlers)
jumps = handlers.helper("rv64_handler_jumps")


class JumpComparison(unittest.TestCase):
    def test_cleanup_matches_every_catch_including_rethrows(self):
        data = handlers.expected()
        self.assertEqual(jumps.cleanup_trace(data, handlers.ROW), b"U" * 268)
        for altered in (data[:-1], data * 2, bytes(len(data)), data[:-32] + bytes(32)):
            with self.subTest(length=len(altered)), self.assertRaises(ValueError):
                jumps.cleanup_trace(altered, handlers.ROW)

    def test_require_complete_nested_inputs_before_loading(self):
        base = ["--output", "unused", "--report", "unused"]
        options = ["--jump-asm", "asm", "--rv64-jumps", "c"]
        for flags in (options[:2], options[2:], options, options + ["--main-thread", "--require-resume-flow"]):
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()) as log, self.assertRaises(SystemExit):
                handlers.main(base + flags)
            self.assertIn("--rv64-jumps", log.getvalue().splitlines()[-1])

    def test_program_bindings_distinguish_the_omitted_provider(self):
        path, interp, libc = "/dir with spaces/app", "/lib/ld.so", "/lib/libc.so.6"
        version = "GLIBC_2.27"

        def binding(name):
            return f"  18: binding file {path} [0] to {libc} [0]: normal symbol \x60{name}' [{version}]\n"

        baseline = f"  18: calling init: {interp}\n  18: calling init: {libc}\n" + binding("write")
        self.assertEqual(jumps.loader(baseline, path, interp, version), libc)
        for symbol in ("_setjmp", "_longjmp"):
            hosted = baseline + binding(symbol)
            self.assertEqual(jumps.loader(hosted, path, interp, version, symbol), libc)
            with self.assertRaises(ValueError):
                jumps.loader(hosted, path, interp, version)
            for trace in (baseline, hosted + binding(symbol), hosted.replace(version, "GLIBC_2.1"),
                          hosted.replace(path, "/another"), hosted.replace(interp, "/other/ld.so")):
                with self.assertRaises(ValueError):
                    jumps.loader(trace, path, interp, version, symbol)

    def test_omission_requires_specific_link_diagnostic_and_no_product(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "app"
            msg = "ld.lld: error: undefined hidden symbol: __longjmp\n>>> referenced by file"
            jumps.refused(1, msg, out, "__longjmp")
            for rc, error in ((1, "link error"), (0, msg), (1, msg.replace("__longjmp", "__longjmpx"))):
                with self.assertRaises(ValueError):
                    jumps.refused(rc, error, out, "__longjmp")
            out.touch()
            with self.assertRaises(ValueError):
                jumps.refused(1, msg, out, "__longjmp")

    def test_require_common_target_and_tools(self):
        local = jumps.trip.pin(Path(__file__))
        tools = dict.fromkeys(("cc", "lld", "qemu_riscv64", "sysroot_manifest"), local)
        config = dict(tools=tools, clang_targets={jumps.LANE: {"arch": "rv64gc"}})
        jumps.same_sdk(config, config, config)
        for changed in [dict(config, clang_targets={jumps.LANE: {}}),
                        *(dict(config, tools={**tools, k: jumps.trip.pin(Path(handlers.__file__))}) for k in tools)]:
            with self.assertRaises(ValueError):
                jumps.same_sdk(config, changed, config)
            with self.assertRaises(ValueError):
                jumps.same_sdk(config, config, changed)
