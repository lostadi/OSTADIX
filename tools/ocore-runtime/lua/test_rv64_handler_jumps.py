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
        markers = jumps.cleanup_trace(data, handlers.ROW)
        self.assertEqual(len(markers), 268)
        self.assertEqual(markers[:36], b"0" * 16 + b"1" * 4 + b"0" * 4 + b"10" * 6)
        self.assertTrue(markers.endswith(b"76543210" * 4 + b"70" * 4))
        prefix, first = data[:28 * handlers.ROW.size], markers[:20]
        jumps.wrong_destination(107, prefix, first, data, handlers.ROW)
        for rc, out, err in ((0, prefix, first), (106, prefix, first), (107.0, prefix, first),
                             (107, prefix[:-1], first),
                             (107, prefix, first[::-1]), (107, prefix, markers[:21])):
            with self.subTest(rc=rc), self.assertRaises(ValueError):
                jumps.wrong_destination(rc, out, err, data, handlers.ROW)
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

    def test_selected_combinations_change_only_the_requested_jump_slots(self):
        base = list(jumps.PROVIDERS)
        for save in (None, "new-save"):
            for restore in (None, "new-restore"):
                with self.subTest(save=save, restore=restore):
                    got = jumps.substitutions(base, save, restore)
                    self.assertEqual(got, [save or "setjmp", restore or "__longjmp",
                                           "sigjmp", "longjmp", "jmp-unwind", "observer"])
                    self.assertEqual(tuple(base), jumps.PROVIDERS)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            jumps.substitutions(base[:-1], "save", "restore")

    def test_selections_require_complete_bootstrap_and_checked_rewind(self):
        base = ["--output", "unused", "--report", "unused"]
        jumps_args = ["--jump-asm", "asm", "--rv64-jumps", "c"]
        for role in ("save", "restore"):
            prefix = f"--rv64-{role}-"
            selected = [prefix + "selection", "unit/selection.json", prefix + "sha256", "a" * 64]
            options = (selected[:2], selected[2:], selected + ["--require-rewind"],
                       selected + jumps_args + ["--require-resume-flow"],
                       selected[:-1] + ["A" * 64, "--require-rewind"] + jumps_args)
            for flags in options:
                with self.subTest(flags=flags), redirect_stderr(io.StringIO()) as log, self.assertRaises(SystemExit):
                    handlers.main(base + flags)
                self.assertIn(prefix, log.getvalue().splitlines()[-1])
        for save, restore in ((True, False), (False, True), (True, True)):
            selected = ("selection.json", "a"*64)
            absent = (None, None)
            for changed in ("require_rewind", "rewind_checked"):
                info = dict(require_rewind=True, rewind_checked=True)
                info[changed] = False
                with self.assertRaisesRegex(ValueError, "handler rewind"):
                    jumps.observe(None, info, None, None, None, *(selected if restore else absent),
                                  *(selected if save else absent))
        with self.assertRaisesRegex(ValueError, "incomplete save"):
            jumps.observe(None, {}, None, None, None, "restore.json", "a"*64, "save.json")

    def test_wrong_save_digest_and_crossed_selection_are_refused(self):
        tool = handlers.helper("rv64_handler_save")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "__longjmp/unit/selection.json"
            path.parent.mkdir(parents=True)
            path.write_text("{}")
            selected = tool.pin(path)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                tool.build(None, None, None, None, None, None, None, path, "b"*64)
            with self.assertRaisesRegex(ValueError, "expected setjmp/unit"):
                tool.original(path.parent, {}, selected)

    def test_restore_text_and_unresolved_obligations_are_bound_to_the_replay(self):
        tool = handlers.helper("rv64_handler_restore")
        entry = dict(body=0, stack_load=127, transfer=142)
        ver = dict(ordinary_native_admission=False, provider_qualified=False, native_realization_verified=False,
                   unresolved_rv64_continuations=[entry])
        replay = dict(format="ocore-configured-machine-unit-construction-v1", verification=ver, unit={"body": 1})
        extra = dict(assembly="ret\n", assembly_identity=tool.pair.identity(b"ret\n"),
                     instruction_records=list(range(114, 143)), control_closure_complete=False,
                     provider_qualified=False, live_handler_proved=False, unwind_qualified=False)
        diagnostic = dict(replay, format=tool.FORMAT, restore=extra)
        self.assertEqual(tool.check_diagnostic(replay, diagnostic), b"ret\n")
        changes = [dict(diagnostic, unit={"body": True}), dict(diagnostic, format=replay["format"]),
                   dict(diagnostic, verification=dict(ver, unresolved_rv64_continuations=[]))]
        for field, v in (("assembly", "nop\n"), ("instruction_records", list(range(115, 143))),
                         ("control_closure_complete", True), ("provider_qualified", 0),
                         ("live_handler_proved", True), ("unwind_qualified", True)):
            changes.append(dict(diagnostic, restore={**extra, field: v}))
        for changed in changes:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                tool.check_diagnostic(replay, changed)
        admitted = dict(ver, ordinary_native_admission=True)
        with self.assertRaisesRegex(ValueError, "improperly admitted"):
            tool.check_diagnostic(dict(replay, verification=admitted), dict(diagnostic, verification=admitted))
