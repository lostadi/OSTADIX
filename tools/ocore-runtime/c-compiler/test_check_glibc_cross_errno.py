"""Static cross-errno guard tests. No compiler, executable or emulator runs."""
import importlib.util
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("cross", Path(__file__).with_name("check_glibc_cross_errno.py"))
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)


TABLE = """
Elf file type is EXEC (Executable file)
 TLS 0x1000 0x4000 0x4000 0x40 0x80 R 0x8
 GNU_STACK 0 0 0 0 0 RW 0x10
  1: 40 32 FUNC LOCAL HIDDEN 3 __GI___sigprocmask
  2: 40 32 FUNC LOCAL HIDDEN 3 __sigprocmask
  3: 40 32 FUNC WEAK DEFAULT 3 sigprocmask
  4: 80 16 FUNC LOCAL HIDDEN 3 __GI___pthread_sigmask
  5: 64 4 TLS GLOBAL DEFAULT 8 errno
  6: 64 4 TLS LOCAL HIDDEN 8 __libc_errno
  7: 60 4 TLS GLOBAL DEFAULT 8 __wrap___libc_errno
"""


class CrossTrace(unittest.TestCase):
    def test_cross_cleanup_cannot_claim_full_admission(self):
        report = dict(schema="ostadix.glibc-jump-cross-cleanup-probe/v1", status="BLOCKED",
                      selected_units_readmitted=False, tls_profile=cross.jump.TLS, failures=[],
                      toolchain={}, lanes={}, **cross.jump.LIMITS)
        with self.assertRaisesRegex(ValueError, "matrix"):
            cross.inputs.held(report, {}, Path("."), with_cleanup=True)
        for field, wrong in (("selected_units_readmitted", True), ("selected_units_readmitted", 0),
                             ("status", "MATCHED"), ("provider_qualified", True), ("lowering_complete", True)):
            with self.assertRaisesRegex(ValueError, field):
                cross.inputs.held({**report, field: wrong}, {}, Path("."), with_cleanup=True)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            cross.inputs.held(report, {}, Path("."), with_cleanup=True, with_unwind=True)
        for flags in ({}, {"with_unwind": True}):
            with self.assertRaisesRegex(ValueError, "with-cross-cleanup"):
                cross.inputs.held(report, {}, Path("."), **flags)

    def test_unsupported_profiles_do_not_dispatch(self):
        with TemporaryDirectory() as tmp, patch.object(cross.subprocess, "run", side_effect=AssertionError):
            report = dict(jumps=cross.pin(__file__), tools=cross.pin(__file__), commands=[], lanes={})
            for profile in ("", "errno-", "unwind-", "cleanup-", "signal-"):
                wrong = dict(schema="ostadix.glibc-jump-" + profile + "probe/v1")
                with patch.object(cross, "read", return_value=wrong), self.assertRaises(ValueError):
                    cross.observe(report, Path(tmp))
                self.assertEqual((report["commands"], report["lanes"]), ([], {}))

    def test_cross_report_boundaries(self):
        report = dict(schema=cross.PROBE, status="BLOCKED", selected_units_readmitted=True,
                      tls_profile=cross.jump.TLS, failures=[], toolchain={}, **cross.jump.LIMITS)
        for field, wrong in (("status", "MATCHED"), ("tls_profile", None), ("selected_units_readmitted", 1),
                             ("toolchain", {"other": True}), ("native_execution_qualified", True)):
            with self.assertRaisesRegex(ValueError, field):
                cross.inputs.held({**report, field: wrong}, {}, Path("."))
        with self.assertRaisesRegex(ValueError, "matrix"):
            cross.inputs.held(dict(report, lanes={"x86_64-sysv": {}}), {}, Path("."))
        with self.assertRaisesRegex(ValueError, "wrong target lane"):
            cross.inputs.paired({}, Path("aarch64-aapcs64"), "riscv64", {}, None)

    def test_altered_llvm_replay(self):
        capture = cross.p.imp.load(cross.p.linux.linux.ROOT / "scripts/ocore_runtime_capture.py")
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            src, ir, obj = root / "errno.c", root / "errno.ll", root / "errno.os"
            src.write_text("int errno;")
            ir.write_text('target triple = "aarch64-unknown-linux-gnu"\ntarget datalayout = "e-p:64:64"\n')
            obj.write_bytes(b"output")
            frontend = dict(cross.pin(__file__), invoked_path=str(Path(__file__).resolve()), version="fixture")
            argv = ["--target=aarch64-unknown-linux-gnu", "-c", src.name, "-o", obj.name]
            replay = [frontend["path"], argv[0], "-S", "-emit-llvm", "-MD", "-MF", str(ir.with_suffix(".d")),
                      "-o", str(ir), src.name]
            unit = dict(id="test:0", source=cross.pin(src), kind="clang", dependencies=[cross.pin(src)],
                        ir=capture.ir_info(ir), replay_argv=replay, replay_exit_code=0, frontend_version="fixture")
            action = dict(id="test", kind="clang", state="finished", exit_code=0, compiler=frontend["path"],
                          frontend=frontend, capture_worker=frontend, cwd=str(root), sources=[cross.pin(src)],
                          argv=argv, expanded_argv=argv, outputs=[cross.pin(obj)], units=[unit])
            cross.inputs.verify_replay(capture, action, {})
            for changed in ([*replay[:2], "-includeextra.h", *replay[2:]], [*replay[:1], "-O0", *replay[1:]], replay[:-1]):
                unit["replay_argv"] = changed
                with self.assertRaisesRegex(ValueError, "llvm_replay_owned"):
                    cross.inputs.verify_replay(capture, action, {})

    def test_llvm_localization_and_aliases(self):
        for redirect in (False, True):
            self.assertEqual(len(cross.errno.linked(TABLE, "HIDDEN", redirect, lld_guest=True)), 7)
            with self.assertRaises(ValueError):
                cross.errno.linked(TABLE, "HIDDEN", redirect)
            for bad in (TABLE.replace("LOCAL HIDDEN", "GLOBAL HIDDEN"), TABLE.replace("6: 64", "6: 68"),
                        TABLE.replace("3: 40", "3: 44"), TABLE.replace("4: 80", "4: 42"),
                        TABLE.replace("7: 60", "7: 64"), TABLE.replace(" TLS 0x", " NULL 0x")):
                with self.assertRaises(ValueError):
                    cross.errno.linked(bad, "HIDDEN", redirect, lld_guest=True)

    def test_pinned_link_contributions(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "libc.a"
            path.write_bytes(b"fixture")
            body = f"""80 80 24 4 recorder:(.text)
40 40 20 4 caller:(.text)
4064 4064 4 4 provider:(.tbss)
10 10 4 4 {path}(memset.o):(.text)
"""
            symbols = cross.errno.linked(TABLE, "HIDDEN", False, lld_guest=True)
            args = ("recorder", "caller", "provider", symbols, 0x4000, path.parent)
            self.assertEqual(cross.link_map(body, *args), [cross.pin(path)])
            for bad in (body + body, body.replace("caller:", "recorder:"), body.replace("40 40", "44 40"),
                        body.replace("4064", "4060"), body.replace("memset.o", "errno.o"),
                        body.replace("80 80 24", "80 80 4")):
                with self.assertRaises(ValueError):
                    cross.link_map(bad, *args)

    def test_machine_and_emulator_guard(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "image"
            path.touch(mode=0o700)
            tool = cross.pin(Path(__file__))
            for arch, machine, cpu in (("aarch64", 183, "max"), ("riscv64", 243, "rv64")):
                tools = {"qemu_" + arch: tool}
                header = bytearray(64)
                header[:7] = b"\x7fELF\x02\x01\x01"
                struct.pack_into("<HHIQ", header, 16, 2, machine, 1, 0x1000)
                struct.pack_into("<IH", header, 48, 5 if machine == 243 else 0, 64)
                path.write_bytes(header)
                image = cross.pin(path)
                self.assertEqual(cross.dispatch(arch, image, tools), [tool["path"], "-cpu", cpu, str(path)])
                with self.assertRaises(cross.p.linux.hosted.check.Unmet):
                    cross.dispatch("x86_64", image, tools)
                with self.assertRaises((KeyError, ValueError)):
                    cross.dispatch(arch, image, {})
                header[48] = 2
                path.write_bytes(header)
                with self.assertRaises(cross.p.linux.hosted.check.Unmet):
                    cross.dispatch(arch, cross.pin(path), tools)


if __name__ == "__main__":
    unittest.main()
