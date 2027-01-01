"""Cross-target signal and errno checker controls. No compiler or execution required."""
from copy import deepcopy
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("jump", Path(__file__).with_name("probe_glibc_jumps.py"))
jump = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jump)


def section(kind=0, flags=0, size=0, link=0, info=0, align=1):
    return (0, kind, flags, 0, 0, size, link, info, align, 0)


class Fixture:
    """Already parsed ELF fields, using the same order as check_atexit_handle.Elf."""
    def __init__(self, rv):
        self.index = {"": 0, ".symtab": 1, ".tbss": 2, ".debug_info": 3, ".rela.debug_info": 4, ".text": 5}
        self.sections = [section(), section(2, info=3), section(8, 0x403, 4, align=4),
                         section(1, 0, 20), section(4, 64, 24, 1, 3), section(1, 6)]
        self.symbols = [("", 0, 0, 0, 0, 0), ("$d", 0 if rv else 6, 0, 2, 0, 0),
                        (".L0 " if rv else "$d", 0, 0, 3, 0, 0),
                        ("errno", 22, 0, 2, 0, 4), ("__libc_errno", 22, 2, 2, 0, 4)]
        self.rela = [(0, 3 << 32 | 2, 0)]

    def symbol(self, name):
        return jump.p.one((i, *row[1:]) for i, row in enumerate(self.symbols) if row[0] == name)

    def data(self, idx, kind):
        if idx != 5 or kind != 1:
            raise ValueError("wrong text section")
        return bytes(256)

    def relocations(self, name):
        return self.rela

    def table(self):
        return "\n".join(f"{i}: {addr:016x} {size} " + ("TLS" if info & 15 == 6 else "NOTYPE")
                         + (" GLOBAL " if info >> 4 else " LOCAL ") + ("HIDDEN " if other else "DEFAULT ")
                         + f"{ndx or 'UND'} {name}" for i, (name, info, other, ndx, addr, size) in enumerate(self.symbols))


class CrossErrno(unittest.TestCase):
    @staticmethod
    def cleanup(rv, gcc, owned):
        elf = Fixture(rv)
        size = ((708 if owned else 102 if gcc else 92) if rv else (728 if owned else 172 if gcc else 156))
        elf.sections[5] = section(1, 6, size=size, align=4 if owned else (2 if rv else 16 if gcc else 4))
        elf.data = lambda *args: bytes(size)
        elf.symbols = [("", 0, 0, 0, 0, 0)]
        layout = []
        if rv and not owned:
            layout = ([(36, 44, 80), (42, 45, 58), (44, 16, 78), (56, 44, 78), (70, 16, 44), (76, 45, 82)] if gcc else
                      [(20, 44, 72), (50, 16, 72), (54, 16, 70), (66, 44, 38), (68, 45, 72)])
        elf.symbols.extend((".L", 0, 0, 5, dest, 0) for _, _, dest in layout)
        elf.sections[1] = section(2, info=len(elf.symbols))
        elf.symbols.extend((name, 16, 0, 0, 0, 0) for name in ("__GI_memmove", "__GI_memset", "__GI_memcpy"))
        elf.symbols.extend([("__stack_chk_fail_local", 16, 2, 0, 0, 0),
                            ("__GI___pthread_cleanup_upto", 18, 2, 5, 0, size),
                            ("__pthread_cleanup_upto", 18, 0, 5, 0, size)])
        if not rv or not owned:
            elf.index[".rela.text"] = len(elf.sections)
            elf.sections.append(section(4, 64, 0, 1, 5))
        if rv:
            elf.rela = [(site, (i + 1) << 32 | kind, 0) for i, (site, kind, _) in enumerate(layout)]
        else:
            symbol = len(elf.symbols) << 32
            elf.symbols.append(("__pointer_chk_guard", 17 if owned else 16, 0, 0, 0, 0))
            hi, lo = (376, 380) if owned else (56, 60) if gcc else (44, 56)
            elf.rela = [(hi, symbol | 311, 0), (lo, symbol | 312, 0)]
        return elf

    def test_cross_cleanup_guard_symbol_and_text_relocations(self):
        for gcc, owned in ((True, False), (False, False), (False, True)):
            for arch in ("aarch64", "riscv64"):
                rv = arch == "riscv64"
                elf = self.cleanup(rv, gcc, owned)
                size = elf.sections[5][5]
                guard = jump.cross_cleanup_layout(elf, arch, gcc, owned, 5, size)
                with self.assertRaisesRegex(ValueError, "instructions"):
                    jump.cross_cleanup_relocations(elf, arch, gcc, owned)
                wrong = deepcopy(elf)
                wrong.sections[5] = section(1, 6, size=size, align=1)
                with self.assertRaisesRegex(ValueError, "alignment"):
                    jump.cross_cleanup_relocations(wrong, arch, gcc, owned)
                if rv:
                    self.assertIsNone(guard)
                else:
                    self.assertEqual(guard["kind"], "OBJECT" if owned else "NOTYPE")
                for i in range(len(elf.rela)):
                    for field in (0, 1, 2):
                        other = deepcopy(elf)
                        row = list(other.rela[i])
                        row[field] += 1
                        other.rela[i] = tuple(row)
                        with self.assertRaises(ValueError):
                            jump.cross_cleanup_relocations(other, arch, gcc, owned)
                other = deepcopy(elf)
                if rv and owned:
                    other.index[".rela.text"] = len(other.sections)
                    other.sections.append(section(4, 64, 0, 1, 5))
                elif rv:
                    other.symbols[1] = (".L", 0, 0, 5, 0, 0)
                else:
                    other.symbols[-1] = ("__pointer_chk_guard", 16 if owned else 17, 0, 0, 0, 0)
                with self.assertRaises(ValueError):
                    jump.cross_cleanup_relocations(other, arch, gcc, owned)
                elf.symbols[elf.symbol("__pthread_cleanup_upto")[0]] = ("__pthread_cleanup_upto", 18, 0, 5, 0, 4)
                with self.assertRaises(ValueError):
                    jump.cross_cleanup_relocations(elf, arch, gcc, owned)

    def test_debug_labels_and_storage_markers(self):
        for arch in ("aarch64", "riscv64"):
            rv = arch == "riscv64"
            good = Fixture(rv)
            rows = jump.cross_errno_rows(good, good.table(), arch, False)
            self.assertEqual([r[7] for r in rows], ["errno", "__libc_errno"])
            for i, j, change in [(1, 0, "$d.fake"), (1, 1, 6 if rv else 0), (1, 1, 16),
                                (1, 2, 2), (1, 4, 4), (1, 5, 4), (2, 3, 2), (2, 0, "provider"),
                                (3, 0, "errno "), (3, 4, 1), (4, 2, 0), (4, 3, 3), (4, 5, 0)]:
                elf = deepcopy(good)
                fields = list(elf.symbols[i])
                fields[j] = change
                elf.symbols[i] = tuple(fields)
                with self.subTest(arch=arch, i=i, j=j, change=change), self.assertRaises(ValueError):
                    jump.cross_errno_rows(elf, elf.table(), arch, False)
            for i, bad in [(2, section(1, 0x403, 4, align=4)), (2, section(8, 3, 4, align=4)),
                           (2, section(8, 0x403, 8, align=4)), (2, section(8, 0x403, 4, align=2)),
                           (1, section(2, info=4)), (3, section(1, 2, 32)), (5, section(1, 6, 8))]:
                elf = deepcopy(good)
                elf.sections[i] = bad
                with self.assertRaises(ValueError):
                    jump.cross_errno_rows(elf, elf.table(), arch, False)
            with self.assertRaises(ValueError):
                jump.cross_errno_rows(good, good.table().replace("HIDDEN", "DEFAULT"), arch, False)
            good.rela = [(0, 1 << 32 | 2, 0)]
            with self.assertRaises(ValueError):
                jump.cross_errno_rows(good, good.table(), arch, False)

    def test_riscv_relaxation_and_relative_pair(self):
        elf = Fixture(True)
        elf.symbols = [("", 0, 0, 0, 0, 0), (".L0 ", 0, 0, 5, 32, 0), (".Lpcrel_hi0", 0, 0, 5, 18, 0),
                       ("__GI___sigprocmask", 18, 2, 5, 0, 256), ("__sigprocmask", 18, 0, 5, 0, 256),
                       ("sigprocmask", 34, 0, 5, 0, 256), ("__GI___pthread_sigmask", 16, 2, 0, 0, 0),
                       ("__libc_errno", 22, 0, 0, 0, 0)]
        elf.index[".rela.text"] = 6
        elf.sections.append(section(4, 64, 144, 1, 5))
        call, cell, lo = 6 << 32, 7 << 32, 2 << 32
        elf.rela = [(8, call | 19, 0), (8, 51, 0), (16, (1 << 32) | 44, 0),
                    (18, cell | 21, 0), (22, lo | 24, 0), (22, 51, 0)]
        jump.cross_signal_relocations(elf, "riscv64", False, False)
        for i, change in [(1, section(2, info=1)), (6, section(4, 66, 144, 1, 5)), (4, section(4, 64, 24, 1, 5))]:
            bad = deepcopy(elf)
            bad.sections[i] = change
            with self.assertRaises(ValueError):
                jump.cross_signal_relocations(bad, "riscv64", False, False)
        for i, row in [(0, (0, call | 19, 0)), (0, (8, cell | 19, 0)), (0, (8, call | 19, 4)), (1, (10, 51, 0)),
                       (4, (22, cell | 24, 0)), (4, (24, lo | 24, 0)), (5, (22, lo | 51, 0))]:
            bad = deepcopy(elf)
            bad.rela[i] = row
            with self.assertRaises(ValueError):
                jump.cross_signal_relocations(bad, "riscv64", False, False)
        for arch, owned, offsets, entries in (
                ("aarch64", False, (8, 16, 20), (283, 541, 542)),
                ("aarch64", True, (112, 196, 200), (283, 549, 551)),
                ("riscv64", True, (108, 210, 214, 218), (19, 29, 32, 30))):
            elf.rela = [(off, (cell if i else call) | entries[i], 0) for i, off in enumerate(offsets)]
            jump.cross_signal_relocations(elf, arch, False, owned)
            with self.assertRaises(ValueError):
                jump.cross_signal_relocations(elf, arch, False, not owned)

    def test_rv64_signext_and_target(self):
        mod = dict(target=dict(triple="riscv64-unknown-linux-gnu",
                              data_layout="e-m:e-p:64:64-i64:64-i128:128-n32:64-S128", pointer_bits=64,
                              little_endian=True, abi="lp64d", strict_fp_profile="integer_only_v1",
                              tls_profile="linux_elf_static_nonpreemptive_v1", atomic_profile=None),
                   types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32)])
        sig = dict(params=[1, 0, 0], result=1, abi="c", variadic=False, return_storage=None,
                   param_attributes=[["signext"], [], []], result_attributes=["signext"])
        jump.signal_signature(mod, dict(signature=sig), "riscv64")
        for change in (dict(params=[0, 1, 0]), dict(result=0), dict(param_attributes=[[], [], []]),
                       dict(result_attributes=[]), dict(result_attributes=["zeroext"]), dict(result=True)):
            with self.assertRaises(ValueError):
                jump.signal_signature(mod, dict(signature=dict(sig, **change)), "riscv64")
        for change in (dict(abi="lp64"), dict(pointer_bits=64.0), dict(triple="aarch64-unknown-linux-gnu"),
                       dict(data_layout="e"), dict(little_endian=1), dict(tls_profile=None),
                       dict(linux_syscall_profile="raw"), dict(wide_volatile_profile="test")):
            with self.assertRaises(ValueError):
                jump.signal_signature(dict(mod, target=dict(mod["target"], **change)), dict(signature=sig), "riscv64")


class CrossUnwind(unittest.TestCase):
    def setUp(self):
        cpu = dict(target_cpu="generic", target_features="+fp-armv8,+neon,+outline-atomics,+v8a,-fmv")
        target = dict(triple="aarch64-unknown-linux-gnu", pointer_bits=64, little_endian=True,
                      abi=None, atomic_profile=None, tls_profile="linux_elf_static_nonpreemptive_v1",
                      strict_fp_profile="integer_only_v1",
                      data_layout="e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32")

        def function(name, args, result, hidden=False):
            signature = dict(params=args, result=result, abi="c", variadic=False, param_attributes=[[] for _ in args],
                             result_attributes=[], return_storage=None)
            row = dict(name=name, linkage="external", visibility="hidden" if hidden else "default",
                       comdat=None, alignment=0, intrinsic=None, managed_method=None, exception_handling=None,
                       params=[dict(id=i, ty=arg) for i, arg in enumerate(args)], signature=signature, blocks=[], entry=None)
            if name.startswith("llvm."):
                row["intrinsic"] = name
            else:
                row["source_abi"] = cpu
            return row

        def call(f, arg):
            return dict(result=None, operation=dict(op="call", signature=deepcopy(f["signature"]),
                        callee=dict(kind="symbol", name=f["name"], ty=0),
                        args=[dict(kind="value", id=0), dict(kind="value", id=arg)]))

        decl = function("_longjmp_unwind", [0, 2], 1)
        caller = function("__libc_siglongjmp", [0, 2], 1, True)
        caller.update(entry=0, blocks=[dict(id=0, instructions=[call(decl, 1)])])
        types = [dict(kind="pointer", address_space=0), dict(kind="void"), dict(kind="int", bits=32)]
        self.source = dict(functions=[decl, caller], target=target, types=types)
        cleanup = function("__GI___pthread_cleanup_upto", [0, 0], 1, True)
        frame = function("llvm.frameaddress.p0", [2], 0)
        sample = dict(result=dict(id=2, ty=0), operation=dict(op="frame_address", depth=0))
        block = dict(id=0, instructions=[sample, call(cleanup, 2)], terminator=dict(op="return", value=None))
        self.wrapper = dict(target=target, types=types, aliases=[], globals=[],
                            functions=[dict(decl, entry=0, blocks=[block]), cleanup, frame],
                            stack_protection=[dict(function=decl["name"], kind="sspstrong", buffer_size=8)])

    def test_early_unwind_headers_and_legacy_separation(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            cwd = root / "product/capture/source-origin/source/setjmp"
            cwd.mkdir(parents=True)
            generated = root / "configured/libc-modules.h"
            extra = root / "declarations/hidden.h"
            for path in (generated, extra):
                path.parent.mkdir()
                path.write_text(path.name)
            deps = [jump.pin(generated), jump.pin(extra)]
            prefix = ["-include", os.path.relpath(generated, cwd), "-include", "../include/libc-symbols.h"]
            suffix = ["-include", os.path.relpath(extra, cwd)]
            args = prefix + suffix
            unit = dict(dependencies=deps, replay_argv=[*args, "-o", "output.ll"])
            event = dict(cwd=str(cwd), argv=args, units=[unit])
            manifest = dict(early_manifest={}, cross_unwind_manifest={}, early_declaration=dict(
                actions=[jump.UNWIND, jump.ERRNO, jump.SIGNAL], generated=jump.pin(extra)))
            jump.check_unwind_include(event, root, early=True)
            self.assertEqual(jump.original_dependencies(manifest, root, event, unit, jump.UNWIND), deps[:1])
            with self.assertRaises(ValueError):
                jump.check_unwind_include(event, root)
            with self.assertRaises(ValueError):
                jump.check_unwind_include(event, root, jump.CLEANUP, early=True)
            for changed in (dict(unit, replay_argv=prefix), dict(unit, replay_argv=suffix + prefix),
                            dict(unit, replay_argv=args + suffix), dict(unit, dependencies=deps[:1]),
                            dict(unit, dependencies=deps + deps[1:])):
                with self.assertRaises(ValueError):
                    jump.original_dependencies(manifest, root, event, changed, jump.UNWIND)
            del manifest["cross_unwind_manifest"]
            with self.assertRaises(ValueError):
                jump.original_dependencies(manifest, root, event, unit, jump.UNWIND)

    def test_cross_unwind_wrapper_uses_depth_zero(self):
        def check(module):
            return jump.check_module(module, jump.UNWIND, False, arch="aarch64")

        self.assertEqual(check(self.wrapper)["definitions"], ["_longjmp_unwind"])
        owner, dest, frame = self.wrapper["functions"]
        fp, call = owner["blocks"][0]["instructions"]
        for field, key, wrong in ((fp["operation"], "depth", 1), (fp["operation"], "depth", False),
                                  (fp["operation"], "op", "x86_frame_stack_pointer"),
                                  (call["operation"]["args"][0], "id", 1), (call["operation"]["args"][1], "id", 0),
                                  (dest, "visibility", "default"), (frame, "intrinsic", None),
                                  (frame["signature"], "result", 2), (owner["signature"], "param_attributes", [[], ["signext"]]),
                                  (owner["source_abi"], "target_cpu", "generic-rv64")):
            old, field[key] = field[key], wrong
            with self.subTest(key=key, value=wrong), self.assertRaises(ValueError):
                check(self.wrapper)
            field[key] = old
        with self.assertRaises(ValueError):
            jump.check_module(self.wrapper, jump.UNWIND, False, arch="riscv64")

    def test_cross_unwind_caller_forwards_status(self):
        jump.cross_unwind_caller(self.source, "aarch64")
        self.assertEqual(jump.unwind_signature(2, "riscv64")["param_attributes"], [[], ["signext"]])
        self.assertEqual(jump.unwind_signature(0, "riscv64")["param_attributes"], [[], []])
        decl, caller = self.source["functions"]
        first = caller["blocks"][0]["instructions"]
        call = first[0]["operation"]
        for field, key, wrong in ((decl["signature"], "param_attributes", [[], ["signext"]]),
                                  (call["signature"], "variadic", True), (call["args"][1], "id", 0),
                                  (call["args"][0], "id", 1), (decl, "entry", 0), (caller, "entry", 1),
                                  (caller["blocks"][0], "instructions", first * 2)):
            old, field[key] = field[key], wrong
            with self.subTest(key=key, value=wrong), self.assertRaises(ValueError):
                jump.cross_unwind_caller(self.source, "aarch64")
            field[key] = old

    def test_cross_unwind_tail_relocations_and_relaxation(self):
        for arch in ("riscv64", "aarch64"):
            rv = arch == "riscv64"
            for gcc, owned in ((True, False), (False, False), (False, True)):
                elf = Fixture(rv)
                elf.index[".rela.text"] = 6
                code = "fd7bbfa9fd030091e1031daafd7bc1a800000014"
                if rv:
                    code = ("411122e40008a285226441011703000067000300" if gcc else
                            "411106e422e00008a285a260026441011703000067000300")
                raw = bytes.fromhex(code)
                elf.sections[5] = section(1, 6, len(raw))
                elf.symbols[3:] = [("_longjmp_unwind", 18, 0, 5, 0, len(raw)),
                                   ("__GI___pthread_cleanup_upto", 16, 0 if gcc else 2, 0, 0, 0)]
                elf.data = lambda idx, kind: raw
                offset = 12 if rv and gcc else 16
                info = (4 << 32) | (19 if rv else 282)
                tail = [(offset, info, 0)]
                pair = [(offset, 51, 0)] if rv and not owned else []
                elf.rela = tail + pair
                elf.sections.append(section(4, 64, 24 * len(elf.rela), 1, 5))
                jump.cross_unwind_relocations(elf, arch, gcc, owned)
                for stale in (tail + [(offset + 4, 51, 0)], tail * 2, [(offset, info, -4)] + pair,
                              [(offset, info - (1 << 32), 0)] + pair, [(offset - 4, info, 0)] + pair,
                              [(offset, info + 1, 0)] + pair, tail if pair else tail + [(offset, 51, 0)]):
                    elf.rela = stale
                    with self.subTest(arch=arch, gcc=gcc, owned=owned, stale=stale), self.assertRaises(ValueError):
                        jump.cross_unwind_relocations(elf, arch, gcc, owned)
                elf.rela = tail + pair
                elf.data = lambda idx, kind: b"\x00" + raw[1:]
                with self.assertRaises(ValueError):
                    jump.cross_unwind_relocations(elf, arch, gcc, owned)


if __name__ == "__main__":
    unittest.main()
