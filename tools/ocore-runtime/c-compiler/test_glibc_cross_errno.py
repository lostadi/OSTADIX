"""Cross-target signal and errno checker controls. No compiler or execution required."""
from copy import deepcopy
import importlib.util
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()
