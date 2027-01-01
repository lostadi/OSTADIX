"""Portable controls for the cross unwind recorder. No target code executes."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location("cross", Path(__file__).with_name("check_glibc_cross_unwind.py"))
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)


class CrossUnwind(unittest.TestCase):
    def test_rejects_old_receipts_before_dispatch(self):
        for kind in ("unwind", "cross-errno", "cleanup"):
            with self.subTest(kind=kind):
                source = dict(schema=f"ostadix.glibc-jump-{kind}-probe/v1")
                with self.assertRaisesRegex(ValueError, "with-cross-unwind"):
                    cross.inputs.held(source, {}, Path("."), with_unwind=True)

    def test_matrix_requires_every_guest_and_native_control(self):
        for arch, count in (("x86_64", 22), ("aarch64", 16), ("riscv64", 32)):
            modes = ("",) if arch == "x86_64" else ("-no-relax",)
            if arch == "riscv64":
                modes += ("-relax",)
            controls = cross.host.CONTROLS if arch == "x86_64" else cross.CONTROLS
            images = {f"{source}-{ld}{mode}" for source in (*controls, "clang", "owned", "gcc")
                      for ld in ("lld", "bfd") for mode in modes}
            self.assertEqual(len(images), count)
            cross.require_matrix(arch, images)
            for name in images:
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    cross.require_matrix(arch, images - {name} | {"replacement"})

    def test_terminal_branch_immediates_and_relaxation(self):
        # The transfer must preserve the link register, including negative offsets.
        for arch, code, target, form in (("aarch64", "fcffff17", 0xff0, "B"),
                                         ("riscv64", "17030000670003ff", 0xff0, "AUIPC/JALR"),
                                         ("riscv64", "6f000001", 0x1010, "JAL x0"),
                                         ("riscv64", "01a8", 0x1010, "C.J"),
                                         ("riscv64", "fdbf", 0xffe, "C.J")):
            tail = bytes.fromhex(code)
            self.assertEqual(cross.destination(arch, 0x1000, tail, True), (target, form))
            if form in ("C.J", "JAL x0"):
                with self.assertRaisesRegex(ValueError, "relaxation"):
                    cross.destination(arch, 0x1000, tail, False)
        for arch, wrong in (("aarch64", "fcffff97"), ("riscv64", "17030000e70003ff"),
                            ("riscv64", "ef000001"), ("riscv64", "0128")):
            with self.assertRaises(ValueError):
                cross.destination(arch, 0x1000, bytes.fromhex(wrong), True)

    def test_linked_stack(self):
        labels = dict(row=0x6c00, fixture_stack_bottom=0x7000, fixture_stack_top=0x8000)
        load = (1, 6, 0, 0x6000, 0, 0xc00, 0x2000, 4096)
        cross.fixture_stack(labels, [load])
        for key in labels:
            with self.assertRaisesRegex(ValueError, "fixture stack"):
                cross.fixture_stack(dict(labels, **{key: labels[key]-16}), [load])
        for index, value in ((1, 4), (1, 7), (5, 0xc10), (6, 0x1ff0)):
            other = list(load)
            other[index] = value
            with self.assertRaisesRegex(ValueError, "fixture stack"):
                cross.fixture_stack(labels, [other])
        with self.assertRaisesRegex(ValueError, "fixture stack"):
            cross.fixture_stack({k: v-8 for k, v in labels.items()}, [load])

    def test_full_observations_and_effective_controls(self):
        labels = dict(grid=0x50000, return_here=0x140, mutant_resume=0x320, fixture_stack_top=0x8000)
        for arch in ("aarch64", "riscv64"):
            cases = list(cross.vectors(arch))
            self.assertEqual(len(cases), 84)
            self.assertEqual(set(map(len, cases)), {400})
            for control in (None, *cross.CONTROLS):
                data = b"".join(cross.expected(arch, labels, i, case, control)
                                for i, case in enumerate(cases))
                checked = cross.compare(arch, data, labels, control)
                self.assertEqual(checked["differences"], 84 if control else 0)
                if control:
                    with self.assertRaisesRegex(ValueError, "unexpected record"):
                        cross.compare(arch, data, labels, None)
                    continue
                shifted = dict(labels, fixture_stack_top=0x9000)
                relocated = b"".join(cross.expected(arch, shifted, i, case)
                                     for i, case in enumerate(cases))
                with self.assertRaisesRegex(ValueError, "initial stack"):
                    cross.compare(arch, relocated, labels, None)
                words = struct.unpack_from("<32Q", data)
                self.assertEqual(words[:4], (0, 0x8000, 0x140, 0x50020))
                self.assertEqual(words[9:13], (0x50020, 0x7ff0 if arch == "aarch64" else 0x8000,
                                                0x8000, 0x140))
                self.assertEqual(words[4], 0xd5fe700180000000 if arch == "aarch64" else 0xffffffff80000000)
                for bad in (data[:-1], data+b"x"):
                    with self.assertRaisesRegex(ValueError, "records"):
                        cross.compare(arch, bad, labels, None)
                for at in [*range(0, 256, 8), 256, 639, 640, 1023, len(data)-1]:
                    changed = bytearray(data)
                    changed[at] ^= 1
                    with self.assertRaisesRegex(ValueError, "record|stack"):
                        cross.compare(arch, changed, labels, None)


if __name__ == "__main__":
    unittest.main()
