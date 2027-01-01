"""Synthetic controls for the cleanup observer. No target code executes."""
from contextlib import redirect_stderr
import importlib.util
import io
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("cross", Path(__file__).with_name("check_glibc_cross_cleanup.py"))
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)


def observations(arch, active):
    return b"".join(cross.oracle(arch, i, frame, arena, active)
                    for i, (_, frame, arena) in enumerate(cross.cases(arch)))


class CrossCleanup(unittest.TestCase):
    def test_output_refuses_existing_and_dangling_paths(self):
        def reject(path):
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(cross.run(SimpleNamespace(output=path)), 2)
            self.assertIn(str(path), err.getvalue())
            self.assertIn("unused --output path", err.getvalue())

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            existing = root / "used"
            existing.mkdir()
            receipt = existing / "traces.json"
            receipt.write_text("preserved")
            link = root / "destination"
            missing = root / "missing"
            link.symlink_to(missing, target_is_directory=True)
            for path in (existing, receipt, link, receipt / "child"):
                reject(path)
            self.assertTrue(link.is_symlink())
            self.assertFalse(missing.exists())
            self.assertEqual(receipt.read_text(), "preserved")
            with mock.patch.object(Path, "mkdir", side_effect=PermissionError(13, "Permission denied")):
                reject(missing)

    def test_prior_profiles_cannot_supply_cross_cleanup(self):
        for kind in ("errno", "cleanup", "cross-errno", "cross-unwind"):
            with self.assertRaisesRegex(ValueError, "with-cross-cleanup"):
                cross.inputs.held(dict(schema=f"ostadix.glibc-jump-{kind}-probe/v1"), {}, Path("."),
                                  with_cleanup=True)

    def test_dispatch_requires_every_producer_and_mode(self):
        for arch, count in (("aarch64", 12), ("riscv64", 24)):
            modes = ("no-relax",) if arch == "aarch64" else ("relax", "no-relax")
            expected = {f"{p}-{l}-{m}-{n}" for p in ("clang", "gcc", "owned") for l in ("bfd", "lld")
                        for m in modes for n in (0, 1)}
            self.assertEqual(len(expected), count)
            self.assertEqual(set(cross.matrix(arch)), expected)
            for name in expected:
                lane = dict(arch=arch, images={k: {} for k in expected - {name} | {"unexpected"}})
                with self.assertRaisesRegex(ValueError, "matrix"):
                    cross.execute_guest(lane, None)
        with self.assertRaisesRegex(ValueError, "unknown guest"):
            cross.matrix("x86_64")

    def test_register_branch_returns_to_next_instruction(self):
        for arch, code, reg, form in (("aarch64", "20013fd6", 9, "BLR"),
                                      ("riscv64", "8292", 5, "C.JALR"),
                                      ("riscv64", "e7800200", 5, "JALR")):
            call = bytes.fromhex(code)
            ret = bytes.fromhex("c0035fd6" if arch == "aarch64" else "8280")
            self.assertEqual(cross.register_call(call + ret, arch),
                             dict(offset=0, resume=len(call), register=reg, form=form, code=code))
            for bad in (call, ret, call + ret[:1], call * 2 + ret):
                with self.assertRaises(ValueError):
                    cross.register_call(bad, arch)
        for arch, code in (("aarch64", "20011fd6c0035fd6"), ("aarch64", "e0033fd6c0035fd6"),
                           ("riscv64", "82828280"), ("riscv64", "02908280"),
                           ("riscv64", "678002008280"), ("riscv64", "e78012008280"),
                           ("riscv64", "e780120082928280")):
            with self.assertRaises(ValueError):
                cross.register_call(bytes.fromhex(code), arch)

    def test_layout_and_calling_convention(self):
        for arch, head, stack, guard in (("aarch64", 1608, 688, 0x0abf6000704eb823),
                                         ("riscv64", 1640, 720, 0)):
            grid = cross.workload(arch)
            self.assertEqual(len(grid), 76 * 6152)
            name, frame, arena = list(cross.cases(arch))[6]
            self.assertEqual((name, frame), ("exhaust", cross.A - 32))
            self.assertEqual(struct.unpack_from("<Q", arena, 2048 - head)[0], cross.A)
            self.assertEqual(sum(struct.unpack_from("<QQ", arena, 2048 - stack)), cross.BASE + 6144)
            self.assertEqual(struct.unpack_from("<Q", arena, 4200)[0] ^ guard, cross.D + 48)
            row = cross.oracle(arch, 6, frame, arena, False)
            self.assertEqual(struct.unpack_from("<10Q", row), (6, 4, cross.CALLBACK, cross.A + 32, cross.B,
                                                             guard, (cross.D + 48) ^ guard, cross.A, 0, 1))
            self.assertEqual(struct.unpack_from("<Q", row, 272 + 2048 - head)[0], 0)

    def test_precise_post_call_effects(self):
        for arch in ("aarch64", "riscv64"):
            cases = {name: (frame, data) for name, frame, data in list(cross.cases(arch))[:19]}
            for name, (count, reason) in {"truncate": (1, "next"), "splice": (3, "next"),
                                           "argument": (4, "argument"), "callee": (4, "callee"),
                                           "target": (1, "target")}.items():
                frame, data = cases[name]
                row = cross.oracle(arch, 0, frame, data, True)
                self.assertEqual(struct.unpack_from("<Q", row, 8)[0], count)
                stale = cross.oracle(arch, 0, frame, data, True, reason)
                self.assertNotEqual(row[:272], stale[:272])
                if name == "splice":
                    self.assertEqual(struct.unpack_from("<Q", row, 88)[0], cross.C + 32)
                if name == "argument":
                    self.assertEqual(struct.unpack_from("<Q", row, 88)[0], cross.D + 32)
                if name == "callee":
                    self.assertEqual(struct.unpack_from("<Q", row, 80)[0], cross.CALLBACK)

    def test_all_bytes_and_guest_pairs(self):
        for active in (0, 1):
            results = []
            for arch in ("aarch64", "riscv64"):
                raw = observations(arch, active)
                self.assertEqual(cross.compare(arch, raw, active), dict(records=76, visits=104 if active else 140,
                                 different_call_sequences=26 if active else 0))
                results.append(list(cross.guest_events(arch, raw)))
                with self.assertRaisesRegex(ValueError, "changed"):
                    cross.compare(arch, raw, 1-active)
                for bad in (raw[:-1], raw+b"x"):
                    with self.assertRaisesRegex(ValueError, "records"):
                        cross.compare(arch, bad, active)
                for pos in [*range(0, 272, 8), 272, 4096, 6415, len(raw) - 1]:
                    altered = bytearray(raw)
                    altered[6 * 6416 + pos if pos < 6416 else pos] ^= 1
                    with self.assertRaisesRegex(ValueError, "changed"):
                        cross.compare(arch, altered, active)
            self.assertEqual(results[0], results[1])


if __name__ == "__main__":
    unittest.main()
