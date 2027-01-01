"""Offline AArch64 comparison controls. The real retained guest grid is separate."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("guest", Path(__file__).with_name("aarch64_sigjmp_compare.py"))
c = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(c)
LABELS = dict(setjmp=0x20180, _setjmp=0x201c0, __sigsetjmp=0x20200,
              __GI___sigsetjmp=0x20200, __GI__setjmp=0x201c0, returned=0x20064,
              buffers=0x40000, stack_top=0x51000, __GI___sigprocmask=0x2010c)


def output(control="original", response=0):
    return b"".join(c.expected(n, LABELS, control, response) for n in range(35))


def fixture():
    def function(name, params, **kwargs):
        signature = dict(params=params, abi="c", result=1, result_attributes=[],
                         param_attributes=[[] for i in params], variadic=False, return_storage=None)
        return dict(name=name, signature=signature, alignment=0, linkage="external",
                    params=[dict(id=i, ty=t) for i, t in enumerate(params)], **kwargs)

    target = dict(triple="aarch64-unknown-linux-gnu", pointer_bits=64, little_endian=True, abi=None,
                  data_layout="e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
                  tls_profile="linux_elf_static_nonpreemptive_v1", atomic_profile=None, strict_fp_profile="integer_only_v1")
    return dict(target=target, types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32)],
                aliases=[], functions=[
                    function(c.NAME, [0, 1], entry=0, visibility="default", blocks=[dict(id=0)]),
                    function(c.DEST, [1, 0, 0], entry=None, visibility="hidden", blocks=[])])


class ComparisonTests(unittest.TestCase):
    def test_saved_bytes_abi_and_padding(self):
        masks = (-2147483648, -13, -1, 0, 1, 2, 2147483647)
        for n in range(35):
            route, case = divmod(n, 7)
            called = int((1, 0, masks[case], masks[case], 0)[route] != 0)
            v = c.vector(n, LABELS)
            self.assertEqual(len(v), 28)
            self.assertEqual(v[0], (0x20180, 0x201c0, 0x20200, 0x20200, 0x201c0)[route])
            self.assertEqual(v[1] & 0xffffffff, masks[case] & 0xffffffff)
            self.assertTrue(v[1] >> 32)
            self.assertEqual(v[2:4], (0x51000 - n*16, 0x40010 + n*640))
            initial = c.initial(n)
            for response in (0, -1):
                row = c.expected(n, LABELS, "original", response)
                self.assertEqual(len(row), 640)
                self.assertEqual(row[:16], initial[:16])
                self.assertEqual(struct.unpack_from("<12Q", row, 16), (*v[9:20], 0x20064 ^ v[8]))
                self.assertEqual(row[112:120], initial[112:120])
                self.assertEqual(struct.unpack_from("<9Q", row, 120), (v[2] ^ v[8], *v[20:]))
                saved = called and response == 0
                self.assertEqual(struct.unpack_from("<I", row, 192), (int(saved),))
                self.assertEqual(row[196:200], initial[196:200])
                mask = struct.pack("<16Q", *range(16, 0, -1)) if saved else initial[200:328]
                self.assertEqual(row[200:328], mask)
                self.assertEqual(row[328:384], initial[328:384])
                self.assertEqual(struct.unpack_from("<32Q", row, 384),
                                 (0, v[2], *v[4:9], called, 0, 0, v[3]+184 if called else 0, 0, *v[9:], 0))

    def test_mutations_affect_expected_routes(self):
        indexes = dict(original=[], zero=[*range(7, 14), *range(28, 35)], one=list(range(7)))
        self.assertEqual(set(c.ALTERED), {"zero", "one", "lr", "sp", "fp", "tail"})
        for response in (0, -1):
            for name in ("original", *c.ALTERED):
                raw = output(name, response)
                self.assertEqual(c.compare(raw, LABELS, name, response), indexes.get(name, list(range(35))))
                if name != "original":
                    self.assertRaises(ValueError, c.compare, raw, LABELS, "original", response)
        self.assertEqual(sum(output()[i:i+640] != output(response=-1)[i:i+640]
                             for i in range(0, 22400, 640)), 19)

    def test_reject_incomplete_or_changed_guest_output(self):
        raw = bytearray(output())
        for offset in (0, 16, 104, 112, 120, 128, 192, 196, 200, 328, 384, 408, 424, 432, 440, 464, 480, -1):
            raw[offset] ^= 1
            self.assertRaises(ValueError, c.compare, raw, LABELS, "original", 0)
            raw[offset] ^= 1
        for bad in (raw[:-1], raw + b"x", raw[::-1], raw[640:] + raw[:640]):
            self.assertRaises(ValueError, c.compare, bad, LABELS, "original", 0)
        for control, response in (("invalid", 0), ("original", False), ("original", 1)):
            self.assertRaises(ValueError, c.compare, raw, LABELS, control, response)

    def test_reconstruct_got_tail_and_call(self):
        # Verified AArch64 instruction words at the fixed image addresses.
        for got, load in ((0x60008, 0xf9400442), (0x60000, 0xf9400042)):
            for origin, addr, jump, size, place, call in (
                ("gcc", 0x20260, 0x14000003, 84, 52, 0x97ffff9e),
                ("clang", 0x20258, 0x14000001, 72, 32, 0x97ffffa5),
                ("owned", 0x20258, 0x14000001, 316, 184, 0x97ffff7f),
            ):
                asm, body = bytearray(216), bytearray(size)
                for at in (152, 192):
                    struct.pack_into("<II", asm, at, 0x90000202, load)
                struct.pack_into("<I", asm, 212, jump)
                struct.pack_into("<I", body, place, call)
                args = (asm, body, bytes(216), bytes(size), origin, c.NAME, dict(LABELS, __sigjmp_save=addr), got)
                c.compare_code(*args)
                for blob, indexes in ((asm, (0, 152, 156, 192, 196, 212)), (body, (0, place, size-1))):
                    for offset in indexes:
                        blob[offset] ^= 4
                        self.assertRaises(ValueError, c.compare_code, *args)
                        blob[offset] ^= 4
                for bad in (got | 1, got + 8, got + (1 << 32)):
                    self.assertRaises(ValueError, c.compare_code, *args[:-1], bad)

    def test_branch_limits(self):
        self.assertEqual(c.branch(0x14000000, 1 << 27, 0), 0x16000000)
        self.assertEqual(c.branch(0x94000000, 0, (1 << 27) - 4), 0x95ffffff)
        for delta in (1, -2, 1 << 27, -(1 << 27) - 4):
            self.assertRaises(ValueError, c.branch, 0x14000000, 0, delta)

    def test_linker_omission_is_not_closure(self):
        row = "5: 0000000000000000 0 NOTYPE "
        names = ("__GI_memmove", "__GI_memset", "__GI_memcpy")
        ordinary = "".join(row + "GLOBAL DEFAULT UND " + n + "\n" for n in names)
        omitted = ordinary + row + "LOCAL HIDDEN UND __stack_chk_fail_local\n"
        self.assertEqual(c.declarations("", "bfd"), [])
        self.assertEqual(c.declarations(ordinary, "lld"), sorted(names))
        self.assertEqual(c.declarations(omitted, "lld", True), sorted((*names, "__stack_chk_fail_local")))
        for table, linker, hidden in ((ordinary, "bfd", False), (omitted, "bfd", True), (ordinary, "lld", True),
                                      (omitted, "lld", False), (ordinary * 2, "lld", False), ("", "lld", False)):
            self.assertRaises(ValueError, c.declarations, table, linker, hidden)

    def test_aapcs64_no_rv64_sign_extension(self):
        with patch.object(c.jump, "cross_signal_cpu") as cpu:
            c.shared.abi(fixture(), "aarch64")
            self.assertEqual([r.args[1] for r in cpu.call_args_list], ["aarch64"] * 2)
            self.assertRaises(ValueError, c.shared.abi, fixture())
            for field, value in (("abi", "lp64d"), ("pointer_bits", 32), ("little_endian", False)):
                module = fixture()
                module["target"][field] = value
                self.assertRaises(ValueError, c.shared.abi, module, "aarch64")
            for i in (0, 1):
                for field, value in (("result_attributes", ["signext"]), ("variadic", True),
                                     ("param_attributes", [[], ["signext"]] if i == 0 else [["signext"], [], []])):
                    module = fixture()
                    module["functions"][i]["signature"][field] = value
                    self.assertRaises(ValueError, c.shared.abi, module, "aarch64")

    def test_missing_receipt_and_output_refusal(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "new"
            missing = str(out / "absent")
            args = ["test", "--output", str(out), "--jump-asm", missing, "--jumps", missing]
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(c.main(), 1)
                report = (out / "report.json").read_bytes()
                first = json.loads(report)
                self.assertEqual(first["status"], "FAILED")
                self.assertEqual(first["commands"], [])
                self.assertFalse(first["provider_qualified"])
                self.assertFalse(first["machine_body_admitted"])
                self.assertEqual(len(first["failures"]), 1)
                self.assertRaises(SystemExit, c.main)
                self.assertEqual((out / "report.json").read_bytes(), report)

    def test_relocated_helper_guidance(self):
        with patch.object(c.asm, "recheck", side_effect=ValueError("unexpected helpers")):
            with self.assertRaises(ValueError) as raised:
                c.shared.recheck_assembly(Path("jump-asm.json"), reference_required=False)
            self.assertIn("original checkout", str(raised.exception))
            self.assertIn("recapture", str(raised.exception))
            self.assertNotIn("rv64", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
