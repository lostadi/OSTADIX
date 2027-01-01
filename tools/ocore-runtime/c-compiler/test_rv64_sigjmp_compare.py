"""Offline RV64 sigjmp comparison controls. The live QEMU replay is separate."""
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

SPEC = importlib.util.spec_from_file_location("sigjmp", Path(__file__).with_name("rv64_sigjmp_compare.py"))
c = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(c)
LABELS = dict(_setjmp=0x201c4, setjmp=0x201c8, __sigsetjmp=0x201cc,
              __GI___sigsetjmp=0x201cc, __GI__setjmp=0x201c4, returned=0x20098,
              buffers=0x40000, stack_top=0x51000)


def output(control="original", response=0):
    return b"".join(c.expected(n, LABELS, control, response) for n in range(35))


def fixture():
    def function(name, params, attrs, **kwargs):
        signature = dict(params=params, abi="c", result=1, result_attributes=["signext"],
                         param_attributes=attrs, variadic=False, return_storage=None)
        return dict(name=name, signature=signature, alignment=0, linkage="external",
                    params=[dict(id=i, ty=t) for i, t in enumerate(params)], **kwargs)

    target = dict(triple="riscv64-unknown-linux-gnu", data_layout="e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
                  pointer_bits=64, little_endian=True, abi="lp64d", tls_profile="linux_elf_static_nonpreemptive_v1",
                  atomic_profile=None, strict_fp_profile="integer_only_v1")
    return dict(target=target, types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32)],
                aliases=[], functions=[
                    function(c.NAME, [0, 1], [[], ["signext"]], entry=0, visibility="default", blocks=[dict(id=0)]),
                    function(c.DEST, [1, 0, 0], [["signext"], [], []], entry=None, visibility="hidden", blocks=[])])


class ComparisonTests(unittest.TestCase):
    def test_saved_bytes_and_recorder_state(self):
        masks = (-2147483648, -13, -1, 0, 1, 2, 2147483647)
        for n in range(35):
            route, case = divmod(n, 7)
            called = int((0, 1, masks[case], masks[case], 0)[route] != 0)
            v = c.rv.vector(n, LABELS)
            before = c.rv.initial(n)
            for response in (0, -1):
                success = called and response == 0
                row = c.expected(n, LABELS, "original", response)
                self.assertEqual(row[:16], before[:16])
                self.assertEqual(struct.unpack_from("<26Q", row, 16), (0x20098, *v[6:18], v[2], *v[18:30]))
                self.assertEqual(row[224:228], struct.pack("<I", success))
                self.assertEqual(row[228:232], before[228:232])
                mask = struct.pack("<16Q", *range(16, 0, -1))
                self.assertEqual(row[232:360], mask if success else before[232:360])
                self.assertEqual(row[360:368], struct.pack("<Q", 0x40000 + 640*n + 232) if called else before[360:368])
                self.assertEqual(row[368:384], before[368:384])
                self.assertEqual(struct.unpack_from("<32Q", row, 384), (0, *v[2:6], called, 0, 0, *v[6:30]))

    def test_affected_entries(self):
        # Distinct paths through C.J need independent code checks even when data agrees.
        weak = [*range(7), *range(28, 35)]
        for response in (0, -1):
            for mode in ("original", "zero", "route", "one", "ra", "fs", "tail"):
                changed = c.compare(output(mode, response), LABELS, mode, response)
                self.assertEqual(changed, dict(original=[], zero=weak, route=weak, one=list(range(7, 14)))
                                 .get(mode, list(range(35))))
            self.assertEqual(output("zero", response), output("route", response))

    def test_wrong_bytes_order_length_and_response(self):
        raw = output()
        for data in (raw[1:], raw + b"x", raw[640:] + raw[:640], output("ra"), output(response=-1)):
            self.assertRaises(ValueError, c.compare, data, LABELS, "original", 0)
        for i in range(0, 640, 8):
            data = bytearray(raw)
            data[i] ^= 1
            self.assertRaises(ValueError, c.compare, data, LABELS, "original", 0)
        self.assertRaises(ValueError, c.compare, raw, LABELS, "original", False)
        self.assertRaises(ValueError, c.compare, raw, LABELS, "other", 0)

    def test_call_plt_and_local_rvc(self):
        for producer, size, place, halfwords in (("gcc", 66, 38, {12: 0xe989}),
                                                  ("clang", 54, 22, {12: 0xcd81, 34: 0xa011}),
                                                  ("owned", 336, 194, {})):
            labels = {c.NAME: 0x20000, c.DEST: 0x20400 + place}
            linked = bytearray(size)
            struct.pack_into("<II", linked, place, 0x97, 0x400080e7)
            for at, word in halfwords.items():
                struct.pack_into("<H", linked, at, word)
            c.check_call(linked, bytes(size), producer, labels)
            for offset in (place, place + 4, *halfwords):
                linked[offset] ^= 4
                self.assertRaises(ValueError, c.check_call, linked, bytes(size), producer, labels)
                linked[offset] ^= 4

    def test_load_bounds_and_private_stack(self):
        text = [1, 5, 0, 0x20000, 0, 4096, 4096, 4096]
        stack = [1, 6, 0, 0x50000, 0, 0, 4096, 4096]
        c.check_loads([text, stack], 4096)
        for idx, value in ((1, 7), (1, 14), (2, 1), (2, 8192), (3, 0x50000), (5, 4097),
                           (6, 0), (6, 4000), (7, 0), (7, 4097)):
            bad = text.copy()
            bad[idx] = value
            self.assertRaises(ValueError, c.check_loads, [bad, stack], 4096)
        self.assertRaises(ValueError, c.check_loads, [text], 4096)
        stack[6] -= 1
        self.assertRaises(ValueError, c.check_loads, [text, stack], 4096)

    def test_signed_lp64d_interface(self):
        # CPU feature receipts come from the live Clang action. Isolate signature checks.
        with patch.object(c.jump, "cross_signal_cpu") as cpu:
            c.abi(fixture())
            self.assertEqual(cpu.call_count, 2)
            for i in (0, 1):
                for field, value in (("alignment", 16), ("params", []), ("entry", False),
                                     ("visibility", "protected"), ("blocks", [dict(id=1)])):
                    module = fixture()
                    module["functions"][i][field] = value
                    self.assertRaises(ValueError, c.abi, module)
                for field, value in (("result", True), ("result_attributes", []), ("param_attributes", []),
                                     ("abi", "fast"), ("variadic", True)):
                    module = fixture()
                    module["functions"][i]["signature"][field] = value
                    self.assertRaises(ValueError, c.abi, module)
            module = fixture()
            module["functions"][0]["blocks"] = []
            self.assertRaises(ValueError, c.abi, module)
            module = fixture()
            module["types"][0]["address_space"] = 1
            self.assertRaises(ValueError, c.abi, module)

    def test_pinned_helper_guidance_does_not_hide_other_failures(self):
        with patch.object(c.asm, "recheck", side_effect=ValueError("unexpected helpers")):
            self.assertRaisesRegex(ValueError, "unexpected helpers.*paths.*original checkout.*recapture",
                                   c.recheck_assembly, Path("receipt"))
        with patch.object(c.asm, "recheck", side_effect=ValueError("broken ELF")):
            self.assertRaisesRegex(ValueError, "^broken ELF$", c.recheck_assembly, Path("receipt"))

    def test_missing_receipt_retains_failure_once(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "new"
            missing = str(out / "absent")
            args = ["test", "--output", str(out), "--jump-asm", missing, "--jumps", missing, "--reference", missing]
            with patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(c.main(), 1)
                report = (out / "report.json").read_bytes()
                first = json.loads(report)
                self.assertEqual(first["status"], "FAILED")
                self.assertEqual(first["commands"], [])
                self.assertFalse(first["provider_qualified"])
                self.assertEqual(len(first["failures"]), 1)
                self.assertRaises(SystemExit, c.main)
                self.assertEqual((out / "report.json").read_bytes(), report)


if __name__ == "__main__":
    unittest.main()
