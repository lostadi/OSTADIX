"""Portable controls for the recorder. No generated machine code is executed."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("trace", Path(__file__).with_name("check_glibc_jumps.py"))
trace = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trace)


class TraceControls(unittest.TestCase):
    def test_word_layout(self):
        for case, words in [
            ((True, 0, 1, 3, 1), (1, 0, 1, 1, 0, 1, 2, 1, 1, 1234)),
            ((False, 0, 1, 1, 2), (1, 0, 0, 1, 4294967283, 0, 1, 1, 4294967283, 124)),
            ((False, 1, 2, 3, 0), (0, 0, 0, 0, 0, 0, 3, 1, 0, 4)),
        ]:
            self.assertEqual(struct.unpack("<10I", trace.expected(*case)), words)

    def test_matrix(self):
        data = {(h, m): b"".join(trace.expected(h, m, *case) for case in trace.CASES)
                for h in (False, True) for m in trace.MASKS}
        trace.verify_matrix(data)
        self.assertEqual(len(trace.mismatch_controls(data)), 4)
        for wrong in (data[True, 0], data[False, 4], data[False, 0][:-1]):
            self.assertRaises(ValueError, trace.verify_matrix, {**data, (False, 0): wrong})
        del data[True, 7]
        self.assertRaises(ValueError, trace.verify_matrix, data)

    def test_stops_on_first_observed_difference(self):
        first = trace.expected(False, 0, 0, 0, 0)
        for rc, out, err in ((2, first, b""), (0, first, b"warning"), (0, first[:-1], b"")):
            result = subprocess.CompletedProcess([], rc, out, err)
            with tempfile.TemporaryDirectory() as tmp, patch.object(trace.subprocess, "run", return_value=result):
                image, row = Path(tmp) / "image", {}
                self.assertRaises(ValueError, trace.compare, row, image, [], {}, False, 0, {})
                self.assertEqual((row["cases"], row["case"], row["stderr_hex"]), (0, "000", err.hex()))
                self.assertEqual(image.with_suffix(".bin").read_bytes(), out)

    def test_crossed_or_incomplete_report(self):
        report = dict(schema="ostadix.glibc-jump-probe/v1", status="BLOCKED", selected_units_readmitted=True,
                      failures=[], toolchain={"sha256": "a"*64}, lanes={}, **trace.jump.LIMITS)
        for key, bad in (("status", "GREEN"), ("selected_units_readmitted", 1), ("failures", ["skipped"]),
                         ("provider_qualified", True), ("toolchain", {"sha256": "b"*64})):
            with self.assertRaisesRegex(ValueError, key):
                trace.held({**report, key: bad}, report["toolchain"])
        for extra in (dict(schema="ostadix.glibc-jump-signal-probe/v1"), dict(signal_manifest={})):
            with self.assertRaisesRegex(ValueError, "without --with-sigprocmask"):
                trace.held({**report, **extra}, report["toolchain"])
        modes = {"": "without a profile flag", "-errno": "with --with-errno", "-unwind": "with --with-unwind",
                 "-cleanup": "with --with-cleanup", "-cross-errno": "with --with-cross-errno",
                 "-cross-unwind": "with --with-cross-unwind", "-cross-cleanup": "with --with-cross-cleanup"}
        for actual, hint in modes.items():
            for expected, required in modes.items():
                if actual == expected:
                    continue
                with self.assertRaisesRegex(ValueError, f"o glibc-jumps {required}.*o glibc-jump-trace {hint}"):
                    trace.require_profile({"schema": f"ostadix.glibc-jump{actual}-probe/v1"},
                                          f"ostadix.glibc-jump{expected}-probe/v1")
        with self.assertRaisesRegex(ValueError, "matrix"):
            trace.held(report, report["toolchain"])

    def test_rv64_owner_and_alias_abi(self):
        abi = dict(abi="c", variadic=False, return_storage=None, result_attributes=[], params=[0, 1],
                   result=2, param_attributes=[[], ["signext"]])
        signal = dict(abi, params=[1, 0, 0], result=1, result_attributes=["signext"],
                      param_attributes=[["signext"], [], []])
        module = dict(target=dict(triple="riscv64-unknown-linux-gnu", pointer_bits=64, little_endian=True),
                      types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32), dict(kind="void"),
                             dict(kind="function", signature=dict(abi, param_attributes=[[], []]))],
                      aliases=[dict(aliasee="__libc_siglongjmp", ty=3)],
                      functions=[dict(name=k, signature=deepcopy(abi))
                                 for k in ("__libc_siglongjmp", "_longjmp_unwind", "__longjmp")]
                                + [dict(name="__GI___sigprocmask", signature=signal)])
        trace.check_abi(module, "riscv64")
        for key, value in (("param_attributes", [[], []]), ("params", [False, 1]), ("variadic", True),
                           ("return_storage", 0)):
            broken = deepcopy(module)
            broken["functions"][0]["signature"][key] = value
            self.assertRaises(ValueError, trace.check_abi, broken, "riscv64")
        for index, key, bad in ((0, "address_space", False), (1, "bits", 32.0)):
            broken = deepcopy(module)
            broken["types"][index][key] = bad
            self.assertRaises(ValueError, trace.check_abi, broken, "riscv64")
        for bad in (-1, 0, 4):
            broken = deepcopy(module)
            broken["aliases"][0]["ty"] = bad
            self.assertRaises(ValueError, trace.check_abi, broken, "riscv64")
        module["functions"].pop(2)
        self.assertRaises(ValueError, trace.check_abi, module, "riscv64")

    def test_linked_alias_entries(self):
        data = bytearray(512)
        struct.pack_into("<H", data, 16, 2)
        struct.pack_into("<Q", data, 32, 64)
        struct.pack_into("<HH", data, 54, 56, 2)
        struct.pack_into("<II6Q", data, 64, 1, 5, 0, 0, 0, len(data), len(data), 4096)
        struct.pack_into("<II6Q", data, 120, 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
        rows = [f"{i}: 100 8 FUNC {'LOCAL HIDDEN' if i < 2 else 'WEAK DEFAULT'} 1 {name}"
                for i, name in enumerate(trace.ENTRIES)]
        table = "\n".join([*rows, "5: 120 8 FUNC GLOBAL DEFAULT 1 __sigjmp_save"])
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "image"
            image.write_bytes(data)
            self.assertEqual(len(trace.entries(table, image, False, 0)), 6)
            replaced = table.replace("100 8 FUNC WEAK", "110 8 FUNC GLOBAL", 1)
            trace.entries(replaced, image, False, 1)
            for bad in (replaced, table + "\n" + rows[2], table.replace("2: 100", "2: 104")):
                self.assertRaises(ValueError, trace.entries, bad, image, False, 0)
            self.assertRaises(ValueError, trace.entries, table, image, False, 1)
            self.assertRaises(ValueError, trace.entries, replaced.replace("110", "104"), image, False, 1)


if __name__ == "__main__":
    unittest.main()
