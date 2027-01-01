"""Offline controls for the real x87 observation driver. No target tools required."""
import copy
import importlib.util
from pathlib import Path
from subprocess import CompletedProcess
from types import SimpleNamespace
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name("compare_x87.py")
SPEC = importlib.util.spec_from_file_location("compare_x87", SCRIPT)
x87 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(x87)


def projection():
    ops = [{"result": {"id": 1, "ty": 0},
            "operation": {"op": "gep", "base": {"kind": "value", "id": 0}, "inbounds": True,
                          "offset": {"kind": "int", "ty": 3, "bits": "16"}}},
           {"result": {"id": 2, "ty": 1},
            "operation": {"op": "load", "pointer": {"kind": "value", "id": 1},
                          "alignment": 16, "volatile": False}}]
    signature = {"params": [0], "result": 1, "abi": "c", "variadic": False, "return_storage": None,
                 "param_attributes": [[]], "result_attributes": [],
                 "argument_storage": [{"param": 0, "ty": 2, "alignment": 16}]}
    fn = {"name": "cimagl", "linkage": "external", "signature": signature,
          "source_abi": {"target_cpu": "x86-64", "target_features": "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"},
          "params": [{"id": 0, "ty": 0}], "entry": 0,
          "blocks": [{"id": 0, "instructions": ops,
                      "terminator": {"op": "return", "value": {"kind": "value", "id": 2}}}]}
    return {
        "format": "ocore-native-module-v1", "provenance": {"input_sha256": "d" * 64},
        "target": {"triple": "x86_64-unknown-linux-musl", "strict_fp_profile": "x87_byval_projection_v1",
                   "pointer_bits": 64, "little_endian": True},
        "functions": [fn], "globals": [], "aliases": [],
        "types": [{"kind": "pointer", "address_space": 0}, {"kind": "float", "bits": 80},
                  {"kind": "struct", "fields": [1, 1], "packed": False}, {"kind": "int", "bits": 64}],
    }


class X87Controls(unittest.TestCase):
    def test_complete_raw_observations(self):
        for mode, swap, digest in (
            ("masked", False, "d01031121623ff4f7aa87436830b11dab4e7b5dfeb4a782102b5a7d78398be9d"),
            ("masked", True, "f968cdab167601e8d7ee3d587726ebc036f8176f65d8592e969a1b8c26cd7b04"),
            ("clear", False, "45204dfa74eb4cd0a79df92e1e5b09d2e10fc2248b8dffe31d82b71c623eba99"),
            ("clear", True, "055020847906062ed5c8d1808ae61f63295d48a29009649addb40b9c14fdbf5b"),
        ):
            raw, count, signaling, errors = x87.oracle(mode, swap)
            self.assertEqual(x87.sha(raw), digest)
            self.assertEqual(len(raw), count * 47)
            self.assertEqual(signaling * 7, count)
            self.assertEqual(errors, count * 27 // 56 if swap else 0)

    def test_signed_zero_signaling_payload_and_machine_state(self):
        raw = x87.oracle("clear", False)[0]
        result = CompletedProcess([], 0, raw, b"observed=18816 errors=0 signaling=2688 unmasked=1\n")
        x87.observe(result, "clear", False)
        # Pair zero is (+0, +0), pair 20 has a signaling NaN in the second slot.
        for pos, mask in [(9, 128), (19, 128), (41 * 47 + 7, 64), (41 * 47 + 10, 1),
                          (20, 1), (31, 1), (33, 128), (34, 1), (38, 1), (46, 1)]:
            with self.subTest(pos=pos), self.assertRaisesRegex(ValueError, "return bits"):
                changed = bytearray(raw)
                changed[pos] ^= mask
                result.stdout = bytes(changed)
                x87.observe(result, "clear", False)
        result.stdout = raw
        result.returncode = 8
        with self.assertRaisesRegex(ValueError, "status"):
            x87.observe(result, "clear", False)
        with self.assertRaisesRegex(ValueError, "counts"):
            x87.observe(result, "clear", True)

    def test_profile_result_and_offsets(self):
        original = projection()
        x87.check_module(original, "d" * 64, "cimagl")
        for path, value in (
            (["target", "strict_fp_profile"], "integer_only_v1"),
            (["target", "triple"], "i686-unknown-linux-musl"),
            (["provenance", "input_sha256"], "e" * 64),
            (["functions", 0, "source_abi", "target_features"], "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,-x87"),
            (["functions", 0, "source_abi", "target_features"], "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87,+soft-float"),
            (["types", 1, "bits"], 64),
            (["types", 2, "fields"], [1]),
            (["functions", 0, "signature", "argument_storage", 0, "alignment"], 8),
            (["functions", 0, "blocks", 0, "instructions", 0, "operation", "offset", "bits"], "0"),
            (["functions", 0, "blocks", 0, "instructions", 1, "operation", "pointer", "id"], 0),
            (["functions", 0, "blocks", 0, "terminator", "value", "id"], 1),
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                module = copy.deepcopy(original)
                item = module
                for key in path[:-1]:
                    item = item[key]
                item[path[-1]] = value
                x87.check_module(module, "d" * 64, "cimagl")

    def test_required_wait(self):
        body = "file format elf64-x86-64\n000 <creall>:\n0: fldt 0x8(%rsp)\n4: wait\n5: retq\n"
        x87.check_code(body, "creall")
        for changed in ("", "nop", "fadd", "fadd\n5: wait"):
            with self.assertRaisesRegex(ValueError, "wait"):
                x87.check_code(body.replace("wait", changed), "creall")

    def test_providers_and_target(self):
        trace = "creall.bc.o: definition of creall\ncimagl.bc.o: definition of cimagl\n"
        elf = ("Class: ELF64\nMachine: Advanced Micro Devices X86-64\nType: EXEC\n"
               "1: FUNC GLOBAL DEFAULT 1 creall\n2: FUNC GLOBAL DEFAULT 1 cimagl\n")
        x87.check_link(trace, elf, "bc")
        for bad, wrong in ((trace, elf.replace("ELF64", "ELF32")), (trace, elf + "  DYNAMIC  0\n"),
                           (trace, elf.replace("cimagl", "creall")), (trace + trace, elf),
                           (trace.replace("creall.bc.o", "libc.a(creall.lo)"), elf)):
            with self.assertRaises(ValueError):
                x87.check_link(bad, wrong, "bc")

    def test_host_guard(self):
        trial = x87.Trial(SimpleNamespace(output=Path("."), tools={}))
        with mock.patch.object(x87.platform, "machine", return_value="aarch64"), self.assertRaisesRegex(
                ValueError, "native x86-64 Linux"):
            trial.prepare()
        self.assertFalse(trial.commands)
        self.assertEqual(trial.summary["status"], "FAILED")


if __name__ == "__main__":
    unittest.main()
