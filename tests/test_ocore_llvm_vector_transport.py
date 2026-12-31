"""Fixed-vector transport through LLVM22 import and independent source checks.

Set OCORE_TEST_LLVM_LIBRARY and OCORE_TEST_LLVM_SHA256 to the selected LLVM
22.1.6 library and digest. These are source controls, not execution evidence.
"""
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from scripts import ocore_llvm_import as importer
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory


ROOT = Path(__file__).resolve().parents[1]
LAYOUTS = {
    "aarch64": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32",
    "x86_64": "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
    "riscv64": "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
}
TRANSPORT = """
define void @transport(ptr %p, ptr %q, float %f, double %d) {
  store <2 x ptr> zeroinitializer, ptr %p, align 8
  %left = insertelement <2 x ptr> poison, ptr %p, i64 0
  %right = insertelement <2 x ptr> undef, ptr %q, i64 1
  %mix = shufflevector <2 x ptr> %left, <2 x ptr> %right, <4 x i32> <i32 3, i32 0, i32 poison, i32 3>
  store <4 x ptr> %mix, ptr %p, align 8
  %fv = insertelement <4 x float> poison, float %f, i64 0
  %fi = bitcast <4 x float> %fv to <4 x i32>
  %splat = shufflevector <4 x i32> %fi, <4 x i32> poison, <4 x i32> zeroinitializer
  %shift = lshr <4 x i32> %splat, <i32 24, i32 16, i32 8, i32 0>
  %bytes = trunc <4 x i32> %shift to <4 x i8>
  store <4 x i8> %bytes, ptr %q, align 1
  %fb = bitcast float %f to <4 x i8>
  store <4 x i8> %fb, ptr %q, align 1
  %dv = insertelement <8 x double> poison, double %d, i32 7
  %di = bitcast <8 x double> %dv to <8 x i64>
  %db = bitcast double %d to <8 x i8>
  store <8 x i8> %db, ptr %q, align 1
  %short = shufflevector <8 x double> %dv, <8 x double> zeroinitializer, <3 x i32> <i32 7, i32 8, i32 7>
  store <3 x double> %short, ptr %q, align 1
  ret void
}
"""


class VectorTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = Path(os.environ["OCORE_TEST_LLVM_LIBRARY"]).resolve()
        cls.pin = os.environ["OCORE_TEST_LLVM_SHA256"]
        if hashlib.sha256(cls.library.read_bytes()).hexdigest() != cls.pin:
            raise AssertionError("LLVM library digest differs")
        if ((ROOT / "src/bin/olangc/native_runtime/source_inventory.py").read_bytes()
                != (ROOT / "tests/ocore_llvm_source_inventory.py").read_bytes()):
            raise AssertionError("independent inventory test and embedded source differ")
        cls.reader = Reader(cls.library, cls.pin)

    def source(self, body, target="aarch64"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "transport.ll"
        text = (f'target triple = "{target}-unknown-linux-gnu"\n'
                f'target datalayout = "{LAYOUTS[target]}"\n' + body + "\n")
        if target == "riscv64":
            text += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}\n'
        path.write_text(text)
        return path

    def imported(self, body=TRANSPORT, target="aarch64"):
        path = self.source(body, target)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        module = importer.import_module(path, self.library, expected_sha256=self.pin)
        original = self.reader.read(path)
        proof = check_inventory(original, module)
        self.assertEqual(module["provenance"]["input_sha256"], digest)
        self.assertEqual(original["source"]["sha256"], digest)
        self.assertEqual(proof["source"]["sha256"], digest)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        return module, original

    def rejected(self, body):
        path = self.source(body)
        with self.assertRaises(importer.ImportFailure) as failure:
            importer.import_module(path, self.library, expected_sha256=self.pin)
        self.assertEqual(failure.exception.stage, "import", str(failure.exception))
        inventory_reason = "no type mapping for LLVM kind 1$" if " x half>" in body else "vector"
        with self.assertRaisesRegex(InventoryMismatch, inventory_reason):
            self.reader.read(path)
        return str(failure.exception)

    def test_shuffles_and_floating_bits_on_all_three_layouts(self):
        for target in LAYOUTS:
            with self.subTest(target=target):
                _, original = self.imported(target=target)
                sites = original["functions"]["transport"]["vector_sites"]
                self.assertEqual(len(sites), 19)
                shuffles = [s["operation"] for s in sites if s["operation"]["op"] == "shuffle_vector"]
                self.assertEqual([s["mask"] for s in shuffles],
                                 [[3, 0, None, 3], [0, 0, 0, 0], [7, 8, 7]])
                self.assertEqual(shuffles[0]["lhs"], {"kind": "value", "id": 4})
                self.assertEqual(shuffles[0]["rhs"], {"kind": "value", "id": 5})
                self.assertEqual(shuffles[1]["rhs"]["kind"], "poison")
                self.assertEqual(shuffles[2]["rhs"]["kind"], "aggregate_zero")
                bitcasts = [s["result_type"] for s in sites if s["operation"].get("kind") == "bitcast"]
                self.assertEqual([(ty["len"], ty["element"]["bits"]) for ty in bitcasts],
                                 [(4, 32), (4, 8), (8, 64), (8, 8)])

    def test_packed_integer_shuffle_retains_repetitions_and_poison(self):
        _, original = self.imported("""
define void @bits(ptr %p) {
  %v = shufflevector <3 x i1> <i1 true, i1 poison, i1 false>, <3 x i1> <i1 false, i1 true, i1 true>,
                     <5 x i32> <i32 5, i32 1, i32 5, i32 poison, i32 0>
  store <5 x i1> %v, ptr %p, align 1
  ret void
}
""")
        shuffle = original["functions"]["bits"]["vector_sites"][0]["operation"]
        self.assertEqual(shuffle["mask"], [5, 1, 5, None, 0])
        self.assertEqual(shuffle["lhs"]["elements"][1]["kind"], "poison")
        self.assertEqual([lane["bits"] for lane in shuffle["rhs"]["elements"]], ["0", "1", "1"])

    def test_inventory_rejects_changed_mask_inputs_cast_and_store(self):
        module, original = self.imported()
        for fault in ("selector", "length", "poison", "bool", "float", "swap", "cast", "store", "missing"):
            with self.subTest(fault=fault):
                mutant = copy.deepcopy(module)
                instructions = mutant["functions"][0]["blocks"][0]["instructions"]
                ops = [item["operation"] for item in instructions]
                shuffle = next(op for op in ops if op["op"] == "shuffle_vector")
                if fault == "selector":
                    shuffle["mask"][0] = 2
                elif fault == "length":
                    shuffle["mask"].pop()
                elif fault == "poison":
                    shuffle["mask"][2] = 0
                elif fault == "bool":
                    shuffle["mask"][1] = False
                elif fault == "float":
                    shuffle["mask"][0] = 3.0
                elif fault == "swap":
                    shuffle["lhs"], shuffle["rhs"] = shuffle["rhs"], shuffle["lhs"]
                elif fault == "cast":
                    next(op for op in ops if op.get("kind") == "bitcast")["kind"] = "fp_to_ui"
                elif fault == "store":
                    ops[-1]["alignment"] = 8
                else:
                    instructions.pop(ops.index(shuffle))
                with self.assertRaisesRegex(InventoryMismatch, "vector"):
                    check_inventory(original, mutant)

    def test_cached_lane_types_do_not_allow_other_operations(self):
        for lane in ("ptr", "float", "double"):
            ty = f"<2 x {lane}>"
            for other in (f"%x = load {ty}, ptr %p", f"%x = freeze {ty} %v",
                          f"%x = extractelement {ty} %v, i32 0", f"store volatile {ty} %v, ptr %p",
                          f"%x = select i1 %flag, {ty} %v, {ty} poison",
                          f"%x = alloca {ty}", f"%x = getelementptr {ty}, ptr %p, i64 1"):
                with self.subTest(lane=lane, operation=other):
                    reason = self.rejected(f"""define void @bad(ptr %p, {lane} %arg, i1 %flag) {{
  %v = insertelement {ty} poison, {lane} %arg, i32 0
  {other}
  ret void
}}""")
                    if "load" in other:
                        self.assertEqual(reason, "fixed vectors require positive length and supported integer lanes i1/i8/i16/i32/i64")

    def test_math_address_spaces_and_explicit_literals_are_rejected(self):
        for other in ("%x = fadd <2 x float> poison, zeroinitializer",
                      "%x = icmp eq <2 x ptr> poison, zeroinitializer",
                      "%x = insertelement <2 x ptr addrspace(1)> poison, ptr addrspace(1) null, i32 0",
                      "%x = insertelement <2 x half> poison, half 1.0, i32 0",
                      "store <2 x ptr> <ptr null, ptr @bad>, ptr %p",
                      "store <2 x float> <float 1.0, float 0.0>, ptr %p",
                      "store <2 x double> <double -0.0, double 0.0>, ptr %p"):
            with self.subTest(operation=other):
                self.rejected(f"define void @bad(ptr %p) {{\n  {other}\n  ret void\n}}")

    def test_unsupported_bitcasts_are_rejected(self):
        for cast in ("<2 x float> poison to <8 x i8>", "<2 x double> poison to <4 x i32>",
                     "<2 x i32> poison to <2 x float>", "<2 x i32> poison to i64",
                     "float 1.0 to <2 x i16>", "double 1.0 to <2 x i32>"):
            with self.subTest(cast=cast):
                self.rejected(f"define void @bad() {{\n  %x = bitcast {cast}\n  ret void\n}}")

    def test_no_abi_or_global_storage_including_nested_lanes(self):
        for lane in ("ptr", "float", "double"):
            ty = f"<2 x {lane}>"
            nested = "{ i64, [2 x " + ty + "] }"
            for body in (f"declare void @f({ty})", f"declare {ty} @f()",
                         f"declare void @f(ptr sret({nested}))", f"declare void @f({nested})",
                         f"@g = global {ty} zeroinitializer", f"@g = external global {nested}",
                         f"@g = global {nested} zeroinitializer"):
                with self.subTest(source=body):
                    self.rejected(body)


if __name__ == "__main__":
    unittest.main()
