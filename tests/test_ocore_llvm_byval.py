"""Pinned LLVM-C text and bitcode checks for explicit x86-64 argument copies."""

from pathlib import Path
import tempfile
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests import test_ocore_llvm_sret as sret


GNU = baseline.TRIPLES[0]
SLOT = "ptr byval({i64, i64, i64}) align 8"


class LlvmByvalImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = baseline.llvm_library()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ocore-llvm-byval-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.source = self.directory / "input.ll"

    def write(self, body, triple):
        layout = getattr(self, "layout", memory.LAYOUT + ("-f80:128" if triple.startswith("x86_64-") else ""))
        self.source.write_text(f'target triple = "{triple}"\ntarget datalayout = "{layout}"\n' + body)
        return self.source

    bitcode = memory.LlvmMemoryImportTests.bitcode
    function = staticmethod(memory.LlvmMemoryImportTests.function)
    operations = staticmethod(memory.LlvmMemoryImportTests.operations)
    reject_roundtrip = sret.LlvmSretImportTests.reject_roundtrip
    type_shape = staticmethod(sret.LlvmSretImportTests.type_shape)

    def test_definition_declaration_calls_and_ordered_storage(self):
        body = """
%M = type { i64, [3 x i8], ptr }
declare i64 @external(i32 signext, ptr byval(%M) align 8, ptr align 4, ptr byval([3 x i8]) align 16)
define i64 @local(i32 signext %i, ptr byval(%M) align 8 %a, ptr %p, ptr byval([3 x i8]) align 16 %b) {
  %v = load i64, ptr %a, align 8
  store i8 2, ptr %b, align 1
  ret i64 %v
}
define i64 @call_both(ptr %p, ptr %q) {
  %x = call i64 @external(i32 signext 5, ptr byval(%M) align 8 %p, ptr align 4 %q, ptr byval([3 x i8]) align 16 %q)
  %y = call i64 @local(i32 signext 7, ptr byval(%M) align 8 %p, ptr %q, ptr byval([3 x i8]) align 16 %q)
  %sum = add i64 %x, %y
  ret i64 %sum
}
"""
        array = {"kind": "array", "len": 3, "element": {"kind": "int", "bits": 8}}
        pointer = {"kind": "pointer", "address_space": 0}
        struct = {"kind": "struct", "packed": False, "fields": [{"kind": "int", "bits": 64}, array, pointer]}
        for triple in (GNU, "x86_64-pc-linux-musl"):
            for module in baseline.assert_complete_source_pair(self, body, triple):
                sig = self.function(module, "local")["signature"]
                self.assertEqual(sig, self.function(module, "external")["signature"])
                self.assertEqual(sig["param_attributes"], [["signext"], [], [], []])
                self.assertNotIn("return_storage", sig)
                self.assertEqual(len(sig["argument_storage"]), 2)
                for entry, index, alignment, shape in zip(sig["argument_storage"], (1, 3), (8, 16), (struct, array)):
                    self.assertEqual(entry, {"param": index, "ty": entry["ty"], "alignment": alignment})
                    self.assertEqual(module["types"][sig["params"][index]], pointer)
                    self.assertEqual(self.type_shape(module, entry["ty"]), shape)
                caller = self.function(module, "call_both")
                self.assertNotIn("argument_storage", caller["signature"])
                calls = self.operations(caller)[:2]
                self.assertEqual([c["callee"]["name"] for c in calls], ["external", "local"])
                for call in calls:
                    self.assertEqual(call["signature"], sig)
                    self.assertEqual(call["args"][1], {"kind": "value", "id": caller["params"][0]["id"]})
                    self.assertEqual(call["args"][3], {"kind": "value", "id": caller["params"][1]["id"]})
                notes = "\n".join(module["provenance"]["refinements"])
                self.assertIn("24 allocation bytes", notes)
                self.assertIn("3 allocation bytes", notes)
                self.assertIn("erased pointer promise align=4", notes)
                self.assertNotIn("erased pointer promise align=8", notes)
                self.assertNotIn("erased pointer promise align=16", notes)

    def test_packed_and_wide_payloads(self):
        body = """
declare void @packed(ptr byval(<{i1, i17, i64}>) align 8)
declare void @wide(ptr byval([2 x {i128, float, double, x86_fp80}]) align 16)
"""
        for module in baseline.assert_complete_source_pair(self, body, GNU):
            def storage(name):
                entry, = self.function(module, name)["signature"]["argument_storage"]
                self.assertEqual(entry["param"], 0)
                return self.type_shape(module, entry["ty"])
            self.assertEqual(storage("packed"), {"kind": "struct", "packed": True,
                             "fields": [{"kind": "int", "bits": n} for n in (1, 17, 64)]})
            self.assertEqual(storage("wide"), {"kind": "array", "len": 2, "element": {
                "kind": "struct", "packed": False, "fields": [{"kind": "int", "bits": 128},
                    {"kind": "float", "bits": 32}, {"kind": "float", "bits": 64}, {"kind": "float", "bits": 80}]}})

    def test_reject_unsupported_targets_and_storage(self):
        for triple in (*baseline.TRIPLES[1:], "x86_64-unknown-none-elf"):
            self.reject_roundtrip(f"declare void @bad({SLOT})", triple, "byval", "bad")
        for payload in ("i32", "ptr", "{}", "[0 x i8]", "{<2 x i64>}", "[2 x fp128]", "{i128}", "{x86_fp80}"):
            self.reject_roundtrip(f"declare void @bad(ptr byval({payload}) align 8)", GNU, "byval", "bad")
        for suffix in ("", " align 4", " align 32"):
            self.reject_roundtrip(f"declare void @bad(ptr byval([3 x i64]){suffix})", GNU, "byval", "bad")
        self.reject_roundtrip("declare void @bad(ptr byval({ptr addrspace(1)}) align 8)", GNU, "address space", "bad")
        self.reject_roundtrip("declare void @bad(ptr addrspace(1) byval({i64}) align 8)", GNU, "address space", "bad")

    def test_reject_nonordinary_signatures_and_uses(self):
        for body in (
                f"declare void @bad({SLOT}, ...)",
                f"declare fastcc void @bad({SLOT})",
                f"declare void @bad(ptr sret(i8), {SLOT})",
                f"declare {{i64,i64,i64}} @bad({SLOT})",
                f"declare void @bad({SLOT}) returns_twice",
                f"declare void @bad({SLOT})\n@addr = global ptr @bad",
                f"declare void @bad({SLOT})\ndefine void @f() {{ call void @bad({SLOT} @bad)\n ret void }}",
                f"define void @bad({SLOT} %p) {{ ret void }}\n@alias = alias void(ptr), ptr @bad",
                f"define void @bad(ptr %fn, ptr %p) {{ call void %fn({SLOT} %p)\n ret void }}",
                "define void @f(ptr %fn, ptr %p) { call void %fn(ptr %p), !callees !0\n ret void }\n"
                f"declare void @bad({SLOT})\n!0 = !{{ptr @bad}}",
                "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1 immarg)\n"
                f"define void @f(ptr %p) {{ call void @llvm.memset.p0.i64({SLOT} %p, i8 0, i64 24, i1 false)\n ret void }}",
                f"declare void @bad(ptr,...)\ndefine void @f(ptr %p) {{ call void(ptr,...) @bad(ptr %p, {SLOT} %p)\n ret void }}"):
            self.reject_roundtrip(body, GNU)

    def test_reject_missing_mismatched_or_implied_call_storage(self):
        for declaration, call in (
                ("ptr", SLOT), (SLOT, "ptr"), (SLOT, SLOT.replace("8", "16")),
                (SLOT, "ptr byval([3 x i64]) align 8"), (SLOT, "ptr byval({i64,i64,i64})")):
            self.reject_roundtrip(f"declare void @target({declaration})\n"
                                  f"define void @f(ptr %p) {{ call void @target({call} %p)\n ret void }}", GNU, "byval")
        self.reject_roundtrip(f"declare void @target({SLOT}, ptr)\n"
                              f"define void @f(ptr %p) {{ call void @target(ptr %p, {SLOT} %p)\n ret void }}", GNU, "byval")
        self.reject_roundtrip(f"declare void @target({SLOT}, i8 signext)\n"
                              f"define void @f(ptr %p) {{ call void @target({SLOT} %p, i8 1)\n ret void }}", GNU, "byval")

    def test_strict_x87_projection_requires_a_hardware_return_and_exact_source(self):
        self.layout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
        features = "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"
        cpu = '"target-cpu"="x86-64"'
        witness = f'{cpu} "target-features"="{features}"'
        body = """define x86_fp80 @get(ptr byval({x86_fp80, x86_fp80}) align 16 %arg) strictfp FEATURES {
  %next = getelementptr inbounds i8, ptr %arg, i64 16
  %v = load x86_fp80, ptr %next, align 16
  ret x86_fp80 %v
}
""".replace("FEATURES", witness)
        first = body.replace("  %next = getelementptr inbounds i8, ptr %arg, i64 16\n", "").replace("%next", "%arg")
        for valid in (first, body):
            for triple in (GNU, "x86_64-unknown-linux-musl"):
                source = self.write(valid, triple)
                for path in (source, self.bitcode(source)):
                    module = importer.import_module(path, library_path=self.library)
                    self.assertEqual(module["target"]["strict_fp_profile"], "x87_byval_projection_v1")
                    notes = "\n".join(module["provenance"]["refinements"])
                    self.assertIn("FLD and FWAIT", notes)
                    self.assertNotIn("strictfp-integer-v1", notes)
                    self.assertNotIn("no FP/vector", notes)
        for old, new in (
            (cpu, ""), ("x86-64", "haswell"), (witness, cpu),
            ("+x87", "-x87"), ("+x87", "+x87,+soft-float"),
            ("i64 16", "i32 16"), ("i64 16", "i64 0"), ("inbounds ", ""),
            ("i8, ptr %arg, i64 16", "i16, ptr %arg, i64 8"),
            ("load x86_fp80", "load volatile x86_fp80"),
            ("ptr %next, align 16", "ptr %next, align 8"),
            ("ret x86_fp80 %v", "ret x86_fp80 zeroinitializer"),
        ):
            self.reject_roundtrip(body.replace(old, new), GNU)
        self.reject_roundtrip(body + "declare i32 @cold()\n", GNU)
        self.reject_roundtrip(body + "@cold = global i8 0\n", GNU)

        self.layout = self.layout.replace("f80:128", "f80:64")
        self.reject_roundtrip(body, GNU)

    def test_strictfp_integer_only_walks_every_storage_type(self):
        body = """
%S = type {ptr, [2 x {i64, i128}], ptr}
define ptr @target(ptr %p, ptr noundef readonly byval(%S) align 16 captures(none) %s) strictfp {
  %v = load ptr, ptr %s, align 8
  ret ptr %v
}
define ptr @caller(ptr %p) strictfp {
  %v = call ptr @target(ptr %p, ptr byval(%S) align 16 %p) strictfp
  ret ptr %v
}
"""
        for module in baseline.assert_complete_source_pair(self, body, "x86_64-unknown-linux-musl"):
            self.assertEqual(module["target"]["strict_fp_profile"], "integer_only_v1")
            sig = self.function(module, "target")["signature"]
            self.assertEqual(sig, self.operations(self.function(module, "caller"))[0]["signature"])
            entry, = sig["argument_storage"]
            self.assertEqual((entry["param"], entry["alignment"]), (1, 16))
        for kind in ("float", "double", "x86_fp80"):
            self.reject_roundtrip(body.replace("i128", kind), GNU, "strictfp-integer-v1")
        self.reject_roundtrip("declare void @bad(ptr byval([1 x {double}]) align 8)\n"
                              "declare void @other() strictfp", GNU, "strictfp-integer-v1")
        self.reject_roundtrip(body.replace("i128", "<2 x i64>"), GNU, "byval")

    def test_reject_other_strictfp_profiles(self):
        declaration = f"declare void @target({SLOT}) strictfp\n"
        multiply = """
declare double @llvm.experimental.constrained.fmul.f64(double, double, metadata, metadata)
define double @mul(double %x) strictfp {
  %r = call double @llvm.experimental.constrained.fmul.f64(double %x, double %x,
          metadata !"round.dynamic", metadata !"fpexcept.ignore") strictfp
  ret double %r
}
"""
        self.reject_roundtrip(declaration + multiply, GNU, "byval")
        source = self.write(declaration, GNU)
        for path in (source, self.bitcode(source)):
            with self.assertRaisesRegex(importer.ImportFailure, "byval"):
                importer.import_module(path, library_path=self.library, linux_syscall_profile="linux-user-raw-v1")

    def test_reject_special_callers_and_invoke(self):
        declaration = f"declare void @target({SLOT})\n"
        call = f"call void @target({SLOT} %p)"
        self.reject_roundtrip(declaration + f"define void @f(ptr %p) returns_twice {{ {call}\n ret void }}", GNU, "byval")
        self.reject_roundtrip(declaration + f"define void @f(ptr %p) {{ {call} returns_twice\n ret void }}", GNU, "byval")
        strong = 'sspstrong "stack-protector-buffer-size"="8"'
        self.reject_roundtrip(declaration + f"define void @f(ptr %p) {strong} {{ {call}\n ret void }}", GNU, "sspstrong")
        self.reject_roundtrip(f"define void @f({SLOT} %p) {strong} {{ ret void }}", GNU, "sspstrong")
        self.reject_roundtrip(declaration + "declare void @twice() returns_twice\n"
                              f"define void @f(ptr %p) {{ {call}\n call void @twice()\n ret void }}", GNU, "byval")
        personality = "declare i32 @personality(...)\ndefine void @f(ptr %p) personality ptr @personality {\n"
        self.reject_roundtrip(declaration + personality + call + "\n ret void }", GNU, "byval")
        self.reject_roundtrip(declaration + personality + f"invoke void @target({SLOT} %p) to label %done unwind label %catch\n"
                              "done: ret void\ncatch: %lp = landingpad {ptr,i32} cleanup\n resume {ptr,i32} %lp\n}", GNU, "byval")
