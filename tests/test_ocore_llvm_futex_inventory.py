"""Independent source-to-SSA controls. No target code is executed."""
import copy
import importlib.util
import unittest
from pathlib import Path

from tests import ocore_llvm_source_inventory as independent
from tests import test_ocore_llvm_import as baseline


LAYOUT = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
CPU = '"target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"'
BODY = r"""
@public = alias i64 (ptr, i32), ptr @wake
define hidden i64 @wake(ptr %word, i32 %mode) #0 {
  %addr = ptrtoint ptr %word to i64
  %mask = and i32 %mode, -2
  %command = xor i32 %mask, 129
  %ret = call i64 asm sideeffect "syscall\0A\09", "={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}"(i64 202, i64 %addr, i32 %command, i32 1, i32 0) #1, !srcloc !0
  ret i64 %ret
}
attributes #0 = { nounwind sspstrong strictfp "stack-protector-buffer-size"="8" CPU }
attributes #1 = { nounwind strictfp }
!0 = !{i64 10, i64 20}
""".replace("CPU", CPU)


class FutexInventoryTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = independent.Reader(cls.library, cls.library_sha256)

    def inventory(self, body):
        path = self.write(body, layout=LAYOUT)
        source = self.reader.read(path)
        module = baseline.importer.import_module(path, library_path=self.library,
            expected_sha256=self.library_sha256, linux_syscall_profile="linux-user-raw-v1")
        independent.check_inventory(source, module)
        return source, module

    def test_nested_syscall_and_barrier_signatures_forbid_storage(self):
        barrier = """
define double @identity(double %x) {
  %r = call double asm sideeffect "", "=w,0"(double %x), !srcloc !0
  ret double %r
}
!0 = distinct !{i16 7, i64 9}
"""
        path = self.write(barrier, "aarch64-unknown-linux-musl", "e-p:64:64-i64:64-f64:64")
        original = self.reader.read(path)
        translated = baseline.importer.import_module(path, library_path=self.library,
                                                     expected_sha256=self.library_sha256)
        for op, src, module in (("fp_register_barrier", original, translated),
                                ("linux_syscall", *self.inventory(BODY))):
            independent.check_inventory(src, module)
            for field, value in (("return_storage", {"param": 0, "ty": 0}),
                                 ("argument_storage", [{"param": 0, "ty": 0, "alignment": 8}])):
                with self.subTest(operation=op, field=field):
                    candidate = copy.deepcopy(module)
                    item, = [i["operation"] for fn in candidate["functions"] for block in fn["blocks"]
                             for i in block["instructions"] if i["operation"]["op"] == op]
                    item["source"]["signature"][field] = value
                    with self.assertRaisesRegex(independent.InventoryMismatch, "ABI storage"):
                        independent.check_inventory(src, candidate)

    def test_void_inline_assembly_has_no_result_to_bind(self):
        body = """
define void @fence() {
  tail call void asm sideeffect "", "~{memory},~{dirflag},~{fpsr},~{flags}"() nounwind, !srcloc !0
  ret void
}
!0 = !{i64 7}
"""
        with self.assertRaisesRegex(independent.InventoryMismatch, "fence: inline assembly .*requires an SSA result"):
            self.reader.read(self.write(body, layout=LAYOUT))

    def test_canonical_and_absent_target_attributes(self):
        self.inventory(BODY)
        self.inventory(BODY.replace(CPU, ""))
        for original, replacement in (("x86-64", "haswell"), ("+x87", "+x87,+avx2"), (CPU, '"target-cpu"="x86-64"')):
            with self.subTest(replacement=replacement), self.assertRaises(independent.InventoryMismatch):
                self.reader.read(self.write(BODY.replace(original, replacement), layout=LAYOUT))
        with self.assertRaises(independent.InventoryMismatch):
            self.reader.read(self.write(BODY, layout=LAYOUT.replace("S128", "S64")))

    def test_unrelated_operands_need_no_synthetic_producers(self):
        body = BODY.replace("ptr %word", "i64 %word").replace("(ptr, i32)", "(i64, i32)")
        body = "\n".join(line for line in body.splitlines() if not line.startswith(("  %addr =", "  %mask =", "  %command =")))
        source, _ = self.inventory(body.replace("i64 %addr", "i64 %word").replace("i32 %command", "i32 %mode"))
        self.assertEqual(source["functions"]["wake"]["linux_syscalls"][0]["futex_inputs"], [])

    def test_rebound_abi_producers_metadata_and_alias(self):
        original, module = self.inventory(BODY)
        helper = Path(__file__).resolve().parents[1] / "src/bin/olangc/native_runtime/source_inventory.py"
        spec = importlib.util.spec_from_file_location("embedded", helper)
        embedded = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(embedded)
        self.assertEqual(original, embedded.Reader(self.library, self.library_sha256).read(self.source))
        self.assertEqual(len(original["functions"]["wake"]["linux_syscalls"][0]["futex_inputs"]), 3)
        edits = {
            "callee": lambda m, f, i, s: m["aliases"][0].update(aliasee="other"),
            "alias offset": lambda m, f, i, s: m["aliases"][0].update(offset=8),
            "null address": lambda m, f, i, s: i[0]["operation"].update(value=dict(kind="null", ty=0)),
            "changed mask": lambda m, f, i, s: i[1]["operation"]["rhs"].update(bits="1"),
            "wait flag": lambda m, f, i, s: i[2]["operation"]["rhs"].update(bits="128"),
            "or": lambda m, f, i, s: i[2]["operation"].update(kind="or"),
            "duplicate result": lambda m, f, i, s: i[1]["result"].update(id=1),
            "missing formal": lambda m, f, i, s: f["params"][1].update(id=99),
            "moved": lambda m, f, i, s: i.insert(0, i.pop(1)),
            "stale position": lambda m, f, i, s: i.insert(0, dict(i[0], result=dict(i[0]["result"], id=99))),
            "negative index": lambda m, f, i, s: s["signature"]["params"].__setitem__(0, -1),
            "bool dialect": lambda m, f, i, s: s.update(dialect=False),
            "float source": lambda m, f, i, s: s["site"].update(source_instruction=3.0),
            "float metadata": lambda m, f, i, s: s["srcloc"]["operands"][0].update(width=64.0),
        }
        for label, edit in edits.items():
            candidate = copy.deepcopy(module)
            fn = candidate["functions"][0]
            inst = fn["blocks"][0]["instructions"]
            edit(candidate, fn, inst, inst[-1]["operation"]["source"])
            for reader in (independent, embedded):
                with self.subTest(label=label, reader=reader.__name__), self.assertRaises(reader.InventoryMismatch):
                    reader.check_inventory(original, candidate)


if __name__ == "__main__":
    unittest.main()
