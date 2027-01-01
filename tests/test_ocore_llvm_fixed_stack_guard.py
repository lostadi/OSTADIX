"""Independent source and SSA checks for one Linux guard over address-exposed storage."""
from copy import deepcopy
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.test_ocore_llvm_symbol_versions import TARGETS
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory

TLS = "linux-elf-static-nonpreemptive-v1"


def source(arch):
    """A guarded C call with an early return path and a shared lifetime end."""
    extension = "signext " if arch == "riscv64" else ""
    body = f"""
module asm ".hidden __stack_chk_fail_local"
module asm "__stack_chk_fail = __stack_chk_fail_local"
define {extension}i32 @guarded(ptr %other) nounwind strictfp sspstrong "stack-protector-buffer-size"="8" {{
  %slot = alloca {{ [3 x i64] }}, align 8
  call void @llvm.lifetime.start.p0(ptr %slot) nounwind strictfp
  %first = call {extension}i32 @visit(ptr %slot) nounwind strictfp
  %done = icmp slt i32 %first, 0
  br i1 %done, label %out, label %again
again:
  %second = call {extension}i32 @visit(ptr %slot) nounwind strictfp
  br label %out
out:
  %value = phi i32 [ %first, %0 ], [ %second, %again ]
  call void @llvm.lifetime.end.p0(ptr %slot) nounwind strictfp
  ret i32 %value
}}
declare void @llvm.lifetime.start.p0(ptr captures(none))
declare hidden {extension}i32 @visit(ptr)
declare void @llvm.lifetime.end.p0(ptr captures(none))
"""
    if extension:
        body += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}\n'
    if arch == "x86_64":
        body += '''!llvm.module.flags = !{!0, !1}
!0 = !{i32 8, !"cf-protection-branch", i32 1}
!1 = !{i32 8, !"cf-protection-return", i32 1}
'''
    return body, arch + "-unknown-linux-gnu", TARGETS[arch][1]


class FixedStackGuardTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def imported(self, unit, tls=TLS):
        return importer.import_module(unit, self.library, expected_sha256=self.library_sha256, tls_profile=tls)

    def test_typed_exposed_storage_all_profiles(self):
        for arch in TARGETS:
            body, triple, layout = source(arch)
            for size, element in ((24, "{ [3 x i64] }"), (8, "i64"), (56, "i8, i32 56")):
                path = self.write(body.replace("{ [3 x i64] }", element), triple, layout)
                for unit in (path, self.bitcode(path)):
                    with self.subTest(arch=arch, size=size, kind=unit.suffix):
                        module, original = self.imported(unit), self.reader.read(unit)
                        expected = dict(profile="linux_glibc_fixed_v1", allocation=1, bytes=size, alignment=8)
                        self.assertEqual(module["stack_protection"], [
                            dict(function="guarded", buffer_size=8, kind="sspstrong", guard=expected)])
                        self.assertEqual(module["provenance"]["linux_stack_guard_function"], "guarded")
                        self.assertEqual(module["elf_module_symbols"], original["fixed_stack_guard"]["program"])
                        self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])

    def test_reject_other_storage_lifetimes_transfers_and_helpers(self):
        body, triple, layout = source("aarch64")
        start = "  call void @llvm.lifetime.start.p0(ptr %slot) nounwind strictfp\n"
        end = start.replace("start.", "end.")
        hidden = 'module asm ".hidden __stack_chk_fail_local"\n'
        assignment = 'module asm "__stack_chk_fail = __stack_chk_fail_local"\n'
        cases = [
            body.replace("3 x i64", "0 x i64"), body.replace("3 x i64", "3 x i8"),
            body.replace("align 8", "align 16"), body.replace('size"="8"', 'size"="4"'),
            body.replace("%slot = alloca", "%also = alloca i64\n  %slot = alloca"),
            body.replace("%slot = alloca", "%unused = icmp eq ptr %other, null\n  %slot = alloca"),
            body.replace("alloca { [3 x i64] }", "alloca i64, i32 %n").replace("ptr %other)", "ptr %other, i32 %n)"),
            body.replace('sspstrong', 'sspstrong "stack-protector-guard"="global"'),
            body + '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"stack-protector-guard", !"global"}\n',
            body.replace("start.p0(ptr %slot)", "start.p0(ptr %other)"),
            body.replace("end.p0(ptr %slot)", "end.p0(ptr %other)"),
            body.replace("alloca {", "alloca inalloca {"),
            body.replace(start, ""), body.replace(end, ""), body.replace(start, start * 2),
            body.replace(end, end + "  %extra = icmp eq ptr %other, null\n"),
            body.replace("@visit(ptr %slot)", "@visit(ptr %other)"),
            body.replace("%first = call", "%first = tail call"),
            body.replace("@visit(ptr %slot)", "%other(ptr %slot)"),
            body.replace(end, '  call void asm sideeffect "", ""()\n' + end),
            body + "declare void @__stack_chk_guard()\n",
            body + "declare void @__stack_chk_fail_local()\n",
            body + "define void @extra() { ret void }\n",
            body + "@object = global i32 0\n",
            body.replace(hidden, ""), body.replace(hidden, hidden * 2),
            body.replace(assignment, ""), body.replace(assignment, assignment * 2),
            body.replace(assignment, assignment.replace("_local", "_other")),
            body.replace(assignment, assignment + 'module asm "other = __stack_chk_fail_local"\n'),
        ]
        for i, changed in enumerate(cases):
            self.assertNotEqual(body, changed)
            self.reject((changed, triple, layout), i)

    def reject(self, contents, case):
        path = self.write(*contents)
        with self.subTest(case=case, checker="importer"), self.assertRaises(importer.ImportFailure):
            self.imported(path)
        with self.subTest(case=case, checker="reader"), self.assertRaises(InventoryMismatch):
            self.reader.read(path)

    def test_exact_platform_profile(self):
        for arch in TARGETS:
            body, triple, layout = source(arch)
            with self.subTest(arch=arch), self.assertRaises(importer.ImportFailure):
                self.imported(self.write(body, triple, layout), None)
            self.reject((body, triple.replace("gnu", "musl"), layout), arch)
            self.reject((body, triple, layout.replace("-S128", "-S64")), arch)
        body, triple, layout = source("riscv64")
        self.reject((body.replace("lp64d", "lp64"), triple, layout), "rv-abi")

    def test_bound_owner_slot_flow_assignment_and_policy(self):
        path = self.write(*source("x86_64"))
        original, module = self.reader.read(path), self.imported(path)

        # The Python importer writes [] and Rust serde omits this empty vector.
        serialized = deepcopy(module)
        for fn in serialized["functions"]:
            self.assertEqual(fn.pop("call_target_constraints"), [])
        check_inventory(original, serialized)
        remove = object()
        for fields, value in (
            ("stack_protection", remove),
            ("provenance.linux_stack_guard_function", remove),
            ("provenance.linux_stack_guard_function", "visit"),
            ("stack_protection.0.guard.allocation", True),
            ("stack_protection.0.guard.bytes", 32),
            ("target.tls_profile", remove),
            ("target.linux_syscall_profile", "linux_user_raw_v1"),
            ("elf_module_symbols.statements.1", remove),
            ("functions.0.entry", False),
            ("functions.0.call_target_constraints", None),
            ("functions.1.call_target_constraints", {}),
            ("functions.1.params.0.ty", module["functions"][1]["signature"]["result"]),
            ("functions.1.params.0.id", False),
            ("functions.1.signature.param_attributes", []),
            ("functions.1.signature.params.0", False),
            ("functions.2.params.0.id", 7),
            ("functions.0.blocks.0.instructions.0.extra", True),
            ("functions.0.blocks.0.instructions.0.result.extra", True),
            ("functions.0.blocks.0.instructions.0.result.id", 0),
            ("functions.0.blocks.0.instructions.0.operation.size", 8),
            ("functions.0.blocks.0.instructions.0.operation.alignment", 16),
            ("functions.0.blocks.0.instructions.1.operation.end", True),
            ("functions.0.blocks.0.instructions.1.operation.pointer.id", 0),
            ("functions.0.blocks.0.instructions.2.operation.args.0.id", 0),
            ("functions.0.blocks.0.terminator.on_true", 1),
        ):
            changed = deepcopy(module)
            row = changed
            *path, field = [int(k) if k.isdecimal() else k for k in fields.split(".")]
            for key in path:
                row = row[key]
            if value is remove:
                row.pop(field)
            else:
                row[field] = value
            with self.subTest(fields=fields), self.assertRaises(InventoryMismatch):
                check_inventory(original, changed)


if __name__ == "__main__":
    unittest.main()
