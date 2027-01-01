"""Guarded LP64 signal-mask source checks only. No target operations execute."""
from pathlib import Path
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory
from tests.test_ocore_llvm_symbol_versions import TARGETS
from tests.test_ocore_llvm_protection_inventory import FRAME_RV_FEATURES


# Small LLVM controls with independent register spellings and SSA names.
# The full glibc build, original-source evidence and providers are separate gates.
CALLS = {
    "x86_64": r'"syscall\0A\09", "={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}"(i64 14, i32 %how, i64 %new, i64 %old, i32 8)',
    "aarch64": r'"svc\090\09// syscall SYS_ify(rt_sigprocmask)", "={x0},{x8},{x0},{x1},{x2},{x3},~{memory}"(i64 135, i64 %mode, i64 %new, i64 %old, i64 8)',
    "riscv64": r'"scall\0A\09", "={x10},{x17},{x11},{x12},{x13},{x10},~{memory}"(i64 135, i64 %new, i64 %old, i64 8, i64 %mode)',
}


def source(arch):
    old, layout = TARGETS[arch]
    cpu, features = {
        "x86_64": ("x86-64", "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"),
        "aarch64": ("generic", "+fp-armv8,+neon,+outline-atomics,+v8a,-fmv"),
        "riscv64": ("generic-rv64", FRAME_RV_FEATURES),
    }[arch]
    extension = "signext " if arch == "riscv64" else ""
    casts = ["%old = ptrtoint ptr %out to i64", "%new = ptrtoint ptr %chosen to i64"]
    if arch != "x86_64":
        casts.append("%mode = sext i32 %how to i64")
    if extension:
        casts.reverse()
    conversions = "\n  ".join(casts)
    body = f"""
module asm ".hidden __stack_chk_fail_local"
module asm "__stack_chk_fail = __stack_chk_fail_local"
module asm ".symver current,mask@@GLIBC_2.32"
module asm ".symver previous,mask@GLIBC_{old}"
@current = alias i32 (i32, ptr, ptr), ptr @entry
@previous = alias i32 (i32, ptr, ptr), ptr @current
define hidden {extension}i32 @entry(i32 {extension}%how, ptr %input, ptr %out) #0 {{
start:
  %slot = alloca {{ [16 x i64] }}, align 8
  call void @llvm.lifetime.start.p0(ptr %slot) #1
  %absent = icmp eq ptr %input, null
  br i1 %absent, label %join, label %inspect
inspect:
  %word = load i64, ptr %input, align 8
  %mask = and i64 %word, 6442450944
  %clear = icmp eq i64 %mask, 0
  br i1 %clear, label %join, label %copy
copy:
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %slot, ptr align 8 %input, i64 128, i1 false) #1
  %word2 = load i64, ptr %slot, align 8
  %filtered = and i64 %word2, -6442450945
  store i64 %filtered, ptr %slot, align 8
  br label %join
join:
  %chosen = phi ptr [ %slot, %copy ], [ %input, %inspect ], [ null, %start ]
  {conversions}
  %raw = call i64 asm sideeffect {CALLS[arch]} #1, !srcloc !1
  %status = trunc i64 %raw to i32
  %failed = icmp ugt i32 %status, -4096
  %error = sub nsw i32 0, %status
  %value = select i1 %failed, i32 %error, i32 0
  call void @llvm.lifetime.end.p0(ptr %slot) #1
  ret i32 %value
}}
declare void @llvm.lifetime.start.p0(ptr captures(none))
declare void @llvm.lifetime.end.p0(ptr captures(none))
declare void @llvm.memcpy.p0.p0.i64(ptr noalias writeonly captures(none), ptr noalias readonly captures(none), i64, i1 immarg)
attributes #0 = {{ nounwind strictfp sspstrong "stack-protector-buffer-size"="8" "target-cpu"="{cpu}" "target-features"="{features}" }}
attributes #1 = {{ nounwind strictfp }}
!1 = !{{i64 10, i64 42}}
"""
    if extension:
        body += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}\n'
    return body, arch + "-unknown-linux-gnu", layout


class SigmaskInventoryTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def checked(self, path):
        inventory = self.reader.read(path)
        module = importer.import_module(path, self.library, expected_sha256=self.library_sha256,
                                        tls_profile="linux-elf-static-nonpreemptive-v1",
                                        linux_syscall_profile="linux-user-raw-v1")
        proof = check_inventory(inventory, module)
        self.assertIs(proof["provider_resolution_complete"], False)
        self.assertIs(proof["executable_semantics_qualified"], False)
        return inventory, module

    def test_source_order_and_linux_argument_registers(self):
        embedded = Path(__file__).resolve().parents[1] / "src/bin/olangc/native_runtime/source_inventory.py"
        self.assertEqual(embedded.read_bytes(), Path(__file__).with_name("ocore_llvm_source_inventory.py").read_bytes())
        for arch in TARGETS:
            path = self.write(*source(arch))
            for unit in (path, self.bitcode(path)):
                with self.subTest(arch=arch, kind=unit.suffix):
                    inventory, module = self.checked(unit)
                    site, = inventory["functions"]["entry"]["linux_syscalls"]
                    self.assertNotIn("futex_inputs", site)
                    op, = [i["operation"] for i in module["functions"][0]["blocks"][3]["instructions"]
                           if i["operation"]["op"] == "linux_syscall"]
                    self.assertEqual(op["source"]["constraints"], site["constraints"])
                    self.assertEqual(op["arguments"][3]["bits"], "8")
                    order = (4, 1, 2) if arch == "riscv64" else (1, 2, 3)
                    self.assertEqual(op["arguments"][:3], [site["args"][i] for i in order])

    def test_original_shape_changes_are_rejected(self):
        cases = [
            ("sspstrong ", ""), ("__stack_chk_fail =", "other ="), ("@@GLIBC_2.32", "@GLIBC_2.32"),
            ("16 x i64", "15 x i64"), ("icmp eq ptr", "icmp ne ptr"), ("6442450944", "6442450945"),
            ("align 8 %input", "align 4 %input"), ("align 8 %input", "align 8 %out"),
            ("i64 128", "i64 120"), ("i1 false", "i1 true"), ("store i64 %filtered", "store i64 %word2"),
            ("%slot, %copy", "%input, %copy"), ("ptrtoint ptr %chosen", "ptrtoint ptr %out"),
            ("i64 %new, i64 %old", "i64 %old, i64 %new"), ("i64 %new, i64 %old", "i64 0, i64 %old"),
            ("asm sideeffect", "asm"), ("-4096", "-4095"), ("sub nsw", "sub"), ("ret i32 %value", "ret i32 %error"),
        ]
        for arch in TARGETS:
            body, triple, layout = source(arch)
            changes = list(cases)
            if arch == "x86_64":
                changes += [("i64 14", "i64 15"), ("i32 8)", "i64 8)")]
            else:
                changes += [("i64 135", "i64 134"), ("i64 8", "i64 16")]
            if arch == "riscv64":
                changes += [("{x11},{x12}", "{x12},{x11}"), ("lp64d", "lp64"), ("signext ", "")]
            for old, new in changes:
                self.assertIn(old, body)
                with self.subTest(arch=arch, change=(old, new)), self.assertRaises(InventoryMismatch):
                    self.reader.read(self.write(body.replace(old, new), triple, layout))

    def test_changed_translation(self):
        def mutations(m, blocks, op):
            yield m["target"], "linux_syscall_profile", None
            yield m["target"], "strict_fp_profile", "integer_only_v1"
            yield m["target"], "tls_profile", None
            yield m["stack_protection"][0]["guard"], "bytes", 120
            yield m["aliases"][1], "aliasee", "current"
            yield m["functions"][0]["signature"], "return_storage", {}
            yield op["source"]["signature"], "return_storage", {"alignment": 8}
            yield m["types"][m["aliases"][0]["ty"]]["signature"], "abi", "fastcc"
            yield m["types"][m["functions"][0]["signature"]["result"]], "bits", 32.0
            yield m["elf_module_symbols"]["statements"][-1]["operation"], "version", "GLIBC_2.99"
            yield m["functions"][0]["params"][0], "id", False
            yield blocks[0]["instructions"][0]["operation"], "alignment", 4
            yield blocks[0]["terminator"]["condition"], "id", 7
            yield blocks[1]["instructions"][1]["operation"]["rhs"], "bits", "1"
            transfer = blocks[2]["instructions"]
            yield transfer[0]["operation"]["source"], "id", 2
            yield transfer[1]["operation"]["pointer"], "id", 1
            yield transfer[2]["operation"], "flags", ["nsw"]
            yield transfer[3]["operation"]["pointer"], "id", 2
            tail = blocks[3]["instructions"]
            yield tail[0]["operation"]["incoming"][0]["value"], "id", 1
            yield tail[2]["operation"]["value"], "id", 2
            yield op, "arguments", op["arguments"][1:] + op["arguments"][:1]
            yield op["number"], "bits", "234"
            yield op["source"], "side_effects", 1
            yield op["source"]["signature"], "return_storage", {}
            yield op["source"]["signature"]["params"], 1, -1
            yield op["source"]["constraints"], 1, 0
            yield op["source"]["site"], "source_instruction", 0
            yield op["source"]["srcloc"]["operands"][0], "bits", "42"
            yield tail[-5]["result"], "id", 3
            yield tail[-4]["operation"], "predicate", "sgt"
            yield tail[-3]["operation"], "flags", []
            yield tail[-2]["operation"]["condition"], "id", 7
            yield tail[-1]["operation"], "end", False
            yield blocks[-1]["terminator"]["value"], "id", 0

        for arch in TARGETS:
            inventory, module = self.checked(self.write(*source(arch)))
            blocks = module["functions"][0]["blocks"]
            syscall = blocks[3]["instructions"][-6]["operation"]
            for index, (item, key, replacement) in enumerate(mutations(module, blocks, syscall)):
                previous = item[key] if isinstance(item, list) else item.get(key)
                item[key] = replacement
                with self.subTest(arch=arch, change=index, key=key), self.assertRaises(InventoryMismatch):
                    check_inventory(inventory, module)
                if previous is None:
                    del item[key]
                else:
                    item[key] = previous
            check_inventory(inventory, module)
