"""Independent checks for source protection policies and fixed scalar call storage."""

import copy
import hashlib
import importlib.util
import unittest

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import Reader, check_inventory, InventoryMismatch


STRONG = 'sspstrong "stack-protector-buffer-size"="8"'
CET = """
!llvm.module.flags = !{!0, !1}
!0 = !{i32 8, !"cf-protection-return", i32 1}
!1 = !{i32 8, !"cf-protection-branch", i32 1}
"""
BODY = f"""
declare void @finish(ptr)
define void @save(ptr %p) {STRONG} {{
  call void @finish(ptr %p)
  ret void
}}
"""


class ProtectionInventoryTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    import_ir = baseline.LlvmImportTests.import_ir
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def test_embedded_provider_checker_requires_both_original_policies(self):
        # Execute the asset shipped by olangc even when this test runs alone.
        path = baseline.ROOT / "src/bin/olangc/native_runtime/source_inventory.py"
        spec = importlib.util.spec_from_file_location("embedded_inventory", path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        reader = helper.Reader(self.library, self.library_sha256)
        source = self.write(BODY + CET)
        for path in (source, self.bitcode(source)):
            original = reader.read(path)
            candidate = baseline.importer.import_module(
                path, library_path=self.library, expected_sha256=self.library_sha256)
            helper.check_inventory(original, candidate)
            for key in ("stack_protection", "x86_branch_protection"):
                with self.subTest(format=path.suffix, removed=key):
                    self.assertEqual(original[key], candidate[key])
                    stripped = dict(candidate)
                    del stripped[key]
                    with self.assertRaisesRegex(helper.InventoryMismatch, "original " + key + " changed"):
                        helper.check_inventory(original, stripped)

    def test_unsupported_protection_cannot_hide_behind_rebound_digest(self):
        module = self.import_ir(BODY + CET)
        check_inventory(self.reader.read(self.source), module)
        changes = [(STRONG, "nocf_check " + STRONG),
                   ("@finish(ptr)", "@finish(ptr) nocf_check")]
        for attr in ("nocf_check", '"nocf_check"', "ssp", STRONG, "sspreq"):
            changes.append(("@finish(ptr %p)", "@finish(ptr %p) " + attr))
        for old, new in changes:
            path = self.write(BODY.replace(old, new) + CET)
            for source in (path, self.bitcode(path)):
                with self.subTest(attribute=new, format=source.suffix):
                    changed = copy.deepcopy(module)
                    changed["provenance"]["input_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
                    with self.assertRaisesRegex(InventoryMismatch, "protection override"):
                        check_inventory(self.reader.read(source), changed)

    def test_protected_scalars_and_cold_calls_are_checked_on_each_target(self):
        for triple in baseline.TRIPLES:
            with self.subTest(triple=triple):
                source = self.write(f"""
                    declare i64 @finish(ptr, i1, i32)
                    define i64 @save(ptr %p) {STRONG} {{
                      ret i64 0
                    cold:
                      %r = call i64 @finish(ptr %p, i1 true, i32 1)
                      ret i64 %r
                    }}
                """, triple=triple)
                self.assertEqual(self.reader.read(source)["stack_protection"],
                                 [dict(function="save", kind="sspstrong", buffer_size=8)])
            for ty in ("i65", "float", "<2 x i32>", "{i64, i64}", "ptr addrspace(1)"):
                for body in (f"define void @f({ty} %a) {STRONG} {{ ret void }}",
                             f"define {ty} @f() {STRONG} {{ ret {ty} zeroinitializer }}",
                             f"""declare {ty} @provider()
                                 define void @f() {STRONG} {{
                                   ret void
                                 cold:
                                   %r = call {ty} @provider()
                                   ret void
                                 }}"""):
                    with self.subTest(triple=triple, body=body):
                        with self.assertRaisesRegex(InventoryMismatch, "sspstrong requires scalar"):
                            self.reader.read(self.write(body, triple=triple))

    def test_storage_and_indirect_calls_in_cold_blocks_are_rejected(self):
        for attribute in ("sret(i64)", "byval(i32)", "byref(i32)"):
            for token in ("@save(ptr", "@finish(ptr)", "@finish(ptr %p)"):
                with self.subTest(attribute=attribute, token=token):
                    changed = BODY.replace(token, token.replace("ptr", "ptr " + attribute))
                    changed = changed.replace("  call", "  ret void\ncold:\n  call")
                    with self.assertRaisesRegex(InventoryMismatch, "typed ABI storage"):
                        self.reader.read(self.write(changed))
        for instruction in ("call void %p()", "call i32 @finish(ptr %p)", "%x = alloca i8"):
            with self.subTest(instruction=instruction):
                changed = BODY.replace("call void @finish(ptr %p)", "ret void\ncold:\n  " + instruction)
                with self.assertRaisesRegex(InventoryMismatch, "sspstrong"):
                    self.reader.read(self.write(changed))

    def test_native_storage_cannot_be_added_to_any_signature(self):
        module = self.import_ir(BODY)
        original = self.reader.read(self.source)
        check_inventory(original, module)
        for role in ("save", "finish", "call"):
            for key, value in (("return_storage", {"param": 0, "ty": 0}), ("param_attributes", [["byval"]])):
                with self.subTest(role=role, field=key):
                    changed = copy.deepcopy(module)
                    functions = {f["name"]: f for f in changed["functions"]}
                    call = functions["save"]["blocks"][0]["instructions"][0]["operation"]
                    owner = call if role == "call" else functions[role]
                    owner["signature"][key] = value
                    with self.assertRaisesRegex(InventoryMismatch, "sspstrong .*storage"):
                        check_inventory(original, changed)
