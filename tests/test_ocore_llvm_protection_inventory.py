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

    def test_scalar_minmax_under_strong_policy_retains_operation_and_operands(self):
        for triple in baseline.TRIPLES:
            for family, width in (("smin", 1), ("smax", 9), ("umin", 64), ("umax", 32)):
                ty = f"i{width}"
                intrinsic = f"llvm.{family}.{ty}"
                source = self.write(f"""
                    declare {ty} @{intrinsic}({ty}, {ty})
                    define {ty} @pick({ty} %x) {STRONG} {{
                      %r = tail call {ty} @{intrinsic}({ty} %x, {ty} 1)
                      ret {ty} %r
                    }}
                """, triple=triple)
                for path in (source, self.bitcode(source)):
                    with self.subTest(triple=triple, intrinsic=intrinsic, fmt=path.suffix):
                        original = self.reader.read(path)
                        module = baseline.importer.import_module(
                            path, library_path=self.library, expected_sha256=self.library_sha256)
                        check_inventory(original, module)
                        self.assertEqual(module["stack_protection"],
                                         [dict(function="pick", kind="sspstrong", buffer_size=8)])
                        pick = next(f for f in module["functions"] if f["name"] == "pick")
                        ins, = pick["blocks"][0]["instructions"]
                        op = ins["operation"]
                        self.assertEqual((op["op"], op["kind"]), ("integer_min_max", family))
                        self.assertEqual(op["lhs"]["kind"], "value")
                        self.assertEqual(op["rhs"]["bits"], "1")
                        op["kind"] = "smin" if family != "smin" else "umin"
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, module)
                        op["kind"] = family
                        op["rhs"]["bits"] = "0"
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, module)

    def test_minmax_cannot_change_width_or_gain_an_extra_unused_operation(self):
        for triple in baseline.TRIPLES:
            source = self.write(f"""
                declare i32 @llvm.smin.i32(i32, i32)
                define i64 @choose(i64 %a, i64 %b, i8 %unused) {STRONG} {{
                  %x = trunc i64 %a to i32
                  %y = trunc i64 %b to i32
                  %r = call i32 @llvm.smin.i32(i32 %x, i32 %y)
                  %out = zext i32 %r to i64
                  ret i64 %out
                }}
            """, triple=triple)
            for path in (source, self.bitcode(source)):
                with self.subTest(triple=triple, fmt=path.suffix):
                    original = self.reader.read(path)
                    module = baseline.importer.import_module(
                        path, library_path=self.library, expected_sha256=self.library_sha256)
                    check_inventory(original, module)
                    choose = next(f for f in module["functions"] if f["name"] == "choose")
                    seq = choose["blocks"][0]["instructions"]
                    self.assertEqual(seq[2]["operation"]["op"], "integer_min_max")
                    extra = copy.deepcopy(seq[2])
                    extra["result"]["id"] = seq[-1]["result"]["id"] + 1
                    seq.append(extra)
                    with self.assertRaisesRegex(InventoryMismatch, "unaccounted scalar intrinsic"):
                        check_inventory(original, module)
                    seq.pop()
                    # Preserve SSA identities and change both operand producers
                    # and the result together, leaving a well-typed i8 operation.
                    for ins in seq[:3]:
                        ins["result"]["ty"] = module["types"].index(dict(kind="int", bits=8))
                    with self.assertRaisesRegex(InventoryMismatch, "intrinsic operation"):
                        check_inventory(original, module)

    def test_minmax_accepts_an_invoke_result_only_on_the_normal_edge(self):
        body = """
            declare i32 @llvm.umax.i32(i32, i32)
            declare i32 @personality(i32, i32, i64, ptr, ptr)
            declare i32 @compute(i32)
            define i32 @wrapped(i32 %a) personality ptr @personality {
              %x = invoke i32 @compute(i32 %a) to label %normal unwind label %landing
            normal:
              %v = call i32 @llvm.umax.i32(i32 %x, i32 1)
              ret i32 %v
            landing:
              %e = landingpad {ptr, i32} cleanup
              resume {ptr, i32} %e
            }
        """
        for triple in baseline.TRIPLES:
            with self.subTest(triple=triple):
                module = self.import_ir(body, triple=triple)
                source = self.reader.read(self.source)
                check_inventory(source, module)
                wrapped = next(f for f in module["functions"] if f["name"] == "wrapped")
                entry, normal, _ = wrapped["blocks"]
                op = normal["instructions"][0]["operation"]
                self.assertEqual(op["lhs"]["id"], entry["terminator"]["result"]["id"])
                op["lhs"]["id"] = wrapped["params"][0]["id"]
                with self.assertRaisesRegex(InventoryMismatch, "intrinsic operation"):
                    check_inventory(source, module)
                protected = body.replace("personality ptr", STRONG + " personality ptr")
                with self.assertRaisesRegex(baseline.importer.ImportFailure, "sspstrong"):
                    self.import_ir(protected, triple=triple)
                with self.assertRaisesRegex(InventoryMismatch, "stack protection"):
                    self.reader.read(self.source)

    def test_protected_minmax_does_not_admit_storage_or_other_intrinsics(self):
        body = f"""
            declare i32 @llvm.umax.i32(i32, i32)
            define i32 @pick(i32 %x) {STRONG} {{
              %r = call i32 @llvm.umax.i32(i32 %x, i32 1)
              ret i32 %r
            cold:
              unreachable
            }}
        """
        for triple in baseline.TRIPLES:
            for changed in (body.replace("unreachable", "%p = alloca i8\n unreachable"),
                            body.replace("llvm.umax", "llvm.usub.sat"),
                            body.replace("i32", "i65"),
                            body.replace("i32 1)", 'i32 1) [ "deopt"() ]')):
                path = self.write(changed, triple=triple)
                for source in (path, self.bitcode(path)):
                    with self.subTest(triple=triple, body=changed, fmt=source.suffix):
                        with self.assertRaisesRegex(InventoryMismatch, "sspstrong"):
                            self.reader.read(source)
                        failure = r"llvm\.umax\.i65 requires explicit lowering" if "i65" in changed else "sspstrong"
                        with self.assertRaisesRegex(baseline.importer.ImportFailure, failure):
                            baseline.importer.import_module(
                                source, library_path=self.library, expected_sha256=self.library_sha256)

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
