"""Independently bind x86-64 byval source sites and their typed argument copies."""
import copy
import unittest

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import Reader, check_inventory, InventoryMismatch, X86_LINUX_DATA_LAYOUT


OTHER_LAYOUT = "e-p:64:64-i64:64-i128:128-n8:16:32:64-S128-f80:128"
X87_ABI = '"target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"'
SLOT = "ptr byval({i64, i64, i64}) align 8"
BODY = """
%pair = type { i64, [2 x ptr] }
declare i32 @target(i32, ptr byval(%pair) align 8, ptr byval([3 x i8]) align 16)
define i32 @caller(ptr %p, ptr %q) {
  %x = call i32 @target(i32 7, ptr byval(%pair) align 8 %p, ptr byval([3 x i8]) align 16 %q)
  ret i32 %x
}
"""


class ByvalInventoryTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def versions(self, body, triple=baseline.TRIPLES[0]):
        path = self.write(body, triple, X86_LINUX_DATA_LAYOUT)
        for source in path, self.bitcode(path):
            original = self.reader.read(source)
            module = baseline.importer.import_module(source, library_path=self.library,
                                                     expected_sha256=self.library_sha256)
            yield original, module

    def test_preserve_original_argument_index_type_and_alignment(self):
        for triple in (baseline.TRIPLES[0], "x86_64-pc-linux-musl"):
            for original, module in self.versions(BODY, triple):
                source = original["functions"]
                copies = source["target"]["argument_storage"]
                self.assertEqual(copies, source["caller"]["direct_call_sites"][0]["argument_storage"])
                self.assertNotIn("argument_storage", source["caller"])
                self.assertEqual([(a["param"], a["alignment"]) for a in copies], [(1, 8), (2, 16)])
                self.assertEqual(copies[0]["type"]["fields"][1], {
                    "kind": "array", "len": 2, "element": {"kind": "pointer", "address_space": 0}})
                report = check_inventory(original, module)
                self.assertEqual(report["mappings"]["argument_storage"],
                                 [{"function": "target", "arguments": copies}])
                self.assertFalse(report["executable_semantics_qualified"])

    def test_reject_missing_stale_and_reordered_sites(self):
        for original, module in self.versions(BODY):
            for callee in (True, False):
                for change in ("omit", "empty", "reverse", "type", "param", "align", "extra", "sret"):
                    with self.subTest(callee=callee, change=change):
                        mutant = copy.deepcopy(module)
                        target, caller = mutant["functions"]
                        call = caller["blocks"][0]["instructions"][0]["operation"]
                        sig = (target if callee else call)["signature"]
                        entries = sig["argument_storage"]
                        if change == "omit":
                            del sig["argument_storage"]
                        elif change == "empty":
                            entries.clear()
                        elif change == "reverse":
                            entries.reverse()
                        elif change == "type":
                            entries[0]["ty"] = entries[1]["ty"]
                        elif change == "param":
                            entries[0]["param"] = True
                        elif change == "align":
                            entries[0]["alignment"] = 16
                        elif change == "extra":
                            entries[0]["address_space"] = 0
                        else:
                            sig["return_storage"] = {"param": 1, "ty": entries[0]["ty"]}
                        with self.assertRaises(InventoryMismatch):
                            check_inventory(original, mutant)

    def test_reject_unmatched_call_and_declaration_and_other_source_profiles(self):
        declaration = f"declare void @target({SLOT})\n"
        for body in (
                declaration + "@addr = global ptr @target",
                f"declare void @target({SLOT}, ...)",
                f"declare fastcc void @target({SLOT})",
                f"declare void @target(ptr sret(i64), {SLOT})",
                declaration + "define void @call(ptr %p) { call void @target(ptr %p)\n ret void }",
                "declare void @target(ptr)\n" + f"define void @call(ptr %p) {{ call void @target({SLOT} %p)\n ret void }}",
                f"define void @call(ptr %p, ptr %fn) {{ call void %fn({SLOT} %p)\n ret void }}",
                declaration + "define void @call(ptr %fn, ptr %p) { call void %fn(ptr %p), !callees !0\n"
                " ret void }\n!0 = !{ptr @target}",
                "%A = type {i64}\n%B = type {i64}\ndeclare void @target(ptr byval(%A) align 8)\n"
                "define void @call(ptr %p) { call void @target(ptr byval(%B) align 8 %p)\n ret void }",
                declaration + f"define void @call(ptr %p) returns_twice {{ call void @target({SLOT} %p)\n ret void }}",
                "declare void @target(ptr byval([4 x i8]))",
                "declare void @target(ptr byval({i128}) align 8)",
                "declare void @target(ptr byval({<2 x i64>}) align 16)",
                "declare void @target(ptr byval({}) align 16)",
                "declare void @target(ptr byval({ptr addrspace(1)}) align 16)",
                "declare void @target(ptr byval([1 x {double}]) align 8)\ndeclare void @other() strictfp"):
            with self.subTest(body=body):
                path = self.write(body, layout=X86_LINUX_DATA_LAYOUT)
                for version in (path, self.bitcode(path)):
                    with self.assertRaises(InventoryMismatch):
                        self.reader.read(version)
        for triple in (*baseline.TRIPLES[1:], "x86_64-unknown-none-elf"):
            with self.subTest(triple=triple), self.assertRaises(InventoryMismatch):
                self.reader.read(self.write(declaration, triple, X86_LINUX_DATA_LAYOUT))

    def test_reject_changed_nested_types_and_unwitnessed_storage(self):
        for original, module in self.versions(BODY):
            for change in ("packing", "substitution", "internal_alias", "artificial"):
                mutant = copy.deepcopy(module)
                target, caller = mutant["functions"]
                call = caller["blocks"][0]["instructions"][0]["operation"]
                argument = call["signature"]["argument_storage"][0]
                payload = mutant["types"][argument["ty"]]
                if change == "packing":
                    payload["packed"] = True
                elif change == "substitution":
                    payload["fields"].reverse()
                elif change == "internal_alias":
                    argument["ty"] = len(mutant["types"])
                    mutant["types"].append(copy.deepcopy(payload))
                else:
                    caller["signature"]["argument_storage"] = [argument]
                with self.subTest(change=change), self.assertRaises(InventoryMismatch):
                    check_inventory(original, mutant)

    def test_x87_projection_source_is_one_exact_chain(self):
        pair = "{x86_fp80, x86_fp80}"
        header = f"define x86_fp80 @part(ptr byval({pair}) align 16 %p) strictfp {X87_ABI} {{\n"
        address = "%q = getelementptr inbounds nuw i8, ptr %p, i64 16\n"
        load = "%v = load x86_fp80, ptr %q, align 16\n"
        end = "ret x86_fp80 %v\n}\n"
        second = header + address + load + end
        first = header + load.replace("%q", "%p") + end
        for offset, body in ((0, first), (16, second)):
            path = self.write(body, layout=X86_LINUX_DATA_LAYOUT)
            for version in (path, self.bitcode(path)):
                source = self.reader.read(version)
                self.assertEqual(source["x87_byval_projection"], {"function": "part", "offset": offset})

        path = self.write(second, layout=OTHER_LAYOUT)
        for version in (path, self.bitcode(path)):
            with self.assertRaises(InventoryMismatch):
                self.reader.read(version)

        for body in (
                second.replace(X87_ABI, ""), second.replace(X87_ABI, '"target-cpu"="x86-64"'),
                second.replace("x86-64", "haswell"), second.replace("+x87", "-x87"),
                second.replace("+x87", "+x87,+soft-float"),
                second.replace("strictfp", 'strictfp "use-soft-float"="true"'),
                second.replace("inbounds nuw ", ""), second.replace("i64 16", "i32 16"),
                second.replace("i64 16", "i64 0"), second.replace("i64 16", "i64 32"),
                second.replace("i8, ptr %p, i64 16", "x86_fp80, ptr %p, i64 1"),
                second.replace("load x86_fp80", "load volatile x86_fp80"),
                second.replace("%q, align 16", "%q, align 8"),
                second.replace("ptr %q, align", "ptr %p, align"),
                second.replace("ret x86_fp80 %v", "ret x86_fp80 undef"),
                second.replace("ret ", "%other = fneg x86_fp80 %v\nret "),
                second.replace("strictfp", "strictfp sanitize_address"),
                second.replace("strictfp", 'strictfp "instrument-function-entry"="trace"'),
                second.replace(pair, f"<{pair}>"), f"%pair = type {pair}\n" + second.replace(pair, "%pair"),
                f"%0 = type {pair}\n" + second.replace(pair, "%0"),
                "$part = comdat any\n" + second.replace(X87_ABI, X87_ABI + " comdat"),
                second + "@copy = alias x86_fp80 (ptr), ptr @part",
                second.replace(end, "br label %exit\nexit:\n" + end),
                second + "declare void @other()", second + "@x = global i32 1"):
            with self.subTest(body=body):
                path = self.write(body, layout=X86_LINUX_DATA_LAYOUT)
                for version in (path, self.bitcode(path)):
                    with self.assertRaises(InventoryMismatch):
                        self.reader.read(version)

    def test_x87_projection_preserves_offset_and_return(self):
        body = """define x86_fp80 @part(ptr byval({x86_fp80, x86_fp80}) align 16 %p) strictfp {
  %q = getelementptr inbounds i8, ptr %p, i64 16
  %v = load x86_fp80, ptr %q, align 16
  ret x86_fp80 %v
}""".replace("strictfp", "strictfp " + X87_ABI)
        for original, module in self.versions(body, "x86_64-unknown-linux-musl"):
            check_inventory(original, module)
            bad = dict(module, target=dict(module["target"], data_layout=OTHER_LAYOUT))
            for facts in (original, dict(original, data_layout=OTHER_LAYOUT)):
                with self.assertRaises(InventoryMismatch):
                    check_inventory(facts, bad)
            for mismatch in (None, {"target_cpu": "x86-64"},
                             {"target_cpu": "x86-64", "target_features": "-x87"}):
                bad = copy.deepcopy(module)
                bad["functions"][0]["source_abi"] = mismatch
                altered = copy.deepcopy(original)
                altered["functions"]["part"]["source_abi"] = mismatch
                for facts in (original, altered):
                    with self.subTest(witness=mismatch), self.assertRaises(InventoryMismatch):
                        check_inventory(facts, bad)
            for change in ("profile", "entry", "offset", "base", "inbounds", "load", "volatile",
                           "alignment", "extra", "return", "annotation"):
                bad = copy.deepcopy(module)
                fn = bad["functions"][0]
                block = fn["blocks"][0]
                gep, load = (row["operation"] for row in block["instructions"])
                if change == "profile":
                    bad["target"]["strict_fp_profile"] = "integer_only_v1"
                elif change == "entry":
                    fn["entry"] = 1
                elif change == "offset":
                    gep["offset"]["bits"] = "0"
                elif change == "base":
                    gep["base"]["id"] = 1
                elif change == "inbounds":
                    gep["inbounds"] = False
                elif change == "load":
                    load["pointer"]["id"] = 0
                elif change == "volatile":
                    load["volatile"] = True
                elif change == "alignment":
                    load["alignment"] = 8
                elif change == "extra":
                    block["instructions"].append(block["instructions"][-1])
                elif change == "return":
                    block["terminator"]["value"]["id"] = 1
                else:
                    fn["exception_handling"] = {"kind": "unexpected"}
                with self.subTest(change=change), self.assertRaises(InventoryMismatch):
                    check_inventory(original, bad)

    def test_one_inert_realization_preserves_each_strict_byval_shape(self):
        integer = "define void @take(ptr byval({i128, [2 x ptr]}) align 16 %p) strictfp { ret void }"
        projection = "define x86_fp80 @part(ptr byval({x86_fp80, x86_fp80}) align 16 %p) strictfp " + X87_ABI
        first = projection + " { %v = load x86_fp80, ptr %p, align 16\n ret x86_fp80 %v }"
        second = first.replace("%v = load x86_fp80, ptr %p", "%q = getelementptr inbounds i8, ptr %p, i64 16\n"
                                                          " %v = load x86_fp80, ptr %q")
        options = (("tls_profile", "linux-elf-static-nonpreemptive-v1"), ("atomic_profile", "coherent-ram-v1"))
        for body in (first, second, integer):
            path = self.write(body, "x86_64-unknown-linux-musl", X86_LINUX_DATA_LAYOUT)
            for version in (path, self.bitcode(path)):
                source = self.reader.read(version)
                kwargs = dict(library_path=self.library, expected_sha256=self.library_sha256)
                default = baseline.importer.import_module(version, **kwargs)
                check_inventory(source, default)
                for key, option in options:
                    module = baseline.importer.import_module(version, **kwargs, **{key: option})
                    self.assertFalse(check_inventory(source, module)["executable_semantics_qualified"])
                    self.assertEqual(default["functions"], module["functions"])
                    self.assertEqual(module["target"], dict(default["target"], **{key: option.replace("-", "_")}))
                    for change in ("unknown", "both", "wide", "syscall", "strict", "marker", "limits",
                                   "alias", "scope", "source", "asm", "count", "insert", "target", "width"):
                        facts = copy.deepcopy(source)
                        bad = copy.deepcopy(module)
                        target = bad["target"]
                        if change == "unknown":
                            target[key] = "future"
                        elif change == "both":
                            target.update({k: v.replace("-", "_") for k, v in options})
                        elif change == "wide":
                            target["wide_volatile_profile"] = "ordinary_ram_split_v1"
                        elif change == "syscall":
                            target["linux_syscall_profile"] = "linux_user_raw_v1"
                        elif change == "strict":
                            del target["strict_fp_profile"]
                        elif change == "marker":
                            bad["provenance"] = default["provenance"]
                        elif change == "limits":
                            notes = bad["provenance"]["refinements"]
                            notes[:] = [s.split(";")[0] if s.startswith("explicit ") else s for s in notes]
                        elif change == "alias":
                            bad["initial_exec_tls_aliases"] = ["extra"]
                        elif change == "scope":
                            bad["atomic_sync_scopes"] = [{"id": 0, "name": []}]
                        elif change == "source":
                            del facts["byval_profile_use"]
                        elif change == "asm":
                            facts["byval_profile_use"]["inline_assembly"] = 1
                        elif change == "count":
                            facts["byval_profile_use"]["atomic_instructions"] = False
                        elif change == "insert":
                            op = "thread_pointer" if key == "tls_profile" else "atomic_load"
                            bad["functions"][0]["blocks"][0]["instructions"].append({"operation": {"op": op}})
                        elif change == "target":
                            target["extra"] = 1
                        else:
                            target["pointer_bits"] = 64.0
                        with self.subTest(change=change, profile=key, source=body), self.assertRaises(InventoryMismatch):
                            check_inventory(facts, bad)

    def test_byval_rejects_real_uses_in_siblings_and_global_storage(self):
        body = "define void @take(ptr byval({i128, [2 x ptr]}) align 16 %p) strictfp { ret void }\n"
        for instruction in ("%v = load atomic i32, ptr %p seq_cst, align 4",
                            "store atomic i32 1, ptr %p seq_cst, align 4", "fence seq_cst",
                            "%v = atomicrmw add ptr %p, i32 1 seq_cst",
                            "%v = cmpxchg ptr %p, i32 1, i32 2 seq_cst seq_cst", None):
            if instruction:
                sibling = f"define void @cold(ptr %p) {{ {instruction}\n ret void }}"
                option = {"atomic_profile": "coherent-ram-v1"}
            else:
                sibling = "@tls = thread_local(initialexec) global i32 0, align 4"
                option = {"tls_profile": "linux-elf-static-nonpreemptive-v1"}
            path = self.write(body + sibling, "x86_64-unknown-linux-musl", X86_LINUX_DATA_LAYOUT)
            for version in (path, self.bitcode(path)):
                source = self.reader.read(version)
                module = baseline.importer.import_module(version, library_path=self.library,
                                                         expected_sha256=self.library_sha256, **option)
                self.assertEqual(source["byval_profile_use"]["atomic_instructions"], int(bool(instruction)))
                with self.subTest(original=instruction), self.assertRaisesRegex(InventoryMismatch, "byval target"):
                    check_inventory(source, module)
                if instruction:
                    module["atomic_sync_scopes"] = []
                    module["functions"][1]["blocks"][0]["instructions"].clear()
                else:
                    module["globals"].clear()
                with self.subTest(omitted=instruction), self.assertRaisesRegex(InventoryMismatch, "byval target"):
                    check_inventory(source, module)

    def test_integer_only_and_original_profile_required(self):
        body = "define void @take(ptr byval({i128, [2 x ptr]}) align 16 %p) strictfp { ret void }"
        for original, module in self.versions(body, "x86_64-unknown-linux-musl"):
            self.assertEqual(module["target"]["strict_fp_profile"], "integer_only_v1")
            check_inventory(original, module)
            for extra in ({"linux_syscall_profile": "linux_user_raw_v1"}, {"abi": "lp64d"},
                          {"strict_fp_profile": "scalar_dynamic_mul_v1"}):
                with self.subTest(extra=extra), self.assertRaises(InventoryMismatch):
                    check_inventory(original, dict(module, target=dict(module["target"], **extra)))


if __name__ == "__main__":
    unittest.main()
