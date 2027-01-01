"""Protected Linux callbacks retain the precise loop and an unresolved dynamic target."""
from copy import deepcopy
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory
from tests.test_ocore_llvm_protection_inventory import CALLBACK, CET, STRONG
from tests.test_ocore_llvm_thread_pointer import TLS, source as thread_pointer_source


def source(rv):
    """Combine the same callback loop with each canonical Linux thread-register contract."""
    tp, triple, layout = thread_pointer_source(rv)
    read = tp.split("#0 {\n", 1)[1].split("  ret ptr", 1)[0].replace("%p", "%tp")
    body = CALLBACK.removesuffix(CET).replace(f"nounwind strictfp {STRONG}", "#0")
    body = body.replace("entry:\n", "entry:\n" + read)
    return body + tp.split("}\n", 1)[1], triple, layout


class LinuxRecordCallbackTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def imported(self, path, tls=TLS):
        return importer.import_module(path, self.library, expected_sha256=self.library_sha256, tls_profile=tls)

    def test_typed_dispatch_and_post_call_load(self):
        for rv in (False, True):
            path = self.write(*source(rv))
            for src in (path, self.bitcode(path)):
                with self.subTest(rv=rv, kind=src.suffix):
                    module, original = self.imported(src), self.reader.read(src)
                    n = 4 if rv else 3
                    profile = ("riscv64" if rv else "aarch64") + "_linux_record_callback_v1"
                    site = dict(function="walk", block=2, source_instruction=3)
                    expected = [dict(profile=profile, site=site, instruction=3, record=n, callee=n + 1,
                                     argument_address=n + 2, argument=n + 3, next_address=n + 4, next=n + 5)]
                    self.assertEqual(module["provenance"]["linux_record_callbacks"], expected)
                    self.assertEqual(original["linux_record_callbacks"], expected)
                    self.assertNotIn("x86_record_callbacks", module["provenance"])
                    self.assertNotIn("x86_branch_protection", module)
                    self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])
                    owner = module["functions"][0]
                    call = owner["blocks"][2]["instructions"][3]["operation"]
                    call["signature"]["return_storage"] = None
                    owner["signature"]["return_storage"] = None
                    self.assertFalse(check_inventory(original, module)["executable_semantics_qualified"])
            with self.assertRaises(importer.ImportFailure):
                self.imported(path, None)

    def test_refuse_changed_llvm_loop_and_unprotected_indirect_calls(self):
        for rv in (False, True):
            body, triple, layout = source(rv)
            start = body.split("entry:\n")[1].split("  br label")[0]
            other_owner = (body.replace(start, "") + "\ndefine void @another() #0 {\n" + start + "  ret void\n}\n")
            cases = [("other owner's TP", other_owner),
                     ("unprotected indirect call elsewhere", body + """
define void @unprotected(ptr %f, ptr %p) {
  call void %f(ptr %p)
  ret void
}
""")]
            for old, new in (("sspstrong", ""), ('size"="8"', 'size"="16"'),
                             ("nounwind sspstrong", "sspstrong"), ("sspstrong strictfp", "sspstrong"),
                             ("[ %head,", "[ null,"), ("%next, %dispatch", "%other, %dispatch"),
                             ("ptr %record, align 8", "ptr %head, align 8"),
                             ("load ptr, ptr %field", "load volatile ptr, ptr %field"),
                             ("align 8", "align 4"), ("i64 8", "i64 16"), ("i64 24", "i32 24"),
                             ("inbounds nuw", "inbounds"), ("tail call void", "call void"),
                             ("%target(ptr", "%arg(ptr"), ("ptr noundef %arg", "ptr noundef %target"),
                             ("%arg) nounwind", "%arg) returns_twice nounwind"),
                             ("ptr %link, align", "ptr %field, align"), ("icmp eq", "icmp ne"),
                             ("label %exit, label %loop", "label %loop, label %exit"),
                             ("  %target =", "  %extra = load ptr, ptr %head\n  %target =")):
                self.assertIn(old, body)
                cases.append((old, body.replace(old, new)))
            for label, changed in cases:
                with self.subTest(rv=rv, case=label):
                    path = self.write(changed, triple, layout)
                    with self.assertRaises(importer.ImportFailure):
                        self.imported(path)
                    with self.assertRaises(InventoryMismatch):
                        self.reader.read(path)

    def test_source_inventory_binds_profile_site_and_every_link(self):
        for rv in (False, True):
            path = self.write(*source(rv))
            module, original = self.imported(path), self.reader.read(path)
            for label in ("omit", "both", "omitted SSP and all witnesses", "rename", "owner", "debug", "profile", "argument",
                          "target", "initial", "carried", "field", "reordered", "link", "predicate", "edge",
                          "extra field", "extra phi field", "injected", "metadata", "effect", "storage", "extra call"):
                with self.subTest(rv=rv, change=label):
                    changed = deepcopy(module)
                    owner = changed["functions"][0]
                    loop, body = owner["blocks"][1:3]
                    rows = body["instructions"]
                    _, address, _, call, _, following, compare = [i["operation"] for i in rows]
                    incoming = loop["instructions"][0]["operation"]["incoming"]
                    prov = changed["provenance"]
                    sites = prov["linux_record_callbacks"]
                    debug = prov["debug_metadata_source"]["functions"][0]["blocks"][2]["instructions"]
                    forged = deepcopy(original)
                    actions = {
                        "omit": sites.clear,
                        "both": lambda: prov.update(x86_record_callbacks=deepcopy(sites)),
                        "omitted SSP and all witnesses": lambda: (sites.clear(), changed["stack_protection"].clear(),
                            forged.pop("linux_record_callbacks"), forged.pop("linux_record_callback_edges"),
                            forged["stack_protection"].clear()),
                        "rename": lambda: sites[0]["site"].update(function="other"),
                        "owner": lambda: owner["source_abi"].update(target_cpu="other"),
                        "debug": lambda: debug[3].update(instruction_count=0),
                        "profile": lambda: sites[0].update(profile="x86_64_linux_record_callback_v1"),
                        "argument": lambda: call["args"][0].update(id=0),
                        "target": lambda: call["callee"].update(id=1),
                        "initial": lambda: incoming[0]["value"].update(id=1),
                        "carried": lambda: incoming[1]["value"].update(id=1),
                        "field": lambda: address["offset"].update(bits="24"),
                        "reordered": lambda: rows.insert(5, rows.pop(3)),
                        "link": lambda: following["pointer"].update(id=0),
                        "predicate": lambda: compare.update(predicate="ne"),
                        "edge": lambda: body["terminator"].update(on_false=3),
                        "extra field": lambda: rows[0].update(extra=True),
                        "extra phi field": lambda: loop["instructions"][0].update(extra=True),
                        "injected": lambda: sites.append(deepcopy(sites[0])),
                        "metadata": lambda: debug[5].update(opcode=45),
                        "effect": lambda: call.update(control_effects={"noreturn": True}),
                        "storage": lambda: call["signature"].update(return_storage={}),
                        "extra call": lambda: owner["blocks"][3]["instructions"].append(deepcopy(rows[3])),
                    }
                    actions[label]()
                    with self.assertRaises(InventoryMismatch):
                        check_inventory(forged, changed)


if __name__ == "__main__":
    unittest.main()
