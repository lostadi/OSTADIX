"""Check the CPU thread-register boundary without executing target objects."""
from copy import deepcopy
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import Reader, InventoryMismatch, check_inventory
from tests.test_ocore_llvm_protection_inventory import frame_source

TLS = "linux-elf-static-nonpreemptive-v1"


def source(rv):
    """Use the same canonical Linux ABI and features as the frame-address fixtures."""
    body, triple, layout = frame_source(rv)
    attributes = body[body.index("attributes #0"):]
    if rv:
        sample = ("%raw = tail call i64 @llvm.read_register.i64(metadata !3) strictfp\n"
                  "  %p = inttoptr i64 %raw to ptr")
        declaration = 'declare i64 @llvm.read_register.i64(metadata)\n!llvm.named.register.tp = !{!3}\n!3 = !{!"tp"}'
    else:
        sample = "%p = tail call ptr @llvm.thread.pointer.p0() strictfp"
        declaration = "declare ptr @llvm.thread.pointer.p0()"
    return f"""
define ptr @observe_tp() #0 {{
  {sample}
  ret ptr %p
}}
{declaration}
{attributes}
""", triple, layout


class ThreadPointerTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def imported(self, path, profile=TLS, **kw):
        return importer.import_module(path, self.library, expected_sha256=self.library_sha256,
                                      tls_profile=profile, **kw)

    def test_text_and_bitcode_retain_the_read_and_explicit_profile(self):
        for rv in (False, True):
            register = "tp" if rv else "tpidr_el0"
            operation = "riscv64_llvm_read_register_tp" if rv else "aarch64_llvm_thread_pointer"
            intrinsic = "llvm.read_register.i64" if rv else "llvm.thread.pointer.p0"
            path = self.write(*source(rv))
            for src in (path, self.bitcode(path)):
                with self.subTest(rv=rv, kind=src.suffix):
                    module, original = self.imported(src), self.reader.read(src)
                    self.assertEqual(original["thread_pointer_reads"], [dict(function="observe_tp", block=0,
                                     source_instruction=0, instruction=0, result=0, source=operation,
                                     intrinsic=intrinsic, register=register)])
                    owner, decl = module["functions"]
                    self.assertEqual(decl["intrinsic"], intrinsic)
                    rows = owner["blocks"][0]["instructions"]
                    self.assertEqual(rows[0]["operation"], dict(op="thread_pointer", source=operation))
                    self.assertEqual(module["types"][rows[0]["result"]["ty"]],
                                     dict(kind="int", bits=64) if rv else dict(kind="pointer", address_space=0))
                    self.assertEqual([row["operation"]["op"] for row in rows],
                                     ["thread_pointer", "cast"] if rv else ["thread_pointer"])
                    self.assertEqual(owner["source_abi"], original["functions"]["observe_tp"]["source_abi"])
                    self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])
                    for fn in (owner, decl):
                        fn["signature"]["return_storage"] = None
                    self.assertFalse(check_inventory(original, module)["executable_semantics_qualified"])
            with self.assertRaises(importer.ImportFailure):
                self.imported(path, None)
            with self.assertRaises(importer.ImportFailure):
                self.imported(path, atomic_profile="coherent-ram-v1")

    def test_wrong_register_or_decl_and_repositioned_reads(self):
        for rv in (False, True):
            body, triple, layout = source(rv)
            read = body.splitlines()[2]
            changes = [('!"lp64d"', '!"lp64"'), ('metadata !3', 'metadata !6'),
                       ('!{!"tp"}', '!{!"tp\\00"}'), ('!{!"tp"}', 'distinct !{!"tp"}'),
                       ('!{!3}', '!{!3,!3}'), ('!llvm.named.register.tp', '!llvm.named.register.sp'),
                       ('!{!"tp"}', '!{!"tp", !"tp"}'), ('!{!"tp"}', '!{null}')] if rv else [
                       ('+neon', '-neon'), ('thread.pointer.p0', 'read_register.i64')]
            for old, new in (*changes, ('"target-cpu"="generic', '"target-cpu"="other'),
                             ('define ptr', 'define fastcc ptr'), ('declare ', 'declare hidden '),
                             ('tail call', 'notail call'), ('tail call', 'tail call noundef'),
                             (read, read + ', !annotation !6'), (read, read + ' "unknown"'),
                             (read, read + '\n' + read.replace('%raw', '%again').replace('%p', '%again')),
                             (read, '  %prior = add i32 1, 2\n' + read)):
                with self.subTest(rv=rv, old=old, new=new):
                    self.assertIn(old, body)
                    path = self.write(body.replace(old, new) + '\n!6 = !{!"sp"}\n', triple, layout)
                    with self.assertRaises(importer.ImportFailure):
                        self.imported(path)
                    with self.assertRaises(InventoryMismatch):
                        self.reader.read(path)

    def test_thread_pointer_origin_and_native_signature_are_bound(self):
        for rv in (False, True):
            path = self.write(*source(rv))
            original, module = self.reader.read(path), self.imported(path)
            owner, decl = module["functions"]
            rows = owner["blocks"][0]["instructions"]
            read = rows[0]
            site = original["functions"]["observe_tp"]["intrinsic_sites"][0]
            debug = module["provenance"]["debug_metadata_source"]
            maps = debug["functions"][0]["blocks"][0]["instructions"]
            for obj, key, value in ((maps[0], "instruction", False), (maps[0], "instruction_count", 0),
                    (maps[0], "opcode", 27), (maps[0], "intrinsic", "llvm.frameaddress.p0"),
                    (maps[1], "intrinsic", decl["intrinsic"]), (debug, "functions", debug["functions"][1:]),
                    (module["target"], "tls_profile", None), (module["target"], "abi", "lp64"),
                    (module["target"], "strict_fp_profile", "scalar_dynamic_mul_v1"),
                    (owner["source_abi"], "target_cpu", "other"),
                    (decl["signature"], "param_attributes", [[]] if not rv else []),
                    (decl["signature"], "result_attributes", ["nonnull"]), (decl, "params", [{"id": 0, "ty": 0}]),
                    (decl, "intrinsic", None), (decl, "managed_method", {}), (decl, "alignment", 8),
                    (site, "args", [dict(kind="compiler_metadata", register="sp")]),
                    (original, "thread_pointer_reads", []), (site, "source_instruction", 1),
                    (original["thread_pointer_reads"][0], "register", "sp"),
                    (read, "operation", dict(op="frame_address", depth=0)), (read["result"], "id", False),
                    (read["operation"], "source", "x86_fs_load64"),
                    (owner["blocks"][0], "instructions", rows + [deepcopy(read)]),
                    (owner["blocks"][0], "instructions", rows[1:])):
                with self.subTest(rv=rv, key=key, value=value):
                    old = obj.get(key)
                    obj[key] = value
                    with self.assertRaises(InventoryMismatch):
                        check_inventory(original, module)
                    obj[key] = old


if __name__ == "__main__":
    unittest.main()
