"""External provider section requirements survive LLVM import and independent replay."""
import copy
import unittest
from unittest.mock import patch

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import Reader, check_inventory, InventoryMismatch


BODY = """
@placement = external local_unnamed_addr global i64, section ".data.rel.ro", align 8
@ordinary = external global i64, align 8
define i64 @read_slot() {
  %n = load i64, ptr @placement, align 8
  ret i64 %n
}
"""


class DeclarationSectionTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    import_ir = baseline.LlvmImportTests.import_ir
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def test_unresolved_placement_is_per_declaration_in_text_and_bitcode(self):
        for triple in baseline.TRIPLES:
            source = self.write(BODY, triple)
            for path in (source, self.bitcode(source)):
                with self.subTest(triple=triple, format=path.suffix):
                    candidate = baseline.importer.import_module(
                        path, library_path=self.library, expected_sha256=self.library_sha256)
                    original = self.reader.read(path)
                    proof = check_inventory(original, candidate)
                    self.assertFalse(proof["provider_resolution_complete"])
                    slot, ordinary = candidate["globals"]
                    self.assertEqual(slot["declaration_section"], ".data.rel.ro")
                    self.assertIsNone(slot["initializer"])
                    self.assertNotIn("declaration_section", ordinary)
                    for mode in ("removed", "changed", "crossed"):
                        bad = copy.deepcopy(candidate)
                        a, b = bad["globals"]
                        value = a.pop("declaration_section")
                        if mode == "changed":
                            a["declaration_section"] = ".data"
                        if mode == "crossed":
                            b["declaration_section"] = value
                        with self.assertRaisesRegex(InventoryMismatch, "global declaration section changed"):
                            check_inventory(original, bad)

    def test_unsupported_sections_and_definitions_stay_rejected(self):
        for change in ('global i64 0, section ".data.rel.ro"',
                       'external global i64, section ".data"',
                       'extern_weak global i64, section ".data.rel.ro"',
                       'external thread_local global i64, section ".data.rel.ro"',
                       'external global i64, section ".data.rel.ro.extra"'):
            with self.subTest(change=change), self.assertRaises(baseline.importer.ImportFailure):
                self.import_ir("@slot = " + change + ", align 8\n")
        for triple in ("aarch64-unknown-none", "x86_64-linux-none", "aarch64-linux-none-elf", "riscv64-linux-none-eabi"):
            with self.assertRaisesRegex(baseline.importer.ImportFailure, "unsupported explicit section"):
                self.import_ir(BODY, triple=triple)
            with self.assertRaisesRegex(InventoryMismatch, "source global section"):
                self.reader.read(self.source)
        with self.assertRaisesRegex(baseline.importer.ImportFailure, "explicit section"):
            self.import_ir('declare void @external_fn() section ".data.rel.ro"\n')

        with self.assertRaisesRegex(InventoryMismatch, "source function section"):
            self.reader.read(self.source)
        with self.assertRaisesRegex(InventoryMismatch, "source global section"):
            self.reader.read(self.write(r'@d = global i64 0, align 8, section "\00.data.rel.ro"'))
        for attribute in ("addrspace(1)", "addrspace(256)", "externally_initialized"):
            body = f'@d = external {attribute} global i64, section ".data.rel.ro", align 8'
            with self.subTest(attribute=attribute), self.assertRaises(baseline.importer.ImportFailure):
                self.import_ir(body)
            with self.assertRaisesRegex(InventoryMismatch, "source global section"):
                self.reader.read(self.source)

        with self.assertRaisesRegex(InventoryMismatch, "source global section"):
            self.reader.read(self.write('%O = type opaque\n@d = external global { %O }, section ".data.rel.ro"'))
        for suffix in (', partition "foreign", align 8', ', code_model "small", align 8',
                       ', no_sanitize_address, align 8', ', align 8 #0\nattributes #0 = { "tag" }',
                       ', align 8, !annotation !0\n!0 = !{!"test"}'):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(InventoryMismatch, "source global section"):
                self.reader.read(self.write('@slot = external global i64, section ".data.rel.ro"' + suffix))

    def test_verified_bitcode_names_cannot_be_truncated_or_rebound(self):
        for suffix, expected in (("", 8), (", align 4294967296", 1 << 32)):
            candidate = self.import_ir('@slot = external global i64, section ".data.rel.ro"' + suffix)
            original = self.reader.read(self.source)
            self.assertEqual(original["globals"]["slot"]["alignment"], expected)
            check_inventory(original, candidate)
            candidate["globals"][0]["alignment"] = 0
            with self.assertRaisesRegex(InventoryMismatch, "global alignment changed"):
                check_inventory(original, candidate)
        for name in (r".data.rel.ro\00trailing", r"\00.data.rel.ro"):
            source = self.write(BODY.replace(".data.rel.ro", name))
            for path in (source, self.bitcode(source)):
                with self.subTest(name=name, format=path.suffix):
                    with self.assertRaisesRegex(baseline.importer.ImportFailure, "embedded NUL"):
                        baseline.importer.import_module(
                            path, library_path=self.library, expected_sha256=self.library_sha256)
                    with self.assertRaisesRegex(InventoryMismatch, "source global section"):
                        self.reader.read(path)
        audit = baseline.importer.audit_verified_module

        def swap(*args):
            result = audit(*args)
            result["global_section_ids"].reverse()
            return result

        with patch.object(baseline.importer, "audit_verified_module", swap):
            with self.assertRaisesRegex(baseline.importer.ImportFailure, "sections disagree"):
                self.import_ir(BODY)


if __name__ == "__main__":
    unittest.main()
