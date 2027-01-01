"""Bind nested types on every fixed alloca in a returns_twice caller."""
from copy import deepcopy
import unittest

from tests import test_ocore_llvm_import as base
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory, native_shape


def frame(site, declared):
    return f"""
%inner = type {{ [2 x i64], i32, [4 x i64] }}
%outer = type {{ ptr, [1 x %inner], i8 }}
define i32 @caller(ptr %p) {{
  %frame = alloca %outer, align 8
  %padding = alloca i16, i32 3, align 4
  %packed = alloca <{{ ptr, i8 }}>, align 8
  %field = getelementptr inbounds i8, ptr %frame, i64 8
  %n = call i32 @save(ptr %field) {"returns_twice" if site else ""}
  ret i32 %n
}}
declare i32 @save(ptr) {"returns_twice" if declared else ""}
define void @unrelated() {{
  %x = alloca %outer, align 8
  ret void
}}
"""


class NonlocalLayoutTests(unittest.TestCase):
    setUp = base.LlvmImportTests.setUp
    write = base.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        base.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def inputs(self, path):
        source = self.reader.read(path)
        module = base.importer.import_module(path, self.library, expected_sha256=self.library_sha256)
        self.assertFalse(check_inventory(source, module)["provider_resolution_complete"])
        return source, module

    def test_layout_follows_effective_call_and_covers_untouched_storage(self):
        for triple in base.TRIPLES:
            for site, declared in ((True, False), (False, True), (True, True), (False, False)):
                path = self.write(frame(site, declared), triple)
                for src in (path, self.bitcode(path)):
                    with self.subTest(triple=triple, site=site, declared=declared, source=src.suffix):
                        source, module = self.inputs(src)
                        owner, _, ordinary = module["functions"]
                        self.assertNotIn("source_layout", ordinary["blocks"][0]["instructions"][0]["operation"])
                        slots = owner["blocks"][0]["instructions"][:3]
                        if not (site or declared):
                            for ins in slots:
                                self.assertNotIn("source_layout", ins["operation"])
                            continue
                        records = source["functions"]["caller"]["nonlocal_allocas"]
                        self.assertEqual([x["size"] for x in records], [72, 6, 9])
                        self.assertEqual([x["alignment"] for x in records], [8, 4, 8])
                        for ins, row, count in zip(slots, records, (1, 3, 1), strict=True):
                            self.assertEqual(ins["result"]["id"], row["result_id"])
                            layout = ins["operation"]["source_layout"]
                            self.assertEqual(layout["count"], count)
                            self.assertEqual(native_shape(module["types"], layout["element"]), row["element"])

    def test_layout_refuses_equally_sized_substitutions_and_malformed_claims(self):
        for triple in base.TRIPLES:
            source, good = self.inputs(self.write(frame(False, True), triple))
            for case in ("absent", "extra", "id", "pointer", "size", "alignment", "count", "true",
                         "negative", "boolean", "cycle", "packing", "subobject", "missing", "reordered",
                         "ordinary", "misplaced", "duplicate", "op-key", "result-key"):
                changed = deepcopy(good)
                owner, _, ordinary = changed["functions"]
                slots = owner["blocks"][0]["instructions"]
                op = slots[0]["operation"]
                layout = op["source_layout"]
                types = changed["types"]
                outer = types[layout["element"]]
                inner = types[types[outer["fields"][1]]["element"]]
                edits = {
                    "absent": lambda: op.pop("source_layout"),
                    "extra": lambda: layout.update(bytes=72),
                    "op-key": lambda: op.update(count=1),
                    "result-key": lambda: slots[0]["result"].update(count=1),
                    "duplicate": lambda: slots[3]["result"].update(id=slots[0]["result"]["id"]),
                    "id": lambda: slots[0]["result"].update(id=True),
                    "pointer": lambda: slots[0]["result"].update(ty=layout["element"]),
                    "size": lambda: op.update(size=71),
                    "alignment": lambda: op.update(alignment=4),
                    "count": lambda: layout.update(count=2),
                    "true": lambda: layout.update(count=True),
                    "negative": lambda: layout.update(element=-1),
                    "boolean": lambda: layout.update(element=False),
                    "cycle": lambda: outer.update(fields=[layout["element"]]),
                    "packing": lambda: outer.update(packed=0),
                    # Swapping the i64 arrays changes a field offset but
                    # preserves every field width and the total allocation.
                    "subobject": lambda: inner["fields"].reverse(),
                    "missing": lambda: slots.pop(1),
                    "reordered": lambda: slots.insert(1, slots.pop(2)),
                    "ordinary": lambda: ordinary["blocks"][0]["instructions"][0]["operation"].update(
                        source_layout=layout),
                    "misplaced": lambda: slots[3]["operation"].update(source_layout=layout),
                }
                edits[case]()
                with self.subTest(triple=triple, case=case):
                    with self.assertRaises(InventoryMismatch):
                        check_inventory(source, changed)

    def test_layout_refuses_nonconstant_and_excessive_count_before_measurement(self):
        for count in ("i32 %n", "i128 1"):
            source = self.write("declare i32 @mark(ptr) returns_twice\n"
                                f"define i32 @run(i32 %n) {{ %p = alloca i8, {count}\n"
                                " %r = call i32 @mark(ptr %p)\n ret i32 %r }\n")
            with self.assertRaisesRegex(InventoryMismatch, "unsupported nonlocal alloca"):
                self.reader.read(source)
            with self.assertRaises(base.importer.ImportFailure):
                base.importer.import_module(source, self.library, expected_sha256=self.library_sha256)
