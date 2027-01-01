"""Original LLVM symbol versions are typed source obligations, without dynamic binding."""
from copy import deepcopy
import hashlib
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory, X86_LINUX_DATA_LAYOUT


TARGETS = {
    "x86_64": ("2.2.5", X86_LINUX_DATA_LAYOUT),
    "aarch64": ("2.17", "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32"),
    "riscv64": ("2.27", "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"),
}


def source(arch):
    """Retain two distinct strong alias names, including the direct source chain."""
    old, layout = TARGETS[arch]
    extension = "signext " if arch == "riscv64" else ""
    body = f"""
module asm ".hidden missing"
module asm "unrelated = missing"
module asm ".symver impl,public_entry@@GLIBC_2.32"
module asm ".symver impl_2,public_entry@GLIBC_{old}"
@impl = alias i32 (i32, ptr, ptr), ptr @owner
@impl_2 = alias i32 (i32, ptr, ptr), ptr @impl
define hidden {extension}i32 @owner(i32 {extension}%value, ptr %a, ptr %b) {{
  ret i32 %value
}}
"""
    if extension:
        body += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}\n'
    return body, arch + "-unknown-linux-gnu", layout


class SymbolVersionTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def imported(self, path):
        return importer.import_module(path, self.library, expected_sha256=self.library_sha256)

    def test_terminal_pair_text_and_bitcode(self):
        for arch, (compatibility, _) in TARGETS.items():
            path = self.write(*source(arch))
            for unit in (path, self.bitcode(path)):
                with self.subTest(arch=arch, kind=unit.suffix):
                    module, original = self.imported(unit), self.reader.read(unit)
                    program = module["elf_module_symbols"]
                    self.assertEqual(program, original["elf_module_symbols"])
                    self.assertEqual(program["profile"], "versioned_aliases_v1")
                    raw = program["raw_assembly"].encode()
                    self.assertEqual(hashlib.sha256(raw).hexdigest(), program["raw_sha256"])
                    rows = program["statements"]
                    self.assertEqual([r["operation"] for r in rows], [
                        dict(kind="hidden", symbol="missing"), dict(kind="assign", alias="unrelated", target="missing"),
                        dict(kind="symver", symbol="impl", alias="public_entry", version="GLIBC_2.32", default=True),
                        dict(kind="symver", symbol="impl_2", alias="public_entry", version="GLIBC_" + compatibility,
                             default=False)])
                    self.assertEqual([raw[r["source_start"]:r["source_end"]] for r in rows], raw.splitlines(True))
                    self.assertEqual(original["aliases"]["impl_2"]["aliasee"], "impl")
                    self.assertEqual([a["aliasee"] for a in module["aliases"]], ["owner", "owner"])
                    self.assertFalse(check_inventory(original, module)["provider_resolution_complete"])

    def test_invalid_spelling_and_linkage(self):
        body, triple, layout = source("aarch64")
        current = 'module asm ".symver impl,public_entry@@GLIBC_2.32"'
        old = 'module asm ".symver impl_2,public_entry@GLIBC_2.17"'
        alternate = "define hidden i32 @another(i32 %x, ptr %p, ptr %q) { ret i32 %x }\n"
        cases = [
            body.replace(current, ""), body.replace(old, ""), body.replace(old, old + "\n" + old),
            body.replace(old, old + '\nmodule asm ".hidden missing"'),
            body.replace("public_entry", "owner"), body.replace("public_entry", "missing"),
            body.replace("public_entry", "unrelated"), body.replace("public_entry", "impl"),
            body.replace("impl_2,public", "impl,public"), body.replace("impl_2,public", "impl_2,another"),
            body.replace("impl_2,", "absent,"), body.replace("@@GLIBC", "@GLIBC"),
            body.replace("entry@GLIBC", "entry@@GLIBC"), body.replace("2.17", "2.32"),
            body.replace("impl,", "impl, "), body.replace("public_entry", "_GLOBAL_OFFSET_TABLE_"),
            body.replace("impl_2 = alias", "impl_2 = hidden alias"),
            body.replace("impl_2 = alias", "impl_2 = weak alias"), body.replace("define hidden", "define"),
            body.replace("define hidden", "define weak hidden"),
            body.replace("ptr @impl\n", "ptr @another\n") + alternate,
            body.replace("@owner(", "@changed(").replace("@owner\n", "@changed\n").replace("changed", "a.b"),
            body.replace("define hidden", "define hidden fastcc"),
            body.replace("i32, ptr, ptr)", "i32, ptr, ptr, ...)").replace("ptr %b)", "ptr %b, ...)"),
        ]
        for spelling in ("public_entry@@GLIBC_2.32", "public_entry@GLIBC_2.17", "impl@OTHER", r"\01public_entry"):
            cases.append(body + f'declare void @"{spelling}"()\n')
        for suffix in ("2", "2.1.1.1", "02.1", "2.01", ".1", "2.", "2.*", "2.1 #", "2.17,remove", "2." + "9" * 57):
            cases.append(body.replace("2.17", suffix))
        for i, changed in enumerate(cases):
            path = self.write(changed, triple, layout)
            with self.subTest(case=i, checker="import"), self.assertRaises(importer.ImportFailure):
                self.imported(path)
            with self.subTest(case=i, checker="reader"), self.assertRaises(InventoryMismatch):
                self.reader.read(path)

    def test_no_retargeting_or_invented_versions(self):
        body, triple, layout = source("riscv64")
        for candidate in ((body, triple.replace("gnu", "musl"), layout),
                          (body, triple, layout.replace("-S128", "-S64")),
                          (body.replace("lp64d", "lp64"), triple, layout),
                          (body.replace('i32 1, !"target-abi"', 'i32 2, !"target-abi"'), triple, layout)):
            path = self.write(*candidate)
            with self.subTest(candidate=candidate), self.assertRaises(importer.ImportFailure):
                self.imported(path)
            with self.subTest(candidate=candidate), self.assertRaises(InventoryMismatch):
                self.reader.read(path)
        original, module = self.import_pair(source("aarch64"))
        base = source("aarch64")
        unversioned = "\n".join(line for line in base[0].splitlines() if ".symver" not in line)
        old, plain = self.import_pair((unversioned, *base[1:]))
        self.assertNotIn("elf_module_symbols", old)
        self.assertEqual(plain["elf_module_symbols"]["profile"], "undefined_symbols_v1")
        check_inventory(old, plain)
        plain["elf_module_symbols"] = module["elf_module_symbols"]
        with self.assertRaises(InventoryMismatch):
            check_inventory(old, plain)
        del module["elf_module_symbols"]
        with self.assertRaises(InventoryMismatch):
            check_inventory(original, module)

    def import_pair(self, args):
        path = self.write(*args)
        return self.reader.read(path), self.imported(path)

    def test_changed_mir_and_missing_source_edge(self):
        original, module = self.import_pair(source("riscv64"))
        mutations = (
            ("profile", lambda v: v.update(profile="undefined_symbols_v1")),
            ("raw", lambda v: v.update(raw_assembly=v["raw_assembly"] + "\n")),
            ("digest", lambda v: v.update(raw_sha256="0" * 64)),
            ("dropped", lambda v: v["statements"].pop()),
            ("duplicated", lambda v: v["statements"].append(v["statements"][-1])),
            ("span", lambda v: v["statements"][-1].update(source_end=0)),
            ("bool", lambda v: v["statements"][-1]["operation"].update(default=0)),
            ("base", lambda v: v["statements"][-1]["operation"].update(alias="other")),
            ("extra", lambda v: v["statements"][-1]["operation"].update(remove=True)),
            ("owner", lambda v: v["statements"][-1]["operation"].update(symbol="impl")),
            ("node", lambda v: v["statements"][-1]["operation"].update(version="GLIBC_2.39")),
        )
        for name, change in mutations:
            altered = deepcopy(module)
            change(altered["elf_module_symbols"])
            with self.subTest(case=name), self.assertRaises(InventoryMismatch):
                check_inventory(original, altered)
        for change in (lambda m: m["aliases"][1].update(aliasee="impl"),
                       lambda m: m["aliases"][1].update(linkage="weak"),
                       lambda m: m["functions"][0].update(comdat="owner"),
                       lambda m: m["aliases"][0].update(comdat="impl"),
                       lambda m: m["comdats"].append({"name": "public_entry"}),
                       lambda m: m["target"].update(abi="lp64"),
                       lambda m: m["provenance"].update(refinements=[])):
            altered = deepcopy(module)
            change(altered)
            with self.assertRaises(InventoryMismatch):
                check_inventory(original, altered)


if __name__ == "__main__":
    unittest.main()
