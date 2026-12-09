"""Complete bounded module-symbol programs; no raw assembly passthrough."""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from scripts import ocore_llvm_import as importer
from tests import test_ocore_llvm_import as baseline


class ModuleSymbolImport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = baseline.llvm_library()
        cls.pin = os.environ.get("OCORE_TEST_LLVM_SHA256", importer.PINNED_SHA256)
        if hashlib.sha256(cls.library.read_bytes()).hexdigest() != cls.pin:
            raise RuntimeError("LLVM parser differs from explicit test identity")

    def imported(self, assembly, body="define i32 @body() { ret i32 42 }", arch="aarch64"):
        # LLVM quoted strings preserve the actual complete module-asm bytes.
        encoded = "".join(chr(b) if 32 <= b <= 126 and b not in (34, 92)
                          else f"\\{b:02X}" for b in assembly.encode())
        with tempfile.TemporaryDirectory(prefix="ocore-module-symbols-") as temporary:
            source = Path(temporary) / "source.ll"
            source.write_text(f'target triple = "{arch}-unknown-linux-gnu"\n'
                              f'target datalayout = "{baseline.LAYOUT}"\n'
                              f'module asm "{encoded}"\n' + body)
            return importer.import_module(source, self.library, expected_sha256=self.pin)

    def test_exact_source_order_duplicates_and_byte_spans(self):
        raw = "  alias = target\r\n\n.hidden target\n alias=target\n"
        program = self.imported(raw)["elf_module_symbols"]
        self.assertEqual(program["raw_assembly"], raw)
        self.assertEqual(program["raw_sha256"], hashlib.sha256(raw.encode()).hexdigest())
        self.assertEqual([r["operation"]["kind"] for r in program["statements"]], ["assign", "hidden", "assign"])
        self.assertEqual([raw[r["source_start"]:r["source_end"]] for r in program["statements"]],
                         ["  alias = target\r\n", ".hidden target\n", " alias=target\n"])

    def test_symbol_program_does_not_invent_llvm_declarations(self):
        module = self.imported("alias = target\n")
        self.assertEqual([f["name"] for f in module["functions"]], ["body"])
        self.assertEqual(module["globals"], [])
        self.assertEqual(module["aliases"], [])
        self.assertEqual(module["provenance"]["source_function_count"], 1)

    def test_hidden_effect_preserves_source_declaration(self):
        body = "declare i32 @target(i32)\ndefine i32 @body(i32 %x) { %v=call i32 @target(i32 %x)\n ret i32 %v }"
        module = self.imported("alias=target\n.hidden target\n", body)
        target = next(f for f in module["functions"] if f["name"] == "target")
        self.assertEqual(target.get("visibility", "default"), "default")
        self.assertEqual(module["elf_module_symbols"]["statements"][1]["operation"], {"kind":"hidden","symbol":"target"})

    def test_unrelated_weak_and_hidden_declarations_remain_intact(self):
        body = "declare extern_weak i32 @weak_fn()\ndeclare hidden i32 @hidden_fn()\ndefine i32 @body() { ret i32 42 }"
        module = self.imported("alias=target\n", body)
        names = {f["name"]: f for f in module["functions"]}
        self.assertEqual(names["weak_fn"]["linkage"], "extern_weak")
        self.assertEqual(names["hidden_fn"]["visibility"], "hidden")

    def test_unsupported_syntax_and_assembler_special_names_reject(self):
        for raw in ["alias = .\n", ". = target\n", "alias = $\n", "1 = target\n",
                    "alias = 1f\n", "alias = .Llocal\n", "alias = _GLOBAL_OFFSET_TABLE_\n",
                    "alias = target+8\n", "alias = 8\n", "alias = target; nop\n",
                    "alias = target # comment\n", "alias: .quad 0\n", ".section .data\n",
                    ".globl alias\n", ".weak target\n", ".type alias,@function\n",
                    ".set alias,target\n", "nop\n", "alias = target\x00\n",
                    "alias = tårget\n", ".hidden x,y\n", ".hiddenx\n"]:
            with self.subTest(raw=raw), self.assertRaises(importer.ImportFailure):
                self.imported(raw)

    def test_conflicts_chains_cycles_and_unowned_hidden_reject(self):
        for raw in ["a=a\n", "a=b\na=c\n", "a=b\nb=c\n", "a=b\nb=a\n",
                    "a=b\n.hidden a\n", "a=b\n.hidden c\n"]:
            with self.subTest(raw=raw), self.assertRaises(importer.ImportFailure):
                self.imported(raw)

    def test_source_symbol_collisions_reject_even_unreferenced_declarations(self):
        for body in ["declare void @alias()", "@alias = external global i32",
                     "define void @target() { ret void }", "@target = global i32 0",
                     "declare extern_weak void @target()", "declare protected void @target()"]:
            with self.subTest(body=body), self.assertRaises(importer.ImportFailure):
                self.imported("alias=target\n", body)

    def test_ifunc_is_separate_explicit_error(self):
        with self.assertRaisesRegex(importer.ImportFailure, "IFUNC"):
            self.imported("", "@chosen = ifunc void (), ptr @resolver\ndefine ptr @resolver() { ret ptr @impl }\ndefine void @impl() { ret void }")

    def test_all_minimum_architectures_preserve_same_semantic_program(self):
        programs = [self.imported("alias=target\n.hidden target\n", arch=arch)["elf_module_symbols"]
                    for arch in ("x86_64", "aarch64", "riscv64")]
        self.assertTrue(all(p == programs[0] for p in programs))

    def test_parser_rejects_empty_and_excessive_programs(self):
        for raw in ["", " \t\n", "a=" + "b" * 1025, "a=b\n" * 65537]:
            with self.subTest(length=len(raw)), self.assertRaises(importer.ImportFailure):
                importer.parse_elf_module_symbols(raw)


if __name__ == "__main__":
    unittest.main()
