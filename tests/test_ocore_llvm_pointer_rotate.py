"""Exact register-only x86 pointer and integer rotation, including protected functions."""
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import struct
import subprocess
import unittest

from tests import test_ocore_llvm_import as baseline
from tests import test_ocore_llvm_memory_import as memory
from tests.test_ocore_native_constrained_fmul import require_elf_arch
from tests.ocore_llvm_source_inventory import Reader, check_inventory, InventoryMismatch


REGISTER_C = 'void *mix(void *p) { __asm__("rol $2*8+1, %0" : "+r"(p)); return p; }\n'

INTEGER_C = 'unsigned long mix(unsigned long x) { __asm__("ror $2*8+1, %0" : "+r"(x)); return x; }\n'

# Uniform LP64 trace rows include MXCSR, x87 control/status and the direction
# flag before and after each call. Pointer bits are never dereferenced.
ENTRY_C = r"""
typedef unsigned long U;
extern void *mix(void *);
static const U cases[] = {
#include "cases.h"
};
typedef struct {
    U x, y;
    unsigned before_mx, after_mx;
    unsigned short before_cw, after_cw, before_sw, after_sw;
    U before_df, after_df;
} observation;
static observation sink[sizeof(cases) / sizeof(U)];
#define READ_STATE(row,prefix) do { U flags; \
    __asm__ volatile("fnstcw %0; fnstsw %1; stmxcsr %2; pushfq; popq %3" \
                     : "=m"((row)->prefix##_cw), "=m"((row)->prefix##_sw), \
                       "=m"((row)->prefix##_mx), "=r"(flags) : : "memory"); \
    (row)->prefix##_df = flags & (1UL << 10); \
} while (0)
__attribute__((force_align_arg_pointer,noreturn)) void _start(void) {
    unsigned mx = 0x3fa1;
    unsigned short cw = 0x077f;
    __asm__ volatile("fninit; fldcw %0; ldmxcsr %1; cld" :: "m"(cw), "m"(mx) : "memory", "cc");
    for (U i = 0; i < sizeof(cases) / sizeof(U); ++i) {
        observation *row = sink + i;
        row->x = cases[i];
        READ_STATE(row,before);
        row->y = (U)mix((void *)row->x);
        READ_STATE(row,after);
    }
    long n;
    __asm__ volatile("syscall" : "=a"(n) : "0"(1L), "D"(1L), "S"(sink), "d"(sizeof(sink))
                     : "memory", "rcx", "r11");
    __asm__ volatile("syscall" :: "a"(60L), "D"((long)(n != sizeof(sink))) : "memory", "rcx", "r11");
    __builtin_unreachable();
}
"""

ASM = 'asm "rol $$2*8+1, $0", "=r,0,~{dirflag},~{fpsr},~{flags}"'
BODY = f"""
define ptr @mix(ptr %input) sspstrong strictfp "stack-protector-buffer-size"="8" {{
  %rot = tail call ptr {ASM}(ptr %input) nounwind strictfp memory(none), !srcloc !0
  ret ptr %rot
}}
!0 = !{{i64 2149275673}}
"""


INTEGER_BODY = BODY.replace("ptr", "i64").replace("rol ", "ror ")


class PointerRotateTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    write = baseline.LlvmImportTests.write
    import_ir = baseline.LlvmImportTests.import_ir
    clang22_frontend = baseline.LlvmImportTests.clang22_frontend
    bitcode = memory.LlvmMemoryImportTests.bitcode

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)
        cls.reader = Reader(cls.library, cls.library_sha256)

    def check_paths(self):
        for path in (self.source, self.bitcode(self.source)):
            with self.subTest(suffix=path.suffix):
                result = baseline.importer.import_module(
                    path, library_path=self.library, expected_sha256=self.library_sha256)
                original = self.reader.read(path)
                check_inventory(original, result)
                site, = result["provenance"]["x86_pointer_rotates"]
                self.assertEqual(site["profile"], "x86_64_linux_rol17_ptr_v1")
                self.assertEqual(result["stack_protection"], [dict(function="mix", kind="sspstrong", buffer_size=8)])
                graph = result["functions"][0]["blocks"][0]["instructions"]
                self.assertEqual([r["operation"].get("kind", r["operation"]["op"]) for r in graph],
                                 ["ptr_to_int", "freeze", "shl", "l_shr", "or", "int_to_ptr"])
                self.assertEqual([graph[i]["operation"]["rhs"]["bits"] for i in (2, 3)], ["17", "47"])

    def test_protected_original_site_and_bitcode(self):
        self.write(BODY)
        self.check_paths()

    def test_real_clang_register_site(self):
        producer, _ = self.clang22_frontend()
        source = self.directory / "rotate.c"
        source.write_text(REGISTER_C)
        subprocess.run([producer, "--target=x86_64-unknown-linux-gnu", "-O3", "-g", "-frounding-math",
                        "-fstack-protector-strong", "-fcf-protection", "-S", "-emit-llvm", source, "-o", self.source],
                       check=True, timeout=30)
        self.check_paths()

    def test_integer_rotate_text_and_bitcode(self):
        self.write(INTEGER_BODY)
        for path in (self.source, self.bitcode(self.source)):
            result = baseline.importer.import_module(
                path, library_path=self.library, expected_sha256=self.library_sha256)
            original = self.reader.read(path)
            check_inventory(original, result)
            witness, = result["provenance"]["x86_pointer_rotates"]
            self.assertEqual(witness["profile"], "x86_64_linux_ror17_i64_v1")
            graph = result["functions"][0]["blocks"][0]["instructions"]
            self.assertEqual([i["operation"].get("kind", i["operation"]["op"]) for i in graph],
                             ["freeze", "l_shr", "shl", "or"])
            self.assertEqual([graph[i]["operation"]["rhs"]["bits"] for i in (1, 2)], ["17", "47"])

    def test_scalar_rotation_rejects_wrong_width_direction_and_source(self):
        for old, new in (("ror ", "rol "), ("2*8+1", "2*8+2"), ("=r,0", "=r,r"),
                         ("i64 ", "i32 "), ("(i64 %input) nounwind", "(i64 17) nounwind"),
                         ('asm "', 'asm sideeffect "'), ('asm "', 'asm inteldialect "'),
                         ("tail call", "call"), ("memory(none)", "memory(read)"),
                         ("nounwind ", ""), (", !srcloc !0", ""), ("!0 = !", "!0 = distinct !"),
                         ("  %rot =", "  %slot = alloca i64\n  %rot =")):
            with self.subTest(old=old, new=new):
                body = INTEGER_BODY.replace(old, new)
                if new == "i32 ":
                    body = body.replace("!{i32 ", "!{i64 ")
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.import_ir(body)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(self.source)
        for target in (*baseline.TRIPLES[1:], "x86_64-unknown-none"):
            with self.subTest(target=target), self.assertRaises(baseline.importer.ImportFailure):
                self.import_ir(INTEGER_BODY, triple=target)
            with self.assertRaises(InventoryMismatch):
                self.reader.read(self.source)

    def test_scalar_rotation_binds_original_input_and_intermediates(self):
        source = INTEGER_BODY.replace("@mix(i64 %input)", "@mix(i64 %input, i64 %spare)")
        module = self.import_ir(source)
        original = self.reader.read(self.source)
        check_inventory(original, module)
        for mutation in ("profile", "source", "operator", "right", "left", "freeze", "join", "id", "width", "args"):
            changed = copy.deepcopy(module)
            witness, = changed["provenance"]["x86_pointer_rotates"]
            fn, = changed["functions"]
            graph = fn["blocks"][0]["instructions"]
            if mutation == "profile":
                witness["profile"] = "x86_64_linux_rol17_ptr_v1"
            elif mutation == "source":
                witness["srcloc"] += 1
            elif mutation == "operator":
                graph[1]["operation"]["kind"] = "a_shr"
            elif mutation in ("right", "left"):
                graph[1 if mutation == "right" else 2]["operation"]["rhs"]["bits"] = "16"
            elif mutation == "freeze":
                graph[0]["operation"]["value"]["id"] = 1
                witness["input"] = 1
            elif mutation == "join":
                graph[3]["operation"]["lhs"] = graph[3]["operation"]["rhs"]
            elif mutation == "id":
                graph[1]["result"]["id"] = True
            elif mutation == "width":
                changed["types"][fn["params"][0]["ty"]]["bits"] = 64.0
            else:
                fn["params"].reverse()
            with self.subTest(mutation=mutation), self.assertRaises(InventoryMismatch):
                check_inventory(original, changed)

    def test_native_protected_register_results_and_environment(self):
        self.compare_native(REGISTER_C, ENTRY_C, right=False)

    def test_native_protected_scalar_results_and_environment(self):
        entry = ENTRY_C.replace("extern void *mix(void *);", "extern U mix(U);")
        self.compare_native(INTEGER_C, entry.replace("(U)mix((void *)row->x)", "mix(row->x)"), right=True)

    def compare_native(self, code, entry, *, right):
        """Compare a compiler fixture on its matching Linux host, without a runtime."""
        required = os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1"
        def prerequisite(condition, message):
            if not condition:
                if required:
                    self.fail(message)
                self.skipTest(message)

        prerequisite(platform.system() == "Linux" and platform.machine() == "x86_64"
                     and struct.calcsize("P") == 8, "requires native x86-64 Linux LP64")
        compiler = Path(os.environ.get("OCOREC", baseline.ROOT / "target/debug/ocorec")).resolve()
        prerequisite(compiler.is_file(), "set OCOREC to a built compiler")
        if required:
            self.assertTrue(os.environ.get("OCORE_TEST_CLANG22"), "set OCORE_TEST_CLANG22")
        clang, _ = self.clang22_frontend()
        sdk = Path(os.environ.get("OCORE_TEST_LLVM22_BIN", Path(clang).parent))
        linker = (sdk / "ld.lld").absolute()  # preserve the LLD driver name
        prerequisite(linker.is_file(), "set OCORE_TEST_LLVM22_BIN to the SDK containing ld.lld")

        def run(argv):
            result = subprocess.run(argv, cwd=self.directory, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, (argv, result.stderr))
            return result

        source = self.directory / "mix.c"
        source.write_text(code)
        triple = "--target=x86_64-unknown-linux-gnu"
        flags = [clang, triple, "-O3", "-g", "-frounding-math", "-fstack-protector-strong", "-fcf-protection"]
        run([*flags, "-S", "-emit-llvm", source, "-o", self.source])
        run([*flags, "-c", source, "-o", "reference.o"])
        (self.directory / "changed.c").write_text(code.replace("2*8+1", "2*8+2"))
        run([*flags, "-c", "changed.c", "-o", "changed.o"])

        target = "x86_64-unknown-none"
        module = self.directory / "mix.json"
        run([compiler, self.source, "--input-kind", "llvm-ir", "--target", target, "--emit", "mir",
             "--llvm-library", self.library, "--llvm-sha256", self.library_sha256, "-o", module])
        check_inventory(self.reader.read(self.source), json.loads(module.read_bytes()))
        verify = self.directory / "verification.json"
        run([compiler, module, "--input-kind", "native-ir", "--verify-native", "--receipt", verify])
        receipt = json.loads(verify.read_bytes())
        self.assertIs(receipt["verified"], True)
        self.assertEqual(receipt["module_sha256"], hashlib.sha256(module.read_bytes()).hexdigest())
        run([compiler, module, "--input-kind", "native-ir", "--target", target, "--emit", "obj", "-o", "owned.o"])

        mask = (1 << 64) - 1
        cases = [0, 1, mask, (1 << 63) - 1, 1 << 63, 0x0123456789abcdef, 0xfedcba9876543210]
        cases += [1 << i for i in range(64)] + [mask ^ (1 << i) for i in range(64)]
        rng = random.Random(0xA11CE17)
        cases += [rng.getrandbits(64) for _ in range(1024)]
        (self.directory / "cases.h").write_text("".join(f"0x{x:016x}UL,\n" for x in cases))
        (self.directory / "entry.c").write_text(entry)
        run([clang, triple, "-O2", "-fno-stack-protector", "-fcf-protection", "-fno-builtin", "-mno-red-zone",
             "-ffreestanding", "-nostdinc", "-c", "entry.c", "-o", "entry.o"])

        def oracle(bits):
            if right:
                bits = 64 - bits
            return b"".join(struct.pack("<QQIIHHHHQQ", x, ((x << bits) & mask) | (x >> (64 - bits)),
                                        0x3fa1, 0x3fa1, 0x077f, 0x077f, 0, 0, 0, 0) for x in cases)

        expected = oracle(17)
        for lane in ("reference", "owned", "changed"):
            image = self.directory / lane
            run([linker, "-static", "-e", "_start", "--no-undefined", "-z", "cet-report=error",
                 "-z", "noexecstack", "--no-relax", "-o", image, "entry.o", lane + ".o"])
            require_elf_arch(image, "x86_64", {2})
            if lane == "owned":
                wrong = self.directory / "wrong-machine"
                raw = bytearray(image.read_bytes())
                struct.pack_into("<H", raw, 18, 183)
                wrong.write_bytes(raw)
                with self.assertRaisesRegex(AssertionError, "native ELF"):
                    require_elf_arch(wrong, "x86_64", {2})
            result = run([image])
            self.assertEqual(result.stderr, b"")
            if lane == "changed":
                self.assertNotEqual(result.stdout, expected)
                self.assertEqual(result.stdout, oracle(18))
            else:
                self.assertEqual(result.stdout, expected)

    def test_semantic_and_storage_changes_are_not_ssp_exemptions(self):
        for old, new in (
            ("rol", "ror"), ("2*8+1", "2*8+2"), ("$0", "$0; ret"), ("$0", r"$0\00nop"),
            ("~{flags}", "~{memory}"), ("~{dirflag},", ""), ("=r,0,", "=r,r,"),
            ('asm "', 'asm sideeffect "'), ('asm "', 'asm alignstack "'), ('asm "', 'asm inteldialect "'),
            ("tail call", "call"), ("nounwind ", ""), ("memory(none)", "memory(read)"),
            (", !srcloc !0", ""), ("!0 = !", "!0 = distinct !"), ("i64 2149275673", "i32 0"),
            ("  %rot =", "  %slot = alloca i64\n  %rot ="),
            ('"stack-protector-buffer-size"', '"target-features"="+avx" "stack-protector-buffer-size"'),
        ):
            with self.subTest(old=old, new=new):
                body = BODY.replace(old, new)
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.import_ir(body)
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(self.source)

    def test_unsupported_target_and_memory_access(self):
        for triple in (*baseline.TRIPLES[1:], "x86_64-unknown-none"):
            with self.subTest(triple=triple), self.assertRaises(baseline.importer.ImportFailure):
                self.import_ir(BODY, triple=triple)
        for as0 in ("p:", "p0:", "p00:"):
            with self.subTest(as0=as0):
                with self.assertRaises(baseline.importer.ImportFailure):
                    self.import_ir(BODY, layout="e-" + as0 + "64:64:64:32-i64:64")
                with self.assertRaises(InventoryMismatch):
                    self.reader.read(self.source)
        with self.assertRaisesRegex(baseline.importer.ImportFailure, "unsupported pointer address space 257"):
            self.import_ir(BODY.replace("  %rot =", "  %value = load i64, ptr addrspace(257) "
                                                   "inttoptr (i64 48 to ptr addrspace(257)), align 16\n  %rot ="))

    def test_crossed_input_source_and_graph_are_rejected(self):
        result = self.import_ir(BODY)
        source = self.reader.read(self.source)
        for key in ("site", "input", "result", "srcloc", "profile", "instruction"):
            forged = copy.deepcopy(result)
            forged["provenance"]["x86_pointer_rotates"][0][key] = 99
            with self.subTest(key=key), self.assertRaises(InventoryMismatch):
                check_inventory(source, forged)
        for index in range(6):
            forged = copy.deepcopy(result)
            op = forged["functions"][0]["blocks"][0]["instructions"][index]["operation"]
            if index in (2, 3):
                op["rhs"]["bits"] = "0"
            elif index == 4:
                op["kind"] = "xor"
            else:
                op["value"]["id"] = 99
            with self.subTest(index=index), self.assertRaises(InventoryMismatch):
                check_inventory(source, forged)
        forged = copy.deepcopy(result)
        forged["target"].update(strict_fp_profile="integer_linux_syscall_v1", linux_syscall_profile="linux_user_raw_v1")
        with self.assertRaises(InventoryMismatch):
            check_inventory(source, forged)
        forged = copy.deepcopy(result)
        block = forged["functions"][0]["blocks"][0]
        duplicate = copy.deepcopy(block["instructions"])
        for row in duplicate:
            row["result"]["id"] += 10
            for value in row["operation"].values():
                if isinstance(value, dict) and value.get("kind") == "value" and value["id"]:
                    value["id"] += 10
        block["instructions"].extend(duplicate)
        block["terminator"]["value"]["id"] = duplicate[-1]["result"]["id"]
        with self.assertRaises(InventoryMismatch):
            check_inventory(source, forged)
        forged = copy.deepcopy(result)
        forged["types"].append({"kind":"pointer", "address_space":1})
        forged["functions"][0]["params"][0]["ty"] = len(forged["types"]) - 1
        with self.assertRaisesRegex(InventoryMismatch, "x86 rotate parameter assignment changed"):
            check_inventory(source, forged)
        forged["functions"][0]["signature"]["params"][0] = len(forged["types"]) - 1
        with self.assertRaisesRegex(InventoryMismatch, "default-space SSA pointer"):
            check_inventory(source, forged)
        for field, bad in (
            ("parameter_id", 0.0), ("parameter_id", False), ("parameter_type", -len(result["types"])),
            ("parameter_type", False), ("parameter_type", len(result["types"])), ("signature_type", -2),
            ("block_id", False), ("definition_id", -1), ("definition_id", 1 << 64),
            ("result_type", -2), ("shift_type", True), ("address_space", False), ("width", 64.0),
        ):
            forged = copy.deepcopy(result)
            fn = forged["functions"][0]
            block = fn["blocks"][0]
            graph = block["instructions"]
            row, key = {
                "parameter_id": (fn["params"][0], "id"), "parameter_type": (fn["params"][0], "ty"),
                "signature_type": (fn["signature"], "result"), "block_id": (block, "id"),
                "definition_id": (graph[0]["result"], "id"), "result_type": (graph[5]["result"], "ty"),
                "shift_type": (graph[2]["result"], "ty"), "address_space": (forged["types"][0], "address_space"),
                "width": (forged["types"][1], "bits"),
            }[field]
            row[key] = bad
            with self.subTest(field=field, bad=bad), self.assertRaises(InventoryMismatch):
                check_inventory(source, forged)
        del result["provenance"]["x86_pointer_rotates"]
        with self.assertRaises(InventoryMismatch):
            check_inventory(source, result)


if __name__ == "__main__":
    unittest.main()
