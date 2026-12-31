"""Protected direct x86-64 branches on a matching Linux host.

The caller supplies one test-only callee. This checks the guest objects and
observable behavior, without claiming CET enforcement or provider closure.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import unittest

from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import Reader, check_inventory
from tests.test_ocore_native_constrained_fmul import require_elf_arch
from tests.test_ocore_native_eh_objects import Elf


DIRECT = """\
typedef unsigned long Word;
extern Word observe(Word, const char *);
Word direct(Word x) {
    Word y = (x & 1) ? observe(x, "Q!") : x ^ 85;
    return y + (x >> 3);
}
extern Word twin(Word x) __attribute__((alias("direct")));
"""

ENTRY = r"""
typedef unsigned long Word;
extern Word direct(Word);
extern Word twin(Word);
static Word calls, rows[512][5];
Word observe(Word x, const char *text) {
    ++calls;
    return x * 17 + ((Word)text[0] << 8) + text[1] + text[2];
}
__attribute__((force_align_arg_pointer,noreturn)) void _start(void) {
    for (Word i = 0; i < 512; ++i) {
        Word x = i < 256 ? i : ~(i - 256);
        rows[i][0] = x;
        rows[i][1] = direct(x);
        rows[i][2] = calls;
        rows[i][3] = twin(x);
        rows[i][4] = calls;
    }
    long n;
    __asm__ volatile("syscall" : "=a"(n) : "0"(1L), "D"(1L), "S"(rows), "d"(sizeof(rows))
                     : "memory", "rcx", "r11");
    __asm__ volatile("syscall" :: "a"(60L), "D"((long)(n != sizeof(rows))) : "memory", "rcx", "r11");
    __builtin_unreachable();
}
"""


def expected(tag, xor):
    mask = (1 << 64) - 1
    calls = 0
    rows = bytearray()
    for i in range(512):
        x = i if i < 256 else mask - (i - 256)
        odd = x & 1
        y = x * 17 + int.from_bytes(tag, "big") if odd else x ^ xor
        result = (y + (x >> 3)) & mask
        rows.extend(struct.pack("<5Q", x, result, calls + odd, result, calls + 2 * odd))
        calls += 2 * odd
    return bytes(rows)


class CetDirectTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    clang22_frontend = baseline.LlvmImportTests.clang22_frontend

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)

    def check_entry(self, raw):
        elf = Elf(raw)
        self.assertEqual(elf.machine, 62)
        note, = [s for s in elf.sections if s["name"] == ".note.gnu.property"]
        self.assertEqual((note["kind"], note["flags"], note["alignment"]), (7, 2, 8))
        self.assertEqual(elf.section_data(note["index"]),
                         struct.pack("<III4sIIII", 4, 16, 5, b"GNU\0", 0xc0000002, 4, 3, 0))
        entries = [s for s in elf.symbols if s["info"] & 15 == 2 and s["section"]]
        self.assertCountEqual([s["name"] for s in entries], ["direct", "twin"])
        self.assertEqual({s["info"] for s in entries}, {0x12})  # GLOBAL, FUNC
        self.assertEqual(len({(s["section"], s["value"], s["size"]) for s in entries}), 1)
        start = entries[0]["value"]
        text = elf.sections[entries[0]["section"]]
        self.assertEqual((text["name"], text["flags"]), (".text", 6))
        self.assertGreaterEqual(entries[0]["size"], 4)
        self.assertLessEqual(start + entries[0]["size"], text["size"])
        self.assertEqual(elf.section_data(text["index"])[start:start + 4],
                         bytes.fromhex("f3 0f 1e fa"), "missing ENDBR64 at the shared entry")
        return text["offset"] + start

    def test_direct_phi_and_alias(self):
        def need(ok, why):
            if not ok:
                if os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1":
                    self.fail(why)
                self.skipTest(why)

        need(platform.system() == "Linux" and platform.machine() == "x86_64"
             and struct.calcsize("P") == 8, "requires native x86-64 Linux LP64")
        compiler = Path(os.environ.get("OCOREC", baseline.ROOT / "target/debug/ocorec")).resolve()
        need(compiler.is_file(), "set OCOREC to a built compiler")
        if os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1":
            self.assertTrue(os.environ.get("OCORE_TEST_CLANG22"), "set OCORE_TEST_CLANG22")
        clang, _ = self.clang22_frontend()
        linker = (Path(os.environ.get("OCORE_TEST_LLVM22_BIN", Path(clang).parent)) / "ld.lld").absolute()
        need(linker.is_file(), "set OCORE_TEST_LLVM22_BIN to the SDK containing ld.lld")

        def run(*argv):
            p = subprocess.run(argv, cwd=self.directory, stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
            self.assertEqual(p.returncode, 0, (argv, p.stderr))
            return p

        flags = [clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-fcf-protection=full"]
        (self.directory / "direct.c").write_text(DIRECT)
        emit = [*flags, "-fstack-protector-strong"]
        run(*emit, "-S", "-emit-llvm", "direct.c", "-o", self.source)
        run(*emit, "-c", "direct.c", "-o", "reference.o")
        module = self.directory / "direct.json"
        target = "x86_64-unknown-none"
        run(compiler, self.source, "--input-kind", "llvm-ir", "--target", target, "--emit", "mir",
            "--llvm-library", self.library, "--llvm-sha256", self.library_sha256, "-o", module)
        ir = json.loads(module.read_bytes())
        check_inventory(Reader(self.library, self.library_sha256).read(self.source), ir)
        self.assertEqual(ir["x86_branch_protection"], dict(cf_protection_return=1, cf_protection_branch=1))
        self.assertEqual(ir["stack_protection"], [dict(function="direct", kind="sspstrong", buffer_size=8)])
        self.assertEqual([(a["name"], a["aliasee"]) for a in ir["aliases"]], [("twin", "direct")])
        string, = ir["globals"]
        self.assertEqual((string["name"], string["linkage"], string["initializer"]["bytes"]),
                         (".str", "private", list(b"Q!\0")))
        blocks, = [f["blocks"] for f in ir["functions"] if f["name"] == "direct"]
        self.assertCountEqual([b["terminator"]["op"] for b in blocks], ["branch", "jump", "jump", "return"])
        ops = [i["operation"] for b in blocks for i in b["instructions"]]
        self.assertEqual(sum(op["op"] == "phi" for op in ops), 1)
        call, = [op for op in ops if op["op"] == "call"]
        self.assertEqual((call["callee"]["name"], call["args"][1]["name"]), ("observe", ".str"))
        receipt = self.directory / "verified.json"
        run(compiler, module, "--input-kind", "native-ir", "--verify-native", "--receipt", receipt)
        verification = json.loads(receipt.read_bytes())
        self.assertIs(verification["verified"], True)
        self.assertEqual(verification["module_sha256"], hashlib.sha256(module.read_bytes()).hexdigest())
        run(compiler, module, "--input-kind", "native-ir", "--target", target, "--emit", "obj", "-o", "owned.o")

        (self.directory / "entry.c").write_text(ENTRY)
        run(*flags, "-fno-stack-protector", "-ffreestanding", "-fno-builtin", "-mno-red-zone",
            "-nostdinc", "-c", "entry.c", "-o", "entry.o")
        (self.directory / "changed.c").write_text(DIRECT.replace("Q!", "R?").replace("^ 85", "^ 84"))
        run(*emit, "-c", "changed.c", "-o", "changed.o")
        outputs = {}
        for lane in ("reference", "owned", "changed"):
            obj = self.directory / (lane + ".o")
            raw = bytearray(obj.read_bytes())
            start = self.check_entry(raw)
            if lane == "owned":
                raw[start] ^= 1  # Only alter the in-memory inspection copy.
                with self.assertRaisesRegex(AssertionError, "missing ENDBR64"):
                    self.check_entry(raw)
            image = self.directory / lane
            run(linker, "-static", "-e", "_start", "--no-undefined", "-z", "cet-report=error",
                "-z", "noexecstack", "--no-relax", "-o", image, "entry.o", obj)
            require_elf_arch(image, "x86_64", {2})
            result = run(image)
            self.assertEqual(result.stderr, b"")
            outputs[lane] = result.stdout
        self.assertEqual(outputs["reference"], expected(b"Q!", 85))
        self.assertEqual(outputs["owned"], outputs["reference"])
        self.assertEqual(outputs["changed"], expected(b"R?", 84))
        self.assertNotEqual(outputs["changed"], outputs["reference"])
