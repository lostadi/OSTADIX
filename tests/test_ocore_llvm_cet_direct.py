"""Protected direct x86-64 branches on a matching Linux host.

The caller supplies one test-only callee. This checks the guest objects and
observable behavior, without claiming CET enforcement or provider closure.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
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

SWITCH = """\
typedef unsigned long Word;
extern Word observe(Word, const char *);
Word direct(Word x) {
    Word y;
    switch ((unsigned int)x) {
    case -4:
    case -11: y = observe(x, "Q!"); break;
    case 0:   y = x + 31; break;
    case 7:   y = x ^ 85; break;
    case 128: y = x >> 3; break;
    default:  y = x * 7;
    }
    return y + x;
}
extern Word twin(Word x) __attribute__((alias("direct")));
"""

WEAK = DIRECT.replace("Word direct(", '__attribute__((visibility("hidden"))) Word direct(').replace(
    "y + (x >> 3)", "y + (x < 13 ? 13 : x)").replace('alias("direct")', 'weak, alias("direct")')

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
#ifdef SWITCH_KEYS
        if (i == 253) x = 0x1234567800000007UL;
        if (i == 254) x = 0x00000000fffffff5UL;
        if (i == 255) x = 0x87654321fffffffcUL;
#endif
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


def expected_switch(second):
    mask = (1 << 64) - 1
    calls = 0
    rows = bytearray()
    for i in range(512):
        x = i if i < 256 else mask - (i - 256)
        # Include non-sign-extended keys to expose a wrong full-width comparison.
        if 253 <= i <= 255:
            x = (0x1234567800000007, 0x00000000fffffff5, 0x87654321fffffffc)[i - 253]
        key = x & 0xffffffff
        observed = key in (0xfffffffc, second & 0xffffffff)
        if observed:
            value = x * 17 + 0x5121
        else:
            value = {0: x + 31, 7: x ^ 85, 128: x >> 3}.get(key, x * 7)
        result = (value + x) & mask
        rows.extend(struct.pack("<5Q", x, result, calls + observed, result, calls + 2 * observed))
        calls += 2 * observed
    return bytes(rows)


class CetDirectTests(unittest.TestCase):
    setUp = baseline.LlvmImportTests.setUp
    clang22_frontend = baseline.LlvmImportTests.clang22_frontend

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)

    def test_stack_pointer_sibling_transfer_has_no_spills_or_second_return_address(self):
        compiler = Path(os.environ.get("OCOREC", baseline.ROOT / "target/debug/ocorec")).resolve()
        if not compiler.is_file():
            if os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1":
                self.fail("set OCOREC to the matching compiler")
            self.skipTest("requires ocorec")
        clang, _ = self.clang22_frontend()
        source = self.directory / "frame.c"
        source.write_text("""
__attribute__((visibility("hidden"))) extern void notify(void *, void *);
void forward(void *p, int value) {
    register void *saved __asm__("rsp");
    __asm__ volatile("" : "=r"(saved));
    notify(p, saved);
}
""")
        options = [clang, "--target=x86_64-unknown-linux-gnu", "-O2", "-fPIC", "-ffp-model=strict",
                   "-fcf-protection=full", "-fstack-protector-strong", "-fno-omit-frame-pointer"]
        module = self.directory / "frame.json"
        reference, owned = (self.directory / name for name in ("ref.o", "owned.o"))
        subprocess.run([*options, "-S", "-emit-llvm", source, "-o", self.source], check=True, timeout=30)
        subprocess.run([*options, "-c", source, "-o", reference], check=True, timeout=30)
        target = "x86_64-unknown-none"
        subprocess.run([compiler, self.source, "--input-kind", "llvm-ir", "--target", target, "--emit", "mir",
                        "--llvm-library", self.library, "--llvm-sha256", self.library_sha256,
                        "-o", module], check=True, timeout=45)
        ir = json.loads(module.read_bytes())
        inventory = Reader(self.library, self.library_sha256).read(self.source)
        check_inventory(inventory, ir)
        inst = ir["functions"][0]["blocks"][0]["instructions"][0]
        self.assertEqual(inst["operation"]["op"], "x86_frame_stack_pointer")
        subprocess.run([compiler, module, "--input-kind", "native-ir", "--target", target,
                        "--emit", "obj", "-o", owned], check=True, timeout=45)
        for path in (reference, owned):
            elf = Elf(path.read_bytes())
            entry = elf.named["forward"]
            begin, section = entry["value"], entry["section"]
            self.assertEqual(entry["size"], 17)
            # endbr64, save rbp, establish the frame, read rsp, pop rbp, tail jmp.
            self.assertEqual(elf.section_data(section)[begin:begin + 17],
                             bytes.fromhex("f30f1efa 55 4889e5 4889e6 5d e900000000"))
            rel = elf.relocations[section][begin + 13]
            self.assertEqual((rel["kind"], rel["addend"], elf.symbols[rel["symbol"]]["name"]),
                             (4, -4, "notify"))
        original = self.source.read_text()
        for before, after in [('={rsp}', '={rbp}'), ('asm sideeffect', 'asm'),
                              ('tail call void', 'call void'), ('declare hidden', 'declare'),
                              ('"frame-pointer"="all"', '"frame-pointer"="none"'),
                              ('nounwind strictfp }', 'nounwind }')]:
            with self.subTest(before=before):
                self.assertIn(before, original)
                self.source.write_text(original.replace(before, after))
                with self.assertRaises(baseline.importer.ImportFailure) as raised:
                    baseline.importer.import_module(self.source, library_path=self.library,
                                                    expected_sha256=self.library_sha256)
                self.assertEqual(raised.exception.stage, "import")
        for field in ("layout", "abi", "owner", "cet", "policy", "argument", "position", "location"):
            with self.subTest(field=field):
                bad = copy.deepcopy(ir)
                body = bad["functions"][0]
                steps = body["blocks"][0]["instructions"]
                if field == "layout":
                    bad["target"]["data_layout"] = bad["target"]["data_layout"].removesuffix("-S128")
                elif field == "abi":
                    del body["source_abi"]
                elif field == "owner":
                    bad["functions"][1]["visibility"] = "default"
                elif field == "cet":
                    del bad["x86_branch_protection"]
                elif field == "policy":
                    bad["stack_protection"].clear()
                elif field == "argument":
                    steps[1]["operation"]["args"].reverse()
                elif field == "position":
                    steps.reverse()
                else:
                    steps[0]["operation"]["srcloc"] += 1
                with self.assertRaises(AssertionError):
                    check_inventory(inventory, bad)
                if field == "location":
                    continue  # Only the source reader knows the original location.
                invalid = self.directory / (field + ".json")
                invalid.write_text(json.dumps(bad))
                receipt = invalid.with_suffix(".receipt")
                result = subprocess.run([compiler, invalid, "--input-kind", "native-ir", "--verify-native",
                                         "--receipt", receipt], capture_output=True, timeout=30)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(receipt.exists())


    def check_entry(self, raw, weak=False):
        elf = Elf(raw)
        self.assertEqual(elf.machine, 62)
        note, = [s for s in elf.sections if s["name"] == ".note.gnu.property"]
        self.assertEqual((note["kind"], note["flags"], note["alignment"]), (7, 2, 8))
        self.assertEqual(elf.section_data(note["index"]),
                         struct.pack("<III4sIIII", 4, 16, 5, b"GNU\0", 0xc0000002, 4, 3, 0))
        entries = [s for s in elf.symbols if s["info"] & 15 == 2 and s["section"]]
        self.assertCountEqual([s["name"] for s in entries], ["direct", "twin"])
        self.assertEqual({s["name"]: s["info"] for s in entries},
                         {"direct": 0x12, "twin": 0x22 if weak else 0x12})  # STB_WEAK vs STB_GLOBAL, FUNC
        if weak:
            self.assertEqual({s["name"]: s["other"] for s in entries}, {"direct": 2, "twin": 0})
        self.assertEqual(len({(s["section"], s["value"], s["size"]) for s in entries}), 1)
        start = entries[0]["value"]
        text = elf.sections[entries[0]["section"]]
        self.assertEqual((text["name"], text["flags"]), (".text", 6))
        self.assertGreaterEqual(entries[0]["size"], 4)
        self.assertLessEqual(start + entries[0]["size"], text["size"])
        self.assertEqual(elf.section_data(text["index"])[start:start + 4],
                         bytes.fromhex("f3 0f 1e fa"), "missing ENDBR64 at the shared entry")
        return text["offset"] + start

    def check_dispatch(self, ir, dispatch, compiler):
        cases = dispatch["cases"]
        values = {int(c["value"]["bits"]): c["target"] for c in cases}
        self.assertEqual(set(values), {0xfffffffc, 0xfffffff5, 0, 7, 128})
        self.assertEqual(values[0xfffffffc], values[0xfffffff5])
        self.assertEqual(len({*values.values(), dispatch["default"]}), 5)
        pointer = next(i for i, ty in enumerate(ir["types"]) if ty["kind"] == "pointer")
        bad = self.directory / "bad.json"
        receipt = self.directory / "bad-verification.json"
        for variant, message in (
            ("duplicate", "duplicate case bit patterns"),
            ("dynamic", "typed integer constant"),
            ("target", "unknown block"),
            ("default", "unknown block"),
            ("indirect", "x86-64 CET: expected direct branches"),
        ):
            with self.subTest(variant=variant):
                changed = copy.deepcopy(ir)
                body = next(f for f in changed["functions"] if f["name"] == "direct")
                entry = next(b for b in body["blocks"] if b["id"] == body["entry"])
                term = entry["terminator"]
                first = term["cases"][0]
                if variant == "duplicate":
                    first["value"] = term["cases"][1]["value"]
                elif variant == "dynamic":
                    first["value"] = term["condition"]
                elif variant == "target":
                    first["target"] = 1000
                elif variant == "default":
                    term["default"] = 1000
                else:
                    entry["terminator"] = dict(op="indirect_branch", address=dict(kind="null", ty=pointer),
                                               destinations=sorted({*values.values(), dispatch["default"]}))
                bad.write_text(json.dumps(changed))
                result = subprocess.run([compiler, bad, "--input-kind", "native-ir", "--verify-native",
                                         "--receipt", receipt], cwd=self.directory, capture_output=True, timeout=45)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message.encode(), result.stderr)
                self.assertFalse(receipt.exists())

    def compare(self, body, changed, *, switch=False, weak=False):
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
        (self.directory / "direct.c").write_text(body)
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
        if weak:
            self.assertEqual(ir["aliases"][0]["linkage"], "weak")
            owner = next(f for f in ir["functions"] if f["name"] == "direct")
            self.assertEqual(owner["visibility"], "hidden")
            self.assertEqual([f["intrinsic"] for f in ir["functions"] if f["intrinsic"]], ["llvm.umax.i64"])
        string, = ir["globals"]
        self.assertEqual((string["name"], string["linkage"], string["initializer"]["bytes"]),
                         (".str", "private", list(b"Q!\0")))
        blocks, = [f["blocks"] for f in ir["functions"] if f["name"] == "direct"]
        edges = ["switch", *(["jump"] * 5), "return"] if switch else ["branch", "jump", "jump", "return"]
        self.assertCountEqual([b["terminator"]["op"] for b in blocks], edges)
        if switch:
            self.check_dispatch(ir, blocks[0]["terminator"], compiler)
        ops = [i["operation"] for b in blocks for i in b["instructions"]]
        self.assertEqual(sum(op["op"] == "phi" for op in ops), 1)
        call, = [op for op in ops if op["op"] == "call"]
        self.assertEqual((call["callee"]["name"], call["args"][1]["name"]), ("observe", ".str"))
        if weak:
            self.assertEqual([op["kind"] for op in ops if op["op"] == "integer_min_max"], ["umax"])
            for variant in ("nonentry", "odr", "register", "alias_call", "intrinsic_call", "other_intrinsic"):
                bad = copy.deepcopy(ir)
                alias = bad["aliases"][0]
                if variant == "nonentry":
                    alias["aliasee"] = "observe"
                elif variant == "odr":
                    alias["linkage"] = "weak_odr"
                elif variant == "register":
                    alias["name"] = "Rcx"
                elif variant in ("alias_call", "intrinsic_call"):
                    owner = next(f for f in bad["functions"] if f["name"] == "direct")
                    invoke = next(i["operation"] for b in owner["blocks"] for i in b["instructions"]
                                  if i["operation"]["op"] == "call")
                    if variant == "alias_call":
                        invoke["callee"]["name"] = "twin"
                        invoke["signature"] = owner["signature"]
                        invoke["args"] = invoke["args"][:1]
                    else:
                        decl = next(f for f in bad["functions"] if f["intrinsic"])
                        invoke["callee"]["name"] = decl["name"]
                        invoke["signature"] = decl["signature"]
                        invoke["args"] = [invoke["args"][0]] * 2
                else:
                    decl = next(f for f in bad["functions"] if f["intrinsic"])
                    decl["intrinsic"] = decl["name"] = "llvm.usub.sat.i64"
                source = self.directory / f"{variant}.json"
                incompatible = self.directory / f"{variant}.receipt"
                source.write_text(json.dumps(bad))
                result = subprocess.run([compiler, source, "--input-kind", "native-ir", "--verify-native",
                                         "--receipt", incompatible], cwd=self.directory, capture_output=True, timeout=45)
                self.assertEqual(result.returncode, 1, (variant, result.stderr))
                self.assertFalse(incompatible.exists())
        receipt = self.directory / "verified.json"
        run(compiler, module, "--input-kind", "native-ir", "--verify-native", "--receipt", receipt)
        verification = json.loads(receipt.read_bytes())
        self.assertIs(verification["verified"], True)
        self.assertEqual(verification["module_sha256"], hashlib.sha256(module.read_bytes()).hexdigest())
        run(compiler, module, "--input-kind", "native-ir", "--target", target, "--emit", "obj", "-o", "owned.o")

        if switch:
            objdump = linker.with_name("llvm-objdump")
            need(objdump.is_file(), "set OCORE_TEST_LLVM22_BIN to the SDK containing llvm-objdump")
            text = run(objdump, "-d", "--no-show-raw-insn", "owned.o").stdout.decode()
            self.assertNotIn("<unknown>", text)
            self.assertEqual(text.count("endbr64"), 1)
            # One compare and direct conditional jump per case. A jump
            # table or any indirect transfer requires separate CET review.
            self.assertEqual(len(re.findall(r"cmpq\s+%rcx, %rax\n\s*[a-f0-9]+:\s+je\s+0x", text)), 5)
            for line in text.splitlines():
                if re.search(r"\b(?:j\w+|callq?)\s", line):
                    self.assertRegex(line, r"^\s*[a-f0-9]+:\s+(?:j\w+|callq?)\s+0x[a-f0-9]+\b")

        (self.directory / "entry.c").write_text(("#define SWITCH_KEYS\n" if switch else "") + ENTRY)
        run(*flags, "-fno-stack-protector", "-ffreestanding", "-fno-builtin", "-mno-red-zone",
            "-nostdinc", "-c", "entry.c", "-o", "entry.o")
        (self.directory / "changed.c").write_text(changed)
        run(*emit, "-c", "changed.c", "-o", "changed.o")
        if weak:
            (self.directory / "replacement.c").write_text("unsigned long twin(unsigned long x) { return x ^ 73; }")
            run(*emit, "-c", "replacement.c", "-o", "replacement.o")
        outputs = {}
        for lane in ("reference", "owned", "changed"):
            obj = self.directory / (lane + ".o")
            raw = bytearray(obj.read_bytes())
            start = self.check_entry(raw, weak)
            if lane == "owned":
                raw[start] ^= 1  # Only alter the in-memory inspection copy.
                with self.assertRaisesRegex(AssertionError, "missing ENDBR64"):
                    self.check_entry(raw, weak)
            image = self.directory / lane
            run(linker, "-static", "-e", "_start", "--no-undefined", "-z", "cet-report=error",
                "-z", "noexecstack", "--no-relax", "-o", image, "entry.o", obj)
            require_elf_arch(image, "x86_64", {2})
            result = run(image)
            self.assertEqual(result.stderr, b"")
            outputs[lane] = result.stdout
            if weak:
                # The linker can select a different definition for the alias
                # without replacing the protected body it originally named.
                for index, objects in enumerate(((obj, "replacement.o"), ("replacement.o", obj))):
                    image = self.directory / f"{lane}-override-{index}"
                    run(linker, "-static", "-e", "_start", "--no-undefined", "-z", "cet-report=error",
                        "-z", "noexecstack", "--no-relax", "-o", image, "entry.o", *objects)
                    require_elf_arch(image, "x86_64", {2})
                    outputs[lane, index] = run(image).stdout
        return outputs

    def test_direct_phi_and_alias(self):
        outputs = self.compare(DIRECT, DIRECT.replace("Q!", "R?").replace("^ 85", "^ 84"))
        self.assertEqual(outputs["reference"], expected(b"Q!", 85))
        self.assertEqual(outputs["owned"], outputs["reference"])
        self.assertEqual(outputs["changed"], expected(b"R?", 84))
        self.assertNotEqual(outputs["changed"], outputs["reference"])

    def test_protected_switch_and_shared_edge(self):
        outputs = self.compare(SWITCH, SWITCH.replace("case -11:", "case -12:"), switch=True)
        self.assertEqual(outputs["reference"], expected_switch(-11))
        self.assertEqual(outputs["owned"], outputs["reference"])
        self.assertEqual(outputs["changed"], expected_switch(-12))
        self.assertNotEqual(outputs["changed"], outputs["reference"])

    def test_weak_entry_and_scalar_umax_allow_strong_replacement(self):
        outputs = self.compare(WEAK, WEAK.replace("13", "37"), weak=True)
        mask = (1 << 64) - 1
        for lane in ("reference", "owned", "changed"):
            for replacement in (None, 0, 1):
                calls = 0
                rows = bytearray()
                for i in range(512):
                    x = i if i < 256 else mask - (i - 256)
                    y = x * 17 + 0x5121 if x & 1 else x ^ 85
                    result = (y + max(x, 37 if lane == "changed" else 13)) & mask
                    before = calls + (x & 1)
                    calls = before + (x & 1) if replacement is None else before
                    twin = result if replacement is None else x ^ 73
                    rows.extend(struct.pack("<5Q", x, result, before, twin, calls))
                self.assertEqual(outputs[lane if replacement is None else (lane, replacement)], bytes(rows))
        self.assertNotEqual(outputs["owned"], outputs["changed"])
        self.assertNotEqual(outputs["owned"], outputs["owned", 0])
