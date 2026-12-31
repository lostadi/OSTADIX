"""Native x86-64 Linux bounded futex observations for the tied-register ABI.

Private test addresses, a mismatched wait value and a fresh process with
no waiters. These cases do not qualify a provider, scheduling or CET enforcement.
"""
import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import unittest

from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import InventoryMismatch, Reader, check_inventory
from tests.test_ocore_native_constrained_fmul import require_elf_arch
from tests.test_ocore_native_eh_objects import Elf

TARGET = "x86_64-unknown-none"
TRIPLE = "x86_64-unknown-linux-gnu"
LAYOUT = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
FEATURES = "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"
PROFILES = ("--atomic-profile", "coherent-ram-v1", "--linux-syscall-profile", "linux-user-raw-v1")
FUNCTIONS = ("wait_private", "wait_mode", "wake_private", "wake_mode")
CONSTRAINTS = b"={ax},0,{rdi},{rsi},{rdx},{r10},~{memory},~{cc},~{r11},~{cx},~{dirflag},~{fpsr},~{flags}"

# Clang's fixed-register lowering of mixed int/long arguments, including
# the two implicit-width null forms used by nptl/lowlevellock.c.
BODY = r"""
#define RAW(OP, VALUE, ZERO) do {                                          \
    register int operation __asm__("rsi") = (OP);                          \
    register long address __asm__("rdi") = (long)word;                     \
    register int value __asm__("rdx") = (VALUE);                           \
    register __typeof__(ZERO) last __asm__("r10") = (ZERO);                \
    long result;                                                           \
    __asm__ volatile("syscall\n\t" : "=a"(result) : "0"(202L),             \
                     "r"(address), "r"(operation), "r"(value), "r"(last)    \
                     : "memory", "cc", "r11", "cx");                       \
    return result;                                                         \
} while (0)

long wait_private(int *word) {
    if (__atomic_load_n(word, __ATOMIC_RELAXED) == 2) return 99;
    RAW(128, 2, 0L);
}
long wait_mode(int *word, int mode) { RAW(mode ^ 128, 2, 0L); }
long wake_private(int *word) { RAW(129, 1, 0); }
long wake_mode(int *word, int mode) { RAW(mode ^ 129, 1, 0); }
"""

ENTRY = r"""
extern long wait_private(int *);
extern long wait_mode(int *, int);
extern long wake_private(int *);
extern long wake_mode(int *, int);
static int word = 37;
static long out[7];

__attribute__((force_align_arg_pointer,noreturn)) void _start(void) {
    out[0] = wait_private(&word);
    out[1] = wait_mode(&word, 0);
    out[2] = wait_mode(&word, 128);
    out[3] = wake_private(&word);
    out[4] = wake_mode(&word, 0);
    out[5] = wake_mode(&word, 128);
    out[6] = word;
    long written;
    __asm__ volatile("syscall" : "=a"(written) : "0"(1L), "D"(1L), "S"(out), "d"(sizeof out)
                     : "memory", "rcx", "r11");
    __asm__ volatile("syscall" :: "a"(60L), "D"((long)(written != sizeof out)) : "memory", "rcx", "r11");
    __builtin_unreachable();
}
"""


def operations(ir):
    for function in ir["functions"]:
        for block in function["blocks"]:
            for index, inst in enumerate(block["instructions"]):
                op = inst["operation"]
                if op["op"] == "linux_syscall":
                    yield dict(function=function["name"], block=block["id"], instruction=index,
                               constant_number="202", arity=4), op


class FutexTests(unittest.TestCase):
    clang22_frontend = baseline.LlvmImportTests.clang22_frontend

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)

    def setUp(self):
        baseline.LlvmImportTests.setUp(self)
        strict = os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1"
        unavailable = self.fail if strict else self.skipTest
        if (platform.system(), platform.machine(), struct.calcsize("P")) != ("Linux", "x86_64", 8):
            unavailable("requires native x86-64 Linux LP64")
        self.compiler = Path(os.environ.get("OCOREC", baseline.ROOT / "target/debug/ocorec")).resolve()
        if not self.compiler.is_file():
            unavailable("set OCOREC to a built compiler")
        if strict:
            self.assertTrue(os.environ.get("OCORE_TEST_CLANG22"), "set OCORE_TEST_CLANG22")
        clang, _ = self.clang22_frontend()
        self.linker = Path(os.environ.get("OCORE_TEST_LLVM22_BIN", Path(clang).parent)) / "ld.lld"
        if not self.linker.is_file():
            unavailable("set OCORE_TEST_LLVM22_BIN to the SDK containing ld.lld")
        self.common = [clang, "--target=" + TRIPLE, "-O2", "-fcf-protection=full"]
        self.flags = [*self.common, "-g", "-frounding-math", "-ftrapping-math", "-fstack-protector-strong"]
        (self.directory / "body.c").write_text(BODY)
        self.command(*self.flags, "-S", "-emit-llvm", "body.c", "-o", self.source)
        self.module = self.directory / "native.json"

    def command(self, *argv, status=0, timeout=30):
        proc = subprocess.run(argv, cwd=self.directory, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        self.assertEqual(proc.returncode, status, (argv, proc.stderr))
        return proc

    def capture(self, source, output, profiles=PROFILES, *, status=0):
        return self.command(self.compiler, source, "--input-kind", "llvm-ir", "--target", TARGET, "--emit", "mir",
                            "--llvm-library", self.library, "--llvm-sha256", self.library_sha256, *profiles,
                            "--llvm-metadata-diagnostics", "metadata.json", "-o", output, status=status)

    def test_witness_and_rejections(self):
        self.capture(self.source, self.module)
        ir = json.loads(self.module.read_bytes())
        original = Reader(self.library, self.library_sha256).read(self.source)
        check_inventory(original, ir)
        raw = json.loads((self.directory / "metadata.json").read_bytes())
        self.assertIs(raw["import_complete"], True)
        self.assertEqual(raw["input_sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(raw["parser"]["sha256"], self.library_sha256)
        self.assertEqual(ir["target"]["triple"], TRIPLE)
        self.assertEqual(ir["target"]["data_layout"], LAYOUT)
        for fn in ir["functions"]:
            self.assertEqual(fn["source_abi"]["target_cpu"], "x86-64")
            self.assertEqual(fn["source_abi"]["target_features"], FEATURES)
        self.assertEqual(ir["target"]["linux_syscall_profile"], "linux_user_raw_v1")
        self.assertEqual(ir["target"]["strict_fp_profile"], "integer_linux_syscall_v1")
        self.assertEqual(ir["target"]["atomic_profile"], "coherent_ram_v1")
        self.assertEqual(ir["x86_branch_protection"], dict(cf_protection_branch=1, cf_protection_return=1))
        self.assertCountEqual(ir["stack_protection"],
                              [dict(function=f, kind="sspstrong", buffer_size=8) for f in FUNCTIONS])
        self.assertCountEqual([site["function"] for site, _ in operations(ir)], FUNCTIONS)
        for site, op in operations(ir):
            witness = op["source"]
            self.assertEqual(witness["site"], dict(function=site["function"], block=site["block"],
                                                    source_instruction=site["instruction"]))
            self.assertEqual(witness["schema"], "ocore.llvm-linux-syscall-source/v1")
            self.assertEqual(bytes(witness["assembly"]), b"syscall\n\t")
            self.assertEqual(bytes(witness["constraints"]), CONSTRAINTS)
            self.assertEqual([v["width"] for v in witness["srcloc"]["operands"]], [64, 64])
            self.assertIs(witness["side_effects"], True)
            self.assertFalse(witness.get("constant_ranges"))
            signature = witness["signature"]
            last = 64 if site["function"].startswith("wait") else 32
            self.assertEqual([ir["types"][k]["bits"] for k in [signature["result"], *signature["params"]]],
                             [64, 64, 64, 32, 32, last])
            self.assertEqual(op["number"], dict(kind="int", bits="202", ty=signature["params"][0]))
            self.assertEqual(op["arguments"][3], dict(kind="int", bits="0", ty=signature["params"][-1]))

        # Actual source identities need an independent input, beyond structural verification.
        changed = copy.deepcopy(ir)
        _, altered = next(operations(changed))
        altered["source"]["srcloc"]["operands"][0]["bits"] = "1"
        with self.assertRaises(InventoryMismatch):
            check_inventory(original, changed)

        for field, mutate in [
            ("number", lambda m, op: op["number"].update(bits="201")),
            ("timeout", lambda m, op: op["arguments"][3].update(bits="1")),
            ("constraints", lambda m, op: op["source"]["constraints"].pop()),
            ("assembly", lambda m, op: op["source"]["assembly"].pop()),
            ("effects", lambda m, op: op["source"].update(side_effects=False)),
            ("profile", lambda m, op: m["target"].pop("linux_syscall_profile")),
            ("abi", lambda m, op: m["target"].update(triple="x86_64-unknown-linux-musl")),
            ("layout", lambda m, op: m["target"].update(data_layout=LAYOUT + "-p257:64:64")),
            ("cpu", lambda m, op: m["functions"][0]["source_abi"].update(target_cpu="x86-64-v2")),
            ("features", lambda m, op: m["functions"][0]["source_abi"].update(target_features=FEATURES + ",+avx")),
            ("ordinal", lambda m, op: op["source"]["site"].update(source_instruction=99)),
        ]:
            with self.subTest(field=field):
                changed = copy.deepcopy(ir)
                _, op = next(operations(changed))
                mutate(changed, op)
                bad, receipt = self.directory / "bad.json", self.directory / "bad-receipt.json"
                bad.write_text(json.dumps(changed))
                self.command(self.compiler, bad, "--input-kind", "native-ir", "--verify-native", "--receipt",
                             receipt, status=1)
                self.assertFalse(receipt.exists())

    def test_fresh_source_controls(self):
        text = self.source.read_text()
        edits = [
            ("i64 202,", "i64 201,"),
            ("i64 0) #", "i64 1) #"),
            ("i32 0) #", "i32 1) #"),
            ("i32 128, i32 2", "i64 128, i32 2"),
            ("{r10},", "{r9},"),
            ("~{memory},", ""),
            (TRIPLE, "x86_64-unknown-linux-musl"),
            (LAYOUT, LAYOUT + "-p257:64:64"),
            ('"target-cpu"="x86-64"', '"target-cpu"="x86-64-v2"'),
            (FEATURES, FEATURES + ",+avx"),
        ]
        for idx, (before, after) in enumerate(edits):
            with self.subTest(edit=before):
                self.assertIn(before, text)
                wrong = self.directory / "wrong.ll"
                wrong.write_text(text.replace(before, after, 1))
                output = self.directory / f"rejected-{idx}.json"
                self.capture(wrong, output, status=1)
                self.assertFalse(output.exists())
                diagnostics = json.loads((self.directory / "metadata.json").read_bytes())
                self.assertIs(diagnostics["import_complete"], False)
                self.assertEqual(diagnostics["input_sha256"], hashlib.sha256(wrong.read_bytes()).hexdigest())
        self.capture(self.source, self.module, PROFILES[:2], status=1)
        self.assertFalse(self.module.exists())
        # Atomic profile absence must block object emission for the monotonic word load.
        self.capture(self.source, self.module, PROFILES[2:])
        error = self.command(self.compiler, self.module, "--input-kind", "native-ir", "--emit", "obj",
                             "--target", TARGET, "-o", "no-atomics.o", status=1)
        self.assertIn(b"coherent_ram_v1", error.stderr)
        self.assertFalse((self.directory / "no-atomics.o").exists())

    def inspect_object(self, raw, requirement=None):
        elf = Elf(raw)
        self.assertEqual(elf.machine, 62)
        symbols = [s for s in elf.symbols if s["section"] and s["info"] & 15 == 2]
        self.assertCountEqual([s["name"] for s in symbols], FUNCTIONS)
        for symbol in symbols:
            start = symbol["value"]
            self.assertEqual(elf.section_data(symbol["section"])[start:start + 4], bytes.fromhex("f3 0f 1e fa"))
        note, = [s for s in elf.sections if s["name"] == ".note.gnu.property"]
        self.assertEqual(elf.section_data(note["index"]),
                         struct.pack("<III4sIIII", 4, 16, 5, b"GNU\0", 0xc0000002, 4, 3, 0))
        if requirement is None:
            return
        platform_note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
        self.assertEqual((platform_note["kind"], platform_note["flags"], platform_note["alignment"]), (7, 2, 4))
        payload = elf.section_data(platform_note["index"])
        owner, size, kind = struct.unpack_from("<III", payload)
        self.assertEqual((owner, kind, payload[12:20]), (6, 1, b"Ocore\0\0\0"))
        self.assertEqual(json.loads(payload[20:20+size]), requirement)
        self.assertEqual(payload[20+size:], bytes((-size) % 4))
        return (elf.sections[symbols[0]["section"]]["offset"] + symbols[0]["value"], note["offset"] + 24,
                platform_note["offset"] + payload.index(b"202"))

    def test_bounded_wait_and_zero_wake(self):
        self.capture(self.source, self.module)
        ir = json.loads(self.module.read_bytes())
        check_inventory(Reader(self.library, self.library_sha256).read(self.source), ir)
        self.command(self.compiler, self.module, "--input-kind", "native-ir", "--verify-native",
                     "--receipt", "receipt.json")
        receipt = json.loads((self.directory / "receipt.json").read_bytes())
        self.assertIs(receipt["verified"], True)
        self.assertEqual(receipt["module_sha256"], hashlib.sha256(self.module.read_bytes()).hexdigest())
        self.assertIs(receipt["platform_resource_closure_complete"], False)
        requirement = dict(schema="ocore.linux-provider-requirement/v1", profile="linux_user_raw_v1",
                           architecture="x86_64", execution_environment="linux_compatible_user_process_v1",
                           privilege="user_mode_only", sites=[s for s, _ in operations(ir)])
        self.assertEqual(receipt["required_platform_interfaces"], [requirement])
        self.command(self.compiler, self.module, "--input-kind", "native-ir", "--emit", "obj",
                     "--target", TARGET, "-o", "owned.o")
        self.command(*self.flags, "-c", "body.c", "-o", "reference.o")
        (self.directory / "entry.c").write_text(ENTRY)
        self.command(*self.common, "-fno-stack-protector", "-ffreestanding", "-fno-builtin", "-mno-red-zone",
                     "-nostdinc", "-c", "entry.c", "-o", "entry.o")
        # All waits expect 2 against an isolated word set to 37. A timeout
        # fails the test. No changed object or source reaches this runner.
        expected = struct.pack("<7q", -errno.EAGAIN, -errno.EAGAIN, -errno.EAGAIN, 0, 0, 0, 37)
        for name in ("reference", "owned"):
            obj = self.directory / (name + ".o")
            raw = obj.read_bytes()
            if name == "owned":
                for offset in self.inspect_object(raw, requirement):
                    changed = bytearray(raw)
                    changed[offset] ^= 1
                    with self.assertRaises(AssertionError):
                        self.inspect_object(changed, requirement)
            else:
                self.inspect_object(raw)
            image = self.directory / name
            self.command(self.linker, "-static", "-e", "_start", "--no-undefined", "-z", "cet-report=error",
                         "-z", "noexecstack", "--no-relax", "-o", image, "entry.o", obj)
            require_elf_arch(image, "x86_64", {2})
            result = self.command(image, timeout=3)
            self.assertEqual((result.stdout, result.stderr), (expected, b""))
