"""Native Linux x86-64 control for pointer data stored through fixed AS257 addresses.

Each static, freestanding child starts without a TLS runtime. It installs
an isolated aligned byte array as FS base, calls only our fixture and
exits via a syscall. Offsets are test inputs. No actual glibc state, signal
handling, stack unwinding, platform closure or cross-ISA execution is tested.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile
import unittest

from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import Reader, check_inventory
from tests.test_ocore_native_constrained_fmul import require_catalog_profiles, require_elf_arch
from tests.test_ocore_native_eh_objects import Elf

TRIPLE = "x86_64-unknown-linux-gnu"
TARGET = "x86_64-unknown-none"
TLS = "linux-elf-static-nonpreemptive-v1"
# Keep real pointer bits above 32 and identical in both static images.
ORIGIN = 0x120000500000
BASE = ORIGIN + 256
GUARDS = (0, 1, 2**64 - 1, 2**63, 0xabcdef0100020304, 0x1122334455667788)

BODY = r"""
typedef void *pointer;
typedef pointer __attribute__((address_space(257))) *slot;
#define CELL(N) (*(slot)(N))
#ifndef WRITE
#define WRITE 760
#endif
extern void observe(void);
pointer thread_self(void) { return CELL(16); }
unsigned long read_guard(void) { return *(unsigned long __attribute__((address_space(257))) *)48; }
pointer current(void) { return CELL(760); }
pointer exchange(pointer value) {
    pointer old = CELL(760);
    CELL(WRITE) = value;
    return old;
}
pointer temporary(pointer value) {
    pointer old = CELL(760);
    CELL(WRITE) = value;
    observe();
    pointer observed = CELL(760);
    CELL(WRITE) = old;
    return observed;
}
void publish_self(void) { CELL(WRITE) = CELL(16); }
"""

ENTRY = r"""
.section .note.gnu.property,"a",@note
.p2align 3
.long 4,16,5
.asciz "GNU"
.long 0xc0000002,4,3,0
.section .note.GNU-stack,"",@progbits
.section .rodata
.p2align 3
grid: .incbin "grid.bin"
limit:
.data
.p2align 12
arena: .zero 256
base: .zero 1024
.set slot, base+760
.set guard,base+48
.bss
.p2align 3
fsbase: .quad 0
replacement: .quad 0
record:
serial: .quad 0
self: .quad 0
guard1: .quad 0
before: .quad 0
old: .quad 0
second: .quad 0
visits: .quad 0
published: .quad 0
returned: .quad 0
restored: .quad 0
after: .quad 0
guard2: .quad 0
page: .zero 1280
end_record:
.text
.macro getfs
    movl $158,%eax
    movl $0x1003,%edi
    leaq fsbase(%rip),%rsi
    syscall
    testq %rax,%rax
    jne .Lerror
.endm
.macro observe_value name, dst
    call \name
    movq %rax,\dst(%rip)
.endm
.globl _start
.type _start,@function
_start:
    endbr64
    getfs
    cmpq $0,fsbase(%rip)
    jne .Lerror
    # Single-threaded static child with no libc or loader. Install inert test data.
    movl $158,%eax
    movl $0x1002,%edi
    leaq base(%rip),%rsi
    syscall
    testq %rax,%rax
    jne .Lerror
    getfs
    leaq base(%rip),%r15
    cmpq %r15,fsbase(%rip)
    jne .Lerror
    leaq grid(%rip),%r12
.Lnext:
    leaq 32(%r12),%rsi
    leaq arena(%rip),%rdi
    movl $160,%ecx
    cld
    rep movsq
    movq $0,visits(%rip)
    movq 16(%r12),%rax
    movq %rax,replacement(%rip)
    observe_value thread_self,self
    observe_value read_guard,guard1
    observe_value current,before
    movq 0(%r12),%rdi
    observe_value exchange,old
    observe_value current,second
    movq 8(%r12),%rdi
    observe_value temporary,returned
    observe_value current,restored
    call publish_self
    observe_value current,after
    observe_value read_guard,guard2
    leaq arena(%rip),%rsi
    leaq page(%rip),%rdi
    movl $160,%ecx
    cld
    rep movsq
    movl $1,%eax
    movl $1,%edi
    leaq record(%rip),%rsi
    movl $end_record-record,%edx
    syscall
    cmpq $end_record-record,%rax
    jne .Lerror
    incq serial(%rip)
    addq $1312,%r12
    leaq limit(%rip),%rcx
    cmpq %rcx,%r12
    jb .Lnext
    jne .Lerror
    xorl %edi,%edi
    jmp .Lexit
.Lerror:
    movl $61,%edi
.Lexit:
    movl $60,%eax
    syscall
    ud2
.size _start,.-_start

.globl observe
.type observe,@function
observe:
    endbr64
    incq visits(%rip)
    movq slot(%rip),%rax
    movq %rax,published(%rip)
    movq replacement(%rip),%rax
    movq %rax,slot(%rip)
    movabsq $0x1dad2eef3bbc48ff,%rax
    movq %rax,%rdi
    movq %rax,%rsi
    movq %rax,%rcx
    movq %rax,%rdx
    movq %rax,%r8
    movq %rax,%r9
    movq %rax,%r10
    movq %rax,%r11
    ret
.size observe,.-observe
"""


def vectors():
    values = (0, BASE + 80, BASE + 240, BASE + 448, BASE + 824, ORIGIN + 8)
    for i, guard in enumerate(GUARDS):
        initial, next_, temp, replacement = (values[(i + j) % len(values)] for j in range(4))
        page = bytearray(hashlib.shake_256(b"synthetic-fs" + bytes([i])).digest(1280))
        for at, value in [(16, BASE), (48, guard), (760, initial)]:
            struct.pack_into("<Q", page, 256 + at, value)
        yield initial, next_, temp, replacement, guard, page


def expected(wrong):
    """The observer reads and replaces the real slot during temporary()."""
    raw = bytearray()
    for i, (initial, next_, temp, replacement, guard, page) in enumerate(vectors()):
        second, published, restored, after = next_, temp, next_, BASE
        if wrong:
            # The control stores into the adjacent word. The observer still
            # changes the real slot, and the original restore misses it too.
            second, published, restored, after = initial, initial, replacement, replacement
            struct.pack_into("<Q", page, 256 + 752, BASE)
        raw += struct.pack("<12Q", i, BASE, guard, initial, initial, second, 1, published,
                           replacement, restored, after, guard)
        struct.pack_into("<Q", page, 256 + 760, after)
        raw += page
    return bytes(raw)


class FsAccessExecution(unittest.TestCase):
    clang22_frontend = baseline.LlvmImportTests.clang22_frontend

    @classmethod
    def setUpClass(cls):
        baseline.LlvmImportTests.setUpClass.__func__(cls)

    def setUp(self):
        unavailable = self.fail if os.environ.get("OCORE_TEST_REQUIRE_ALL_ISAS") == "1" else self.skipTest
        if (platform.system(), platform.machine(), struct.calcsize("P")) != ("Linux", "x86_64", 8):
            unavailable("requires native x86-64 Linux LP64")
        self.compiler = Path(os.environ.get("OCOREC", baseline.ROOT / "target/debug/ocorec")).resolve()
        if not self.compiler.is_file():
            unavailable("set OCOREC to the compiler under test")
        clang, _ = self.clang22_frontend()
        self.linker = Path(os.environ.get("OCORE_TEST_LLVM22_BIN", Path(clang).parent)) / "ld.lld"
        if not self.linker.is_file():
            unavailable("set OCORE_TEST_LLVM22_BIN to the LLVM22 SDK bin directory")
        self.clang = [clang, "--target=" + TRIPLE, "-O2", "-fcf-protection=full", "-fPIC", "-fstack-protector-strong"]
        retained = os.environ.get("OCORE_TEST_FS_EXECUTION_OUTPUT_DIR")
        if retained:
            Path(retained).mkdir(parents=True, exist_ok=True)
            self.directory = Path(tempfile.mkdtemp(prefix="fs-", dir=retained)).resolve()
        else:
            baseline.LlvmImportTests.setUp(self)
        self.log = self.directory / "commands.jsonl"

    def command(self, *args, status=0):
        process = subprocess.run(args, cwd=self.directory, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        with self.log.open("a") as log:
            print(json.dumps(dict(argv=list(map(str, args)), status=process.returncode,
                                  stdout_sha256=hashlib.sha256(process.stdout).hexdigest(),
                                  stderr=process.stderr.decode(errors="replace"))), file=log)
        self.assertEqual(process.returncode, status, (args, process.stderr))
        return process.stdout

    def check_image(self, path):
        require_elf_arch(path, "x86_64", {2})
        raw = path.read_bytes()
        start, = struct.unpack_from("<Q", raw, 32)
        width, count = struct.unpack_from("<HH", raw, 54)
        self.assertEqual(width, 56)
        segments = [struct.unpack_from("<II6Q", raw, start + width * i) for i in range(count)]
        self.assertFalse(any(s[0] in (2, 3, 7) for s in segments))  # No DYNAMIC, INTERP, TLS.
        self.assertEqual([s[1] for s in segments if s[0] == 0x6474e551], [6])
        self.assertTrue(all(s[1] in (4, 5, 6) for s in segments if s[0] == 1))
        self.assertTrue(any(s[:2] == (1, 6) and s[3] == ORIGIN and s[6] >= 1280 for s in segments))

    def check_ownership(self, module, offset, proof, obj):
        reads, stores = module["provenance"]["x86_fs_reads"], module["provenance"]["x86_fs_stores"]
        self.assertEqual([r["offset"] for r in reads], [16, 48, 760, 760, 760, 760, 16])
        self.assertEqual([s["offset"] for s in stores], [offset] * 4)
        self.assertEqual([s["value"] for s in stores], [0, 0, 1, 0])
        self.assertEqual([r["profile"] for r in reads],
                         ["x86_64_linux_fs_load_ptr_v1", "x86_64_linux_fs_load64_v1"] + ["x86_64_linux_fs_load_ptr_v1"] * 5)
        self.assertEqual({s["profile"] for s in stores}, {"x86_64_linux_fs_store_ptr_v1"})
        self.assertEqual(module["x86_branch_protection"], dict(cf_protection_branch=1, cf_protection_return=1))
        names = ["thread_self", "read_guard", "current", "exchange", "temporary", "publish_self"]
        self.assertCountEqual(module["stack_protection"],
                              [dict(function=f, kind="sspstrong", buffer_size=8) for f in names])
        requirement = dict(schema="ocore.x86-fs-thread-context/v2", architecture="x86_64",
                           execution_environment="linux_compatible_user_process_v1", privilege="user_mode_only",
                           address_space=257, fs_base_alignment=16, bytes_per_access=8,
                           tls_profile=TLS.replace("-", "_"), reads=reads, stores=stores, provider_qualified=False)
        self.assertIs(proof["platform_resource_closure_complete"], False)
        self.assertEqual(json.dumps(proof["required_platform_interfaces"], sort_keys=True),
                         json.dumps([requirement], sort_keys=True))
        elf = Elf(obj.read_bytes())
        self.assertEqual(elf.machine, 62)
        symbols = [s for s in elf.symbols if s["section"] and s["info"] & 15 == 2]
        self.assertCountEqual([s["name"] for s in symbols], names)
        for entry in symbols:
            start = entry["value"]
            self.assertEqual(elf.section_data(entry["section"])[start:start+4], bytes.fromhex("f30f1efa"))
        note, = [s for s in elf.sections if s["name"] == ".note.ocore.platform"]
        data = elf.section_data(note["index"])
        owner, size, kind = struct.unpack_from("<III", data)
        self.assertEqual((owner, kind, data[12:20]), (6, 1, b"Ocore\0\0\0"))
        self.assertEqual(json.dumps(json.loads(data[20:20+size]), sort_keys=True),
                         json.dumps(requirement, sort_keys=True))
        self.assertEqual(data[20+size:], bytes((-size) % 4))

    def build(self, offset, reader):
        root = self.directory
        source, mir, proof, obj = (root / f"case-{offset}.{suffix}" for suffix in ("ll", "json", "proof", "o"))
        reference = root / f"clang-{offset}.o"
        args = [*self.clang, f"-DWRITE={offset}", "body.c"]
        self.command(*args, "-S", "-emit-llvm", "-o", source)
        self.command(*args, "-c", "-o", reference)
        capture = [self.compiler, source, "--input-kind", "llvm-ir", "--emit", "mir", "--target", TARGET,
                   "--llvm-library", self.library, "--llvm-sha256", self.library_sha256]
        self.command(*capture, "-o", mir, status=1)
        self.assertFalse(mir.exists())
        self.command(*capture, "--tls-profile", TLS, "-o", mir)
        module = json.loads(mir.read_bytes())
        check_inventory(reader.read(source), module)
        self.command(self.compiler, mir, "--input-kind", "native-ir", "--verify-native", "--receipt", proof)
        self.command(self.compiler, mir, "--input-kind", "native-ir", "--emit", "obj", "--target", TARGET, "-o", obj)
        receipt = json.loads(proof.read_bytes())
        self.assertIs(receipt["verified"], True)
        self.assertEqual(receipt["module_sha256"], hashlib.sha256(mir.read_bytes()).hexdigest())
        self.check_ownership(module, offset, receipt, obj)
        for key, item in (("clang", reference), ("owned", obj)):
            require_elf_arch(item, "x86_64", {1})
            image = root / f"{key}-{offset}"
            self.command(self.linker, "--image-base=0x120000000000", f"-Tdata={ORIGIN:#x}", "-static",
                         "--no-undefined", "--no-relax", "-z", "noexecstack", "-z", "cet-report=error",
                         "-e", "_start", "entry.o", item, "-o", image)
            self.check_image(image)
            yield image

    def test_fs_access_round_trip(self):
        require_catalog_profiles(json.loads(self.command(self.compiler, "--list-targets")))
        (self.directory / "body.c").write_text(BODY)
        (self.directory / "entry.s").write_text(ENTRY)
        grid = b"".join(struct.pack("<4Q", n, t, r, 0) + page for _, n, t, r, _, page in vectors())
        (self.directory / "grid.bin").write_bytes(grid)
        self.command(self.clang[0], "--target=" + TRIPLE, "-c", "entry.s", "-o", "entry.o")
        reader = Reader(self.library, self.library_sha256)
        images = {offset: list(self.build(offset, reader)) for offset in (760, 752)}
        for offset, pair in images.items():
            outputs = []
            for image in pair:
                output = self.command(image)
                image.with_suffix(".bin").write_bytes(output)
                outputs.append(output)
            self.assertEqual(outputs, [expected(offset == 752)] * 2)
        self.assertNotEqual(expected(False), expected(True))


if __name__ == "__main__":
    unittest.main()
