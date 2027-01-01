"""Explicit thread-pointer reads in freestanding Linux guest images.

A disposable QEMU process supplies four tiny copies of a static TLS image.
The observer prepares and selects them directly. This tests the primitive
and its ABI independently of pthread startup, signal handling and providers.
No guest code or thread-pointer writes execute in the host process.
Set OCORE_TEST_THREAD_POINTER_DIR to retain inputs, images and raw output.
Across targets, the two local-exec addresses differ by the AArch64 TCB
bias. Every other field must agree exactly. Within one target all 128
bytes in each positive observation must agree across all three images.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest

from tests import test_ocore_llvm_import as baseline
from tests.ocore_llvm_source_inventory import Reader, check_inventory
from tests.test_ocore_llvm_optimizer_promises import SDK
from tests.test_ocore_llvm_thread_pointer import source
from tests.test_ocore_native_weak import elf_symbols


PROFILE = "linux-elf-static-nonpreemptive-v1"
SEED = 0x1234567812345600
STACK = 0x408000
STEPS = 20
WIDTH = 128
COMMON = f"""
.section .tdata,"awT",%progbits
.p2align 3
seed: .quad {SEED}
.section .tbss,"awT",%nobits
.p2align 3
cold: .space 8
.section .guest,"aw",%nobits
.p2align 12
.space 32768
stack:
.space 1024
output: .space {STEPS * WIDTH}
.text
.globl _start
.type _start,%function
_start:
"""
ARM = COMMON + f"""
    adrp x8,stack
    add x8,x8,:lo12:stack
    mov sp,x8
    adrp x21,output
    add x21,x21,:lo12:output
    mov x19,#0
    mov x29,#0x4711
    mov x28,#0x1832
    mov x27,#0x2119
again:
    and x10,x19,#3
    mov x11,#144
    madd x10,x10,x11,x8
    add x20,x10,#112
    msr tpidr_el0,x20
    mrs x9,tpidr_el0
    add x24,x9,:tprel_hi12:seed
    add x24,x24,:tprel_lo12_nc:seed
    cmp x19,#4
    b.hs ready
    adrp x10,template
    ldr x10,[x10,:lo12:template]
    stp x10,xzr,[x24]
ready:
    ldp x25,x26,[x24]
    stp x19,x8,[x21]
    stp x20,x9,[x21,#24]
    str x24,[x21,#56]
    stp x25,x26,[x21,#72]
    bl observe_tp
    mov x8,sp
    mrs x9,tpidr_el0
    str x8,[x21,#16]
    stp x0,x9,[x21,#40]
    add x11,x9,:tprel_hi12:cold
    add x11,x11,:tprel_lo12_nc:cold
    str x11,[x21,#64]
    ldp x10,x11,[x24]
    stp x10,x11,[x21,#88]
    stp x29,x28,[x21,#104]
    str x27,[x21,#120]
    add x19,x19,#1
    add x25,x25,x19
    add x26,x26,x25
    stp x25,x26,[x24]
    add x21,x21,#{WIDTH}
    cmp x19,#{STEPS}
    b.lo again
    mov x0,#1
    sub x1,x21,#{WIDTH * STEPS}
    mov x2,#{WIDTH * STEPS}
    mov x8,#64
    svc #0
    cmp x0,#{WIDTH * STEPS}
    cset x0,ne
    mov x8,#93
    svc #0
"""
RV = COMMON + f"""
    .option norelax
    la sp,stack
    la s2,output
    li s1,0
    li s0,0x4711
    li s8,0x1832
    li s9,0x2119
again:
    andi t0,s1,3
    li t1,144
    mul t0,t0,t1
    add t0,t0,sp
    addi s3,t0,112
    mv tp,s3
    lui s4,%tprel_hi(seed)
    add s4,s4,tp,%tprel_add(seed)
    addi s4,s4,%tprel_lo(seed)
    li t1,4
    bgeu s1,t1,ready
    la t0,template
    ld t0,0(t0)
    sd t0,0(s4)
    sd zero,8(s4)
ready:
    ld s5,0(s4)
    ld s6,8(s4)
    sd s1,0(s2)
    sd sp,8(s2)
    sd s3,24(s2)
    sd tp,32(s2)
    sd s4,56(s2)
    sd s5,72(s2)
    sd s6,80(s2)
    call observe_tp
    sd sp,16(s2)
    sd a0,40(s2)
    sd tp,48(s2)
    lui t0,%tprel_hi(cold)
    add t0,t0,tp,%tprel_add(cold)
    addi t0,t0,%tprel_lo(cold)
    sd t0,64(s2)
    ld t0,0(s4)
    ld t1,8(s4)
    sd t0,88(s2)
    sd t1,96(s2)
    sd s0,104(s2)
    sd s8,112(s2)
    sd s9,120(s2)
    addi s1,s1,1
    add s5,s5,s1
    add s6,s6,s5
    sd s5,0(s4)
    sd s6,8(s4)
    addi s2,s2,{WIDTH}
    li t0,{STEPS}
    bltu s1,t0,again
    li a0,1
    la a1,output
    li a2,{WIDTH * STEPS}
    li a7,64
    ecall
    li t0,{WIDTH * STEPS}
    sub a0,a0,t0
    snez a0,a0
    li a7,93
    ecall
"""


def probes(rv):
    read = "mv a0,tp" if rv else "mrs x0,tpidr_el0"
    variants = {
        "assembly": "",
        "wrong-register": "mv a0,sp" if rv else "mov x0,sp",
        "wrong-bias": "addi a0,a0,8" if rv else "add x0,x0,#8",
        "change-tp": "addi tp,tp,16" if rv else "add x11,x0,#16\nmsr tpidr_el0,x11",
        "change-seed": "sd zero,0(a0)" if rv else "str xzr,[x0,#16]",
        "lose-fp": "li s0,0" if rv else "mov x29,xzr",
    }
    for name, extra in variants.items():
        yield name, f""".text
.globl observe_tp
.type observe_tp,%function
observe_tp:
    {read}
    {extra}
    ret
.size observe_tp,.-observe_tp
"""


def expected(rv, control=None):
    # AArch64 local-exec data follows two TCB words. RV64 starts at tp.
    bias = 0 if rv else 16
    state = [(SEED, 0)] * 4
    for i in range(STEPS):
        slot = i % len(state)
        seed, cold = state[slot]
        tp = STACK + 112 + slot * 144
        result = {"wrong-register": STACK, "wrong-bias": tp + 8}.get(control, tp)
        after = tp + 16 if control == "change-tp" else tp
        row = [i, STACK, STACK, tp, tp, result, after, tp + bias, after + bias + 8,
               seed, cold, 0 if control == "change-seed" else seed, cold,
               0 if control == "lose-fp" else 0x4711, 0x1832, 0x2119]
        yield struct.pack("<16Q", *row)
        value = seed + i + 1
        state[slot] = value, cold + value


def check_trace(raw, rv, control=None):
    if len(raw) != WIDTH * STEPS:
        raise ValueError("incomplete TP trace")
    for i, row in enumerate(expected(rv, control)):
        if raw[i * WIDTH:(i + 1) * WIDTH] != row:
            raise ValueError(f"unexpected TP observation at row {i}")


def artifact(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            h.update(chunk)
    return {"path": str(path), "sha256": h.hexdigest(), "bytes": Path(path).stat().st_size}


class ThreadPointerTests(unittest.TestCase):
    def test_exact_assembly_controls(self):
        for rv in (False, True):
            trace = b"".join(expected(rv))
            check_trace(trace, rv)
            for changed in (trace[:-1], trace + b"\0"):
                with self.assertRaisesRegex(ValueError, "incomplete"):
                    check_trace(changed, rv)
            for pos in range(0, WIDTH, 8):
                changed = bytearray(trace)
                changed[pos + (STEPS - 1) * WIDTH] ^= 1
                with self.assertRaisesRegex(ValueError, "unexpected"):
                    check_trace(changed, rv)

    def command(self, *argv):
        command = list(map(str, argv))
        proc = subprocess.run(command, capture_output=True, timeout=60)
        index = len(self.report["commands"])
        logs = {}
        for kind in ("stdout", "stderr"):
            path = self.root / f"run-{index:02d}.{kind}"
            path.write_bytes(getattr(proc, kind))
            logs[kind] = artifact(path)
        self.report["commands"].append(dict(argv=command, status=proc.returncode, **logs))
        self.assertEqual(proc.returncode, 0, f"{command}: {proc.stderr.decode(errors='replace')}")
        return proc.stdout

    def inspect(self, path, rv, original=None):
        data = path.read_bytes()
        self.assertEqual(data[:6], b"\x7fELF\x02\x01")
        self.assertEqual(struct.unpack_from("<HH", data, 16), (2 if original is not None else 1, 243 if rv else 183))
        if rv:
            self.assertEqual(data[48] & 6, 4, "requires RV64 LP64D")
        symbols = elf_symbols(path)
        fn = symbols["observe_tp"]
        self.assertEqual(fn["type"], 2)
        self.assertGreater(fn["size"], 0)
        if original is None:
            sections, = struct.unpack_from("<Q", data, 40)
            stride, count = struct.unpack_from("<HH", data, 58)
            self.assertEqual(stride, 64)
            self.assertTrue(0 < fn["section"] < count)
            _, kind, flags, _, start, length = struct.unpack_from(
                "<II4Q", data, sections + fn["section"] * stride)
            self.assertEqual((kind, flags & 7), (1, 6))
            self.assertLessEqual(fn["value"] + fn["size"], length)
            offset = start + fn["value"]
            return data[offset:offset + fn["size"]]
        self.assertEqual(symbols["stack"]["value"], STACK)
        self.assertEqual(symbols["output"]["value"], STACK + 1024)
        self.assertEqual([(symbols[n]["type"], symbols[n]["value"]) for n in ("seed", "cold")],
                         [(6, 0), (6, 8)])
        start, = struct.unpack_from("<Q", data, 32)
        size, count = struct.unpack_from("<HH", data, 54)
        self.assertEqual(size, 56)
        segments = [struct.unpack_from("<II6Q", data, start + k * size) for k in range(count)]
        self.assertFalse(any(row[0] in (2, 3) for row in segments), "dynamic guest")
        (_, flags, offset, addr, _, initial, total, align), = (row for row in segments if row[0] == 7)
        self.assertEqual((flags, addr, initial, total, align), (4, symbols["template"]["value"], 8, 16, 8))
        self.assertEqual(data[offset:offset + initial], struct.pack("<Q", SEED))
        self.assertEqual(struct.unpack_from("<Q", data, 24)[0], symbols["_start"]["value"])
        loads = [row for row in segments if row[0] == 1]
        self.assertTrue(all(s[1] in (4, 5, 6) and s[5] <= s[6]
                            and s[2] + s[5] <= len(data) for s in loads))
        self.assertTrue(any(s[1] == 6 and s[3] + s[5] <= STACK - 32768
                            and STACK + 1024 + STEPS * WIDTH <= s[3] + s[6] for s in loads))
        self.assertTrue(any(s[3] <= addr and addr + initial <= s[3] + s[5]
                            and s[2] + addr - s[3] == offset for s in loads))
        code, = (s[2] + fn["value"] - s[3] for s in loads if s[1] == 5
                 and s[3] <= fn["value"] and fn["value"] + fn["size"] <= s[3] + s[5])
        self.assertEqual(fn["size"], len(original))
        self.assertEqual(data[code:code + fn["size"]], original)

    def produce(self, folder, rv):
        arch = "riscv64" if rv else "aarch64"
        body, triple, layout = source(rv)
        original = folder / "input.ll"
        original.write_text(f'target triple = "{triple}"\ntarget datalayout = "{layout}"\n' + body)
        tools = self.tools
        flags = [tools["clang"], "--no-default-config", "--target=" + triple]
        if rv:
            flags.extend(["-march=rv64gc", "-mabi=lp64d"])

        def compile_one(path):
            out = path.with_suffix(".o")
            self.command(*flags, "-c", path, "-o", out)
            return out

        entry = folder / "entry.s"
        entry.write_text(RV if rv else ARM)
        observer = compile_one(entry)
        objects = {"clang": compile_one(original)}
        for name, code in probes(rv):
            path = folder / f"{name}.s"
            path.write_text(code)
            objects[name] = compile_one(path)
        module, proof = folder / "module.json", folder / "verification.json"
        target = arch + "-unknown-none"
        self.command(tools["ocorec"], original, "--input-kind", "llvm-ir", "--target", target,
                     "--tls-profile", PROFILE, "--llvm-library", self.library,
                     "--llvm-sha256", self.library_sha256, "--emit", "mir", "-o", module)
        inventory = Reader(self.library, self.library_sha256).read(original)
        (folder / "inventory.json").write_text(json.dumps(inventory, indent=2) + "\n")
        self.assertFalse(check_inventory(inventory, json.loads(module.read_bytes()))["provider_resolution_complete"])
        self.command(tools["ocorec"], module, "--input-kind", "native-ir", "--verify-native", "--receipt", proof)
        receipt = json.loads(proof.read_bytes())
        self.assertIs(receipt["verified"], True)
        self.assertEqual(receipt["module_sha256"], artifact(module)["sha256"])
        objects["owned"] = folder / "owned.o"
        self.command(tools["ocorec"], module, "--input-kind", "native-ir", "--target", target,
                     "--emit", "obj", "-o", objects["owned"])
        return observer, objects

    def compare(self, rv):
        arch, cpu = ("riscv64", "rv64") if rv else ("aarch64", "max")
        folder = self.root / arch
        folder.mkdir()
        observer, objects = self.produce(folder, rv)
        linker = self.tools["lld"]
        flavor = ["-flavor", "gnu"] if linker.name == "lld" else []
        lane = self.report["lanes"][arch] = dict(cpu=cpu, engine="QEMU user", images={})
        results = {}
        for name, obj in objects.items():
            code = self.inspect(obj, rv)
            image = folder / f"{name}.elf"
            self.command(linker, *flavor, "-static", "--no-relax", "--section-start=.guest=0x400000",
                         "--defsym=template=ADDR(.tdata)", "-o", image, observer, obj)
            self.inspect(image, rv, code)
            raw = self.command(self.tools[arch], "-cpu", cpu, image)
            (folder / f"{name}.bin").write_bytes(raw)
            positive = name in ("clang", "assembly", "owned")
            check_trace(raw, rv, None if positive else name)
            results[name] = raw
            if not positive:
                with self.assertRaisesRegex(ValueError, "unexpected TP"):
                    check_trace(raw, rv)
                for start in range(0, len(raw), WIDTH):
                    self.assertNotEqual(raw[start:start+WIDTH], results["clang"][start:start+WIDTH])
            lane["images"][name] = {"rows": STEPS, "changed": 0 if positive else STEPS}
        self.assertEqual(len(lane["images"]), 8)
        self.assertEqual(results["clang"], results["assembly"])
        self.assertEqual(results["clang"], results["owned"])
        lane["files"] = [artifact(path) for path in sorted(folder.iterdir())]
        return results

    def test_guest_comparisons(self):
        baseline.LlvmImportTests.setUpClass.__func__(type(self))
        parent = os.environ.get("OCORE_TEST_THREAD_POINTER_DIR")
        if parent:
            Path(parent).mkdir(parents=True, exist_ok=True)
            self.root = Path(tempfile.mkdtemp(prefix="tp-", dir=parent)).resolve()
        else:
            tmp = tempfile.TemporaryDirectory(prefix="tp-")
            self.addCleanup(tmp.cleanup)
            self.root = Path(tmp.name)
        sdk = Path(os.environ.get("OCORE_TEST_LLVM22_BIN", SDK))
        self.tools = dict(clang=sdk/"clang", lld=Path(os.environ.get("LD_LLD", sdk/"ld.lld")),
                          llvm=self.library, ocorec=Path(os.environ.get("OCORE_TEST_OCOREC")
                               or os.environ.get("OCOREC") or baseline.ROOT / "target/debug/ocorec"))
        for arch in ("aarch64", "riscv64"):
            command = os.environ.get(f"OCORE_TEST_QEMU_{arch.upper()}", "qemu-" + arch)
            self.tools[arch] = Path(shutil.which(command) or command)
        self.report = dict(schema="ostadix.thread-pointer-guests/v1", status="FAILED",
                           platform=platform.platform(), commands=[], lanes={},
                           tools={key: artifact(path) for key, path in self.tools.items()},
                           profile=PROFILE, runtime_accepted=False, native_execution_qualified=False,
                           thread_lifecycle_qualified=False, all_isa_identity_qualified=False)
        try:
            self.report["versions"] = {key: self.command(self.tools[key], "--version").decode().splitlines()[0]
                                       for key in ("clang", "aarch64", "riscv64")}
            arm, rv = self.compare(False), self.compare(True)
            self.assertEqual(set(arm), set(rv))
            for name in arm:
                pairs = zip(struct.iter_unpack("<16Q", arm[name]), struct.iter_unpack("<16Q", rv[name]), strict=True)
                for a, b in pairs:
                    self.assertEqual([x - y for x, y in zip(a, b)], [0]*7 + [16, 16] + [0]*7)
            self.assertEqual(self.report["tools"], {key: artifact(path) for key, path in self.tools.items()})
            self.report.update(status="MATCHED", comparisons=STEPS * 8, tcb_bias={"aarch64": 16, "riscv64": 0})
        finally:
            (self.root / "report.json").write_text(json.dumps(self.report, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
