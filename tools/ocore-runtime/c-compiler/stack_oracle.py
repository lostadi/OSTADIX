#!/usr/bin/env python3
"""Bounded Linux x86-64 stack and flag probe. Requires GNU as/ld and objdump.

Only fixed instructions execute. All negative controls operate on copied
observations. No externally supplied addresses, code, flags or stack inputs.
Run with python3 -IB stack_oracle.py --output NEW_PRIVATE_DIRECTORY.
Keep raw outputs local. They include stack addresses and absolute file paths.
"""
import argparse
import hashlib
import json
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path

MASK = (1 << 64) - 1
FLAGS = 0x8d5  # CF PF AF ZF SF OF
ROW = struct.Struct("<16Q")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
SEEDS = [
    (0, 0xfedcba9876543210, 0),
    (1, 0x89abcdef01234567, 0),
    (MASK, 0x0102030405060708, 0x8000000000000000),
    (0x8000000000000000, 0xfdfdfdfdfdfdfdfd, 0x7fffffffffffffff),
    (0x89abcdef01234567, 0x76543210fedcba98, 0x1234567890abcdef),
    (0x1122334455667788, 0x8899aabbccddeeff, 0xfedcba9876543210),
]
# Displacements and operands below are generated here from closed test data.
# The initial kernel stack is kept, with a constant margin above the probe.
PREFIX = r"""
.text
.globl _start
.type _start,@function
_start:
    leaq -1024(%rsp), %rsp
    leaq observations(%rip), %rdi
.macro prep src, dst, mem, pad
    leaq -\pad(%rsp), %rsp
    movabsq $\src, %rax
    movabsq $\dst, %rcx
    movabsq $\mem, %r8
    cmpq %rax, %r8
    pushfq
    popq %r9
    movq %r9, 16(%rdi)
    movq %rax, 32(%rdi)
    movq %rcx, 48(%rdi)
    movq %rax, -16(%rsp)
    movq %rcx, -8(%rsp)
    movq %r8, 0(%rsp)
    movq %rax, 8(%rsp)
    movq %rsp, %r10
.endm
.macro before
    movq %r10, 0(%rdi)
    movq -8(%r10), %r9
    movq %r9, 64(%rdi)
    movq (%r10), %r9
    movq %r9, 72(%rdi)
    movq 8(%r10), %r9
    movq %r9, 80(%rdi)
.endm
.macro after adjust
    movq %rsp, 8(%rdi)
    movq %rax, 40(%rdi)
    movq %rcx, 56(%rdi)
    movq -8(%r10), %r9
    movq %r9, 88(%rdi)
    movq (%r10), %r9
    movq %r9, 96(%rdi)
    movq 8(%r10), %r9
    movq %r9, 104(%rdi)
    # Only after memory snapshots, since PUSHFQ writes a stack word.
    pushfq
    popq %r9
    movq %r9, 24(%rdi)
    leaq \adjust(%rsp), %rsp
    leaq 128(%rdi), %rdi
.endm
"""

def cases():
    for width, suffix, reg, sp, dst in [(8, "q", "rax", "rsp", "rcx"), (2, "w", "ax", "sp", "cx")]:
        for operand, source in [("%" + reg, "register"), ("%" + sp, "sp"),
                                ("(%rsp)", "memory"), ("8(%rsp)", "next")]:
            yield (f"push{suffix} {operand}", -width, source)
        yield (f"pop{suffix} %{dst}", width, "pop")
    for n in [-256, -129, -128, -8, -1, 0, 1, 8, 16, 127, 128, 256]:
        yield (f"addq ${n}, %rsp", n, "add")
        yield (f"subq ${n}, %rsp", -n, "sub")
    yield ("ret", 8, "return")

def make_program():
    rows, code = [], [PREFIX]
    for text, delta, kind in cases():
        for pad in ([0, 16, 32] if kind == "return" else [0, 1, 2, 7, 8, 15, 16, 31]):
            for a, c, m in SEEDS:
                index = len(rows)
                rows.append((text, delta, kind, pad, a, c, m))
                code.append(f"prep {a:#x},{c:#x},{m:#x},{pad}")
                if kind == "return":
                    # Direct call produces the only return address in use.
                    code += [f"leaq .Lresume{index}(%rip), %r11", "movq %r11, 112(%rdi)",
                             "call .Lleaf", f".Lresume{index}:",
                             f"leaq .Lresume{index}(%rip), %r11", "movq %r11, 120(%rdi)"]
                else:
                    code += ["before", text]
                code.append(f"after {pad if kind == 'return' else pad - delta}")
    size = ROW.size * len(rows)
    code += [f"""
    leaq 1024(%rsp), %rsp
    movl $1, %eax
    movl $1, %edi
    leaq observations(%rip), %rsi
    movl ${size}, %edx
    syscall
    cmpq %rdx, %rax
    setne %dil
    movzbl %dil, %edi
    movl $60, %eax
    syscall
.Lleaf:
    movq %rsp, %r10
    before
    ret
.bss
.balign 16
observations:
    .zero {size}
.section .note.GNU-stack,"",@progbits
"""]
    return rows, "\n".join(code)

def arithmetic(a, b, subtract):
    def signed(n):
        return n - (1 << 64) if n >> 63 else n
    total = a - b if subtract else a + b
    result = total & MASK
    negative = signed(a) - signed(b) if subtract else signed(a) + signed(b)
    bits = {
        0: not 0 <= total <= MASK,
        2: (result & 255).bit_count() % 2 == 0,
        4: (a & 15) < (b & 15) if subtract else (a & 15) + (b & 15) > 15,
        6: result == 0,
        7: bool(result >> 63),
        11: not -(1 << 63) <= negative < 1 << 63,
    }
    return sum(int(set_bit) << bit for bit, set_bit in bits.items())

def check(case, row, base):
    text, delta, kind, pad, a, c, m = case
    old, new, f0, f1, a0, a1, c0, c1, lo, mid, hi, bottom, top, upper, pc, resumed = row
    def same(actual, expected, cause):
        if actual != expected:
            raise ValueError(f"{cause}: expected {expected}, got {actual}")
    same(old, base - pad - (8 if kind == "return" else 0), "entry stack")
    same(new, (old + delta) & MASK, "stack delta")
    same((a0, a1, c0), (a, a, c), "register setup")
    same(f0 & FLAGS, arithmetic(m, a, True), "initial flags")
    wanted_flags = f0 & FLAGS
    if kind in ("add", "sub"):
        imm = delta if kind == "add" else -delta
        wanted_flags = arithmetic(old, imm & MASK, kind == "sub")
    same(f1 & FLAGS, wanted_flags, "arithmetic flags")
    if kind == "return":
        if not pc:
            raise ValueError("return address absent")
        same((mid, resumed), (pc, pc), "return address")
        same((lo, hi), (a, m), "return neighbors")
    else:
        same((pc, resumed, lo, mid, hi), (0, 0, c, m, a), "stack setup")
    want_bottom = lo
    want_c = c
    if kind in ("register", "sp", "memory", "next"):
        source = dict(register=a, sp=old, memory=mid, next=hi)[kind]
        # Little-endian bytes starting at old SP minus operand width.
        shift = 8 * (8 + delta)
        want_bottom = ((lo & ((1 << shift) - 1)) | source << shift) & MASK
    elif kind == "pop":
        mask = (1 << (8 * delta)) - 1
        want_c = (c & ~mask) | (mid & mask)
    same(c1, want_c, "pop result")
    same((bottom, top, upper), (want_bottom, mid, hi), "stack bytes")

def negative_controls(cases, rows, base):
    probes = [
        ("pushq %rsp", 11, lambda x: x[1], "stack bytes"),
        ("pushw %sp", 11, lambda x: (x[11] & ((1<<48)-1)) | ((x[1] & 65535)<<48), "stack bytes"),
        ("pushq (%rsp)", 11, lambda x: x[8], "stack bytes"),
        ("pushq 8(%rsp)", 11, lambda x: x[9], "stack bytes"),
        ("pushw %ax", 11, lambda x: x[4], "stack bytes"),
        ("popq %rcx", 7, lambda x: x[10], "pop result"),
        ("popw %cx", 7, lambda x: x[9] & 65535, "pop result"),
        ("addq $8, %rsp", 3, lambda x: x[2], "arithmetic flags"),
        ("subq $-129, %rsp", 1, lambda x: x[0] - 129, "stack delta"),
        ("ret", 1, lambda x: x[0], "stack delta"),
        ("ret", 14, lambda x: x[14] + 1, "return address"),
        ("ret", 3, lambda x: x[3] ^ 1, "arithmetic flags"),
    ]
    passed = []
    for text, n, modify, reason in probes:
        index = next(i for i, (case, row) in enumerate(zip(cases, rows))
                     if case[0] == text and modify(row) != row[n])
        mutated = list(rows[index])
        mutated[n] = modify(rows[index])
        try:
            check(cases[index], mutated, base)
        except ValueError as e:
            if str(e).startswith(reason + ":"):
                passed.append([index, text, reason])
                continue
            raise
        raise ValueError(f"accepted {text} mutation: {reason}")
    return passed

def pin(path):
    path = path.resolve(strict=True)
    data = path.read_bytes()
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    out = parser.parse_args().output
    out.mkdir(mode=0o700)
    out = out.resolve(strict=True)
    report = {
        "status": "FAILED",
        "commands": [],
        "failures": [],
        "script": pin(Path(__file__)),
        "python": pin(Path(sys.executable)),
        "environment": ENV,
        "host": {"isa": platform.machine(), "kernel": platform.release()},
        "scope": "native x86-64 bounded instruction oracle, no O-core or provider admission",
    }
    frozen = [report["script"], report["python"]]

    def check_inputs():
        for item in frozen:
            if pin(Path(item["path"])) != item:
                raise ValueError("changed input " + Path(item["path"]).name)

    def run(tag, argv):
        check_inputs()
        cmd = [str(v) for v in argv]
        row = {"argv": cmd, "executable": pin(Path(cmd[0]))}
        if row["executable"] not in frozen:
            raise ValueError("changed executable for " + tag)
        report["commands"].append(row)
        stdout, stderr = out / (tag + ".stdout"), out / (tag + ".stderr")
        with stdout.open("xb") as sout, stderr.open("xb") as serr:
            p = subprocess.run(cmd, cwd=out, env=ENV, stdout=sout, stderr=serr,
                               stdin=subprocess.DEVNULL, timeout=20, check=False)
        row.update(status=p.returncode, stdout=pin(stdout), stderr=pin(stderr))
        frozen.extend([row["stdout"], row["stderr"]])
        if p.returncode or stderr.stat().st_size or pin(Path(cmd[0])) != row["executable"]:
            raise ValueError("failed, noisy or changed " + tag)
        return stdout.read_bytes()

    try:
        if sys.platform != "linux" or platform.machine() != "x86_64":
            raise ValueError("requires native Linux x86-64")
        report["host"]["cpu"] = next(
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        )
        tools = {}
        for name in ("as", "ld", "objdump"):
            path = shutil.which(name, path=ENV["PATH"])
            if not path:
                raise ValueError("missing GNU tool " + name)
            tools[name] = path
            frozen.append(pin(Path(path)))
            run(name + "-version", [path, "--version"])
        workload, source = make_program()
        (out / "probe.s").write_text(source)
        (out / "inputs.json").write_text(json.dumps(workload, indent=1) + "\n")
        frozen.extend([pin(out / "probe.s"), pin(out / "inputs.json")])
        run("assemble", [tools["as"], "--64", "probe.s", "-o", "probe.o"])
        frozen.append(pin(out / "probe.o"))
        run("link", [
            tools["ld"], "-m", "elf_x86_64", "-static", "-z", "noexecstack",
            "probe.o", "-o", "probe",
        ])
        frozen.append(pin(out / "probe"))
        run("disassembly", [tools["objdump"], "-d", "probe"])
        raw = run("hardware", [out / "probe"])
        records = list(ROW.iter_unpack(raw))
        if len(records) != len(workload):
            raise ValueError("short or extra observation")
        for i, (case, row) in enumerate(zip(workload, records)):
            try:
                check(case, row, records[0][0])
            except ValueError as e:
                report["failures"].append([i, case[0], str(e)])
        report.update(
            cases=len(records),
            instructions=len(list(cases())),
            flag_mask=FLAGS,
            row_format=ROW.format,
            columns=(
                "old_sp new_sp flags_before flags_after rax_before rax_after rcx_before rcx_after "
                "old_minus_8 old_top old_plus_8 new_minus_8 new_top new_plus_8 expected_pc resumed_pc"
            ).split(),
            memory_addresses="All memory offsets are relative to old_sp.",
        )
        if not report["failures"]:
            report["negative_controls"] = negative_controls(workload, records, records[0][0])
            check_inputs()
            report["status"] = "STACK_ORACLE_MATCH"
    except Exception as e:
        report["failures"].append(repr(e))
    report["files"] = [pin(p) for p in sorted(out.iterdir()) if p.is_file()]
    (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], report.get("cases"), "failures", len(report["failures"]))
    return int(bool(report["failures"]))

if __name__ == "__main__":
    sys.exit(main())
