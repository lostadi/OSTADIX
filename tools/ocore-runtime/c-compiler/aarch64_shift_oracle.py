#!/usr/bin/env python3
"""Observe authored AArch64 shifted arithmetic with GNU binutils and QEMU user.

Requires Linux, Python 3.10+, trusted local AArch64 GNU as and ld.bfd, and
qemu-aarch64 with the cortex-a53 CPU. No external assembly or executable input.
Retain the private output directory (tool paths, host details, commands and logs).
For a successful run, set OCORE_AARCH64_SHIFT_REPORT to the absolute report.json
path and OCORE_AARCH64_SHIFT_REPORT_SHA256 to the printed digest, then run
cargo test --locked -p ostadix-api --lib replay_pinned_aarch64_shift_observations -- --ignored
"""
import argparse
import collections
import hashlib
import itertools
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys


MASK = 2**64 - 1
PAIRS = [
    (0, 0), (1, 1), (0, 1), (MASK, 1), (0x7fffffff, 1), (0x80000000, 1),
    (0x80000000, 0xffffffff), (0xffffffff, 1), (0xffffffff, 0xffffffff),
    (2**63-1, 1), (2**63, MASK), (2**63, 1), (2**63, 2**63),
    (MASK, MASK), (1, 0x8000000080000001), (0xabcdef0080000000, 0x44444444ffffffff),
    (0xaaaaaaaa55555555, 0x55555555aaaaaaaa), (0x0000000100000000, 0xffffffff00000000),
    (0x0123456789abcdef, 0xfedcba9876543210), (0x8888888888888888, 0x7777777777777777),
]
INPUTS = [(x, y, 0xfaceb00cd00d1234 ^ i, (i % 16) << 28) for i, (x, y) in enumerate(PAIRS)]
FORMS = [(0, 5, 1), (5, 5, 1), (1, 5, 1), (0, 5, 5), (0, 31, 1), (0, 5, 31), (31, 5, 1)]
SHIFTS = ("lsl", "lsr", "asr")
CODES = ("add", "adds", "sub", "subs")
CASES = [(width, op, shift, n, rd, rn, rm)
         for width, op, shift in itertools.product((32, 64), CODES, SHIFTS)
         for n in range(width) for rd, rn, rm in (FORMS if n in (0, 1, 5, width-1) else FORMS[:1])]


def require(value, why):
    if not value:
        raise ValueError(why)


def pin(path):
    data = path.read_bytes()
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def signed(v, bits):
    return v - (1 << bits) if v >= (1 << (bits - 1)) else v


def expected(case, vector):
    width, op, shift, n, rd, rn, rm = case
    x5, x1, x0, flags = vector
    regs = {0: x0, 1: x1, 5: x5, 31: 0}
    mod = 1 << width
    a, v = regs[rn] % mod, regs[rm] % mod
    if shift == "lsl":
        b = (v * (1 << n)) % mod
    elif shift == "lsr":
        b = v // (1 << n)
    else:
        b = (signed(v, width) // (1 << n)) % mod
    sub = op.startswith("sub")
    raw = a - b if sub else a + b
    out = raw % mod
    if rd != 31:
        regs[rd] = out
    if op.endswith("s"):
        total = signed(a, width) + (-1 if sub else 1) * signed(b, width)
        overflow = not (-mod//2 <= total < mod//2)
        carry = (a >= b) if sub else (raw >= mod)
        flags = ((out >= mod//2) << 31) | ((out == 0) << 30) | (carry << 29) | (overflow << 28)
    return regs[0], regs[1], regs[5], flags


def spelling(case):
    width, op, kind, n, rd, rn, rm = case
    def reg(num):
        return ("x" if width == 64 else "w") + ("zr" if num == 31 else str(num))
    return f"\t{op}\t{reg(rd)}, {reg(rn)}, {reg(rm)}, {kind} {n}"


def encoding(case):
    width, op, kind, n, rd, rn, rm = case
    return (0x0b000000 | (width == 64) << 31 | (op.startswith("sub")) << 30 | op.endswith("s") << 29
            | SHIFTS.index(kind) << 22 | rm << 16 | n << 10 | rn << 5 | rd)


def program():
    # Each vector runs the same straight-line sequence. Restore the three
    # operand registers and NZCV before each test, observe them immediately.
    total = len(CASES) * len(INPUTS) * 32
    code = [".arch armv8-a", ".text", ".global _start", "_start:", "adr x13,vectors",
            "adrp x15,output", "add x15,x15,:lo12:output", f"mov x14,#{len(INPUTS)}", "again:"]
    for case in CASES:
        code.extend(("ldp x5,x1,[x13]", "ldp x0,x2,[x13,#16]", "msr nzcv,x2", spelling(case),
                     "mrs x3,nzcv", "stp x0,x1,[x15],#16", "stp x5,x3,[x15],#16"))
    code.extend(("add x13,x13,#32", "subs x14,x14,#1", "b.ne again",
                 "mov x0,#1", "adrp x1,output", "add x1,x1,:lo12:output", "sub x2,x15,x1",
                 "mov x8,#64", "svc #0", "sub x1,x15,x1", "cmp x0,x1", "cset x0,ne",
                 "mov x8,#93", "svc #0", ".section .rodata", ".balign 8", "vectors:"))
    code.extend(".quad " + ", ".join(map(hex, vector)) for vector in INPUTS)
    code.extend((".bss", ".balign 16", "output:", f".skip {total}", '.section .note.GNU-stack,"",@progbits'))
    return "\n".join(code) + "\n"


def check_image(raw):
    """Check static AArch64 ELF and all arithmetic instructions before execution."""
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    require(header[0][:7] == b"\x7fELF\x02\x01\x01" and header[1:4] == (2, 183, 1),
            "expected ELF64 little-endian AArch64 ET_EXEC")
    require(header[9] == 56 and 0 < header[10] <= (len(raw) - header[5]) // 56,
            "invalid program header table")
    entries = []
    for i in range(header[10]):
        kind, flags, off, addr, _, size, mem, _ = struct.unpack_from("<II6Q", raw, header[5] + i*56)
        require(kind not in (2, 3) and flags & 3 != 3, "dynamic executable or writable code")
        if kind == 1:
            require(size <= mem and (not size or off + size <= len(raw)), "invalid load range")
            if addr <= header[4] < addr + mem:
                delta = header[4] - addr
                require(flags == 5 and delta + (4 + len(CASES)*7)*4 <= size,
                        "cases missing from entry segment")
                entries.append(off + delta)
    require(len(entries) == 1, "missing or ambiguous ELF entry")
    # Four setup instructions, then seven per case including three resets.
    first = entries[0] + (4 + 3)*4
    for i, case in enumerate(CASES):
        word, = struct.unpack_from("<I", raw, first + i*7*4)
        require(word == encoding(case), f"wrong instruction {i}: {word:#x}")
    return first


NEGATIVES = ["add x0,x5,x1,lsl 64", "sub w0,w5,w1,asr 32", "adds x0,x5,x1,lsr -1",
             "subs x0,x5,x1,ror 5", "sub x0,x5,w1,lsl 5", "adds x0,x5,x1,lsl 1,lsr 2"]


def compare(raw, reference):
    require(len(raw) == len(reference)*32, "wrong observation count")
    for i, row in enumerate(struct.iter_unpack("<4Q", raw)):
        require(row == reference[i],
                f"vector {i//len(CASES)}, case {i%len(CASES)}: got {row}, expected {reference[i]}")


def must_reject(check, *args):
    try:
        check(*args)
    except ValueError:
        return
    raise ValueError(f"{check.__name__} accepted altered evidence")


def differences(raw):
    # Distinguish the three specific wrong semantics on the observed vectors.
    mutants = collections.Counter()
    for i, row in enumerate(struct.iter_unpack("<4Q", raw)):
        vec, case = INPUTS[i//len(CASES)], CASES[i % len(CASES)]
        w, op, kind, n, rd, rn, rm = case
        if kind == "asr" and expected((w, op, "lsr", n, rd, rn, rm), vec) != row:
            mutants["asr_as_lsr"] += 1
        if op.endswith("s") and expected((w, op[:-1], kind, n, rd, rn, rm), vec) != row:
            mutants["unchanged_nzcv"] += 1
        if w == 32 and expected((64, op, kind, n, rd, rn, rm), vec) != row:
            mutants["word_as_xlen"] += 1
    require(len(mutants) == 3, "missing mutation detection")
    return mutants


def run(args, report, root):
    require(sys.platform == "linux", "requires a Linux host")
    cpu = next((x.partition(":")[2].strip() for x in Path("/proc/cpuinfo").read_text().splitlines()
                if x.startswith(("model name", "Hardware"))), "unreported")
    report["host"] = dict(system=platform.system(), kernel=platform.release(),
                          machine=platform.machine(), cpu=cpu, python=platform.python_version())
    report["script"] = pin(Path(__file__))
    library = args.binutils_lib_dir
    if library:
        library = library.resolve(strict=True)
        require(library.is_dir() and ":" not in str(library), "invalid binutils library directory")
        report["binutils_lib_dir"] = str(library)

    def invoke(key, label, argv, *, source=None, product=None, rejection=False):
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TZ="UTC", HOME=str(root), TMPDIR=str(root))
        if library and key != "qemu":
            env["LD_LIBRARY_PATH"] = str(library)
        tool = report["tools"][key]
        record = dict(tool=key, tool_sha256=tool["sha256"], label=label, argv=argv, status=None,
                      inputs={source: pin(root / source)} if source else {}, products={})
        report["commands"].append(record)
        out, err = root / (label+".stdout"), root / (label+".stderr")
        with out.open("xb") as stdout, err.open("xb") as stderr:
            record["status"] = subprocess.run([tool["path"], *argv], cwd=root, env=env,
                                              stdin=subprocess.DEVNULL, stdout=stdout,
                                              stderr=stderr, timeout=30).returncode
        record.update(stdout=pin(out), stderr=pin(err))
        if rejection:
            require(record["status"] == 1 and b"Error:" in err.read_bytes(), f"expected {label} rejection")
        else:
            require(record["status"] == 0 and not err.stat().st_size, f"failed {label}")
        if product:
            record["products"][product] = pin(root / product)
        return out.read_bytes()

    for key, name, prefix in [("as", args.assembler, "GNU assembler "),
                              ("ld", args.linker, "GNU ld "),
                              ("qemu", args.qemu, "qemu-aarch64 version ")]:
        location = shutil.which(name)
        require(location, f"missing executable {name}")
        path = Path(location).resolve(strict=True)
        tool = report["tools"][key] = dict(path=str(path), **pin(path))
        version = invoke(key, key, ["--version"]).decode().partition("\n")[0]
        require(version.startswith(prefix), f"unexpected {key} version")
        tool["version"] = version

    source = program()
    (root / "trial.s").write_text(source)
    reference = [expected(case, vec) for vec in INPUTS for case in CASES]
    (root / "expected.bin").write_bytes(b"".join(struct.pack("<4Q", *row) for row in reference))
    invoke("as", "assemble", ["-EL", "-mabi=lp64", "-o", "trial.o", "trial.s"],
           source="trial.s", product="trial.o")
    invoke("ld", "link", ["-static", "-nostdlib", "--build-id=none", "-e", "_start",
                          "-z", "noexecstack", "-o", "trial", "trial.o"],
           source="trial.o", product="trial")
    image = (root / "trial").read_bytes()
    first = check_image(image)
    altered = bytearray(image)
    altered[first] ^= 1
    must_reject(check_image, altered)
    actual = invoke("qemu", "run", ["-cpu", "cortex-a53", "./trial"], source="trial")
    compare(actual, reference)
    must_reject(compare, actual[32:], reference)
    must_reject(compare, bytes([actual[0] ^ 1]) + actual[1:], reference)
    report.update(encodings=len(CASES), vectors=len(INPUTS), comparisons=len(reference),
                  observed_differences=differences(actual), binary_negatives=1, output_negatives=2)
    for i, line in enumerate(NEGATIVES):
        (root / f"reject-{i}.s").write_text(".text\n" + line + "\n")
        invoke("as", f"reject-{i}", ["-o", "bad.o", f"reject-{i}.s"],
               source=f"reject-{i}.s", rejection=True)
        require(not (root / "bad.o").exists(), "malformed case left output")
        report["rejected"].append(line)

    for command in report["commands"]:
        for name, held in {**command["inputs"], **command["products"]}.items():
            require(pin(root / name) == held, f"changed {name}")
        for suffix in ("stdout", "stderr"):
            require(pin(root / (command["label"] + "." + suffix)) == command[suffix], "changed log")
    for tool in report["tools"].values():
        require(pin(Path(tool["path"])) == {k: tool[k] for k in ("bytes", "sha256")}, "changed tool")
    require(pin(Path(__file__)) == report["script"], "changed probe")
    require((root / "trial.s").read_bytes() == source.encode() and
            (root / "trial").read_bytes() == image and (root / "run.stdout").read_bytes() == actual and
            (root / "expected.bin").read_bytes() == actual, "changed evidence")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--assembler", default="aarch64-linux-gnu-as")
    p.add_argument("--linker", default="aarch64-linux-gnu-ld.bfd")
    p.add_argument("--qemu", default="qemu-aarch64")
    p.add_argument("--binutils-lib-dir", type=Path, help="trusted library directory for as and ld only")
    p.add_argument("--output", type=Path, required=True, help="new private directory")
    args = p.parse_args()
    root = args.output.absolute()
    root.mkdir(mode=0o700)
    report = dict(schema="aarch64-shift-probe/v1", status="FAILED", failures=[],
                  execution="qemu-user", cpu="cortex-a53", target="aarch64-linux-gnu",
                  authored_inputs=True, generated_code_tested=False, runtime_accepted=False,
                  native_execution_qualified=False, tools={}, commands=[], rejected=[])
    try:
        run(args, report, root)
        report["status"] = "OBSERVED"
    except (OSError, ValueError, struct.error, subprocess.SubprocessError) as exc:
        report["failures"].append(str(exc))
    report["files"] = {f.name: pin(f) for f in sorted(root.iterdir()) if f.is_file()}
    path = root / "report.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], report=str(path), **pin(path),
                          comparisons=report.get("comparisons", 0), failures=report["failures"])))
    return int(report["status"] != "OBSERVED")


if __name__ == "__main__":
    sys.exit(main())
