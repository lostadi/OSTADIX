#!/usr/bin/env python3
"""Differential test of the `ocorec --emit exe` x86-64 encoder against LLVM.

Device under test: crates/ostadix-api/src/ocore/native_exe_x86_64.rs, compiled
standalone with rustc through tests/fixtures/ocorec_native_exe/encdiff_driver.rs
(it imports nothing else from the compiler). Reference: llvm-mc (assembler)
and llvm-objdump (decoder), which share no code with the encoder.

Corpus: a systematic synthetic set (every general register; base/index/scale
shapes including rsp/rbp/r12/r13 bases; 8/16/32/64-bit operands for each
supported form; immediate range edges; symbolic fixups; out-of-range values;
wrong-width and malformed operands and must-reject controls; extended after
independent review),
plus every distinct instruction line harvested from assembly files passed
with --harvest (for example `ocorec --emit asm` output for real programs).

Verdicts per line:
  MATCH        identical bytes; for fixups, identical offset and addend
  EQUIV        different bytes that decode, alone and completely, to the same
               normalized instruction as LLVM's own encoding
  MISMATCH     the encoder's bytes decode differently, partially or not at all
  FIXUP        same concrete bytes but a fixup whose resolution would differ
  REJECTED     the encoder refuses a line LLVM accepts (explicit, fail-closed)
  ACCEPTS_BAD  the encoder emits bytes for a line LLVM refuses
  BOTH_REJECT  both refuse
Exit status 1 when any MISMATCH, FIXUP or ACCEPTS_BAD exists (a silent
miscompilation risk). Refused harvested lines are reported as coverage gaps.
"""

from __future__ import annotations

import argparse
import collections
import itertools
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENCODER = ROOT / "crates/ostadix-api/src/ocore/native_exe_x86_64.rs"
DRIVER = ROOT / "tests/fixtures/ocorec_native_exe/encdiff_driver.rs"

R64 = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()
R32 = "eax ecx edx ebx esp ebp esi edi r8d r9d r10d r11d r12d r13d r14d r15d".split()
R16 = "ax cx dx bx sp bp si di r8w r9w r10w r11w r12w r13w r14w r15w".split()
R8 = "al cl dl bl spl bpl sil dil r8b r9b r10b r11b r12b r13b r14b r15b".split()
HI8 = "ah ch dh bh".split()
BY = {8: R64, 4: R32, 2: R16, 1: R8}
PTR = {8: "qword ptr", 4: "dword ptr", 2: "word ptr", 1: "byte ptr"}


def _disp(d: int) -> str:
    return "" if d == 0 else (f"+{d}" if d > 0 else f"-{-d}")


def mem_forms(full: bool) -> list[str]:
    forms = [f"[{b}{_disp(d)}]" for b in R64 for d in (0, 8, -8, 127, -128, 128, -129, 0x12345678, -0x12345678)]
    if full:
        for b, i, s, d in itertools.product(("rax", "rsp", "rbp", "r12", "r13", "r15"),
                                            ("rax", "rbp", "r12", "r13", "r15", "r9"), (1, 2, 4, 8), (0, -8, 0x100)):
            forms.append(f"[{b}+{i if s == 1 else f'{i}*{s}'}{_disp(d)}]")
        for i, s, d in itertools.product(("rcx", "rbp", "r13"), (1, 4, 8), (0, 16)):
            forms.append(f"[{i}*{s}{_disp(d)}]")
        forms += ["[0x1000]", "[0x7ffff000]"]
    return forms


IMMS = {1: (0, 1, -1, 127, -128, 255), 2: (0, 1, -1, 128, -129, 0x7fff, -0x8000, 0xffff),
        4: (0, 1, -1, 128, -129, 0x7fffffff, -0x80000000, 0xffffffff),
        8: (0, 1, -1, 128, -129, 0x7fffffff, -0x80000000)}
MOV_IMM64 = (0x80000000, 0xffffffff, 0x123456789, -0x123456789, 0x7fffffffffffffff,
             -0x8000000000000000, 9223372036854775808, 18446744073709551615)


def synthetic() -> list[str]:
    full, core = mem_forms(True), mem_forms(False)
    out: list[str] = []
    add = out.append
    for size, regs in BY.items():
        for a in regs:
            for b in (regs[0], regs[4], regs[5], regs[12], regs[13], regs[15]):
                add(f"mov {a}, {b}")
            for v in IMMS[size] + (MOV_IMM64 if size == 8 else ()):
                add(f"mov {a}, {v}")
        for m in (full if size == 8 else core):
            add(f"mov {regs[1]}, {PTR[size]} {m}")
            add(f"mov {PTR[size]} {m}, {regs[9]}")
        for m in core:
            for v in IMMS[size][:4]:
                add(f"mov {PTR[size]} {m}, {v}")
    for h in HI8:
        add(f"mov {h}, al"); add(f"mov al, {h}"); add(f"mov {h}, 5"); add(f"mov {h}, sil"); add(f"mov {h}, r9b")
    for m in full:
        add(f"lea rax, {m}"); add(f"lea r13, {m}")
    for m in core:
        add(f"lea eax, {m}")
    for op in ("add", "or", "and", "sub", "xor", "cmp", "adc", "sbb"):
        for size, regs in BY.items():
            for a in (regs[0], regs[3], regs[4], regs[8], regs[12], regs[13], regs[15]):
                add(f"{op} {a}, {regs[6]}"); add(f"{op} {regs[6]}, {a}")
                for v in IMMS[size]:
                    add(f"{op} {a}, {v}")
            for m in core:
                add(f"{op} {regs[2]}, {PTR[size]} {m}")
                add(f"{op} {PTR[size]} {m}, {regs[2]}")
                add(f"{op} {PTR[size]} {m}, 1")
                add(f"{op} {PTR[size]} {m}, {-129 if size > 1 else 200}")
    for size, regs in BY.items():
        for a in regs:
            add(f"test {a}, {a}"); add(f"test {a}, {IMMS[size][3]}")
        for m in core:
            add(f"test {PTR[size]} {m}, {regs[1]}"); add(f"test {PTR[size]} {m}, 1")
    for op in ("neg", "not", "mul", "div", "idiv"):
        for size, regs in BY.items():
            for a in regs:
                add(f"{op} {a}")
            for m in core:
                add(f"{op} {PTR[size]} {m}")
    for size in (2, 4, 8):
        regs = BY[size]
        for a in regs:
            add(f"imul {a}, {regs[7]}"); add(f"imul {a}, {regs[13]}, 7"); add(f"imul {a}, {regs[12]}, 1000")
            add(f"imul {a}, 24"); add(f"imul {a}, 100000")
        for m in core:
            add(f"imul {regs[3]}, {PTR[size]} {m}")
    for op in ("shl", "shr", "sar", "rol", "ror"):
        for size, regs in BY.items():
            for a in regs:
                add(f"{op} {a}, cl"); add(f"{op} {a}, 1"); add(f"{op} {a}, 5")
            for m in core:
                add(f"{op} {PTR[size]} {m}, cl"); add(f"{op} {PTR[size]} {m}, 3")
    for dsize in (2, 4, 8):
        for d in BY[dsize]:
            for s in R8:
                add(f"movzx {d}, {s}"); add(f"movsx {d}, {s}")
            if dsize > 2:
                for s in R16:
                    add(f"movzx {d}, {s}"); add(f"movsx {d}, {s}")
    for d in R64:
        for s in R32:
            add(f"movsxd {d}, {s}")
    for m in core:
        add(f"movzx eax, byte ptr {m}"); add(f"movzx r9, word ptr {m}"); add(f"movsx rax, byte ptr {m}")
        add(f"movsx r10d, word ptr {m}"); add(f"movsxd rcx, dword ptr {m}")
    for r in R64:
        add(f"push {r}"); add(f"pop {r}"); add(f"call {r}"); add(f"jmp {r}")
    for v in (0, 1, -1, 127, 128, -129, 0x7fffffff):
        add(f"push {v}")
    for m in core:
        add(f"push qword ptr {m}"); add(f"pop qword ptr {m}")
        add(f"call qword ptr {m}"); add(f"jmp qword ptr {m}")
    for size, regs in BY.items():
        for a in (regs[0], regs[5], regs[13]):
            for b in (regs[1], regs[12]):
                add(f"xchg {a}, {b}")
        for m in core[:48]:
            add(f"xchg {PTR[size]} {m}, {regs[3]}"); add(f"xchg {regs[3]}, {PTR[size]} {m}")
    for cc in "o no b c ae nb nc e z ne nz be na a nbe s ns p pe np po l nge ge nl le ng g nle".split():
        for r in ("al", "sil", "r11b", "bh"):
            add(f"set{cc} {r}")
        add(f"j{cc} target_label")
    for z in ("cqo", "cdq", "ret", "nop", "syscall", "ud2", "cld", "std", "pushfq", "popfq", "movsb",
              "stosb", "rep movsb", "rep stosb"):
        add(z)
    # Symbolic (fixup-bearing) forms.
    for z in ("call target_fn", "jmp target_label", "lea rax, [rip+SYM]", "lea r13, [rip+SYM]",
              "lea rsi, [rip+SYM+8]", "lea rsi, [rip+SYM-16]", "mov rax, qword ptr [rip+SYM]",
              "mov qword ptr [rip+SYM], rax", "mov dword ptr [rip+SYM], 5", "mov byte ptr [rip+SYM], 1",
              "cmp qword ptr [rip+SYM], 0", "add qword ptr [rip+SYM], 1000", "test byte ptr [rip+SYM], 1",
              "shl qword ptr [rip+SYM], 3", "lea rax, [rip+8]"):
        add(z)
    # Legacy high-byte registers: valid without REX, invalid with any REX bit.
    for h in HI8:
        for d in ("ax", "eax", "rax", "r9d", "r9", "esi"):
            add(f"movzx {d}, {h}"); add(f"movsx {d}, {h}")
        for m in ("[rax]", "[rax+8]", "[r9]", "[rax+r10*2]", "[r12-8]"):
            add(f"mov byte ptr {m}, {h}"); add(f"mov {h}, byte ptr {m}")
            add(f"test byte ptr {m}, {h}"); add(f"xchg byte ptr {m}, {h}"); add(f"xchg {h}, byte ptr {m}")
            add(f"add byte ptr {m}, {h}"); add(f"add {h}, byte ptr {m}"); add(f"cmp byte ptr {m}, {h}")
        for o in ("al", "bl", "sil", "r9b"):
            add(f"add {h}, {o}"); add(f"cmp {o}, {h}"); add(f"test {h}, {o}"); add(f"xchg {h}, {o}")
        add(f"shl {h}, cl"); add(f"shl {h}, 3"); add(f"shr {h}, 1"); add(f"neg {h}"); add(f"not {h}")
        add(f"cmp {h}, 5"); add(f"test {h}, 1"); add(f"set{'ne'} {h}"); add(f"mov {h}, 255")
    # Classes added after independent review: operand widths of stack and
    # branch instructions, 8-bit imul, address-register widths, negated
    # register terms, rip mixed with base/index, odd shift counts, mixed
    # operand sizes and rep on non-string instructions.
    all_regs = R64 + R32 + R16 + R8 + HI8
    for op in ("push", "pop", "call", "jmp", "neg", "not", "mul", "div", "idiv"):
        for r in all_regs:
            add(f"{op} {r}")
        for p in ("qword ptr ", "dword ptr ", "word ptr ", "byte ptr ", ""):
            add(f"{op} {p}[rax]"); add(f"{op} {p}[r9+8]")
    for a in R8 + HI8:
        for b in ("al", "cl", "sil", "r9b", "ah"):
            add(f"imul {a}, {b}")
        add(f"imul {a}, cl, 3"); add(f"imul {a}, 3")
    for addr in ("eax", "r9d", "ecx+8", "eax+ecx*2", "rax+ecx", "ebx+rcx", "esp", "ebp", "r12d", "r13d",
                 "ax", "bx+si", "al", "ah", "sil", "r9b", "spl"):
        add(f"mov rax, qword ptr [{addr}]"); add(f"lea rax, [{addr}]"); add(f"mov byte ptr [{addr}], 1")
    for addr in ("rbx-rcx", "rbx-rcx*4", "-rbx", "-rbx+rcx", "rbx+8-rcx", "-rcx*2+rbx", "rip-SYM", "-rip+SYM",
                 "rax+rip+SYM", "rip+SYM+rcx*4", "rcx*4+rip+SYM", "SYM+rip", "rip+SYM-8+8", "rip+8+SYM-8",
                 "rbx+rcx*1", "rcx*1", "rcx*1+rbx*1", "rbx-9223372036854775808", "rbx+9223372036854775807+1"):
        add(f"lea rax, [{addr}]"); add(f"mov rax, qword ptr [{addr}]")
    for c in ("cx", "ecx", "rcx", "ch", "dl", "r9b", "1", "0", "255", "-1", "64", "65"):
        add(f"shl rax, {c}"); add(f"sar eax, {c}"); add(f"shr ah, {c}"); add(f"rol word ptr [rax], {c}")
    for op in ("test", "xchg", "add", "cmp", "mov"):
        for a, b in (("rax", "ebx"), ("eax", "bx"), ("al", "bx"), ("qword ptr [rax]", "ebx"),
                     ("ebx", "qword ptr [rax]"), ("rax", "qword ptr [rbx]"), ("al", "byte ptr [rbx]"),
                     ("ah", "byte ptr [rbx]"), ("ax", "word ptr [r9]")):
            add(f"{op} {a}, {b}")
    for v in ("0x8000000000000000", "0xffffffffffffffff", "-0x8000000000000000", "0x7fffffff", "-0x80000001",
              "18446744071562067968", "18446744073709551488"):
        add(f"mov rax, {v}"); add(f"add rax, {v}"); add(f"mov eax, {v}"); add(f"push {v}")
        add(f"cmp qword ptr [rax], {v}"); add(f"mov al, {v}"); add(f"test ax, {v}")
    for z in ("movzx rax, eax", "movsx rax, eax", "movsxd rax, ax", "movsxd eax, ecx", "movzx ax, word ptr [rax]",
              "movzx eax, byte ptr [rip+SYM]", "movsx r12, word ptr [r13+r12*8-128]", "setne byte ptr [rax]",
              "sete ax", "lea r12d, [r13]", "xchg eax, eax", "xchg rax, rax", "xchg ax, ax", "rep ret",
              "rep nop", "rep syscall", "rep imul rax, rcx", "rep movzx eax, cl", "rep cqo",
              "call _O_probe__sym__symmetric", "call _O_m__xmmish"):
        add(z)
    # Out-of-range immediates and displacements: must be refused, never truncated.
    for z in ("mov al, 256", "mov al, -129", "mov ax, 65536", "mov eax, 4294967296", "mov eax, -2147483649",
              "add al, 256", "add ax, 65536", "add eax, 4294967296", "add rax, 2147483648",
              "add rax, 4294967295", "and rax, 4294967295", "sub rsp, 3000000000", "cmp rax, 2147483648",
              "test rax, 2147483648", "imul rax, rcx, 2147483648", "push 2147483648",
              "mov qword ptr [rax], 2147483648", "mov byte ptr [rax], 256",
              "add qword ptr [rax], 2147483648", "mov rax, qword ptr [rax+4294967296]",
              "mov rax, qword ptr [rbp-3000000000]", "mov rax, qword ptr [0x100000000]",
              "mov rax, 18446744073709551616", "shl rax, 256"):
        add(z)
    # Must-refuse controls.
    for z in ("lock xadd qword ptr [r11], rax", "lock cmpxchg qword ptr [r11], rcx", "movaps xmm0, xmm1",
              "hlt", "in al, dx", "out dx, al", "invlpg [rax]", "int 0x80", "cmovne rax, rcx", "bsf rax, rcx",
              "cdqe", "movabs rax, 1", "xadd qword ptr [rax], rcx", "wrmsr", "swapgs"):
        add(z)
    return list(dict.fromkeys(out))


def harvest(paths: list[str]) -> list[str]:
    lines: dict[str, None] = {}
    for p in paths:
        for raw in Path(p).read_text(errors="replace").splitlines():
            line = raw.split("#")[0].strip()
            labelled = re.match(r"^[A-Za-z_.$][\w.$]*:\s*(.*)$", line)
            if labelled:
                line = labelled.group(1).strip()
            if not line or line.startswith("."):
                continue
            lines[line] = None
    return list(lines)


def build_driver(work: Path, encoder: Path = ENCODER) -> Path:
    rustc = shutil.which("rustc")
    if not rustc:
        raise SystemExit("rustc is required to build the standalone encoder driver")
    src = work / "encdiff_driver.rs"
    src.write_text(DRIVER.read_text().replace("@ENCODER_PATH@", str(encoder.resolve())))
    exe = work / "encdiff"
    proc = subprocess.run([rustc, "-O", "--edition=2021", "-A", "warnings", str(src), "-o", str(exe)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"driver build failed:\n{proc.stderr}")
    return exe


def run_encoder(exe: Path, lines: list[str]):
    proc = subprocess.run([str(exe)], input="\n".join(lines) + "\n", capture_output=True, text=True, check=True)
    rows = proc.stdout.splitlines()
    assert len(rows) == len(lines), (len(rows), len(lines))
    out = []
    for r in rows:
        if r.startswith("ERR "):
            out.append(("ERR", r[4:], []))
            continue
        parts = r[3:].split(" FIX ")
        data = bytes(int(h, 16) for h in parts[0].split())
        fixes = [(f.rsplit("@", 1)[0], int(f.rsplit("@", 1)[1])) for f in parts[1:]]
        out.append(("OK", data, fixes))
    return out


BRANCH_TO_LABEL = re.compile(r"^j[a-z]+\s+[A-Za-z_.$][\w.$]*$")
ENC_RE = re.compile(r"#\s*encoding:\s*\[(.*?)\]")
FIX_RE = re.compile(r"fixup\s+[A-Z]\s*-\s*offset:\s*(\d+),\s*value:\s*(\S+?),\s*kind:\s*(\S+)")


def run_llvm(llvm_mc: str, lines: list[str]):
    src = [".intel_syntax noprefix"]
    for n, line in enumerate(lines):
        # The exe encoder always uses rel32 branches; LLVM would relax a branch
        # to a label to rel8, so ask it for the comparable near form.
        if BRANCH_TO_LABEL.match(line):
            line = "{disp32} " + line
        src += [f"c{n}:", line]
    proc = subprocess.run([llvm_mc, "-triple=x86_64-unknown-linux-gnu", "-x86-asm-syntax=intel",
                           "-output-asm-variant=1", "-show-encoding"],
                          input="\n".join(src) + "\n", capture_output=True, text=True)
    res, cur = {}, None
    for line in proc.stdout.splitlines():
        m = re.match(r"^c(\d+):", line.strip())
        if m:
            cur = int(m.group(1))
            res[cur] = {"bytes": None, "fix": []}
            continue
        if cur is None:
            continue
        em = ENC_RE.search(line)
        if em:
            res[cur]["bytes"] = [x.strip() for x in em.group(1).split(",") if x.strip()]
            continue
        fm = FIX_RE.search(line)
        if fm:
            res[cur]["fix"].append((int(fm.group(1)), fm.group(2), fm.group(3)))
    errs = collections.defaultdict(list)
    for line in proc.stderr.splitlines():
        m = re.match(r"<stdin>:(\d+):\d+: error: (.*)", line)
        if m:
            errs[(int(m.group(1)) - 3) // 2].append(m.group(2))
    return res, errs


def decode_many(llvm_mc: str, objdump: str, seqs: dict[str, bytes], work: Path) -> dict[str, list[str]]:
    """Decode each byte sequence on its own (llvm-objdump restarts per symbol)."""
    if not seqs:
        return {}
    asm = [".text"]
    for label, data in seqs.items():
        asm += [f"{label}:", ".byte " + ",".join(str(b) for b in data)]
    asm.append("end_marker:\n.byte 0xcc")
    s, o = work / "decode.s", work / "decode.o"
    s.write_text("\n".join(asm) + "\n")
    subprocess.run([llvm_mc, "-triple=x86_64-unknown-linux-gnu", "-filetype=obj", "-o", str(o), str(s)],
                   check=True, capture_output=True)
    proc = subprocess.run([objdump, "-d", "--no-show-raw-insn", "-M", "intel", str(o)],
                          capture_output=True, text=True, check=True)
    out: dict[str, list[str]] = {}
    cur = None
    for line in proc.stdout.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            cur = m.group(1)
            out[cur] = []
            continue
        m = re.match(r"^\s*[0-9a-f]+:\s+(.*)$", line)
        if m and cur is not None:
            out[cur].append(" ".join(m.group(1).split()))
    return out


SHIFT1 = re.compile(r"^(shl|shr|sar|sal|rol|ror)\s+([^,]+)$")
WIDTH = {**{r: 64 for r in R64}, **{r: 32 for r in R32}, **{r: 16 for r in R16},
         **{r: 8 for r in R8 + HI8}, "qword": 64, "dword": 32, "word": 16, "byte": 8}
IMM = re.compile(r"^-?(0x[0-9a-f]+|\d+)$")


def _canonical_immediate(insn: str) -> str:
    """Print a trailing immediate modulo the destination width.

    The same operation can carry a sign-extended imm8 or an imm32 (for
    example `83 /0 ib ff` and `81 /0 id ffffffff` at 32-bit width); the decoder
    spells them -0x1 and 0xffffffff. Both denote one value at that width.
    """
    m = re.match(r"^(\S+)\s+(.*)$", insn)
    if not m:
        return insn
    mnemonic, rest = m.groups()
    ops = [o.strip() for o in rest.split(",")]
    if len(ops) < 2 or not IMM.match(ops[-1]):
        return insn
    first = ops[0].split()[0]
    width = WIDTH.get(first)
    if width is None:
        return insn
    value = int(ops[-1], 0) if not ops[-1].startswith("-") else -int(ops[-1][1:], 0)
    ops[-1] = hex(value % (1 << width))
    return f"{mnemonic} {', '.join(ops)}"


def normalize(insn: str) -> str:
    insn = insn.split("#")[0].strip()
    insn = _canonical_immediate(insn)
    m = SHIFT1.match(insn)
    if m:
        insn = f"{m.group(1)} {m.group(2)}, 1"
    m = re.match(r"^xchg\s+([^,]+),\s*(.+)$", insn)
    if m:
        a, b = m.group(1).strip(), m.group(2).strip()
        # Exchanging a 64- or 16-bit register with itself changes nothing;
        # LLVM spells it nop. (xchg eax, eax zero-extends rax: not a nop.)
        if a == b and WIDTH.get(a) in (64, 16):
            return "nop"
        insn = "xchg " + ", ".join(sorted([a, b]))
    return insn


TERM = r"[+-](?:0x[0-9a-fA-F]+|\d+)"


def addend(value: str, sym: str):
    """Extra addend of an LLVM fixup value `sym[+-N...]`, or None when the
    value does not name exactly `sym` (no prefix matches, hex understood)."""
    m = re.fullmatch(re.escape(sym) + f"((?:{TERM})*)", value)
    if not m:
        return None
    return sum(int(n, 0) * (1 if s == "+" else -1)
               for s, n in re.findall(r"([+-])(0x[0-9a-fA-F]+|\d+)", m.group(1)))


def fixup_kind_matches(ours: str, llvm_kind: str) -> bool:
    if ours == "rel32":
        return llvm_kind in ("reloc_branch_4byte_pcrel", "FK_PCRel_4")
    if ours == "riprel32":
        return llvm_kind.startswith("reloc_riprel_4byte")
    return False


def compare(lines, harvested, enc, ref, errs, llvm_mc, objdump, work):
    verdicts, rows = collections.Counter(), []
    pending = {}
    for n, line in enumerate(lines):
        status, payload, fixes = enc[n]
        r = ref.get(n)
        ref_ok = r is not None and r["bytes"] is not None and n not in errs
        row = {"line": line, "harvested": line in harvested}
        if status == "ERR":
            row.update(verdict="REJECTED" if ref_ok else "BOTH_REJECT", note=payload)
        elif not ref_ok:
            row.update(verdict="ACCEPTS_BAD", note="; ".join(errs.get(n, ["llvm-mc produced no encoding"])),
                       bytes=payload.hex(" "))
        elif any(not b.startswith("0x") for b in r["bytes"]) or fixes:
            concrete = [int(b, 16) if b.startswith("0x") else None for b in r["bytes"]]
            same = len(payload) == len(concrete) and all(c is None or c == payload[i] for i, c in enumerate(concrete))
            ours = sorted((at, kind.split(":", 1)[0], kind.split(":", 1)[1]) for kind, at in fixes)
            theirs = sorted(r["fix"])
            problems = []
            if len(ours) != len(theirs):
                problems.append(f"{len(ours)} fixups versus LLVM's {len(theirs)}")
            for (at, kind, sym), (lat, value, lkind) in zip(ours, theirs):
                # LLVM prints PC-relative fixup values without the implicit
                # -4 for the field itself; any remaining addend is a symbol
                # offset or bytes that follow the field. The exe linker always
                # resolves sym - (field_end), i.e. a displayed addend of 0.
                a = addend(value, sym)
                if at != lat:
                    problems.append(f"offset {at} versus LLVM {lat}")
                if not fixup_kind_matches(kind, lkind):
                    problems.append(f"kind {kind} versus LLVM {lkind}")
                if a is None:
                    problems.append(f"LLVM value {value} does not name {sym}")
                elif a != 0:
                    problems.append(f"LLVM resolves {value} (extra addend {a}); the exe linker resolves {sym} "
                                    f"relative to the field end")
            if not same:
                row.update(verdict="MISMATCH", note=f"ocorec {payload.hex(' ')} {fixes}; LLVM {r['bytes']} {r['fix']}")
            elif problems:
                row.update(verdict="FIXUP", note="; ".join(problems))
            else:
                row.update(verdict="MATCH", note=f"fixups {[(at, kind) for at, kind, _ in ours]}")
        else:
            rb = bytes(int(b, 16) for b in r["bytes"])
            if rb == payload:
                row.update(verdict="MATCH")
            else:
                pending[n] = (payload, rb)
                row.update(verdict="PENDING")
        rows.append(row)
    seqs = {}
    for n, (mine, theirs) in pending.items():
        seqs[f"o{n}"] = mine
        seqs[f"l{n}"] = theirs
    decoded = decode_many(llvm_mc, objdump, seqs, work)
    for n, (mine, theirs) in pending.items():
        a, b = decoded.get(f"o{n}", []), decoded.get(f"l{n}", [])
        if len(a) == 1 and len(b) == 1 and normalize(a[0]) == normalize(b[0]) and "(bad)" not in a[0]:
            rows[n].update(verdict="EQUIV", note=f"{mine.hex(' ')} vs {theirs.hex(' ')} = {b[0]}")
        else:
            rows[n].update(verdict="MISMATCH", note=f"ocorec {mine.hex(' ')} decodes {a}; LLVM {theirs.hex(' ')} = {b}")
    for row in rows:
        verdicts[row["verdict"]] += 1
    return verdicts, rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--harvest", nargs="*", default=[], help="assembly files whose instruction lines join the corpus")
    ap.add_argument("--report", help="write the JSON report here")
    ap.add_argument("--no-synthetic", action="store_true")
    ap.add_argument("--encoder", default=str(ENCODER), help="encoder source to test (default: the in-tree file)")
    args = ap.parse_args()
    llvm_mc, objdump = shutil.which("llvm-mc"), shutil.which("llvm-objdump")
    if not llvm_mc or not objdump:
        print("UNMET: llvm-mc and llvm-objdump are required as the independent reference")
        return 2
    harvested = set(harvest(args.harvest))
    lines = ([] if args.no_synthetic else synthetic())
    lines += [l for l in harvested if l not in set(lines)]
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        exe = build_driver(work, Path(args.encoder))
        enc = run_encoder(exe, lines)
        ref, errs = run_llvm(llvm_mc, lines)
        verdicts, rows = compare(lines, harvested, enc, ref, errs, llvm_mc, objdump, work)
    # Silent miscompilation classes fail the run. An explicit refusal is
    # fail-closed; refusals of harvested lines are reported as coverage gaps
    # (the whole-program refusal is qualified by the acceptance suite).
    bad = [r for r in rows if r["verdict"] in ("MISMATCH", "FIXUP", "ACCEPTS_BAD")]
    gaps = collections.Counter(re.sub(r"\d+", "N", r.get("note", ""))[:90]
                               for r in rows if r["harvested"] and r["verdict"] == "REJECTED")
    summary = {"lines": len(lines), "harvested": len(harvested), "verdicts": dict(verdicts),
               "failing": len(bad), "harvested_coverage_gaps": dict(gaps)}
    print(json.dumps(summary))
    groups = collections.defaultdict(list)
    for r in rows:
        if r["verdict"] != "MATCH":
            groups[r["verdict"] + (" (harvested)" if r["harvested"] else "")].append(r)
    for key in sorted(groups):
        items = groups[key]
        print(f"== {key}: {len(items)}")
        limit = 400 if key.split()[0] in ("MISMATCH", "FIXUP", "ACCEPTS_BAD") or "harvested" in key else 12
        for r in items[:limit]:
            print(f"   {r['line']!r}: {r.get('note', '')[:200]}")
    if args.report:
        Path(args.report).write_text(json.dumps({"summary": summary, "rows": rows}, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
