#!/usr/bin/env python3
"""Differential test of the `ocorec --emit exe` instruction encoders against LLVM.

Devices under test: for each target the module that reads an instruction of
inline assembly into a typed operation and prints it (assembly_*.rs in
crates/ostadix-api/src/ocore), and the one that encodes the operation
(native_exe_*.rs). They are compiled with rustc and little else through
tests/fixtures/ocorec_native_exe/encdiff_driver.rs, which also checks that
what an operation prints as reads back as the same operation. Reference:
llvm-mc (assembler) and llvm-objdump (decoder), which share no code with them.

Corpus per target: a systematic synthetic set, plus every distinct instruction
line harvested from assembly files passed with --harvest (for example
`ocorec --emit asm` output for real programs; needs --target). The x86-64 set
covers every general register; base/index/scale shapes including
rsp/rbp/r12/r13 bases; 8/16/32/64-bit operands for each supported form;
immediate range edges; symbolic fixups; out-of-range values; wrong-width and
malformed operands and must-reject controls (extended after independent
review). The AArch64 and RV64 sets cross every supported mnemonic with sampled
registers (zero register, stack pointer and names that do not exist included),
both sides of every immediate range edge, shifts, addressing modes, memory
orderings and fence domains, plus instructions that must be refused.

Verdicts per line:
  MATCH        identical bytes; for fixups, identical offset and addend
  EQUIV        different bytes that decode, alone and completely, to the same
               normalized instruction as LLVM's own encoding; for RV64 `li`,
               a sequence that computes the requested value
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
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OCORE = ROOT / "crates/ostadix-api/src/ocore"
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


def synthetic_x86_64() -> list[str]:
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
    for z in ("cqo", "cdq", "ret", "nop", "pause", "syscall", "ud2", "cld", "std", "pushfq", "popfq", "movsb",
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
    # Atomics.
    for op in ("xadd", "cmpxchg", "add", "or", "and", "sub", "xor", "bts", "cmpxchg16b"):
        for size, regs in BY.items():
            for m in core[::7]:
                add(f"lock {op} {PTR[size]} {m}, {regs[1]}"); add(f"lock {op} {PTR[size]} {m}, {regs[12]}")
    for z in ("lock add rax, rcx", "lock mov qword ptr [rax], rcx", "lock xchg qword ptr [rax], rcx",
              "lock inc qword ptr [rax]", "lock", "lock ret", "mfence", "lfence", "sfence"):
        add(z)
    # Must-refuse controls.
    for z in ("movaps xmm0, xmm1",
              "hlt", "in al, dx", "out dx, al", "invlpg [rax]", "int 0x80", "cmovne rax, rcx", "bsf rax, rcx",
              "cdqe", "movabs rax, 1", "xadd qword ptr [rax], rcx", "wrmsr", "swapgs"):
        add(z)
    return list(dict.fromkeys(out))


def _cross(rng, mnemonics, *columns, limits):
    """`mnemonic a, b, ...` for a sample of each operand column."""
    for op in mnemonics:
        for operands in itertools.product(*(rng.sample(c, min(n, len(c))) for c, n in zip(columns, limits))):
            yield f"{op} {', '.join(operands)}"


def synthetic_aarch64() -> list[str]:
    rng = random.Random(11)
    out: list[str] = []
    x = [f"x{i}" for i in (0, 1, 2, 9, 15, 16, 29, 30)] + ["xzr", "sp"]
    w = [f"w{i}" for i in (0, 1, 9, 16, 30)] + ["wzr", "wsp"]
    values = [f"#{v}" for v in (
        0, 1, 7, 15, 16, 63, 64, 255, 256, 4095, 4096, 4097, 8192, 65535, 65536, 16773120, 16777216, -1, -8,
        -256, -257, 2**31, 2**32 - 1, 2**32, 2**63, 2**64 - 1, 0xff00ff00, 0x5555555555555555, 0x0f0f0f0f)]
    conditions = "eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le al".split()
    for regs in (x, w):
        binary = "add sub adds subs and orr eor bic orn eon ands adc sbc".split()
        shifts = [f"{s} #{k}" for s in ("lsl", "lsr", "asr", "ror") for k in (0, 1, 12, 31, 32, 63)]
        out += _cross(rng, binary, regs, regs, regs, limits=(7, 7, 6))
        out += _cross(rng, binary, regs, regs, regs, shifts, limits=(3, 3, 3, 24))
        out += _cross(rng, binary, regs, regs, values, limits=(5, 5, 99))
        out += _cross(rng, binary, regs, regs, ["#0", "#1", "#4095", "#4096"], ["lsl #12"], limits=(3, 3, 4, 1))
        out += _cross(rng, binary, ["sp"], ["sp"], regs, limits=(1, 1, 99))
        out += _cross(rng, binary, regs, ["sp"], regs, limits=(3, 1, 3))
        two = "cmp cmn tst mov mvn neg negs".split()
        out += _cross(rng, two, regs, regs, limits=(99, 99))
        out += _cross(rng, two, regs, values, limits=(99, 99))
        out += _cross(rng, two, regs, regs, ["lsl #1", "lsl #31", "lsl #32"], limits=(3, 3, 3))
        wide = "movz movk movn".split()
        out += _cross(rng, wide, regs, values, limits=(99, 99))
        out += _cross(rng, wide, regs, ["#0", "#1", "#65535", "#65536"],
                      [f"lsl #{k}" for k in (0, 8, 16, 32, 48, 64)], limits=(4, 4, 6))
        shift = "lsl lsr asr ror".split()
        out += _cross(rng, shift, regs, regs, regs, limits=(4, 4, 4))
        out += _cross(rng, shift, regs, regs, [f"#{k}" for k in (0, 1, 31, 32, 63, 64, -1)], limits=(4, 4, 7))
        out += _cross(rng, "mul mneg udiv sdiv smulh umulh".split(), regs, regs, regs, limits=(5, 5, 5))
        out += _cross(rng, "madd msub".split(), regs, regs, regs, regs, limits=(4, 4, 4, 4))
        out += _cross(rng, "csel csinc csinv csneg".split(), regs, regs, regs, conditions, limits=(3, 3, 3, 5))
        out += _cross(rng, ["cset"], regs, conditions, limits=(99, 99))
        out += _cross(rng, "cbz cbnz".split(), regs, ["target_label"], limits=(99, 1))
        out += _cross(rng, "tbz tbnz".split(), regs, [f"#{k}" for k in (0, 1, 31, 32, 63, 64)], ["target_label"],
                      limits=(99, 6, 1))
        out += _cross(rng, "uxtb uxth sxtb sxth sxtw uxtw".split(), x + w, x + w, limits=(9, 9))
    offsets = (0, 1, 2, 4, 8, 12, 255, 256, -1, -8, -256, -257, 4095, 4096, 8190, 16380, 32760, 32768, 32761)
    memory = [f"[{b}{o}]" for b in ("x0", "x9", "sp", "x29", "xzr", "w1")
              for o in ["", *(f", #{i}" for i in offsets), ", x1", ", x1, lsl #3", ", x1, lsl #2", ", w1, uxtw",
                        ", w1, sxtw #3", ", sp"]]
    memory += ["[x0, #8]!", "[sp, #-16]!", "[x0], #8", "[sp], #16", "[x0, #-257]!"]
    single = ("ldr str ldrb strb ldrh strh ldrsb ldrsh ldrsw ldur stur ldar stlr ldarb stlrb ldarh stlrh ldxr ldaxr "
              "ldxrb ldaxrb ldxrh ldaxrh").split()
    out += _cross(rng, single, ["x1", "w1", "xzr", "wzr", "sp", "x30"], memory, limits=(6, 999))
    out += _cross(rng, "stxr stlxr stxrb stlxrb stxrh stlxrh".split(), ["w13", "x13", "wzr"], ["x12", "w12"],
                  ["[x10]", "[sp]", "[x0]"], limits=(3, 2, 3))
    out += _cross(rng, "ldp stp".split(), ["x29, x30", "w1, w2", "x1, w2", "xzr, x3", "sp, x1"],
                  ["[sp]", "[sp, #16]", "[sp, #-16]!", "[sp], #16", "[x1, #504]", "[x1, #512]", "[x1, #-512]",
                   "[x1, #4]", "[sp, #-520]!", "[x9, #248]"], limits=(5, 10))
    out += [f"b.{c} target_label" for c in conditions]
    # Symbols, barriers, and instructions that must be refused.
    out += ("b target_label;bl target_fn;adr x0, SYM;adrp x0, SYM;add x0, x0, :lo12:SYM;add x9, x16, :lo12:SYM;"
            "ldr x0, [x0, :lo12:SYM];ret;ret x30;ret x1;nop;br x9;blr x11;blr w1;br sp;brk #0;brk #1;brk #65535;"
            "brk #65536;svc #0;svc #1;hlt #0;dmb ish;dmb sy;dmb ishld;dmb ishst;dsb sy;isb;clrex;wfi;yield;"
            "mrs x0, tpidr_el0;msr daifset, #2;eret;hvc #0;udf #0;fadd d0, d1, d2;ldr q0, [x0];ldr d0, [sp];"
            "add x0, x1;add x0;ret x0, x1;mov x0, x1, x2;b;bl #4;cbz x0;add x0, x1, #0x1000000000000000;"
            # An access adds its offset before or after, not both.
            "ldr x0, [x1, #0], #8;ldrsh x0, [x1, #8], #8;str w0, [sp, #4]!, #4;stp x0, x1, [sp, #16], #16").split(";")
    return list(dict.fromkeys(out))


def synthetic_rv64gc() -> list[str]:
    rng = random.Random(11)
    out: list[str] = []
    regs = "zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a7 s2 s11 t3 t6 a8 s12 t7 q1".split()
    values = [str(v) for v in (
        0, 1, -1, 15, 31, 32, 63, 64, 255, 2047, 2048, -2048, -2049, 4095, 4096, 65535, 2**31 - 1, 2**31, 2**32 - 1,
        -2**31, 2**63, 2**64 - 1, 0x12345678, 0xfffff800, 0x7ffff800, -4097, 0x123456789abcdef0)]
    out += _cross(rng, "add sub sll slt sltu xor srl sra or and addw subw sllw srlw sraw mul mulh mulhsu mulhu div divu "
                       "rem remu mulw divw divuw remw remuw sgt sgtu".split(), regs, regs, regs, limits=(6, 6, 6))
    out += _cross(rng, "addi slti sltiu xori ori andi slli srli srai addiw slliw srliw sraiw".split(),
                  regs, regs, values, limits=(5, 5, 99))
    out += _cross(rng, "mv not neg negw sext.w seqz snez sltz sgtz".split(), regs, regs, limits=(99, 99))
    access = "lb lh lw ld lbu lhu lwu sb sh sw sd".split()
    out += _cross(rng, access, regs, [f"{v}({b})" for v in ["", *values] for b in rng.sample(regs, 5)], limits=(5, 999))
    out += _cross(rng, "beq bne blt bge bltu bgeu bgt ble bgtu bleu".split(), regs, regs, ["target_label"],
                  limits=(9, 9, 1))
    out += _cross(rng, "beqz bnez blez bgez bltz bgtz".split(), regs, ["target_label"], limits=(99, 1))
    out += _cross(rng, ["lui", "auipc"], regs, ["0", "1", "524287", "524288", "1048575", "1048576", "-1"],
                  limits=(99, 7))
    out += _cross(rng, ["li"], ["a0", "t6", "zero", "a8"], values, limits=(4, 99))
    out += [f"li t0, {rng.getrandbits(bits) - (rng.getrandbits(1) << (bits - 1))}"
            for bits in range(2, 65) for _ in range(12)]
    ordering = ("", ".aq", ".rl", ".aqrl")
    for width, order in itertools.product("wd", ordering):
        out += [f"lr.{width}{order} t0, (t1)", f"lr.{width}{order} t0, 0(t1)", f"sc.{width}{order} t0, t2, (t1)",
                f"sc.{width}{order} t0, t2, 4(t1)"]
        out += [f"amo{op}.{width}{order} t0, t2, (t1)" for op in "swap add xor and or min max minu maxu".split()]
    # Symbols, fences, and instructions that must be refused.
    out += ("j target_label;jal target_fn;jal ra, target_fn;jal t0, target_fn;call target_fn;tail target_fn;"
            "lla a0, SYM;la a0, SYM;jalr t0;jalr ra, 0(t0);jalr ra, t0, 0;jalr zero, 8(ra);jalr t1, 4096(t0);jr t0;"
            "ret;nop;ecall;ebreak;unimp;fence;fence rw, rw;fence r, rw;fence rw, w;fence w, w;fence iorw, iorw;"
            "fence.i;fence.tso;fence x, y;wfi;csrr a0, cycle;csrci sstatus, 2;mret;sret;fadd.d fa0, fa1, fa2;"
            "flw fa0, 0(a0);add a0, a1;add a0;ret a0;mv a0;li a0;j;ld a0, a1;ld a0, SYM;sd a0, 8;"
            "c.addi a0, 1;addi a0, a1, SYM;vsetvli t0, a0, e8, m1, ta, ma").split(";")
    # The same registers by number, and some numbers that do not exist.
    numbers = "x0 x1 x2 x5 x8 x15 x31 x32 x05 x-1 x".split()
    out += _cross(rng, ["add", "subw", "mulhu"], numbers, numbers, numbers, limits=(99, 4, 4))
    out += _cross(rng, ["addi", "slli"], numbers, numbers, ["1", "63", "2048"], limits=(99, 99, 3))
    out += _cross(rng, ["mv", "seqz"], numbers, numbers, limits=(99, 99))
    out += _cross(rng, ["ld", "sb"], numbers, [f"-8({b})" for b in numbers], limits=(99, 99))
    out += _cross(rng, ["amoadd.d.aqrl", "sc.w"], numbers, numbers, [f"({b})" for b in numbers], limits=(99, 4, 4))
    out += _cross(rng, ["beq"], numbers, numbers, ["target_label"], limits=(99, 4, 1))
    for r in numbers:
        out += [f"beqz {r}, target_label", f"jal {r}, target_fn", f"jalr {r}", f"jalr {r}, 8(ra)", f"lui {r}, 1"]
    return list(dict.fromkeys(out))


TARGETS = {
    "x86_64": {"synthetic": synthetic_x86_64, "decode": ["-M", "intel"],
               "mc": ["-triple=x86_64-unknown-linux-gnu", "-x86-asm-syntax=intel", "-output-asm-variant=1"]},
    "aarch64": {"synthetic": synthetic_aarch64, "elf": "elf64-littleaarch64", "decode": [],
                "mc": ["-triple=aarch64-unknown-linux-gnu"]},
    "rv64gc": {"synthetic": synthetic_rv64gc, "elf": "elf64-littleriscv", "decode": ["--mattr=+m,+a"],
               "mc": ["-triple=riscv64-unknown-linux-gnu", "-mattr=+m,+a,+zifencei,+zicsr"]},
}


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


def build_driver(work: Path, ocore: Path = OCORE) -> Path:
    rustc = shutil.which("rustc")
    if not rustc:
        raise SystemExit("rustc is required to build the standalone encoder driver")
    src = work / "encdiff_driver.rs"
    src.write_text(DRIVER.read_text().replace("@OCORE@", str(ocore.resolve())))
    exe = work / "encdiff"
    proc = subprocess.run([rustc, "-O", "--edition=2021", "-A", "warnings", str(src), "-o", str(exe)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"driver build failed:\n{proc.stderr}")
    return exe


def run_encoder(exe: Path, target: str, lines: list[str]):
    proc = subprocess.run([str(exe), target], input="\n".join(lines) + "\n", capture_output=True, text=True, check=True)
    rows = proc.stdout.splitlines()
    assert len(rows) == len(lines), (len(rows), len(lines))
    out = []
    for r in rows:
        if r.startswith("ERR "):
            out.append(("ERR", r[4:], []))
            continue
        parts = r[3:].split(" FIX ")
        data = bytes(int(h, 16) for h in parts[0].split())
        fixes = [(m[1], m[2], int(m[3])) for m in (FIX_OURS.fullmatch(f) for f in parts[1:])]
        out.append(("OK", data, fixes))
    return out


FIX_OURS = re.compile(r'(\w+)\("([^"]+)"[^)]*\)@(\d+)')
BRANCH_TO_LABEL = re.compile(r"^j[a-z]+\s+[A-Za-z_.$][\w.$]*$")
ENC_RE = re.compile(r"(?:#|//)\s*encoding:\s*\[(.*?)\]")
FIX_RE = re.compile(r"fixup\s+[A-Z]\s*-\s*offset:\s*(\d+),\s*value:\s*(\S+?),\s*kind:\s*(\S+)")


def run_llvm(llvm_mc: str, target: str, lines: list[str]):
    src = [".intel_syntax noprefix"] if target == "x86_64" else [".text"]
    for n, line in enumerate(lines):
        # The driver asks for rel32 branches; LLVM would relax a branch to a
        # label to rel8, so ask it for the comparable near form.
        if target == "x86_64" and BRANCH_TO_LABEL.match(line):
            line = "{disp32} " + line
        src += [f"c{n}:", line]
    proc = subprocess.run([llvm_mc, *TARGETS[target]["mc"], "-show-encoding"],
                          input="\n".join(src) + "\n", capture_output=True, text=True)
    res, cur, start = {}, None, 0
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
            # One line of source can be several instructions (RV64 li, call).
            known = res[cur]["bytes"] or []
            start = len(known)
            res[cur]["bytes"] = known + [x.strip() for x in em.group(1).split(",") if x.strip()]
            continue
        fm = FIX_RE.search(line)
        if fm:
            res[cur]["fix"].append((start + int(fm.group(1)), fm.group(2), fm.group(3)))
    errs = collections.defaultdict(list)
    for line in proc.stderr.splitlines():
        m = re.match(r"<stdin>:(\d+):\d+: error: (.*)", line)
        if m:
            errs[(int(m.group(1)) - 3) // 2].append(m.group(2))
    return res, errs


def implicit_addend(llvm_mc: str) -> int:
    """LLVM up to version 20 prints an x86-64 PC-relative fixup with the -4
    that stands for the field itself; later versions leave it out."""
    ref, _ = run_llvm(llvm_mc, "x86_64", ["call target_fn"])
    return addend(ref[0]["fix"][0][1], "target_fn")


def known_bits(shown: str) -> tuple[int, int]:
    """(mask, value) of the bits LLVM prints concretely in one encoded byte:
    `0x97`, `A` (all in the fixup), `0x97'A'` or `0bAAA00001`."""
    if shown.startswith("0b"):
        bits = shown[2:]
        return (int("".join("1" if c in "01" else "0" for c in bits), 2),
                int("".join(c if c in "01" else "0" for c in bits), 2))
    if shown.startswith("0x") and "'" not in shown:
        return 0xff, int(shown, 16)
    return (0, 0) if not shown.startswith("0x") else (0xff, int(shown.split("'")[0], 16))


def decode_many(llvm_mc: str, objdump: str, target: str, seqs: dict[str, bytes], work: Path) -> dict[str, list[str]]:
    """Decode each byte sequence on its own."""
    if not seqs:
        return {}
    o = work / "decode.o"
    if target == "x86_64":
        # llvm-objdump restarts at every symbol.
        asm = [".text"]
        for label, data in seqs.items():
            asm += [f"{label}:", ".byte " + ",".join(str(b) for b in data)]
        asm.append("end_marker:\n.byte 0xcc")
        s = work / "decode.s"
        s.write_text("\n".join(asm) + "\n")
        subprocess.run([llvm_mc, "-triple=x86_64-unknown-linux-gnu", "-filetype=obj", "-o", str(o), str(s)],
                       check=True, capture_output=True)
    else:
        # Every instruction is one 4-byte word, so its address names it.
        raw = work / "decode.bin"
        raw.write_bytes(b"".join(seqs.values()))
        subprocess.run([str(Path(objdump).with_name("llvm-objcopy")), "-I", "binary", "-O", TARGETS[target]["elf"],
                        str(raw), str(o)], check=True, capture_output=True)
    proc = subprocess.run([objdump, "-D", "--no-show-raw-insn", *TARGETS[target]["decode"], str(o)],
                          capture_output=True, text=True, check=True)
    out: dict[str, list[str]] = {}
    cur, texts = None, {}
    for line in proc.stdout.splitlines():
        m = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if m:
            cur = m.group(1)
            out[cur] = []
            continue
        m = re.match(r"^\s*([0-9a-f]+):\s+(.*)$", line)
        if m and cur is not None:
            out[cur].append(" ".join(m.group(2).split()))
            texts[int(m.group(1), 16)] = out[cur][-1]
    if target == "x86_64":
        return out
    at, out = 0, {}
    for label, data in seqs.items():
        out[label] = [texts.get(at + i, "(bad)") for i in range(0, len(data), 4)]
        at += len(data)
    return out


def li_result(code: bytes, rd: int):
    """What an RV64 lui/addi/addiw/slli sequence on `rd` alone leaves in it."""
    def signed(value, bits):
        value &= (1 << bits) - 1
        return value - (1 << bits) if value >> (bits - 1) else value
    value = None
    for i in range(0, len(code), 4):
        word = int.from_bytes(code[i:i + 4], "little")
        opcode, funct3, source, imm = word & 0x7f, word >> 12 & 7, word >> 15 & 31, signed(word >> 20, 12)
        if word >> 7 & 31 != rd:
            return None
        if opcode == 0x37:
            value = signed(word & 0xfffff000, 32)
            continue
        source = 0 if source == 0 else value if source == rd else None
        if source is None:
            return None
        if (opcode, funct3) == (0x13, 0):
            value = signed(source + imm, 64)
        elif (opcode, funct3) == (0x1b, 0):
            value = signed(source + imm, 32)
        elif (opcode, funct3, word >> 26) == (0x13, 1, 0):
            value = signed(source << (word >> 20 & 63), 64)
        else:
            return None
    return value


RV_LI = re.compile(r"^li (zero|a0|t0|t6), (-?\w+)$")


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
    m = re.fullmatch(re.escape(sym) + f"((?:{TERM})*)", value.replace("(", "").replace(")", ""))
    if not m:
        return None
    return sum(int(n, 0) * (1 if s == "+" else -1)
               for s, n in re.findall(r"([+-])(0x[0-9a-fA-F]+|\d+)", m.group(1)))


# Our fixup kinds and the LLVM fixups that resolve the same way.
KINDS = {
    "Rel32": ("reloc_branch_4byte_pcrel", "FK_PCRel_4"),
    "RipRel32": ("reloc_riprel_4byte", "reloc_riprel_4byte_movq_load", "reloc_riprel_4byte_relax",
                 "reloc_riprel_4byte_relax_rex"),
    "A64B26": ("fixup_aarch64_pcrel_branch26", "fixup_aarch64_pcrel_call26"),
    "A64B19": ("fixup_aarch64_pcrel_branch19",),
    "A64TB14": ("fixup_aarch64_pcrel_branch14",),
    "A64Adrp": ("fixup_aarch64_pcrel_adrp_imm21",),
    "A64Adr": ("fixup_aarch64_pcrel_adr_imm21",),
    "A64Lo12Abs": ("fixup_aarch64_add_imm12",),
    "RvJal": ("fixup_riscv_jal",),
    "RvJump": ("fixup_riscv_jal",),
    "RvBranch": ("fixup_riscv_branch",),
    "RvAuipcPcRel": ("fixup_riscv_call", "fixup_riscv_call_plt", "fixup_riscv_pcrel_hi20"),
    "RvLo12PcRel": ("fixup_riscv_pcrel_lo12_i",),
}


def compare(target, lines, harvested, enc, ref, errs, llvm_mc, objdump, work, implicit):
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
        elif r["fix"] or fixes:
            known = [known_bits(b) for b in r["bytes"]]
            same = len(payload) == len(known) and all(b & mask == value for b, (mask, value) in zip(payload, known))
            ours, theirs = sorted((at, kind, sym) for kind, sym, at in fixes), sorted(r["fix"])
            if target == "rv64gc":
                # LLVM marks the pair of a call once, and names the auipc's
                # own label in the low half of an address.
                pairs = {at for at, _, kind in theirs if kind.startswith("fixup_riscv_call")}
                ours = [f for f in ours if not (f[1] == "RvLo12PcRel" and f[0] - 4 in pairs)]
                theirs = [(at, value.replace("%pcrel_hi", "").replace("%pcrel_lo", "").strip("()"), kind)
                          for at, value, kind in theirs if kind != "fixup_riscv_relax"]
            problems = []
            if len(ours) != len(theirs):
                problems.append(f"{len(ours)} fixups versus LLVM's {len(theirs)}")
            for (at, kind, sym), (lat, value, lkind) in zip(ours, theirs):
                # Apart from the implicit addend, whatever remains is a symbol
                # offset or bytes that follow the field. The exe linker always
                # resolves sym - (field_end), i.e. an addend of 0.
                low_half = kind == "RvLo12PcRel" and value.startswith(".Lpcrel_hi")
                a = 0 if low_half else addend(value.replace(":lo12:", ""), sym)
                if a is not None and kind in ("Rel32", "RipRel32"):
                    a -= implicit
                if at != lat:
                    problems.append(f"offset {at} versus LLVM {lat}")
                if lkind not in KINDS[kind]:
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
            li = RV_LI.match(line) if target == "rv64gc" else None
            if rb == payload:
                row.update(verdict="MATCH")
            elif li:
                got = li_result(payload, {"zero": 0, "a0": 10, "t0": 5, "t6": 31}[li[1]])
                right = got is not None and (li[1] == "zero" or (got - int(li[2], 0)) % (1 << 64) == 0)
                row.update(verdict="EQUIV" if right else "MISMATCH", note=f"{payload.hex(' ')} computes {got}")
            else:
                pending[n] = (payload, rb)
                row.update(verdict="PENDING")
        rows.append(row)
    seqs = {}
    for n, (mine, theirs) in pending.items():
        seqs[f"o{n}"] = mine
        seqs[f"l{n}"] = theirs
    decoded = decode_many(llvm_mc, objdump, target, seqs, work)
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
    ap.add_argument("--target", choices=[*TARGETS, "all"], default="all")
    ap.add_argument("--harvest", nargs="*", default=[], help="assembly files whose instruction lines join the corpus")
    ap.add_argument("--report", help="write the JSON report here")
    ap.add_argument("--no-synthetic", action="store_true")
    ap.add_argument("--encoders", default=str(OCORE), help="directory of the encoders to test (default: in-tree)")
    args = ap.parse_args()
    if args.harvest and args.target == "all":
        ap.error("--harvest needs the --target the assembly was written for")
    llvm_mc, objdump = shutil.which("llvm-mc"), shutil.which("llvm-objdump")
    if not llvm_mc or not objdump:
        print("UNMET: llvm-mc and llvm-objdump are required as the independent reference")
        return 2
    harvested = set(harvest(args.harvest))
    reports, failing = {}, 0
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        exe = build_driver(work, Path(args.encoders))
        implicit = implicit_addend(llvm_mc)
        for target in TARGETS if args.target == "all" else [args.target]:
            lines = [] if args.no_synthetic else TARGETS[target]["synthetic"]()
            lines += sorted(harvested - set(lines))
            enc = run_encoder(exe, target, lines)
            ref, errs = run_llvm(llvm_mc, target, lines)
            verdicts, rows = compare(target, lines, harvested, enc, ref, errs, llvm_mc, objdump, work, implicit)
            summary = summarize(target, lines, harvested, verdicts, rows)
            reports[target] = {"summary": summary, "rows": rows}
            failing += summary["failing"]
    if args.report:
        Path(args.report).write_text(json.dumps(reports, indent=1))
    return 1 if failing else 0


def summarize(target, lines, harvested, verdicts, rows):
    # Silent miscompilation classes fail the run. An explicit refusal is
    # fail-closed; refusals of harvested lines are reported as coverage gaps
    # (the whole-program refusal is qualified by the acceptance suite).
    bad = [r for r in rows if r["verdict"] in ("MISMATCH", "FIXUP", "ACCEPTS_BAD")]
    gaps = collections.Counter(re.sub(r"\d+", "N", r.get("note", ""))[:90]
                               for r in rows if r["harvested"] and r["verdict"] == "REJECTED")
    summary = {"target": target, "lines": len(lines), "harvested": len(harvested), "verdicts": dict(verdicts),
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
    return summary


if __name__ == "__main__":
    sys.exit(main())
