#!/usr/bin/env python3
"""Rewrite x86-64 Intel-syntax assembly so it cannot leave its compartment.

Compartment ABI (sfi-x86_64-v1):
  r15  base of a 4 GiB-aligned region; never written by compartment code.
  r14  address scratch; only ever written through 32-bit operations, so its
       upper half is always zero and [r15+r14] is always inside the region.
  r11  indirect-branch scratch (caller-saved, never an argument register).
  Bundles are 32 bytes.  Every indirect branch target is a bundle start:
  function entries are bundle-aligned and every call ends at a bundle end.

Rewrites:
  memory operand M (not rsp- or rip-based)  ->  lea r14d, M ; op [r15+r14]
  explicit write to rsp                     ->  op ; mov esp, esp ; lea rsp, [r15+rsp]   (one bundle)
  leave                                     ->  masked mov rsp, rbp ; pop rbp
  string instructions                       ->  rsi/rdi masked in the same bundle
  ret                                       ->  pop r11 ; mov r14d, r11d ; and r14d, -32 ; lea r11, [r15+r14] ; jmp r11
  call/jmp through a register or memory     ->  target into r14d ; and r14d, -32 ; lea r11, [r15+r14] ; call/jmp r11
  call                                      ->  padded to end exactly at a bundle end

The rewriter is not trusted: sfi_verify.py checks the final machine code.
Compile C with: -ffixed-r14 -ffixed-r15 -fno-jump-tables -mno-red-zone
-mgeneral-regs-only -fcf-protection=none -fpie -fvisibility=hidden.
"""
import re
import sys

REG64 = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}
REG32 = {
    "rax": "eax", "rbx": "ebx", "rcx": "ecx", "rdx": "edx", "rsi": "esi",
    "rdi": "edi", "rbp": "ebp", "rsp": "esp", "r8": "r8d", "r9": "r9d",
    "r10": "r10d", "r11": "r11d", "r12": "r12d", "r13": "r13d",
}
RESERVED = re.compile(r"\b(r14|r15|r14d|r15d|r14w|r15w|r14b|r15b)\b")
RSP_DEST = re.compile(r"^(rsp|esp|sp|spl)\b")
MEM = re.compile(
    r"(?:(?P<size>BYTE|WORD|DWORD|QWORD|TBYTE|XMMWORD|YMMWORD|ZMMWORD|FWORD) PTR )?"
    r"(?P<seg>[cdefgs]s:)?(?P<disp>[^\s,\[\]]*)\[(?P<inner>[^\]]*)\]"
)
STRING_OPS = {
    "movs": ("rsi", "rdi"), "cmps": ("rsi", "rdi"), "stos": ("rdi",),
    "scas": ("rdi",), "lods": ("rsi",), "ins": ("rdi",), "outs": ("rsi",),
}
FORBIDDEN = {
    "syscall", "sysenter", "sysexit", "sysret", "int", "into", "iret", "iretq",
    "hlt", "cli", "sti", "in", "out", "ins", "outs", "lgdt", "lidt", "lldt",
    "ltr", "sgdt", "sidt", "invlpg", "invpcid", "wrmsr", "rdmsr", "swapgs",
    "wbinvd", "invd", "xsetbv", "clts", "lmsw", "enter", "xlat", "xlatb",
    "pushf", "pushfq", "popf", "popfq", "xbegin", "xend", "xabort", "wrpkru",
    "wrfsbase", "wrgsbase", "rdfsbase", "rdgsbase", "vmcall", "vmlaunch",
    "vmresume", "vmxon", "vmxoff", "monitor", "mwait", "ud1",
}
PREFIXES = {"rep", "repe", "repz", "repne", "repnz", "lock", "notrack", "bnd"}


class RewriteError(Exception):
    pass


def string_base(mnemonic):
    for base in STRING_OPS:
        if mnemonic.startswith(base) and mnemonic[len(base):] in ("", "b", "w", "d", "q"):
            if base == "movs" and mnemonic == "movsd":
                return base  # string form only when it has no operands (checked by caller)
            return base
    return None


def is_rip_or_rsp(inner):
    regs = re.findall(r"[a-z][a-z0-9]*", inner)
    if "rip" in regs:
        return True
    terms = [t.strip() for t in re.split(r"[+-]", inner) if t.strip()]
    plain = [t for t in terms if t in REG64]
    scaled = [t for t in terms if "*" in t]
    return plain == ["rsp"] and not scaled


def masked_branch(kind, target_setup):
    lines = list(target_setup)
    if kind == "call":
        lines += ["\t.p2align 5", "\t.bundle_lock", "\t.nops 21"]
    else:
        lines += ["\t.bundle_lock"]
    lines += ["\tand\tr14d, -32", "\tlea\tr11, [r15+r14]", f"\t{kind}\tr11", "\t.bundle_unlock"]
    return lines


def rsp_masked(instruction):
    return ["\t.bundle_lock", instruction, "\tmov\tesp, esp", "\tlea\trsp, [r15+rsp]", "\t.bundle_unlock"]


def target_into_r14(operand):
    operand = operand.strip()
    # GCC's Intel syntax brackets memory branch targets: call [QWORD PTR 8[rax]]
    if operand.startswith("[") and operand.endswith("]") and "PTR" in operand:
        operand = operand[1:-1].strip()
    if operand in REG32:
        return [f"\tmov\tr14d, {REG32[operand]}"]
    match = MEM.fullmatch(operand)
    if match:
        if match.group("seg"):
            raise RewriteError(f"segment override in branch target: {operand}")
        inner = match.group("disp") + "[" + match.group("inner") + "]"
        if is_rip_or_rsp(match.group("inner")):
            return [f"\tmov\tr14d, DWORD PTR {inner}"]
        return [f"\tlea\tr14d, {inner}", "\tmov\tr14d, DWORD PTR [r15+r14]"]
    raise RewriteError(f"unsupported indirect branch target: {operand}")


def rewrite_instruction(line, out):
    body = line.split("#", 1)[0].strip()
    if not body:
        out.append(line)
        return
    parts = body.split(None, 1)
    mnemonic, operands = parts[0], (parts[1] if len(parts) > 1 else "")
    prefix = ""
    while mnemonic in PREFIXES:
        prefix += mnemonic + " "
        rest = operands.split(None, 1)
        mnemonic, operands = rest[0], (rest[1] if len(rest) > 1 else "")
    if mnemonic in FORBIDDEN:
        raise RewriteError(f"forbidden instruction: {body}")
    if RESERVED.search(operands):
        raise RewriteError(f"compartment-reserved register used: {body}")
    if re.search(r"\b[fg]s:", operands):
        raise RewriteError(f"segment override: {body}")

    sbase = string_base(mnemonic)
    if sbase and not operands:
        group = ["\t.bundle_lock"]
        for reg in STRING_OPS[sbase]:
            group += [f"\tmov\t{REG32[reg]}, {REG32[reg]}", f"\tlea\t{reg}, [r15+{reg}]"]
        group += [f"\t{prefix}{mnemonic}", "\t.bundle_unlock"]
        out.extend(group)
        return

    if mnemonic in ("ret", "retq"):
        if operands:
            raise RewriteError(f"ret with stack adjustment: {body}")
        out.append("\tpop\tr11")
        out.append("\tmov\tr14d, r11d")
        out.extend(masked_branch("jmp", []))
        return
    if mnemonic in ("call", "callq", "jmp", "jmpq"):
        kind = "call" if mnemonic.startswith("call") else "jmp"
        target = operands.replace("@PLT", "").strip()
        if MEM.search(target) or target in REG64 or target.startswith("["):
            out.extend(masked_branch(kind, target_into_r14(target)))
            return
        if target.startswith("*"):
            raise RewriteError(f"unsupported branch: {body}")
        if kind == "call":
            out += ["\t.p2align 5", "\t.bundle_lock", "\t.nops 27", f"\tcall\t{target}", "\t.bundle_unlock"]
        else:
            out.append(f"\tjmp\t{target}")
        return
    if mnemonic == "leave":
        out.extend(rsp_masked("\tmov\trsp, rbp"))
        out.append("\tpop\trbp")
        return
    if mnemonic in ("pop",) and RSP_DEST.match(operands.strip()):
        raise RewriteError(f"pop into rsp: {body}")

    rewritten = operands
    setup = []
    # Absolute addresses (GCC: DWORD PTR ds:344) have no brackets: load the
    # address into r14d and access [r15+r14], like any other operand.
    absolute = re.search(r"(?:\b(BYTE|WORD|DWORD|QWORD) PTR )?\bds:(0x[0-9a-fA-F]+|[0-9]+)\b(?!\s*\[)", operands)
    if absolute and mnemonic not in ("nop", "nopw", "nopl"):
        value = int(absolute.group(2), 0)
        if value >= 1 << 31:
            raise RewriteError(f"absolute address outside the low 2 GiB: {body}")
        size = (absolute.group(1) + " PTR ") if absolute.group(1) else ""
        if mnemonic == "lea":
            raise RewriteError(f"lea of an absolute address: {body}")
        setup.append(f"\tmov\tr14d, {value}")
        operands = operands[: absolute.start()] + f"{size}[r15+r14]" + operands[absolute.end():]
        rewritten = operands
    elif mnemonic not in ("lea", "nop", "nopw", "nopl"):
        memories = list(MEM.finditer(operands))
        if len(memories) > 1:
            raise RewriteError(f"two memory operands: {body}")
        for match in memories:
            if match.group("seg"):
                raise RewriteError(f"segment override: {body}")
            if is_rip_or_rsp(match.group("inner")):
                continue
            address = match.group("disp") + "[" + match.group("inner") + "]"
            setup.append(f"\tlea\tr14d, {address}")
            size = (match.group("size") + " PTR ") if match.group("size") else ""
            rewritten = operands[: match.start()] + f"{size}[r15+r14]" + operands[match.end():]
    swap = []
    if setup:
        # [r15+r14] needs a REX prefix, which cannot encode ah/bh/ch/dh. Swap
        # the high byte into its low partner around the access (xchg leaves
        # flags alone), then swap back.
        highs = re.findall(r"\b([abcd])h\b", rewritten)
        if highs:
            if len(set(highs)) > 1 or re.search(rf"\b{highs[0]}l\b", rewritten):
                raise RewriteError(f"high-byte register form not supported: {body}")
            swap = [f"\txchg\t{highs[0]}l, {highs[0]}h"]
            rewritten = re.sub(r"\b([abcd])h\b", r"\1l", rewritten)
    instruction = f"\t{prefix}{mnemonic}\t{rewritten}" if rewritten else f"\t{prefix}{mnemonic}"
    out.extend(setup)
    out.extend(swap)
    first = rewritten.split(",", 1)[0].strip() if rewritten else ""
    writes_rsp = (
        RSP_DEST.match(first)
        and mnemonic not in ("push", "cmp", "test", "bt")
        and "," in rewritten
    ) or (mnemonic in ("xchg", "xadd", "cmpxchg") and re.search(r"\b(rsp|esp)\b", rewritten))
    if writes_rsp:
        if mnemonic in ("xchg", "xadd", "cmpxchg"):
            raise RewriteError(f"exchange involving rsp: {body}")
        out.extend(rsp_masked(instruction))
    else:
        out.append(instruction)
    out.extend(swap)


# GCC 16 quotes every symbol in Intel syntax ("name"), so a symbol can never
# be read as a register; GCC 15 does not. Labels and .type names may be
# either form and are compared without the quotes.
LABEL = re.compile(r'^("(?:[^"\\]|\\.)+"|[A-Za-z_.$][\w.$@]*):\s*$')


def unquote(name):
    return name[1:-1] if len(name) >= 2 and name[0] == name[-1] == '"' else name


def rewrite(text):
    lines = text.splitlines()
    functions = set()
    for line in lines:
        match = re.match(r"\s*\.type\s+([^,\s]+)\s*,\s*@function", line)
        if match:
            functions.add(unquote(match.group(1)))
    out = ["\t.bundle_align_mode 5"]
    intel = False
    current, previous, stack = ".text", ".text", []
    text_sections = []
    for line in lines:
        stripped = line.strip()
        switch = re.match(r"\.(text|data|bss)\b(?!\.)|\.(section|pushsection)\s+([^,\s]+)|\.(popsection|previous)\b", stripped)
        if switch:
            if switch.group(1):
                previous, current = current, "." + switch.group(1)
            elif switch.group(2) == "section":
                previous, current = current, switch.group(3)
            elif switch.group(2) == "pushsection":
                stack.append(current)
                previous, current = current, switch.group(3)
            elif switch.group(4) == "popsection":
                previous, current = current, (stack.pop() if stack else ".text")
            else:
                previous, current = current, previous
            if current.startswith(".text") and current not in text_sections:
                text_sections.append(current)
        in_text = current.startswith(".text")
        if stripped.startswith(".intel_syntax"):
            intel = True
            out.append(line)
            continue
        if stripped.startswith(".att_syntax"):
            raise RewriteError("AT&T syntax section; compile with -masm=intel")
        # Alignment padding inside code may straddle a bundle boundary and so
        # hide an unverified instruction stream; align code only to bundles.
        if in_text and re.match(r"\.(p2align|balign|align)\b", stripped):
            out.append("\t.p2align 5")
            continue
        if not stripped or stripped.startswith("#") or stripped.startswith("/"):
            out.append(line)
            continue
        label = LABEL.match(stripped)
        if label:
            if unquote(label.group(1)) in functions:
                out.append("\t.p2align 5")
            out.append(line)
            continue
        if stripped.startswith("."):
            if re.match(r"\.(bundle_|code16|code32)", stripped):
                raise RewriteError(f"directive not allowed in compartment code: {stripped}")
            out.append(line)
            continue
        if not intel:
            raise RewriteError("instructions before .intel_syntax; compile with -masm=intel")
        rewrite_instruction(line, out)
    # End every code section on a bundle boundary, so a linker never inserts
    # padding (which could straddle a bundle) between input sections.
    if ".text" not in text_sections:
        text_sections.insert(0, ".text")
    for name in text_sections:
        out.append("\t.text" if name == ".text" else f"\t.section\t{name}")
        out.append("\t.p2align 5")
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) != 3:
        print("usage: sfi_rewrite.py INPUT.s OUTPUT.s", file=sys.stderr)
        return 2
    with open(argv[1]) as handle:
        source = handle.read()
    try:
        result = rewrite(source)
    except RewriteError as error:
        print(f"sfi_rewrite: {argv[1]}: {error}", file=sys.stderr)
        return 1
    with open(argv[2], "w") as handle:
        handle.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
