#!/usr/bin/env python3
"""Verify that a linked compartment image obeys sfi-x86_64-v1.

This checker is the trust anchor: it reads the final machine code, so it does
not trust the compiler or sfi_rewrite.py.  Version 1 uses binutils objdump as
its x86 decoder; that decoder is therefore trusted too (see README).

Invariants established for any execution that starts at a bundle start with
r15 = region base and r14 < 2^32:
  * r15 is never written; r14 is only written by 32-bit operations.
  * Every data access is [r15+r14], [rsp+small], or rip-relative inside the
    image, so it lands in [base, base+4 GiB) plus guard pages.
  * rsp is re-masked into the region in the same bundle as every explicit
    write to it.
  * Every indirect branch is `and r14d,-32 ; lea r11,[r15+r14] ; jmp/call r11`
    inside one bundle, so it reaches only bundle starts in the region.
  * No instruction straddles a 32-byte bundle boundary, so every bundle start
    is an instruction start; every call ends at a bundle end; direct branches
    land on instruction starts that are not inside a masked group.
  * Only allow-listed integer instructions are present: nothing privileged,
    no system calls, no segment/control/vector registers, no fs/gs overrides.
  * Every executable byte is decoded: the code ends exactly at
    __compart_text_end, and zero runs are decoded rather than skipped.
  * The host gate bundles hold int3 when verified and are entered only at
    a bundle start, since the loader writes their code afterwards.
  * No direct branch enters any masked group except at its first instruction.

Usage: sfi_verify.py IMAGE.elf   (exit 0 and "SFI VERIFY: PASS" on success)
"""
import re
import subprocess
import sys

BUNDLE = 32
MAX_RSP_DISP = 0x10000
# Only these instructions are accepted (an allow-list, so instructions nobody
# anticipated, such as movdir64b or enqcmd, are refused). All are integer
# instructions whose memory operands, if any, are explicit and checked below,
# or whose implicit stack accesses (push/pop/call) stay within the guards.
CC = ["o", "no", "b", "c", "nae", "ae", "nb", "nc", "e", "z", "ne", "nz", "be",
      "na", "a", "nbe", "s", "ns", "p", "pe", "np", "po", "l", "nge", "ge", "nl",
      "le", "ng", "g", "nle"]
ALLOWED = {
    "mov", "movabs", "movzx", "movsx", "movsxd", "movbe", "movnti", "lea",
    "add", "adc", "sub", "sbb", "and", "or", "xor", "not", "neg", "inc", "dec",
    "cmp", "test", "imul", "mul", "idiv", "div", "mulx", "adcx", "adox",
    "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd",
    "shlx", "shrx", "sarx", "rorx",
    "bt", "bts", "btr", "btc", "bsf", "bsr", "bswap", "lzcnt", "tzcnt", "popcnt",
    "andn", "bextr", "blsi", "blsmsk", "blsr", "bzhi", "pdep", "pext",
    "cbw", "cwde", "cdqe", "cwd", "cdq", "cqo", "xchg", "xadd", "cmpxchg",
    "cmpxchg8b", "cmpxchg16b", "push", "pop", "clc", "stc", "cmc", "cld", "std",
    "lahf", "sahf", "pause", "lfence", "mfence", "sfence", "prefetcht0",
    "prefetcht1", "prefetcht2", "prefetchnta", "prefetchw", "endbr64",
    "int3", "ud2", "nop", "nopw", "nopl", "call", "jmp", "jrcxz", "jecxz",
    "loop", "loope", "loopne", "movs", "stos", "lods", "scas", "cmps",
} | {"j" + c for c in CC} | {"set" + c for c in CC} | {"cmov" + c for c in CC} \
  | {base + w for base in ("movs", "stos", "lods", "scas", "cmps") for w in "bwdq"}
# Register names a compartment may not use as operands at all: segment,
# control, debug, vector, x87, mask and tile registers.
SPECIAL_REG = re.compile(r"^(?:[c-gs]s|cr\d+|dr\d+|[xyz]?mm\d+|st|k[0-7]|tmm\d)$")
STRING = {
    "movs": ("rsi", "rdi"), "cmps": ("rsi", "rdi"), "stos": ("rdi",),
    "scas": ("rdi",), "lods": ("rsi",),
}
LINE = re.compile(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$")
TARGET = re.compile(r"^([0-9a-f]+) <")
RIP_TARGET = re.compile(r"^\s*([0-9a-f]+)")
PREFIXES = {"rep", "repz", "repe", "repnz", "repne", "lock", "data16", "cs",
            "ds", "es", "ss", "addr32", "notrack", "bnd", "rex", "rex.W"}
NOPS = {"nop", "nopw", "nopl", "xchg ax,ax"}


GPR = set()
for _r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
    GPR |= {"r" + _r, "e" + _r, _r}
GPR |= {"al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"}
for _n in range(8, 16):
    GPR |= {f"r{_n}", f"r{_n}d", f"r{_n}w", f"r{_n}b"}
SIZES = "BYTE|WORD|DWORD|QWORD"
OPERAND = re.compile(
    rf"(?:-?0x[0-9a-f]+|-?[0-9]+)"                       # immediate
    rf"|(?:(?:{SIZES}|FWORD|TBYTE|XMMWORD) PTR )?(?:[c-e]s:|ss:)?\[[^\]]*\]"  # bracketed memory
)
STACK = {"rsp", "esp", "sp", "spl"}
# Every form in which rsp may appear outside a memory operand: written as
# the first operand (then re-masked in the same bundle), or read as the second.
RSP_WRITE = {"mov", "lea", "add", "sub", "and"}
RSP_READ = {"mov", "cmp", "test"} | {"cmov" + c for c in CC}


def operands_ok(ins):
    """Every operand must be a general register, an immediate, or a
    bracketed memory operand; anything objdump prints in another form (such
    as a bare ds:0x1234 absolute address) is refused."""
    if not ins.operands:
        return True
    for operand in ins.operands.split(","):
        operand = operand.strip()
        if operand in GPR or OPERAND.fullmatch(operand):
            continue
        return False
    return True


class Instruction:
    def __init__(self, address, length, text):
        self.address = address
        self.length = length
        self.text = text.split("#", 1)[0].strip()
        self.comment = text.split("#", 1)[1] if "#" in text else ""
        words = self.text.split()
        prefixes = []
        while words and words[0] in PREFIXES:
            prefixes.append(words.pop(0))
        self.prefixes = prefixes
        self.mnemonic = words[0] if words else ""
        self.operands = " ".join(words[1:])

    def __repr__(self):
        return f"{self.address:x}: {self.text}"


def run(command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def symbols(image):
    table = {}
    for line in run(["nm", image]).splitlines():
        parts = line.split()
        if len(parts) == 3:
            table[parts[2]] = int(parts[0], 16)
    return table


def decode(image):
    out = run(["objdump", "-d", "-z", "-M", "intel", "--insn-width=16", "-j", ".text", image])
    instructions = []
    for line in out.splitlines():
        match = LINE.match(line)
        if not match:
            continue
        length = len(match.group(2).split())
        instructions.append(Instruction(int(match.group(1), 16), length, match.group(3)))
    return instructions


def is_string(ins):
    m = ins.mnemonic
    return (m[:4] in STRING and m[4:] in ("", "b", "w", "d", "q")
            and "xmm" not in ins.operands)


def memory_operands(text):
    return re.findall(r"(?:[a-z]s:)?\[[^\]]*\]", text)


def is_mask_lea(ins, dest):
    """The mask forms: lea r11,[r15+r14]; lea rsp|rsi|rdi,[r15+same]."""
    if ins.mnemonic != "lea":
        return False
    ops = ins.operands.split(",", 1)
    if len(ops) != 2 or ops[0] != dest:
        return False
    source = "r14" if dest == "r11" else dest
    return ops[1] in (f"[r15+{source}*1]", f"[{source}+r15*1]")


def regs_outside_memory(operands):
    return re.findall(r"\b[a-z][a-z0-9]*\b", re.sub(r"\[[^\]]*\]", " ", operands))


class Verifier:
    def __init__(self, image):
        self.image = image
        self.symbols = symbols(image)
        self.text_start = self.symbols["__compart_text_start"]
        self.text_end = self.symbols["__compart_text_end"]
        self.image_start = self.symbols["__compart_image_start"]
        self.image_end = self.symbols["__compart_image_end"]
        # The host gates (gate.S) occupy [text_start, gates_end). The image holds
        # int3 there; the loader writes each gate's code after verification, so
        # those bytes are only reachable at a bundle start.
        self.gates_end = self.symbols.get("__compart_gates_end")
        self.instructions = decode(image)
        self.by_address = {i.address: n for n, i in enumerate(self.instructions)}
        self.errors = []
        # Instructions that rely on earlier ones in the same masked group
        # (every member of a group except its first); never a branch target.
        self.protected = set()

    def fail(self, ins, message):
        self.errors.append(f"{ins!r}: {message}")

    def same_bundle(self, a, b):
        return a.address // BUNDLE == (b.address + b.length - 1) // BUNDLE

    def prev(self, n, k=1):
        return self.instructions[n - k] if n - k >= 0 else None

    def check_layout(self):
        if not self.instructions:
            self.errors.append("no instructions")
            return
        if self.instructions[0].address != self.text_start:
            self.errors.append("text does not start at __compart_text_start")
        end = self.instructions[-1].address + self.instructions[-1].length
        if end != self.text_end:
            self.errors.append(f"decoded code ends at {end:#x}, not __compart_text_end {self.text_end:#x}")
        if self.gates_end is None:
            self.errors.append("no __compart_gates_end symbol (gate.S)")
        else:
            for ins in self.instructions:
                if self.text_start <= ins.address < self.gates_end and ins.mnemonic != "int3":
                    self.fail(ins, "gate bundles must hold only int3 before loading")
        for ins in self.instructions:
            if ins.address // BUNDLE != (ins.address + ins.length - 1) // BUNDLE:
                self.fail(ins, "straddles a bundle boundary")
        for n in range(1, len(self.instructions)):
            a, b = self.instructions[n - 1], self.instructions[n]
            if a.address + a.length != b.address:
                self.errors.append(f"gap or overlap before {b!r}")

    def interior(self, n):
        """True if the instruction at index n relies on its predecessor."""
        if n in self.protected:
            return True
        ins = self.instructions[n]
        if is_mask_lea(ins, "r11") or is_mask_lea(ins, "rsp"):
            return True
        if is_mask_lea(ins, "rsi") or is_mask_lea(ins, "rdi"):
            return True
        if ins.mnemonic in ("call", "jmp") and ins.operands == "r11":
            return True
        return is_string(ins)

    def check_instruction(self, n):
        ins = self.instructions[n]
        m, ops = ins.mnemonic, ins.operands
        if m not in ALLOWED or ins.text.startswith("(bad)"):
            self.fail(ins, "instruction not on the allowed list")
            return
        branch = m.startswith("j") or m == "call" or m.startswith("loop")
        if not branch and not operands_ok(ins):
            self.fail(ins, "operand form not recognised")
            return
        operand_list = [o.strip() for o in ops.split(",")] if ops else []
        for k, operand in enumerate(operand_list if not branch else []):
            if operand in STACK:
                if not ((k == 0 and len(operand_list) == 2 and m in RSP_WRITE)
                        or (k == 1 and len(operand_list) == 2 and m in RSP_READ)):
                    self.fail(ins, "stack pointer used in a form other than mov/lea/add/sub/and or a read")
                    return
        segments = re.findall(r"\b([a-z]s):", ops)
        if any(seg in ("fs", "gs") for seg in segments):
            self.fail(ins, "fs/gs segment override")
            return
        plain = re.sub(r"\b[a-z]s:", "", ops)
        if any(SPECIAL_REG.match(r) for r in regs_outside_memory(plain)):
            self.fail(ins, "segment, control, debug or vector register operand")
            return
        if m == "int3" or m == "ud2" or m.startswith("nop") or ins.text in NOPS:
            return
        if m.startswith("j") or m == "call" or m.startswith("loop"):
            self.check_branch(n)
            return
        regs = regs_outside_memory(plain)
        if any(r in ("r15", "r15d", "r15w", "r15b") for r in regs):
            self.fail(ins, "names r15 outside a memory operand")
        if "r14" in regs:
            self.fail(ins, "uses r14 as a 64-bit register")
        if is_string(ins):
            self.check_string(n)
            return
        for mem in memory_operands(ops):
            self.check_memory(n, mem)
        self.check_rsp(n)

    def check_memory(self, n, mem):
        ins = self.instructions[n]
        if ins.mnemonic == "lea":
            inner = mem
            if "r15" in inner and not (
                is_mask_lea(ins, "r11") or is_mask_lea(ins, "rsp")
                or is_mask_lea(ins, "rsi") or is_mask_lea(ins, "rdi")
            ):
                self.fail(ins, "lea with r15 outside a mask pattern")
            if is_mask_lea(ins, "r11"):
                prev = self.prev(n)
                if not (prev and prev.text.replace(" ", "") in ("andr14d,0xffffffe0",) and self.same_bundle(prev, ins)):
                    self.fail(ins, "indirect target not aligned in the same bundle")
            if is_mask_lea(ins, "rsp"):
                prev = self.prev(n)
                if not (prev and prev.mnemonic == "mov" and prev.operands == "esp,esp" and self.same_bundle(prev, ins)):
                    self.fail(ins, "rsp mask without mov esp,esp in the same bundle")
            if is_mask_lea(ins, "rsi") or is_mask_lea(ins, "rdi"):
                reg = ins.operands.split(",")[0]
                low = {"rsi": "esi", "rdi": "edi"}[reg]
                prev = self.prev(n)
                if not (prev and prev.mnemonic == "mov" and prev.operands == f"{low},{low}" and self.same_bundle(prev, ins)):
                    self.fail(ins, "string-register mask without zero-extension")
            return
        if re.search(r"\b[a-z]s:", mem):
            self.fail(ins, f"segment override in {mem}")
            return
        inner = mem[mem.index("[") + 1 : -1]
        if inner in ("r15+r14*1",):
            return
        if inner.startswith("rip"):
            target = RIP_TARGET.search(ins.comment)
            if not target:
                self.fail(ins, "rip-relative operand without a resolved target")
                return
            address = int(target.group(1), 16)
            if not (self.image_start <= address < self.image_end):
                self.fail(ins, f"rip-relative target {address:#x} outside the image")
            return
        match = re.fullmatch(r"rsp(?:([+-])0x([0-9a-f]+))?", inner)
        if match:
            disp = int(match.group(2), 16) if match.group(2) else 0
            if disp >= MAX_RSP_DISP:
                self.fail(ins, "rsp displacement beyond the guard")
            return
        self.fail(ins, f"unmasked memory operand {mem}")

    def writes_rsp(self, ins):
        if ins.mnemonic in ("push", "pop", "call", "cmp", "test", "bt") and not (
            ins.mnemonic == "pop" and ins.operands == "rsp"
        ):
            return False
        first = ins.operands.split(",", 1)[0]
        if first in ("rsp", "esp", "sp", "spl"):
            return True
        if ins.mnemonic in ("xchg", "xadd", "cmpxchg") and re.search(r"\b(rsp|esp|sp|spl)\b", ins.operands):
            return True
        return False

    def check_rsp(self, n):
        ins = self.instructions[n]
        if ins.mnemonic in ("xchg", "xadd", "cmpxchg") and re.search(r"\b(rsp|esp|sp|spl)\b", ins.operands):
            self.fail(ins, "exchange involving rsp")
            return
        if ins.mnemonic == "pop" and ins.operands in ("rsp", "esp", "sp", "spl"):
            self.fail(ins, "pop into the stack pointer")
            return
        if not self.writes_rsp(ins) or is_mask_lea(ins, "rsp"):
            return
        if ins.mnemonic == "mov" and ins.operands == "esp,esp":
            nxt = self.instructions[n + 1] if n + 1 < len(self.instructions) else None
            if not (nxt and is_mask_lea(nxt, "rsp") and self.same_bundle(ins, nxt)):
                self.fail(ins, "mov esp,esp not followed by the rsp mask")
            return
        a = self.instructions[n + 1] if n + 1 < len(self.instructions) else None
        b = self.instructions[n + 2] if n + 2 < len(self.instructions) else None
        if not (a and b and a.mnemonic == "mov" and a.operands == "esp,esp" and is_mask_lea(b, "rsp")
                and self.same_bundle(ins, b)):
            self.fail(ins, "write to rsp not re-masked in the same bundle")
        else:
            self.protected.update((n + 1, n + 2))

    def check_string(self, n):
        ins = self.instructions[n]
        regs = STRING[ins.mnemonic[:4]]
        if ins.prefixes and any(p not in ("rep", "repz", "repe", "repnz", "repne") for p in ins.prefixes):
            self.fail(ins, "string instruction with segment or lock prefix")
        expected = []
        for reg in regs:
            low = {"rsi": "esi", "rdi": "edi"}[reg]
            expected += [("mov", f"{low},{low}"), ("mask", reg)]
        start = n - len(expected)
        if start < 0:
            self.fail(ins, "string instruction without register masks")
            return
        for k, (kind, value) in enumerate(expected):
            prev = self.instructions[start + k]
            ok = (prev.mnemonic == "mov" and prev.operands == value) if kind == "mov" else is_mask_lea(prev, value)
            if not ok or not self.same_bundle(prev, ins):
                self.fail(ins, "string instruction without register masks in its bundle")
                return
        # Entering the group anywhere but its first instruction would skip a mask.
        self.protected.update(range(start + 1, n + 1))
        for mem in memory_operands(ins.operands):
            if mem not in ("[rsi]", "[rdi]", "ds:[rsi]", "es:[rdi]"):
                self.fail(ins, f"unexpected string operand {mem}")

    def check_branch(self, n):
        ins = self.instructions[n]
        if ins.mnemonic in ("call", "jmp") and ins.operands == "r11":
            lea, andi = self.prev(n), self.prev(n, 2)
            if not (lea and andi and is_mask_lea(lea, "r11")
                    and andi.text.replace(" ", "") == "andr14d,0xffffffe0"
                    and self.same_bundle(andi, ins)):
                self.fail(ins, "indirect branch without its mask in the same bundle")
            else:
                self.protected.update((n - 1, n))
        else:
            target = TARGET.match(ins.operands)
            if not target:
                self.fail(ins, f"indirect or unresolved branch: {ins.operands}")
                return
            address = int(target.group(1), 16)
            if self.gates_end is not None and address < self.gates_end and address % BUNDLE:
                self.fail(ins, f"branch target {address:#x} is inside a host gate")
            elif not (self.text_start <= address < self.text_end):
                self.fail(ins, f"branch target {address:#x} outside compartment code")
            elif address not in self.by_address:
                self.fail(ins, f"branch target {address:#x} is not an instruction start")
            else:
                self.deferred.append((n, address))
        if ins.mnemonic == "call" and (ins.address + ins.length) % BUNDLE:
            self.fail(ins, "call does not end at a bundle end")

    def verify(self):
        self.check_layout()
        self.deferred = []
        for n in range(len(self.instructions)):
            self.check_instruction(n)
        for n, address in self.deferred:
            if self.interior(self.by_address[address]):
                self.fail(self.instructions[n], f"branch target {address:#x} is inside a masked group")
        for n, ins in enumerate(self.instructions):
            if ins.address % BUNDLE == 0 and self.interior(n):
                self.fail(ins, "bundle starts inside a masked group")
        return not self.errors


def main(argv):
    if len(argv) != 2:
        print("usage: sfi_verify.py IMAGE.elf", file=sys.stderr)
        return 2
    verifier = Verifier(argv[1])
    ok = verifier.verify()
    count = len(verifier.instructions)
    if ok:
        print(f"SFI VERIFY: PASS ({count} instructions, "
              f"text {verifier.text_start:#x}-{verifier.text_end:#x})")
        return 0
    for error in verifier.errors[:40]:
        print(f"SFI VERIFY: {error}", file=sys.stderr)
    print(f"SFI VERIFY: FAIL ({len(verifier.errors)} violations in {count} instructions)", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
