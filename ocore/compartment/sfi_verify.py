#!/usr/bin/env python3
"""Verify that a linked compartment image obeys sfi-x86_64-v1.

This checker is the trust anchor: it reads the final machine code, so it does
not trust the compiler or sfi_rewrite.py. It reads the ELF file itself and
decodes the code with x86dec.py, which accepts only the allowed integer
instructions and returns structured operands. No external disassembler is
trusted (objdump is used only as a test oracle; see test/decoder_diff.py).

Invariants established for any execution that starts at a bundle start with
r15 = region base and r14 < 2^32:
  * r15 is never named as a register operand; r14 is never named as a
    64-bit register (32-, 16- and 8-bit writes keep its upper half zero).
  * Every data access is [r15+r14], [rsp+disp] with |disp| < 64 KiB, or
    rip-relative inside the image, so it lands in [base, base+4 GiB) plus
    guard pages. String instructions use rsi/rdi masked in their bundle.
  * rsp is named only as the written first operand of mov/lea/add/sub/and,
    re-masked in the same bundle, or as the read operand of
    mov/cmp/test/cmovcc.
  * Every indirect branch is `and r14d,-32 ; lea r11,[r15+r14] ; jmp/call r11`
    inside one bundle, so it reaches only bundle starts in the region.
  * No instruction straddles a 32-byte bundle boundary; every call ends at a
    bundle end; direct branches land on instruction starts that are not
    inside a masked group.
  * The decoder refuses everything else: privileged and system instructions,
    segment and address-size prefixes, vector and x87 code, and encodings
    that CPUs execute differently.
  * Every executable byte is decoded: .text is the only executable section,
    is exactly [__compart_text_start, __compart_text_end), is page-aligned,
    and is decoded without gaps.
  * The host gate bundles hold int3 when verified and are entered only at
    a bundle start, since the loader writes their code afterwards. Their
    layout is fixed: four bundles at the start of the code.

  * Loaders take every address from the file written by --symbols and the
    image bytes from the file written by --image. In the symbol file, names
    defined more than once are left out, every address lies in the image,
    and the only code addresses are verified bundle starts. The image file
    is built here from the ELF sections, with the verified code at the
    image start. The code must start at the loaders' fixed address, no
    other section may overlap it, and the image must end below the stack.

Usage: sfi_verify.py IMAGE.elf [--symbols OUT] [--image OUT]
       (exit 0 and "SFI VERIFY: PASS" on success; outputs are written only then)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from x86dec import Imm, Mem, Reg, Rel, Reject, decode_all  # noqa: E402

BUNDLE = 32
PAGE = 4096
# Region layout the loaders use (test/host.c, lkl/host.c).
REGION_BASE = 0x200000000000
IMAGE_START = REGION_BASE + 0x10000
IMAGE_LIMIT = REGION_BASE + 0xE0000000
MAX_RSP_DISP = 0x10000
RSP, R11, R14, R15, RSI, RDI = 4, 11, 14, 15, 6, 7
GATES = ("compart_gate", "compart_gate_write", "compart_gate_now_ns", "compart_gate_halt")
GATE_COUNT = len(GATES)
STRING = {"movs": (RSI, RDI), "cmps": (RSI, RDI), "stos": (RDI,), "scas": (RDI,), "lods": (RSI,)}
CC = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"]
RSP_WRITE = {"mov", "lea", "add", "sub", "and"}
RSP_READ = {"mov", "cmp", "test"} | {"cmov" + c for c in CC}


class ElfError(Exception):
    pass


def read_elf(path):
    """Return (.text address, .text bytes, [(name, value)], allocated
    sections [(name, address, size, bytes or None)]) from an ELF64 file."""
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ElfError("not a little-endian ELF64 file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for k in range(shnum):
        name, kind, flags, addr, offset, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + k * shentsize)
        sections.append((name, kind, flags, addr, offset, size, link, entsize))
    names = sections[shstrndx]

    def section_name(index):
        start = names[4] + index
        return data[start:data.index(b"\0", start)].decode()

    text = None
    executable = []
    symbols = []
    allocated = []
    for name, kind, flags, addr, offset, size, link, entsize in sections:
        sname = section_name(name)
        if flags & 0x4 and size:  # SHF_EXECINSTR
            executable.append(sname)
        if flags & 0x2 and size:  # SHF_ALLOC
            contents = None if kind == 8 else data[offset:offset + size]  # SHT_NOBITS
            if contents is not None and len(contents) != size:
                raise ElfError(f"section {sname} extends past the end of the file")
            allocated.append((sname, addr, size, contents))
        if sname == ".text":
            if kind != 1:  # SHT_PROGBITS
                raise ElfError(".text has no file contents")
            text = (addr, data[offset:offset + size])
        if kind == 2:  # SHT_SYMTAB
            strtab = sections[link]
            for k in range(size // entsize):
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                    "<IBBHQQ", data, offset + k * entsize)
                start = strtab[4] + st_name
                if k:  # entry 0 is the null symbol
                    symbols.append((data[start:data.index(b"\0", start)].decode(), st_value))
    if text is None:
        raise ElfError("no .text section")
    if executable != [".text"]:
        raise ElfError(f"executable sections other than .text: {executable}")
    return text[0], text[1], symbols, allocated


def is_reg(o, num, size=None):
    return isinstance(o, Reg) and o.num == num and not o.high and (size is None or o.size == size)


def is_stack_reg(o):
    return isinstance(o, Reg) and o.num == RSP and not o.high


def plain_mem(o, base, index):
    return (isinstance(o, Mem) and not o.rip and o.base == base and o.index == index
            and o.scale == 1 and o.disp == 0)


def is_mask_lea(ins, dest):
    """lea r11,[r15+r14]; lea rsp|rsi|rdi,[r15+same]."""
    if ins.mnemonic != "lea" or len(ins.operands) != 2 or not is_reg(ins.operands[0], dest, 64):
        return False
    source = R14 if dest == R11 else dest
    m = ins.operands[1]
    return plain_mem(m, R15, source) or plain_mem(m, source, R15)


def is_mov_low(ins, num):
    """mov esp,esp / mov esi,esi / mov edi,edi (zero-extends the register)."""
    return (ins.mnemonic == "mov" and len(ins.operands) == 2
            and is_reg(ins.operands[0], num, 32) and is_reg(ins.operands[1], num, 32))


def is_align_r14(ins):
    return (ins.mnemonic == "and" and len(ins.operands) == 2 and is_reg(ins.operands[0], R14, 32)
            and isinstance(ins.operands[1], Imm) and ins.operands[1].value == -32)


def is_indirect(ins):
    return ins.mnemonic in ("call", "jmp") and len(ins.operands) == 1 and not isinstance(ins.operands[0], Rel)


def is_string(ins):
    return ins.mnemonic in STRING


class Verifier:
    def __init__(self, image):
        self.image = image
        self.errors = []
        self.instructions = []
        self.protected = set()
        self.deferred = []
        self.by_address = {}
        try:
            self.text_address, self.text, self.symbol_list, self.allocated = read_elf(image)
        except (ElfError, OSError, struct.error, ValueError, IndexError) as error:
            self.errors.append(f"cannot read image: {error}")
            return
        names = {}
        for name, value in self.symbol_list:
            names.setdefault(name, []).append(value)
        # A name defined more than once (for example a local shadowing the
        # linker's __compart_text_end) is ambiguous: it is never used.
        self.symbols = {n: v[0] for n, v in names.items() if len(v) == 1}
        self.ambiguous = sorted(n for n, v in names.items() if len(v) > 1)
        try:
            self.text_start = self.symbols["__compart_text_start"]
            self.text_end = self.symbols["__compart_text_end"]
            self.image_start = self.symbols["__compart_image_start"]
            self.image_end = self.symbols["__compart_image_end"]
        except KeyError as error:
            self.errors.append(f"missing or ambiguous symbol {error}")
            return
        # The host gates (gate.S) occupy [text_start, gates_end). The image holds
        # int3 there; the loader writes each gate's code after verification, so
        # those bytes are only reachable at a bundle start.
        self.gates_end = self.symbols.get("__compart_gates_end")
        try:
            self.instructions = decode_all(self.text, self.text_address)
        except Reject as error:
            self.errors.append(f"refused encoding at {error}")
        self.by_address = {i.address: n for n, i in enumerate(self.instructions)}

    def fail(self, ins, message):
        self.errors.append(f"{ins!r}: {message}")

    def same_bundle(self, a, b):
        return a.address // BUNDLE == (b.end - 1) // BUNDLE

    def at(self, n):
        return self.instructions[n] if 0 <= n < len(self.instructions) else None

    def check_layout(self):
        if self.text_address != self.text_start:
            self.errors.append(".text does not start at __compart_text_start")
        if self.text_address + len(self.text) != self.text_end:
            self.errors.append(".text does not end at __compart_text_end")
        if self.text_start % PAGE or self.text_end % PAGE:
            self.errors.append("code is not page-aligned at both ends")
        if not (self.image_start <= self.text_start <= self.text_end <= self.image_end):
            self.errors.append("code lies outside the image")
        if self.image_start != IMAGE_START or self.image_end > IMAGE_LIMIT:
            self.errors.append("image is not at the loader's fixed address or is too large")
        # The loaders place the image file at IMAGE_START, so the code must
        # start exactly there (an aligned section could otherwise move it).
        if self.text_start != IMAGE_START:
            self.errors.append("code does not start at the image start")
        for name, address, size, contents in self.allocated:
            if address < self.image_start or address + size > self.image_end:
                self.errors.append(f"section {name} lies outside the image")
            if name != ".text" and address < self.text_end and address + size > self.text_start:
                self.errors.append(f"section {name} overlaps the code")
        if self.gates_end is None:
            self.errors.append("no __compart_gates_end symbol (gate.S)")
        else:
            # The loaders write gate code into these four bundles. Their
            # layout is fixed (gate.S), so a link input that redefines the
            # gate symbols cannot shrink the region or move a gate.
            if self.gates_end != self.text_start + GATE_COUNT * BUNDLE:
                self.errors.append("__compart_gates_end is not the end of the four gate bundles")
            for k, gate in enumerate(GATES):
                if self.symbols.get(gate) != self.text_start + k * BUNDLE:
                    self.errors.append(f"gate symbol {gate} missing, ambiguous or not at its fixed bundle")
            for ins in self.instructions:
                if self.text_start <= ins.address < self.gates_end and ins.mnemonic != "int3":
                    self.fail(ins, "gate bundles must hold only int3 before loading")
        for ins in self.instructions:
            if ins.address // BUNDLE != (ins.end - 1) // BUNDLE:
                self.fail(ins, "straddles a bundle boundary")

    def interior(self, n):
        """True if the instruction at index n relies on its predecessor."""
        ins = self.instructions[n]
        return (n in self.protected or any(is_mask_lea(ins, r) for r in (R11, RSP, RSI, RDI))
                or is_indirect(ins) or is_string(ins))

    def check_instruction(self, n):
        ins = self.instructions[n]
        m, ops = ins.mnemonic, ins.operands
        if m in ("int3", "ud2", "nop", "pause", "endbr64", "lfence", "mfence", "sfence"):
            return
        if any(isinstance(o, Rel) for o in ops):
            self.check_branch(n)
            return
        if is_indirect(ins):
            self.check_indirect(n)
            return
        for k, o in enumerate(ops):
            if isinstance(o, Reg) and o.num == R15:
                self.fail(ins, "names r15 as a register operand")
                return
            if is_reg(o, R14, 64):
                self.fail(ins, "uses r14 as a 64-bit register")
                return
            if is_stack_reg(o):
                if not ((k == 0 and len(ops) == 2 and m in RSP_WRITE)
                        or (k == 1 and len(ops) == 2 and m in RSP_READ)):
                    self.fail(ins, "stack pointer used in a form other than mov/lea/add/sub/and or a read")
                    return
        if is_string(ins):
            self.check_string(n)
            return
        if m == "lea":
            self.check_lea(n)
        else:
            for o in ops:
                if isinstance(o, Mem):
                    self.check_memory(ins, o)
        if ops and is_stack_reg(ops[0]) and m in RSP_WRITE:
            self.check_rsp_write(n)

    def check_memory(self, ins, mem):
        if plain_mem(mem, R15, R14):
            return
        if mem.rip:
            if not (self.image_start <= mem.rip_target < self.image_end):
                self.fail(ins, f"rip-relative target {mem.rip_target:#x} outside the image")
            return
        if mem.base == RSP and mem.index is None:
            if abs(mem.disp) >= MAX_RSP_DISP:
                self.fail(ins, "rsp displacement beyond the guard")
            return
        self.fail(ins, f"unmasked memory operand {mem!r}")

    def check_lea(self, n):
        ins = self.instructions[n]
        mem = ins.operands[1]
        uses_r15 = mem.base == R15 or mem.index == R15
        mask = next((r for r in (R11, RSP, RSI, RDI) if is_mask_lea(ins, r)), None)
        if uses_r15 and mask is None:
            self.fail(ins, "lea with r15 outside a mask pattern")
            return
        prev = self.at(n - 1)
        if mask == R11:
            if not (prev and is_align_r14(prev) and self.same_bundle(prev, ins)):
                self.fail(ins, "indirect target not aligned in the same bundle")
        elif mask is not None:
            if not (prev and is_mov_low(prev, mask) and self.same_bundle(prev, ins)):
                self.fail(ins, "register mask without zero-extension in the same bundle")

    def check_rsp_write(self, n):
        ins = self.instructions[n]
        if is_mask_lea(ins, RSP):
            return
        if is_mov_low(ins, RSP):
            nxt = self.at(n + 1)
            if not (nxt and is_mask_lea(nxt, RSP) and self.same_bundle(ins, nxt)):
                self.fail(ins, "mov esp,esp not followed by the rsp mask")
            return
        a, b = self.at(n + 1), self.at(n + 2)
        if not (a and b and is_mov_low(a, RSP) and is_mask_lea(b, RSP) and self.same_bundle(ins, b)):
            self.fail(ins, "write to rsp not re-masked in the same bundle")
        else:
            self.protected.update((n + 1, n + 2))

    def check_string(self, n):
        ins = self.instructions[n]
        if "lock" in ins.prefixes:
            self.fail(ins, "string instruction with a lock prefix")
        for o in ins.operands:
            if isinstance(o, Mem) and not (o.base in (RSI, RDI) and o.index is None and o.disp == 0
                                           and o.seg is None):
                self.fail(ins, f"unexpected string operand {o!r}")
        expected = []
        for reg in STRING[ins.mnemonic]:
            expected += [("mov", reg), ("mask", reg)]
        start = n - len(expected)
        if start < 0:
            self.fail(ins, "string instruction without register masks")
            return
        for k, (kind, reg) in enumerate(expected):
            prev = self.instructions[start + k]
            ok = is_mov_low(prev, reg) if kind == "mov" else is_mask_lea(prev, reg)
            if not ok or not self.same_bundle(prev, ins):
                self.fail(ins, "string instruction without register masks in its bundle")
                return
        # Entering the group anywhere but its first instruction would skip a mask.
        self.protected.update(range(start + 1, n + 1))

    def check_indirect(self, n):
        ins = self.instructions[n]
        if not is_reg(ins.operands[0], R11, 64):
            self.fail(ins, "indirect branch other than jmp/call r11")
            return
        lea, align = self.at(n - 1), self.at(n - 2)
        if not (lea and align and is_mask_lea(lea, R11) and is_align_r14(align)
                and self.same_bundle(align, ins)):
            self.fail(ins, "indirect branch without its mask in the same bundle")
        else:
            self.protected.update((n - 1, n))
        if ins.mnemonic == "call" and ins.end % BUNDLE:
            self.fail(ins, "call does not end at a bundle end")

    def check_branch(self, n):
        ins = self.instructions[n]
        address = ins.operands[0].target
        if self.gates_end is not None and address < self.gates_end and address % BUNDLE:
            self.fail(ins, f"branch target {address:#x} is inside a host gate")
        elif not (self.text_start <= address < self.text_end):
            self.fail(ins, f"branch target {address:#x} outside compartment code")
        elif address not in self.by_address:
            self.fail(ins, f"branch target {address:#x} is not an instruction start")
        else:
            self.deferred.append((n, address))
        if ins.mnemonic == "call" and ins.end % BUNDLE:
            self.fail(ins, "call does not end at a bundle end")

    def verify(self):
        if self.errors:
            return False
        self.check_layout()
        for n in range(len(self.instructions)):
            self.check_instruction(n)
        for n, address in self.deferred:
            if self.interior(self.by_address[address]):
                self.fail(self.instructions[n], f"branch target {address:#x} is inside a masked group")
        for n, ins in enumerate(self.instructions):
            if ins.address % BUNDLE == 0 and self.interior(n):
                self.fail(ins, "bundle starts inside a masked group")
        return not self.errors


    def loader_symbols(self):
        """The only symbols a loader may use, in nm format. Ambiguous names
        are left out, and a symbol inside the code is kept only if it is a
        bundle start the verifier proved safe to enter (or the code's end)."""
        lines = []
        for name, value in sorted(self.symbols.items(), key=lambda item: (item[1], item[0])):
            if not name or not all(ch.isalnum() or ch in "_.$" for ch in name):
                continue
            # Every listed address lies in the image; a symbol pointing
            # anywhere else (such as at host code) is left out.
            if not (self.image_start <= value <= self.image_end):
                continue
            if self.text_start <= value < self.text_end:
                if value % BUNDLE or value not in self.by_address:
                    continue
            lines.append(f"{value:016x} T {name}\n")
        return "".join(lines)


    def loader_image(self):
        """The image file the loaders place at IMAGE_START: every allocated
        section with contents at its address, and the verified code last."""
        end = max((a + n for _, a, n, c in self.allocated if c is not None), default=self.text_end)
        image = bytearray(end - IMAGE_START)
        for name, address, size, contents in self.allocated:
            if contents is not None and name != ".text":
                image[address - IMAGE_START:address - IMAGE_START + size] = contents
        image[self.text_start - IMAGE_START:self.text_end - IMAGE_START] = self.text
        return bytes(image)


def main(argv):
    outputs = {}
    args = argv[1:]
    while len(args) >= 2 and args[-2] in ("--symbols", "--image"):
        outputs[args[-2]] = args[-1]
        args = args[:-2]
    if len(args) != 1:
        print("usage: sfi_verify.py IMAGE.elf [--symbols OUT] [--image OUT]", file=sys.stderr)
        return 2
    argv = [argv[0]] + args
    verifier = Verifier(argv[1])
    ok = verifier.verify()
    count = len(verifier.instructions)
    if ok and "--symbols" in outputs:
        with open(outputs["--symbols"], "w") as f:
            f.write(verifier.loader_symbols())
    if ok and "--image" in outputs:
        with open(outputs["--image"], "wb") as f:
            f.write(verifier.loader_image())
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
