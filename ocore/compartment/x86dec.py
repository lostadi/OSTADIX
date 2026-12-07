"""Self-contained x86-64 decoder for sfi_verify.py.

It decodes exactly the instructions the compartment ABI allows and raises
Reject for every other byte sequence, so the verifier no longer trusts any
external disassembler's text. It returns structured operands: registers,
memory (base, index, scale, displacement, size, rip-relative target),
immediates and branch targets.

Accepted encodings (anything else is refused):
  * legacy prefixes 66 (operand size, may repeat), F2/F3 (rep, or as part of
    pause/popcnt/lzcnt/tzcnt/endbr64), F0 (lock); 2E (cs) only on nops;
    no 67 (address size), no 26/36/3E/64/65 segment prefixes;
  * one REX prefix immediately before the opcode;
  * the one-byte, 0F and 0F38 opcodes listed in the tables below;
  * VEX (C4/C5) only for the BMI1/BMI2 integer instructions, with L=0.
"""

REG64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"] + [f"r{n}d" for n in range(8, 16)]
REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"] + [f"r{n}w" for n in range(8, 16)]
REG8_REX = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"] + [f"r{n}b" for n in range(8, 16)]
REG8_LEGACY = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
SIZE_NAME = {8: "BYTE", 16: "WORD", 32: "DWORD", 64: "QWORD"}
CC = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"]


class Reject(Exception):
    pass


class Reg:
    def __init__(self, num, size, high=False):
        self.num, self.size, self.high = num, size, high

    @property
    def name(self):
        if self.size == 64:
            return REG64[self.num]
        if self.size == 32:
            return REG32[self.num]
        if self.size == 16:
            return REG16[self.num]
        return REG8_LEGACY[self.num] if self.high else REG8_REX[self.num]

    def __repr__(self):
        return self.name


class Mem:
    def __init__(self, base, index, scale, disp, size, rip_target=None, has_disp=False, seg=None):
        self.base, self.index, self.scale, self.disp = base, index, scale, disp
        self.size, self.rip_target, self.has_disp, self.seg = size, rip_target, has_disp, seg

    @property
    def rip(self):
        return self.rip_target is not None

    def __repr__(self):
        parts = []
        if self.rip:
            parts.append("rip")
        if self.base is not None:
            parts.append(REG64[self.base])
        if self.index is not None:
            parts.append(f"{REG64[self.index]}*{self.scale}")
        inner = "+".join(parts)
        if self.has_disp or not parts:
            inner += f"{'-' if self.disp < 0 else '+'}{abs(self.disp):#x}" if parts else f"{self.disp:#x}"
        return f"[{inner}]"


class Imm:
    def __init__(self, value):
        self.value = value

    def __repr__(self):
        return f"{self.value:#x}"


class Rel:
    def __init__(self, target):
        self.target = target

    def __repr__(self):
        return f"{self.target:#x}"


class Insn:
    def __init__(self, address, length, mnemonic, operands, prefixes=()):
        self.address, self.length, self.mnemonic = address, length, mnemonic
        self.operands, self.prefixes = list(operands), tuple(prefixes)

    @property
    def end(self):
        return self.address + self.length

    def mem(self):
        return [o for o in self.operands if isinstance(o, Mem)]

    def regs(self):
        return [o for o in self.operands if isinstance(o, Reg)]

    def __repr__(self):
        ops = ",".join(map(repr, self.operands))
        pre = "".join(p + " " for p in self.prefixes)
        return f"{self.address:x}: {pre}{self.mnemonic} {ops}".rstrip()


def _signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


class _Cursor:
    def __init__(self, code, offset, address):
        self.code, self.pos, self.start, self.address = code, offset, offset, address

    def byte(self):
        if self.pos >= len(self.code):
            raise Reject("truncated instruction")
        b = self.code[self.pos]
        self.pos += 1
        return b

    def peek(self):
        if self.pos >= len(self.code):
            raise Reject("truncated instruction")
        return self.code[self.pos]

    def imm(self, nbytes, signed=True):
        value = 0
        for k in range(nbytes):
            value |= self.byte() << (8 * k)
        return _signed(value, 8 * nbytes) if signed else value

    def here(self):
        return self.address + (self.pos - self.start)


def decode_one(code, offset, address):
    """Decode one instruction at code[offset], which lives at `address`."""
    c = _Cursor(code, offset, address)
    prefixes = []
    opsize16 = False
    rep = None
    lock = False
    cs = False
    while True:
        b = c.peek()
        if b == 0x66:
            opsize16 = True
        elif b in (0xF2, 0xF3):
            if rep is not None:
                raise Reject("two rep prefixes")
            rep = b
        elif b == 0xF0:
            lock = True
        elif b == 0x2E:
            cs = True
        elif b in (0x26, 0x36, 0x3E, 0x64, 0x65, 0x67):
            raise Reject(f"prefix {b:#x} not allowed")
        else:
            break
        c.byte()
        if c.pos - c.start > 4:
            raise Reject("too many prefixes")
    rex = 0
    if 0x40 <= c.peek() <= 0x4F:
        rex = c.byte()
    W, R, X, B = (rex >> 3) & 1, (rex >> 2) & 1, (rex >> 1) & 1, rex & 1
    osize = 64 if W else (16 if opsize16 else 32)

    def modrm():
        m = c.byte()
        return m >> 6, (m >> 3) & 7, m & 7

    def rm_operand(mod, rm, size, xbit=X, bbit=B):
        if mod == 3:
            num = rm | (bbit << 3)
            return Reg(num, size, high=(size == 8 and not rex and 4 <= rm <= 7))
        base = index = None
        scale = 1
        has_disp = False
        disp = 0
        rip_target = None
        if rm == 4:
            sib = c.byte()
            ss, idx, bs = sib >> 6, (sib >> 3) & 7, sib & 7
            scale = 1 << ss
            if idx | (xbit << 3) != 4:
                index = idx | (xbit << 3)
            if bs == 5 and mod == 0:
                base = None
                disp = c.imm(4)
                has_disp = True
            else:
                base = bs | (bbit << 3)
        elif rm == 5 and mod == 0:
            disp = c.imm(4)
            has_disp = True
            rip_target = "pending"
        else:
            base = rm | (bbit << 3)
        if mod == 1:
            disp = c.imm(1)
            has_disp = True
        elif mod == 2:
            disp = c.imm(4)
            has_disp = True
        mem = Mem(base, index, scale, disp, size, has_disp=has_disp, seg="cs" if cs else None)
        mem.rip_target = rip_target
        return mem

    def finish_rip(operands):
        # rip-relative targets are relative to the end of the instruction.
        for o in operands:
            if isinstance(o, Mem) and o.rip_target == "pending":
                o.rip_target = c.here() + o.disp
        return operands

    def gpr(num, size):
        return Reg(num, size, high=(size == 8 and not rex and 4 <= num <= 7))

    def done(mnemonic, operands, pre=()):
        operands = finish_rip(operands)
        if cs and not mnemonic.startswith("nop"):
            raise Reject("cs prefix outside a nop")
        if lock and not (mnemonic in LOCKABLE and operands and isinstance(operands[0], Mem)):
            raise Reject("lock prefix not allowed here")
        if rep is not None and mnemonic not in ("movs", "stos", "lods", "scas", "cmps") and not pre:
            raise Reject("rep prefix not allowed here")
        names = [p for p in pre if p != "mandatory"]
        if lock:
            names.insert(0, "lock")
        if rep is not None and mnemonic in ("movs", "stos", "lods", "scas", "cmps"):
            names.insert(0, "rep" if rep == 0xF3 else "repne")
        return Insn(address, c.pos - c.start, mnemonic, operands, names)

    op = c.byte()
    # A 66 prefix on a relative branch truncates the target on AMD but is
    # ignored on Intel: the CPUs disagree, so it is refused everywhere.
    if opsize16 and (0x70 <= op <= 0x7F or op in (0xE0, 0xE1, 0xE2, 0xE3, 0xE8, 0xE9, 0xEB)
                     or (op == 0x0F and 0x80 <= c.peek() <= 0x8F)):
        raise Reject("operand-size prefix on a relative branch")

    # VEX: BMI1/BMI2 only.
    if op in (0xC4, 0xC5):
        if rex or opsize16 or rep is not None or lock:
            raise Reject("prefix before VEX")
        b1 = c.byte()
        if op == 0xC5:
            vR, vX, vB, mmmmm = (~b1 >> 7) & 1, 0, 0, 1
            b2 = b1
            vW = 0
        else:
            vR, vX, vB, mmmmm = (~b1 >> 7) & 1, (~b1 >> 6) & 1, (~b1 >> 5) & 1, b1 & 0x1F
            b2 = c.byte()
            vW = b2 >> 7
        vvvv = (~b2 >> 3) & 0xF
        L, pp = (b2 >> 2) & 1, b2 & 3
        if L:
            raise Reject("VEX.L=1")
        vop = c.byte()
        size = 64 if vW else 32
        mod, reg, rm = modrm()
        g = Reg(reg | (vR << 3), size)
        e = rm_operand(mod, rm, size, vX, vB)
        v = Reg(vvvv, size)
        if mmmmm == 2:
            if vop == 0xF2 and pp == 0:
                return done("andn", [g, v, e])
            if vop == 0xF3 and pp == 0 and reg in (1, 2, 3):
                return done({1: "blsr", 2: "blsmsk", 3: "blsi"}[reg], [v, e])
            if vop == 0xF5 and pp == 0:
                return done("bzhi", [g, e, v])
            if vop == 0xF5 and pp == 3:
                return done("pdep", [g, v, e])
            if vop == 0xF5 and pp == 2:
                return done("pext", [g, v, e])
            if vop == 0xF6 and pp == 3:
                return done("mulx", [g, v, e])
            if vop == 0xF7:
                return done({0: "bextr", 1: "shlx", 2: "sarx", 3: "shrx"}[pp], [g, e, v])
        if mmmmm == 3 and vop == 0xF0 and pp == 3 and vvvv == 0:
            return done("rorx", [g, e, Imm(c.imm(1, signed=False))])
        raise Reject("VEX instruction not allowed")

    # Two-byte opcodes.
    if op == 0x0F:
        op2 = c.byte()
        if op2 == 0x38:
            op3 = c.byte()
            if op3 in (0xF0, 0xF1) and rep is None and not (opsize16 and W):
                mod, reg, rm = modrm()
                if mod == 3:
                    raise Reject("movbe needs memory")
                m = rm_operand(mod, rm, osize)
                g = gpr(reg | (R << 3), osize)
                return done("movbe", [g, m] if op3 == 0xF0 else [m, g])
            if op3 == 0xF6 and ((opsize16 and rep is None) or (rep == 0xF3 and not opsize16)):
                mod, reg, rm = modrm()
                size = 64 if W else 32
                name = "adox" if rep == 0xF3 else "adcx"
                return done(name, [gpr(reg | (R << 3), size), rm_operand(mod, rm, size)], pre=("mandatory",) if rep else ())
            raise Reject("0F38 instruction not allowed")
        if op2 == 0x0B:
            return done("ud2", [])
        if op2 == 0x1E and rep == 0xF3 and c.peek() == 0xFA:
            c.byte()
            return done("endbr64", [], pre=("mandatory",))
        if op2 == 0x1F:
            mod, reg, rm = modrm()
            if reg != 0:
                raise Reject("0F 1F /reg")
            return done("nop", [rm_operand(mod, rm, osize)])
        if op2 == 0x18:
            mod, reg, rm = modrm()
            if mod == 3 or reg > 3:
                raise Reject("prefetch form")
            return done(["prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2"][reg], [rm_operand(mod, rm, 8)])
        if op2 == 0x0D:
            mod, reg, rm = modrm()
            if mod == 3 or reg != 1:
                raise Reject("prefetchw form")
            return done("prefetchw", [rm_operand(mod, rm, 8)])
        if 0x40 <= op2 <= 0x4F:
            mod, reg, rm = modrm()
            return done("cmov" + CC[op2 - 0x40], [gpr(reg | (R << 3), osize), rm_operand(mod, rm, osize)])
        if 0x80 <= op2 <= 0x8F:
            rel = c.imm(4)
            return done("j" + CC[op2 - 0x80], [Rel(c.here() + rel)])
        if 0x90 <= op2 <= 0x9F:
            mod, reg, rm = modrm()
            return done("set" + CC[op2 - 0x90], [rm_operand(mod, rm, 8)])
        if op2 in (0xA3, 0xAB, 0xB3, 0xBB):
            mod, reg, rm = modrm()
            if mod != 3:
                # With a memory operand the register is a signed bit offset:
                # the access lands up to 2^60 bytes away from the address.
                raise Reject("bit test of memory with a register bit offset")
            name = {0xA3: "bt", 0xAB: "bts", 0xB3: "btr", 0xBB: "btc"}[op2]
            return done(name, [rm_operand(mod, rm, osize), gpr(reg | (R << 3), osize)])
        if op2 in (0xA4, 0xA5, 0xAC, 0xAD):
            mod, reg, rm = modrm()
            e, g = rm_operand(mod, rm, osize), gpr(reg | (R << 3), osize)
            third = Imm(c.imm(1, signed=False)) if op2 in (0xA4, 0xAC) else Reg(1, 8)
            return done("shld" if op2 < 0xAC else "shrd", [e, g, third])
        if op2 == 0xAF:
            mod, reg, rm = modrm()
            return done("imul", [gpr(reg | (R << 3), osize), rm_operand(mod, rm, osize)])
        if op2 == 0xAE:
            if opsize16 or rep is not None:
                raise Reject("prefixed 0F AE (tpause, umonitor and others)")
            m = c.byte()
            fences = {0xE8: "lfence", 0xF0: "mfence", 0xF8: "sfence"}
            if m in fences:
                return done(fences[m], [])
            raise Reject("0F AE form")
        if op2 in (0xB0, 0xB1, 0xC0, 0xC1):
            mod, reg, rm = modrm()
            size = 8 if op2 in (0xB0, 0xC0) else osize
            name = "cmpxchg" if op2 < 0xC0 else "xadd"
            return done(name, [rm_operand(mod, rm, size), gpr(reg | (R << 3), size)])
        if op2 in (0xB6, 0xB7, 0xBE, 0xBF):
            mod, reg, rm = modrm()
            src = 8 if op2 in (0xB6, 0xBE) else 16
            name = "movzx" if op2 < 0xBE else "movsx"
            return done(name, [gpr(reg | (R << 3), osize), rm_operand(mod, rm, src)])
        if op2 == 0xBA:
            mod, reg, rm = modrm()
            if reg < 4:
                raise Reject("0F BA /reg")
            e = rm_operand(mod, rm, osize)
            return done(["bt", "bts", "btr", "btc"][reg - 4], [e, Imm(c.imm(1, signed=False))])
        if op2 in (0xBC, 0xBD):
            mod, reg, rm = modrm()
            if rep == 0xF3:
                name = "tzcnt" if op2 == 0xBC else "lzcnt"
                return done(name, [gpr(reg | (R << 3), osize), rm_operand(mod, rm, osize)], pre=("mandatory",))
            if rep is not None:
                raise Reject("F2 on bsf/bsr")
            return done("bsf" if op2 == 0xBC else "bsr", [gpr(reg | (R << 3), osize), rm_operand(mod, rm, osize)])
        if op2 == 0xB8 and rep == 0xF3:
            mod, reg, rm = modrm()
            return done("popcnt", [gpr(reg | (R << 3), osize), rm_operand(mod, rm, osize)], pre=("mandatory",))
        if op2 == 0xC3:
            mod, reg, rm = modrm()
            if mod == 3 or opsize16:
                raise Reject("movnti form")
            return done("movnti", [rm_operand(mod, rm, 64 if W else 32), gpr(reg | (R << 3), 64 if W else 32)])
        if op2 == 0xC7:
            mod, reg, rm = modrm()
            if mod == 3 or reg != 1:
                raise Reject("0F C7 form")
            return done("cmpxchg16b" if W else "cmpxchg8b", [rm_operand(mod, rm, 128 if W else 64)])
        if 0xC8 <= op2 <= 0xCF:
            if opsize16:
                raise Reject("16-bit bswap is undefined")
            return done("bswap", [gpr((op2 - 0xC8) | (B << 3), 64 if W else 32)])
        raise Reject(f"0F {op2:#x} not allowed")

    # One-byte opcodes.
    if op < 0x40 and (op & 7) < 6 and op not in (0x0F,):
        name = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"][op >> 3]
        form = op & 7
        if form == 4:
            return done(name, [Reg(0, 8), Imm(c.imm(1))])
        if form == 5:
            return done(name, [Reg(0, osize), Imm(c.imm(2 if osize == 16 else 4))])
        mod, reg, rm = modrm()
        size = 8 if form in (0, 2) else osize
        e, g = rm_operand(mod, rm, size), gpr(reg | (R << 3), size)
        return done(name, [e, g] if form < 2 else [g, e])
    if 0x50 <= op <= 0x5F:
        if opsize16:
            raise Reject("16-bit push/pop")
        return done("push" if op < 0x58 else "pop", [Reg((op & 7) | (B << 3), 64)])
    if op == 0x63:
        mod, reg, rm = modrm()
        return done("movsxd", [gpr(reg | (R << 3), osize), rm_operand(mod, rm, 32)])
    if op in (0x68, 0x6A):
        if opsize16:
            raise Reject("16-bit push")
        return done("push", [Imm(c.imm(4 if op == 0x68 else 1))])
    if op in (0x69, 0x6B):
        mod, reg, rm = modrm()
        e = rm_operand(mod, rm, osize)
        imm = c.imm(1) if op == 0x6B else c.imm(2 if osize == 16 else 4)
        return done("imul", [gpr(reg | (R << 3), osize), e, Imm(imm)])
    if 0x70 <= op <= 0x7F:
        rel = c.imm(1)
        return done("j" + CC[op - 0x70], [Rel(c.here() + rel)])
    if op in (0x80, 0x81, 0x83):
        mod, reg, rm = modrm()
        size = 8 if op == 0x80 else osize
        e = rm_operand(mod, rm, size)
        imm = c.imm(1) if op in (0x80, 0x83) else c.imm(2 if osize == 16 else 4)
        return done(["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"][reg], [e, Imm(imm)])
    if op in (0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B):
        mod, reg, rm = modrm()
        size = 8 if op in (0x84, 0x86, 0x88, 0x8A) else osize
        e, g = rm_operand(mod, rm, size), gpr(reg | (R << 3), size)
        name = {0x84: "test", 0x85: "test", 0x86: "xchg", 0x87: "xchg"}.get(op, "mov")
        return done(name, [g, e] if op in (0x8A, 0x8B) else [e, g])
    if op == 0x8D:
        mod, reg, rm = modrm()
        if mod == 3:
            raise Reject("lea with a register operand")
        return done("lea", [gpr(reg | (R << 3), osize), rm_operand(mod, rm, None)])
    if op == 0x8F:
        mod, reg, rm = modrm()
        if reg != 0 or opsize16:
            raise Reject("8F form")
        return done("pop", [rm_operand(mod, rm, 64)])
    if op == 0x90:
        if B:
            return done("xchg", [Reg(8, osize), Reg(0, osize)])
        if rep == 0xF3:
            return done("pause", [], pre=("mandatory",))
        if rep is not None:
            raise Reject("F2 90")
        if opsize16:
            return done("xchg", [Reg(0, osize), Reg(0, osize)])
        return done("nop", [])
    if 0x91 <= op <= 0x97:
        return done("xchg", [Reg((op & 7) | (B << 3), osize), Reg(0, osize)])
    if op == 0x98:
        return done({16: "cbw", 32: "cwde", 64: "cdqe"}[osize], [])
    if op == 0x99:
        return done({16: "cwd", 32: "cdq", 64: "cqo"}[osize], [])
    if op in (0x9E, 0x9F):
        return done("sahf" if op == 0x9E else "lahf", [])
    if op in (0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF):
        size = 8 if op % 2 == 0 else osize
        name = {0xA4: "movs", 0xA6: "cmps", 0xAA: "stos", 0xAC: "lods", 0xAE: "scas"}[op & ~1]
        rsi = Mem(6, None, 1, 0, size)
        rdi = Mem(7, None, 1, 0, size)
        operands = {"movs": [rdi, rsi], "cmps": [rsi, rdi], "stos": [rdi, Reg(0, size)],
                    "lods": [Reg(0, size), rsi], "scas": [Reg(0, size), rdi]}[name]
        for o in operands:
            if isinstance(o, Mem):
                o.string = True
        return done(name, operands)
    if op in (0xA8, 0xA9):
        size = 8 if op == 0xA8 else osize
        return done("test", [Reg(0, size), Imm(c.imm(1 if size == 8 else (2 if size == 16 else 4)))])
    if 0xB0 <= op <= 0xB7:
        return done("mov", [gpr((op & 7) | (B << 3), 8), Imm(c.imm(1))])
    if 0xB8 <= op <= 0xBF:
        if W:
            return done("movabs", [Reg((op & 7) | (B << 3), 64), Imm(c.imm(8))])
        return done("mov", [Reg((op & 7) | (B << 3), osize), Imm(c.imm(2 if osize == 16 else 4))])
    if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
        mod, reg, rm = modrm()
        if reg == 6:
            raise Reject("undocumented shift /6")
        size = 8 if op in (0xC0, 0xD0, 0xD2) else osize
        e = rm_operand(mod, rm, size)
        count = Imm(c.imm(1, signed=False)) if op in (0xC0, 0xC1) else (Imm(1) if op in (0xD0, 0xD1) else Reg(1, 8))
        return done(["rol", "ror", "rcl", "rcr", "shl", "shr", None, "sar"][reg], [e, count])
    if op in (0xC6, 0xC7):
        mod, reg, rm = modrm()
        if reg != 0:
            raise Reject("C6/C7 form")
        size = 8 if op == 0xC6 else osize
        e = rm_operand(mod, rm, size)
        return done("mov", [e, Imm(c.imm(1 if size == 8 else (2 if size == 16 else 4)))])
    if op == 0xCC:
        return done("int3", [])
    if 0xE0 <= op <= 0xE3:
        rel = c.imm(1)
        return done(["loopne", "loope", "loop", "jrcxz"][op - 0xE0], [Rel(c.here() + rel)])
    if op in (0xE8, 0xE9):
        if opsize16:
            raise Reject("16-bit relative branch")
        rel = c.imm(4)
        return done("call" if op == 0xE8 else "jmp", [Rel(c.here() + rel)])
    if op == 0xEB:
        rel = c.imm(1)
        return done("jmp", [Rel(c.here() + rel)])
    if op in (0xF5, 0xF8, 0xF9, 0xFC, 0xFD):
        return done({0xF5: "cmc", 0xF8: "clc", 0xF9: "stc", 0xFC: "cld", 0xFD: "std"}[op], [])
    if op in (0xF6, 0xF7):
        mod, reg, rm = modrm()
        size = 8 if op == 0xF6 else osize
        e = rm_operand(mod, rm, size)
        if reg in (0, 1):
            if reg == 1:
                raise Reject("undocumented test /1")
            return done("test", [e, Imm(c.imm(1 if size == 8 else (2 if size == 16 else 4)))])
        return done([None, None, "not", "neg", "mul", "imul", "div", "idiv"][reg], [e])
    if op == 0xFE:
        mod, reg, rm = modrm()
        if reg > 1:
            raise Reject("FE form")
        return done("inc" if reg == 0 else "dec", [rm_operand(mod, rm, 8)])
    if op == 0xFF:
        mod, reg, rm = modrm()
        if reg in (0, 1):
            return done("inc" if reg == 0 else "dec", [rm_operand(mod, rm, osize)])
        if reg in (2, 4, 6):
            if opsize16:
                raise Reject("16-bit indirect branch or push")
            e = rm_operand(mod, rm, 64)
            return done({2: "call", 4: "jmp", 6: "push"}[reg], [e])
        raise Reject("far branch")
    raise Reject(f"opcode {op:#x} not allowed")


LOCKABLE = {"add", "or", "adc", "sbb", "and", "sub", "xor", "not", "neg", "inc", "dec",
            "xchg", "xadd", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "bts", "btr", "btc"}


def decode_all(code, address):
    """Decode the whole buffer, or raise Reject naming the first bad offset."""
    out = []
    offset = 0
    while offset < len(code):
        try:
            insn = decode_one(code, offset, address + offset)
        except Reject as error:
            raise Reject(f"{address + offset:#x}: {error}") from None
        out.append(insn)
        offset += insn.length
    return out
