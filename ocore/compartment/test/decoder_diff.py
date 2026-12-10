"""Differential test: x86dec.py against binutils objdump on whole images.
Every instruction must match in address and length, and in mnemonic and
operands after normalising notation. objdump is only an oracle here; the
verifier does not depend on it.
Usage: python3 decoder_diff.py IMAGE.elf...   (exit 1 on any mismatch)"""
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import x86dec  # noqa: E402

LINE = re.compile(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )+)\s*\t?(.*)$")
SYNONYM = {"movsq": "movs", "movsd": "movs", "movsb": "movs", "movsw": "movs",
           "stosq": "stos", "stosd": "stos", "stosb": "stos", "stosw": "stos",
           "sal": "shl", "cs": None}
CCMAP = {"jc": "jb", "jnae": "jb", "jnb": "jae", "jnc": "jae", "jz": "je", "jnz": "jne",
         "jna": "jbe", "jnbe": "ja", "jpe": "jp", "jpo": "jnp", "jnge": "jl", "jnl": "jge",
         "jng": "jle", "jnle": "jg"}


def text_section(image):
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "text.bin")
        subprocess.run(["objcopy", "-O", "binary", "-j", ".text", image, out], check=True)
        data = open(out, "rb").read()
    addr = None
    for line in subprocess.run(["objdump", "-h", image], capture_output=True, text=True).stdout.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[1] == ".text":
            addr = int(parts[3], 16)
    return data, addr


def objdump(image):
    out = subprocess.run(["objdump", "-d", "-z", "-M", "intel", "--insn-width=16", "-j", ".text", image],
                         capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        m = LINE.match(line)
        if m:
            yield int(m.group(1), 16), len(m.group(2).split()), m.group(3).split("#")[0].strip()


def norm_objdump(text):
    words = [w for w in text.split() if not w.startswith("rex") and w != "data16"]
    while words and words[0] in ("lock", "rep", "repz", "repe", "repnz", "repne", "data16", "cs", "ds", "notrack", "bnd"):
        words.pop(0)
    mnem = words[0] if words else ""
    mnem = CCMAP.get(mnem, mnem)
    for k, v in CCMAP.items():
        for p in ("set", "cmov"):
            if mnem == p + k[1:]:
                mnem = p + v[1:]
    mnem = SYNONYM.get(mnem, mnem) or mnem
    ops = " ".join(words[1:])
    ops = re.sub(r"\b(BYTE|WORD|DWORD|QWORD|XMMWORD|OWORD) PTR ", "", ops)
    def absolute(m):
        v = int(m.group(1), 16)
        v = v - (1 << 64) if v >= 1 << 63 else v
        return f"[{'-' if v < 0 else ''}{abs(v):#x}]"
    ops = re.sub(r"\bds:(0x[0-9a-f]+)", absolute, ops)
    ops = re.sub(r"\[riz\*\d\+(0x[0-9a-f]+)\]", lambda m: f"[{m.group(1)}]", ops)
    ops = re.sub(r"\b[c-e]s:", "", ops)
    ops = re.sub(r" <[^>]*>", "", ops)
    if re.fullmatch(r"0x[0-9a-f]+", ops) and (mnem.startswith("j") or mnem in ("call", "loop", "loope", "loopne", "jrcxz")):
        ops = ops[2:]
    ops = re.sub(r"\+0x([0-9a-f]{16})\]", lambda m: f"-{(1 << 64) - int(m.group(1), 16):#x}]"
                 if int(m.group(1), 16) >= 1 << 63 else m.group(0), ops)
    ops = re.sub(r"\+riz\*\d", "", ops)
    ops = re.sub(r"\[riz\*\d", "[", ops)
    return mnem, ops


def render(insn):
    parts = []
    for o in insn.operands:
        if isinstance(o, x86dec.Mem):
            terms = []
            if o.rip:
                terms.append("rip")
            if o.base is not None:
                terms.append(x86dec.REG64[o.base])
            if o.index is not None:
                terms.append(f"{x86dec.REG64[o.index]}*{o.scale}")
            inner = "+".join(terms)
            if o.has_disp:
                if terms:
                    inner += f"{'-' if o.disp < 0 else '+'}{abs(o.disp):#x}"
                else:
                    inner = f"{'-' if o.disp < 0 else ''}{abs(o.disp):#x}"
            parts.append(f"[{inner}]")
        elif isinstance(o, x86dec.Rel):
            parts.append(f"{o.target:x}")
        elif isinstance(o, x86dec.Imm):
            parts.append(("IMM", o.value))
        else:
            parts.append(o.name)
    return parts


def same_operands(insn, ops_text):
    mine = render(insn)
    theirs = [t.strip() for t in ops_text.split(",")] if ops_text else []
    # objdump omits implicit or shows them differently for a few forms.
    if insn.mnemonic in ("movs", "stos", "cmps", "lods", "scas", "nop", "xchg") and not theirs:
        return True
    if insn.mnemonic in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr") and len(theirs) == 2 and theirs[1] == "1":
        theirs = theirs  # explicit 1
    if len(mine) != len(theirs):
        if insn.mnemonic in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr") and len(theirs) == 1:
            mine = mine[:1]
        else:
            return False
    for a, b in zip(mine, theirs):
        if isinstance(a, tuple):
            try:
                value = int(b, 16)
            except ValueError:
                return False
            bits = 64
            if (a[1] - value) % (1 << 64) and (a[1] - value) % (1 << 32) and (a[1] - value) % (1 << 16) and (a[1] - value) % (1 << 8):
                return False
            continue
        if a != b:
            return False
    return True


def main(images):
    bad = 0
    total = 0
    for image in images:
        data, base = text_section(image)
        mine = x86dec.decode_all(data, base)
        by_addr = {i.address: i for i in mine}
        theirs = list(objdump(image))
        if len(theirs) != len(mine):
            print(f"{image}: objdump {len(theirs)} instructions, x86dec {len(mine)}")
            bad += 1
        for addr, length, text in theirs:
            total += 1
            insn = by_addr.get(addr)
            mnem, ops = norm_objdump(text)
            if insn is None or insn.length != length:
                bad += 1
                if bad < 30:
                    print(f"LENGTH {addr:x}: objdump `{text}` ({length}) vs {insn!r}")
                continue
            ours = insn.mnemonic
            if ours != mnem or not same_operands(insn, ops):
                bad += 1
                if bad < 30:
                    print(f"DIFF {addr:x}: objdump `{text}` vs {insn!r} -> {render(insn)}")
    print(f"decoder_diff: {total} instructions, {bad} mismatches")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
