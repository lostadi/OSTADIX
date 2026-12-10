"""Random-byte fuzz: whenever x86dec accepts an instruction, objdump must
decode the same bytes to the same length, mnemonic and operands.
Usage: python3 decoder_fuzz.py [COUNT] [SEED]   (exit 1 on any mismatch)"""
import os, random, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x86dec  # noqa: E402
import decoder_diff as dd  # noqa: E402

PREFIXES = [0x66, 0xF2, 0xF3, 0xF0, 0x2E, 0x67, 0x64, 0x65]
BASE = 0x200000010000


def candidate(rng):
    b = []
    for _ in range(rng.choice([0, 0, 0, 1, 1, 2])):
        b.append(rng.choice(PREFIXES))
    if rng.random() < 0.5:
        b.append(rng.randrange(0x40, 0x50))
    r = rng.random()
    if r < 0.3:
        b += [0x0F, rng.randrange(256)]
    elif r < 0.37:
        b += [0x0F, 0x38, rng.randrange(256)]
    elif r < 0.42:
        b += [rng.choice([0xC4, 0xC5])]
    else:
        b.append(rng.randrange(256))
    b += [rng.randrange(256) for _ in range(14)]
    return bytes(b)


def main(count, seed):
    rng = random.Random(seed)
    accepted = []
    for _ in range(count):
        code = candidate(rng)
        try:
            insn = x86dec.decode_one(code, 0, BASE)
        except x86dec.Reject:
            continue
        accepted.append((code[: insn.length], insn))
    # One objdump run over all accepted instructions, each padded to a slot.
    slot = 32
    blob = b"".join(c + b"\xcc" * (slot - len(c)) for c, _ in accepted)
    with tempfile.TemporaryDirectory() as tmp:
        raw = os.path.join(tmp, "f.bin")
        open(raw, "wb").write(blob)
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", "-z",
                              "--insn-width=16", f"--adjust-vma={BASE:#x}", raw],
                             capture_output=True, text=True, check=True).stdout
    theirs = {}
    for line in out.splitlines():
        m = dd.LINE.match(line)
        if m:
            theirs[int(m.group(1), 16)] = (len(m.group(2).split()), m.group(3).split("#")[0].strip())
    bad = 0
    for k, (code, insn) in enumerate(accepted):
        addr = BASE + k * slot
        insn = x86dec.decode_one(code + b"\xcc" * (slot - len(code)), 0, addr)
        got = theirs.get(addr)
        if got is None or got[0] != insn.length or "(bad)" in got[1]:
            bad += 1
            if bad <= 40:
                print(f"LENGTH {code.hex()}: objdump {got} vs {insn!r}")
            continue
        mnem, ops = dd.norm_objdump(got[1])
        if insn.mnemonic != mnem or not dd.same_operands(insn, ops):
            bad += 1
            if bad <= 40:
                print(f"DIFF {code.hex()}: objdump `{got[1]}` vs {insn!r} -> {dd.render(insn)}")
    print(f"decoder_fuzz: {count} candidates, {len(accepted)} accepted, {bad} mismatches")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 200000, int(sys.argv[2]) if len(sys.argv) > 2 else 1))
