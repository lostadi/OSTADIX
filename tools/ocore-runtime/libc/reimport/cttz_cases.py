"""Generate a shared LP64 corpus and expected observable bytes without executing native code."""

import hashlib
import random
import struct


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixtures(out):
    """Exercise all low bit positions, dense masks, signed boundaries and random words."""
    rng = random.Random(0x81936)
    words = [0, 0x8000000000000000, (1 << 64) - 1, 0xFFFFFFFF, 0x100000000, 0xFFFFFFFF00000000]
    for j in range(64):
        a = 1 << j
        words += [a, a - 1, a + 1, (1 << 64) - a, (1 << 63) | a]
    words += list(range(65536)) + [rng.getrandbits(64) for _ in range(4096)]
    # Sort boundaries and allocation sequences across small, large and mapped sizes.
    # fmt: off
    lengths = list(range(21)) + [
        24, 25, 26, 31, 32, 33, 40, 41, 42, 63, 64, 65, 66, 67, 68, 100,
        127, 128, 129, 255, 256, 257, 511, 512, 513, 1024, 2048, 2049,
    ]
    sizes = [
        1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 28, 29, 31, 32, 33, 60, 61, 63, 64, 65,
        124, 125, 127, 128, 129, 200, 201, 193, 190, 177, 340, 338, 333, 450,
        511, 512, 513, 769, 1024, 1023, 1098, 2100, 4095, 4096, 3999, 4080, 4470,
        6400, 16384, 16300, 8192, 6754, 256, 4096, 16384, 65536, 131072, 155556,
        187777, 196608, 200000, 196604, 131072, 4096, 8,
    ]
    # fmt: on
    with (out / "inputs.inc").open("x") as f:
        for name, seq in [("words", words), ("lengths", lengths), ("sizes", sizes)]:
            print("static const U " + name + "[]={", file=f)
            for k in range(0, len(seq), 8):
                print("".join(hex(x) + "UL," for x in seq[k : k + 8]), file=f)
            print("};", file=f)

    # Scan from bit zero independently of the mask/popcount lowering.
    def ffs(x):
        for k in range(64):
            if x >> k & 1:
                return k + 1
        return 0

    with (out / "expected.bin").open("xb") as f:
        true_zero = 0
        for x in words:
            a, b = ffs(x & 0xFFFFFFFF), ffs(x)
            z, y = (a or 33) - 1, (b or 65) - 1
            true_zero += int(a == 0) + int(b == 0)
            f.write(
                struct.pack(
                    "<8Q", x, a, b, b, z, y, z if a else (1 << 64) - 1, y if b else (1 << 64) - 1
                )
            )
        for i, n in enumerate(lengths):
            for reverse in (True, False):
                f.write(
                    struct.pack(
                        "<" + str(n) + "Q", *sorted(words[81 * i : 81 * i + n], reverse=reverse)
                    )
                )
        old = b""
        preserved = 0
        for i, n in enumerate(sizes):
            f.write(old[:n])
            preserved += len(old[:n])
            old = bytes((j * 97 + i * 59) & 255 for j in range(n))
    return dict(
        words=len(words),
        true_zero_refinements=true_zero,
        sorts=2 * len(lengths),
        reallocs=len(sizes),
        preserved_bytes=preserved,
        sort_elements=sum(lengths) * 2,
        corpus_sha256=digest(out / "inputs.inc"),
        expected_sha256=digest(out / "expected.bin"),
        expected_bytes=(out / "expected.bin").stat().st_size,
    )


def wrappers(isa, layout, triple):
    """Avoid i32 ABI extension differences by exporting i64(i64) functions."""
    text = f'target datalayout = "{layout}"\ntarget triple = "{triple}"\n'
    for bits in (32, 64):
        text += f"declare i{bits} @llvm.cttz.i{bits}(i{bits}, i1 immarg)\n"
        for flag in ["false", "true"]:
            text += f"define i64 @cttz{bits}{flag}(i64 %x) strictfp {{\n"
            if bits == 32:
                text += "  %word = trunc i64 %x to i32\n"
            arg = "%word" if bits == 32 else "%x"
            text += f"  %r = call i{bits} @llvm.cttz.i{bits}(i{bits} {arg}, i1 {flag})\n"
            text += (
                "  %y = zext i32 %r to i64\n  ret i64 %y" if bits == 32 else "  ret i64 %r"
            ) + "\n}\n"
    if isa == "riscv64":
        text += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"lp64d"}\n'
    return text
