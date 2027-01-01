"""Word-aligned cases for musl wmemcpy and wmemmove."""

import struct
from collections import Counter
from hashlib import sha256
from itertools import product

WORDS = 2048
BYTES = WORDS * 4
HEAD = struct.Struct("<6I")
LIMITS = (
    *range(0, 18),
    23,
    24,
    25,
    31,
    32,
    33,
    63,
    64,
    65,
    127,
    128,
    129,
    255,
    256,
    257,
    511,
    512,
    513,
    1023,
    1024,
    1025,
    2047,
    2048,
)
PATTERNS = (
    0x00000000,
    0xFFFFFFFF,
    0x80000000,
    0x7FFFFFFF,
    0x00000001,
    0xFFFFFFFE,
    0x01020304,
    0xFF00FF00,
    0x0000D800,
    0x0010FFFF,
    0x7FC00001,
    0x80000001,
    0x0000FFFF,
    0x00010000,
    0x00000041,
    0x5555AAAA,
)


def validate(mode, dst, src, n):
    if mode not in (0, 1) or any(type(v) is not int for v in (mode, dst, src, n)):
        raise ValueError("invalid operation")
    if n < 0 or min(dst, src) < 0 or max(dst, src) >= WORDS or max(dst, src) + n > WORDS:
        raise ValueError("copy outside the word arena")
    if not mode and abs(dst - src) < n:
        raise ValueError("wmemcpy overlap")


def corpus():
    # Offsets are in wchar_t units. Vary both alignments modulo sixteen bytes.
    seen = set()

    def add(mode, d, s, n):
        validate(mode, d, s, n)
        row = (mode, d, s, n)
        if row not in seen:
            seen.add(row)
            yield row

    for n in LIMITS:
        for mode in (0, 1):
            if n <= 512:
                for src, dst in product(range(4), repeat=2):
                    yield from add(mode, 1024 + dst, src, n)
                    yield from add(mode, dst, 1024 + src, n)
            if n <= WORDS // 2:
                for x, y in (
                    (0, WORDS - max(1, n)),
                    (0, max(1, n)),
                    (WORDS - 2 * max(1, n), WORDS - max(1, n)),
                ):
                    yield from add(mode, x, y, n)
                    yield from add(mode, y, x, n)
        # Equal pointers and forward/backward overlap, including distances
        # bracketing the original Clang loop's 32-byte dependence check.
        for start in (0, 1, 2, 3, WORDS - max(1, n)):
            if start + n <= WORDS:
                yield from add(1, start, start, n)
        for distance in (1, 2, 3, 4, 7, 8, 9, 15, 16, 17, n - 1):
            if 0 < distance < n and n + distance <= WORDS:
                for start in (0, WORDS - n - distance):
                    yield from add(1, start, start + distance, n)
                    yield from add(1, start + distance, start, n)


def initial(seed):
    # Salt each repeat of the first 64 words so even disjoint ranges
    # with equal alignment have distinct contents at every position.
    data = bytearray()
    for j in range(WORDS):
        n = (j + seed) & 63
        bits = (
            PATTERNS[n] ^ ((j // 64) * 0x45D9F3B)
            if n < 16
            else ((j + 1) * 0x9E3779B1 + seed * 0x62D5C935) & 0xFFFFFFFF
        )
        data.extend(struct.pack("<I", bits))
    return bytes(data)


def oracle(row, index, buffer):
    mode, dst, src, n = row
    validate(*row)
    if len(buffer) != BYTES:
        raise ValueError("incomplete arena")
    data = bytearray(buffer)
    data[dst * 4 : (dst + n) * 4] = buffer[src * 4 : (src + n) * 4]
    return HEAD.pack(index, mode, dst, src, n, dst * 4) + data


def inputs(out):
    counts = Counter()
    rows = list(corpus())
    path = out / "expected.bin"
    setup = [initial(i) for i in range(64)]
    h = sha256()
    with path.open("xb") as stream:
        for index, row in enumerate(rows):
            mode, dst, src, n = row
            if mode == 0:
                shape = "copy"
            elif dst == src:
                shape = "equal"
            elif abs(dst - src) >= n:
                shape = "disjoint"
            else:
                shape = "left" if dst < src else "right"
            counts[shape] += 1
            observed = oracle(row, index, setup[index % 64])
            stream.write(observed)
            h.update(observed)
    cases = out / "cases.inc"
    cases.write_text("".join(f"{{{mode},{dst},{src},{n}}},\n" for mode, dst, src, n in rows))
    return dict(
        counts=dict(counts),
        calls=len(rows),
        bytes=path.stat().st_size,
        expected_sha256=h.hexdigest(),
        cases_sha256=sha256(cases.read_bytes()).hexdigest(),
        words=WORDS,
    )
