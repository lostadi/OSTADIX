"""Pinned byte inputs and independent result checks for the two-locale fnmatch probe."""

import struct

PATHNAME, NOESCAPE, PERIOD, LEADING_DIR, CASEFOLD = 1, 2, 4, 8, 16
KEEP, EILSEQ = 4711, 84
YES = (0, KEEP)
NO = (1, KEEP)
INVALID = (1, EILSEQ)
# Pattern, candidate, flags, (result, errno) in C and C.UTF-8, respectively.
ANCHORS = (
    (b"", b"", 0, YES, YES),
    (b"", b"a", 0, NO, NO),
    (b"*.c", b"main.c", 0, YES, YES),
    (b"*.c", b"main.cc", 0, NO, NO),
    (b"*", b".config", PERIOD, NO, NO),
    (b"src/*", b"src/.config", PATHNAME | PERIOD, NO, NO),
    (b"src/*", b"src/lib/x", PATHNAME, NO, NO),
    (b"src/*", b"src/lib/x", PATHNAME | LEADING_DIR, YES, YES),
    (b"src", b"src/lib/x", LEADING_DIR, YES, YES),
    (b"src", b"src/lib/x", PATHNAME, NO, NO),
    (b"\\*", b"*", 0, YES, YES),
    (b"\\*", b"*", NOESCAPE, NO, NO),
    (b"a*a*b*c", b"aaaabbc", 0, YES, YES),
    (b"*[a-z][!0-9]", b"0a3", 0, NO, NO),
    (b"[[:digit:]][[:xdigit:]]", b"7F", 0, YES, YES),
    (b"[[:alpha:]]", b"7", 0, NO, NO),
    (b"abc[", b"abc[", 0, YES, YES),
    (b"[]-]", b"]", 0, YES, YES),
    (b"a\0b", b"a\0c", 0, YES, YES),
    (b"readme", b"README", CASEFOLD, YES, YES),
    (b"readme", b"README", 0, NO, NO),
    (b"?", "é".encode(), 0, NO, YES),
    (b"?", "😀".encode(), 0, NO, YES),
    (b"*??", "é".encode(), 0, YES, NO),
    (b"*??", "äé".encode(), 0, YES, YES),
    (b"?", b"\xff", 0, YES, INVALID),
    (b"\xc3", b"\xc3", 0, YES, INVALID),
    (b"?", b"\x80", 0, YES, INVALID),
)


def cases():
    for pattern, text, flags, _, _ in ANCHORS:
        yield pattern, text, flags
    patterns = (
        "",
        "*",
        "?",
        "??",
        "*?",
        "*??",
        "*?x",
        "?*?",
        "**",
        "a*?b",
        "**/*",
        "*/.*",
        "*/?",
        "*/b",
        "src/*.c",
        "a/*/b",
        "\\?",
        "\\*",
        "\\",
        "[",
        "[abc",
        "[]",
        "[!]",
        "[]-]",
        "[!a-z]",
        "[^0-9]",
        "[z-a]",
        "[[.a.]]",
        "[[=a=]]",
        "[[:",
        "[[:bad:]]",
        "x[[:alpha:]",
        "?[é-ö]",
        "*é",
        "*é?",
        "É*",
        "é",
        "Ω",
        "[[:alpha:]]*",
        "*/[.]*",
        "*a*b*c*d*",
        "a\0b",
        *(
            "[[:" + k + ":]]"
            for k in (
                "alpha",
                "digit",
                "xdigit",
                "upper",
                "lower",
                "alnum",
                "graph",
                "blank",
                "print",
                "punct",
                "cntrl",
                "space",
            )
        ),
    )
    texts = (
        "",
        ".",
        ".a",
        "/",
        "//",
        "a",
        "A",
        "0",
        "?",
        "*",
        "\\",
        "[",
        "]",
        "-",
        "\t",
        " ",
        "\n",
        "0a",
        "abcd",
        "a/b",
        "a//b",
        "a/.a/b",
        "a/.b",
        "/b",
        "src/FILE.C",
        "é",
        "É",
        "Ω",
        "ω",
        "éx",
        "äé",
        "e\u0301",
        "😀",
        "é/Ω",
        "a\0b",
    )
    for i, pattern in enumerate(patterns):
        for j, text in enumerate(texts):
            # Every flag value occurs, including combinations that split path components.
            for flags in (0, 1, 2, 4, 8, 16, 3, 5, 9, 13, 17, 31, (i * 7 + j) % 32):
                yield pattern.encode(), text.encode(), flags
    for b in range(256):
        raw = bytes([b])
        for pattern, text in ((b"?", raw), (raw, raw), (b"*??", b"x" + raw), (b"[" + raw + b"]", raw)):
            for flags in (0, CASEFOLD):
                yield pattern, text, flags
    for bad in (b"\xc0\x80", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82", b"\xf0\x9f"):
        for pattern in (b"?", b"*?", b"[" + bad + b"]", bad, b"*a*"):
            yield pattern, bad, 0
    for n in (1, 2, 31, 127, 255):
        yield b"*a" * n + b"?", b"a" * n + b"b", 0
        yield b"*" + b"?" * n, "é".encode() * n, 0
        yield b"*" + b"?" * (n + 1), "é".encode() * n, 0


def encode(row):
    p, s, f = row
    if len(p) > 512 or len(s) > 512 or f not in range(32):
        raise ValueError("input outside probe wire format")
    return struct.pack("<HHI", len(p), len(s), f) + p + s


def payload(rows):
    return struct.pack("<I", len(rows)) + b"".join(map(encode, rows))


def compare(rows, stdout, reference=None):
    if not rows or len(stdout) != 16 * len(rows) or len(rows) < len(ANCHORS):
        raise ValueError("empty, short or surplus fnmatch result")
    if reference is not None and len(reference) != len(stdout):
        raise ValueError("different case counts")
    counts = {
        "cases": len(rows),
        "locale_differences": 0,
        "C_matches": 0,
        "UTF8_matches": 0,
        "UTF8_EILSEQ": 0,
        "UTF8_EILSEQ_well_formed_inputs": 0,
    }
    for i, (c, ec, u, eu) in enumerate(struct.iter_unpack("<4i", stdout)):
        actual = (c, ec, u, eu)
        if c not in (0, 1) or u not in (0, 1) or ec != KEEP or eu not in (KEEP, EILSEQ):
            raise ValueError(f"unexpected result {i} {rows[i]!r} {actual}")
        if i < len(ANCHORS):
            p, s, flags, left, right = ANCHORS[i]
            if rows[i] != (p, s, flags) or actual != left + right:
                raise ValueError(f"anchor {i} {rows[i]!r} {actual} expected {left + right}")
        if reference is not None:
            wanted = struct.unpack_from("<4i", reference, i * 16)
            if actual != wanted:
                raise ValueError(f"mismatch {i} {rows[i]!r} {actual} expected {wanted}")
        counts["locale_differences"] += c != u
        counts["C_matches"] += c == 0
        counts["UTF8_matches"] += u == 0
        if eu == EILSEQ:
            counts["UTF8_EILSEQ"] += 1
            # errno can reflect an internal conversion on a substring.
            # Count valid inputs independently, up to the first C terminator.
            try:
                for value in rows[i][:2]:
                    value.partition(b"\0")[0].decode("utf-8")
            except UnicodeDecodeError:
                continue
            counts["UTF8_EILSEQ_well_formed_inputs"] += 1
    return counts
