"""The 189 shapes a reviewer wrote in the first review of this change, as the
reviewer wrote them: shapes that shapes.py did not try. The reviewer timed
182 of them at 64 KiB, 256 KiB and 1 MiB, and added the other seven (among
the `letnest` shapes) afterwards for a run at 1 and 2 MiB.

usage: reviewer_shapes.py OUTDIR SIZE [NAME...]

Each shape is a function of a target byte size returning bytes. Files are
written as OUTDIR/NAME-SIZE.O. scaling.py measures them with --family reviewer.
"""
import sys
from pathlib import Path

TAGS = ["O", "o", "quote", "nix", "nix_expr", "nix_store", "nixos_test", "html",
        "markdown", "md", "latex", "tex", "text", "plain", "sql", "haskell", "ocaml",
        "webassembly", "python", "py", "ubuntu_vm", "ubuntu", "bash", "shell", "rust",
        "racket", "csharp", "c", "cpp", "lisp", "common_lisp", "ruby", "matlab",
        "mathematica", "java", "javascript", "voice"]


def rep(unit, size):
    if isinstance(unit, str):
        unit = unit.encode()
    return unit * max(1, size // len(unit))


def wrap(before, unit, size, after):
    return before.encode() + rep(unit, size) + after.encode()


def nest(level_open, level_close, depth, inner):
    return level_open.encode() * depth + inner + level_close.encode() * depth


S = {}

# 1. typed expressions as dense as possible, every tag
for t in TAGS:
    S[f"expr-{t}"] = (lambda t: lambda n: rep(f"{t}^()_{t} ", n))(t)
S["expr-c-in-O"] = lambda n: wrap("O^(", "c^()_c ", n, ")_O")
S["expr-c-in-quote"] = lambda n: wrap("quote^(", "c^()_c ", n, ")_quote")
S["expr-c-in-call"] = lambda n: b"f(" + b",".join([b"c^()_c"] * max(1, n // 7)) + b")"
S["expr-py-hole"] = lambda n: rep("py^($a)_py ", n)
S["expr-bash-hole"] = lambda n: rep("bash^($a)_bash ", n)
S["expr-c-attr"] = lambda n: rep("c{a}^()_c{a} ", n)
S["expr-c-env"] = lambda n: rep("c[1]^()_c[1] ", n)
S["let-c"] = lambda n: rep("let a = c^()_c\n", n)
S["let-call"] = lambda n: rep("let a = f()\n", n)
S["call-empty"] = lambda n: rep("f() ", n)
S["call-dollar-args"] = lambda n: b"f(" + rep("$a,", n) + b"$a)"
S["code-splice"] = lambda n: rep("$!a ", n)
S["code-splice-py"] = lambda n: wrap("py^( $a ", "$!a ", n, ")_py")
S["dollar-dense"] = lambda n: rep("$a", n)

# 2. origin inserts multiplied by depth: text then a let at every level
for inner_name, inner in [("dollar", "$a"), ("splice", "$!a "), ("expr", "c^()_c "),
                          ("text", "x "), ("call", "f() ")]:
    for depth in (1, 32, 127):
        S[f"letnest{depth}-{inner_name}"] = (lambda inner, depth: lambda n: nest(
            "x\nlet a = O^(", ")_O", depth, rep(inner, n)))(inner, depth)
    S[f"letnest127-notext-{inner_name}"] = (lambda inner: lambda n: nest(
        "let a = O^(", ")_O", 127, rep(inner, n)))(inner)
    S[f"callnest63-{inner_name}"] = (lambda inner: lambda n: nest(
        "x f(O^(", ")_O)", 63, rep(inner, n)))(inner)

S["letnest127-dollarnl"] = lambda n: nest("x\nlet a = O^(", ")_O", 127, rep("$a\n", n))
S["letnest127-notext-dollarnl"] = lambda n: nest("let a = O^(", ")_O", 127, rep("$a\n", n))
S["letnest1-dollarnl"] = lambda n: nest("x\nlet a = O^(", ")_O", 1, rep("$a\n", n))
S["letnest127-dollar-sep"] = lambda n: nest("x\nlet a = O^(", ")_O", 127, rep("$a ", n))
S["letnest64-dollar"] = lambda n: nest("x\nlet a = O^(", ")_O", 64, rep("$a", n))
S["letnest127-call-dollar"] = lambda n: nest("x\nlet a = O^(", ")_O", 127, b"f(" + rep("$a,", n) + b"$a)")
S["letnest127-escape"] = lambda n: nest("x\nlet a = O^(", ")_O", 127, rep("\\c^(x", n))

# 3. deep nesting with long content / long tags / attribute lists at every level
def deep_content(n, depth=128):
    k = max(1, n // depth)
    return ("O^(" + "a" * k) .encode() * depth + b")_O" * depth
S["deep128-word"] = deep_content
S["deep128-dollar"] = lambda n: ("O^(" + "$a" * max(1, n // 256)).encode() * 128 + b")_O" * 128
def deep_attr(n, depth=128):
    k = max(1, n // (2 * depth))
    raw = "O{" + "a" * k + "}"
    return (raw + "^(").encode() * depth + (")_" + raw).encode() * depth
S["deep128-attr"] = deep_attr
def deep_attr_entries(n, depth=128):
    k = max(1, n // (4 * depth))
    raw = "O{" + ",".join(["a"] * k) + "}"
    return (raw + "^(").encode() * depth + (")_" + raw).encode() * depth
S["deep128-attr-entries"] = deep_attr_entries

# 4. attribute lists
S["attr-many-entries"] = lambda n: (lambda raw: (raw + "^(x)_" + raw).encode())(
    "O{" + ",".join(["a"] * max(1, n // 4)) + "}")
S["attr-long-value"] = lambda n: (lambda raw: (raw + "^(x)_" + raw).encode())(
    "O{a=" + "/" * (n // 2) + "}")
S["attr-spaces"] = lambda n: (lambda raw: (raw + "^(x)_" + raw).encode())(
    "O{a" + " " * (n // 2) + ",b}")
S["attr-noopen-repeat"] = lambda n: rep("O{a,b,c,d}x", n)
S["attr-noopen-long"] = lambda n: b"O{" + rep("a,", n) + b"a}x"
S["attr-malformed-noline"] = lambda n: rep("O{a b}x ", n)
S["attr-invalid-char-line"] = lambda n: b"O{" + rep("a", n) + b"\x01"
S["attr-empty-entry"] = lambda n: rep("O{a,,b} ", n)
S["attr-run-on-line"] = lambda n: rep("O{a=b ", n) + b"\n"
S["attr-tags-inside"] = lambda n: b"O{" + rep("O[1]", n) + b"}x"

# 5. long closers vs near-miss closers in the body
def near_miss(n):
    k = max(4, int((n // 2) ** 0.5))
    raw = "O{" + "a" * k + "}"
    body = (")_O{" + "a" * (k - 1) + "b ").encode() * max(1, (n // 2) // (k + 5))
    return (raw + "^(").encode() + body + (")_" + raw).encode()
S["near-miss-closer"] = near_miss
def near_miss_long(n):
    k = n // 4
    raw = "O{" + "a" * k + "}"
    body = (")_O{" + "a" * (k - 1) + "b ").encode()
    return (raw + "^(").encode() + body + (")_" + raw).encode()
S["near-miss-closer-1"] = near_miss_long
S["near-miss-short"] = lambda n: wrap("python[1]^(", ")_python[1]{", n, ")_python[1]")

# 6. call arguments
S["call-spaces"] = lambda n: b"f(" + rep(" ", n) + b")"
S["call-comments"] = lambda n: b"f(" + rep("#\n", n) + b")"
S["call-comment-lines"] = lambda n: b"f(" + rep("# xxxxxxxx\n", n) + b"$a)"
S["call-digits"] = lambda n: b"f(" + rep("1", n) + b")"
S["call-backslash"] = lambda n: b"f(" + rep("\\", n) + b")"
S["call-dollars"] = lambda n: b"f(" + rep("$", n) + b")"
S["call-parens"] = lambda n: b"f(" + rep("(", n) + b")"
S["call-commas"] = lambda n: b"f(" + rep(",", n) + b")"
S["call-longname"] = lambda n: rep("a", n) + b"()"
S["call-longvar"] = lambda n: b"f($" + rep("a", n) + b")"
S["call-nested-127"] = lambda n: b"f(" * 127 + b"$" + rep("a", n) + b")" * 127
S["call-args-newlines"] = lambda n: b"f(" + rep("$a,\n", n) + b"$a)"
S["call-late-error"] = lambda n: b"f(" + rep("$a, ", n) + b"1)"

# 7. let
S["let-longname"] = lambda n: b"let " + rep("a", n) + b" = c^()_c"
S["let-longws"] = lambda n: b"let" + rep(" ", n) + b"a = c^()_c"
S["let-longws-after-name"] = lambda n: b"let a" + rep(" ", n) + b"= c^()_c"
S["let-longws-after-eq"] = lambda n: b"let a =" + rep(" \n", n) + b"c^()_c"
S["let-let"] = lambda n: rep("let ", n)
S["let-noeq"] = lambda n: rep("let a ", n)
S["let-tabs-noeq"] = lambda n: rep("let\t\t\t\ta\t\t\t\t", n)
S["let-noeq-longname"] = lambda n: rep("let " + "a" * 1000 + " ", n)
S["let-noeq-longws"] = lambda n: rep("let" + " " * 1000 + "a ", n)
S["let-in-O-noeq"] = lambda n: wrap("O^(", "let a ", n, ")_O")
S["let-late-error"] = lambda n: rep("let a = c^()_c\n", n) + b"let a = 1"

# 8. comments
S["comments-hash-nl"] = lambda n: rep("#\n", n)
S["comments-in-O"] = lambda n: wrap("O^(", "# x\n", n, ")_O")
S["comments-in-quote"] = lambda n: wrap("quote^(", "#$a\n", n, ")_quote")
S["comment-one-line"] = lambda n: b"#" + rep("$a", n)

# 9. long lines vs many lines (origins)
S["lines-dollar"] = lambda n: rep("$a\n", n)
S["lines-empty"] = lambda n: rep("\n", n)
S["lines-crlf-dollar"] = lambda n: rep("$a\r\n", n)
S["line-dollar-onelong"] = lambda n: rep("$a ", n)
S["lines-63-dollar"] = lambda n: rep("x" * 61 + "$a\n", n)

# 10. text outside ASCII with origins
S["utf8-4byte-dollar"] = lambda n: rep("\U0001F600" * 15 + "$a", n)
S["utf8-2byte-dollar"] = lambda n: rep("é" * 30 + "$a", n)
S["utf8-dollar-dense"] = lambda n: rep("é$a", n)
S["utf8-only"] = lambda n: rep("\U0001F600", n)
S["utf8-lines"] = lambda n: rep("é" * 31 + "\n$a", n)

# 11. escaper-focused
S["esc-common_lisp-digits"] = lambda n: rep("common_lisp[" + "0" * 200 + "]x ", n)
S["esc-tagwords"] = lambda n: rep("mathematica ", n)
S["esc-tagword-11"] = lambda n: rep("aaaaaaaaaaa ", n)
S["esc-brace-run"] = lambda n: b"O{" + rep("a", n)
S["esc-brace-many"] = lambda n: rep("O{", n // 2) + rep("a", n // 2)
S["esc-O-brace-close"] = lambda n: rep("O{a}", n)
S["esc-O-env-brace"] = lambda n: rep("O[1]{", n)
S["esc-dollars-alpha"] = lambda n: rep("$a", n)

# 12. backslashes and dollars
S["bs-top"] = lambda n: rep("\\", n)
S["bs-in-O"] = lambda n: wrap("O^(", "\\", n, ")_O")
S["bs-dollar-in-O"] = lambda n: wrap("O^(", "\\$", n, ")_O")
S["bs-opener-in-O"] = lambda n: wrap("O^(", "\\c^(", n, ")_O")
S["bs-closer-in-O"] = lambda n: wrap("O^(", "\\)_O", n, ")_O")
S["bs-opener-attr"] = lambda n: wrap("O^(", "\\O{a,b,c,d,e,f}^(", n, ")_O")
S["bs-opener-attr-noopen"] = lambda n: wrap("O^(", "\\O{a,b,c,d,e,f}x", n, ")_O")
S["bs-longattr-noopen"] = lambda n: b"\\O{" + rep("a,", n) + b"a}x"
S["dollars-top"] = lambda n: rep("$", n)
S["dollar-bang-only"] = lambda n: rep("$!", n)

# 13. alternations
for a, b in [("a", "O{"), ("a", "$"), ("O{a}", "a"), ("let", "$a"), ("#", "$a\n"),
             ("py{", "O{"), ("a", "("), ("O", "["), ("c", "^"), ("x", "\\"),
             ("$a", ")_O"), ("O[1]", "{a}"), ("let ", "a "), ("é", "$a"),
             ("f(", "$a)"), ("O^(", ")_O ")]:
    S[f"alt2-{a}|{b}"] = (lambda a, b: lambda n: rep(a + b, n))(a, b)
for a, b, c in [("a", "O{", "$a"), ("let ", "x", "=\n"), ("O[", "1]", "{"),
                ("c", "{a}", "^("), ("\\", "O", "{")]:
    S[f"alt3-{a}|{b}|{c}"] = (lambda a, b, c: lambda n: rep(a + b + c, n))(a, b, c)

# 14. foreign validate_body state machines with holes
S["vb-py-holes"] = lambda n: wrap("python^(", " $a + 1 ", n, ")_python")
S["vb-py-text-hole-end"] = lambda n: wrap("python^(", "x = 1\n", n, " '$a' )_python")
S["vb-bash-comments"] = lambda n: wrap("bash^( $a ", "\\\\ #\n", n, ")_bash")
S["vb-bash-param"] = lambda n: wrap("bash^( $a ", "\"${a}\" ", n, ")_bash")
S["vb-js-holes"] = lambda n: wrap("javascript^(", " $a ", n, ")_javascript")
S["vb-sql-quotes"] = lambda n: wrap("sql^( $a ", "'x''y' ", n, ")_sql")
S["vb-nix"] = lambda n: wrap("nix^( $a ", "/* x */ ", n, ")_nix")

# 15. baselines
S["base-spaces"] = lambda n: rep(" ", n)
S["base-dots"] = lambda n: rep(".", n)
S["base-word"] = lambda n: rep("a", n)
S["base-spaces-py"] = lambda n: wrap("python^(", " ", n, ")_python")
S["base-word-py"] = lambda n: wrap("python^(", "a", n, ")_python")


def main():
    out = Path(sys.argv[1])
    size = int(sys.argv[2])
    names = sys.argv[3:] or list(S)
    out.mkdir(parents=True, exist_ok=True)
    for name in names:
        data = S[name](size)
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "%02x" % ord(ch) for ch in name)
        (out / f"{safe}-{size}.O").write_bytes(data)
        print(f"{safe}\t{name}")


if __name__ == "__main__":
    main()
