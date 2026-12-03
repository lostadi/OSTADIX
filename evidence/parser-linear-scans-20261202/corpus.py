"""Build the bundles of sources on which two builds of the parser are compared.

usage: corpus.py REPOSITORY OUTDIR [--soup 300000] [--programs 120000]
                 [--balanced 150000] [--seed 20261202]

Writes OUTDIR/tracked.bundle (every tracked .O file and fuzz corpus entry),
shapes.bundle (every scaling shape at three small sizes), soup.bundle (random
sequences of the parser's tokens), programs.bundle (generated programs and
single-edit mutations of them) and balanced.bundle (random tokens inside
typed expressions that are always closed, so that most of them parse). A
bundle is a sequence of little-endian u32 byte lengths, each followed by that
many bytes. It also writes long-N.bundle: every scaling shape at one long
size, split into parts.
"""

import argparse
import random
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shapes  # noqa: E402

ATOMS = sorted(set(shapes.UNITS) | {
    "O^(", ")_O", "python^(", ")_python", "py^(", ")_py", "quote^(", ")_quote",
    "text^(", ")_text", "bash^(", ")_bash", "javascript^(", ")_javascript",
    "nope^(", ")_nope", "O[1]^(", ")_O[1]", "O[*]^(", ")_O[*]", "python[07]^(",
    ")_python[07]", "O{lazy}^(", ")_O{lazy}", "O[2]{a=b,c}^(", ")_O[2]{a=b,c}",
    "python{ a , b=c/d+e }^(", ")_python{ a , b=c/d+e }", "O{a b}^(", "O{a=}^(",
    "O{=b}^(", "O{a=b=c}^(", "O{a,,b}^(", "O{1a}^(", "O{a\n}^(", "O[99999999999]^(",
    "O[4294967295]^(", "O[4294967294]^(", "O[0]^(", "O[-1]^(", "O[]^(", "O[1^(",
    "x", "foo", "let x = ", "let y=", "let  z\t= ", "$x", "$y", "$!x", "$z1", ", ",
    "\n", "\n\n", "  ", "# c\n", "f(", "g(", "batch(", "ocore_i64(", ")", "1", "42",
    "\\", "\\\n", "éè", "中", "\U0001F600", "﻿", "́", "\x00",
    "\r", "\x7f", "{", "}", "[", "]", "^(", ")_", "=", "letx", "xlet", "let",
})

TAGS = ["O", "python", "py", "quote", "text", "bash", "javascript", "html", "nope", "md"]
ENVS = ["", "", "", "[1]", "[*]", "[12]"]
ATTRS = ["", "", "", "{lazy}", "{a=b}", "{a,b=c}", "{ a , b }"]
NAMES = ["x", "y", "value", "a1", "_t"]
CALLS = ["f", "batch", "realise", "instantiate", "g2"]


def program(rng, depth):
    """A source that mostly parses: statements at the top level."""
    return "".join(statement(rng, depth) for _ in range(rng.randint(1, 4)))


def statement(rng, depth):
    kind = rng.random()
    if kind < 0.3:
        return f"let {rng.choice(NAMES)} = {expression(rng, depth)}\n"
    if kind < 0.5:
        return expression(rng, depth) + rng.choice(["\n", " ", ""])
    if kind < 0.6:
        return "# " + text(rng) + "\n"
    if kind < 0.7:
        return "$" + rng.choice(NAMES) + rng.choice(["\n", " "])
    return text(rng) + rng.choice(["\n", " ", ""])


def expression(rng, depth):
    if depth <= 0 or rng.random() < 0.25:
        return call(rng, depth) if rng.random() < 0.3 else typed(rng, 0)
    return call(rng, depth) if rng.random() < 0.3 else typed(rng, depth)


def call(rng, depth):
    arguments = []
    for _ in range(rng.randint(0, 3)):
        pick = rng.random()
        if pick < 0.5 or depth <= 0:
            arguments.append("$" + rng.choice(NAMES))
        elif pick < 0.75:
            arguments.append(call(rng, depth - 1))
        else:
            arguments.append(typed(rng, depth - 1))
    return rng.choice(CALLS) + "(" + rng.choice([", ", ",", " ,\n# c\n "]).join(arguments) + ")"


def typed(rng, depth):
    tag = rng.choice(TAGS) + rng.choice(ENVS) + rng.choice(ATTRS)
    parts = []
    for _ in range(rng.randint(0, 4)):
        pick = rng.random()
        if pick < 0.45 or depth <= 0:
            parts.append(text(rng))
        elif pick < 0.6:
            parts.append("$" + rng.choice(NAMES))
        elif pick < 0.7:
            parts.append("$!" + rng.choice(NAMES))
        elif pick < 0.8:
            parts.append(statement(rng, depth - 1))
        elif pick < 0.87:
            parts.append("\\" + rng.choice(["O^(", ")_" + tag, "$", "$x", "python^("]))
        else:
            parts.append(expression(rng, depth - 1))
    return f"{tag}^(" + rng.choice(["", " ", "\n"]).join(parts) + f")_{tag}"


def text(rng):
    words = ["1", "a + b", "print('hi')", "x = {1: 2}", "café", "\U0001F600", "f(x)",
             "a[0]", "# note", "SELECT 1;", "<b>t</b>", "let q = 3", "100%", "it's", "{}",
             "O", "python", "pythonic", "x_O", "end)", "(start", "a^b", "p^(q", "r)_s"]
    return " ".join(rng.choice(words) for _ in range(rng.randint(0, 3)))


def mutate(rng, source):
    if not source:
        return rng.choice(ATOMS)
    position = rng.randrange(len(source) + 1)
    kind = rng.random()
    if kind < 0.35:
        return source[:position] + rng.choice(ATOMS) + source[position:]
    if kind < 0.6:
        end = min(len(source), position + rng.randint(1, 6))
        return source[:position] + source[end:]
    if kind < 0.8:
        end = min(len(source), position + rng.randint(1, 12))
        return source[:end] + source[position:end] + source[end:]
    return source[:position] + rng.choice(ATOMS) + source[min(len(source), position + 1):]


# Tokens that neither open nor close a typed expression, for bodies that are
# only spliced; and the ones among them that do not start a statement, for
# bodies whose statements the parser reads.
RAW_ATOMS = [atom for atom in ATOMS if "^(" not in atom and ")_" not in atom]
SEQUENCED_ATOMS = [atom for atom in RAW_ATOMS
                   if "(" not in atom and "#" not in atom and "let" not in atom]
BALANCED_TAGS = ["O", "python", "py", "quote", "text", "bash", "javascript", "html", "md"]


def balanced(rng, depth, sequenced):
    parts = []
    for _ in range(rng.randint(0, 6)):
        if depth > 0 and rng.random() < 0.3:
            name = rng.choice(BALANCED_TAGS)
            tag = name + rng.choice(ENVS) + rng.choice(ATTRS)
            body = balanced(rng, depth - 1, name in ("O", "quote"))
            parts.append(f"{tag}^({body})_{tag}")
        else:
            parts.append(rng.choice(SEQUENCED_ATOMS if sequenced else RAW_ATOMS))
    return rng.choice(["", " ", "\n"]).join(parts)


def write_bundle(path, sources):
    count = 0
    with open(path, "wb") as bundle:
        for source in sources:
            data = source if isinstance(source, bytes) else source.encode("utf-8", "surrogatepass")
            bundle.write(struct.pack("<I", len(data)))
            bundle.write(data)
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("repository")
    parser.add_argument("outdir")
    parser.add_argument("--soup", type=int, default=300000)
    parser.add_argument("--programs", type=int, default=120000)
    parser.add_argument("--balanced", type=int, default=150000)
    parser.add_argument("--long-bytes", type=int, default=32768)
    parser.add_argument("--long-parts", type=int, default=4)
    parser.add_argument("--seed", type=int, default=20261202)
    arguments = parser.parse_args()
    out = Path(arguments.outdir)
    out.mkdir(parents=True, exist_ok=True)
    repository = Path(arguments.repository)

    listed = subprocess.run(
        ["git", "-C", str(repository), "ls-files", "-z", "--", "*.O", "fuzz/corpus"],
        capture_output=True, check=True).stdout.split(b"\0")
    tracked = [repository / name.decode() for name in listed if name]
    tracked = [path for path in tracked if path.is_file()]
    print("tracked", write_bundle(out / "tracked.bundle", (p.read_bytes() for p in tracked)))

    def shape_sources():
        for _, context, unit in shapes.all_shapes():
            for size in (48, 600, 2500):
                yield shapes.build(context, unit, size)
    print("shapes", write_bundle(out / "shapes.bundle", shape_sources()))

    # Every scaling shape again at one long size, in several bundles so that
    # they can be read side by side: the remembered scans are consulted most
    # on long sources.
    long_shapes = [shapes.build(context, unit, arguments.long_bytes)
                   for _, context, unit in shapes.all_shapes()]
    for part in range(arguments.long_parts):
        print(f"long-{part}", write_bundle(
            out / f"long-{part}.bundle", long_shapes[part::arguments.long_parts]))

    rng = random.Random(arguments.seed)

    def soup_sources():
        for _ in range(arguments.soup):
            yield "".join(rng.choice(ATOMS) for _ in range(rng.randint(1, 40)))
    print("soup", write_bundle(out / "soup.bundle", soup_sources()))

    def program_sources():
        produced = 0
        while produced < arguments.programs:
            source = program(rng, rng.randint(0, 4))
            yield source
            produced += 1
            for _ in range(3):
                source = mutate(rng, source)
                yield source
                produced += 1
    print("programs", write_bundle(out / "programs.bundle", program_sources()))

    # A generator of its own, so the bundles above do not depend on this one.
    balanced_rng = random.Random(arguments.seed + 1)
    print("balanced", write_bundle(out / "balanced.bundle", (
        balanced(balanced_rng, balanced_rng.randint(0, 4), True)
        for _ in range(arguments.balanced))))


if __name__ == "__main__":
    main()
