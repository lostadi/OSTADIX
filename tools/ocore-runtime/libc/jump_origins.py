#!/usr/bin/env python3
"""Reconcile Clang CPP locations for the two pinned RV64 musl jump sources.

Only direct, unexpanded tokens under the selected LP64D guard are supported.
This checks a trusted local comparison. It never executes a retained command.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


REVISION = "0784374d561435f7c787a555aeab8ede699ed298"
LANE = "riscv64-lp64d"
PROFILE = {"triple": "riscv64-unknown-linux-musl", "flags": ["-march=rv64gc", "-mabi=lp64d"]}
PINS = {
    "setjmp": ("0d6afb1040742c02e01c5c122f0c20d083faf447ee0c75be939c93e6c96d5a66",
               "3773c9e6bef8f0bd9dd0a67a3bdf16969a5137a301bc1f4c6190e3eb60ab836b"),
    "longjmp": ("6a1caa8ac715acf78677ac7ffcb9869198f2f0ebe8317fc0b9b22b07ff58b195",
                "128ed30eaa85edc81087e7dba2a11f2a1e5d9bc5aa64c38eca693a9630299e53"),
}
# Independent lexer for the selected assembly alphabet. A spelling location,
# include, unknown token kind or extra annotation must not pass as direct text.
TOKEN = re.compile(rb"(?P<identifier>[A-Za-z_][A-Za-z_0-9]*)|(?P<numeric_constant>[0-9]+)|"
                   rb"(?P<period>\.)|(?P<comma>,)|(?P<colon>:)|(?P<percent>%)|(?P<l_paren>\()|(?P<r_paren>\))")
DUMP = re.compile(rb"([a-z_]+) '([^']+)'\t( \[StartOfLine\])?( \[LeadingSpace\])?\t"
                  rb"Loc=<([a-z]+\.S):([1-9][0-9]*):([1-9][0-9]*)>")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def identity(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def span(start, end):
    return dict(start=start, end=end)


def check_macros(raw):
    facts = {}
    for line in raw.splitlines():
        prefix, name, *tail = line.split()
        key = re.fullmatch(rb"([A-Za-z_][A-Za-z_0-9]*)(\([^()]*\))?", name)
        require(prefix == b"#define" and key and key[1] not in facts, "wrong or repeated CPP macro")
        # A function-like definition cannot establish an object-like ABI fact.
        facts[key[1]] = tail if key[2] is None else None
    require(facts.get(b"__ASSEMBLER__") == [b"1"] and facts.get(b"__riscv_xlen") == [b"64"]
            and facts.get(b"__riscv_flen") == [b"64"] and facts.get(b"__riscv_float_abi_double") == [b"1"]
            and {k for k in facts if k.startswith(b"__riscv_float_abi_")} == {b"__riscv_float_abi_double"},
            "expected RV64 double-float CPP configuration")
    return facts


def origin_map(stem, original, configured, dump, macros, compiler, events):
    """Replay the selected physical lines against every Clang token and byte."""
    filename = stem + ".S"
    definitions = check_macros(macros)
    require(identity(original)["sha256"] == PINS[stem][0], "different original RV64 assembly")
    require(dump.endswith(b"\n") and b"\r" not in dump, "malformed token dump")
    rows = iter(dump[:-1].split(b"\n"))
    records, tokens, directives = [], [], []
    rendered = bytearray()
    offset = 0
    for number, raw in enumerate(original.splitlines(keepends=True), 1):
        start = offset
        offset += len(raw)
        line = raw.removesuffix(b"\n")
        if line.startswith(b"#"):
            directives.append((line, span(start, start + len(line))))
            continue
        if not line.strip():
            continue
        ordinal = len(records)
        prev = 0
        record_start = len(tokens)
        for match in TOKEN.finditer(line):
            column = match.start()
            gap = line[prev:column]
            first = len(tokens) == record_start
            require(not gap.strip(b" \t"), "unknown source spelling")
            entry = DUMP.fullmatch(next(rows, b""))
            require(entry is not None, f"missing or malformed Clang token {len(tokens)}")
            kind, text, sol, space, file, lineno, col = entry.groups()
            require(file == filename.encode() and int(lineno) == number and int(col) == column + 1
                    and kind.decode() == match.lastgroup and text == match[0]
                    and bool(sol) == first and bool(space) == bool(gap),
                    f"wrong Clang token or location at {filename}:{number}:{column + 1}")
            require(kind != b"identifier" or text not in definitions, "macro could replace a source identifier")
            if space:
                rendered.extend(b" ")
            pos = len(rendered)
            rendered.extend(text)
            origin = span(start + column, start + match.end())
            tokens.append(dict(id=len(tokens), record=ordinal, kind=kind.decode(),
                               span=span(pos, len(rendered)), origin=dict(file=1, span=origin)))
            prev = match.end()
        require(len(tokens) > record_start and prev == len(line), "incomplete source record")
        kind = "symbol" if line.startswith(b".") else "label" if line.endswith(b":") else "instruction"
        first = tokens[record_start]
        origin = span(first["origin"]["span"]["start"], start + prev)
        records.append(dict(id=ordinal, kind=kind, span=span(first["span"]["start"], len(rendered)),
                            origins=[dict(file=1, span=origin)]))
        rendered.extend(b"\n")
    eof = f"eof ''\t\tLoc=<{filename}:{number}:{len(line)+1}>".encode()
    require(list(rows) == [eof], "missing or unexpected token before Clang EOF")
    require([d[0] for d in directives] == [b"#ifndef __riscv_float_abi_soft", b"#endif"],
            "unsupported CPP directives")
    require(rendered == configured and identity(configured)["sha256"] == PINS[stem][1],
            "configured assembly differs from Clang token sequence")
    return dict(schema="ostadix.musl-rv64-cpp-origins/v1", unit=f"src/setjmp/riscv64/{filename}",
                original=identity(original), configured=identity(configured),
                compiler=dict(bytes=compiler["bytes"], sha256=compiler["sha256"]),
                events={k: identity(encode(events[k])) for k in ("preprocess", "macros", "tokens")},
                conditional=dict(name="__riscv_float_abi_soft", defined=False, taken=True,
                                 opening=directives[0][1], closing=directives[1][1]),
                records=records, tokens=tokens)


def unique(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), "duplicate JSON key")
    return value


def pinned(item, expected=None, *, consume=True):
    path = expected or Path(item["path"])
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
            and item["path"] == str(path), f"unexpected file for {path}")
    block = bytearray()
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
            if consume:
                block.extend(chunk)
    require(type(item["bytes"]) is int and item == dict(path=str(path), bytes=size, sha256=digest.hexdigest()),
            f"changed input {path}")
    return bytes(block)


class MappingErrors(ValueError):
    def __init__(self, errors):
        self.errors = errors
        super().__init__(" | ".join(errors))


def reconcile(report, root):
    """Recompute both maps from retained Git, CPP and assembly actions."""
    lane = report["lanes"][LANE]
    base = root / LANE
    source = Path(report["source"]["path"])
    require(report["source"]["revision"] == REVISION and lane["profile"] == PROFILE, "wrong source or RV64 profile")
    tools = json.loads(pinned(report["toolchain"]), object_pairs_hook=unique)
    require(tools["schema"] == "ocore-original-runtime-toolchain-v1"
            and set(tools["environment"]) <= {"PATH", "LD_LIBRARY_PATH"}
            and all(type(v) is str for v in tools["environment"].values()), "wrong toolchain or environment")
    compiler = tools["tools"]["cc"]
    pinned(compiler, consume=False)
    pinned(report["git"], consume=False)
    env = dict(PATH="/usr/bin:/bin", TZ="UTC", LC_ALL="C", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    cc = [compiler["path"], "--target=" + PROFILE["triple"], *PROFILE["flags"]]

    def load(stem):
        events = {}

        def command(phase, argv, stream=None):
            tag = phase + "-" + stem
            stdout, stderr = (base / (tag + suffix) for suffix in (".stdout", ".stderr"))
            rows = [r for r in report["commands"] if r["stdout"]["path"] == str(stdout)]
            require(len(rows) == 1, "missing or duplicate " + tag)
            row = events[phase] = rows[0]
            expected = env if phase == "source" else dict(env, **tools["environment"])
            require(row["argv"] == argv and row["cwd"] == str(base) and row["environment"] == expected
                    and encode([row["status"], row["expected"]]) == b"[0,0]", "wrong " + tag + " command")
            out = pinned(row["stdout"], stdout)
            err = pinned(row["stderr"], stderr)
            require((stream == "stdout" or not out) and (stream == "stderr" or not err),
                    "unexpected " + tag + " output")
            return out if stream == "stdout" else err

        def file(suffix):
            name = stem + suffix
            return pinned(lane["files"][name], base / name)

        src, asm, obj = stem + ".S", stem + ".s", stem + ".o"
        rel = "src/setjmp/riscv64/" + src
        git = command("source", [report["git"]["path"], "-C", str(source),
                                 "cat-file", "blob", REVISION + ":" + rel], "stdout")
        require(git == pinned(lane["original_sources"][stem], source / rel) == file(".S"),
                "different source checkout, Git blob or retained copy")
        command("preprocess", [*cc, "-E", "-P", src, "-o", asm])
        macros = command("macros", [*cc, "-E", "-dM", src], "stdout")
        dump = command("tokens", [*cc, "-E", "-P", "-Xclang", "-dump-tokens", src], "stderr")
        command("assemble", [*cc, "-c", asm, "-o", obj])
        file(".o")
        expected = origin_map(stem, git, file(".s"), dump, macros, compiler, events)
        require(file(".origins.json") == encode(expected) + b"\n", "different CPP origin map")
        return expected

    maps, errors = {}, []
    for stem in PINS:
        try:
            maps[stem] = load(stem)
        except Exception as error:
            errors.append(f"{stem}: {type(error).__name__}: {error}")
    if errors:
        raise MappingErrors(errors)
    return maps


def verify_comparison(path):
    path = Path(path).resolve(strict=True)
    raw = path.read_bytes()
    report = json.loads(raw, object_pairs_hook=unique)
    require(report["schema"] == "ostadix.musl-jump-callers/v1" and report["status"] == "CALLER_MATCH"
            and report["failures"] == [] and all(report[k] is False for k in (
                "provider_qualified", "provider_assembly_lowered", "runtime_accepted", "unwind_qualified",
                "native_execution_qualified", "all_isa_identity_qualified")), "unexpected comparison status")
    for name in ("compare_jumps.py", "jump_origins.py"):
        helper, = (entry for entry in report["helpers"] if Path(entry["path"]).name == name)
        pinned(helper, consume=False)
    maps = reconcile(report, path.parent)
    require(path.read_bytes() == raw, "changed comparison")
    return maps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, required=True)
    args = parser.parse_args()
    result = dict(status="FAILED", failures=[], records=0, tokens=0)
    try:
        maps = verify_comparison(args.comparison)
        result.update(status="ORIGINS_MATCH", records=sum(len(m["records"]) for m in maps.values()),
                      tokens=sum(len(m["tokens"]) for m in maps.values()))
    except MappingErrors as error:
        result["failures"].extend(error.errors)
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    print(json.dumps(result))
    return int(result["status"] != "ORIGINS_MATCH")


if __name__ == "__main__":
    sys.exit(main())
