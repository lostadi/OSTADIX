#!/usr/bin/env python3
"""Check real musl RV64 jump origins and challenge the retained-report validator.

Use a trusted validator and compare_jumps.py report. Each case rebases only
the selected input files and logs into a fresh directory. Never execute any
command from the report. This tests source attribution only.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


RV = "riscv64-lp64d"
STEMS = ("setjmp", "longjmp")
PHASES = ("source", "preprocess", "tokens", "macros", "assemble")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
SELECTED = {
    "setjmp": ("0d6afb1040742c02e01c5c122f0c20d083faf447ee0c75be939c93e6c96d5a66",
               "3773c9e6bef8f0bd9dd0a67a3bdf16969a5137a301bc1f4c6190e3eb60ab836b", 37, 220),
    "longjmp": ("6a1caa8ac715acf78677ac7ffcb9869198f2f0ebe8317fc0b9b22b07ff58b195",
                "128ed30eaa85edc81087e7dba2a11f2a1e5d9bc5aa64c38eca693a9630299e53", 38, 226),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def encode(obj, sort=False):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=sort, allow_nan=False).encode()


def digest(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def read(path):
    require(path.resolve(strict=True) == path and path.is_file(), f"expected canonical regular file {path}")
    return path.read_bytes()


def pin(path):
    return dict(path=str(path), **digest(read(path)))


def held(path, record):
    raw = read(path)
    require(encode(record, True) == encode(dict(path=str(path), **digest(raw)), True), f"wrong input pin {path}")
    return raw


def statement_tokens(raw):
    """Tokenize the two pinned ASCII inputs directly, independently of Clang locations."""
    symbols = {b".": "period", b":": "colon", b",": "comma", b"%": "percent",
               b"(": "l_paren", b")": "r_paren"}
    for line in re.finditer(rb"[^\n]+", raw):
        if line[0] in (b"#ifndef __riscv_float_abi_soft", b"#endif"):
            continue
        words = []
        for word in re.finditer(rb"[a-zA-Z_][a-zA-Z_0-9]*|[0-9]+|\S", line[0]):
            start = line.start() + word.start()
            kind = symbols.get(word[0], "numeric_constant" if word[0].isdigit() else "identifier")
            words.append((word[0], kind, dict(start=start, end=start + len(word[0]))))
        require(words, "empty statement")
        yield words


def oracle(stem, original, configured, mapping):
    source_sha, configured_sha, count, total = SELECTED[stem]
    require(digest(original)["sha256"] == source_sha and digest(configured)["sha256"] == configured_sha,
            "expected the pinned musl original and configured LP64D streams")
    def location(directive):
        start = original.index(directive)
        return dict(start=start, end=start + len(directive))

    guard = dict(name="__riscv_float_abi_soft", defined=False, taken=True,
                 opening=location(b"#ifndef __riscv_float_abi_soft"), closing=location(b"#endif"))
    require(encode(mapping["conditional"], True) == encode(guard, True), "wrong physical guard")
    records, tokens = [], []
    for index, (src, dst) in enumerate(zip(statement_tokens(original), statement_tokens(configured), strict=True)):
        kind = "symbol" if src[0][0] == b"." else "label" if src[-1][0] == b":" else "instruction"
        origin = dict(file=1, span=dict(start=src[0][2]["start"], end=src[-1][2]["end"]))
        span = dict(start=dst[0][2]["start"], end=dst[-1][2]["end"])
        records.append(dict(id=index, kind=kind, span=span, origins=[origin]))
        for before, after in zip(src, dst, strict=True):
            require(before[:2] == after[:2], "source tokens differ")
            tokens.append(dict(id=len(tokens), record=index, kind=before[1], span=after[2],
                               origin=dict(file=1, span=before[2])))
    require((len(records), len(tokens)) == (count, total), "wrong source membership")
    require(encode(mapping["records"], True) == encode(records, True), "incorrect statement attribution")
    require(encode(mapping["tokens"], True) == encode(tokens, True), "incorrect token attribution")
    return dict(records=count, tokens=total, original=digest(original), configured=digest(configured))


def inputs(report, source):
    """Load only known fixed paths. Reuse a private copy for each mutation."""
    files = report["lanes"][RV]["files"]
    units = {}
    for stem in STEMS:
        data, commands, outputs = {}, {}, {}
        for suffix in ("S", "s", "o", "origins.json"):
            name = stem + "." + suffix
            data[suffix] = held(source / name, files[name])
        for phase in PHASES:
            tag = phase + "-" + stem
            stdout = str(source / (tag + ".stdout"))
            row, = (r for r in report["commands"] if r["stdout"]["path"] == stdout)
            require(row["cwd"] == str(source), f"wrong command directory for {tag}")
            commands[phase] = row
            for stream in ("stdout", "stderr"):
                outputs[phase, stream] = held(source / (tag + "." + stream), row[stream])
        mapping = json.loads(data["origins.json"], object_pairs_hook=unique)
        require(encode(mapping) + b"\n" == data["origins.json"], "unexpected origin encoding")
        for phase in ("preprocess", "macros", "tokens"):
            require(mapping["events"][phase] == digest(encode(commands[phase])), f"wrong {phase} event")
        units[stem] = dict(data=data, commands=commands, outputs=outputs, mapping=mapping)
    return units


def write_fixture(report, units, dest):
    directory = dest / RV
    directory.mkdir()
    files = report["lanes"][RV]["files"]
    for stem, unit in units.items():
        for phase, row in unit["commands"].items():
            row["cwd"] = str(directory)
            for stream in ("stdout", "stderr"):
                path = directory / f"{phase}-{stem}.{stream}"
                path.write_bytes(unit["outputs"][phase, stream])
                row[stream] = pin(path)
            if phase in ("preprocess", "macros", "tokens"):
                unit["mapping"]["events"][phase] = digest(encode(row))
        unit["data"]["origins.json"] = encode(unit["mapping"]) + b"\n"
        for suffix, raw in unit["data"].items():
            path = directory / (stem + "." + suffix)
            path.write_bytes(raw)
            files[path.name] = pin(path)
    (dest / "comparison.json").write_bytes(encode(report) + b"\n")


def replace(raw, old, new):
    require(old in raw and old != new, "ineffective mutation")
    return raw.replace(old, new, 1)


def cases():
    # Each unit is challenged independently. Use real in-range locations, and
    # repeat the correct spelling at a different physical source occurrence.
    yield "baseline", (), None

    def mutations(stem):
        def patch(phase, stream, old, new):
            def apply(unit):
                key = phase, stream
                unit["outputs"][key] = replace(unit["outputs"][key], old, new)
            return apply

        def edit_tokens(old, new):
            return patch("tokens", "stderr", old, new)

        def edit_macros(old, new):
            return patch("macros", "stdout", old, new)

        def map_edit(fn):
            return lambda unit: fn(unit["mapping"])

        def as_identity(mapping):
            for item in mapping["records"]:
                item["origins"][0]["span"] = item["span"]
            for token in mapping["tokens"]:
                token["origin"]["span"] = token["span"]

        def repeated(unit):
            # Consecutive saved FP slots use the same opcode. A spelling-only
            # checker would accept the second source location for the first.
            mapping = unit["mapping"]
            first, second = [next(t for t in mapping["tokens"] if t["record"] == n) for n in (23, 24)]
            first["origin"] = second["origin"]
            mapping["records"][23]["origins"] = mapping["records"][24]["origins"]
            edit_tokens(b".S:26:2>", b".S:27:2>")(unit)

        def missing_fp(unit):
            lines = unit["data"]["s"].splitlines(keepends=True)
            require(len(lines[23:35]) == 12, "missing LP64D statements")
            revised = b"".join(lines[:23] + lines[35:])
            unit["data"]["s"] = revised
            unit["mapping"]["configured"] = digest(revised)

        def remove_eof(unit):
            key = "tokens", "stderr"
            unit["outputs"][key] = b"".join(unit["outputs"][key].splitlines(keepends=True)[:-1])

        def edited_arg(unit):
            args = unit["commands"]["tokens"]["argv"]
            args[args.index("-mabi=lp64d")] = "-mabi=lp64"

        yield "configured-as-original", map_edit(as_identity)
        yield "wrong-unit", map_edit(lambda m: m.update(unit=f"configured/riscv64/{stem}.s"))
        yield "dropped-record", map_edit(lambda m: m["records"].pop(23))
        yield "dropped-token", map_edit(lambda m: m["tokens"].pop(-1))
        yield "duplicate-token", map_edit(lambda m: m["tokens"].append(m["tokens"][-1]))
        yield "boolean-token-id", map_edit(lambda m: m["tokens"][0].update(id=False))
        yield "wrong-token-record", map_edit(lambda m: m["tokens"][0].update(record=1))
        yield "wrong-file", map_edit(lambda m: m["tokens"][0]["origin"].update(file=2))
        yield "shifted-byte", map_edit(lambda m: m["tokens"][2]["origin"]["span"].update(start=7))
        yield "wrong-source-line", map_edit(lambda m: m["records"][23].update(origins=m["records"][24]["origins"]))
        yield "forged-branch", map_edit(lambda m: m["conditional"].update(taken=False))
        yield "changed-guard", map_edit(lambda m: m["conditional"]["closing"].update(
            end=m["conditional"]["closing"]["end"] - 1))
        yield "wrong-compiler", map_edit(lambda m: m["compiler"].update(bytes=1))
        yield "repeated-spelling", repeated
        yield "macro-expansion", edit_tokens(b".S:26:2>", b".S:26:2 <Spelling=<scratch space>:1:1>>")
        yield "wrong-token-column", edit_tokens(b".S:26:2>", b".S:26:3>")
        yield "wrong-token-file", edit_tokens((stem + ".S:26:2>").encode(), b"another.S:26:2>")
        yield "guard-as-token", edit_tokens(b".S:26:2>", b".S:25:2>")
        yield "wrong-leading-space", edit_tokens(b" [LeadingSpace]\t", b"\t")
        yield "wrong-first-token", edit_tokens(b" [StartOfLine]\t", b"\t")
        yield "wrong-token-kind", edit_tokens(b"period '.'", b"identifier '.'")
        yield "wrong-spelling", edit_tokens(b"'fs0'", b"'fs1'")
        yield "missing-eof", remove_eof
        yield "soft-macro-zero", edit_macros(b"#define __riscv_float_abi_double 1",
                                             b"#define __riscv_float_abi_double 1\n#define __riscv_float_abi_soft 0")
        yield "wrong-macro", edit_macros(b"#define __riscv_float_abi_double 1", b"#define __riscv_float_abi_double 0")
        yield "duplicate-macro", edit_macros(b"#define __riscv_float_abi_double 1",
                                             b"#define __riscv_float_abi_double 1\n#define __riscv_float_abi_double 1")
        yield "expanding-macro", edit_macros(b"#define __riscv_float_abi_double 1",
                                            b"#define __riscv_float_abi_double 1\n#define fs0 fs1")
        yield "function-like-abi", edit_macros(b"#define __riscv_float_abi_double 1",
                                              b"#define __riscv_float_abi_double(x) 1")
        yield "function-like-flen", edit_macros(b"#define __riscv_flen 64", b"#define __riscv_flen(x) 64")
        yield "wrong-git-blob", patch("source", "stdout", b"__" + stem.encode(), b"__unknown")
        yield "wrong-flen", edit_macros(b"#define __riscv_flen 64", b"#define __riscv_flen 32")
        yield "omitted-fp", missing_fp
        yield "wrong-abi", edited_arg
        yield "wrong-environment", lambda u: u["commands"]["tokens"]["environment"].update(LANG="unknown")
        yield "wrong-stdout", lambda u: u["outputs"].update({("tokens", "stdout"): b"unexpected"})
        yield "wrong-exit", lambda u: u["commands"]["macros"].update(status=1)

    for stem in STEMS:
        for label, change in mutations(stem):
            yield stem + "-" + label, (stem,), change
    yield "both-units", STEMS, lambda u: u["mapping"]["records"].pop(23)


def exercise(row, directory, validator, affected):
    report = directory / "comparison.json"
    argv = [sys.executable, "-IB", str(validator), "--comparison", str(report)]
    row.update(argv=argv, cwd=str(directory), comparison=pin(report), expected=int(bool(affected)),
               affected=list(affected), status=None)
    stdout, stderr = directory / "validator.stdout", directory / "validator.stderr"
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            row["status"] = subprocess.run(argv, cwd=directory, env=ENV, stdin=subprocess.DEVNULL,
                                           stdout=out, stderr=err, timeout=60).returncode
    finally:
        row.update(stdout=pin(stdout), stderr=pin(stderr))
    require(row["status"] == row["expected"] and not read(stderr), f"unexpected validator exit {row['status']}")
    result = json.loads(read(stdout), object_pairs_hook=unique)
    failures = result["failures"]
    require(type(failures) is list and all(type(f) is str and f for f in failures), "invalid failures")
    row["failures"] = failures
    if affected:
        require(result["status"] == "FAILED" and result["records"] == result["tokens"] == 0
                and tuple(msg.partition(":")[0] for msg in failures) == affected, "wrong or missing unit diagnostics")
    else:
        require(result["status"] == "ORIGINS_MATCH" and failures == []
                and result["records"] == 75 and result["tokens"] == 446, "incomplete positive mapping")
    require(row["comparison"] == pin(report), "validator changed comparison")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("--comparison", "--validator", "--output"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    comparison, validator = args.comparison.absolute(), args.validator.absolute()
    out = args.output.resolve()
    require(not out.is_relative_to(comparison.resolve().parent), "output must be outside original evidence")
    out.mkdir(parents=True)
    result = dict(schema="ostadix.musl-rv64-origin-controls/v1", status="FAILED", environment=ENV,
                  cases={}, units={}, failures=[], provider_qualified=False, runtime_accepted=False)
    try:
        tools = {"runner": Path(__file__).resolve(), "validator": validator, "comparison": comparison,
                 "python": Path(sys.executable).resolve()}
        for key, path in tools.items():
            result[key] = pin(path)
        report = json.loads(read(comparison), object_pairs_hook=unique)
        selected = inputs(report, comparison.parent / RV)
        for stem, unit in selected.items():
            try:
                result["units"][stem] = oracle(stem, unit["data"]["S"], unit["data"]["s"], unit["mapping"])
            except Exception as error:
                result["failures"].append(f"{stem}: {type(error).__name__}: {error}")
        for label, affected, change in cases():
            require(label not in result["cases"], "duplicate test label")
            row = result["cases"][label] = {}
            try:
                directory = out / label
                directory.mkdir()
                # Copy together to retain the shared command rows.
                fixture, units = copy.deepcopy((report, selected))
                for stem in affected:
                    before = copy.deepcopy(units[stem])
                    change(units[stem])
                    require(before != units[stem] or encode(before["mapping"]) != encode(units[stem]["mapping"]),
                            "ineffective mutation")
                write_fixture(fixture, units, directory)
                exercise(row, directory, validator, affected)
            except Exception as error:
                result["failures"].append(f"{label}: {type(error).__name__}: {error}")
        require(len(result["cases"]) == 74, "incomplete origin controls")
        for key, path in tools.items():
            require(result[key] == pin(path), f"changed {key}")
        require(inputs(report, comparison.parent / RV) == selected, "changed original inputs")
        if not result["failures"]:
            result["status"] = "ORIGIN_CONTROLS_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "controls.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], cases=len(result["cases"]), failures=result["failures"])))
    return int(result["status"] != "ORIGIN_CONTROLS_MATCH")


if __name__ == "__main__":
    sys.exit(main())
