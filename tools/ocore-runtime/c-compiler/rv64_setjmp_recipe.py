#!/usr/bin/env python3
"""Select the reviewed glibc RV64 setjmp.s entry points for olangc.

Supply the trusted aggregate syntax.json from glibc-jump-syntax and its
independently retained SHA-256. Keep all original paths intact. This selects
three bodies and their ABI interfaces with gnu-elf-transfers. The external
__sigjmp_save provider and transfer semantics remain unresolved.
No target code runs.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import re


SPEC = importlib.util.spec_from_file_location("restore", Path(__file__).with_name("rv64_longjmp_recipe.py"))
restore = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(restore)
identity, require = restore.identity, restore.require

# SHA-256 of the 30 instruction spans in record order joined with LF, without
# a trailing newline. CPP file names can vary with the original build paths.
INSTRUCTIONS = "2a5db5174e0af9170afcfb802e443c08083050d1c190eb45c9d94ceb3502d30d"


def interface(kind):
    def view(bank, **fields):
        return dict(register=dict(bank=bank, **fields), low_bit=0, bits=64)

    def x(index):
        return view("riscv_gpr", index=index)

    preserved = [x(1), x(2)]
    for index in (8, 9, *range(18, 28)):
        preserved.extend([x(index), view("riscv_fpr", index=index)])
    outputs = [x(10), x(11)]
    entry = dict(policy="no_implicit_frame_or_scratch", memory="ordered_process_data",
                 initialized=[view("riscv_pc"), *preserved[:2], *outputs, *preserved[2:]])
    return dict(entry=entry, exits=[dict(id=0, kind=kind, outputs=outputs, preserved=preserved)])


def select(path, digest):
    _, descriptor, files, observed = restore.selected_inputs(path, digest, "setjmp", 165)
    source = files["configured"]
    records = observed["inventory"]["records"]

    def token(i):
        span = records[i]["span"]
        return source[span["start"]:span["end"]]

    def check(i, kind, text):
        require(records[i]["kind"] == kind and token(i) == text.encode(),
                f"unexpected RV64 setjmp {kind} at record {i}")

    # Record 157 is a line marker inside __sigsetjmp. Retain it in the full
    # syntax inventory but do not assign it to the instruction stream.
    markers = [*range(109), 157]
    require([i for i, r in enumerate(records) if r["kind"] == "preprocessor"] == markers,
            "unreviewed setjmp line markers")
    require(all(re.fullmatch(rb'# [0-9]+ "[^"\n]+"(?: [1-4])*', token(i)) for i in markers),
            "expected only configured CPP file markers")
    bodies = []
    instructions = []
    for symbol, first, last, kind in (
        ("_setjmp", 112, 116, "rv64_pending_jump"),
        ("setjmp", 121, 124, "rv64_pending_fallthrough"),
        ("__sigsetjmp", 129, 159, "rv64_pending_jump"),
    ):
        check(first-3, "symbol", ".globl " + symbol)
        check(first-2, "alignment", ".align 2")
        check(first-1, "symbol", f".type {symbol},@function")
        check(first, "label", symbol + ":")
        check(first+1, "cfi", ".cfi_startproc")
        check(last, "cfi", ".cfi_endproc")
        check(last+1, "symbol", f".size {symbol},.-{symbol}")
        ids = [i for i in range(first, last+1) if i not in markers]
        for i in ids[2:-1]:
            require(records[i]["kind"] == "instruction" and b"\n" not in token(i),
                    f"expected setjmp instruction {i}")
            instructions.append(token(i))
        bodies.append(dict(id=len(bodies), symbol=symbol, record_ids=ids, interface=interface(kind)))
    check(161, "symbol", ".globl __GI___sigsetjmp")
    check(162, "symbol", ".set __GI___sigsetjmp,__sigsetjmp")
    check(163, "symbol", ".weak __GI__setjmp")
    check(164, "symbol", "__GI__setjmp = _setjmp")
    require(identity(b"\n".join(instructions))["sha256"] == INSTRUCTIONS,
            "unreviewed RV64 setjmp instructions")
    return dict(schema="ocore-native-assembly-unit-recipe-v1",
                selection=dict(path="selection.json", identity=identity(descriptor)),
                configured="setjmp.s", sections="gnu-elf-transfers",
                syntax_inventory=identity(observed["syntax_inventory_json"].encode("utf-8")),
                bodies=bodies)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--syntax", required=True, type=Path, help="trusted aggregate syntax.json")
    parser.add_argument("--syntax-sha256", required=True, help="independently retained SHA-256 of syntax.json")
    parser.add_argument("--output", required=True, type=Path, help="new recipe JSON file")
    args = parser.parse_args()
    try:
        recipe = select(args.syntax, args.syntax_sha256)
        raw = (json.dumps(recipe, indent=2, allow_nan=False) + "\n").encode()
        with args.output.open("xb") as out:
            out.write(raw)
        owner = args.syntax.resolve().parent / restore.LANE / "setjmp"
        print(json.dumps(dict(recipe=identity(raw), owner=str(owner))))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
