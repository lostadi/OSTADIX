#!/usr/bin/env python3
"""Select the reviewed glibc AArch64 setjmp.s entry points for olangc.

Supply the trusted aggregate syntax.json from glibc-jump-syntax and its
independently retained SHA-256. Keep the original paths intact. This selects
three bodies and their ABI interfaces with gnu-elf-transfers. olangc reads
the original configured source. Branches, the pointer guard and the
__sigjmp_save provider remain unresolved. No target code runs.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import re


SPEC = importlib.util.spec_from_file_location("recipe", Path(__file__).with_name("rv64_longjmp_recipe.py"))
recipe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recipe)
syntax = recipe.syntax
identity, expect, require = syntax.identity, syntax.expect, syntax.require
LANE = "aarch64-aapcs64"

# SHA-256 of the 28 configured instruction spans joined with LF, without a
# trailing newline. CPP markers can name different original build paths.
INSTRUCTIONS = "01014d878e2ea4abe5ff18a8b3dbf7b6a8f34ddbcd1fe7b35ef4bd447692b393"


def interface(mask_input):
    def view(bank, **fields):
        return dict(register=dict(bank="aarch64_" + bank, **fields), low_bit=0, bits=64)

    def x(index):
        return view("gpr", index=index)

    preserved = [x(i) for i in range(19, 31)]
    preserved.extend(view("vector", index=i) for i in range(8, 16))
    preserved.append(view("sp"))
    initialized = [x(0), view("pc"), *preserved]
    if mask_input:
        initialized.append(x(1))
    entry = dict(policy="no_implicit_frame_or_scratch", initialized=initialized, memory="ordered_process_data")
    return dict(entry=entry, exits=[dict(id=0, kind="aarch64_pending_branch",
                                        outputs=[x(0), x(1)], preserved=preserved)])


def selected_inputs(path, digest, unit_id="setjmp"):
    require(unit_id in ("setjmp", "__longjmp"), "unsupported AArch64 jump unit")
    saving = unit_id == "setjmp"
    path = path.resolve(strict=True)
    raw = path.read_bytes()
    require(identity(raw)["sha256"] == digest, "aggregate syntax SHA-256 differs")
    root = json.loads(raw)
    expect(root, schema="ostadix.glibc-jump-assembly-syntax/v1", status="BLOCKED", failures=[], **syntax.GATES)
    unit = root["lanes"][LANE][unit_id]
    owner = path.parent / LANE / unit_id
    expect(unit, cwd=str(owner), status="RECOGNIZED", exit_code=0,
           records=186 if saving else 215, problems=0, syntax_supported=True)
    descriptor = recipe.pinned(owner / "selection.json", unit["selection"])
    report = recipe.pinned(owner / "syntax.json", unit["report"])
    expect(unit["repeat"], exit_code=0)
    require(report == recipe.pinned(owner / "repeat/syntax.json", unit["repeat"]["report"]),
            "syntax replay differs")
    selected = json.loads(descriptor)
    profile = dict(architecture="aarch64", abi="aapcs64", address_bits=64, byte_order="little",
                   entry_stack_alignment=16, entry_stack_remainder=0,
                   features=["user_register_bits", "scalable_matrix_za"], cfi="required")
    expect(selected, format="ocore-configured-assembly-syntax-selection-v1", owner=str(owner),
           unit_id=unit_id, profile=profile)
    files = {}
    for role, name in (("configured", unit_id + ".s"), ("build_configuration", "macros"), ("frontend_event", "pipeline")):
        floor = selected[role]
        expect(floor, path=name)
        files[role] = recipe.pinned(owner / name, dict(floor["identity"], path=str(owner / name)))
    observed = json.loads(report)
    expect(unit, **syntax.inspect(observed, selected, identity(descriptor)["sha256"], "aarch64-unknown-none",
                                  files["configured"]))
    expect(observed, required_syntax_features=[],
           label_uses=[dict(record=i, number=1, direction="Forward", definition=159) for i in (138, 148)] if saving else [])
    return descriptor, files["configured"], observed


def select(path, digest):
    descriptor, source, observed = selected_inputs(path, digest)
    records = observed["inventory"]["records"]

    def token(i):
        span = records[i]["span"]
        return source[span["start"]:span["end"]]

    def check(i, kind, text):
        require(records[i]["kind"] == kind and token(i) == text.encode(),
                f"unexpected AArch64 setjmp {kind} at record {i}")

    # Both wrappers branch to the local label following __sigsetjmp's
    # entry nop. Keep that label, but omit the CPP marker inside the body.
    markers = [*range(131), 180]
    require([i for i, r in enumerate(records) if r["kind"] == "preprocessor"] == markers,
            "unreviewed setjmp line markers")
    require(all(re.fullmatch(rb'# [0-9]+ "[^"\n]+"(?: [1-4])*', token(i)) for i in markers),
            "expected only configured CPP file markers")
    check(151, "symbol", ".globl __GI__setjmp")
    check(152, "symbol", ".set __GI__setjmp,_setjmp")
    check(159, "label", "1:")
    check(184, "symbol", ".globl __GI___sigsetjmp")
    check(185, "symbol", ".set __GI___sigsetjmp,__sigsetjmp")
    bodies, instructions = [], []
    for symbol, first, last in (("setjmp", 134, 139), ("_setjmp", 144, 149), ("__sigsetjmp", 156, 182)):
        check(first-3, "symbol", ".globl " + symbol)
        check(first-2, "symbol", f".type {symbol},%function")
        check(first-1, "alignment", ".p2align 6")
        check(first, "label", symbol + ":")
        check(first+1, "cfi", ".cfi_startproc")
        check(last, "cfi", ".cfi_endproc")
        check(last+1, "symbol", f".size {symbol},.-{symbol}")
        ids = [i for i in range(first, last+1) if i not in markers]
        for i in ids[2:-1]:
            if i != 159:
                require(records[i]["kind"] == "instruction" and b"\n" not in token(i),
                        f"expected setjmp instruction {i}")
                instructions.append(token(i))
        bodies.append(dict(id=len(bodies), symbol=symbol, record_ids=ids, interface=interface(symbol == "__sigsetjmp")))
    require(identity(b"\n".join(instructions))["sha256"] == INSTRUCTIONS,
            "unreviewed AArch64 setjmp instructions")
    return dict(schema="ocore-native-assembly-unit-recipe-v1", bodies=bodies,
                sections="gnu-elf-transfers", configured="setjmp.s",
                selection=dict(path="selection.json", identity=identity(descriptor)),
                syntax_inventory=identity(observed["syntax_inventory_json"].encode("utf-8")))


def run_cli(unit_id, select, description):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    parser.add_argument("--syntax", required=True, type=Path, help="trusted aggregate syntax.json")
    parser.add_argument("--syntax-sha256", required=True, help="independently retained SHA-256 of syntax.json")
    parser.add_argument("--output", required=True, type=Path, help="new recipe JSON file")
    args = parser.parse_args()
    try:
        result = select(args.syntax, args.syntax_sha256)
        raw = (json.dumps(result, indent=2, allow_nan=False) + "\n").encode()
        with args.output.open("xb") as out:
            out.write(raw)
        owner = args.syntax.resolve().parent / LANE / unit_id
        print(json.dumps(dict(recipe=identity(raw), owner=str(owner))))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError) as exc:
        parser.error(str(exc))


def main():
    run_cli("setjmp", select, __doc__)


if __name__ == "__main__":
    main()
