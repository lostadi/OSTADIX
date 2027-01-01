#!/usr/bin/env python3
"""Select the reviewed RV64 glibc __longjmp configured source for olangc.

Supply the trusted aggregate syntax.json from glibc-jump-syntax and its
independently retained SHA-256. Keep the original directory intact. This
pins one configured .s stream, its function and its external interface.
No target code runs. Provider and execution qualification remain open.
"""

import argparse
import importlib.util
import json
from pathlib import Path


HELPER = Path(__file__).with_name("check_glibc_jump_syntax.py").resolve()
SPEC = importlib.util.spec_from_file_location("jump_syntax", HELPER)
syntax = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(syntax)
expect, require, identity = syntax.expect, syntax.require, syntax.identity
LANE, SYMBOL = "riscv64-lp64d", "__longjmp"


def interface():
    def view(bank, **fields):
        return dict(register=dict(bank=bank, **fields), low_bit=0, bits=64)

    def x(i):
        return view("riscv_gpr", index=i)

    outputs = [x(1), x(2), x(10)]
    for index in (8, 9, *range(18, 28)):
        outputs.extend([x(index), view("riscv_fpr", index=index)])
    entry = dict(policy="no_implicit_frame_or_scratch", memory="ordered_process_data",
                 initialized=[view("riscv_pc"), x(1), x(2), x(10), x(11)])
    return dict(entry=entry, exits=[dict(id=0, kind="restored_continuation",
                                        outputs=outputs, preserved=[x(11)])])


def pinned(path, pin):
    require(path.resolve(strict=True) == path and path.is_file(), f"expected regular file {path}")
    raw = path.read_bytes()
    expect(pin, path=str(path), **identity(raw))
    return raw


def select(path, digest):
    path = path.resolve(strict=True)
    raw = path.read_bytes()
    require(identity(raw)["sha256"] == digest, "aggregate syntax SHA-256 differs")
    root = json.loads(raw)
    expect(root, schema="ostadix.glibc-jump-assembly-syntax/v1", status="BLOCKED",
           failures=[], **syntax.GATES)
    unit = root["lanes"][LANE][SYMBOL]
    owner = path.parent / LANE / SYMBOL
    expect(unit, cwd=str(owner), status="RECOGNIZED", exit_code=0,
           records=145, problems=0, syntax_supported=True)
    descriptor = pinned(owner / "selection.json", unit["selection"])
    report = pinned(owner / "syntax.json", unit["report"])
    expect(unit["repeat"], exit_code=0)
    require(report == pinned(owner / "repeat/syntax.json", unit["repeat"]["report"]),
            "syntax replay differs")
    selected = json.loads(descriptor)
    profile = dict(architecture="rv64", abi="riscv_lp64d", address_bits=64,
                   byte_order="little", entry_stack_alignment=16, entry_stack_remainder=0,
                   features=["user_register_bits"], cfi="required")
    expect(selected, format="ocore-configured-assembly-syntax-selection-v1",
           owner=str(owner), unit_id=SYMBOL, profile=profile)
    files = {}
    for role, name in (("configured", "__longjmp.s"), ("build_configuration", "macros"),
                       ("frontend_event", "pipeline")):
        floor = selected[role]
        expect(floor, path=name)
        files[role] = pinned(owner / name, dict(floor["identity"], path=str(owner / name)))
    source = files["configured"]
    observed = json.loads(report)
    expect(unit, **syntax.inspect(observed, selected, identity(descriptor)["sha256"],
                                  "riscv64-unknown-none", source))
    expect(observed, required_syntax_features=[])
    records = observed["inventory"]["records"]
    kinds = (["preprocessor"] * 109 + ["symbol", "alignment", "symbol", "label", "cfi"]
             + ["instruction"] * 29 + ["cfi", "symbol"])
    require([r["kind"] for r in records] == kinds, "unreviewed RV64 function inventory")
    for i, token in ((109, b".globl __longjmp"), (110, b".align 2"),
                     (111, b".type __longjmp,@function"), (112, b"__longjmp:"),
                     (113, b".cfi_startproc"), (143, b".cfi_endproc"),
                     (144, b".size __longjmp,.-__longjmp")):
        span = records[i]["span"]
        require(source[span["start"]:span["end"]] == token, f"unexpected declaration {i}")
    return dict(schema="ocore-native-assembly-unit-recipe-v1",
                selection=dict(path="selection.json", identity=identity(descriptor)),
                configured="__longjmp.s", sections="gnu-elf-text",
                syntax_inventory=identity(observed["syntax_inventory_json"].encode("utf-8")),
                bodies=[dict(id=0, symbol=SYMBOL, record_ids=list(range(112, 144)),
                             interface=interface())])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--syntax", required=True, type=Path)
    parser.add_argument("--syntax-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path, help="new recipe JSON file")
    args = parser.parse_args()
    try:
        recipe = select(args.syntax, args.syntax_sha256)
        raw = (json.dumps(recipe, indent=2, allow_nan=False) + "\n").encode()
        with args.output.open("xb") as out:
            out.write(raw)
        print(json.dumps(dict(recipe=identity(raw), owner=str(args.syntax.resolve().parent / LANE / SYMBOL))))
    except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
