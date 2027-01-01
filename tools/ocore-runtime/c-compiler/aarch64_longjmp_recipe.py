#!/usr/bin/env python3
"""Select the original glibc AArch64 __longjmp.s for olangc.

Supply a trusted glibc-jump-syntax aggregate and its independently retained
SHA-256. Keep its original paths. This selects one body and a restored
continuation interface. The __libc_arm_za_disable call, ZA state, pointer
guard, stack restoration and continuation remain obligations. No target code
runs. The recipe alone does not establish unwind or provider behavior.
"""

import importlib.util
import json
from pathlib import Path
import re


SPEC = importlib.util.spec_from_file_location("save", Path(__file__).with_name("aarch64_setjmp_recipe.py"))
save = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(save)
require, identity = save.require, save.identity
SYMBOL = "__longjmp"

# SHA-256 of compact JSON triples [record, kind, exact ASCII token] for
# all 83 non-CPP records, including 49 CFI directives and 29 instructions.
# The retained descriptor binds the full configured bytes, including paths.
RECORDS = "ac812ad9bb2c088bf538bcceb106fbb42c1d2f5655a717b2d3856f071352d6f6"


def interface():
    def view(bank, bits=64, **fields):
        return dict(register=dict(bank="aarch64_" + bank, **fields), low_bit=0, bits=bits)

    def x(i):
        return view("gpr", index=i)

    # The helper call is recorded before the pointer-guard loads. The old
    # frame must be available on entry. LDP Dn writes a whole vector view
    # with zero upper bits and does not preserve the old high halves.
    inputs = [x(0), x(1), x(29), x(30), view("sp"), view("pc")]
    outputs = [x(0), *(x(i) for i in range(19, 31)), view("sp"), view("pc")]
    outputs.extend(view("vector", bits=128, index=i) for i in range(8, 16))
    entry = dict(policy="no_implicit_frame_or_scratch", initialized=inputs, memory="ordered_process_data")
    return dict(entry=entry, exits=[dict(id=0, kind="restored_continuation", outputs=outputs, preserved=[])])


def select(path, digest):
    descriptor, source, observed = save.selected_inputs(path, digest, SYMBOL)
    records = observed["inventory"]["records"]
    tokens = []
    for i, record in enumerate(records):
        span = record["span"]
        token = source[span["start"]:span["end"]]
        if i < 131 or i == 182:
            require(record["kind"] == "preprocessor" and re.fullmatch(rb'# [0-9]+ "[^"\0\r\n]+"(?: [1-4])*', token),
                    f"expected only a CPP file marker at record {i}")
        else:
            tokens.append([i, record["kind"], token.decode("ascii")])
    raw = json.dumps(tokens, separators=(",", ":")).encode("ascii")
    require(identity(raw)["sha256"] == RECORDS, "unreviewed AArch64 __longjmp records")
    # The body spans the entry label through .cfi_endproc. Declarations,
    # alignment, .size and both groups of CPP markers stay in the inventory.
    ids = [i for i, _, _ in tokens if 134 <= i <= 213]
    body = dict(id=0, symbol=SYMBOL, record_ids=ids, interface=interface())
    return dict(schema="ocore-native-assembly-unit-recipe-v1", bodies=[body],
                sections="gnu-elf-transfers", configured=SYMBOL + ".s",
                selection=dict(path="selection.json", identity=identity(descriptor)),
                syntax_inventory=identity(observed["syntax_inventory_json"].encode("utf-8")))


def main():
    save.run_cli(SYMBOL, select, __doc__)


if __name__ == "__main__":
    main()
