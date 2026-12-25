#!/usr/bin/env python3
"""CPU time and memory that two compilers need for the same programs.

    compile_cost.py OLD NEW

Both should be release builds. The programs are `control` and World's receipt
self-check from the acceptance suite, the kernel, which has the most assembly of
all programs here, and an array of 64 MiB that holds zeros. The compilers take
turns, 21 times for the first two and 7 times for the others. Prints the medians
of user and system time and of the peak memory. The memory is never less than
that of this script, some 15 MB, because a new process starts as a copy of it.
"""

import json
import os
import statistics
import sys
import tempfile
from pathlib import Path

from compare_with_gnu import ROOT, programs

sys.path.insert(0, str(ROOT / "tests"))
import ocorec_native_exe_acceptance as suite  # noqa: E402

ZEROS = """module m;
pub static mut A: [u8; 67108864] = [0; 67108864];
@no_mangle
pub unsafe fn _start() -> u64 { A[5] = 1; return A[5] as u64; }
"""


def cost(compiler, sources, isa, emit, out):
    """Milliseconds of CPU time and MB of memory, or nothing if it is refused."""
    child = os.fork()
    if child == 0:
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        os.dup2(null, 2)
        os.execv(compiler, [compiler, *map(str, sources), "--target", f"{isa}-unknown-none", "--emit", emit, "-o", out])
    _, status, usage = os.wait4(child, 0)
    return None if status else ((usage.ru_utime + usage.ru_stime) * 1000, usage.ru_maxrss * 1024 / 1e6)


def main():
    compilers = [str(Path(argument).resolve()) for argument in sys.argv[1:3]]
    with tempfile.TemporaryDirectory() as work:
        zeros = Path(work) / "zeros.oc"
        zeros.write_text(ZEROS)
        kernel = dict(programs())["ocore/kernel/main.oc"]
        for isa in ("x86_64", "aarch64", "riscv64"):
            system = f"sys_{isa}.oc"
            for name, sources, rounds in (("control", suite.sources("control", system), 21),
                                          ("world_receipt", suite.sources("world_receipt", system), 21),
                                          ("64 MiB of zeros", [zeros], 7), ("the kernel", kernel, 7)):
                for emit in ("asm", "exe"):
                    turns = [[cost(c, sources, isa, emit, f"{work}/out") for c in compilers] for _ in range(rounds)]
                    if None in turns[0]:
                        print(f"{name}, {isa}, {emit}: refused", file=sys.stderr)
                        continue
                    (old_ms, old_mb), (new_ms, new_mb) = ([round(statistics.median(turn[k][x] for turn in turns), 2)
                                                           for x in (0, 1)] for k in (0, 1))
                    print(json.dumps({"program": name, "isa": isa, "emit": emit, "rounds": rounds, "old_ms": old_ms,
                                      "new_ms": new_ms, "old_mb": old_mb, "new_mb": new_mb}), flush=True)


if __name__ == "__main__":
    main()
