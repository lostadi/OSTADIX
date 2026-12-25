#!/usr/bin/env python3
"""Compile every O-core program of this repository with two compilers and compare what they write.

    same_output.py OLD NEW

Each program goes through `--emit asm` (plain, with function sections, and with
function and data sections) and `--emit exe`, for all three targets. Prints how
many outputs are the same, and every other one, and fails if there is one.
"""

import collections
import concurrent.futures
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from compare_with_gnu import ROOT, programs

SECTIONS = ["--function-sections", "--data-sections"]
MODES = {"asm": ["asm"], "asm, function sections": ["asm", *SECTIONS[:1]], "asm, all sections": ["asm", *SECTIONS],
         "exe": ["exe"]}


def compile_with(compiler, sources, isa, mode, out):
    run = subprocess.run([compiler, *sources, "--target", f"{isa}-unknown-none", "--emit", *MODES[mode], "-o", out],
                         capture_output=True, text=True, cwd=ROOT)
    if run.returncode:
        return "refused", next((line for line in run.stderr.splitlines() if line.startswith("cause:")), run.stderr[-200:])
    digest = hashlib.sha256(out.read_bytes()).hexdigest(), out.stat().st_size
    out.unlink()
    return digest


def main():
    old, new = (str(Path(argument).resolve()) for argument in sys.argv[1:3])
    counts, size, different = collections.Counter(), 0, []
    with tempfile.TemporaryDirectory() as directory, concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        jobs = [(name, sources, isa, mode) for name, sources in programs()
                for isa in ("x86_64", "aarch64", "riscv64") for mode in MODES]

        def one(number):
            _, sources, isa, mode = jobs[number]
            return [compile_with(c, sources, isa, mode, Path(directory) / f"{number}.{k}") for k, c in enumerate((old, new))]

        for (name, _, isa, mode), (was, now) in zip(jobs, pool.map(one, range(len(jobs)))):
            if was != now:
                different.append(f"{mode}, {isa}, {name}\n    {' '.join(map(str, was))}\n    {' '.join(map(str, now))}")
            elif was[0] == "refused":
                counts[mode, "same refusal"] += 1
            else:
                counts[mode, "same bytes"] += 1
                size += was[1]
    print(f"{len({job[0] for job in jobs})} programs, {len(jobs)} compilations with each compiler, {size} bytes the same")
    for (mode, verdict), count in sorted(counts.items()):
        print(f"  {count:5d}  {mode}: {verdict}")
    print(f"  {len(different):5d}  different", *different, sep="\n  ")
    return bool(different)


if __name__ == "__main__":
    sys.exit(main())
