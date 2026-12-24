#!/usr/bin/env python3
"""Measure the executables of an acceptance bundle on the CPU they are for.

    measure.py BUNDLE TARGET OUTPUT.jsonl [RUNS]

BUNDLE and TARGET (x86_64, aarch64, rv64gc) name the output of
`tests/ocorec_native_exe_acceptance.py build`. Every program is measured in
two versions with the same instructions: the one that ocorec wrote, and one
that clang and ld.lld build from the assembly ocorec retained, reduced to the
same reachable sections. On RV64 clang would by default write the 16-bit form
of an instruction where there is one, which ocorec never does, so that is a
third version. C programs give the scale. Time and memory come from exeprobe.c,
which runs each program RUNS times and reads its memory at exit. The order of
the programs is shuffled between the rounds, so that a change in the machine's
load does not fall on one version.
"""

import json
import random
import re
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
C_PROGRAMS = HERE.parent / "ocorec-native-exe-20261224" / "mini"
PROGRAMS = ["hello", "exit_code", "atomic_add", "static_data", "calls", "arith", "control", "aligned_frame"]
ROUNDS = 5


def run(command, **options):
    return subprocess.run([str(c) for c in command], check=True, capture_output=True, text=True, **options).stdout


def elf_sizes(path):
    """Header, segment and section sizes, read from the file itself."""
    data = path.read_bytes()
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 54)
    segments, sections = [], {}
    for i in range(phnum):
        kind, flags, _, _, _, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if kind == 1:
            segments.append({"flags": "".join(c for c, bit in (("R", 4), ("W", 2), ("X", 1)) if flags & bit),
                             "file": filesz, "memory": memsz, "align": align})
    if shnum:
        names = struct.unpack_from("<Q", data, shoff + shstrndx * shentsize + 24)[0]
        for i in range(1, shnum):
            name, kind, flags = struct.unpack_from("<IIQ", data, shoff + i * shentsize)
            size = struct.unpack_from("<Q", data, shoff + i * shentsize + 32)[0]
            if flags & 2:
                sections[data[names + name:data.index(b"\0", names + name)].decode()] = size
    return {"file": len(data), "headers": 64 + phnum * phentsize, "section_headers": shnum * shentsize,
            "segments": segments, "loaded_sections": sections}


def main():
    bundle, target, output = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    runs = int(sys.argv[4]) if len(sys.argv) > 4 else 500
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        run(["cc", "-O2", "-o", work / "probe", HERE / "exeprobe.c"])
        references = {"clang+ld.lld": []}
        if target == "rv64gc":
            references = {"clang+ld.lld": ["-march=rv64g"], "clang+ld.lld, compressed": ["-march=rv64gc"]}
        programs = {}
        for name in PROGRAMS:
            programs[name, "ocorec"] = bundle / target / name
            for version, flags in references.items():
                reference = work / f"{name}.{len(programs)}"
                run(["clang", *flags, "-nostdlib", "-static", "-fuse-ld=lld", "-Wl,-e,_start", "-Wl,--gc-sections",
                     "-o", reference, bundle / target / f"{name}.s"])
                programs[name, version] = reference
        for name in ("hello", "control"):
            for label, flags in (("C -O2 static", ["-O2", "-static"]), ("C -O2 dynamic", ["-O2"]),
                                 ("C -O0 static", ["-O0", "-static"])):
                path = work / f"{name}.{label.replace(' ', '_')}"
                run(["cc", *flags, "-o", path, C_PROGRAMS / f"{name}.c"])
                programs[name, label] = path
        samples = {key: [] for key in programs}
        for _ in range(ROUNDS):
            order = list(programs)
            random.shuffle(order)
            for key in order:
                samples[key].append(json.loads(run([work / "probe", max(1, runs // ROUNDS), programs[key]])))
        host = {"kernel": run(["uname", "-srm"]).strip(), "page": int(run(["getconf", "PAGESIZE"])),
                "cpu": (re.findall(r"(?m)^model name\s*: (.*)", Path("/proc/cpuinfo").read_text())
                        or re.findall(r"(?m)^Model name:\s*(.*)", run(["lscpu"])) or ["unknown"])[0],
                "clang": run(["clang", "--version"]).splitlines()[0], "cc": run(["cc", "--version"]).splitlines()[0]}
        with output.open("w") as file:
            print(json.dumps({"host": host, "target": target, "rounds": ROUNDS, "runs_per_round": runs // ROUNDS}),
                  file=file)
            for (name, version), found in samples.items():
                print(json.dumps({
                    "program": name, "version": version, "elf": elf_sizes(programs[name, version]),
                    "median_us": round(statistics.median(s["median_us"] for s in found), 1),
                    "round_medians_us": [s["median_us"] for s in found],
                    "p10_us": min(s["p10_us"] for s in found), "p90_us": max(s["p90_us"] for s in found),
                    "peak_memory_kib": max(s["vmhwm_kib"] for s in found),
                    "memory_at_exit_kib": max(s["exit_rss_kib"] for s in found), "maps": found[0]["maps"]}), file=file)


if __name__ == "__main__":
    main()
