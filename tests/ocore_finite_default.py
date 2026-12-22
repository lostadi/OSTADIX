#!/usr/bin/env python3
"""Exercise the normal O-core CLI and serialized MIR reload path.

    python3 tests/ocore_finite_default.py target/debug/ocorec [--native]

Every target is checked at the assembly level. --native also assembles, links
and runs the positive oracle on x86-64 Linux, using clang. No cross-ISA code
or intentionally trapping/looping negative control is ever executed.
"""
import argparse
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile


POSITIVE = """module queues;

@export @no_mangle
extern "C" fn packet_lane(x: u8) -> u8 {
    let v: u8 = x * 11 + 3;
    if (x & 3) == 2 { return v ^ 165; }
    if x < 19 { return v + 41; }
    return v - 9;
}

@export @no_mangle
extern "C" fn retry_cost(x: u8) -> u64 {
    if x < 4 { return 33; }
    if x > 240 { return (x as u64) - 16; }
    return (x as u64) + 9;
}
"""

# Each function after the first has at least two conditional branches.
# The single exceptional input in two cases is at the very end of the domain.
NEGATIVE = """module controls;

fn simple(x: u8) -> u8 { return x + 1; }

fn calls_helper(x: u8) -> u8 {
    if x < 6 { return x; }
    if x == 99 { return simple(x); }
    return 15;
}

fn would_trap(x: u8) -> u8 {
    if x < 7 { return 0; }
    if x == 255 { return x / (x - 255); }
    return x;
}

fn too_wide(x: u8) -> u64 {
    if x == 255 { return 256; }
    if x == 1 { return 23; }
    return x as u64;
}

fn back_edge(x: u8) -> u8 {
    if x == 0 { return 7; }
    while x == 13 { }
    return x;
}

@link_section(".text.island")
fn placed(x: u8) -> u8 {
    if x < 2 { return 3; }
    if x > 70 { return 9; }
    return x;
}

static COUNTER: u8 = 7;
fn reads_static(x: u8) -> u8 {
    if x == 7 { return COUNTER; }
    if x == 4 { return 0; }
    return x;
}
"""

# A user binding has the name that would otherwise be generated for function 0.
COLLISION = """module occupied;
static __finite_lut_0: u8 = 77;
fn priority(x: u8) -> u8 {
    if x < 42 { return 7; }
    if x > 99 { return 9; }
    return x;
}
"""


def lane(x):
    v = (11 * x + 3) % 256
    if x % 4 == 2:
        return v ^ 165
    return (v + (41 if x < 19 else -9)) % 256


def cost(x):
    return 33 if x < 4 else x - 16 if x > 240 else x + 9


EXPECTED = [bytes(f(x) for x in range(256)) for f in (lane, cost)]
MIR = ["--input-kind", "ocore-mir"]


def require(ok, detail):
    if not ok:
        raise AssertionError(detail)


def run(*args, reject=False):
    job = subprocess.run(args, capture_output=True, timeout=60)
    ok = job.returncode in (1, 2) if reject else job.returncode == 0
    require(ok, (args, job.returncode, job.stderr.decode(errors="replace")[-2000:]))
    return job.stdout


def emit(cc, src, dst, kind, *flags):
    run(cc, *flags, "--emit", kind, "-o", dst, src)
    return dst.read_bytes()


def verify_tables(asm):
    # Read the bytes of the generated static, not a compiler-reported count.
    rows = re.findall(rb"(?m)^([A-Za-z0-9_]*__finite_lut_[0-9]+):\n\.byte ([0-9, ]+)$", asm)
    require(len(rows) == 2, "expected one private table per positive function")
    for (symbol, row), expected in zip(rows, EXPECTED):
        require(b".local " + symbol + b"\n" in asm, ("unexpected linkage", symbol))
        require(bytes(map(int, row.split(b","))) == expected, ("wrong table", symbol))
    for label, (symbol, _) in zip((b"packet_lane", b"retry_cost"), rows):
        body = asm.split(b"\n" + label + b":\n", 1)[-1].split(b".size ", 1)[0]
        require(symbol in body, ("function does not address its own table", label))


def native(cc, tmp):
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "--native requires Linux x86-64")
    harness = tmp / "oracle.c"
    harness.write_text("""
#include <stdint.h>
#include <stdio.h>
extern uint8_t packet_lane(uint8_t);
extern uint64_t retry_cost(uint8_t);
int main(void) {
    for (unsigned x = 0; x < 256; ++x) {
        uint64_t value = retry_cost(x);
        if (value > 255) return 1;
        putchar(packet_lane(x));
        putchar((int)value);
    }
    return ferror(stdout) ? 2 : 0;
}
""")
    expected = bytes(value for pair in zip(*EXPECTED) for value in pair)
    for source, mode in [("positive.oc", []), ("positive.json", MIR)]:
        for opt in [[], ["--no-finite"]]:
            obj, exe = tmp / "probe.o", tmp / "probe"
            emit(cc, tmp / source, obj, "obj", *mode, *opt, "--target", "x86_64-unknown-none")
            run("clang", "-O2", "-no-pie", harness, obj, "-o", exe)
            require(run(exe) == expected, ("native result mismatch", source, opt))
    print("PASS native x86-64 Linux, four objects, 2,048 scalar results")


def check(cc, tmp):
    targets = [item["target"] for item in json.loads(run(cc, "--list-targets"))["targets"]]
    require(targets and len(targets) == len(set(targets)), "invalid target catalog")
    for name, program in [("positive", POSITIVE), ("negative", NEGATIVE), ("collision", COLLISION)]:
        source, document = tmp / (name + ".oc"), tmp / (name + ".json")
        source.write_text(program)
        encoded = emit(cc, source, document, "mir-file")
        require(encoded == emit(cc, source, tmp / "reference.json", "mir-file", "--no-finite"),
                "the optimization changed serialized input")
        run(cc, *MIR, "--check", document)
        if name == "positive":
            # Break the entry reference without changing JSON structure.
            bad = tmp / "invalid.json"
            data = json.loads(encoded)
            data["bodies"][0]["entry"] = 999999
            bad.write_text(json.dumps(data, separators=(",", ":")) + "\n")
            for flags in [[], ["--no-finite"]]:
                out = tmp / "invalid.s"
                run(cc, *MIR, *flags, "--emit", "asm", "-o", out, bad, reject=True)
                require(not out.exists(), "invalid MIR generated an artifact")
        for target in targets:
            assemblies = []
            for mode, path in [([], source), (MIR, document)]:
                flags = [*mode, "--target", target]
                default = emit(cc, path, tmp / "default.s", "asm", *flags)
                baseline = emit(cc, path, tmp / "plain.s", "asm", *flags, "--no-finite")
                if name == "positive":
                    require(b"__finite_lut_" not in baseline, "opt-out emitted a table")
                    verify_tables(default)
                else:
                    require(default == baseline, ("unexpected optimization", name, target, mode))
                assemblies.append((default, baseline))
            require(assemblies[0] == assemblies[1], ("source/MIR assembly drift", name, target))
            print("PASS assembly", target, name, "source + MIR, default + opt-out")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ocorec", type=Path)
    parser.add_argument("--native", action="store_true")
    args = parser.parse_args()
    compiler = args.ocorec.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="ocore-finite-test-") as work:
        check(compiler, Path(work))
        if args.native:
            native(compiler, Path(work))
