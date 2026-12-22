#!/usr/bin/env python3
"""Rebuild the default finite byte pass demonstration from a source checkout.

    cargo build --locked --bin ocorec
    python3 scripts/finite_default/reproduce.py target/debug/ocorec target/demo

Use an empty output directory. Requires Python 3.10+, clang with all three
integrated assemblers, and the repository at the pinned workload revision
or with that commit in local history. On x86-64 Linux the native timing
harness needs GNU binutils. --arm-replay adds ld.lld and qemu-system-aarch64.
For Android, copy the resulting SerialTune.O and run O SerialTune.O with
Termux Python and clang. All available CPUs are tested by default.

The compiler recognizes a typed, effect-free byte function with control flow.
It checks every possible input before installing a private read-only table.
The normal compiler decision is static. The phone comparison separately picks
a variant per CPU and workload, then tests its choice on a different corpus.
Timing excludes compilation and hardware I/O. Neither driver executes commands
from the test frames. Use --no-finite for normal compilation if input-indexed
loads are forbidden or readable static data is unavailable.
"""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import sys

sys.dont_write_bytecode = True
import bench
import mobile


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("compiler", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--arm-replay", action="store_true")
    parser.add_argument("--cpu", type=int, help="pin the Linux timing harness to this CPU")
    parser.add_argument("--no-timing", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    cc = args.compiler.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(exist_ok=True, parents=True)
    bench.must(not any(out.iterdir()), "use an empty output directory")
    native = sys.platform.startswith("linux") and platform.machine() == "x86_64"
    check = [sys.executable, root / "tests/ocore_finite_default.py", cc]
    subprocess.run(check + (["--native"] if native else []), check=True)
    serial = bench.pinned(root, bench.SERIAL)
    wrapper = bench.wrapper(bench.pinned(root, bench.KERNEL).decode())
    (out / "serial_control.oc").write_bytes(serial)
    (out / "native_test.oc").write_text(wrapper)
    info = {"compiler_sha256": bench.sha(cc.read_bytes()), "workload_commit": bench.REV,
            "workload_sources": bench.PINS, "objects": {}}
    for isa in ("x86_64", "aarch64", "riscv64"):
        for mode, flags in [("before", ["--no-finite"]), ("after", [])]:
            stem = isa + "-" + mode
            cmd = ["serial_control.oc", "native_test.oc", "--target", isa + "-unknown-none",
                   "--emit", "obj", "--keep-asm", *flags, "-o", stem + ".o"]
            bench.run([cc, *cmd], out)
            obj = (out / (stem + ".o")).read_bytes()
            asm = (out / (stem + ".s")).read_bytes()
            tables = bench.validate_tables(asm.decode(), mode == "after")
            info["objects"][stem] = dict(argv=cmd, bytes=len(obj), sha256=bench.sha(obj),
                                         assembly_sha256=bench.sha(asm), tables=tables)
            print(stem, len(obj), "object bytes,", len(tables), "verified lookup tables")
    arm = [out / ("aarch64-" + mode + ".s") for mode in ("before", "after")]
    runner = mobile.bundle(*arm)
    info["runner_sha256"] = bench.sha(runner.encode())
    (out / "SerialTune.O").write_text(runner)
    (out / "artifacts.json").write_text(json.dumps(info, indent=2) + "\n")
    if args.arm_replay:
        report = bench.run([sys.executable, Path(__file__).with_name("aarch64_replay.py"), *arm])
        (out / "arm.json").write_bytes(report)
        print(json.loads(report)["guest"])
    if native and not args.no_timing:
        cmd = [sys.executable, Path(__file__).with_name("bench.py"), cc, cc, root, out / "timing"]
        if args.cpu is not None:
            cmd.extend(["--cpu", str(args.cpu)])
        subprocess.run(cmd, check=True)
    bench.must(bench.sha(cc.read_bytes()) == info["compiler_sha256"],
               "compiler changed during build")


if __name__ == "__main__":
    main()
