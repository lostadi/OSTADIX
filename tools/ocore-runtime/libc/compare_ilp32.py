#!/usr/bin/env python3
"""Compare original musl ILP32 callers under QEMU Linux user emulation.

Supply the two original static recipe runs (each containing build/ and
capture/), their clean upstream checkout, the LLVM 22.1.6 Linux X64 bin
directory and Ubuntu qemu-user 1:10.2.1+ds-1ubuntu3.2 binaries. The latter
can be extracted locally without registering interpreters or installing a
package. Run on x86-64 Linux. This diagnostic does not run O-core code.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shlex
import struct
import subprocess

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("musl_inventory", HERE / "build_inventory.py")
musl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(musl)

TARGETS = {
    "i686": {
        "machine": 3, "flags": 0, "emulation": "elf_i386", "units": 1415,
        "runner": "qemu-i386", "cpu": "pentium3-v1",
        "runner_sha256": "4126823cef49eb4e5284c42fdf5c3b48468c55a9f597ff80ba48d2830e5ca36b",
        "inputs_sha256": "a8b259f1863147a7bf3a32bbb2cadc3fbe6a48059e1d0ef212345bc3fb38ebcd",
    },
    "armv7": {
        "machine": 40, "flags": 0x05000400, "emulation": "armelf_linux_eabi", "units": 1421,
        "runner": "qemu-arm", "cpu": "cortex-a15",
        "runner_sha256": "97a55d84e8e12bd7c0b494d36fe2165cdc3c13f8efd4bceb13c69c14dc2edab4",
        "inputs_sha256": "8010208395f5fc67bb165ebc04a4f50f68683bfa81a8248120708f475fa23e64",
    },
}
# SHA-256 of the concatenated sha256sum lines in this order, from independent
# upstream builds using the same flags, with paths relative to the build.
INPUTS = ("lib/crt1.o", "lib/crti.o", "lib/crtn.o", "lib/libc.a",
          "obj/include/bits/alltypes.h", "obj/include/bits/syscall.h")
LLVM = {
    "clang": "b0b69815c3e6eec4a6b8eddbb4dfd4294a3a74472fee0b9f3258d0376f2069ad",
    "ld.lld": "538ddc45b85b312508a167184c2965e8e7af70e14caf31d258469b35986878cc",
    "llvm-readelf": "bda81a3a19843085a196a87ccab98a9beca60c0e2e57f91b2952e298d1c9001a",
}
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
ERRORS = (ValueError, TypeError, OSError, KeyError, IndexError, subprocess.SubprocessError)
SEEDS = (*range(32), 0x12345678, 0x7fffffff, 0x80000000, 0xffffff9f, 0xffffffff)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_text())


def inputs(build, isa):
    files = {name: musl.info(build / name) for name in INPUTS}
    lines = "".join(f"{pin['sha256']}  {name}\n" for name, pin in files.items())
    require(hashlib.sha256(lines.encode()).hexdigest() == TARGETS[isa]["inputs_sha256"],
            f"{isa} static archive, startup files or generated headers differ")
    return files


def capture(root, source, isa):
    build, saved = root / "build", root / "capture"
    paths = (saved / "session.json", build / "source-configuration.json",
             build / "full-source-plan.json", build / "unit-inventory.json")
    session, config, plan, inventory = map(read, paths)
    recipe = HERE / f"{isa}.static.recipe.json"
    require(session["recipe"] == read(recipe)
            and session["recipe"]["source_inventory_helper"]["sha256"] == musl.info(Path(musl.__file__))["sha256"]
            and session["manifest"]["sha256"] == musl.info(recipe)["sha256"]
            and session["build"] == str(build) and session["issues"] == []
            and [row["name"] for row in session["build_steps"]]
            == [cmd["name"] for cmd in session["recipe"]["commands"]]
            and all(type(row["exit_code"]) is int and row["exit_code"] == 0 for row in session["build_steps"]),
            f"{isa} original build incomplete or recipe changed")
    require(session["tools"]["clang"]["sha256"] == LLVM["clang"]
            and session["native_tools"]["ld.lld"]["sha256"] == LLVM["ld.lld"],
            f"{isa} original tool selection differs")
    require(config["isa"] == plan["isa"] == isa and config["source"] == plan["source"] == source
            and plan["triple"] == musl.PROFILES[isa]["triple"]
            and config["argv"] == musl.configure_argv(Path(source["path"]), build, saved, isa)
            and plan["configuration"] == musl.info(paths[1])
            and plan["configured_makefile"] == musl.info(build / "config.mak")
            and inventory["source_plan"] == musl.info(paths[2]),
            f"{isa} source, configuration or plan changed")
    musl.check_profile(plan["expanded_graph"], isa)
    musl.require_graph_producers(plan["expanded_graph"], plan["entries"], build)
    observed = inventory["observed_frontend_invocations"]
    require(inventory["complete"] is True and inventory["issues"] == []
            and inventory["original_source_units"] == plan["entries"]
            and len(plan["entries"]) == len(inventory["units"]) == TARGETS[isa]["units"]
            and [row["entry"] for row in observed] == [entry["id"] for entry in plan["entries"]]
            and all(type(row["exit_code"]) is int and row["exit_code"] == 0 for row in observed),
            f"{isa} incomplete original unit inventory")
    files = inputs(build, isa)
    for pin in files.values():
        require(pin in inventory["runtime_outputs"] + inventory["original_generated_headers"],
                f"{isa} build input missing from inventory: {pin['path']}")
    return {"receipts": [musl.info(p) for p in (*paths, recipe)], "inputs": files,
            "original_units": len(observed), "profile": musl.PROFILES[isa],
            "capture_errors": {row["entry"]: row["capture_errors"] for row in observed
                               if row["capture_errors"]}}


def oracle(seed):
    # All arithmetic here is exact in binary64. Preserve negative zero even
    # for integral modf arguments and compare the entire quiet NaN payload.
    mask = 0xffffffff
    tagged = (seed + 0x89abcdef - 7) & mask
    wide = ((seed << 32) | 0x12345678) ^ 0xfedcba9876543210
    magnitude = (136 + 7 * (seed & 31)) / 32
    integer = int(magnitude)
    fraction = -(magnitude - integer)
    state = (((seed + 97) ^ 0xaaaaaaaa) + 5) & mask
    return struct.pack("<IQ5dQI", tagged, wide, -magnitude, 1.5, -float(integer), fraction,
                       -0.0, 0xfff8000000000000 | seed, state)


def cases():
    valid = b"".join(struct.pack("<I", seed) for seed in SEEDS)
    expected = b"".join(oracle(seed) for seed in SEEDS)
    return {"records": (valid, 0, expected), "short-final": (valid[:7], 73, expected[:64])}


def validate_elf(data, isa):
    spec = TARGETS[isa]
    require(len(data) >= 52 and data[:7] == b"\x7fELF\x01\x01\x01", "expected little-endian ELF32")
    kind, machine, version, entry, phoff, _, flags, size, width, count = struct.unpack_from(
        "<HH5I3H", data, 16)
    require((kind, machine, version, flags, size, width) == (2, spec["machine"], 1, spec["flags"], 52, 32),
            f"{isa} wrong executable type, machine, ABI or header")
    require(phoff >= size and phoff + count * width <= len(data), "invalid program header table")
    located = False
    for index in range(count):
        segment, offset, addr, _, filesz, memsz, perms, _ = struct.unpack_from(
            "<8I", data, phoff + index * width)
        require(segment not in (2, 3), "dynamic segment or interpreter")
        if segment == 1:
            require(filesz <= memsz and offset + filesz <= len(data), "invalid load segment")
            if perms & 1 and addr <= entry < addr + filesz:
                located = True
    require(located, "entry outside file-backed executable segments")
    return {"entry": entry, "machine": machine, "flags": flags}


def invoke(folder, name, argv, *, stdin=b"", guest=False, expected_exit=0):
    argv = list(map(str, argv))
    env = ENV
    if not guest and "LD_LIBRARY_PATH" in os.environ:
        env = dict(ENV, LD_LIBRARY_PATH=os.environ["LD_LIBRARY_PATH"])
    row = {"argv": argv, "cwd": str(folder), "env": env, "exit_code": None}
    stdout, stderr = b"", b""
    try:
        run = subprocess.run(argv, cwd=folder, env=env, input=stdin, capture_output=True, timeout=30)
        stdout, stderr = run.stdout, run.stderr
        row["exit_code"] = run.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout or b"", exc.stderr or b""
        row["timeout"] = True
        raise
    finally:
        for stream, data in (("stdin", stdin), ("stdout", stdout), ("stderr", stderr)):
            path = folder / f"{name}.{stream}"
            path.write_bytes(data)
            row[stream] = musl.info(path)
        musl.write(folder / f"{name}.json", row)
    if not guest:
        require(run.returncode == expected_exit, f"{name} exited {run.returncode}, see {folder / (name + '.stderr')}")
    return run


def build_guest(folder, tools, original, isa, opt):
    source = Path(original["path"])
    profile = musl.PROFILES[isa]
    headers = [source / "arch" / profile["arch"], source / "arch/generic",
               folder / "obj/include", source / "include"]
    allowed = {pin["path"] for pin in original["files"]}
    allowed.update(str(folder / name) for name in INPUTS if name.endswith(".h"))
    allowed.update(str(HERE / name) for name in ("ilp32_abi.h", "ilp32_abi.c", "ilp32_reference.c"))
    for name in ("ilp32_reference", "ilp32_abi"):
        invoke(folder, name, [
            tools / "clang", "--target=" + profile["triple"], *profile["flags"], "-" + opt,
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-fno-builtin", "-fno-stack-protector",
            "-fno-pie", "-fno-pic", "-nostdinc", *["-I" + str(h) for h in headers],
            "-MD", "-MF", name + ".d", "-c", HERE / (name + ".c"), "-o", name + ".o"])
        deps = (folder / (name + ".d")).read_text().replace("\\\n", " ")
        files = set(shlex.split(deps)[1:])
        require(str(HERE / "ilp32_abi.h") in files and files <= allowed,
                f"missing or unexpected header in {name}")
    link = [tools / "ld.lld", "-static", "-e", "_start", "-m", TARGETS[isa]["emulation"]]
    objects = ["lib/crt1.o", "lib/crti.o", "ilp32_reference.o", "ilp32_abi.o"]
    control = invoke(folder, "omitted", [*link, "-o", "omitted", *objects, "lib/crtn.o"],
                     expected_exit=1)
    require(all(b"undefined symbol: " + symbol in control.stderr
                for symbol in (b"setjmp", b"longjmp", b"__libc_start_main"))
            and not (folder / "omitted").exists(), "missing-provider control failed")
    invoke(folder, "link", [*link, "-Map=guest.map", "--why-extract=why.tsv", "-o", "guest",
                            *objects, "lib/libc.a", "lib/crtn.o"])
    guest = folder / "guest"
    elf = validate_elf(guest.read_bytes(), isa)
    attributes = invoke(folder, "inspect", [tools / "llvm-readelf", "-h", "-l", "-A", "-s", guest])
    if isa == "armv7":
        for field, value in (("CPU_arch", "ARM v7"), ("FP_arch", "VFPv3-D16"),
                             ("ABI_VFP_args", "AAPCS VFP")):
            require(re.search(rf"TagName: {field}\s+Description: {value}\s",
                              attributes.stdout.decode()), f"missing {field}")
    archive = (folder / "why.tsv").read_text().splitlines()
    for symbol in ("setjmp", "longjmp", "memcpy", "modf", "copysign", "read", "write"):
        require(any(line.endswith(f"\tlib/libc.a({symbol}.lo)\t{symbol}") for line in archive),
                f"missing upstream provider for {symbol}")
    return {"elf": elf, "image": musl.info(guest),
            "build_evidence": [musl.info(p) for p in sorted(folder.iterdir()) if p.is_file() and p != guest]}


def run_guest(folder, runners, isa, image, name, case):
    spec = TARGETS[isa]
    runner, guest = runners / spec["runner"], folder / "guest"
    require(musl.info(runner)["sha256"] == spec["runner_sha256"], f"mismatched {isa} runner")
    require(musl.info(guest) == image, "image changed after inspection")
    validate_elf(guest.read_bytes(), isa)
    data, status, expected = case
    result = invoke(folder, name, [runner, "-cpu", spec["cpu"], guest], stdin=data, guest=True)
    require((result.returncode, result.stdout, result.stderr) == (status, expected, b""),
            f"{isa} {name} exit, output or stderr mismatch in {folder}")
    return musl.info(folder / (name + ".json"))


def check_tools(folder, args):
    pins = {}
    runners = {spec["runner"]: spec["runner_sha256"] for spec in TARGETS.values()}
    for name, expected in {**LLVM, **runners}.items():
        binary = (args.llvm_bin if name in LLVM else args.qemu_bin) / name
        pin = musl.info(binary)
        require(pin["sha256"] == expected, f"unexpected tool bytes for {name}")
        version = invoke(folder, name, [binary, "--version"]).stdout.decode()
        pins[name] = dict(pin, invoked_path=str(binary), version=version)
    return pins


def compare(report, args):
    out = args.out
    require(platform.system() == "Linux" and platform.machine() == "x86_64",
            "this pinned toolchain requires x86-64 Linux")
    cpu = re.search(r"^model name\s*:\s*(.+)$", Path("/proc/cpuinfo").read_text(), re.M)
    require(cpu, "host CPU model unavailable")
    report["host"] = {"isa": platform.machine(), "kernel": platform.release(), "cpu": cpu[1]}
    report["tools"] = check_tools(out, args)
    scripts = [Path(__file__), Path(musl.__file__), HERE / "ilp32_abi.h",
               HERE / "ilp32_abi.c", HERE / "ilp32_reference.c"]
    report["workload"] = [musl.info(path) for path in scripts]
    original = musl.identity(args.source)
    report["source_revision"] = original["revision"]
    report["expectations"] = {}
    for name, (data, status, expected) in cases().items():
        path = out / (name + ".expected")
        path.write_bytes(expected)
        report["expectations"][name] = {"stdin_hex": data.hex(), "exit_code": status,
                                        "stdout": musl.info(path), "stderr_hex": ""}
    for isa, spec in TARGETS.items():
        lane = report["lanes"][isa] = {"execution": "qemu-linux-user", "cpu": spec["cpu"],
                                       "runner": spec["runner"], "images": {}}
        try:
            root = getattr(args, isa)
            lane.update(capture(root, original, isa))
            for opt in ("O0", "O2"):
                folder = out / isa / opt
                folder.mkdir(parents=True)
                for rel in INPUTS:
                    path = folder / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes((root / "build" / rel).read_bytes())
                inputs(folder, isa)
                image = lane["images"][opt] = build_guest(folder, args.llvm_bin, original, isa, opt)
                image["runs"] = {}
                for name, case in cases().items():
                    image["runs"][name] = run_guest(folder, args.qemu_bin, isa, image["image"], name, case)
        except ERRORS as exc:
            report["failures"].append(f"{isa}: {exc}")
    require([musl.info(path) for path in scripts] == report["workload"]
            and original == musl.identity(args.source), "source changed during comparison")
    for pin in report["tools"].values():
        require(musl.info(Path(pin["invoked_path"]))["sha256"] == pin["sha256"], "tool changed")
    if not report["failures"]:
        require(set(report["lanes"]) == {"i686", "armv7"} and SEEDS,
                "expected both ILP32 lanes with nonempty inputs")
        report["matched_original_records"] = len(SEEDS)
        report["matched"] = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "llvm-bin", "qemu-bin", "out", *TARGETS):
        parser.add_argument("--" + arg, type=lambda value: Path(value).resolve(), required=True,
                            help="original recipe run directory" if arg in TARGETS else None)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("--out must name a new directory")
    args.out.mkdir(parents=True)
    report = {"schema": "ocore-musl-ilp32-original-reference-v1",
              "scope": "Hosted original static musl ABI diagnostic under QEMU Linux user emulation",
              "matched": False, "lanes": {}, "failures": [], "runtime_accepted": False,
              "source_assembly_lowered": False, "whole_provider_ocore_complete": False,
              "native_execution_qualified": False, "all_isa_identity_qualified": False,
              "ocore_targets_implemented": False, "dependency_closure_complete": False}
    try:
        compare(report, args)
    except ERRORS as exc:
        report["failures"].append(str(exc))
    finally:
        musl.write(args.out / "report.json", report)
    print(json.dumps({key: report[key] for key in ("scope", "matched", "failures")}))
    return 0 if report["matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
