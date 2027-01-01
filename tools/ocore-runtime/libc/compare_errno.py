#!/usr/bin/env python3
"""Run the original static musl __errno_location in two isolated Linux threads.

Use trusted inputs. Requires the pinned Linux x86-64 Clang SDK, QEMU user binaries and unchanged
musl checkout, plus its static capture builds under BUILD_ROOT/ISA/build.
SAMPLES contains ISA.ll, ISA.mir, ISA.verification.json, ISA.o. The compiler
must import the unchanged capture from SAMPLES/ISA.ll so the module name
identifies the correct input. Provide --llvm-library for reimport and the
pinned --ocorec for rechecking receipts and object bytes. --reference-only is a
separate harness test that reads only the captured IR from SAMPLES.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PINS = HERE / "errno_pins.json"
PROBE = HERE / "errno_probe.c"
SOURCE = "src/errno/__errno_location.c"
LLVM_SHA256 = "ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09"
ORIGINAL = "obj/src/errno/__errno_location.lo"
MACHINE = {"x86_64": 62, "aarch64": 183, "riscv64": 243}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(path):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON field")
        return obj

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def pin(path, expected=None):
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(1048576):
            h.update(block)
    value = h.hexdigest()
    require(expected is None or expected == value, f"changed {path}")
    return value


def write(path, obj):
    with path.open("x") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def elf(path, isa, kind):
    with path.open("rb") as stream:
        h = stream.read(20)
    require(
        h[:7] == b"\x7fELF\2\1\1" and struct.unpack("<HH", h[16:]) == (kind, MACHINE[isa]),
        f"wrong ELF type or target for {isa}",
    )


def command(args, tag, argv, exit_code=0, *, notice=b""):
    # Keep complete raw commands and streams, including a failed control.
    log = args.output / tag
    cmd = list(map(str, argv))
    write(log.with_suffix(".argv.json"), cmd)
    result = subprocess.run(cmd, capture_output=True, cwd=args.output, env=args.env, timeout=20)
    log.with_suffix(".stdout").write_bytes(result.stdout)
    log.with_suffix(".stderr").write_bytes(result.stderr)
    log.with_suffix(".status").write_text(f"{result.returncode}\n")
    require(result.returncode == exit_code, f"{tag}: exit {result.returncode}, expected {exit_code}")
    require(result.stderr == notice, f"{tag}: unexpected diagnostics")
    return result.stdout


def inputs(args):
    src = args.source
    locked = read(PINS)
    require(set(locked["lanes"]) == set(MACHINE), "incomplete target pins")
    require(pin(PROBE) == locked["probe_sha256"], "different probe")
    git = ["git", "-C", str(src)]
    require(
        subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip() == locked["musl_commit"]
        and not subprocess.check_output(git + ["status", "--porcelain"]),
        "musl revision or working tree changed",
    )
    digests = {
        "script": pin(Path(__file__)),
        "pins": pin(PINS),
        "probe": pin(PROBE),
        "source": pin(src / SOURCE, locked["source_sha256"]),
        "python": pin(Path(sys.executable)),
        "sdk": {k: pin(args.llvm_bin / k, v) for k, v in locked["llvm"].items()},
        "musl_commit": locked["musl_commit"],
        "lanes": {},
    }
    if not args.reference_only:
        digests["ocorec"] = pin(args.ocorec, args.ocorec_sha256)
        digests["llvm_library"] = pin(args.llvm_library, LLVM_SHA256)
        digests["import_python"] = pin(Path(shutil.which("python3", path=args.env["PATH"])))
    for isa, target in locked["lanes"].items():
        build = args.build_root / isa / "build"
        files = {k: pin(build / k, v) for k, v in target["build"].items()}
        if isa != "x86_64":
            files["qemu"] = pin(args.qemu_bin / ("qemu-" + isa), target["qemu_sha256"])
        sample = args.samples / isa
        llvm = sample.with_suffix(".ll")
        # Only two path-bearing identifiers vary across clean checkout roots.
        # Preserve complete bytes and require the original object digest below.
        first, second, body = llvm.read_bytes().split(b"\n", 2)
        name = first[len(b"; ModuleID = '") : -1]
        require(
            first == b"; ModuleID = '" + name + b"'"
            and second == b'source_filename = "' + name + b'"'
            and name.endswith(("/" + SOURCE).encode())
            and hashlib.sha256(body).hexdigest() == target["ir_body_sha256"],
            "unexpected original IR or source",
        )
        files["llvm_ir"] = pin(llvm)
        if not args.reference_only:
            for ext in (".mir", ".verification.json", ".o"):
                files[ext] = pin(sample.with_suffix(ext))
        digests["lanes"][isa] = files
    return digests


def emit(args, isa, work, prefix, kind, arguments, path):
    command(
        args,
        work / kind,
        [*prefix, "--target", isa + "-unknown-none", *arguments, "-o", path],
        notice=f"ocorec: wrote {path}\n".encode(),
    )


def check_thread_requirement(isa, proof):
    """The test harness supplies the state required by this one original read."""
    location, width = {"x86_64": ("fs:0", 8), "aarch64": ("tpidr_el0", 0), "riscv64": ("tp", 0)}[isa]
    obligation = dict(
        schema="ocore.linux-thread-reads/v1",
        architecture=isa,
        execution_environment="linux_compatible_user_process_v1",
        privilege="user_mode_only",
        tls_profile="linux_elf_static_nonpreemptive_v1",
        location=location,
        stable_thread_pointer_required=True,
        readable_self_word_bytes=width,
        sites=[dict(site=dict(function="__errno_location", block=0, source_instruction=0), result=0)],
        provider_qualified=False,
    )
    require(
        proof["platform_resource_closure_complete"] is False
        and json.dumps(proof["required_platform_interfaces"], sort_keys=True)
        == json.dumps([obligation], sort_keys=True),
        "unexpected platform obligations",
    )


def owned(args, isa, work):
    candidate = args.samples / isa
    module = candidate.with_suffix(".mir")
    m = read(module)
    target = m["target"]
    require(
        m["provenance"]["input_sha256"] == pin(candidate.with_suffix(".ll"))
        and target["triple"] == f"{isa}-unknown-linux-musl"
        and target["pointer_bits"] == 64
        and target["little_endian"] is True
        and target["tls_profile"] == "linux_elf_static_nonpreemptive_v1"
        and target["strict_fp_profile"] == "integer_only_v1",
        "different original or target profile",
    )
    (fn,) = m["functions"]
    (alias,) = m["aliases"]
    operations = [i["operation"]["op"] for b in fn["blocks"] for i in b["instructions"]]
    require(
        fn["name"] == "__errno_location"
        and not m["globals"]
        and alias["name"] == "___errno_location"
        and alias["aliasee"] == fn["name"]
        and alias["linkage"] == "weak"
        and alias["visibility"] == "hidden"
        and operations == ["linux_thread_read", *([] if isa == "x86_64" else ["binary"]), "cast", "gep"],
        "different __errno_location body or weak alias",
    )
    receipt = work / "verified.json"
    obj = work / "owned.o"
    common = [args.ocorec, module, "--input-kind", "native-ir"]
    # Reproduce the MIR from the identical original IR via the compiler's importer.
    rebuilt = work / "imported.mir"
    canonical = work / "supplied.mir"
    options = [
        "--emit",
        "mir",
        "--tls-profile",
        "linux-elf-static-nonpreemptive-v1",
        "--llvm-library",
        args.llvm_library,
        "--llvm-sha256",
        LLVM_SHA256,
    ]
    emit(
        args,
        isa,
        work,
        [args.ocorec, candidate.with_suffix(".ll"), "--input-kind", "llvm-ir"],
        "import",
        options,
        rebuilt,
    )
    emit(args, isa, work, common, "canonicalize", ["--emit", "mir"], canonical)
    a, b = read(rebuilt), read(canonical)
    # Module names come from invocation paths. Compare every other canonical field.
    require(
        Path(a.pop("name")).name == Path(b.pop("name")).name == isa + ".ll"
        and json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True),
        "changed MIR on source replay",
    )
    command(args, work / "verify", [*common, "--verify-native", "--receipt", receipt])
    proof = read(receipt)
    check_thread_requirement(isa, proof)
    require(
        proof["module_sha256"] == pin(module)
        and proof["verified"] is True
        and proof["scope"] == "structural_ir_verification"
        and all(proof["target"][k] == v for k, v in target.items())
        and pin(receipt) == pin(candidate.with_suffix(".verification.json")),
        "verification receipt drift",
    )
    emit(args, isa, work, common, "emit", ["--emit", "obj"], obj)
    require(pin(obj) == pin(candidate.with_suffix(".o")), "O-core object does not match re-emission")
    return obj


def bindings(symbols):
    rows = [line.split() for line in symbols.decode().splitlines()]
    (main,) = [r for r in rows if r and r[-1] == "__errno_location"]
    (alias,) = [r for r in rows if r and r[-1] == "___errno_location"]
    require(
        main[3:6] == ["FUNC", "GLOBAL", "DEFAULT"]
        and alias[3:6] == ["FUNC", "WEAK", "HIDDEN"]
        and main[1:3] == alias[1:3]
        and main[6] == alias[6]
        and main[6].isdigit()
        and int(main[2]) > 0,
        "unexpected original or alias binding",
    )


def expected(isa, seed):
    # Signed distance from TP, offsetof(errno_val), original, updated, peer, final.
    offsets = (52, 52) if isa == "x86_64" else (-164, 36)
    return struct.pack("<12i", *offsets, -1703, 80807, seed, 80807, *offsets, seed, -55191, 80807, -55191)


def observe(args, isa, binary, work):
    elf(binary, isa, 2)
    headers = command(args, work / "segments", [args.llvm_bin / "llvm-readelf", "-l", binary])
    require(b"INTERP" not in headers and b"DYNAMIC" not in headers, "expected static freestanding executable")
    if isa == "x86_64":
        require(platform.machine() == isa and sys.platform == "linux", "wrong native host")
        prefix = []
    else:
        prefix = [args.qemu_bin / ("qemu-" + isa), "-cpu", "max"]
    results = {}
    for argc, (case, code) in enumerate(
        (("original", 0), ("shared-tp", 42), ("changed-value", 0), ("bad-tp", 42))
    ):
        args.report["execution_attempts"].append([isa, work.name, case])
        out = command(args, work / case, [*prefix, binary] + ["control"] * argc, code)
        args.report["target_program_executed"] = True
        want = expected(isa, 4492 if case == "changed-value" else 4491) if code == 0 else b""
        require(out == want, f"{isa} {case}: wrong thread identity, offset or value")
        require((out == expected(isa, 4491)) == (case == "original"), "control indistinguishable")
        results[case] = {"exit": code, "output": list(struct.unpack("<12i", out)) if out else []}
    return results


def lane(args, isa, work, files):
    work.mkdir()
    build = args.build_root / isa / "build"
    cc = [args.llvm_bin / "clang", "--target=" + isa + "-unknown-linux-musl"]
    if isa == "riscv64":
        cc += ["-march=rv64gc", "-mabi=lp64d"]
    cc += [
        "-O2",
        "-fPIC",
        "-ffreestanding",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-c",
    ]
    ref = work / "reference.o"
    command(args, work / "lower", [*cc, "-x", "ir", args.samples / (isa + ".ll"), "-o", ref])
    require(pin(ref) == files[ORIGINAL], "Clang output differs from original build")
    probe = work / "probe.o"
    src = args.source
    includes = [
        src / "arch" / isa,
        src / "arch/generic",
        build / "obj/src/internal",
        src / "src/include",
        src / "src/internal",
        build / "obj/include",
        src / "include",
    ]
    command(
        args,
        work / "compile",
        [
            *cc,
            "-std=c11",
            "-fno-stack-protector",
            "-nostdinc",
            *("-I" + str(x) for x in includes),
            "-Wall",
            "-Werror",
            PROBE,
            "-o",
            probe,
        ],
    )
    support = build / "obj/src/thread" / isa
    common = [probe, support / "__set_thread_area.lo", support / "clone.lo"]
    objects = {"reference": ref}
    if not args.reference_only:
        objects["owned"] = owned(args, isa, work)
    results = {}
    for role, obj in objects.items():
        case = work / role
        case.mkdir()
        binary = case / "guest"
        for path in (obj, *common):
            elf(path, isa, 1)
        bindings(command(args, case / "symbols", [args.llvm_bin / "llvm-readelf", "-Ws", obj]))
        command(
            args,
            case / "link",
            [
                args.llvm_bin / "ld.lld",
                "-static",
                "--no-relax",
                "-z",
                "noexecstack",
                "-e",
                "_start",
                probe,
                obj,
                *common[1:],
                "-o",
                binary,
            ],
        )
        results[role] = {
            "object_sha256": pin(obj),
            "binary_sha256": pin(binary),
            "runs": observe(args, isa, binary, case),
        }
    if not args.reference_only:
        require(results["owned"]["runs"] == results["reference"]["runs"], "different results")
    return dict(
        execution="native subprocess" if isa == "x86_64" else "QEMU user -cpu max",
        probe_sha256=pin(probe),
        results=results,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("source", "build-root", "samples", "llvm-bin", "qemu-bin", "output"):
        parser.add_argument("--" + option, required=True, type=lambda x: Path(x).resolve())
    parser.add_argument("--ocorec", type=lambda x: Path(x).resolve())
    parser.add_argument("--ocorec-sha256")
    parser.add_argument("--llvm-library", type=lambda x: Path(x).resolve())
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    if args.reference_only:
        require(
            not (args.ocorec or args.ocorec_sha256 or args.llvm_library), "compiler given for reference-only run"
        )
    else:
        require(
            args.ocorec and args.ocorec_sha256 and args.llvm_library, "provide a pinned ocorec and LLVM library"
        )
    require(sys.platform == "linux" and platform.machine() == "x86_64", "requires x86-64 Linux host")
    args.output.mkdir(parents=True, exist_ok=False)
    cpu = next(
        line.split(":", 1)[1].strip()
        for line in Path("/proc/cpuinfo").read_text().splitlines()
        if line.startswith("model name")
    )
    args.env = {"PATH": str(args.llvm_bin) + os.pathsep + os.environ["PATH"], "LC_ALL": "C"}
    if "LD_LIBRARY_PATH" in os.environ:
        args.env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    args.report = report = dict(
        execution_attempts=[],
        schema="ostadix.musl-errno-thread-probe/v1",
        status="INCOMPLETE",
        host=dict(cpu=cpu, kernel=platform.release(), isa=platform.machine()),
        target_program_executed=False,
        runtime_accepted=False,
        complete_provider=False,
        scope="One original C module with harness-supplied Linux thread state. Original musl assembly supplies thread setup and clone.",
        lanes={},
    )
    write(args.output / "invocation.json", sys.argv)
    try:
        report["inputs"] = inputs(args)
        for isa in MACHINE:
            report["lanes"][isa] = lane(args, isa, args.output / isa, report["inputs"]["lanes"][isa])
            print(isa, report["lanes"][isa]["execution"], "OK", flush=True)
        require(inputs(args) == report["inputs"], "tools or sources changed")
        for role in ("reference",) if args.reference_only else ("reference", "owned"):
            # Both offsets are architecture-specific, already checked per lane.
            values = [x["results"][role]["runs"]["original"]["output"] for x in report["lanes"].values()]
            observations = [r[2:6] + r[8:12] for r in values]
            require(
                len(observations) == 3 and all(obs == observations[0] for obs in observations),
                "ISA value mismatch",
            )
        report["status"] = "REFERENCE_ONLY" if args.reference_only else "MODULE_MATCH"
    finally:
        write(args.output / "report.json", report)
    print(report["status"])


if __name__ == "__main__":
    main()
