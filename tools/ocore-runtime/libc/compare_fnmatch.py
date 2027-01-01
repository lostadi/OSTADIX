#!/usr/bin/env python3
"""Compare an original musl fnmatch object and its O-core translation in two locales.

Use trusted x86-64 Linux inputs and the pinned Clang SDK and QEMU user
tools. BUILD_ROOT/ISA/build holds each unchanged static musl capture.
This diagnostic links original musl startup, libc and thread providers.
"""

from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from compare_errno import LLVM_SHA256, MACHINE, command, elf, emit, pin, read, require, write
from fnmatch_cases import cases, compare, payload

PINS = HERE / "fnmatch_pins.json"
PROBE = HERE / "fnmatch_probe.c"
SOURCE = "src/regex/fnmatch.c"
MEMBERS = {
    "iswctype": "iswctype.lo",
    "wctype": "iswctype.lo",
    "mbtowc": "mbtowc.lo",
    "towlower": "towctrans.lo",
    "towupper": "towctrans.lo",
    "memcpy": "memcpy.lo",
    "strnlen": "strnlen.lo",
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inputs(args):
    pins = read(PINS)
    require(set(pins["lanes"]) == set(MACHINE), "incomplete target pins")
    git = ["git", "-C", args.source]
    require(
        subprocess.check_output(git + ["rev-parse", "HEAD"], text=True).strip() == pins["musl_commit"]
        and not subprocess.check_output(git + ["status", "--porcelain"]),
        "musl checkout changed",
    )
    for name, sha in pins["sdk"].items():
        pin(args.llvm_bin / name, sha)
    pin(args.source / SOURCE, pins["source"])
    pin(PROBE, pins["probe"])
    for isa, lane in pins["lanes"].items():
        for name, sha in lane["build"].items():
            pin(args.build_root / isa / "build" / name, sha)
        if isa != "x86_64":
            pin(args.qemu_bin / ("qemu-" + isa), lane["qemu"])
    return dict(
        pins_sha256=pin(PINS),
        script=pin(Path(__file__)),
        cases=pin(HERE / "fnmatch_cases.py"),
        shared=pin(HERE / "compare_errno.py"),
        source=pins["source"],
        musl_commit=pins["musl_commit"],
        python=pin(Path(sys.executable)),
        import_python=pin(Path(shutil.which("python3", path=args.env["PATH"]))),
        ocorec=pin(args.ocorec, args.ocorec_sha256),
        llvm_library=pin(args.llvm_library, LLVM_SHA256),
        reader=pin(args.reader_root / "source_inventory.py"),
    )


def compile_unit(args, isa, work, build, source, original_sha256, body_sha256):
    # Repeat both original compilation paths. Matching the object from the
    # build also catches codegen drift not visible in textual LLVM IR.
    src = args.source
    cc = [args.llvm_bin / "clang", "--target=" + isa + "-unknown-linux-musl"]
    if isa == "riscv64":
        cc += ["-march=rv64gc", "-mabi=lp64d"]
    includes = [
        src / "arch" / isa,
        src / "arch/generic",
        build / "obj/src/internal",
        src / "src/include",
        src / "src/internal",
        build / "obj/include",
        src / "include",
    ]
    flags = [
        *cc,
        "-std=c99",
        "-nostdinc",
        "-ffreestanding",
        "-fexcess-precision=standard",
        "-frounding-math",
        "-fno-strict-aliasing",
        "-Wa,--noexecstack",
        "-D_XOPEN_SOURCE=700",
        *("-I" + str(p) for p in includes),
        "-O2",
        "-fno-align-functions",
        "-pipe",
        "-fomit-frame-pointer",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-ffunction-sections",
        "-fdata-sections",
        "-w",
        "-fPIC",
        *(["-O3"] if source.startswith("src/string/") else []),
        *(["-fno-stack-protector"] if source == "src/string/memcpy.c" else []),
        src / source,
    ]
    original, ir = work / "reference.o", work / Path(source).with_suffix(".ll").name
    command(args, work / "compile", [*flags, "-c", "-o", original])
    pin(original, original_sha256)
    command(args, work / "capture", [*flags, "-S", "-emit-llvm", "-o", ir])
    # Clang puts the checkout path in the first two lines. Bind the rest byte for byte.
    ident, filename, body = ir.read_bytes().split(b"\n", 2)
    require(
        ident == f"; ModuleID = '{src / source}'".encode()
        and filename == f'source_filename = "{src / source}"'.encode()
        and digest(body) == body_sha256,
        "original IR drift",
    )
    return original, ir, cc


def reference(args, isa, work, build, pins):
    original, ir, cc = compile_unit(
        args, isa, work, build, SOURCE, pins["build"]["obj/src/regex/fnmatch.lo"], pins["ir_body"]
    )
    probe = work / "probe.o"
    command(
        args,
        work / "harness",
        [
            *cc,
            "-std=c11",
            "-O2",
            "-nostdinc",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-I" + str(build / "install/include"),
            "-Wall",
            "-Werror",
            "-c",
            PROBE,
            "-o",
            probe,
        ],
    )
    pin(probe, pins["probe_object"])
    archive = work / "providers.a"
    shutil.copyfile(build / "lib/libc.a", archive)
    command(args, work / "remove", [args.llvm_bin / "llvm-ar", "d", archive, "fnmatch.lo"])
    pin(archive, pins["provider_archive"])
    return original, ir, probe, archive


def fnmatch_site(isa, module):
    target = module["target"]
    functions = {f["name"]: f for f in module["functions"]}
    expected = {"fnmatch", "fnmatch_internal", "pat_next", "str_next", "match_bracket"}
    require(
        len(functions) == len(module["functions"])
        and {name for name, f in functions.items() if f["blocks"]} == expected
        and set(functions) == expected | MEMBERS.keys() | {"llvm.lifetime.start.p0", "llvm.lifetime.end.p0"}
        and not module["globals"]
        and not module["aliases"],
        "changed function inventory",
    )
    fn = functions["fnmatch_internal"]
    require(
        fn["linkage"] == "internal"
        and fn["signature"]["abi"] == "fastcc"
        and target["tls_profile"] == "linux_elf_static_nonpreemptive_v1"
        and target["triple"] == isa + "-unknown-linux-musl"
        and target["strict_fp_profile"] == "integer_only_v1",
        "wrong thread-read helper or ABI",
    )
    block, result = (27, 86) if isa == "riscv64" else (28, 87)
    return (fn["name"], block, 0, result)


def check_thread(isa, module, proof, mir_sha256, source=SOURCE):
    target = module["target"]
    functions = {f["name"]: f for f in module["functions"]}
    require(
        len(functions) == len(module["functions"])
        and target["tls_profile"] == "linux_elf_static_nonpreemptive_v1"
        and target["triple"] == isa + "-unknown-linux-musl"
        and target["little_endian"] is True
        and target["pointer_bits"] == 64
        and target.get("abi") == ("lp64d" if isa == "riscv64" else None),
        "unexpected module identity or ABI",
    )
    sites = {
        "src/errno/__errno_location.c": ("__errno_location", 0, 0, 0),
        "src/multibyte/mbtowc.c": ("mbtowc", 6, 0, 11),
    }
    required = fnmatch_site(isa, module) if source == SOURCE else sites.get(source)
    reads = [
        (function["name"], b["id"], index, op["result"]["id"])
        for function in functions.values()
        for b in function["blocks"]
        for index, op in enumerate(b["instructions"])
        if op["operation"]["op"] == "linux_thread_read"
    ]
    require(reads == ([required] if required else []), "unexpected thread reads")
    expected = None
    if required:
        function, block, index, result = required
        site = dict(function=function, block=block, source_instruction=index)
        location = {"x86_64": "fs:0", "aarch64": "tpidr_el0", "riscv64": "tp"}[isa]
        expected = dict(
            schema="ocore.linux-thread-reads/v1",
            architecture=isa,
            execution_environment="linux_compatible_user_process_v1",
            privilege="user_mode_only",
            tls_profile=target["tls_profile"],
            location=location,
            stable_thread_pointer_required=True,
            readable_self_word_bytes=8 if isa == "x86_64" else 0,
            sites=[dict(site=site, result=result)],
            provider_qualified=False,
        )
    receipt = dict(
        format="ocore-native-verification-v1",
        verifier="ocore-native-v1",
        verified=True,
        scope="structural_ir_verification",
        module_sha256=mir_sha256,
        target=target,
        functions=[
            dict(
                name=f["name"],
                definition=bool(f["blocks"]),
                managed_method=f["managed_method"],
                intrinsic=f["intrinsic"],
            )
            for f in functions.values()
        ],
        global_count=len(module["globals"]),
    )
    if expected:
        receipt.update(platform_resource_closure_complete=False, required_platform_interfaces=[expected])
    require(
        json.dumps(proof, sort_keys=True) == json.dumps(receipt, sort_keys=True),
        "unexpected verification or provider obligation",
    )
    return expected


def translate(args, isa, work, ir, source=SOURCE):
    import source_inventory as reader

    require(
        Path(reader.__file__).resolve() == args.reader_root / "source_inventory.py", "wrong source reader"
    )
    mir = work / "module.mir"
    emit(
        args,
        isa,
        work,
        [args.ocorec, ir, "--input-kind", "llvm-ir"],
        "import",
        [
            "--emit",
            "mir",
            "--tls-profile",
            "linux-elf-static-nonpreemptive-v1",
            "--llvm-library",
            args.llvm_library,
            "--llvm-sha256",
            LLVM_SHA256,
        ],
        mir,
    )
    common = [args.ocorec, mir, "--input-kind", "native-ir"]
    receipt = work / "verification.json"
    command(args, work / "verify", [*common, "--verify-native", "--receipt", receipt])
    module, proof = read(mir), read(receipt)
    require(module["provenance"]["input_sha256"] == pin(ir), "stale source")
    obligation = check_thread(isa, module, proof, pin(mir), source)
    inventory = reader.Reader(args.llvm_library, LLVM_SHA256).read(ir)
    write(work / "inventory.json", inventory)
    write(work / "preservation.json", reader.check_inventory(inventory, module))
    obj = work / "owned.o"
    emit(args, isa, work, common, "emit", ["--emit", "obj"], obj)
    return obj, dict(
        mir=pin(mir),
        verification=pin(receipt),
        inventory=pin(work / "inventory.json"),
        preservation=pin(work / "preservation.json"),
        thread_requirement=obligation,
    )


def check_map(text, obj, archive, replacements=None):
    direct = {
        s: replacements[m] if replacements and m in replacements else f"{archive}({m})"
        for s, m in MEMBERS.items()
    }
    symbols = {"fnmatch": str(obj), **{s: str(p) for s, p in direct.items()}}
    for name, owner in symbols.items():
        actual = [r[1] for line in text.splitlines() if len(r := line.split(None, 1)) == 2 and r[0] == name]
        require(actual == [owner], f"unexpected provider for {name}")
    return {
        "fnmatch": obj.name,
        **{s: "ocore/" + m if replacements and m in replacements else m for s, m in MEMBERS.items()},
    }


def link(args, work, isa, build, obj, probe, archive, replacements=None):
    replacements = replacements or {}
    work.mkdir()
    for path in (probe, obj):
        elf(path, isa, 1)
    for name, flag, want in (
        ("exports", "--defined-only", ["fnmatch"]),
        ("imports", "--undefined-only", sorted(MEMBERS)),
    ):
        symbols = command(
            args,
            work / name,
            [args.llvm_bin / "llvm-nm", flag, "--extern-only", "--format=just-symbols", obj],
        )
        require(sorted(symbols.decode().splitlines()) == want, f"unexpected {name}")
    binary = work / "guest"
    link_map, used = work / "link.map", work / "extracted.tsv"
    lib = build / "lib"
    command(
        args,
        work / "link",
        [
            args.llvm_bin / "ld.lld",
            "-static",
            "--no-relax",
            "-z",
            "noexecstack",
            "-e",
            "_start",
            "--cref",
            "--Map=" + str(link_map),
            "--why-extract=" + str(used),
            lib / "crt1.o",
            lib / "crti.o",
            probe,
            obj,
            *replacements.values(),
            archive,
            lib / "crtn.o",
            "-o",
            binary,
        ],
    )
    providers = check_map(link_map.read_text(), obj, archive, replacements)
    rows = [line.split("\t") for line in used.read_text().splitlines()]
    require(rows[0] == ["reference", "extracted", "symbol"], "missing archive map")
    members = []
    for _, path, _ in rows[1:]:
        require(path.startswith(str(archive) + "(") and path.endswith(")"), "foreign provider")
        members.append(path[len(str(archive)) + 1 : -1])
    require(
        "fnmatch.lo" not in members and set(MEMBERS.values()) <= set(members) | replacements.keys(),
        "missing or substituted providers",
    )
    elf(binary, isa, 2)
    headers = command(args, work / "segments", [args.llvm_bin / "llvm-readelf", "-l", binary])
    require(b"INTERP" not in headers and b"DYNAMIC" not in headers, "dynamic dependency")
    return binary, dict(
        providers=providers,
        members=sorted(members),
        object=pin(obj),
        binary=pin(binary),
        map_sha256=pin(link_map),
        extraction_sha256=pin(used),
    )


def check_wrong_locale(rows, output, good):
    # The guest still exits 0. Both its rows must be the C row from the normal run.
    expected = b"".join(good[i : i + 8] * 2 for i in range(0, len(good), 16))
    require(output == expected and good != expected, "wrong-locale control failed")
    try:
        compare(rows, output, good)
    except ValueError:
        return
    raise ValueError("oracle accepted the wrong locale")


def observe(args, isa, work, guest, rows, wire, previous):
    elf(guest, isa, 2)
    if isa == "x86_64":
        require(platform.machine() == isa and sys.platform == "linux", "wrong native host")
        prefix = []
    else:
        prefix = [args.qemu_bin / ("qemu-" + isa), "-cpu", "max"]

    def run(case, extra, data, code):
        cmd = list(map(str, [*prefix, guest, *extra]))
        write(work / (case + ".argv.json"), cmd)
        result = subprocess.run(cmd, capture_output=True, input=data, env=args.env, timeout=45, cwd=work)
        (work / (case + ".stdout")).write_bytes(result.stdout)
        (work / (case + ".stderr")).write_bytes(result.stderr)
        write(work / (case + ".status.json"), dict(code=result.returncode, input_sha256=digest(data)))
        require(result.returncode == code and not result.stderr, f"{isa} {case} exit or diagnostic mismatch")
        return result.stdout

    actual = run("match", [], wire, 0)
    counts = compare(rows, actual, previous)
    require(digest(actual) == args.pins["reference"], "anchored original output changed")
    wrong = run("wrong-locale", ["--force-c"], wire, 0)
    check_wrong_locale(rows, wrong, actual)
    require(not run("truncated", [], wire[:-1], 13), "partial input accepted")
    return actual, dict(
        counts=counts,
        output=digest(actual),
        wrong_locale=digest(wrong),
        wrong_locale_exit=0,
        wrong_locale_detected=True,
        truncated_exit=13,
    )


def lane(args, isa, rows, wire):
    previous = None
    work = args.output / isa
    work.mkdir()
    build = args.build_root / isa / "build"
    pins = args.pins["lanes"][isa]
    original, ir, probe, archive = reference(args, isa, work, build, pins)
    obj, proof = translate(args, isa, work, ir)
    result = dict(
        execution="native Linux subprocess" if isa == "x86_64" else "QEMU Linux user -cpu max",
        ir=pin(ir),
        proof=proof,
    )
    for label, unit in (("original", original), ("owned", obj)):
        path = work / label
        guest, details = link(args, path, isa, build, unit, probe, archive)
        if label == "owned":
            require(details["members"] == result["original"]["members"], "different provider closure")
        previous, outcome = observe(args, isa, path, guest, rows, wire, previous)
        result[label] = {**details, **outcome}
    if not args.with_providers:
        return result, previous, None

    import fnmatch_providers as providers

    directory = work / "providers"
    trimmed, replacements, graph = providers.build(
        args, isa, directory, archive, build, obj, compile_unit, translate
    )
    pair = directory / "paired"
    guest, details = link(args, pair, isa, build, obj, probe, trimmed, replacements)
    providers.check_programs(graph, archive, trimmed, replacements, work, details, result)
    actual, outcome = observe(args, isa, pair, guest, rows, wire, previous)
    result["with_providers"] = {**details, **outcome, "graph": graph, "archive": pin(trimmed)}
    return result, previous, actual


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "build-root", "llvm-bin", "llvm-library", "qemu-bin", "ocorec", "output"):
        p.add_argument("--" + name, required=True, type=lambda s: Path(s).resolve())
    p.add_argument("--ocorec-sha256", required=True)
    p.add_argument(
        "--with-providers",
        action="store_true",
        help="also lower the original C dependencies of fnmatch and compare a third program",
    )
    p.add_argument(
        "--reader-root",
        type=lambda s: Path(s).resolve(),
        default=HERE.parents[2] / "src/bin/olangc/native_runtime",
        help="trusted directory containing the matching source_inventory.py",
    )
    args = p.parse_args()
    args.output.mkdir(parents=True)
    write(args.output / "invocation.json", sys.argv)
    sys.path.insert(0, str(args.reader_root))
    args.env = {"PATH": str(args.llvm_bin) + os.pathsep + os.environ["PATH"], "LC_ALL": "C"}
    if "LD_LIBRARY_PATH" in os.environ:
        args.env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    report = dict(
        schema="ostadix.musl.fnmatch-comparison/v1",
        status="INCOMPLETE",
        runtime_accepted=False,
        provider_lowered=False,
        lanes={},
    )
    try:
        require(platform.machine() == "x86_64" and sys.platform == "linux", "needs Linux x86-64")
        report["host"] = dict(
            machine=platform.machine(),
            kernel=platform.release(),
            cpu=next(
                s.split(":", 1)[1].strip()
                for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")
            ),
        )
        if args.with_providers:
            import fnmatch_providers as providers

            del report["provider_lowered"]
            report.update(
                schema="ostadix.musl.fnmatch-providers/v1",
                provider_resolution_complete=False,
                provider_inputs=providers.inputs(),
                provider_pairs=[],
                c_providers_lowered=False,
                assembly_lowered=False,
            )
        report["inputs"] = inputs(args)
        args.pins = read(PINS)
        rows = list(cases())
        wire = payload(rows)
        require(digest(wire) == args.pins["corpus"], "changed case set")
        (args.output / "cases.bin").write_bytes(wire)
        owned, paired = {}, {}
        report["owned_pairs"] = []
        for isa in MACHINE:
            report["lanes"][isa], actual, extended = lane(args, isa, rows, wire)
            for other, prior in owned.items():
                compare(rows, actual, prior)
                report["owned_pairs"].append([other, isa])
            owned[isa] = actual
            if args.with_providers:
                for other, prior in paired.items():
                    compare(rows, extended, prior)
                    report["provider_pairs"].append([other, isa])
                paired[isa] = extended
        require(report["inputs"] == inputs(args), "trusted inputs changed")
        if args.with_providers:
            require(report["provider_inputs"] == providers.inputs(), "provider pins or script changed")
            report.update(c_providers_lowered=True, status="MODULE_AND_C_PROVIDERS_MATCH")
        else:
            report["status"] = "MODULE_MATCH"
        print(report["status"], len(rows), "cases per locale, per variant, per ISA")
    finally:
        write(args.output / "report.json", report)


if __name__ == "__main__":
    main()
