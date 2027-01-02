"""Compare scalar trailing-zero lowering and six audited musl object replacements.

Run from the checkout recorded by a complete musl reimport. Supply its full
--run and --audit paths, independent audit and compiler SHA-256 pins, the
original --source, --build-root, LLVM 22 --llvm-bin and a fresh --output.
Requires x86-64 Linux and both QEMU user runners. Only the declared musl
objects are replaced. Each ISA also tests both flags in standalone IR.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import cttz_cases
import compare_errno
from compare_errno import MACHINE, read, require, write
import catgets
from catgets import check, verify_elf, rejects

HERE = Path(__file__).resolve().parent
LOCK = HERE / "cttz_pins.json"
PROBE = HERE / "cttz_probe.c"
SOURCES = {
    "ffs": "src/misc/ffs.c",
    "ffsl": "src/misc/ffsl.c",
    "ffsll": "src/misc/ffsll.c",
    "__qsort_r": "src/stdlib/qsort.c",
    "__libc_realloc": "src/malloc/mallocng/realloc.c",
}
# Bind the exact replacement set. Other rows retain their actual refusal and
# supply only the original reference implementation in both linked images.
SITES = {
    "x86_64": {},
    "aarch64": {"__libc_realloc": (32, 1)},
    "riscv64": {
        "ffs": (32, 1),
        "ffsl": (64, 1),
        "ffsll": (64, 1),
        "__qsort_r": (64, 6),
        "__libc_realloc": (32, 1),
    },
}
WRAPPERS = {f"cttz{bits}{flag}" for bits in (32, 64) for flag in ("false", "true")}
PROVIDERS = {
    "__libc_start_main": "__libc_start_main.lo",
    "__init_tp": "__init_tls.lo",
    "__init_tls": "__init_tls.lo",
    "__set_thread_area": "__set_thread_area.lo",
    "___errno_location": "__errno_location.lo",
    "__libc_malloc_impl": "malloc.lo",
    "__malloc_context": "malloc.lo",
    "__malloc_size_classes": "malloc.lo",
    "free": "free.lo",
    "__libc_free": "free.lo",
    "__mremap": "mremap.lo",
    "write": "write.lo",
    "memcpy": "memcpy.lo",
}


def selected(rows, isa):
    result = {}
    for symbol, source in SOURCES.items():
        [row] = [r for r in rows if r["source"] == source]
        if symbol in SITES[isa]:
            require(
                row["status"] == "VERIFIED" and row.get("preservation", {}).get("status") == "MATCH",
                f"missing verified transfer of {symbol}",
            )
        else:
            require(row["status"] == "IMPORT_REFUSED", f"review new {isa} outcome for {symbol}")
        result[symbol] = row
    return result


def site_check(proof, wanted):
    sites = [
        x["source"]
        for x in proof["mappings"]["intrinsic_sites"]
        if x["source"]["name"].startswith("llvm.cttz.")
    ]
    require(
        sorted((s["name"], s["args"][1]["bits"]) for s in sites) == sorted(wanted),
        "changed cttz widths, flags or site count",
    )


def objects(run, isa, before, audit, build, pins):
    folder = run.args.run / isa
    receipt = read(folder / "summary.json")["receipts"]["sites.jsonl"]
    run.hold(receipt["path"], receipt["sha256"])
    sites = list(check.rows(Path(receipt["path"])))
    rows = selected(list(check.rows(folder / "results.jsonl")), isa)
    files, evidence = {}, {}
    for symbol, row in rows.items():
        unit = folder / row["entry"]
        run.hold(unit / "result.json")
        for artifact in row["artifacts"]:
            run.hold(artifact["path"], artifact["sha256"])
        [site] = [r for r in sites if r["entry"] == row["entry"]]
        inspected = check.row_check(row, site, isa, unit, before["tools"], check.run_profile(before))
        original = catgets.captured(run, build, row, isa, SOURCES[symbol])
        verify_elf(original, isa, 1)
        files[symbol] = {"original": original}
        evidence[symbol] = dict(
            entry=row["entry"],
            source=row["source"],
            status=row["status"],
            source_sha256=row["source_sha256"],
            event_sha256=row["event_sha256"],
            ir_sha256=row["ir"]["sha256"],
            original=run.hold(original, pins["original"][symbol]),
        )
        obj = unit / "module.o"
        matches = [p for p in audit["objects"] if p["path"] == str(obj)]
        if symbol not in SITES[isa]:
            require(
                inspected is None and not matches and not obj.exists(), "unexpected refused object"
            )
            continue
        require(
            matches == [inspected] and not obj.samefile(original),
            "missing, changed or aliased object",
        )
        width, count = SITES[isa][symbol]
        site_check(read(unit / "proof.json"), [(f"llvm.cttz.i{width}", "1")] * count)
        verify_elf(obj, isa, 1)
        files[symbol]["owned"] = obj
        evidence[symbol].update(owned=run.hold(obj, inspected["sha256"]), width=width, sites=count)
    return files, evidence, rows["ffs"]["ir"]


def wrappers(run, work, isa, tools, ir, pins, target):
    llvm_ir = work / "wrappers.ll"
    llvm_ir.write_text(cttz_cases.wrappers(isa, ir["data_layout"], ir["target_triple"]))
    code = {"original": work / "clang.o", "owned": work / "owned.o"}
    cc, llvm = tools[:2]
    trace = dict(source=run.hold(llvm_ir, pins["wrappers"]))
    run.command(
        work / "clang", [run.args.llvm_bin / "clang", *target, "-c", llvm_ir, "-o", code["original"]]
    )
    trace["original"] = run.hold(code["original"], pins["clang"])

    # ocorec reports its destination on stderr. Require that exact acknowledgement.
    def emit(label, args, output):
        tag = work / label
        raw = compare_errno.command(
            SimpleNamespace(output=run.args.output, env=run.env),
            tag,
            [cc["path"], *args, "-o", output],
            notice=f"ocorec: wrote {output}\n".encode(),
        )
        require(not raw, "unexpected compiler output")
        for suffix in (".argv.json", ".stdout", ".stderr", ".status"):
            run.hold(tag.with_suffix(suffix))
        return run.hold(output)

    mir, receipt = work / "module.mir", work / "verification.json"
    triple = isa + "-unknown-none"
    trace["mir"] = emit(
        "import",
        [
            llvm_ir,
            "--input-kind",
            "llvm-ir",
            "--emit",
            "mir",
            "--target",
            triple,
            "--llvm-library",
            llvm["path"],
            "--llvm-sha256",
            llvm["sha256"],
        ],
        mir,
    )
    module = read(mir)
    require(module["provenance"]["input_sha256"] == trace["source"], "wrong wrapper input")
    source = check.reader(llvm["path"], llvm["sha256"]).read(llvm_ir)
    proof = check.independent.check_inventory(source, module)
    site_check(proof, [(f"llvm.cttz.i{n}", flag) for n in (32, 64) for flag in ("0", "1")])
    for name, record in (("proof", proof), ("inventory", source)):
        path = work / (name + ".json")
        write(path, record)
        trace[name] = run.hold(path)
    args = [mir, "--input-kind", "native-ir"]
    run.command(work / "verify", [cc["path"], *args, "--verify-native", "--receipt", receipt])
    check.check_verification(read(receipt), module, trace["mir"])
    trace["verification"] = run.hold(receipt)
    trace["owned"] = emit("object", [*args, "--target", triple, "--emit", "obj"], code["owned"])
    for path in code.values():
        verify_elf(path, isa, 1)
    return code, trace


def compile_probe(run, work, isa, target, owned, pins):
    name = "candidate" if owned else "baseline"
    probe = work / (name + ".o")
    dep = work / (name + ".d")
    run.command(
        work / ("compile-" + name),
        [
            run.args.llvm_bin / "clang",
            *target,
            "-DCANDIDATE=" + str(int(owned)),
            "-Wall",
            "-Werror",
            "-O1",
            "-std=c11",
            "-nostdinc",
            "-ffreestanding",
            "-fno-builtin",
            "-fno-stack-protector",
            "-fno-pie",
            "-fno-pic",
            "-fno-vectorize",
            "-fno-slp-vectorize",
            "-MD",
            "-MT",
            "probe",
            "-MF",
            dep,
            "-c",
            run.args.output / PROBE.name,
            "-o",
            probe,
        ],
    )
    run.hold(dep)
    dependencies = shlex.split(dep.read_text().replace("\\\n", " "))
    require(
        dependencies
        == ["probe:", str(run.args.output / PROBE.name), str(run.args.output / "inputs.inc")],
        "wrong probe source or corpus",
    )
    run.hold(probe, pins[name])
    verify_elf(probe, isa, 1)
    undefined = run.command(
        work / ("symbols-" + name), [run.args.llvm_bin / "llvm-nm", "-u", "-j", probe]
    )
    require(
        sorted(undefined.stdout.decode().splitlines())
        == sorted(set(SOURCES) | WRAPPERS | {"free", "write"}),
        "wrong probe symbol set",
    )
    return probe


def providers(run, work, build, files, pins):
    archive = work / "providers.a"
    shutil.copyfile(build / "lib/libc.a", archive)
    ar = run.args.llvm_bin / "llvm-ar"
    names = []
    for symbol, source in SOURCES.items():
        member = Path(source).stem + ".lo"
        raw = run.command(work / ("extract-" + symbol), [ar, "p", archive, member]).stdout
        require(raw == files[symbol]["original"].read_bytes(), "wrong reference in archive")
        names.append(member)
    # Both the public wrapper and the mallocng body have basename realloc.lo.
    names.append("realloc.lo")
    run.command(work / "trim", [ar, "d", archive, *names])
    members = run.command(work / "members", [ar, "t", archive]).stdout.decode().splitlines()
    require(set(names).isdisjoint(members), "retained fallback definition")
    run.hold(archive, pins["providers"])
    return archive


def inputs(files, isa, owned):
    return {
        name: files[name]["owned" if owned and name in SITES[isa] else "original"] for name in SOURCES
    }


def bindings(mapping, expected):
    current = None
    seen = {}
    for line in mapping.splitlines():
        fields = line.split(None, 4)
        if len(fields) != 5:
            continue
        name = fields[-1]
        if ":(" in name:
            current = name.partition(":(")[0]
        elif name in expected:
            require(name not in seen and current == str(expected[name]), f"wrong symbol owner {name}")
            seen[name] = fields[0]
    require(seen.keys() == expected.keys(), "missing symbols")
    require(seen["__qsort_r"] == seen["qsort_r"], "qsort alias moved")


def checked_image(run, path, image, isa, expected, archive, members):
    tool = run.args.llvm_bin / "llvm-readelf"
    verify_elf(image, isa, 2)
    segments = run.command(path / "segments", [tool, "-l", image]).stdout
    require(b"INTERP" not in segments and b"DYNAMIC" not in segments, "dynamic dependency")
    symbols = run.command(path / "symbols", [tool, "-Ws", image]).stdout.decode()
    und = [s.split()[1:] for s in symbols.splitlines() if "UND" in s.split()]
    require(
        und
        == [
            ["0000000000000000", "0", "NOTYPE", "LOCAL", "DEFAULT", "UND"],
            ["0000000000000000", "0", "NOTYPE", "LOCAL", "HIDDEN", "UND", "_DYNAMIC"],
        ],
        "unexpected unresolved ELF symbol",
    )
    bindings((path / "map").read_text(), expected)
    require(catgets.dependencies(path / "why", archive) == members, "changed provider members")
    run.hold(path / "map")
    run.hold(path / "why")
    return run.hold(image)


def controls(run, work, build, isa, probe, files, code, archive):
    paths = inputs(files, isa, True)
    controls = []
    for name in [*SOURCES, "wrappers"]:
        objects = dict(paths, wrappers=code["owned"])
        objects.pop(name)
        missing = "cttz32false" if name == "wrappers" else name
        catgets.link(
            run, work / ("omit-" + name), build, probe, list(objects.values()), archive, missing
        )
        controls.append("missing " + name)
    alt = work / "no-memcpy.a"
    shutil.copyfile(archive, alt)
    run.command(work / "withdraw", [run.args.llvm_bin / "llvm-ar", "d", alt, "memcpy.lo"])
    run.hold(alt)
    catgets.link(
        run, work / "omit-provider", build, probe, [*paths.values(), code["owned"]], alt, "memcpy"
    )
    controls.append("missing memcpy provider")
    mapping = (work / "candidate-run/map").read_text()
    for name in [*SITES[isa], "cttz32false"]:
        original = code["original"] if name == "cttz32false" else files[name]["original"]
        changed = {"__qsort_r": paths["__qsort_r"], "qsort_r": paths["__qsort_r"], name: original}
        rejects(lambda changed=changed: bindings(mapping, changed))
        controls.append("wrong owner " + name)
    wrong = "aarch64" if isa == "x86_64" else "x86_64"
    rejects(lambda: verify_elf(work / "candidate-run/guest", wrong, 2))
    return [*controls, "wrong ELF machine"]


def lane(run, isa, before, audit, pins, sdk, expected):
    a = run.args
    work = a.output / isa
    work.mkdir()
    build = a.build_root / isa / "build"
    startup = {k: run.hold(build / k, v) for k, v in sdk["build"].items() if k.startswith("lib/")}
    require(
        set(startup) == {"lib/libc.a", "lib/crt1.o", "lib/crti.o", "lib/crtn.o"},
        "missing startup pins",
    )
    runner = []
    if isa != "x86_64":
        tool = os.environ.get("OCORE_TEST_QEMU_" + isa.upper()) or shutil.which("qemu-" + isa)
        require(tool, "missing QEMU user for " + isa)
        qemu = Path(tool).resolve()
        run.hold(qemu, sdk["qemu"])
        runner = [qemu, "-cpu", "cortex-a53" if isa == "aarch64" else "rv64"]
    files, evidence, ir = objects(run, isa, before, audit, build, pins)
    archive = providers(run, work, build, files, pins)
    target = ["--target=" + check.PROFILES[isa]["triple"]]
    if isa == "riscv64":
        target += ["-march=rv64gc", "-mabi=lp64d"]
    code, trace = wrappers(run, work, isa, before["tools"], ir, pins, target)
    results = {}
    for label, mode in [("original", "original"), ("candidate", "owned")]:
        owned = mode == "owned"
        probe = compile_probe(run, work, isa, target, owned, pins)
        path = work / (label + "-run")
        paths = inputs(files, isa, owned)
        guest = catgets.link(run, path, build, probe, [*paths.values(), code[mode]], archive)
        owners = {
            **paths,
            "qsort_r": paths["__qsort_r"],
            "main": probe,
            "_start": build / "lib/crt1.o",
            **{name: code[mode] for name in WRAPPERS},
            **{name: f"{archive}({member})" for name, member in PROVIDERS.items()},
        }
        digest = checked_image(run, path, guest, isa, owners, archive, pins["members"])
        result = run.command(path / "observe", [*runner, guest])
        require(result.stdout == expected, "observable bytes changed for " + label)
        results[label] = dict(
            image=digest,
            probe=run.hold(probe),
            output=run.hold(path / "observe.stdout"),
            exit_code=result.returncode,
            stderr_bytes=len(result.stderr),
            musl_objects_replaced=sorted(SITES[isa]) if owned else [],
        )
    return dict(
        units=evidence,
        wrappers=trace,
        runs=results,
        provider_archive=run.hold(archive),
        provider_inputs=startup,
        provider_members=pins["members"],
        cpu=runner[-1] if runner else platform.machine(),
        execution="QEMU user" if runner else "native Linux",
        qemu_sha256=sdk.get("qemu"),
        negative_controls=controls(run, work, build, isa, probe, files, code, archive),
    )


def compare(a):
    a.output.mkdir(parents=True)
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "requires x86-64 Linux")
    run = catgets.Run(a)
    run.source("start")
    run.hold(LOCK)
    pins = read(LOCK)
    require(pins["musl_commit"] == check.MUSL_COMMIT, "unexpected source revision")
    sdk_file = HERE.parent / "fnmatch_pins.json"
    run.hold(sdk_file, pins["sdk_pins"])
    sdk = read(sdk_file)
    require(
        MACHINE.keys() == sdk["lanes"].keys() == pins["lanes"].keys() == SITES.keys(),
        "changed ISA set",
    )
    require(
        set(sdk["sdk"]) == {"clang", "ld.lld", "llvm-nm", "llvm-readelf", "llvm-ar"},
        "incomplete SDK pins",
    )
    for name, digest in sdk["sdk"].items():
        run.hold(a.llvm_bin / name, digest)
    before, summary, audit = catgets.verified_replay(run)
    require(summary["status"] == "RED", "expected bounded RED inventory")
    argv = before["argv"]
    require(
        argv.count("--source") == 1 and Path(argv[argv.index("--source") + 1]).resolve() == a.source,
        "different musl source checkout",
    )
    run.hold(PROBE, pins["probe_source"])
    observer = a.output / PROBE.name
    shutil.copyfile(PROBE, observer)
    run.hold(observer, pins["probe_source"])
    workload = cttz_cases.fixtures(a.output)
    require(workload == pins["workload"], "different workload or oracle")
    run.hold(a.output / "inputs.inc", workload["corpus_sha256"])
    run.hold(a.output / "expected.bin", workload["expected_sha256"])
    expected = (a.output / "expected.bin").read_bytes()
    paths = [
        Path(__file__),
        LOCK,
        PROBE,
        Path(catgets.__file__),
        Path(cttz_cases.__file__),
        Path(compare_errno.__file__),
        Path(check.__file__),
        Path(check.independent.__file__),
    ]
    record = dict(
        schema="ostadix.musl-cttz/v1",
        compiler_sha256=a.ocorec_sha256,
        audit_sha256=a.audit_sha256,
        source_revision=check.MUSL_COMMIT,
        profile=check.run_profile(before),
        replay_status=summary["status"],
        tools=sdk["sdk"],
        llvm=before["tools"][1]["sha256"],
        python=run.hold(sys.executable),
        harness={p.name: run.hold(p) for p in paths},
        platform=platform.platform(),
        cpu=next(
            (
                s.partition(":")[2].strip()
                for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")
            ),
            platform.machine(),
        ),
        original_musl_providers=True,
        provider_bindings=PROVIDERS,
        observations=workload,
        true_zero_policy="Masked on both sides. Candidate alone also checks the width refinement.",
        native_runtime_accepted=False,
        all_isa_qualified=False,
        lanes={},
        failures={},
    )
    for isa in MACHINE:
        try:
            record["lanes"][isa] = lane(
                run, isa, before, audit[isa], pins["lanes"][isa], sdk["lanes"][isa], expected
            )
        except Exception as exc:
            record["failures"][isa] = str(exc)
    if not record["failures"]:
        for mode in ("original", "candidate"):
            for isa in MACHINE:
                path = a.output / isa / (mode + "-run") / "observe.stdout"
                require(path.read_bytes() == expected, "pairwise mismatch")
    run.finish()
    record["status"] = "FAILED" if record["failures"] else "MATCH"
    write(a.output / "report.json", record)
    print(
        json.dumps(
            dict(
                status=record["status"],
                failures=record["failures"],
                report=check.info(a.output / "report.json"),
            )
        )
    )
    return int(bool(record["failures"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("run", "audit", "source", "build-root", "llvm-bin"):
        parser.add_argument("--" + key, type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--output", type=lambda value: Path(value).absolute(), required=True)
    parser.add_argument("--audit-sha256", required=True)
    parser.add_argument("--ocorec-sha256", required=True)
    sys.exit(compare(parser.parse_args()))
