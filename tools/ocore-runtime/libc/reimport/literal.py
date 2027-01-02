"""Compare the original and O-core musl procfdname and insque units.

Run at the checkout recorded by reimport/check.py with the full audit,
original musl source and builds, Git, LLVM 22 and both guest QEMU runners.
Each image is freestanding. RV64 and the x86-64 list routines exercise
their own scalar lowerings. Only the audited literal sites are counted.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import literal_cases
import compare_errno
from compare_errno import MACHINE, require, write
import catgets
from catgets import check, rejects, verify_elf
from check import read
import wmem
from scripts import check_ocore_foreign_frontends as harness
from scripts import check_ocore_native_equivalence as native

LOCK = HERE / "literal_pins.json"
PROBE = HERE / "literal_probe.c"
SOURCES = {"procfdname": "src/internal/procfdname.c", "insque": "src/search/insque.c"}
SYMBOLS = {"procfdname": ["__procfdname"], "insque": ["insque", "remque"]}
SITES = {"x86_64": {"procfdname": 2}, "aarch64": {"procfdname": 2, "insque": 1}, "riscv64": {}}
ROLES = ("original", "owned")


def selected(rows):
    chosen = {}
    for name, source in SOURCES.items():
        [row] = [r for r in rows if r["source"] == source]
        require(
            row["status"] == "VERIFIED" and row.get("preservation", {}).get("status") == "MATCH",
            "missing verified unit " + source,
        )
        chosen[name] = row
    return chosen


def site_check(proof, isa, name):
    sites = proof["mappings"].get("strict_vector_literal_stores", {})
    count = SITES[isa].get(name, 0)
    if count:
        symbol = SYMBOLS[name][0]
        require(set(sites) == {symbol} and len(sites[symbol]) == count, "wrong literal sites")
        for index, site in enumerate(sites[symbol]):
            if name == "procfdname":
                text = (b"/proc/se", b"lf/f")[index]
                lane = dict(kind="int", bits=8)
                value = dict(
                    kind="aggregate",
                    type=dict(kind="vector", element=lane, len=len(text)),
                    elements=[dict(kind="int", type=lane, bits=str(v)) for v in text],
                )
                block, base, alignment = 0, 2 * index, 1
            else:
                value = dict(
                    kind="aggregate_zero",
                    type=dict(kind="vector", len=2, element=dict(kind="pointer", address_space=0)),
                )
                block, base, alignment = 1, 0, 8
            expected = dict(
                block=block,
                result_id=None,
                result_type=dict(kind="void"),
                operation=dict(
                    op="store",
                    pointer=dict(kind="value", id=base),
                    value=value,
                    alignment=alignment,
                    volatile=False,
                ),
            )
            require(
                json.dumps(site, sort_keys=True) == json.dumps(expected, sort_keys=True),
                "literal site drift",
            )
    else:
        require(sites == {}, "unexpected literal site")
    return count


def objects(run, work, isa, before, audit, pins):
    folder = run.args.run / isa
    build = run.args.build_root / isa / "build"
    trace = read(folder / "summary.json")["receipts"]["sites.jsonl"]
    run.hold(trace["path"], trace["sha256"])
    sites = list(check.rows(Path(trace["path"])))
    files, evidence = {}, {}
    rows = selected(list(check.rows(folder / "results.jsonl")))
    for name, row in rows.items():
        unit = folder / row["entry"]
        run.hold(unit / "result.json")
        for artifact in row["artifacts"]:
            run.hold(artifact["path"], artifact["sha256"])
        [site] = [r for r in sites if r["entry"] == row["entry"]]
        inspected = check.row_check(
            row, site, isa, unit, before["tools"], check.run_profile(before)
        )
        owned = unit / "module.o"
        [verified] = [obj for obj in audit["objects"] if obj["path"] == str(owned)]
        require(inspected == verified, "changed audited object")
        count = site_check(read(unit / "proof.json"), isa, name)
        original = catgets.captured(run, build, row, isa, SOURCES[name])
        require(not original.samefile(owned), "aliased object")
        member = run.command(
            work / ("extract-" + name),
            [run.args.llvm_bin / "llvm-ar", "p", build / "lib/libc.a", name + ".lo"],
        )
        require(original.read_bytes() == member.stdout, "original archive member drift")
        files[name] = {"original": original, "owned": owned}
        evidence[name] = dict(
            entry=row["entry"],
            source=row["source"],
            source_sha256=row["source_sha256"],
            ir_sha256=row["ir"]["sha256"],
            event_sha256=row["event_sha256"],
            original=run.hold(original, pins["original"][name]),
            owned=run.hold(owned, verified["sha256"]),
            literal_sites=count,
        )
    return files, evidence


def carrier():
    text = harness.HARNESS
    syscall = text[text.index("static u64 syscall3") : text.index("static u64 signed_bits")]
    start = text[text.index("#if defined(__x86_64__)\n__asm__") :]
    return "typedef unsigned long long u64;\n" + syscall + PROBE.read_text() + start


def prepare_probe(run, work, isa):
    probe = work / "observer.o"
    source = run.args.output / "carrier.c"
    deps = work / "observer.d"
    flags = ["-march=rv64gc", "-mabi=lp64d"] if isa == "riscv64" else []
    run.command(
        work / "observer",
        [
            run.args.llvm_bin / "clang",
            "--target=" + check.PROFILES[isa]["triple"],
            *flags,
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
            "-MF",
            deps,
            "-MT",
            "trace",
            "-c",
            source,
            "-o",
            probe,
        ],
    )
    run.hold(deps)
    require(
        shlex.split(deps.read_text().replace("\\\n", " "))
        == ["trace:", str(source), str(run.args.output / "fds.inc")],
        "unexpected observer dependency",
    )
    verify_elf(probe, isa, 1)
    missing = run.command(work / "unresolved", [run.args.llvm_bin / "llvm-nm", "-u", "-j", probe])
    require(
        sorted(missing.stdout.decode().splitlines()) == sorted(sum(SYMBOLS.values(), [])),
        "observer must reference all three routines",
    )
    return probe


def inputs(files, role):
    return {name: files[name][role] for name in SOURCES}


def link(run, work, objects, probe, isa):
    work.mkdir()
    image = work / "guest"
    sdk = run.args.llvm_bin
    mapping = work / "map"
    run.command(
        work / "link",
        [
            sdk / "ld.lld",
            "-static",
            "--no-relax",
            "-z",
            "noexecstack",
            "-e",
            "_start",
            "--Map=" + str(mapping),
            probe,
            *objects.values(),
            "-o",
            image,
        ],
    )
    run.hold(mapping)
    owners = {symbol: obj for name, obj in objects.items() for symbol in SYMBOLS[name]}
    wmem.owners(mapping, dict(owners, _start=probe, conformance_main=probe))
    verify_elf(image, isa, 2)
    segments = run.command(work / "segments", [sdk / "llvm-readelf", "-l", image])
    require(b"INTERP" not in segments.stdout and b"DYNAMIC" not in segments.stdout, "dynamic guest")
    unresolved = run.command(work / "undefined", [sdk / "llvm-nm", "-u", "-j", image])
    require(not unresolved.stdout, "unresolved guest symbol")
    return image


def compare_bytes(actual, expected):
    require(actual and actual == expected, "observable bytes changed")


def controls(run, work, files, probe, isa):
    bad = []
    for name, other in zip(SOURCES, reversed(SOURCES)):
        tag = work / ("omit-" + name)
        result = run.command(
            tag,
            [
                run.args.llvm_bin / "ld.lld",
                "-static",
                "--no-relax",
                "-z",
                "noexecstack",
                "-e",
                "_start",
                probe,
                files[other]["owned"],
                "-o",
                tag,
            ],
            expected=1,
        )
        require(
            not tag.exists()
            and all(
                ("undefined symbol: " + s + "\n") in result.stderr.decode() for s in SYMBOLS[name]
            ),
            "unexpected omission result",
        )
        wrong = {s: files[name]["original"] for s in SYMBOLS[name]}
        rejects(lambda wrong=wrong: wmem.owners(work / "owned/map", wrong))
        bad.extend(["missing " + name, "wrong owner " + name])
    other_isa = "riscv64" if isa == "aarch64" else "aarch64"
    rejects(lambda: verify_elf(work / "owned/guest", other_isa, 2))
    return [*bad, "wrong ELF machine"]


def lane(run, isa, before, audit, pins, sdk, expected):
    a = run.args
    work = a.output / isa
    work.mkdir()
    runner = []
    if isa != "x86_64":
        tool = os.environ.get("OCORE_TEST_QEMU_" + isa.upper()) or shutil.which("qemu-" + isa)
        require(tool, "missing QEMU user for " + isa)
        qemu = Path(tool).resolve()
        run.hold(qemu, sdk["qemu"])
        runner = [qemu, "-cpu", "cortex-a53" if isa == "aarch64" else "rv64"]
    archive = run.hold(a.build_root / isa / "build/lib/libc.a", sdk["build"]["lib/libc.a"])
    files, evidence = objects(run, work, isa, before, audit, pins)
    probe = prepare_probe(run, work, isa)
    run.hold(probe, pins["probe"])
    results = {}
    for role in ROLES:
        path = work / role
        objects_for_link = inputs(files, role)
        for name, obj in objects_for_link.items():
            verify_elf(obj, isa, 1)
            nm = run.command(
                work / (role + "-" + name), [a.llvm_bin / "llvm-nm", "-g", "--format=posix", obj]
            )
            require(
                [x.split()[:2] for x in nm.stdout.decode().splitlines()]
                == [[s, "T"] for s in SYMBOLS[name]],
                "unexpected object symbols",
            )
        guest = link(run, path, objects_for_link, probe, isa)
        digest = run.hold(guest, pins["reference"] if role == "original" else None)
        observed = run.command(path / "observe", [*runner, guest])
        compare_bytes(observed.stdout, expected)
        results[role] = dict(
            image=digest,
            output=run.hold(path / "observe.stdout"),
            bytes=len(observed.stdout),
            exit_code=observed.returncode,
            stderr_bytes=len(observed.stderr),
        )
    return dict(
        units=evidence,
        probe=run.hold(probe),
        original_archive=archive,
        runs=results,
        negative_controls=controls(run, work, files, probe, isa),
        execution="QEMU user" if runner else "native Linux",
        cpu=runner[-1] if runner else platform.machine(),
        qemu_sha256=sdk.get("qemu"),
    )


def target_coverage(catalog=native.TARGET_CATALOG):
    return native.canonical_target_coverage(
        profiles={isa: (isa + "-unknown-none",) for isa in SITES}, catalog=catalog
    )["canonical_targets"]


def compare(a):
    a.output.mkdir(parents=True)
    require(
        platform.system() == "Linux" and platform.machine() == "x86_64", "requires x86-64 Linux"
    )
    run = catgets.Run(a)
    targets = target_coverage()
    git = run.hold(shutil.which("git", path=run.env["PATH"]))
    run.source("start")
    run.hold(LOCK)
    pins = read(LOCK)
    require(pins["musl_commit"] == check.MUSL_COMMIT, "changed source revision")
    sdk_file = HERE.parent / "fnmatch_pins.json"
    run.hold(sdk_file, pins["sdk_pins"])
    sdk = read(sdk_file)
    require(
        MACHINE.keys() == sdk["lanes"].keys() == pins["lanes"].keys() == SITES.keys(),
        "changed ISA set",
    )
    require(
        set(sdk["sdk"]) == {"clang", "ld.lld", "llvm-ar", "llvm-nm", "llvm-readelf"},
        "incomplete SDK pins",
    )
    for name, digest in sdk["sdk"].items():
        run.hold(a.llvm_bin / name, digest)
    before, summary, audit = catgets.verified_replay(run)
    require(summary["status"] == "RED", "expected bounded RED inventory")
    argv = before["argv"]
    require(
        argv.count("--source") == 1
        and Path(argv[argv.index("--source") + 1]).resolve() == a.source,
        "wrong source root",
    )
    run.hold(PROBE, pins["probe_source"])
    source = a.output / "carrier.c"
    source.write_text(carrier())
    run.hold(source, pins["carrier"])
    workload = literal_cases.fixtures(a.output)
    require(workload == pins["workload"], "changed corpus or oracle")
    run.hold(a.output / "fds.inc", workload["corpus_sha256"])
    run.hold(a.output / "expected.bin", workload["expected_sha256"])
    expected = (a.output / "expected.bin").read_bytes()
    helpers = [
        Path(__file__),
        LOCK,
        PROBE,
        Path(literal_cases.__file__),
        Path(harness.__file__),
        Path(native.__file__),
        native.TARGET_CATALOG,
        Path(catgets.__file__),
        Path(compare_errno.__file__),
        Path(check.__file__),
        Path(check.independent.__file__),
        Path(wmem.__file__),
    ]
    report = dict(
        schema="ostadix.musl-literal/v1",
        source_revision=check.MUSL_COMMIT,
        tools=sdk["sdk"],
        git_sha256=git,
        canonical_targets=targets,
        llvm=before["tools"][1]["sha256"],
        python=run.hold(sys.executable),
        harness={p.name: run.hold(p) for p in helpers},
        platform=platform.platform(),
        cpu=next(
            (
                s.partition(":")[2].strip()
                for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")
            ),
            platform.machine(),
        ),
        workload=workload,
        audit_sha256=a.audit_sha256,
        compiler_sha256=a.ocorec_sha256,
        profile=check.run_profile(before),
        replay_status=summary["status"],
        runtime_accepted=False,
        native_execution_qualified=False,
        all_isa_identity_qualified=False,
        lanes={},
        failures={},
    )
    for isa in MACHINE:
        try:
            report["lanes"][isa] = lane(
                run, isa, before, audit[isa], pins["lanes"][isa], sdk["lanes"][isa], expected
            )
        except Exception as exc:
            report["failures"][isa] = str(exc)
    if not report["failures"]:
        for role in ROLES:
            reference = (a.output / "x86_64" / role / "observe.stdout").read_bytes()
            for isa in MACHINE:
                compare_bytes((a.output / isa / role / "observe.stdout").read_bytes(), reference)
    run.finish()
    report["status"] = "FAILED" if report["failures"] else "MATCH"
    write(a.output / "report.json", report)
    print(
        json.dumps(
            dict(
                status=report["status"],
                failures=report["failures"],
                report=check.info(a.output / "report.json"),
            )
        )
    )
    return int(bool(report["failures"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("run", "audit", "source", "build-root", "llvm-bin"):
        parser.add_argument("--" + key, type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--output", type=lambda value: Path(value).absolute(), required=True)
    parser.add_argument("--audit-sha256", required=True)
    parser.add_argument("--ocorec-sha256", required=True)
    sys.exit(compare(parser.parse_args()))
