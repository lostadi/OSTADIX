"""Compare original and O-core wmemcpy and wmemmove from a checked musl replay.

Run from the recorded checkout on x86-64 Linux with Git, Clang, LLD, LLVM tools
and QEMU user for AArch64 and RV64. The observer needs 4 KiB pages. Each of six
static programs runs without a target libc. Use fresh output for every run.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import wmem_cases
import wcscmp
import check
from check import require, valid, info, read
from build_inventory import write

LOCK = HERE / "wmem_pins.json"
OBSERVER = HERE / "wmem_probe.c"
NAMES = ("wmemcpy", "wmemmove")
ROLES = ("original", "owned")


class Comparison:
    def __init__(self, args):
        self.args = args
        self.held = {}
        self.sdk = args.llvm_bin
        self.out = args.output

    def bind(self, path, sha=None):
        path = Path(path)
        digest = info(path)["sha256"]
        require(sha is None or digest == sha, f"wrong digest: {path}")
        require(self.held.setdefault(path, digest) == digest, f"changed file: {path}")
        return digest

    def command(self, tag, argv, exit_code=0):
        rec = wcscmp.command(list(map(str, argv)), self.out, tag)
        self.bind(tag.with_suffix(".json"))
        for key in ("stdout", "stderr"):
            self.bind(tag.with_suffix("." + key), rec[key]["sha256"])
        require(
            rec["exit_code"] == exit_code and (exit_code or rec["stderr"]["bytes"] == 0),
            f"check {tag} exit or diagnostics",
        )
        return Path(rec["stdout"]["path"])

    def terminal_checks(self):
        for path, sha in self.held.items():
            require(info(path)["sha256"] == sha, f"changed terminal pin: {path}")
        write(self.out / "local-pins.json", {str(p): v for p, v in self.held.items()})


def carrier():
    source = wcscmp.HARNESS
    syscall = source[source.index("static u64 syscall3") : source.index("static u64 signed_bits")]
    entry = source[source.index("#if defined(__x86_64__)\n__asm__") :]
    return "typedef unsigned long long u64;\n" + syscall + OBSERVER.read_text() + entry


def input_check(test):
    a = test.args
    test.bind(a.audit, a.audit_sha256)
    audit = read(a.audit)
    for name in ("inputs.json", "report.json"):
        test.bind(a.run / name)
    before, summary = read(a.run / "inputs.json"), read(a.run / "report.json")
    check.check_meta(before, summary, a.run, False)
    wcscmp.check_summaries(a.run, audit, summary)
    require(before["tools"][0]["sha256"] == a.ocorec_sha256, "wrong compiler")
    for tool in before["tools"]:
        valid(tool, Path(tool["path"]))
        test.bind(tool["path"], tool["sha256"])
    for isa, entry in audit.items():
        test.bind(a.run / isa / "summary.json", entry["summary"]["sha256"])
        test.bind(a.run / isa / "results.jsonl", summary["lanes"][isa]["results"]["sha256"])
    require(before["argv"].count("--source") == 1, "missing unique musl source")
    source = Path(before["argv"][before["argv"].index("--source") + 1]).resolve()
    return before, summary, audit, source


def git_source(test, source, tag):
    git = ["git", "-C", source, "--no-optional-locks"]
    rev = test.command(test.out / (tag + "-head"), [*git, "rev-parse", "HEAD"])
    status = test.command(test.out / (tag + "-status"), [*git, "status", "--porcelain"])
    require(rev.read_text().strip() == check.MUSL_COMMIT and not status.stat().st_size, "wrong musl checkout")


def verified_pair(rows):
    chosen = {}
    refused = []
    for name in NAMES:
        matches = [row for row in rows if row["source"] == f"src/string/{name}.c"]
        if len(matches) != 1:
            refused.append(f"{name} found {len(matches)} times")
            continue
        row = matches[0]
        if row["status"] != "VERIFIED" or row.get("preservation", {}).get("status") != "MATCH":
            refused.append(f"{name} {row['status']} without verified source preservation")
        chosen[name] = row
    require(not refused, ", ".join(refused))
    return chosen


def objects(test, isa, source, before, audit, pins):
    folder = test.args.run / isa
    summary = read(folder / "summary.json")
    valid(audit["summary"], folder / "summary.json")
    valid(summary["results"], folder / "results.jsonl")
    trace = summary["receipts"]["sites.jsonl"]
    test.bind(trace["path"], trace["sha256"])
    sites = {r["entry"]: r for r in check.rows(Path(trace["path"]))}
    rows = list(check.rows(folder / "results.jsonl"))
    pairs = {}
    evidence = {}
    for name, row in verified_pair(rows).items():
        path = row["source"]
        unit = folder / row["entry"]
        test.bind(unit / "result.json")
        for artifact in row["artifacts"]:
            test.bind(artifact["path"], artifact["sha256"])
        actual = check.row_check(
            row, sites[row["entry"]], isa, unit, before["tools"], check.run_profile(before)
        )
        owned = unit / "module.o"
        [verified] = [obj for obj in audit["objects"] if obj["path"] == str(owned)]
        require(verified == actual, "object did not match independent audit")
        ir = Path(row["ir"]["path"])
        test.bind(ir, row["ir"]["sha256"])
        journal = ir.parents[2] / "events" / (row["event"] + ".json")
        test.bind(journal, row["event_sha256"])
        event = read(journal)
        [src] = event["sources"]
        [target] = event["outputs"]
        [capture] = event["units"]
        require(
            event["id"] == row["event"]
            and event["exit_code"] == 0
            and capture["ir"] == row["ir"]
            and capture["source"] == src
            and row["ir"]["target_triple"] == check.PROFILES[isa]["triple"]
            and src["sha256"] == row["source_sha256"]
            and target["symbols"] == dict(defined=[name], undefined=[]),
            "changed capture record",
        )
        valid(src, source / path)
        test.bind(source / path, src["sha256"])
        for header in capture["dependencies"]:
            valid(header, Path(header["path"]))
            test.bind(header["path"], header["sha256"])
        original = Path(target["path"])
        valid({k: target[k] for k in ("path", "bytes", "sha256")}, original)
        require(not original.samefile(owned), "aliased object files")
        pairs[name] = {"original": original, "owned": owned}
        evidence[name] = dict(
            entry=row["entry"],
            source=path,
            source_sha256=src["sha256"],
            ir_sha256=row["ir"]["sha256"],
            event_sha256=row["event_sha256"],
            original=test.bind(original, pins["original"][name]),
            owned=test.bind(owned, verified["sha256"]),
        )
    return pairs, evidence


def owners(path, objects):
    seen = set()
    current = None
    for line in path.read_text().splitlines():
        fields = line.split(None, 4)
        if len(fields) != 5:
            continue
        label = fields[-1]
        if ":(" in label:
            current = label.partition(":(")[0]
        elif label in objects:
            require(label not in seen and current == str(objects[label]), "wrong owner of " + label)
            seen.add(label)
    require(seen == objects.keys(), "missing link owner")


def same_bytes(first, second):
    width = wmem_cases.HEAD.size + wmem_cases.BYTES
    with first.open("rb") as lhs, second.open("rb") as rhs:
        row = 0
        while True:
            x = lhs.read(width)
            y = rhs.read(width)
            require(x == y, f"return pointer or arena mismatch at case {row}")
            if not x:
                break
            require(len(x) == width, "incomplete observation")
            row += 1
        require(row == len(list(wmem_cases.corpus())), "incomplete observation")


def observe(test, isa, pairs, pins, toolpins):
    folder = test.out / isa
    folder.mkdir()
    sdk = test.sdk
    prefix = wcscmp.execution_prefix(isa, os.environ.get("OCORE_TEST_QEMU_" + isa.upper()))
    if prefix:
        test.bind(prefix[0], toolpins["qemu"])
        prefix += ["-cpu", "cortex-a53" if isa == "aarch64" else "rv64"]
    for name, pair in pairs.items():
        for role, path in pair.items():
            wcscmp.check_elf(path, isa, 1)
            nm = test.command(folder / (role + "-" + name), [sdk / "llvm-nm", "-g", "--format=posix", path])
            require(
                [t.split()[:2] for t in nm.read_text().splitlines()] == [[name, "T"]],
                "changed object symbols",
            )
    flags = ["-march=rv64gc", "-mabi=lp64d"] if isa == "riscv64" else []
    probe = folder / "probe.o"
    signed = wcscmp.PROFILES64[isa][1]
    test.command(
        folder / "observer",
        [
            sdk / "clang",
            "--target=" + check.PROFILES[isa]["triple"],
            *flags,
            "-DSIGNED_WCHAR=" + str(int(signed)),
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
            "-c",
            test.out / "carrier.c",
            "-o",
            probe,
        ],
    )
    test.bind(probe, pins["probe"])
    wcscmp.check_elf(probe, isa, 1)
    missing = test.command(folder / "undefined", [sdk / "llvm-nm", "-u", "-j", probe])
    require(
        sorted(missing.read_text().splitlines()) == list(NAMES), "observer did not exercise both functions"
    )
    records = {}
    link = [sdk / "ld.lld", "-static", "--no-relax", "-z", "noexecstack", "-e", "_start", probe]
    for role in ROLES:
        work = folder / role
        work.mkdir()
        objs = {key: pair[role] for key, pair in pairs.items()}
        binary = work / "guest"
        mapping = work / "map"
        test.command(work / "link", [*link, "--Map=" + str(mapping), *objs.values(), "-o", binary])
        test.bind(mapping)
        owners(mapping, dict(objs, _start=probe, conformance_main=probe))
        wcscmp.check_elf(binary, isa, 2)
        guest = test.bind(binary, pins["reference_guest"] if role == "original" else None)
        segments = test.command(work / "segments", [sdk / "llvm-readelf", "-l", binary]).read_bytes()
        require(b"INTERP" not in segments and b"DYNAMIC" not in segments, "dynamic dependency")
        undefined = test.command(work / "symbols", [sdk / "llvm-nm", "-u", "-j", binary])
        require(not undefined.stat().st_size, "unresolved symbol")
        stream = test.command(work / "observe", [*prefix, binary])
        same_bytes(test.out / "expected.bin", stream)
        records[role] = dict(
            guest=guest,
            output=info(stream)["sha256"],
            bytes=stream.stat().st_size,
            exit_code=0,
            stderr_bytes=0,
        )
    for name, other in zip(NAMES, reversed(NAMES)):
        bad = folder / ("missing-" + name)
        test.command(bad, [*link, pairs[other]["owned"], "-o", bad], 1)
        require(
            ("undefined symbol: " + name) in bad.with_suffix(".stderr").read_text() and not bad.exists(),
            "unexpected result for omitted " + name,
        )
    return dict(
        signed_wchar_t=signed,
        probe=pins["probe"],
        execution="QEMU user" if prefix else "native Linux",
        cpu=prefix[-1] if prefix else platform.machine(),
        qemu_sha256=toolpins.get("qemu"),
        runs=records,
        omission_rejected=list(NAMES),
    )


def compare(args):
    args.output.mkdir(parents=True)
    require(
        platform.system() == "Linux"
        and platform.machine() == "x86_64"
        and os.sysconf("SC_PAGE_SIZE") == 4096,
        "requires x86-64 Linux with 4 KiB pages",
    )
    test = Comparison(args)
    before, summary, audit, source = input_check(test)
    git_source(test, source, "start")
    test.bind(LOCK)
    pins = read(LOCK)
    sdk_pins = HERE.parent / "fnmatch_pins.json"
    test.bind(sdk_pins, pins["sdk_pins_sha256"])
    sdk = read(sdk_pins)
    require(pins["lanes"].keys() == wcscmp.PROFILES64.keys() == sdk["lanes"].keys(), "changed ISA set")
    for name, digest in sdk["sdk"].items():
        test.bind(test.sdk / name, digest)
    workload = wmem_cases.inputs(test.out)
    require(workload == pins["workload"], "case or expected observation drift")
    test.bind(test.out / "expected.bin", workload["expected_sha256"])
    test.bind(test.out / "cases.inc", workload["cases_sha256"])
    harness = test.out / "carrier.c"
    harness.write_text(carrier())
    helpers = [
        Path(__file__),
        Path(wmem_cases.__file__),
        Path(wcscmp.__file__),
        Path(check.__file__),
        OBSERVER,
        LOCK,
        harness,
    ]
    report = dict(
        schema="ostadix.musl-wmem/v1",
        source_revision=check.MUSL_COMMIT,
        tools=sdk["sdk"],
        python=test.bind(sys.executable),
        harness={p.name: test.bind(p) for p in helpers},
        platform=platform.platform(),
        cpu=next(
            (
                row.partition(":")[2].strip()
                for row in Path("/proc/cpuinfo").read_text().splitlines()
                if row.startswith("model name")
            ),
            platform.machine(),
        ),
        workload=workload,
        audit_sha256=args.audit_sha256,
        compiler_sha256=args.ocorec_sha256,
        profile=check.run_profile(before),
        replay_status=summary["status"],
        runtime_accepted=False,
        native_execution_qualified=False,
        all_isa_identity_qualified=False,
        lanes={},
        failures={},
    )
    for isa, locked in pins["lanes"].items():
        try:
            pairs, evidence = objects(test, isa, source, before, audit[isa], locked)
            record = observe(test, isa, pairs, locked, sdk["lanes"][isa])
            report["lanes"][isa] = dict(record, units=evidence)
        except Exception as error:
            report["failures"][isa] = str(error)
    if not report["failures"]:
        for role in ROLES:
            for isa in ("aarch64", "riscv64"):
                same_bytes(
                    test.out / "x86_64" / role / "observe.stdout", test.out / isa / role / "observe.stdout"
                )
    git_source(test, source, "finish")
    wcscmp.check_summaries(args.run, audit, summary)
    test.terminal_checks()
    report["status"] = "FAILED" if report["failures"] else "MATCH"
    write(test.out / "report.json", report)
    print(
        json.dumps(
            dict(status=report["status"], failures=report["failures"], report=info(test.out / "report.json"))
        )
    )
    return int(bool(report["failures"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("run", "audit", "llvm-bin"):
        parser.add_argument("--" + key, type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--audit-sha256", required=True)
    parser.add_argument("--ocorec-sha256", required=True)
    parser.add_argument("--output", type=lambda p: Path(p).absolute(), required=True)
    sys.exit(compare(parser.parse_args()))
