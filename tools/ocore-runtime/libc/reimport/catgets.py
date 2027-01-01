"""Compare original and O-core musl catgets and bsearch together and separately.

Run from the checkout recorded by a full musl reimport and its trusted audit.
Requires Git, x86-64 Linux, Clang, LLD and LLVM tools, the original musl
source and static builds, and qemu-aarch64 and qemu-riscv64. Runs static
executables with original musl startup, catalog and errno providers.
"""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import catgets_cases
import compare_errno
from compare_errno import MACHINE, elf, pin, read, require, write
# The replay checker loads the recorded checkout onto sys.path.
import check

PROBE = HERE / "catgets_probe.c"
PINS = HERE / "catgets_pins.json"
SOURCES = {"catgets": "src/locale/catgets.c", "bsearch": "src/stdlib/bsearch.c"}
MODES = tuple(itertools.product(("original", "owned"), repeat=2))
PROVIDERS = {
    "catopen": "catopen.lo",
    "catclose": "catclose.lo",
    "__errno_location": "__errno_location.lo",
    "___errno_location": "__errno_location.lo",
    "__init_tp": "__init_tls.lo",
    "__init_tls": "__init_tls.lo",
    "__libc_start_main": "__libc_start_main.lo",
    "__set_thread_area": "__set_thread_area.lo",
}


class Run:
    def __init__(self, args):
        self.args = args
        self.files = {}
        self.env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "LD_LIBRARY_PATH": os.environ.get("LD_LIBRARY_PATH", ""),
        }

    def hold(self, path, expected=None):
        path = Path(path)
        value = pin(path, expected)
        require(self.files.setdefault(path, value) == value, f"file changed during comparison: {path}")
        return value

    def command(self, tag, argv, expected=0):
        argv = list(map(str, argv))
        root = self.args.output
        write(tag.with_suffix(".argv.json"), dict(argv=argv, cwd=str(root)))
        self.hold(tag.with_suffix(".argv.json"))
        try:
            result = subprocess.run(argv, cwd=root, env=self.env, capture_output=True, timeout=45)
            code = result.returncode
        except subprocess.TimeoutExpired as exc:
            result, code = exc, None
        for field in ("stdout", "stderr"):
            path = tag.with_suffix("." + field)
            path.write_bytes(getattr(result, field) or b"")
            self.hold(path)
        write(tag.with_suffix(".status.json"), dict(exit_code=code, timed_out=code is None))
        self.hold(tag.with_suffix(".status.json"))
        require(code == expected and (expected or not result.stderr), f"check {tag} status and diagnostics")
        return result

    def source(self, tag):
        git = ["git", "-C", self.args.source, "--no-optional-locks"]
        rev = self.command(self.args.output / (tag + "-revision"), [*git, "rev-parse", "HEAD"])
        require(rev.stdout.decode().strip() == check.MUSL_COMMIT, "wrong musl revision")
        status = self.command(self.args.output / (tag + "-status"), [*git, "status", "--porcelain"])
        require(not status.stdout, "changed musl checkout")

    def finish(self):
        self.source("finish")
        for path, digest in self.files.items():
            pin(path, digest)
        write(self.args.output / "local-pins.json", {str(k): v for k, v in self.files.items()})


def verify_elf(path, isa, kind):
    elf(path, isa, kind)
    if isa == "riscv64":
        require(struct.unpack_from("<I", path.read_bytes(), 48)[0] & 6 == 4, "wrong RV64 ABI")


def verified_replay(run):
    a = run.args
    run.hold(a.audit, a.audit_sha256)
    audit = read(a.audit)
    for path in ("inputs.json", "report.json"):
        run.hold(a.run / path)
    before, report = read(a.run / "inputs.json"), read(a.run / "report.json")
    check.check_meta(before, report, a.run, False)
    require(audit.keys() == check.PROFILES.keys(), "missing audited target")
    require(before["tools"][0]["sha256"] == a.ocorec_sha256, "wrong compiler")
    for item in before["tools"]:
        check.valid(item, Path(item["path"]))
        run.hold(item["path"], item["sha256"])
    for isa, entry in audit.items():
        folder = a.run / isa
        key = folder / "summary.json"
        check.valid(entry["summary"], key)
        require(report["lanes"][isa] == read(key), "wrong lane summary")
        run.hold(key, entry["summary"]["sha256"])
        check.valid(report["lanes"][isa]["results"], folder / "results.jsonl")
        run.hold(folder / "results.jsonl", report["lanes"][isa]["results"]["sha256"])
    return before, report, audit


def captured(run, build, row, isa, source):
    journal = build.parent / "capture/events" / (row["event"] + ".json")
    run.hold(journal, row["event_sha256"])
    event = read(journal)
    [src] = event["sources"]
    [unit] = event["units"]
    [original] = event["outputs"]
    require(
        event["id"] == row["event"]
        and event["exit_code"] == 0
        and unit["source"] == src
        and unit["ir"] == row["ir"]
        and row["ir"]["target_triple"] == check.PROFILES[isa]["triple"]
        and src["sha256"] == row["source_sha256"],
        "wrong capture event",
    )
    check.valid(src, run.args.source / source)
    run.hold(run.args.source / source, src["sha256"])
    run.hold(row["ir"]["path"], row["ir"]["sha256"])
    for dep in unit["dependencies"]:
        check.valid(dep, Path(dep["path"]))
        run.hold(dep["path"], dep["sha256"])
    path = build / "obj" / Path(source).with_suffix(".lo")
    check.valid({k: original[k] for k in ("path", "bytes", "sha256")}, path)
    return path


def units(run, work, isa, build, before, audit, pins):
    folder = run.args.run / isa
    ledger = read(folder / "summary.json")["receipts"]["sites.jsonl"]
    run.hold(ledger["path"], ledger["sha256"])
    sites = {r["entry"]: r for r in check.rows(Path(ledger["path"]))}
    rows = list(check.rows(folder / "results.jsonl"))
    pairs, evidence = {}, {}
    for name, source in SOURCES.items():
        [row] = [r for r in rows if r["source"] == source]
        require(row["status"] == "VERIFIED" and row["preservation"]["status"] == "MATCH", "unverified module")
        unit = folder / row["entry"]
        run.hold(unit / "result.json")
        for artifact in row["artifacts"]:
            run.hold(artifact["path"], artifact["sha256"])
        actual = check.row_check(
            row, sites[row["entry"]], isa, unit, before["tools"], check.run_profile(before)
        )
        [proof] = [obj for obj in audit["objects"] if obj["path"] == str(unit / "module.o")]
        require(actual == proof, "object differs from audited ELF")
        original = captured(run, build, row, isa, source)
        owned = unit / "module.o"
        require(not owned.samefile(original), "aliased objects")
        pairs[name] = {"original": original, "owned": owned}
        evidence[name] = dict(
            source=source,
            entry=row["entry"],
            source_sha256=row["source_sha256"],
            ir_sha256=row["ir"]["sha256"],
            original=run.hold(original, pins["original"][name]),
            owned=run.hold(owned, proof["sha256"]),
            event_sha256=row["event_sha256"],
            summary=audit["summary"]["sha256"],
        )
        for role, obj in pairs[name].items():
            verify_elf(obj, isa, 1)
            result = run.command(
                work / f"{name}-{role}", [run.args.llvm_bin / "llvm-nm", "-g", "--format=posix", obj]
            )
            names = sorted(tuple(line.split()[:2]) for line in result.stdout.decode().splitlines())
            wanted = [(name, "T")]
            if name == "catgets":
                wanted.extend([("___errno_location", "U"), ("bsearch", "U")])
            require(names == sorted(wanted), "unexpected external symbols")
    return pairs, evidence


def headers(depfile, includes):
    fields = shlex.split(depfile.read_text().replace("\\\n", " "))
    require(fields[:2] == ["probe:", str(PROBE)], "wrong observer source")
    result = {}
    for name in fields[2:]:
        path = Path(name).resolve(strict=True)
        key = path.relative_to(includes).as_posix()
        require(key not in result, "repeated header")
        result[key] = path
    return result


def compile_probe(run, work, isa, build, pins):
    probe = work / "probe.o"
    includes = build / "install/include"
    flags = ["-march=rv64gc", "-mabi=lp64d"] if isa == "riscv64" else []
    run.command(
        work / "compile",
        [
            run.args.llvm_bin / "clang",
            "--target=" + check.PROFILES[isa]["triple"],
            *flags,
            "-std=c11",
            "-ffreestanding",
            "-nostdinc",
            "-fno-builtin",
            "-O2",
            "-fno-stack-protector",
            "-I" + str(includes),
            "-Wall",
            "-Werror",
            "-MD",
            "-MF",
            work / "probe.d",
            "-MT",
            "probe",
            "-c",
            PROBE,
            "-o",
            probe,
        ],
    )
    run.hold(work / "probe.d")
    inputs = headers(work / "probe.d", includes)
    require(inputs.keys() == pins["headers"].keys(), "observer header set changed")
    for key, path in inputs.items():
        run.hold(path, pins["headers"][key])
    verify_elf(probe, isa, 1)
    run.hold(probe, pins["probe"])
    return probe


def trimmed_archive(run, work, build, pairs, pins, errno_sha):
    archive = work / "providers.a"
    shutil.copyfile(build / "lib/libc.a", archive)
    ar = run.args.llvm_bin / "llvm-ar"
    for name, obj in pairs.items():
        member = run.command(work / ("extract-" + name), [ar, "p", archive, name + ".lo"]).stdout
        require(member == obj["original"].read_bytes(), "original differs from pinned archive member")
    errno = run.command(work / "extract-errno", [ar, "p", archive, "__errno_location.lo"]).stdout
    require(hashlib.sha256(errno).hexdigest() == errno_sha, "errno object differs")
    run.command(work / "remove", [ar, "d", archive, "catgets.lo", "bsearch.lo"])
    members = run.command(work / "members", [ar, "t", archive]).stdout.decode().splitlines()
    require(
        not {"catgets.lo", "bsearch.lo"}.intersection(members) and "__errno_location.lo" in members,
        "archive fallback",
    )
    run.hold(archive, pins["provider_archive"])
    return archive


def ownership(link_map, archive, build, main, cat, search):
    # Hidden symbols such as ___errno_location do not appear in the
    # cross-reference table. Inspect the defining input sections as well.
    expected = {
        "_start": str(build / "lib/crt1.o"),
        "main": str(main),
        "catgets": str(cat),
        "bsearch": str(search),
        **{key: f"{archive}({member})" for key, member in PROVIDERS.items()},
    }
    current = None
    seen = {}
    for line in link_map.splitlines():
        fields = line.split(None, 4)
        if len(fields) != 5:
            continue
        name = fields[-1]
        if ":(" in name:
            current = name.partition(":(")[0]
        elif name in expected:
            require(current == expected[name] and name not in seen, f"unexpected binding for {name}")
            seen[name] = fields[0]
    require(
        seen.keys() == expected.keys() and seen["__errno_location"] == seen["___errno_location"],
        "unresolved provider",
    )


def dependencies(path, archive):
    header, *rows = path.read_text().splitlines()
    require(header == "reference\textracted\tsymbol", "unknown archive extraction log")
    members = []
    for line in rows:
        _, item, _ = line.split("\t")
        require(item.startswith(str(archive) + "(") and item.endswith(")"), "foreign provider")
        members.append(item[len(str(archive)) + 1 : -1])
    return sorted(members)


def link(run, path, build, probe, objects, archive, missing=None):
    path.mkdir()
    image = path / "guest"
    lib = build / "lib"
    result = run.command(
        path / "link",
        [
            run.args.llvm_bin / "ld.lld",
            "-static",
            "--no-relax",
            "-z",
            "noexecstack",
            "-e",
            "_start",
            "--cref",
            "--Map=" + str(path / "map"),
            "--why-extract=" + str(path / "why"),
            lib / "crt1.o",
            lib / "crti.o",
            probe,
            *objects,
            archive,
            lib / "crtn.o",
            "-o",
            image,
        ],
        1 if missing else 0,
    )
    if missing:
        require(
            not image.exists() and ("undefined symbol: " + missing).encode() in result.stderr,
            f"omission did not fail for {missing}",
        )
    return image


def rejects(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("negative control accepted")


def controls(run, work, build, isa, runner, pairs, probe, archive, catalogs):
    path = work / "owned-owned"
    image = path / "guest"
    cat, search = pairs["catgets"]["owned"], pairs["bsearch"]["owned"]
    alt = work / "no-errno.a"
    shutil.copyfile(archive, alt)
    run.command(work / "strip-errno", [run.args.llvm_bin / "llvm-ar", "d", alt, "__errno_location.lo"])
    run.hold(alt)
    link(run, work / "missing-catgets", build, probe, [search], archive, "catgets")
    link(run, work / "missing-bsearch", build, probe, [cat], archive, "bsearch")
    link(run, work / "missing-errno", build, probe, [cat, search], alt, "__errno_location")
    run.command(work / "missing-catalog", [*runner, image, work / "absent.cat", *catalogs[1:]], 89)
    mapping = (path / "map").read_text()
    rejects(lambda: ownership(mapping, archive, build, probe, pairs["catgets"]["original"], search))
    rejects(lambda: ownership(mapping, archive, build, probe, cat, pairs["bsearch"]["original"]))
    rejects(lambda: verify_elf(image, "x86_64" if isa != "x86_64" else "aarch64", 2))
    return [
        "missing catgets",
        "missing bsearch",
        "missing errno",
        "missing catalog",
        "wrong catgets owner",
        "wrong bsearch owner",
        "wrong ELF machine",
    ]


def lane(run, isa, before, audit, locked, sdk_pins, errno_sha, expected, catalogs):
    a = run.args
    work = a.output / isa
    work.mkdir()
    build = a.build_root / isa / "build"
    pins = locked["lanes"][isa]
    startup = {
        path: run.hold(build / path, digest)
        for path, digest in sdk_pins["build"].items()
        if path.startswith("lib/")
    }
    require(set(startup) == {"lib/libc.a", "lib/crt1.o", "lib/crti.o", "lib/crtn.o"}, "startup pins missing")
    runner = []
    if isa != "x86_64":
        tool = os.environ.get("OCORE_TEST_QEMU_" + isa.upper()) or shutil.which("qemu-" + isa)
        require(tool, "missing QEMU user for " + isa)
        qemu = Path(tool).resolve()
        run.hold(qemu, sdk_pins["qemu"])
        runner = [qemu, "-cpu", "cortex-a53" if isa == "aarch64" else "rv64"]
    pairs, evidence = units(run, work, isa, build, before, audit, pins)
    probe = compile_probe(run, work, isa, build, pins)
    archive = trimmed_archive(run, work, build, pairs, pins, errno_sha)
    results = {}
    for cat_mode, search_mode in MODES:
        label = cat_mode + "-" + search_mode
        path = work / label
        cat = pairs["catgets"][cat_mode]
        search = pairs["bsearch"][search_mode]
        image = link(run, path, build, probe, [cat, search], archive)
        verify_elf(image, isa, 2)
        segments = run.command(path / "segments", [a.llvm_bin / "llvm-readelf", "-l", image]).stdout
        require(b"INTERP" not in segments and b"DYNAMIC" not in segments, "dynamic dependency")
        ownership((path / "map").read_text(), archive, build, probe, cat, search)
        require(dependencies(path / "why", archive) == locked["members"], "changed dependency closure")
        for file in [image, path / "map", path / "why"]:
            run.hold(file)
        result = run.command(path / "lookups", [*runner, image, *catalogs])
        require(result.stdout == expected, "lookup results differ in " + label)
        results[label] = dict(
            image=pin(image),
            output=hashlib.sha256(result.stdout).hexdigest(),
            exit_code=result.returncode,
            stderr_bytes=len(result.stderr),
        )
    return dict(
        units=evidence,
        provider_archive=pin(archive),
        provider_inputs=startup,
        probe=pin(probe),
        runs=results,
        execution="QEMU user" if runner else "native Linux",
        cpu=runner[-1] if runner else platform.machine(),
        qemu_sha256=sdk_pins.get("qemu"),
        negative_controls=controls(run, work, build, isa, runner, pairs, probe, archive, catalogs),
    )


def compare(a):
    a.output.mkdir(parents=True)
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "requires x86-64 Linux")
    run = Run(a)
    run.hold(PINS)
    run.source("start")
    locked = read(PINS)
    require(
        locked["musl_commit"] == check.MUSL_COMMIT and locked["lanes"].keys() == MACHINE.keys(),
        "target or source pin mismatch",
    )
    require(
        set(locked["pins"]) == {"fnmatch_pins.json", "fnmatch_provider_pins.json"}, "missing provider pins"
    )
    for name, digest in locked["pins"].items():
        run.hold(HERE.parent / name, digest)
    sdk = read(HERE.parent / "fnmatch_pins.json")
    errno = read(HERE.parent / "fnmatch_provider_pins.json")
    require(set(sdk["sdk"]) == {"llvm-ar", "llvm-nm", "llvm-readelf", "ld.lld", "clang"}, "incomplete SDK")
    for name, sha in sdk["sdk"].items():
        run.hold(a.llvm_bin / name, sha)
    run.hold(PROBE, locked["probe_source"])
    before, report, audit = verified_replay(run)
    expected, catalogs, counts = catgets_cases.fixtures(a.output)
    require(counts == locked["observations"], "catalog or oracle changed")
    for path in [*catalogs, a.output / "expected.bin"]:
        run.hold(path)
    harness = [
        Path(__file__),
        PINS,
        PROBE,
        Path(catgets_cases.__file__),
        Path(check.__file__),
        Path(compare_errno.__file__),
    ]
    cpu = next(
        (
            s.split(":", 1)[1].strip()
            for s in Path("/proc/cpuinfo").read_text().splitlines()
            if s.startswith("model name")
        ),
        platform.machine(),
    )
    record = dict(
        schema="ostadix.musl-catgets/v1",
        source_revision=check.MUSL_COMMIT,
        audit_sha256=a.audit_sha256,
        compiler_sha256=a.ocorec_sha256,
        profile=check.run_profile(before),
        replay_status=report["status"],
        tools=sdk["sdk"],
        python=run.hold(sys.executable),
        harness={p.name: run.hold(p) for p in harness},
        platform=platform.platform(),
        cpu=cpu,
        observations=counts,
        original_musl_providers=True,
        all_isa_qualified=False,
        native_runtime_accepted=False,
        lanes={},
        failures={},
    )
    for isa in MACHINE:
        try:
            record["lanes"][isa] = lane(
                run,
                isa,
                before,
                audit[isa],
                locked,
                sdk["lanes"][isa],
                errno["lanes"][isa]["__errno_location.lo"]["original"],
                expected,
                catalogs,
            )
        except Exception as exc:
            record["failures"][isa] = str(exc)
    if not record["failures"]:
        for left, right in MODES:
            outputs = [(a.output / i / (left + "-" + right) / "lookups.stdout").read_bytes() for i in MACHINE]
            require(
                len(outputs) == 3 and len(set(outputs)) == 1 and outputs[0] == expected, "pairwise mismatch"
            )
        record["members"] = locked["members"]
        record["provider_bindings"] = PROVIDERS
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
