#!/usr/bin/env python3
"""Compare the original x86-64 Linux glibc sigprocmask and errno objects.

Use a trusted local jumps.json from o glibc-jumps --with-errno and its exact
--tools manifest. Requires a native glibc host with static pthread support,
GNU ld.bfd, readelf and bubblewrap. The recorder supplies __GI___pthread_sigmask.
No signal API is invoked by the recorder. This is a manual diagnostic link.
"""

import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys

spec = importlib.util.spec_from_file_location("trace", Path(__file__).with_name("check_glibc_jumps.py"))
trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)
jump, p = trace.jump, trace.p
checked, read, pin, expect, require = trace.checked, trace.read, trace.pin, trace.expect, trace.require
RECORDER = Path(__file__).with_name("glibc_errno_trace.c").resolve()
KEY = jump.lock.KEY
NAMES = ("__GI___sigprocmask", "__sigprocmask", "sigprocmask")
CODES = (0, 22, -1, -(1 << 31), (1 << 31) - 1, 1, 0)
HOWS = (0, 1, 2, -11223344)
ROW = struct.Struct("<11i")
PRODUCERS = ("gcc", "clang", "owned")


def expected(redirect):
    rows = []
    for worker in range(3):
        for i in range(len(NAMES) * len(HOWS) * len(CODES)):
            status = CODES[(i + worker) % len(CODES)]
            seed = 700000 + 1000 * worker + i
            after = seed if redirect or not status else status
            trap = status if redirect and status else -seed
            how = HOWS[(i // len(CODES)) % len(HOWS)]
            rows.append(ROW.pack(-int(status != 0), after, 1, how, 1, 1, 1, 1, after, trap, trap))
    return b"".join(rows)


def verify_trace(data, redirect):
    require(data == expected(redirect), "unexpected errno or call trace")
    ordinary = expected(False)
    changed = sum(data[i:i+ROW.size] != ordinary[i:i+ROW.size] for i in range(0, len(data), ROW.size))
    require(changed == (180 if redirect else 0), "missing redirected TLS control")
    return dict(records=len(data) // ROW.size, differences_from_ordinary=changed)


def linked(text, provider_visibility, redirect, *, lld_guest=False):
    """Require the distinct test cell, real shared TLS extent and direct entries."""
    rows = [line.split() for line in text.splitlines() if len(line.split()) == 8]
    names = (*NAMES, "__GI___pthread_sigmask", "errno", "__libc_errno", "__wrap___libc_errno")
    found = {name: p.one(row for row in rows if row[7] == name) for name in names}
    for name, row in found.items():
        require(int(row[6]) > 0 and int(row[2]) > 0, "unresolved " + name)
    # The guest links use LLD, which localizes hidden symbols.
    def binding(visibility):
        return "LOCAL" if lld_guest and visibility == "HIDDEN" else "GLOBAL"

    fn = found[NAMES[0]]
    for name, visibility in zip(NAMES, ("HIDDEN", "HIDDEN", "DEFAULT")):
        entry = found[name]
        require(entry[1:4] == fn[1:4] and entry[6] == fn[6] and entry[3] == "FUNC"
                and entry[4:6] == ["WEAK" if name == "sigprocmask" else binding(visibility), visibility],
                "changed signal alias " + name)
    stub = found["__GI___pthread_sigmask"]
    a, b = int(fn[1], 16), int(stub[1], 16)
    require(stub[3:6] == ["FUNC", binding(provider_visibility), provider_visibility] and a > 0 and b > 0
            and (a + int(fn[2]) <= b or b + int(stub[2]) <= a), "missing or overlapping recorder")
    for name in names[-3:]:
        hidden = name == "__libc_errno" or (name == "__wrap___libc_errno" and redirect and not lld_guest)
        visibility = "HIDDEN" if hidden else "DEFAULT"
        require(found[name][2:6] == ["4", "TLS", binding(visibility), visibility], "wrong TLS symbol " + name)
    original, alias, trap = (found[n] for n in names[-3:])
    require(original[1] == alias[1] and original[6] == alias[6]
            and abs(int(original[1], 16) - int(trap[1], 16)) >= 4, "incorrect TLS cells")
    tls, = [row for row in rows if row[0] == "TLS"]
    stack, = [row for row in rows if row[0] == "GNU_STACK"]
    require(tls[6] == "R" and int(tls[7], 16) >= 4 and stack[6] == "RW"
            and all(int(tls[4], 16) <= int(s[1], 16) <= int(tls[5], 16) - 4
                    and int(s[1], 16) % 4 == 0 for s in (original, trap)), "wrong TLS or stack segment")
    require((lld_guest or "IBT, SHSTK" in text) and "INTERP" not in text and " DYNAMIC " not in text
            and "EXEC (Executable file)" in text, "wrong static ELF or protection profile")
    return found


def cross_failure(lane, base, selected, *, with_unwind=False):
    capture = base / "product/capture"
    expect(lane, status="FRONTEND_BLOCKED", capture=pin(capture / "report.json"))
    journal = read(lane["capture"])
    expect(journal, capture_complete=False, unit_inventory_complete=False, runtime_complete=False)
    files = {checked(item) for item in lane["capture_inputs"]}
    require(len(files) == len(lane["capture_inputs"]) and all(p.is_relative_to(base) for p in files),
            "changed cross-target capture files")
    for name, action in selected.items():
        folder = jump.inventory.folder(name)
        expect(lane["gcc"][name], object=pin(base / "configured" / folder / (name + ".os")), **action["gcc"])
        unit = lane["units"][name]
        path = capture / "source-origin/source" / action["gcc"]["source"]
        expect(unit, source=pin(path))
        require(path in files, "missing original source")
        if name in jump.UNITS:
            expect(unit, status="CAPTURED_ONLY", reference_object=pin(base / "product/build/setjmp" / (name + ".os")))
            expect(unit["original_llvm"], sha256=action["llvm_sha256"])
            require(checked(unit["original_llvm"]) in files, "missing original LLVM")
        else:
            expect(unit["source"], sha256=action["source_sha256"])
    failed = jump.UNWIND if with_unwind else jump.ERRNO
    if with_unwind:
        expect(lane["units"][jump.ERRNO], status="NOT_ATTEMPTED")
    record = lane["units"][failed]
    expect(record, status="FRONTEND_REJECTED", diagnostic="cannot apply asm label to function after its first use",
           log=pin(capture / "build-3.log"), header=pin(capture / "source-origin/source/include/stdlib.h"))
    expect(record["header"], sha256=selected[failed]["header_sha256"])
    expect(journal["build_steps"][-1], log_artifact=record["log"])
    expect(lane["units"][jump.SIGNAL], status="NOT_ATTEMPTED")
    jump.require_signal_diagnostic(checked(record["log"]).read_text(), record["diagnostic"])


def held(source, tools, directory, *, with_unwind=False, with_cleanup=False):
    require(not (with_unwind and with_cleanup), "conflicting cleanup and unwind profiles")
    profile = "cleanup" if with_cleanup else "unwind" if with_unwind else "errno"
    with_unwind = with_unwind or with_cleanup
    trace.require_profile(source, f"ostadix.glibc-jump-{profile}-probe/v1")
    expect(source, status="BLOCKED", toolchain=tools,
           tls_profile=jump.TLS, selected_units_readmitted=False, failures=[], **jump.LIMITS)
    require(set(source["lanes"]) == set(p.linux.ROUTES) and
            {a: m for _, a, m in p.linux.ROUTES.values()} == trace.ROUTES, "unexpected target inventory")
    catalog = read(source["commands"][0]["stdout"])
    p.linux.isa.validate_catalog(catalog)
    current = p.linux.isa.registry_catalog(checked(source["source_registry"]).read_text())
    require(not p.linux.isa.catalog_differences(current, catalog)
            and current == p.linux.isa.registry_catalog(p.linux.REGISTRY.read_text()), "changed ISA catalog")
    require(("cleanup_manifest" in source) == with_cleanup, "wrong cleanup profile")
    require(("unwind_manifest" in source) == with_unwind, "wrong unwind profile")
    require(checked(source["manifest"]).read_bytes() == jump.MANIFEST.read_bytes(), "changed original actions")
    manifests = read(source["manifest"])["targets"]
    extra = [(jump.SIGNAL, "signal_manifest", jump.SIGNAL_MANIFEST),
             (jump.ERRNO, "errno_manifest", jump.ERRNO_MANIFEST)]
    if with_unwind:
        extra.append((jump.UNWIND, "unwind_manifest", jump.UNWIND_MANIFEST))
    if with_cleanup:
        extra.append((jump.CLEANUP, "cleanup_manifest", jump.CLEANUP_MANIFEST))
    for name, manifest, local in extra:
        require(checked(source[manifest]).read_bytes() == local.read_bytes(), "changed " + manifest)
        for key, record in read(source[manifest])["targets"].items():
            manifests[key][name] = record
    names = set(jump.inventory.WITH_CLEANUP if with_cleanup else
                jump.inventory.WITH_UNWIND if with_unwind else jump.inventory.WITH_ERRNO)
    for key, lane in source["lanes"].items():
        require(set(lane["units"]) == set(lane["gcc"]) == names, "missing original actions")
        if key != KEY:
            cross_failure(lane, directory / key, manifests[key], with_unwind=with_unwind)
            if with_cleanup:
                expect(lane["units"][jump.CLEANUP], status="NOT_ATTEMPTED")
            continue
        expect(lane, status="DYNAMIC_CALLBACK_BLOCKED" if with_cleanup else "SELECTED_UNITS_READMITTED")
        expect(lane, signal_calls=jump.signal_edges(
            {k: read(lane["units"][k]["claimed_module"]) for k in jump.inventory.GROUP}))
        coverage = read(lane["lowering"])
        if with_cleanup:
            require("signal_resolution" not in lane, "incomplete symbol inventory cannot establish resolution")
            expect(lane, remaining_issues=coverage["issues"])
            jump.check_cleanup_failure(coverage, lane)
        else:
            expect(lane, signal_resolution=jump.signal_resolution(coverage, lane["units"]))
    return manifests[KEY]


def build(report, directory, runner, inputs):
    def command(label, argv):
        row = runner.command(argv, directory, label)
        require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed " + label)

    cc = checked(runner.tools["cc"])
    common = [cc, "--target=x86_64-unknown-linux-gnu", "-pthread"]
    obj = directory / "recorder.o"
    command("cc", [*common, "-O2", "-fno-builtin", "-fcf-protection=full", "-std=c17",
                   "-Wall", "-Wextra", "-Werror", "-c", RECORDER, "-o", obj])
    report["recorder_object"] = pin(obj)
    for provider, caller, redirect in itertools.product(PRODUCERS, PRODUCERS, (False, True)):
        label = f"{provider}-{caller}-" + ("redirect" if redirect else "direct")
        path = directory / label
        linkmap = directory / (label + ".map")
        pair = inputs[provider][jump.ERRNO], inputs[caller][jump.SIGNAL]
        command("link-" + label, [*common, "-static", "-Wl,-z,noexecstack", "-Wl,-Map," + str(linkmap),
                "--ld-path=" + str(checked(report["linker"])), "-o", path, checked(report["recorder_object"]),
                checked(pair[1]), checked(pair[0]), *(["-Wl,--wrap=__libc_errno"] if redirect else [])])
        body = linkmap.read_text()
        # Keep the actual static support files for this host. Extract only
        # linker-produced LOAD rows from this fresh trusted diagnostic.
        loads = [line[5:] for line in body.splitlines() if line.startswith("LOAD ")]
        selected = [x["path"] for x in (report["recorder_object"], pair[1], pair[0])]
        require([p for p in loads if p in selected] == selected
                and "libc.a(errno.o)" not in body and "libc.a(sigprocmask.o)" not in body, "wrong map")
        support = [pin(Path(path)) for path in loads if path not in selected]
        require(support and report.setdefault("host_support", support) == support, "changed host support")
        row = report["images"][label] = dict(image=p.linux.hosted.executable(path, 62), link_map=pin(linkmap),
                                             provider=provider, caller=caller, redirected=redirect)
        text = p.elf_table(runner, "elf-" + label, path, "-lsn")
        row["symbols"] = linked(text, "DEFAULT" if caller == "gcc" else "HIDDEN", redirect)


def recheck(report):
    p.gcc.recheck_logs(report["commands"])
    for item in (report["tools"], report["jumps"], report["linker"], report["recorder_object"],
                 *report["helpers"], *report["host_support"], *report["tool_pins"].values()):
        checked(item)
    held(read(report["jumps"]), report["tools"], checked(report["jumps"]).parent)
    for group in report["objects"].values():
        for item in group.values():
            checked(item)
    for image in report["images"].values():
        for key in ("image", "link_map", "output"):
            if key in image:
                checked(image[key])


def observe(report, directory):
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    source, config = read(report["jumps"]), read(report["tools"])
    selected = held(source, report["tools"], checked(report["jumps"]).parent)
    root = checked(report["jumps"]).parent / KEY
    report["source_statuses"] = {k: lane["status"] for k, lane in source["lanes"].items()}
    report["helpers"] = [pin(path) for path in (__file__, RECORDER, trace.__file__, jump.__file__, p.__file__,
                                                jump.HELPER, p.linux.__file__, p.linux.hosted.__file__, p.imp.__file__,
                                                p.READELF, "/usr/bin/bwrap", sys.executable)]
    report["platform"] = platform.platform()
    report["cpu"] = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                         if line.startswith("model name"))
    report["tool_pins"] = {k: config["tools"][k] for k in ("cc", "llvm_library", "ocorec", "olangc")}
    report["linker"] = pin("/usr/bin/ld.bfd")
    for tool in report["tool_pins"].values():
        checked(tool)
    runner = p.imp.Replay(report, directory, config, None)
    report["environment"] = runner.environment
    pairs = trace.paired(source["lanes"][KEY], root, "x86_64", selected, runner, with_errno=True)
    inputs = report["objects"] = {k: dict(zip(jump.inventory.WITH_ERRNO, objs, strict=True))
                                  for k, objs in pairs.items()}
    build(report, directory, runner, inputs)
    require(len(report["images"]) == 18, "missing image")
    recheck(report)
    for label, row in report["images"].items():
        path = checked(row["image"])
        row.update(argv=[str(path)], cwd=str(directory))
        result = subprocess.run(row["argv"], cwd=directory, env=runner.environment,
                                capture_output=True, timeout=15)
        output = directory / (label + ".bin")
        output.write_bytes(result.stdout)
        row.update(output=pin(output), status=result.returncode, stderr_hex=result.stderr.hex())
        require(not result.returncode and not result.stderr, "failed image " + label)
        row.update(verify_trace(result.stdout, row["redirected"]))
    recheck(report)
    report["status"] = "MATCHED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("jumps", "tools", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    return run(parser.parse_args())


def run(args):
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    report = dict(schema="ostadix.glibc-errno-traces/v1", status="FAILED", commands=[], failures=[], images={},
                  scope="Manual x86-64 static links. The test recorder supplies __GI___pthread_sigmask. "
                        "No signal behavior, TLS lifecycle, CET enforcement, runtime or provider qualification.",
                  runtime_link_performed=False, **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
    try:
        report.update(jumps=pin(args.jumps), tools=pin(args.tools))
        observe(report, directory)
    except Exception as e:
        report["failures"].append(f"{type(e).__name__}: {e}")
    path = directory / "traces.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"])))
    return 0 if report["status"] == "MATCHED" else 1


if __name__ == "__main__":
    sys.exit(main())
