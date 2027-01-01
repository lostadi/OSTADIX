#!/usr/bin/env python3
"""Compare _longjmp_unwind from GCC, Clang and O-core with an inert observer.

Supply --jumps DIR/jumps.json from a trusted local glibc-jumps --with-unwind
run, its matching --tools manifest and --output NEW. Builds and executes
static test images on native x86-64 Linux. Requires bubblewrap, GNU as,
readelf, ld.bfd and the pinned LLD. No thread cleanup, signal changes or
nonlocal transfer. A MATCHED trace never establishes runtime qualification.
"""
import argparse
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import shlex
import struct
import subprocess
import sys

spec = importlib.util.spec_from_file_location("errno_trace", Path(__file__).with_name("check_glibc_errno.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
trace, jump, p, KEY = probe.trace, probe.jump, probe.p, probe.KEY
pin, checked, read, require = trace.pin, trace.checked, trace.read, trace.require
OBSERVER = Path(__file__).with_name("glibc_unwind_observe.s").resolve()
MUTANT = Path(__file__).with_name("glibc_unwind_mutant.s").resolve()
CONTROLS = ("ORDINARY", "ARG", "DEPTH", "MASK", "FLAG", "FRAME", "MISSING", "VALUE")
CLEANUP = "__GI___pthread_cleanup_upto"
WRAPPER = "_longjmp_unwind"
ROW = struct.Struct("<9q10Q200s200s")
FIELDS = ("serial", "visits", "stack_argument", "cleanup_rsp", "cleanup_rbp",
          "return_pc_delta", "environment", "caller_rsp", "caller_rbp")
PRESERVED = (0x15263748596a7b8c, 0x123456789abcdef0, 0x7766554433221100,
             0x33221100ffeeddcc, 0x7f1f2f3f4f5f6f7f)


def vectors():
    values = (0, 1, -1, 17, -37, (1 << 31) - 1, -(1 << 31))
    for i, (depth, val, saved) in enumerate(itertools.product((256, 624, 4352), values, (0, 1, -1))):
        image = bytearray(hashlib.shake_256(b"jump-mask-v1" + bytes([i])).digest(200))
        struct.pack_into("<i", image, 64, saved)
        # The high half of RSI is unspecified for the i32 argument. Vary it too.
        yield struct.pack("<QiI", depth, val, 0xa5a5d001 + i) + image


def expected(i, case, control=None, resume_delta=0):
    """All stack differences are relative to S, the wrapper's incoming RSP."""
    require(control in (None, *CONTROLS) and bool(resume_delta) == (control == "ORDINARY"),
            "unknown control or misplaced resume address")
    during = after = PRESERVED
    state = bytearray(case[16:])
    flag = 1
    arg, sp, bp, env, restored = -8, 0, 248, 24, 248
    if control == "ORDINARY":
        sp, bp = -16, -8
    elif control == "ARG":
        env += 8
    elif control == "DEPTH":
        arg -= 16
    elif control == "VALUE":
        arg += struct.unpack_from("<i", case, 8)[0] - 16
    elif control == "FRAME":
        bp = restored = 256
    elif control in ("MASK", "FLAG"):
        state[72 if control == "MASK" else 64] ^= 1
    elif control == "MISSING":
        flag = arg = bp = env = 0
        during = (0,) * 5
    snapshot = state if flag else bytes(200)
    return ROW.pack(i, flag, arg, sp, bp, resume_delta, env, 8, restored, *during, *after, snapshot, state)


def compare(raw, control=None, resume_delta=0):
    cases = list(vectors())
    require(len(raw) == len(cases) * ROW.size, "missing or trailing observations")
    differences = 0
    for i, case in enumerate(cases):
        row = raw[ROW.size * i:ROW.size * (i + 1)]
        require(row == expected(i, case, control, resume_delta), f"unexpected {control or 'wrapper'} result at {i}")
        differences += row != expected(i, case)
    require(differences == (len(cases) if control else 0), "ineffective control")
    return dict(records=len(cases), differences=differences, first=dict(zip(FIELDS, ROW.unpack_from(raw))))


def relocation(table):
    """Only the cleanup PLT32 edge may relocate the wrapper text."""
    rows = p.one(group for group in table.strip().split("\n\n") if group.startswith("Relocation section '.rela.text' "))
    header, _, entry = rows.splitlines()
    fields = entry.split()
    symbol = p.one(line.split() for line in table.splitlines()
                   if len(line.split()) == 8 and line.split()[-1] == CLEANUP)
    require(header.endswith(" contains 1 entry:") and len(fields) == 7 and fields[0] == "000000000000000d"
            and symbol[6] == "UND" and int(symbol[0].removesuffix(":")) > 0
            and int(fields[1], 16) == (int(symbol[0].removesuffix(":")) << 32) | 4
            and fields[2:] == ["R_X86_64_PLT32", "0000000000000000", CLEANUP, "-", "4"],
            "wrong cleanup edge")
    return dict(offset=13, kind=fields[2], symbol=fields[4], addend=-4)


def linked(table, image, control):
    """Bind the real tail jump to the linked recorder, including its precise displacement."""
    raw, segments = trace.static_segments(image, True)
    require([s[1] for s in segments if s[0] == 0x6474e551] == [6] and
            all(s[1] in (4, 5, 6) and s[2] + s[5] <= len(raw) for s in segments if s[0] == 1),
            "invalid static image permissions or extents")
    rows = [line.split() for line in table.splitlines() if len(line.split()) == 8]

    def symbol(name):
        return p.one(row for row in rows if row[7] == name)

    entries = {}
    bodies = {}
    for name in ("_start", WRAPPER, CLEANUP, "__stack_chk_fail_local"):
        row = symbol(name)
        hidden = name in (CLEANUP, "__stack_chk_fail_local")
        bindings = ("GLOBAL", "LOCAL") if hidden else ("GLOBAL",)
        addr, size = int(row[1], 16), int(row[2])
        require(row[3] == "FUNC" and row[4] in bindings and row[5] == ("HIDDEN" if hidden else "DEFAULT")
                and int(row[6]) > 0 and size >= 4, "wrong linked function " + name)
        require(all(a + n <= addr or addr + size <= a for a, n in entries.values()), "overlapping entries")
        start = p.one(s[2] + addr - s[3] for s in segments if s[:2] == (1, 5)
                      and s[3] <= addr and addr + size <= s[3] + s[5])
        entries[name] = addr, size
        bodies[name] = raw[start:start+size]
        require(bodies[name].startswith(bytes.fromhex("f30f1efa")), "missing ENDBR64")
    require(entries["_start"][0] == struct.unpack_from("<Q", raw, 24)[0] and
            bodies["__stack_chk_fail_local"] == bytes.fromhex("f30f1efa0f0b"), "entry or tripwire changed")
    target = entries[CLEANUP][0]
    start, size = entries[WRAPPER]
    if control is None:
        prefix = bytes.fromhex("f30f1efa554889e54889e65de9")
        require(bodies[WRAPPER] == prefix + struct.pack("<i", target - start - 17), "wrong protected tail jump")
    delta = 0
    if control == "ORDINARY":
        resume = int(symbol("mutant_resume")[1], 16)
        after = int(symbol("observer_resume")[1], 16)
        base, length = entries["_start"]
        require(start + 5 <= resume < start + size and base + 5 <= after < base + length
                and bodies[WRAPPER][resume-start-5:resume-start] == b"\xe8" + struct.pack("<i", target - resume),
                "missing ordinary-call control")
        delta = resume - after
    return dict(entries=entries, resume_delta=delta)


def build(report, directory, runner, inputs):
    def command(label, argv):
        row = runner.command(argv, directory, label)
        require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed " + label)

    require(set(inputs) == set(probe.PRODUCERS), "incomplete comparison")
    tools = report["tool_pins"]
    assembler = checked(tools["as"])
    linkers = {"bfd": [checked(tools["bfd"])], "lld": [checked(tools["lld"]), "-flavor", "gnu"]}
    cases = directory / "cases.bin"
    cases.write_bytes(b"".join(vectors()))
    report["cases"] = pin(cases)
    observer = directory / "observer.o"
    command("as-observer", [assembler, "--64", OBSERVER, "-o", observer])
    report["observer"] = pin(observer)
    report["edges"] = {k: relocation(p.elf_table(runner, "reloc-" + k, checked(v), "-rs"))
                       for k, v in inputs.items()}
    objects = report["wrappers"] = dict(inputs)
    for name in CONTROLS:
        obj = directory / (name + ".o")
        command("as-" + name, [assembler, "--64", "--defsym", name + "=1", MUTANT, "-o", obj])
        objects[name] = pin(obj)
    for origin, item in objects.items():
        for kind, linker in linkers.items():
            label = origin + "-" + kind
            image = directory / label
            command("link-" + label, [*linker, "-static", "-e", "_start", "--no-undefined", "--no-relax",
                    "-z", "noexecstack", "-z", "cet-report=error", "-o", image,
                    checked(report["observer"]), checked(item)])
            control = origin if origin in CONTROLS else None
            row = report["images"][label] = dict(image=p.linux.hosted.executable(image, 62), control=control)
            table = p.elf_table(runner, "elf-" + label, image, "-s")
            row.update(linked(table, checked(row["image"]), control))


def execute(report, directory, runner):
    images = report["images"]
    require(set(images) == {o + "-" + k for o in (*probe.PRODUCERS, *CONTROLS) for k in ("bfd", "lld")},
            "incomplete link matrix")
    baseline = None
    for label, row in images.items():
        path = checked(row["image"])
        row.update(argv=[str(path)], cwd=str(directory))
        result = subprocess.run(row["argv"], cwd=directory, env=runner.environment, capture_output=True, timeout=10)
        output = directory / (label + ".bin")
        output.write_bytes(result.stdout)
        row.update(output=pin(output), status=result.returncode, stderr_hex=result.stderr.hex())
        require(not result.returncode and not result.stderr, "failed image " + label)
        row.update(compare(result.stdout, row["control"], row["resume_delta"]))
        if row["control"] is None:
            if baseline is None:
                baseline = result.stdout
            require(result.stdout == baseline, "cross-linker or producer mismatch")
    report["matched"] = sum(row["records"] for row in images.values() if row["control"] is None)
    report["negative"] = sum(row["differences"] for row in images.values())


def make_action(lane, base, key, config, rebuild, *, cleanup=False):
    """Recompute the original command and dependency set from the retained Make log."""
    prior = read(rebuild)["lanes"][key]["compile"]
    source = Path(prior["cwd"]).parent
    build = Path(prior["object"]["path"]).parents[1]
    arch = p.linux.ROUTES[key][1]
    sdk = Path("/usr/lib/gcc") if key == KEY else checked(rebuild).parent / "packages" / arch
    sysroot = Path("/usr") if key == KEY else Path(config["clang_targets"][key]["sysroot"])
    name = jump.CLEANUP if cleanup else jump.UNWIND
    target = build / jump.inventory.folder(name) / (name + ".os")
    log = pin(base / ("make-cleanup.stdout" if cleanup else "make-jumps.stdout"))
    make = p.one(c for c in lane["commands"] if c["stdout"] == log)
    trace.expect(make, status=0, cwd=str(base))
    require(make["argv"][-1] == str(target), "wrong original Make target")
    argv = p.one(shlex.split(line) for line in checked(log).read_text().splitlines() if f"-o {target} " in line)
    trace.expect(lane["gcc_tools"], producer=pin(argv[0]))
    gcc = jump.gcc_unit((source, build, sdk, sysroot), base / "configured", name, argv)
    native = dict(pointer_bits=64, little_endian=True, triple=arch + "-unknown-linux-gnu",
                  abi="lp64d" if arch == "riscv64" else None)
    spec = dict(target=arch + "-unknown-none", native_target=native)
    obj = p.check.check_diagnostic_object(checked(gcc["object"]), spec)
    trace.expect(lane["gcc"][name], diagnostic_object=obj, **gcc)
    return gcc["inputs"]


def held(source, tools, directory, *, with_cleanup=False):
    selected = probe.held(source, tools, directory, with_unwind=not with_cleanup, with_cleanup=with_cleanup)
    names = jump.inventory.WITH_CLEANUP if with_cleanup else jump.inventory.WITH_UNWIND
    config, rebuild = read(tools), read(source["provider"])["objects"]
    for key, lane in source["lanes"].items():
        base = directory / key
        build, capture = base / "product/build", base / "product/capture"
        recipe = read(lane["recipe"])
        require(jump.inventory.actions(recipe) == names, "incomplete unwind recipe")
        trace.expect(lane, capture=pin(capture / "report.json"))
        journal = read(lane["capture"])
        expected = None if key == KEY else jump.UNWIND
        actions = jump.inventory.journal(recipe, capture / "source-origin/source", build,
                                         journal["invocations"], stopped_at=expected)
        actions = {name: event for name, _, event, _ in actions}
        if with_cleanup:
            result = lane["units"][jump.CLEANUP]
            deps = make_action(lane, base, key, config, rebuild, cleanup=True)
            require(deps[0]["sha256"] == result["source"]["sha256"], "changed cleanup source")
            if key == KEY:
                record = actions[jump.CLEANUP]
                generated = jump.check_unwind_include(record, base, jump.CLEANUP)
                trace.expect(lane, cleanup_include=generated)
                require(generated["generated_header"] in deps, "changed generated cleanup header")
                trace.expect(result, reference_object=jump.inventory.completed(jump.CLEANUP, record, result["source"], build))
                trace.expect(record["units"][0]["ir"], **result["original_llvm"])
            else:
                require("cleanup_include" not in lane, "unexpected attempted cleanup action")
        event = actions[jump.UNWIND]
        include = jump.check_unwind_include(event, base)
        trace.expect(lane, unwind_include=include)
        unit = lane["units"][jump.UNWIND]
        trace.expect(event, sources=[unit["source"]], exit_code=int(key != KEY))
        inputs = make_action(lane, base, key, config, rebuild)
        require(inputs[0]["sha256"] == unit["source"]["sha256"] and include["generated_header"] in inputs,
                "changed GCC source or generated include")
        if key == KEY:
            trace.expect(unit, reference_object=jump.inventory.completed(jump.UNWIND, event, unit["source"], build))
            trace.expect(event["units"][0]["ir"], **unit["original_llvm"])
        else:
            trace.expect(event, outputs=[], units=[])
    return selected


def recheck(report):
    p.gcc.recheck_logs(report["commands"])
    for item in (report["tools"], report["jumps"], report["observer"], report["cases"],
                 *report["helpers"], *report["tool_pins"].values(), *report["wrappers"].values()):
        checked(item)
    held(read(report["jumps"]), report["tools"], checked(report["jumps"]).parent)
    for group in report["objects"].values():
        for item in group.values():
            checked(item)
    for image in report["images"].values():
        for key in ("image", "output"):
            if key in image:
                checked(image[key])


def observe(report, directory):
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    source, config = read(report["jumps"]), read(report["tools"])
    root = checked(report["jumps"]).parent
    selected = held(source, report["tools"], root)
    report["source_statuses"] = {k: lane["status"] for k, lane in source["lanes"].items()}
    lane = source["lanes"][KEY]
    report["outstanding"] = lane["signal_resolution"]["outstanding"]
    report["helpers"] = [pin(path) for path in (__file__, OBSERVER, MUTANT, probe.__file__, trace.__file__,
                                                jump.__file__, jump.HELPER, p.__file__, p.linux.__file__,
                                                p.linux.hosted.__file__, p.imp.__file__, p.READELF,
                                                "/usr/bin/bwrap", sys.executable)]
    report["platform"] = platform.platform()
    report["cpu"] = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                         if line.startswith("model name"))
    tools = report["tool_pins"] = {k: config["tools"][k] for k in ("lld", "llvm_library", "ocorec", "olangc")}
    tools.update({"as": pin("/usr/bin/as"), "bfd": pin("/usr/bin/ld.bfd")})
    for item in tools.values():
        checked(item)
    runner = p.imp.Replay(report, directory, config, None)
    report["environment"] = runner.environment
    pairs = trace.paired(lane, root / KEY, "x86_64", selected, runner, with_unwind=True)
    report["objects"] = {k: dict(zip(jump.inventory.WITH_UNWIND, objs, strict=True)) for k, objs in pairs.items()}
    build(report, directory, runner, {k: group[jump.UNWIND] for k, group in report["objects"].items()})
    recheck(report)
    execute(report, directory, runner)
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
    report = dict(schema="ostadix.glibc-unwind-traces/v1", status="FAILED", commands=[], failures=[], images={},
                  scope="Manual x86-64 static links. Inert cleanup observer. "
                        "No unwind, signal behavior, CET enforcement, runtime or provider qualification.",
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
