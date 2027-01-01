#!/usr/bin/env python3
"""Check glibc pthread_sigmask in disposable single-threaded Linux processes.

Run on native x86-64 Linux with QEMU user mode for AArch64 and RV64GC.
Keep the original glibc-pthread-sigmask output directory intact. All three
targets must report SIGNAL_PROVIDERS_BLOCKED with a verified object.
Each child changes only its own mask. No signal delivery or production
failure handler is tested.

Exit 0 means MATCHED. Exit 1 means BLOCKED when the recorded kernel
boundary differs across targets, or FAILED for a broken check. See
traces.json for the raw differences. Exit 2 means an argument or output
directory error.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys


spec = importlib.util.spec_from_file_location("hold", Path(__file__).with_name("check_glibc_sighold.py"))
hold = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hold)
trace, jump, p = hold.trace, hold.jump, hold.p
checked, pin, read, require = hold.checked, hold.pin, hold.read, hold.require
MASK, GUARDS, PRODUCERS = hold.MASK, hold.GUARDS, hold.PRODUCERS
PROFILE = "ostadix.glibc-pthread-sigmask-probe/v1"
ENTRY = "__GI___pthread_sigmask"
FAIL, COPY = "__stack_chk_fail_local", "__GI_memcpy"
COMPAT = {"x86_64": "2.2.5", "aarch64": "2.17", "riscv64": "2.27"}
PROBES = (9, 10, 12, 14, 19, *range(31, 65))
ROW = 304


def bits(*numbers):
    return sum(1 << (n - 1) for n in numbers)


def cases():
    # Linux mask words. The glibc wrapper removes private NPTL signals
    # 32/33, the kernel cannot block 9/19, and 34..64 cover real-time bits.
    patterns = (0, bits(10), bits(12, 14), bits(9, 19), bits(32), bits(33), bits(32, 33, 10, 14),
                bits(34, 63), bits(34, 64), bits(9, 19, 32, 33, 12, 34, 63),
                bits(9, 19, 32, 33, 12, 34, 64), *(bits(n) for n in range(34, 65)))
    for seed in (0, bits(10, 12, 34)):
        for how in (0, 1, 2, -1, 3, -(1 << 31), (1 << 31) - 1):
            for pattern in patterns:
                for old in (0, 2):
                    yield seed, how, pattern, old | 1
            # A query with newmask == NULL ignores how, including invalid values.
            for old in (0, 2):
                yield seed, how, bits(12, 32, 33), old


BASELINES = len(list(cases()))


def grid():
    return b"".join(struct.pack("<5Q", seed, how & MASK, pattern, flags, GUARDS[i % len(GUARDS)])
                    for i, (seed, how, pattern, flags) in enumerate(cases()))


def expected():
    """Absolute Linux contract used on every target, including the top bits."""
    raw = bytearray()
    for i, (seed, how, pattern, flags) in enumerate(cases()):
        guard = GUARDS[i % len(GUARDS)]
        current, result = seed, 0
        mask = pattern & ~bits(9, 19, 32, 33)
        if flags & 1:
            if how == 0:
                current = seed | mask
            elif how == 1:
                current = seed & ~mask
            elif how == 2:
                current = mask
            else:
                result = 22  # EINVAL, oldmask untouched
        new = [(guard ^ (0x0102030405060708 * (j+1)) ^ i) & MASK for j in range(16)]
        old = [MASK - value for value in new]
        new[0] = pattern
        if flags & 2 and result == 0:
            old[0] = seed
        raw += struct.pack("<38Q", i, seed, current, result, guard, guard, *new, *old)
    return bytes(raw)


def exports(arch):
    return ("__pthread_sigmask", "__pthread_sigmask_2", "pthread_sigmask@@GLIBC_2.32",
            "pthread_sigmask@GLIBC_" + COMPAT[arch])


def source_edges(raw, arch, producer):
    require(arch in COMPAT and producer in PRODUCERS, "unknown mask profile")
    names = {ENTRY: 2, **dict.fromkeys(exports(arch), 0)}
    providers = {COPY: 0} if arch == "riscv64" and producer == "clang" else {}
    providers[FAIL] = 2
    body, edges = hold.guarded_edges(raw, arch, producer, names, providers)
    opcode = {"x86_64": "0f05", "aarch64": "010000d4", "riscv64": "73000000"}[arch]
    step = {"x86_64": 1, "aarch64": 4, "riscv64": 2}[arch]
    insn = bytes.fromhex(opcode)
    offset = p.one(i for i in range(0, len(body), step) if body.startswith(insn, i))
    end = edges["calls"][FAIL]
    if arch == "x86_64":
        post = "64482b14" if producer == "gcc" else "64488b04"
        reads = edges["fs40_reads"]
        for form in ("64488b04", post):
            op = bytes.fromhex(form + "2528000000")
            at = body.find(op, reads[-1]+9 if reads else 0)
            require(at >= 0 and body.count(op) == (1 if producer == "gcc" else 2), "changed FS:40 guard")
            reads.append(at)
        require(reads[0] < offset < reads[1] < end, "guard order")
    else:
        guards = edges["guard_loads"]
        require(guards[0][1] < offset < end and
                (len(guards) == 1 or offset < guards[1][0] < guards[1][1] < end), "guard order")
    edges.update(syscall=offset, entries=names)
    return body, edges


def linked(arch, image, table, source, producer, relax, *, linker):
    def observer(machine, addresses, bodies, rows, symbol, relaxed):
        raw = {"x86_64": "b80e00000041ba080000000f05c3",
               "aarch64": "e81080d2030180d2010000d4c0035fd6",
               "riscv64": "93087008a146730000008280"}
        require(bodies["raw_mask"] == bytes.fromhex(raw[machine]), "changed raw mask reference")
        # GNU ld retains ELF version spellings in these static diagnostics.
        # LLD leaves two unversioned public names for this same function.
        require(linker in ("lld", "bfd"), "unknown linker")
        names = exports(machine)
        if linker == "lld":
            names = (*names[:2], "pthread_sigmask", "pthread_sigmask")
        aliases = [r for r in rows if r[-1].startswith(("__pthread_sigmask", "pthread_sigmask"))
                   and r[3] != "FILE"]
        owner = p.one(r for r in rows if r[-1] == ENTRY)
        require(sorted(r[-1] for r in aliases) == sorted(names) and
                all(r[1:4] == owner[1:4] and r[4:7] == ["GLOBAL", "DEFAULT", owner[6]]
                    for r in aliases), "changed linked mask aliases")
        site, size = symbol("fixture_call", "NOTYPE")
        at = site - addresses["observed_call"]
        length = {"x86_64": 5, "aarch64": 4, "riscv64": 4 if relaxed else 8}[machine]
        wrapper = bodies["observed_call"]
        require(not size and 0 < at < len(wrapper) - length, "missing mask call in observer")
        hold.observer_edge(machine, site, wrapper[at:at+length], addresses[ENTRY], True, relaxed)
        return dict(aliases=list(names), observer_call=site)

    return hold.guarded_image(arch, image, table, source, producer, relax, ENTRY, source_edges,
                              {COPY: "observe_copy", FAIL: "observe_failure"}, grid(), hidden=True,
                              helpers=("raw_mask",), inspect_observer=observer)


def build(lane, runner, original):
    hold.build_observers(lane, runner, original, "pthread_sigmask", grid(), BASELINES, linked)


def compare(raw_probe, raw_calls, arch):
    """Compare to one unconditional Linux oracle. Preserve every discrepancy."""
    require(arch in COMPAT, "unknown mask profile")
    require(len(raw_probe) == 8 * len(PROBES), "incomplete or trailing syscall observations")
    probe = []
    for n, (value,) in zip(PROBES, struct.iter_unpack("<Q", raw_probe), strict=True):
        target = 0 if n in (9, 19) else bits(n)
        if value != target:
            probe.append(dict(signal=n, expected=target, observed=value))

    baseline = expected()
    require(len(raw_calls) == len(baseline) == BASELINES * ROW, "incomplete or trailing mask records")
    changed = []
    for i in range(BASELINES):
        start = i * ROW
        if raw_calls[start:start+ROW] == baseline[start:start+ROW]:
            continue
        before = struct.unpack_from("<38Q", baseline, start)
        actual = struct.unpack_from("<38Q", raw_calls, start)
        for j, (wanted, found) in enumerate(zip(before, actual, strict=True)):
            if wanted != found:
                changed.append(dict(record=i, word=j, expected=wanted, observed=found))
    return dict(raw_syscall_differences=probe, pthread_sigmask_differences=changed)


def boundary_conflict(result, arch):
    """Recognize the measured user-emulation conflict without accepting it."""
    if not any(result.values()):
        return False
    boundary = [dict(signal=n, expected=bits(n), observed=0) for n in range(61, 65)]
    require(arch in ("aarch64", "riscv64") and result["raw_syscall_differences"] == boundary,
            "raw kernel mismatch outside the recorded user-emulation boundary")
    top = bits(61, 62, 63, 64)
    mismatches = []
    for i, (_, _, after, *_) in enumerate(struct.iter_unpack("<38Q", expected())):
        if after & top:
            mismatches.append(dict(record=i, word=2, expected=after, observed=after & ~top))
    require(result["pthread_sigmask_differences"] == mismatches and len(mismatches) == 64,
            "call results differ from the direct target boundary")
    return True


def execute(lane, runner):
    arch = lane["arch"]
    require(lane["images"].keys() == hold.matrix(arch).keys(), "incomplete link matrix")
    for label, row in lane["images"].items():
        for mode in (1, 0):
            argv = [*hold.dispatch(lane, label, program="pthread_sigmask"), str(mode)]
            child = subprocess.run(argv, stdin=subprocess.DEVNULL, cwd=runner.directory,
                                   env=runner.environment, capture_output=True, timeout=25)
            output = runner.directory / f"{label}-{mode}.bin"
            output.write_bytes(child.stdout)
            row["runs"].append(dict(argv=argv, mode=mode, cwd=str(runner.directory), output=pin(output),
                                    status=child.returncode, stderr_hex=child.stderr.hex()))
    # Keep every raw child result before consulting the absolute oracle.
    for row in lane["images"].values():
        row["comparison"] = compare(*(checked(x["output"]).read_bytes() for x in row["runs"]), arch)
    assess_lane(lane)


def assess_lane(lane):
    """Match every held byte directly to the first unchanged GNU reference."""
    arch = lane["arch"]
    require(lane["images"].keys() == hold.matrix(arch).keys(), "incomplete link matrix")
    baseline = lane["images"]["gcc-bfd-no-relax"]["runs"]
    common = [checked(x["output"]).read_bytes() for x in baseline]
    require(len(common) == 2, "missing raw or glibc lane")
    result = compare(*common, arch)
    for label, row in lane["images"].items():
        producer, linker, relaxation = hold.matrix(arch)[label]
        jump.expect(row, producer=producer, linker=linker, relaxation=relaxation, comparison=result)
        require(len(row["runs"]) == 2, "missing child")
        for i, run in enumerate(row["runs"]):
            jump.expect(run, mode=1-i, status=0, stderr_hex="")
            require(checked(run["output"]).read_bytes() == common[i], "producer or linker mismatch at " + label)
    conflict = boundary_conflict(result, arch)
    lane.update(status="PROFILE_CONFLICT" if conflict else "MATCHED", same_target_bytes_match=True,
                observations_per_image=BASELINES, kernel_observations_per_image=len(PROBES), comparison=result)
    return common


def compare_all(lanes):
    require(lanes.keys() == p.linux.ROUTES.keys(), "incomplete target matrix")
    targets = {}
    for key, (_, arch, machine) in p.linux.ROUTES.items():
        lane = lanes[key]
        jump.expect(lane, arch=arch, machine=machine)
        targets[arch] = assess_lane(lane)
    pairs = []
    for a, b in (("x86_64", "aarch64"), ("x86_64", "riscv64"), ("aarch64", "riscv64")):
        pairs.append(dict(first=a, second=b, raw_syscall_equal=targets[a][0] == targets[b][0],
                          pthread_sigmask_equal=targets[a][1] == targets[b][1]))
    return pairs


def observe(report, directory):
    source = read(report["pthread_sigmask"])
    require(source.get("schema") == PROFILE, "expected --pthread-sigmask JSON from the original glibc probe")
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    jump.expect(source, status="BLOCKED", failures=[], selected_units_readmitted=False,
                tls_profile=jump.TLS, linux_syscall_profile="linux-user-raw-v1",
                toolchain=report["tools"], **jump.LIMITS)
    require(source["lanes"].keys() == p.linux.ROUTES.keys(), "missing pthread_sigmask source lane")
    for lane in source["lanes"].values():
        require(lane.get("status") == "SIGNAL_PROVIDERS_BLOCKED",
                "original pthread_sigmask requires verified emitted diagnostics on all targets")
        jump.expect(lane["units"]["pthread_sigmask"], status="VERIFIED_EMITTED_DIAGNOSTIC",
                    lowered=False, verified=True)
    inputs = hold.load("check_pthread_sigmask_inputs")
    extra = [__file__, Path(__file__).with_name("glibc_pthread_sigmask_observe.S"),
             inputs.shared.__file__, inputs.shared.HELPER, inputs.MANIFEST]
    hold.observe_guarded(report, directory, source, inputs, "pthread_sigmask", build, execute, extra)
    if not report["failures"]:
        pairs = compare_all(report["lanes"])
        count = sum(len(l["images"]) for l in report["lanes"].values())
        require(count == 24, "incomplete diagnostic matrix")
        conflict = any(l["status"] != "MATCHED" for l in report["lanes"].values())
        require(conflict == any(not x["raw_syscall_equal"] or not x["pthread_sigmask_equal"] for x in pairs),
                "inconsistent target comparison")
        report.update(status="BLOCKED" if conflict else "MATCHED",
                      blockers=["Both raw and glibc observations differ across targets on signals 61 through 64."]
                      if conflict else [], diagnostic_links=count, child_runs=count * 2,
                      records=count * BASELINES, raw_syscall_records=count * len(PROBES),
                      same_target_bytes_match=True, cross_target_bytes_match=not conflict, pairs=pairs)


def run(args):
    try:
        args.output.mkdir(mode=0o700, parents=True)
        directory = args.output.resolve(strict=True)
    except OSError as exc:
        print(f"cannot create a new output directory at {str(args.output)!r}: {exc.strerror}. "
              "Choose an unused --output path in a writable directory.", file=sys.stderr)
        return 2
    report = dict(schema="ostadix.glibc-pthread-sigmask-traces/v1", status="FAILED", commands=[], failures=[],
                  lanes={}, scope="Original pthread_sigmask static diagnostics in isolated Linux children. "
                  "Each changes only its own mask. No signal delivery or production provider qualification.",
                  stack_guard_provider_qualified=False, failure_handler_qualified=False,
                  selected_units_readmitted=False, runtime_link_performed=False,
                  **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
    try:
        report.update(pthread_sigmask=pin(args.pthread_sigmask), tools=pin(args.tools))
        observe(report, directory)
    except Exception as exc:
        report["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "traces.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"],
                          blockers=report.get("blockers", []))))
    return 0 if report["status"] == "MATCHED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pthread-sigmask", type=Path, required=True, help="trusted original glibc probe JSON")
    parser.add_argument("--tools", type=Path, required=True, help="matching pinned toolchain JSON")
    parser.add_argument("--output", type=Path, required=True, help="unused output directory for traces.json")
    return run(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
