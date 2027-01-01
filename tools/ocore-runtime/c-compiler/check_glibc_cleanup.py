#!/usr/bin/env python3
"""Observe the original glibc pthread_cleanup_upto on native x86-64 Linux.

Supply --jumps from a trusted, retained --with-cleanup run, the same --tools
and a new --output. Uses GNU as, objdump, readelf, ld.bfd, LLD and bubblewrap.
Each static child installs inert test data as its private FS arena. No host
thread, nonlocal transfer, signal handling or runtime qualification.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys

spec = importlib.util.spec_from_file_location("unwind", Path(__file__).with_name("check_glibc_unwind.py"))
unwind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unwind)
trace, jump, p, KEY = unwind.trace, unwind.jump, unwind.p, unwind.KEY
pin, checked, read, require, expect = trace.pin, trace.checked, trace.read, trace.require, trace.expect
RECORDER = Path(__file__).with_name("glibc_cleanup_observe.s").resolve()
PUBLIC, OWNER = "__pthread_cleanup_upto", "__GI___pthread_cleanup_upto"
ENDBR = bytes.fromhex("f30f1efa")
HEADER, EVENT, ARENA = 16, 64, 5120
SNAPSHOT = HEADER + 4 * EVENT
ROW = SNAPSHOT + ARENA
# Fixed virtual addresses in these static test images, independent of the linker.
ORIGIN = 0x120000500000
CB = 0x120000300000
FS, TARGET = ORIGIN + 256, ORIGIN + 4096
NODE = [ORIGIN + 4352 + 128 * i for i in range(4)]
A, B, C, D = NODE
MASK = (1 << 64) - 1
GUARDS = (0, MASK, 1 << 63, 0x0abf6000704eb823)


def encode(destination, guard):
    bits = f"{destination ^ guard:064b}"
    return int(bits[17:] + bits[:17], 2)


def pack(*v):
    return struct.pack("<" + "Q" * len(v), *v)


def put(data, addr, *v):
    data[addr - ORIGIN:addr - ORIGIN + 8 * len(v)] = pack(*v)


def cases():
    frame, dest, top = A - 32, D + 48, ORIGIN + 5120
    # Each tuple is (name, first, frame, destination, adjustment, mutation, splice).
    rows = [
        ("empty", 0, frame, dest, top, 0, 0),
        ("before", A, frame, A - 1, top, 0, 0),
        ("equal_destination", A, frame, A, top, 0, 0),
        ("equal_frame", A, A, dest, top, 0, 0),
        ("below_frame", A, A + 1, dest, top, 0, 0),
        ("one", A, frame, A + 1, top, 0, 0),
        ("exhaust", A, frame, dest, top, 0, 0),
        ("partial", A, frame, C, top, 0, 0),
        ("last", D, A, dest, top, 0, 0),
        ("wrap_destination", D, B, A, B, 0, 0),
        ("wrap_head", A, frame, dest, B, 0, 0),
        ("wrap_frame", B, A, dest, B, 0, 0),
        ("splice", A, frame, dest, top, 1, C),
        ("truncate", A, frame, dest, top, 1, 0),
        ("guard", A, frame, dest, top, 2, 0),
        ("jump_target", A, frame, dest, top, 4, 0),
        ("head", A, frame, C, top, 8, 0),
        ("callee", A, frame, dest, top, 16, 0),
        ("mixed", A, frame, dest, top, 11, D),
    ]
    for g, guard in enumerate(GUARDS):
        for name, first, low, high, adj, mutation, splice in rows:
            # Two explicit synthetic variants place the self object apart
            # from FS to make a wrong direct stackblock access observable.
            self = FS if g < 2 else ORIGIN + 2048
            arena = bytearray(hashlib.shake_256(name.encode() + bytes([g])).digest(5120))
            put(arena, FS + 16, self)
            put(arena, FS + 48, guard)
            put(arena, FS + 760, first)
            block = ORIGIN + 128
            put(arena, self + 1680, block, adj - block)
            put(arena, TARGET + 48, encode(high, guard))
            for i, addr in enumerate(NODE):
                put(arena, addr, CB + 32 * (i % 2), addr + 32)
                put(arena, addr + 24, NODE[i + 1] if i < 3 else 0,
                    mutation if i == 0 else 0, splice, guard ^ high ^ B, encode(B, guard), D)
            yield name, low, arena


def oracle(index, frame, initial, active, stale=None):
    arena = bytearray(initial)

    def word(at):
        return struct.unpack_from("<Q", arena, at - ORIGIN)[0]

    owner = word(FS + 16)
    adj = word(owner + 1680) + word(owner + 1688)

    def relative(x):
        return (x - adj) & MASK

    events = []
    node = word(FS + 760)
    first_guard = word(FS + 48)
    first_target = word(TARGET + 48)
    while node:
        raw = first_target if stale == "target" else word(TARGET + 48)
        key = first_guard if stale == "guard" else word(FS + 48)
        high = ((raw >> 17) | ((raw & 131071) << 47)) ^ key
        if relative(node) >= relative(high):
            break
        if relative(node) <= relative(frame):
            node = 0
            break
        if node not in NODE or len(events) >= 4:
            raise ValueError("invalid original callback chain")
        arg = word(node + 8)
        old_next = word(node + 24)
        events.append(pack(word(node), arg, old_next, word(FS + 48), word(TARGET + 48), word(FS + 760), 8, 1))
        mode = word(arg) if active else 0
        if mode & 1:
            put(arena, node + 24, word(arg + 8))
        if mode & 2:
            put(arena, FS + 48, word(arg + 16))
        if mode & 4:
            put(arena, TARGET + 48, word(arg + 24))
        if mode & 8:
            put(arena, FS + 760, word(arg + 32))
        if mode & 16:
            put(arena, B, CB)
        node = old_next if stale == "next" else word(node + 24)
    put(arena, FS + 760, node)
    return pack(index, len(events)) + b"".join(events).ljust(256, b"\0") + arena


def workload():
    grid = bytearray()
    for i, (name, frame, arena) in enumerate(cases()):
        grid += pack(frame) + arena
        stale = {"splice": "next", "truncate": "next", "guard": "guard", "jump_target": "target"}.get(name)
        if stale and oracle(i, frame, arena, True, stale) == oracle(i, frame, arena, True):
            raise ValueError("insensitive stale-read control")
    return bytes(grid)


def compare(raw, active):
    items = list(cases())
    require(active in (0, 1) and len(raw) == len(items) * ROW, "missing or trailing records")
    visits = differences = 0
    for i, (name, frame, arena) in enumerate(items):
        row = raw[ROW * i:ROW * (i + 1)]
        require(row == oracle(i, frame, arena, active), f"changed cleanup record {i} ({name})")
        visits += struct.unpack_from("<Q", row, 8)[0]
        differences += row[:SNAPSHOT] != oracle(i, frame, arena, False)[:SNAPSHOT]
    require(differences == (28 if active else 0), "ineffective callback alteration")
    return dict(records=len(items), visits=visits, different_call_sequences=differences)


def disassembly(text):
    """Decode the entire single function with GNU objdump from its entry."""
    body = bytearray()
    calls = []
    for line in text.splitlines():
        if "\t" not in line:
            continue
        address, encoded, asm = line.split("\t", 2)
        data = bytes.fromhex(encoded)
        require(address.endswith(":") and int(address[:-1], 16) == len(body) and data
                and "(bad)" not in asm and "notrack" not in asm, "unmapped instruction or untracked transfer")
        body.extend(data)
        if "call" in asm:
            words = asm.split()
            targets = {b"\xff\x13": "*(%rbx)", b"\x41\xff\x17": "*(%r15)", b"\xff\xd0": "*%rax"}
            require(len(words) == 2 and words[0] in ("call", "callq") and words[1] == targets.get(data),
                    "unexpected callback call form")
            calls.append(dict(instruction=asm.strip(), encoded=data.hex(), resume_offset=len(body)))
    require(len(calls) == 1 and body.startswith(ENDBR) and calls[0]["resume_offset"] < len(body),
            "expected one protected indirect call")
    return bytes(body), calls[0]


def linked(table, image, body, offset, data):
    """Bind the two entries to the same unaltered code and the recorder to that call."""
    raw, segments = trace.static_segments(image, True)
    require(raw[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", raw, 18)[0] == 62
            and all(s[0] != 7 and (s[0] != 1 or s[1] in (4, 5, 6)) for s in segments),
            "wrong target, PT_TLS or unsafe segment")
    end = 0
    for s in segments:
        if s[0] == 1:
            _, _, file_offset, base, _, file_size, size, align = s
            require(file_size <= size and file_offset + file_size <= len(raw)
                    and base + size <= 1 << 64 and base >= end
                    and align == 4096 and (base - file_offset) % align == 0,
                    "short, overlapping or misaligned load segment")
            end = (base + size + align - 1) & -align
    symbols = [line.split() for line in table.splitlines() if len(line.split()) == 8]

    def symbol(name):
        return p.one(s for s in symbols if s[7] == name)

    def address(name):
        return int(symbol(name)[1], 16)

    def mapped(addr, size, access):
        start = p.one(s[2] + addr - s[3] for s in segments if s[:2] == (1, access)
                      and s[3] <= addr and addr + size <= s[3] + s[5])
        require(start + size <= len(raw), "short load segment")
        return raw[start:start + size]

    require(address("arena") == ORIGIN and address("tcb") == FS and address("slot") == FS + 760
            and mapped(ORIGIN, ARENA, 6) == bytes(ARENA) and address("limit") - address("grid") == len(data)
            and mapped(address("grid"), len(data), 4) == data, "wrong synthetic data or workload")
    entries = {}
    for name in (PUBLIC, OWNER, "_start", "callback_a", "callback_b", "__stack_chk_fail_local"):
        sym = symbol(name)
        hidden = name in (OWNER, "__stack_chk_fail_local")
        addr, size = address(name), int(sym[2])
        require(sym[3] == "FUNC" and sym[4] in (("LOCAL", "GLOBAL") if hidden else ("GLOBAL",))
                and sym[5] == ("HIDDEN" if hidden else "DEFAULT") and int(sym[6]) > 0 and size >= 4,
                "wrong linked entry " + name)
        code = mapped(addr, size, 5)
        require(code.startswith(ENDBR), "missing ENDBR64 at " + name)
        if name == OWNER:
            require(sym[1:3] == symbol(PUBLIC)[1:3] and sym[6] == symbol(PUBLIC)[6] and code == body,
                    "changed cleanup alias or function bytes")
        else:
            require(all(a + n <= addr or addr + size <= a for a, n in entries.values()), "overlapping functions")
        if name == "__stack_chk_fail_local":
            require(code == ENDBR + b"\x0f\x0b", "changed tripwire")
        entries[name] = addr, size
    require(address("_start") == struct.unpack_from("<Q", raw, 24)[0] and address("callback_a") == CB
            and address("callback_b") == CB + 32 and address("callback_return") == address(OWNER) + offset,
            "wrong entry point, callback identity or expected return PC")
    return entries


def build(report, directory, runner, inputs):
    def run(label, argv):
        row = runner.command(argv, directory, label)
        require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed " + label)
        return checked(row["stdout"])

    require(set(inputs) == set(unwind.probe.PRODUCERS), "incomplete cleanup comparison")
    tools = report["tool_pins"]
    assembler = checked(tools["as"])
    linkers = {"bfd": [checked(tools["bfd"]), "-Ttext-segment=0x120000000000"],
               "lld": [checked(tools["lld"]), "-flavor", "gnu", "--image-base=0x120000000000"]}
    data = workload()
    path = directory / "grid.bin"
    path.write_bytes(data)
    report.update(cases=pin(path), callbacks={}, recorders=[])
    for active in (0, 1):
        obj = directory / f"observer{active}.o"
        run(f"as-{active}", [assembler, "--64", "--defsym", f"ACTIVE={active}", RECORDER, "-o", obj])
        report["recorders"].append(pin(obj))
    for name, obj in inputs.items():
        decoded = run("decode-" + name, [checked(tools["objdump"]), "-dwz", "-j", ".text", checked(obj)])
        body, call = disassembly(decoded.read_text())
        report["callbacks"][name] = call
        for kind, linker in linkers.items():
            for active, recorder in enumerate(report["recorders"]):
                label = f"{name}-{kind}-{active}"
                image = directory / label
                run("link-" + label, [*linker, f"-Tdata={ORIGIN:#x}", f"--section-start=.callbacks={CB:#x}",
                    "-static", "--no-undefined", "--no-relax", "-z", "noexecstack", "-z", "cet-report=error",
                    f"--defsym=callback_return={OWNER}+{call['resume_offset']}", "-e", "_start",
                    checked(recorder), checked(obj), "-o", image])
                row = report["images"][label] = dict(image=p.linux.hosted.executable(image, 62), active=active)
                table = p.elf_table(runner, "elf-" + label, image, "-s")
                row["entries"] = linked(table, checked(row["image"]), body, call["resume_offset"], data)


def execute(report, directory, runner):
    matrix = {f"{k}-{l}-{a}": a for k in unwind.probe.PRODUCERS for l in ("bfd", "lld") for a in (0, 1)}
    require(report["images"].keys() == matrix.keys(), "incomplete trace matrix")
    baseline = {}
    for label, active in matrix.items():
        row = report["images"][label]
        expect(row, active=active)
        image = checked(row["image"])
        row.update(argv=[str(image)], cwd=str(directory))
        child = subprocess.run(row["argv"], cwd=directory, env=runner.environment,
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        path = directory / (label + ".bin")
        path.write_bytes(child.stdout)
        row.update(output=pin(path), status=child.returncode, stderr_hex=child.stderr.hex())
        require(not child.returncode and not child.stderr, "failed image " + label)
        row.update(compare(child.stdout, active))
        require(child.stdout == baseline.setdefault(active, child.stdout), "cross-producer or linker difference")
    report["records"] = sum(row["records"] for row in report["images"].values())
    report["visits"] = sum(row["visits"] for row in report["images"].values())
    report["altered_sequences"] = sum(row["different_call_sequences"] for row in report["images"].values())


def recheck(report):
    p.gcc.recheck_logs(report["commands"])
    for item in (report["tools"], report["jumps"], report["cases"], *report["recorders"],
                 *report["helpers"], *report["tool_pins"].values()):
        checked(item)
    root = checked(report["jumps"]).parent
    source = read(report["jumps"])
    unwind.held(source, report["tools"], root, with_cleanup=True)
    for group in report["objects"].values():
        for item in group.values():
            checked(item)
    lane = source["lanes"][KEY]
    tools = read(report["tools"])["tools"]
    for name, unit in lane["units"].items():
        for field in ("source", "original_llvm", "consumed_llvm", "metadata", "claimed_module", "verification"):
            checked(unit[field])
        trace.readmission(unit, root / KEY / ("readmit-" + name), tools)
    for image in report["images"].values():
        for key in ("image", "output"):
            if key in image:
                checked(image[key])


def observe(report, directory):
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    source, config = read(report["jumps"]), read(report["tools"])
    root = checked(report["jumps"]).parent
    selected = unwind.held(source, report["tools"], root, with_cleanup=True)
    report["source_statuses"] = {k: lane["status"] for k, lane in source["lanes"].items()}
    lane = source["lanes"][KEY]
    report["outstanding"] = lane["cleanup_obligation"]["outstanding"]
    report["cleanup_failure"] = lane["cleanup_obligation"]["failure"]
    coverage = read(lane["lowering"])
    expect(coverage, captured_unit_count=6, required_lowering_unit_count=6, lowered_unit_count=5,
           unit_lowering_complete=False, symbol_closure_complete=False, platform_resource_closure_complete=False)
    report["source_evidence"] = {k: coverage[k] for k in ("captured_unit_count", "lowered_unit_count",
        "unit_lowering_complete", "symbol_closure_complete", "platform_resource_closure_complete")}
    report["helpers"] = [pin(path) for path in (__file__, RECORDER, unwind.__file__, unwind.probe.__file__,
        trace.__file__, jump.__file__, jump.HELPER, p.__file__, p.linux.__file__, p.linux.hosted.__file__,
        p.imp.__file__, p.READELF, "/usr/bin/bwrap", sys.executable)]
    report["platform"] = platform.platform()
    report["cpu"] = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                         if line.startswith("model name"))
    tools = report["tool_pins"] = {k: config["tools"][k] for k in ("lld", "llvm_library", "ocorec", "olangc")}
    tools.update({"as": pin("/usr/bin/as"), "bfd": pin("/usr/bin/ld.bfd"), "objdump": pin("/usr/bin/objdump")})
    for item in tools.values():
        checked(item)
    runner = p.imp.Replay(report, directory, config, None)
    report["environment"] = runner.environment
    pairs = trace.paired(lane, root / KEY, "x86_64", selected, runner, with_cleanup=True)
    report["objects"] = {k: dict(zip(jump.inventory.WITH_CLEANUP, objs, strict=True)) for k, objs in pairs.items()}
    build(report, directory, runner, {k: group[jump.CLEANUP] for k, group in report["objects"].items()})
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
    report = dict(schema="ostadix.glibc-cleanup-traces/v1", status="FAILED", commands=[], failures=[], images={},
                  scope="Manual x86-64 static links. Private FS data and inert callbacks. "
                        "No libc thread, signal, unwind, dynamic target, CET enforcement or runtime qualification.",
                  runtime_link_performed=False, dynamic_targets_resolved=False,
                  **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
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
