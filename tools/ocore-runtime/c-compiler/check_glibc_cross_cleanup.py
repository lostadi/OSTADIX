#!/usr/bin/env python3
"""Exercise captured cleanup code on a native host and two QEMU user guests.

Pass a trusted --with-cross-cleanup probe. The test supplies synthetic thread
state and inert callback functions. No unwinding, signal, thread lifecycle or
runtime behavior is qualified. All unresolved provider obligations persist.
"""
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


host = load("check_glibc_cleanup")
inputs = load("check_cross_errno_inputs")
p, trace, jump = inputs.p, inputs.trace, inputs.jump
checked, read, pin, require = trace.checked, trace.read, trace.pin, trace.require
PROFILE = "ostadix.glibc-jump-cross-cleanup-probe/v1"
PRODUCERS = host.unwind.probe.PRODUCERS
GUESTS = {"aarch64": (183, "max"), "riscv64": (243, "rv64")}
# Keep both guest arenas and callbacks fixed across producers, linkers and runs.
BASE, CALLBACK, ARENA = 0x5000000, 0x3000000, 6144
TP, TARGET = BASE + 2048, BASE + 4096
NODES = [BASE + 4608 + 128 * i for i in range(4)]
A, B, C, D = NODES
ARM_GUARD = 0x0abf6000704eb823
HEADER, ROW = 272, 272 + ARENA
pack = host.pack


def layout(arch):
    # Original glibc 2.39 pthread and jump-buffer fields on these two builds.
    require(arch in GUESTS, "unknown guest")
    return (TP - 1856, ARM_GUARD) if arch == "aarch64" else (TP - 1888, 0)


def put(data, address, *values):
    at = address - BASE
    require(0 <= at <= ARENA - 8 * len(values), "outside arena")
    data[at:at + 8 * len(values)] = pack(*values)


def cases(arch):
    owner, guard = layout(arch)
    frame, dest, top = A - 32, D + 48, BASE + ARENA
    # Explicit empty, threshold, unsigned wrap and post-callback checks.
    # mode bits change next, successor argument, destination, head and callee.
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
        ("argument", A, frame, dest, top, 2, 0),
        ("target", A, frame, dest, top, 4, 0),
        ("head", A, frame, C, top, 8, 0),
        ("callee", A, frame, dest, top, 16, 0),
        ("mixed", A, frame, dest, top, 11, D),
    ]
    for pattern in range(4):
        for name, first, low, high, adj, mode, splice in rows:
            arena = bytearray(hashlib.shake_256(name.encode() + bytes([pattern])).digest(ARENA))
            put(arena, owner + 248, first)
            block = BASE + 128 * (pattern + 1)
            put(arena, owner + 1168, block, adj - block)
            put(arena, TARGET + 104, high ^ guard)
            for i, node in enumerate(NODES):
                put(arena, node, CALLBACK + 32 * ((i + pattern) % 2), node + 32)
                put(arena, node + 24, NODES[i + 1] if i < 3 else 0, mode if not i else 0,
                    splice, D + 32, B ^ guard, D)
            yield name, low, arena


def oracle(arch, index, frame, initial, active, stale=None):
    owner, guard = layout(arch)
    arena = bytearray(initial)
    slot = owner + 248

    def word(at, data=arena):
        require(BASE <= at <= BASE + ARENA - 8, "invalid fixture pointer")
        return struct.unpack_from("<Q", data, at - BASE)[0]

    adj = word(owner + 1168) + word(owner + 1176)

    def relative(value):
        return (value - adj) & host.MASK

    events = []
    node = word(slot)
    while node:
        high = word(TARGET + 104, initial if stale == "target" else arena) ^ guard
        if relative(node) >= relative(high):
            break
        if relative(node) <= relative(frame):
            node = 0
            break
        require(node in NODES and len(events) < 4, "invalid callback chain")
        arg = word(node + 8, initial if stale == "argument" else arena)
        callee = word(node, initial if stale == "callee" else arena)
        require(arg - 32 in NODES and callee in (CALLBACK, CALLBACK + 32), "unknown fixture callback")
        old = word(node + 24)
        events.append(pack(callee, arg, word(arg - 8), guard, word(TARGET + 104), word(slot), 0, 1))
        action = word(arg) if active else 0
        if action & 1:
            put(arena, arg - 8, word(arg + 8))
        if action & 2:
            put(arena, B + 8, word(arg + 16))
        if action & 4:
            put(arena, TARGET + 104, word(arg + 24))
        if action & 8:
            put(arena, slot, word(arg + 32))
        if action & 16:
            put(arena, B, CALLBACK)
        node = old if stale == "next" else word(node + 24)
    put(arena, slot, node)
    return pack(index, len(events)) + b"".join(events).ljust(256, b"\0") + arena


def workload(arch):
    grid = bytearray()
    sensitive = set()
    for i, (name, frame, arena) in enumerate(cases(arch)):
        grid += pack(frame) + arena
        stale = {"splice": "next", "truncate": "next", "argument": "argument",
                 "target": "target", "callee": "callee"}.get(name)
        if stale and oracle(arch, i, frame, arena, True, stale) != oracle(arch, i, frame, arena, True):
            sensitive.add(name)
    require(sensitive == {"splice", "truncate", "argument", "target", "callee"}, "insensitive controls")
    return bytes(grid)


def compare(arch, raw, active):
    items = list(cases(arch))
    require(len(items) == 76 and len(raw) == ROW * len(items), "missing or trailing records")
    visits = altered = 0
    for i, (name, frame, arena) in enumerate(items):
        row = raw[i * ROW:(i + 1) * ROW]
        require(row == oracle(arch, i, frame, arena, active), f"changed guest cleanup record {i} ({name})")
        visits += struct.unpack_from("<Q", row, 8)[0]
        altered += row[:HEADER] != oracle(arch, i, frame, arena, False)[:HEADER]
    require(altered == (26 if active else 0), "ineffective callback changes")
    return dict(records=len(items), visits=visits, different_call_sequences=altered)


def register_call(body, arch):
    """Only a linking register call qualifies as a callback observation."""
    require(arch in GUESTS and body, "unknown or empty cleanup function")
    found, pos = [], 0
    while pos < len(body):
        half = int.from_bytes(body[pos:pos+2], "little")
        width = 4 if arch == "aarch64" or half & 3 == 3 else 2
        require(pos + width <= len(body), "truncated instruction")
        word = int.from_bytes(body[pos:pos+width], "little")
        if arch == "aarch64":
            if word & 0xfffffc1f == 0xd63f0000:
                found.append((pos, pos + 4, (word >> 5) & 31, "BLR"))
        elif width == 2:
            if half & 0xf07f == 0x9002 and half >> 7 & 31:
                found.append((pos, pos + 2, half >> 7 & 31, "C.JALR"))
        else:
            require(half & 31 != 31, "unexpected RV instruction length")
            if word & 0x7fff == 0xe7:
                require(word >> 20 == 0, "unexpected JALR displacement")
                found.append((pos, pos + 4, (word >> 15) & 31, "JALR"))
        pos += width
    require(len(found) == 1, "expected a single register callback")
    at, resume, reg, op = found[0]
    require(resume < len(body) and (reg < 30 if arch == "aarch64" else reg >= 5), "invalid callback register")
    return dict(offset=at, resume=resume, register=reg, form=op, code=body[at:resume].hex())


def call_site(arch, obj, producer):
    elf = jump.cross_elf()(checked(obj).read_bytes(), GUESTS[arch][0], 1)
    jump.cross_cleanup_relocations(elf, arch, producer == "gcc", producer == "owned")
    body = elf.data(elf.index[".text"], 1)
    return dict(bytes=len(body), **register_call(body, arch))


def linked(arch, image, table, grid, site):
    raw, segments = trace.static_segments(image, False)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", raw, 18)[0] == GUESTS[arch][0]
            and struct.unpack_from("<I", raw, 48)[0] == (0 if arch == "aarch64" else 5)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6]
            and not any(s[0] == 7 for s in segments), "wrong guest ISA, ABI or stack")
    loads = [s for s in segments if s[0] == 1]
    end = 0
    for _, flags, offset, base, _, size, memory, align in loads:
        require(flags in (4, 5, 6) and 0 <= size <= memory and offset + size <= len(raw)
                and align >= 4096 and not align & (align - 1) and not (offset - base) % align
                and end <= base and base < base + memory < 1 << 64, "invalid guest mapping")
        end = (base + memory + 4095) & ~4095

    def mapped(address, length, flags):
        at = p.one(s[2] + address - s[3] for s in loads
                   if s[1] in flags and s[3] <= address and address + length <= s[3] + s[5])
        return raw[at:at+length]

    rows = [r for r in map(str.split, table.splitlines()) if len(r) == 8]

    def symbol(name):
        entry = p.one(r for r in rows if r[-1] == name)
        require(name == "callback_return" or int(entry[6]) > 0, "undefined " + name)
        return entry

    def address(name):
        return int(symbol(name)[1], 16)

    def marker(name):
        require(symbol(name)[2:6] == ["0", "NOTYPE", "LOCAL", "DEFAULT"], "changed marker " + name)
        return address(name)

    entries = {}
    for name in ("_start", host.OWNER, host.PUBLIC, "callback_a", "callback_b", "__stack_chk_fail_local"):
        entry = symbol(name)
        addr, size = address(name), int(entry[2])
        hidden = name in (host.OWNER, "__stack_chk_fail_local")
        require(addr and size > 0 and entry[3] == "FUNC"
                and entry[4] in (("GLOBAL", "LOCAL") if hidden else ("GLOBAL",))
                and entry[5] == ("HIDDEN" if hidden else "DEFAULT"), "invalid function " + name)
        if name == host.PUBLIC:
            require((addr, size) == entries[host.OWNER] and entry[6] == symbol(host.OWNER)[6],
                    "crossed public alias")
        else:
            require(all(a + n <= addr or addr + size <= a for a, n in entries.values()), "overlapping entries")
        body = mapped(addr, size, (5,))
        if name == host.OWNER:
            require(dict(bytes=len(body), **register_call(body, arch)) == site, "changed linking register call")
        if name == "__stack_chk_fail_local":
            # RV64 C.UNIMP is two zero bytes. Bind the actual trap after
            # _start so that adjacent linker padding cannot supply it.
            require(body == bytes.fromhex("000020d4" if arch == "aarch64" else "0000")
                    and addr == sum(entries["_start"]) and entry[6] == symbol("_start")[6], "wrong tripwire")
        entries[name] = addr, size
    require(symbol("callback_return")[2:7] in (["0", "FUNC", "GLOBAL", "HIDDEN", "ABS"],
                                                ["0", "NOTYPE", "GLOBAL", "DEFAULT", symbol(host.OWNER)[6]]),
            "invalid callback return marker")
    require(address("_start") == struct.unpack_from("<Q", raw, 24)[0] and address("callback_a") == CALLBACK
            and address("callback_b") == CALLBACK + 32
            and address("callback_return") == address(host.OWNER) + site["resume"], "wrong entry or resume")
    owner, guard = layout(arch)
    require(marker("arena") == BASE and mapped(BASE, ARENA, (6,)) == bytes(ARENA)
            and marker("thread") == TP and marker("target") == TARGET and marker("slot") == owner + 248
            and marker("args") == A + 32 and marker("successor") == B
            and marker("limit") == marker("grid") + len(grid)
            and mapped(marker("grid"), len(grid), (4, 5)) == grid, "wrong arena or grid")
    low, high = marker("fixture_stack_bottom"), marker("fixture_stack_top")
    require(low % 16 == 0 and high == low + 16384 and marker("cursor") == high
            and marker("result") == marker("serial") == high + 8 and marker("count") == high + 16
            and marker("events") == high + 24 and marker("snapshot") == high + 8 + HEADER
            and any(s[1] == 6 and s[3] + s[5] <= low and high + 8 + ROW <= s[3] + s[6] for s in loads),
            "invalid recorder stack or result buffer")
    key = "__pointer_chk_guard"
    if arch == "aarch64":
        addr = address(key)
        require(symbol(key)[2:6] == ["8", "OBJECT", "GLOBAL", "DEFAULT"] and addr % 8 == 0
                and mapped(addr, 8, (6,)) == pack(guard)
                and any(s[0] == 0x6474e552 and s[3] <= addr and addr + 8 <= s[3] + s[6] for s in segments),
                "missing constant fixture guard or RELRO range")
    else:
        require(not any(row[-1] == key for row in rows), "unexpected guard")
    return entries


def matrix(arch):
    require(arch in GUESTS, "unknown guest")
    modes = ("no-relax", "relax") if arch == "riscv64" else ("no-relax",)
    return {f"{name}-{linker}-{mode}-{active}": (name, linker, mode, active)
            for name, linker, mode, active in itertools.product(PRODUCERS, ("bfd", "lld"), modes, (0, 1))}


def build_guest(lane, runner, source, objects):
    arch, directory = lane["arch"], runner.directory
    tools = lane["tool_pins"]
    assembler = checked(source["gcc_tools"]["assembler"])
    require(assembler.name == arch + "-linux-gnu-as" and set(objects) == set(PRODUCERS), "wrong tools or inputs")
    tools["as"] = pin(assembler)
    tools["bfd"] = pin(assembler.with_name(arch + "-linux-gnu-ld.bfd"))
    sdk = assembler.parent.parent / "lib/x86_64-linux-gnu"
    require(sdk.is_dir(), "missing cross binutils libraries")

    def command(label, argv, gnu=False):
        environment = runner.environment
        try:
            if gnu:
                runner.environment = dict(environment, LD_LIBRARY_PATH=str(sdk))
            row = runner.command(argv, directory, label)
        finally:
            runner.environment = environment
        require(row["status"] == 0 and not row["stderr"]["bytes"], "failed " + label)
        return checked(row["stdout"])

    lane["versions"] = {}
    for name in ("as", "bfd", "lld", "qemu"):
        out = command(name + "-version", [checked(tools[name]), *(["-flavor", "gnu"] if name == "lld" else []),
                                          "--version"], name in ("as", "bfd"))
        lane["versions"][name] = out.read_text().splitlines()[0]
    require(lane["versions"]["qemu"].startswith("qemu-" + arch + " version "), "wrong QEMU target")
    grid = workload(arch)
    cases = directory / "grid.bin"
    cases.write_bytes(grid)
    recorder = Path(__file__).with_name("glibc_cleanup_observe_" + arch + ".s")
    lane.update(cases=pin(cases), callbacks={k: call_site(arch, obj, k) for k, obj in objects.items()}, recorders=[])
    flags = ["-march=rv64gc", "-mabi=lp64d"] if arch == "riscv64" else []
    for active in (0, 1):
        obj = directory / f"observer{active}.o"
        command(f"as-{active}", [assembler, *flags, "--defsym", f"ACTIVE={active}", recorder, "-o", obj], True)
        lane["recorders"].append(pin(obj))
    for label, (name, linker, mode, active) in matrix(arch).items():
        path = directory / label
        prefix = [checked(tools[linker])] + (["-flavor", "gnu"] if linker == "lld" else [])
        site = lane["callbacks"][name]
        command("link-" + label, [*prefix, "--no-undefined", "-static", "-z", "noexecstack", "--" + mode,
                f"-Tdata={BASE:#x}", f"--section-start=.callbacks={CALLBACK:#x}",
                f"--defsym=callback_return={host.OWNER}+{site['resume']}", "-e", "_start",
                checked(lane["recorders"][active]), checked(objects[name]), "-o", path], linker == "bfd")
        image = p.linux.hosted.executable(path, GUESTS[arch][0])
        table = p.elf_table(runner, "elf-" + label, path, "-s")
        lane["images"][label] = dict(image=image, active=active, producer=name, linker=linker,
                                     relaxation=mode, entries=linked(arch, checked(image), table, grid, site))


def execute_guest(lane, runner):
    arch = lane["arch"]
    machine, cpu = GUESTS[arch]
    require(set(lane["images"]) == set(matrix(arch)), "incomplete guest link matrix")
    baseline = {}
    for label, (name, linker, mode, active) in matrix(arch).items():
        row = lane["images"][label]
        trace.expect(row, active=active, producer=name, linker=linker, relaxation=mode)
        image = checked(row["image"])
        require(p.linux.hosted.executable(image, machine) == row["image"], "wrong target at dispatch")
        argv = [str(checked(lane["tool_pins"]["qemu"])), "-cpu", cpu, "-0", "cleanup", str(image)]
        child = subprocess.run(argv, cwd=runner.directory, env=runner.environment, stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=25)
        output = runner.directory / (label + ".bin")
        output.write_bytes(child.stdout)
        row.update(argv=argv, cwd=str(runner.directory), output=pin(output), status=child.returncode,
                   stderr_hex=child.stderr.hex())
        require(not child.returncode and not child.stderr, "failed guest " + label)
        row.update(compare(arch, child.stdout, active))
        require(child.stdout == baseline.setdefault(active, child.stdout), "producer or linker difference")
    lane["records"] = sum(row["records"] for row in lane["images"].values())
    lane["visits"] = sum(row["visits"] for row in lane["images"].values())
    lane["altered_sequences"] = sum(row["different_call_sequences"] for row in lane["images"].values())


def guest_events(arch, raw):
    """Compare common callback observations after exact per-target byte checks.

    Both guests have the same record and callback addresses. The TP-relative
    head location and encoding of the saved SP differ in the original builds.
    """
    owner, guard = layout(arch)
    require(len(raw) == ROW * 76, "incomplete guest events")
    for pos in range(0, len(raw), ROW):
        serial, count = struct.unpack_from("<QQ", raw, pos)
        require(serial == pos // ROW and count <= 4, "invalid visit count")
        calls = []
        for n in range(count):
            entry, arg, link, key, target, head, align, resume = struct.unpack_from("<8Q", raw, pos + 16 + 64*n)
            require(key == guard and align == 0 and resume == 1, "invalid callback context")
            calls.append((entry, arg, link, target ^ key, head))
        arena = raw[pos+HEADER:pos+ROW]
        final_head, = struct.unpack_from("<Q", arena, owner - BASE + 248)
        final_target, = struct.unpack_from("<Q", arena, TARGET - BASE + 104)
        yield serial, calls, final_head, final_target ^ guard


def paired_events(lanes):
    guests = {lane["arch"]: lane for lane in lanes.values() if lane["arch"] in GUESTS}
    require(guests.keys() == GUESTS.keys(), "missing paired guest")
    for active in (0, 1):
        label = f"owned-bfd-no-relax-{active}"
        left, right = (list(guest_events(arch, checked(lane["images"][label]["output"]).read_bytes()))
                       for arch, lane in guests.items())
        require(left == right, "cross-guest callback difference")
    return 152


def recheck(report):
    for item in (report["jumps"], report["tools"], *report["helpers"], *report["tool_pins"].values()):
        checked(item)
    inputs.held(read(report["jumps"]), report["tools"], checked(report["jumps"]).parent, with_cleanup=True)
    for lane in report["lanes"].values():
        p.gcc.recheck_logs(lane["commands"])
        for item in (lane["cases"], *lane["tool_pins"].values(), *lane["recorders"]):
            checked(item)
        for group in lane["objects"].values():
            for item in group.values():
                checked(item)
        for row in lane["images"].values():
            checked(row["image"])
            if "output" in row:
                checked(row["output"])


def observe(report, directory):
    source = read(report["jumps"])
    trace.require_profile(source, PROFILE)
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    root = checked(report["jumps"]).parent
    profiles = inputs.held(source, report["tools"], root, with_cleanup=True)
    require(source.get("selected_units_readmitted") is False
            and all(v["status"] == "DYNAMIC_CALLBACK_BLOCKED" for v in source["lanes"].values()),
            "expected blocked dynamic target and diagnostic object only")
    config = read(report["tools"])
    report["platform"] = platform.platform()
    report["cpu"] = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                         if s.startswith("model name"))
    report["helpers"] = list(map(pin, [__file__, inputs.__file__, host.__file__, host.RECORDER, host.unwind.__file__,
            *(Path(__file__).with_name("glibc_cleanup_observe_" + arch + ".s") for arch in GUESTS),
            *(Path(__file__).with_name(s) for s in ("check_atexit_handle.py", "object_bindings.py", "compare_atexit.py")),
            inputs.errno.__file__, trace.__file__, jump.__file__, jump.HELPER, p.__file__, p.gcc.__file__,
            p.linux.__file__, p.linux.hosted.__file__, p.linux.linux.__file__, p.imp.__file__, p.READELF,
            "/usr/bin/bwrap", sys.executable]))
    tools = report["tool_pins"] = {k: config["tools"][k] for k in
                                 ("lld", "llvm_library", "ocorec", "olangc", "qemu_aarch64", "qemu_riscv64")}
    runners = {}
    for key, (_, arch, machine) in p.linux.ROUTES.items():
        target = directory / key
        target.mkdir()
        native = arch == "x86_64"
        original = source["lanes"][key]
        lane = report["lanes"][key] = dict(status="FAILED", commands=[], images={}, arch=arch, machine=machine,
            runner="native" if native else "QEMU user", tool_pins=dict(lld=tools["lld"]),
            cleanup_obligation=original["cleanup_obligation"])
        runner = runners[key] = p.imp.Replay(lane, target, config, None)
        lane["environment"] = runner.environment
        try:
            pairs = inputs.paired(original, root / key, arch, profiles[key], runner, with_cleanup=True)
            require(set(pairs) == set(PRODUCERS), "missing producer")
            lane["objects"] = {k: dict(zip(jump.inventory.WITH_CLEANUP, v, strict=True)) for k, v in pairs.items()}
            objects = {k: v[jump.CLEANUP] for k, v in lane["objects"].items()}
            if native:
                lane["tool_pins"].update({"as": pin("/usr/bin/as"), "bfd": pin("/usr/bin/ld.bfd"),
                                          "objdump": pin("/usr/bin/objdump")})
                host.build(lane, target, runner, objects)
            else:
                lane["tool_pins"]["qemu"] = tools["qemu_" + arch]
                build_guest(lane, runner, original, objects)
            lane["status"] = "LINKED"
        except Exception as exc:
            report["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    if report["failures"]:
        return
    recheck(report)
    for key, lane in report["lanes"].items():
        try:
            if lane["arch"] == "x86_64":
                host.execute(lane, directory / key, runners[key])
            else:
                execute_guest(lane, runners[key])
            lane["status"] = "MATCHED"
        except Exception as exc:
            lane["status"] = "FAILED"
            report["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    recheck(report)
    if not report["failures"]:
        lanes = report["lanes"].values()
        pairs = paired_events(report["lanes"])
        require(sum(len(lane["images"]) for lane in lanes) == 48, "incomplete link matrix")
        report.update(status="MATCHED", diagnostic_links=sum(len(lane["images"]) for lane in lanes),
                      records=sum(lane["records"] for lane in lanes), visits=sum(lane["visits"] for lane in lanes),
                      altered_sequences=sum(lane["altered_sequences"] for lane in lanes), paired_guest_records=pairs)


def run(args):
    try:
        args.output.mkdir(mode=0o700, parents=True)
        directory = args.output.resolve(strict=True)
    except OSError as exc:
        print(f"cannot create a new output directory at {str(args.output)!r}: {exc.strerror}. "
              "Choose an unused --output path in a writable directory.", file=sys.stderr)
        return 2
    report = dict(schema="ostadix.glibc-cross-cleanup-traces/v1", status="FAILED", commands=[], failures=[], lanes={},
                  scope="Static diagnostic links. Native x86-64 and QEMU user guests with inert cleanup observers. "
                        "No unwind, signal handling, live nonlocal transfer or runtime qualification.",
                  dynamic_targets_resolved=False, thread_context_qualified=False, selected_units_readmitted=False,
                  runtime_link_performed=False, **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
    try:
        report.update(jumps=pin(args.jumps), tools=pin(args.tools))
        observe(report, directory)
    except Exception as exc:
        report["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "traces.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"])))
    return 0 if report["status"] == "MATCHED" else 1
