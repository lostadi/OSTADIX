"""Replay the three-target glibc unwind wrapper with an inert cleanup recorder.

Use a trusted matching --with-cross-unwind capture. The native x86-64 checker
and the two QEMU user-mode checks observe different frame conventions.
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
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inputs = load("check_cross_errno_inputs")
host = load("check_glibc_unwind")
jump, p, trace = inputs.jump, inputs.p, inputs.trace
checked, read, pin, require = trace.checked, trace.read, trace.pin, trace.require
PROFILE = "ostadix.glibc-jump-cross-unwind-probe/v1"
GUESTS = {"aarch64": (183, "max"), "riscv64": (243, "rv64")}
PRODUCERS = inputs.errno.PRODUCERS
CONTROLS = ("wrong-frame", "wrong-arg", "env-write", "lost-fp", "ordinary")
HEADER = struct.Struct("<32Q")
ROW = 1024


def vectors(arch):
    # 16 guard bytes, the actual buffer (312 or 344 bytes) and trailing guards.
    length = {"aarch64": 312, "riscv64": 344}[arch]
    for depth, pattern, n in itertools.product((0, 16, 128, 512), (0, 1, 2),
                                              (-(1 << 31), -37, -1, 0, 1, 2, (1 << 31)-1)):
        payload = bytearray(hashlib.shake_256(f"frame0/{depth}/{pattern}/{n}".encode()).digest(384))
        if pattern < 2:
            payload[16:16+length] = bytes([255 * pattern]) * length
        # AAPCS64 leaves the high bits unspecified. LP64D requires sign extension.
        high = 0xd5fe7001 + pattern if arch == "aarch64" else 0xffffffff if n < 0 else 0
        yield struct.pack("<QiI", depth, n, high) + payload


def expected(arch, labels, i, case, control=None):
    """Reconstruct addresses solely from the linked image and input grid."""
    require(control in (None, *CONTROLS), "unknown control")
    arm = arch == "aarch64"
    base = 0xa55a000000000e80
    saved = ([base, *(base+n for n in range(20, 30)), 0] if arm else [base+n for n in range(12)])
    fp = 10 if arm else 0
    initial = saved[fp]
    depth, val = struct.unpack_from("<QQ", case)
    first_sp = labels["fixture_stack_top"]
    entry = first_sp - depth
    env = labels["grid"] + i * 400 + 32
    resume = labels["return_here"]
    current, link = entry, resume
    stack_arg = entry - (16 if arm else 0)
    arg = env
    data = bytearray(case[16:])
    if control == "wrong-frame":
        stack_arg = entry - (0 if arm else 16)
    elif control == "wrong-arg":
        arg += 8
    elif control == "env-write":
        data[16] ^= 1
    elif control == "lost-fp":
        saved[fp] = 0
    elif control == "ordinary":
        current, link = entry - 32, labels["mutant_resume"]
    head = HEADER.pack(i, entry, resume, env, val, 1, current, link, saved[fp], arg, stack_arg,
                       entry, resume, saved[fp], *saved, first_sp, initial, 0, 0, 0, 0)
    return head + data + data


def compare(arch, raw, labels, control):
    cases = list(vectors(arch))
    require(len(raw) == len(cases) * ROW, "missing or trailing records")
    first_sp = labels["fixture_stack_top"]
    require(HEADER.unpack_from(raw)[26] == first_sp, "wrong initial stack address")
    for i, case in enumerate(cases):
        row = raw[i*ROW:(i+1)*ROW]
        require(row == expected(arch, labels, i, case, control), f"unexpected record {i}")
        if control:
            require(row != expected(arch, labels, i, case), "ineffective control")
    return dict(records=len(cases), differences=len(cases) if control else 0, initial_sp=first_sp)


def mutation(arch, control):
    arm = arch == "aarch64"
    require(control in CONTROLS, "unknown control")
    body = "sub x1,sp,#16" if arm else "mv a1,sp"
    if control == "wrong-frame":
        body = "mov x1,sp" if arm else "addi a1,sp,-16"
    elif control == "wrong-arg":
        body += "\nadd x0,x0,#8" if arm else "\naddi a0,a0,8"
    elif control == "env-write":
        body += ("\nldrb w9,[x0]\neor w9,w9,1\nstrb w9,[x0]" if arm
                 else "\nlbu t0,0(a0)\nxori t0,t0,1\nsb t0,0(a0)")
    elif control == "lost-fp":
        body += "\nmov x29,xzr" if arm else "\nmv s0,zero"
    if control == "ordinary":
        body += (f"\nstp x29,x30,[sp,#-32]!\nbl {host.CLEANUP}\nmutant_resume:\nldp x29,x30,[sp],#32\nret"
                 if arm else f"\naddi sp,sp,-32\nsd ra,24(sp)\ncall {host.CLEANUP}\nmutant_resume:\n"
                             "ld ra,24(sp)\naddi sp,sp,32\nret")
    else:
        body += ("\nb " if arm else "\ntail ") + host.CLEANUP
    return (f".text\n.globl {host.WRAPPER}\n.type {host.WRAPPER},%function\n{host.WRAPPER}:\n{body}\n"
            f'.size {host.WRAPPER},.-{host.WRAPPER}\n.section .note.GNU-stack,"",%progbits\n')


def source_edge(arch, raw, producer):
    """Check the exact original prologue, tail fixup and optional relaxation."""
    require(producer in PRODUCERS, "unknown producer")
    elf = jump.cross_elf()(raw, GUESTS[arch][0], 1)
    jump.cross_unwind_relocations(elf, arch, producer == "gcc", producer == "owned")
    text = elf.index[".text"]
    alignment = (16 if producer == "gcc" else 4) if arch == "aarch64" else (4 if producer == "owned" else 2)
    relocation = elf.sections[elf.index[".rela.text"]]
    table = elf.sections[elf.index[".symtab"]]
    require(elf.sections[text][3] == 0 and elf.sections[text][8] == alignment
            and relocation[3] == 0 and relocation[8] == 8 and table[2:4] == (0, 0) and table[8] == 8,
            "unexpected wrapper section layout")
    require([i for i, s in enumerate(elf.sections) if s[1] in (4, 9) and s[7] == text] ==
            [elf.index[".rela.text"]], "wrong text relocation set")
    (offset, info, _), *extra = elf.relocations(".rela.text")
    return dict(prefix=elf.data(text, 1)[:offset].hex(), relocation=info & 0xffffffff, relax=bool(extra))


def destination(arch, pc, tail, relaxed):
    """Require a branch without a new return address. Decode the full immediate."""
    def signed(value, bits):
        mask = 1 << (bits-1)
        return (value ^ mask) - mask

    inst = int.from_bytes(tail[:4], "little")
    if arch == "aarch64":
        require(len(tail) == 4 and inst >> 26 == 5, "expected B")
        return pc + signed(inst & 0x3ffffff, 26) * 4, "B"
    require(arch == "riscv64", "unsupported architecture")
    if len(tail) == 8:
        low = int.from_bytes(tail[4:], "little")
        require(inst & 0xfff == 0x317 and low & 0xfffff == 0x30067, "expected tail via t1")
        return (pc + signed(inst & 0xfffff000, 32) + signed(low >> 20, 12)) & ~1, "AUIPC/JALR"
    require(relaxed, "unexpected relaxation")
    if len(tail) == 2:
        require(inst & 0xe003 == 0xa001, "expected C.J")
        bits = (5, 1, 2, 3, 7, 6, 10, 8, 9, 4, 11)
        offset = sum(((inst >> i) & 1) << bit for i, bit in enumerate(bits, 2))
        return pc + signed(offset, 12), "C.J"
    require(len(tail) == 4 and inst & 0xfff == 0x6f, "expected JAL x0")
    offset = (inst >> 31 << 20) | ((inst >> 21 & 1023) << 1) | ((inst >> 20 & 1) << 11) | (inst & 0xff000)
    return pc + signed(offset, 21), "JAL x0"


def fixture_stack(labels, loads):
    """The recorder and stack occupy distinct, zero-initialized RW storage."""
    row = labels["row"]
    bottom, top = labels["fixture_stack_bottom"], labels["fixture_stack_top"]
    require(row > 0 and row % 16 == 0 and bottom == row + ROW and top == bottom + 4096
            and any(s[1] == 6 and s[3] + s[5] <= row and top <= s[3] + s[6] for s in loads),
            "invalid linked fixture stack")


def linked(arch, image, table, grid, edge, relax, control):
    raw, segments = trace.static_segments(image, False)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", raw, 18)[0] == GUESTS[arch][0]
            and struct.unpack_from("<I", raw, 48)[0] == (0 if arch == "aarch64" else 5)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6]
            and not any(s[0] == 7 for s in segments), "wrong static guest profile")
    loads = [s for s in segments if s[0] == 1]
    end = 0
    for _, flags, offset, base, _, size, memory, align in loads:
        require(flags in (4, 5, 6) and 0 < size <= memory and offset + size <= len(raw)
                and align >= 4096 and not align & (align - 1) and not (offset - base) % align
                and end <= base and base + memory < 1 << 64, "invalid guest mapping")
        end = (base + memory + 4095) & ~4095

    def mapped(address, length, flags):
        at = p.one(s[2] + address - s[3] for s in loads
                   if s[1] == flags and s[3] <= address and address + length <= s[3] + s[5])
        return raw[at:at+length]

    rows = [r for r in map(str.split, table.splitlines()) if len(r) == 8]

    def symbol(name):
        row = p.one(r for r in rows if r[-1] == name)
        require(int(row[6]) > 0, "undefined entry " + name)
        return row

    labels, bodies, extents = {}, {}, []
    for name in ("_start", host.CLEANUP, host.WRAPPER, "__stack_chk_fail_local"):
        row = symbol(name)
        address, size = int(row[1], 16), int(row[2])
        hidden = name in (host.CLEANUP, "__stack_chk_fail_local")
        require(address > 0 and size > 0 and row[3] == "FUNC"
                and row[4] in (("LOCAL", "GLOBAL") if hidden else ("GLOBAL",))
                and row[5] == ("HIDDEN" if hidden else "DEFAULT"), "wrong entry " + name)
        require(all(hi <= address or address + size <= lo for lo, hi in extents), "overlapping entries")
        extents.append((address, address + size))
        bodies[name] = mapped(address, size, 5)
        labels[name] = address
    trap = "000020d4" if arch == "aarch64" else "0000"
    require(struct.unpack_from("<Q", raw, 24)[0] == labels["_start"]
            and bodies["__stack_chk_fail_local"] == bytes.fromhex(trap), "wrong entry point or tripwire")
    for name in ("return_here", "grid", *(("mutant_resume",) if control == "ordinary" else ())):
        row = symbol(name)
        require(row[2:6] == ["0", "NOTYPE", "LOCAL", "DEFAULT"], "wrong marker " + name)
        labels[name] = int(row[1], 16)
        if name == "grid":
            require(mapped(labels[name], len(grid), 6) == grid, "wrong linked grid")
        else:
            owner = "_start" if name == "return_here" else host.WRAPPER
            require(labels[owner] < labels[name] < labels[owner]+len(bodies[owner]), "crossed resume")
    for name in ("row", "fixture_stack_bottom", "fixture_stack_top"):
        marker = symbol(name)
        require(marker[2:6] == ["0", "NOTYPE", "LOCAL", "DEFAULT"]
                and marker[6] == symbol("row")[6], "wrong stack marker " + name)
        labels[name] = int(marker[1], 16)
    fixture_stack(labels, loads)
    form = None
    require((edge is None) == (control in CONTROLS), "missing wrapper edge")
    if edge:
        prefix = bytes.fromhex(edge["prefix"])
        body = bodies[host.WRAPPER]
        require(body.startswith(prefix), "changed linked prologue")
        target, form = destination(arch, labels[host.WRAPPER] + len(prefix), body[len(prefix):],
                                   relax and edge["relax"])
        require(target == labels[host.CLEANUP], "wrong linked destination")
    return dict(labels=labels, transfer=form)


def build_guest(lane, runner, source):
    arch, directory = lane["arch"], runner.directory
    machine, _ = GUESTS[arch]
    tools = lane["tool_pins"]
    assembler = checked(source["gcc_tools"]["assembler"])
    require(assembler.name == arch + "-linux-gnu-as", "unexpected assembler")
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
        require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed " + label)
        return checked(row["stdout"])

    lane["versions"] = {}
    for name in ("as", "bfd", "lld", "qemu"):
        out = command(name + "-version", [checked(tools[name]), *(["-flavor", "gnu"] if name == "lld" else []),
                                          "--version"], name in ("as", "bfd"))
        lane["versions"][name] = out.read_text().splitlines()[0]
    require(lane["versions"]["qemu"].startswith("qemu-" + arch + " version "), "wrong QEMU target")
    grid = b"".join(vectors(arch))
    cases = directory / "grid.bin"
    cases.write_bytes(grid)
    lane["cases"] = pin(cases)
    flags = ["-march=rv64gc", "-mabi=lp64d"] if arch == "riscv64" else []

    def assemble(label, path):
        obj = directory / (label + ".o")
        command("as-" + label, [assembler, *flags, path, "-o", obj], True)
        return pin(obj)

    recorder = Path(__file__).with_name("glibc_unwind_observe_" + arch + ".s")
    lane["observer"] = assemble("observer", recorder)
    wrappers = lane["wrappers"] = {k: lane["objects"][k][jump.UNWIND] for k in PRODUCERS}
    edges = lane["edges"] = {k: source_edge(arch, checked(item).read_bytes(), k) for k, item in wrappers.items()}
    lane["mutations"] = {}
    for control in CONTROLS:
        source_path = directory / (control + ".s")
        source_path.write_text(mutation(arch, control))
        lane["mutations"][control] = pin(source_path)
        wrappers[control] = assemble(control, source_path)
    modes = (False, True) if arch == "riscv64" else (False,)
    for producer, linker, relax in itertools.product(wrappers, ("bfd", "lld"), modes):
        control = producer if producer in CONTROLS else None
        mode = "relax" if relax else "no-relax"
        label = f"{producer}-{linker}-{mode}"
        path = directory / label
        prefix = [checked(tools["bfd"])] if linker == "bfd" else [checked(tools["lld"]), "-flavor", "gnu"]
        command("link-" + label, [*prefix, "--no-undefined", "-static", "-z", "noexecstack", "--" + mode,
                "-e", "_start", checked(lane["observer"]), checked(wrappers[producer]), "-o", path], linker == "bfd")
        image = p.linux.hosted.executable(path, machine)
        row = lane["images"][label] = dict(image=image, control=control, producer=producer, linker=linker, relax=relax)
        table = p.elf_table(runner, "elf-" + label, path, "-s")
        row.update(linked(arch, checked(image), table, grid, edges.get(producer), relax, control))


def require_matrix(arch, images):
    if arch == "x86_64":
        expected = {f"{who}-{ld}" for who in (*PRODUCERS, *host.CONTROLS) for ld in ("bfd", "lld")}
    else:
        require(arch in GUESTS, "unknown guest")
        modes = ("no-relax", "relax") if arch == "riscv64" else ("no-relax",)
        expected = {f"{who}-{ld}-{mode}" for who, ld, mode in
                    itertools.product((*PRODUCERS, *CONTROLS), ("bfd", "lld"), modes)}
    require(set(images) == expected, "incomplete producer, linker or control set")


def execute_guest(lane, runner):
    arch = lane["arch"]
    machine, cpu = GUESTS[arch]
    for label, row in lane["images"].items():
        image = checked(row["image"])
        require(p.linux.hosted.executable(image, machine) == row["image"], "crossed target at dispatch")
        argv = [str(checked(lane["tool_pins"]["qemu"])), "-cpu", cpu, "-0", "frame0", str(image)]
        result = subprocess.run(argv, capture_output=True, cwd=runner.directory, env=runner.environment, timeout=25)
        path = runner.directory / (label + ".bin")
        path.write_bytes(result.stdout)
        row.update(argv=argv, cwd=str(runner.directory), output=pin(path),
                   status=result.returncode, stderr_hex=result.stderr.hex())
        require(not result.returncode and not result.stderr, "failed " + label)
        row.update(compare(arch, result.stdout, row["labels"], row["control"]))
    lane["matched"] = sum(r["records"] for r in lane["images"].values() if r["control"] is None)
    lane["negative"] = sum(r["differences"] for r in lane["images"].values())


def recheck(report):
    for item in (report["jumps"], report["tools"], *report["helpers"], *report["tool_pins"].values()):
        checked(item)
    inputs.held(read(report["jumps"]), report["tools"], checked(report["jumps"]).parent, with_unwind=True)
    for lane in report["lanes"].values():
        p.gcc.recheck_logs(lane["commands"])
        for item in (lane["observer"], lane["cases"], *lane["tool_pins"].values(),
                     *lane["wrappers"].values(), *lane.get("mutations", {}).values()):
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
    profiles = inputs.held(source, report["tools"], root, with_unwind=True)
    config = read(report["tools"])
    report["platform"] = platform.platform()
    report["cpu"] = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                         if s.startswith("model name"))
    report["helpers"] = list(map(pin, [__file__, inputs.__file__, host.__file__, host.OBSERVER, host.MUTANT,
            *(Path(__file__).with_name("glibc_unwind_observe_" + arch + ".s") for arch in GUESTS),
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
            outstanding=original["signal_resolution"]["outstanding"])
        runner = runners[key] = p.imp.Replay(lane, target, config, None)
        lane["environment"] = runner.environment
        try:
            pairs = inputs.paired(original, root / key, arch, profiles[key], runner, with_unwind=True)
            require(set(pairs) == set(PRODUCERS), "missing producer")
            lane["objects"] = {k: dict(zip(jump.inventory.WITH_UNWIND, v, strict=True)) for k, v in pairs.items()}
            if native:
                lane["tool_pins"].update({"as": pin("/usr/bin/as"), "bfd": pin("/usr/bin/ld.bfd")})
                host.build(lane, target, runner, {k: v[jump.UNWIND] for k, v in lane["objects"].items()})
            else:
                lane["tool_pins"]["qemu"] = tools["qemu_" + arch]
                build_guest(lane, runner, original)
            require_matrix(arch, lane["images"])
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
        report.update(status="MATCHED", diagnostic_links=sum(len(lane["images"]) for lane in lanes),
                      matched=sum(lane["matched"] for lane in lanes), negative=sum(lane["negative"] for lane in lanes))


def run(args):
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    report = dict(schema="ostadix.glibc-cross-unwind-traces/v1", status="FAILED", commands=[], failures=[], lanes={},
                  scope="Static diagnostic links. Native x86-64 and QEMU user guests with inert cleanup observers. "
                        "No unwind, signal handling, live nonlocal transfer or runtime qualification.",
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
