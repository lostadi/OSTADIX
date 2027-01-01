#!/usr/bin/env python3
"""Compare stack-protected sighold objects in static, disposable Linux children.

Run on native x86-64 Linux with QEMU user mode for AArch64 and RV64GC.
Keep the original glibc-sighold output directory intact. All three targets
must report STACK_GUARD_BLOCKED in sighold.json. IMPORT_BLOCKED cannot
be traced. The diagnostic supplies inert test providers and synthetic guards.
No live signal operation, real failure handler or runtime linkage is exercised.
Exit 0 means MATCHED in traces.json. Exit 1 indicates a failed check and
exit 2 indicates an argument or output directory error.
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


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


trace = load("check_glibc_jumps")
jump, p = trace.jump, trace.p
checked, pin, read, require = trace.checked, trace.pin, trace.read, trace.require
PROFILE = "ostadix.glibc-sighold-probe/v1"
PRODUCERS = ("gcc", "clang", "owned")
GUARDS = (0x29a1c8480d41f200, 0x049e88674151f55a, 0xffff0000fedcba00, 0x20304050607080)
SIGNALS = (0, 1, 2, 9, 15, 31, 32, 33, 63, 64, 65, -1, -13, -65537, -(1 << 31), (1 << 31) - 1)
MASK, ROW = (1 << 64) - 1, 192
BASELINES = len(GUARDS) * len(SIGNALS)
PROVIDERS = ("__GI_sigemptyset", "__GI_sigaddset", "__GI___sigprocmask", "__stack_chk_fail_local")


def cases():
    """Specify independent argument, signed result and observation controls."""
    for group, guard in enumerate(GUARDS):
        for i, signal in enumerate(SIGNALS):
            yield (signal, -i, (-1, 0, 17, -(1 << 31))[(group + i) % 4],
                   (-1, 0, 1024, -(1 << 31), (1 << 31) - 1)[i % 5], guard, 0, 0)
    # Select changed fixture guards at each reached provider. Both negative
    # sigaddset cases and all three normal call paths must report failure.
    for step, (early, stage) in enumerate(((True, 1), (True, 2), (False, 1), (False, 2), (False, 3))):
        yield (31 + step, -13, -22 if early else 0, -3, GUARDS[step % 4], 1 << (0, 63, 17, 40, 55)[step], stage)


def grid():
    return b"".join(struct.pack("<7Q", *(v & MASK for v in row)) for row in cases())


def expected(mode):
    require(type(mode) is int and mode in range(6), "unknown sighold scenario")
    observations = bytearray()
    for index, (signal, _, added, result, guard, mutation, stage) in enumerate(cases()):
        if (mode == 0 and stage) or (mode and index != BASELINES + mode - 1):
            continue
        early = added < 0
        order = 0x12 if early else 0x123
        if stage:
            order = order * 16 + 4
        answer = -1 if early or stage else result
        observations += struct.pack("<8Q", index, guard, guard ^ mutation, order, signal & MASK,
                                    MASK if early else 0, 2 if stage else 1, answer & MASK)
        observations += bytes(((guard + 29 * i) ^ (signal + 3 * i)) & 255 for i in range(128))
    return bytes(observations)


def compare(mode, code, stdout, stderr):
    reference = expected(mode)
    require(type(code) is int and code == (97 if mode else 0) and not stderr, "unexpected child status or stderr")
    require(len(stdout) == len(reference) == ROW * (1 if mode else BASELINES), "incomplete or trailing observations")
    for i in range(0, len(reference), ROW):
        require(stdout[i:i+ROW] == reference[i:i+ROW], f"changed sighold record {i // ROW} in mode {mode}")
    return len(reference) // ROW


def matrix(arch):
    require(arch in trace.ROUTES, "unsupported architecture")
    modes = ("no-relax", "relax") if arch == "riscv64" else ("no-relax",)
    return {f"{producer}-{linker}-{mode}": (producer, linker, mode)
            for producer, linker, mode in itertools.product(PRODUCERS, ("bfd", "lld"), modes)}


def word(data, pos, width=4):
    require(0 <= pos <= len(data)-width, "instruction outside observed function")
    return int.from_bytes(data[pos:pos+width], "little")


def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def thread_guard_reads(body, producer, calls):
    # Exact stack-guard access forms from the three pinned x86-64 objects.
    # GCC subtracts the reloaded word. Clang checks each of its two exits.
    forms = {"gcc": ("644c8b24", "64482b14"), "clang": ("64488b04", "64488b0c", "64488b0c"),
             "owned": ("64488b04", "64488b04")}[producer]
    offsets = []
    for form in forms:
        op = bytes.fromhex(form + "2528000000")
        at = body.find(op, offsets[-1]+9 if offsets else 0)
        require(at >= 0 and body.count(op) == forms.count(form), "wrong FS:40 guard read")
        offsets.append(at)
    require(offsets[0] < calls[PROVIDERS[0]] and calls[PROVIDERS[2]] < offsets[1]
            and offsets[-1] < calls[PROVIDERS[-1]], "wrong guard access order")
    return offsets


def source_edges(raw, arch, producer):
    """Bind the actual direct calls and guard loads to the sole function."""
    providers = {name: 2 if name == PROVIDERS[-1] or producer != "gcc" else 0 for name in PROVIDERS}
    body, edges = guarded_edges(raw, arch, producer, {"sighold": 0}, providers)
    calls, guards = edges["calls"], edges["guard_loads"]
    if arch == "x86_64":
        edges["fs40_reads"] = thread_guard_reads(body, producer, calls)
    else:
        require(guards[0][1] < calls[PROVIDERS[0]] and
                (len(guards) == 1 or calls[PROVIDERS[2]] < guards[1][0] < guards[1][1] < calls[PROVIDERS[3]]),
                "guard placement not confirmed")
    return body, edges


def guarded_edges(raw, arch, producer, entries, providers):
    """One protected function with exact entry, alias and provider visibilities."""
    require(producer in PRODUCERS and arch in trace.ROUTES, "unknown source object")
    machine = trace.ROUTES[arch]
    elf = jump.cross_elf()(raw, machine, 1)
    text, body = jump.cross_text(elf)
    arm, rv, host = machine == 183, machine == 243, machine == 62
    align = 2 if rv else 4 if arm else 1
    required = {}
    names = [s[0] for s in elf.symbols if s[1] & 15 in (2, 10) and s[3]]
    require(sorted(names) == sorted(entries), "changed protected function entries")
    for name, visibility in entries.items():
        require(elf.symbol(name)[1:] == (18, visibility, text, 0, len(body)),
                "unexpected entry " + name)
    for name, visibility in providers.items():
        index, *fields = elf.symbol(name)
        require(fields == [16, visibility, 0, 0, 0], "unexpected direct target " + name)
        required[index] = name
    for name, idx in elf.index.items():
        section = elf.sections[idx]
        if name in (".symtab", ".rela.text", ".text"):
            require(section[3] == 0 and section[8] in ((2, 4, 8, 16, 32) if name == ".text" else (8,))
                    and not section[4] % section[8], "invalid input section alignment")
        require(not section[2] & 0x400 and not (section[2] & 4 and section[5] and idx != text),
                "unexpected TLS or executable section")
    require(elf.sections[text][8] >= align and elf.sections[elf.index[".symtab"]][2] == 0,
            "unsupported text or symbol table")
    if host:
        require(body.startswith(bytes.fromhex("f30f1efa")) and not any(s[0] == "__stack_chk_guard" for s in elf.symbols),
                "expected x86-64 protected entry with thread guard")
    else:
        guard, *fields = elf.symbol("__stack_chk_guard")
        require(fields == [17 if producer == "owned" else 16, 0, 0, 0, 0], "wrong guard declaration")
    calls, guards, locals_, relax = {}, [], [], set()
    last, eligible = 0, set()
    for offset, info, addend in elf.relocations(".rela.text"):
        index, kind = info >> 32, info & 0xffffffff
        require(index < len(elf.symbols) and offset % align == 0 and addend == (-4 if host else 0),
                "unexpected code relocation")
        if rv and kind == 51:
            require(index == 0 and offset in eligible and offset not in relax, "invalid relaxation marker")
            relax.add(offset)
            continue
        require(offset >= last, "overlapping or reordered relocation")
        insn = word(body, offset, 2 if rv and kind in (44, 45) else 4)
        last = offset + 4
        if index in required:
            name = required[index]
            require(name not in calls, "duplicate external call")
            if host:
                require(kind == 4 and offset and body[offset-1] == 0xe8 and insn == 0, "wrong PLT32 call")
            if arm:
                require(kind == 283 and insn == 0x94000000, "wrong CALL26")
            if rv:
                require(kind == 19 and insn == 0x97 and word(body, offset+4) == 0x80e7, "wrong CALL_PLT")
                eligible.add(offset)
                last += 4
            calls[name] = offset
        elif arm and index == guard:
            if kind == 311:
                require((not guards or len(guards[-1]) == 2) and insn & ~31 == 0x90000000 and insn & 31 != 31,
                        "expected guard page")
                guards.append([offset])
            else:
                require(kind == 312 and guards and len(guards[-1]) == 1 and insn & ~1023 == 0xf9400000
                        and (insn >> 5) & 31 == word(body, guards[-1][0]) & 31, "wrong guard GOT low part")
                guards[-1].append(offset)
        elif rv and index == guard:
            require(kind == 20 and insn & ~0xf80 == 0x17 and insn & 0xf80
                    and (not guards or len(guards[-1]) == 2), "wrong guard GOT high part")
            guards.append([offset])
            eligible.add(offset)
        elif rv and kind == 24:
            require(guards and len(guards[-1]) == 1 and offset == guards[-1][0]+4
                    and elf.symbols[index][1:] == (0, 0, text, guards[-1][0], 0)
                    and insn & ~0xf8f80 == 0x3003 and (insn >> 15) & 31 == (word(body, offset-4) >> 7) & 31,
                    "wrong PC-relative guard load")
            guards[-1].append(offset)
            eligible.add(offset)
        else:
            _, binding, visibility, section, dest, size = elf.symbols[index]
            require(rv and kind in (16, 17, 44, 45) and (binding, visibility, section, size) == (0, 0, text, 0)
                    and dest < len(body) and dest % 2 == 0, "unexpected local branch")
            if kind in (44, 45):
                last -= 2
                require(insn & 0xe003 in ((0xc001, 0xe001) if kind == 44 else (0xa001,)), "wrong compressed branch")
            else:
                require(insn & 0x7f == (0x63 if kind == 16 else 0x6f), "wrong branch opcode")
            locals_.append([offset, kind, dest])
    require(tuple(calls) == tuple(providers), "missing or reordered call")
    require(len(guards) == (0 if host else 1 if rv and producer != "owned" else 2)
            and all(len(pair) == 2 for pair in guards), "incomplete guard references")
    referenced = {info >> 32 for name, i in elf.index.items() if elf.sections[i][1] == 4
                  for _, info, _ in elf.relocations(name)}
    inert = []
    for i, (name, *fields) in enumerate(elf.symbols):
        if not i or fields[2] or i in required or (not host and i == guard):
            continue
        require(i not in referenced and fields == [16, 0, 0, 0, 0]
                and (name.startswith("__GI_") or name == "__stack_chk_fail" and host and producer == "clang"),
                "unaccounted symbol " + name)
        inert.append(name)
    require(len(set(inert)) == len(inert), "duplicate module-only name")
    if rv and producer != "owned":
        require(relax == eligible, "changed GNU or Clang relaxation markers")
    return body, dict(calls=calls, guard_loads=guards, local_branches=locals_,
                      fs40_reads=[],
                      relaxation_offsets=sorted(relax), unreferenced=sorted(inert))


def jal_displacement(insn):
    imm = ((insn >> 31) << 20 | (insn & 0xff000) | (insn >> 20 & 1) << 11 | (insn >> 21 & 1023) << 1)
    return signed(imm, 21)


def compressed_jump(insn):
    bits = (3, 4, 5, 11, 2, 7, 6, 9, 10, 8, 12)
    return signed(sum((insn >> bit & 1) << (i+1) for i, bit in enumerate(bits)), 12)


def linked_calls(arch, original, linked, edges, entry, addresses, relax, mapped):
    """Decode each direct call and GOT address from the final image."""
    body = bytearray(linked)
    expected_body = bytearray(original)
    short, sites, targets = [], {}, {}
    for name, offset in edges["calls"].items():
        at = offset - 4 * len(short)
        pc = entry + at
        insn = word(linked, at)
        count = 4
        if arch == "x86_64":
            target = pc + 4 + signed(insn, 32)
        elif arch == "aarch64":
            require(insn >> 26 == 0x25, "lost branch with link")
            target = pc + signed(insn & 0x3ffffff, 26) * 4
        elif insn & 0xfff == 0xef:
            require(relax and offset in edges["relaxation_offsets"], "unrequested relaxation")
            target = pc + jal_displacement(insn)
            short.append(offset)
        else:
            low = word(linked, at+4)
            require(insn & 0xfff == 0x97 and low & 0xfffff == 0x80e7, "lost call pair")
            target = pc + signed(insn & 0xfffff000, 32) + signed(low >> 20, 12)
            count = 8
        require(target == addresses[name], "wrong reached provider " + name)
        body[at:at+count] = original[offset:offset+count]
        sites[name] = at
    for off in reversed(short):
        del expected_body[off+4:off+8]

    def position(offset):
        return offset - 4 * sum(i < offset for i in short)

    for hi, lo in edges["guard_loads"]:
        at, low = position(hi), position(lo)
        upper, lower = word(linked, at), word(linked, low)
        if arch == "aarch64":
            require(upper & 0x9f00001f == word(original, hi) and lower & ~0x3ffc00 == word(original, lo),
                    "changed guard address instructions")
            delta = signed((upper >> 29 & 3) | (upper >> 3 & 0x1ffffc), 21)
            slot = ((entry + at) & ~4095) + (delta << 12) + (lower >> 10 & 4095) * 8
        else:
            require(upper & 4095 == word(original, hi) and lower & 0xfffff == word(original, lo),
                    "changed guard load instructions")
            slot = entry + at + signed(upper & 0xfffff000, 32) + signed(lower >> 20, 12)
        require(not slot % 8 and word(mapped(slot, 8, (6,)), 0, 8) == addresses["__stack_chk_guard"],
                "wrong guard GOT slot")
        targets[hi] = slot
        body[at:at+4], body[low:low+4] = original[hi:hi+4], original[lo:lo+4]
    for offset, kind, dest in edges["local_branches"]:
        at, delta = position(offset), position(dest) - position(offset)
        width = 2 if kind in (44, 45) else 4
        encoded = word(linked, at, width)
        # Reconstruct signed B/J/CB/CJ displacements in byte units.
        fields = {16: (8, 9, 10, 11, 25, 26, 27, 28, 29, 30, 7, 31),
                  17: (*range(21, 31), 20, *range(12, 20), 31),
                  44: (3, 4, 10, 11, 2, 5, 6, 12),
                  45: (3, 4, 5, 11, 2, 7, 6, 9, 10, 8, 12)}[kind]
        mask = sum(1 << i for i in fields)
        immediate = sum(((encoded >> bit) & 1) << (i+1) for i, bit in enumerate(fields))
        require(signed(immediate, len(fields)+1) == delta and not
                (encoded ^ word(original, offset, width)) & ~mask, "changed local branch")
        body[at:at+width] = original[offset:offset+width]
    require(body == expected_body, "changed function bytes outside declared relocation fields")
    return dict(call_offsets=sites, relaxed_calls=len(short), guard_slots=list(targets.values()))


def observer_edge(arch, address, body, target, call, relax):
    """Bind the end of each assembly wrapper to its exact C entry."""
    end = address + len(body)
    if arch == "x86_64":
        require(body[-5] == (0xe8 if call else 0xe9), "changed observer branch")
        actual = end + signed(word(body, len(body)-4), 32)
    elif arch == "aarch64":
        insn = word(body, len(body)-4)
        require(insn >> 26 == (0x25 if call else 5), "changed observer branch")
        actual = end - 4 + signed(insn & 0x3ffffff, 26) * 4
    elif not relax:
        high, low = word(body, len(body)-8), word(body, len(body)-4)
        require(high & 0xfff == (0x97 if call else 0x317)
                and low & 0xfffff == (0x80e7 if call else 0x30067), "wrong observer pair")
        actual = end - 8 + signed(high & 0xfffff000, 32) + signed(low >> 20, 12)
    elif call:
        insn = word(body, len(body)-4)
        require(insn & 0xfff == 0xef, "wrong relaxed observer call")
        actual = end - 4 + jal_displacement(insn)
    else:
        insn = word(body, len(body)-2, 2)
        require(insn & 0xe003 == 0xa001, "wrong compressed provider jump")
        actual = end - 2 + compressed_jump(insn)
    require(actual == target, "wrong observer destination")


def linked(arch, image, table, source, producer, relax):
    observers = ("observe_empty", "observe_add", "observe_mask", "observe_failure")
    return guarded_image(arch, image, table, source, producer, relax, "sighold", source_edges,
                         dict(zip(PROVIDERS, observers, strict=True)), grid())


def guarded_image(arch, image, table, source, producer, relax, entry, inspect_source,
                  providers, inputs, *, hidden=False, helpers=(), inspect_observer=None):
    machine = trace.ROUTES[arch]
    host = machine == 62
    raw, segments = trace.static_segments(image, host)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and word(raw, 18, 2) == machine
            and word(raw, 48) == (5 if arch == "riscv64" else 0)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6]
            and not any(s[0] == 7 for s in segments), "wrong ISA, ABI or stack")
    loads = [s for s in segments if s[0] == 1]
    end = 0
    for _, flags, offset, base, _, size, memory, align in loads:
        require(flags in (4, 5, 6) and 0 <= size <= memory and offset + size <= len(raw)
                and align >= 4096 and not align & (align - 1) and not (offset - base) % align
                and end <= base and base < base + memory < 1 << 64, "invalid load mapping")
        end = (base + memory + 4095) & ~4095

    def mapped(address, length, flags):
        at = p.one(s[2] + address - s[3] for s in loads
                   if s[1] in flags and s[3] <= address and address + length <= s[3] + s[5])
        return raw[at:at+length]

    rows = [r for r in map(str.split, table.splitlines()) if len(r) == 8]
    # LLD retains module-only undefined names with no relocation. BFD drops
    # them. Neither linker may keep a relocation or operational dependency.
    original, edges = inspect_source(source, arch, producer)
    sections, count = word(raw, 40, 8), word(raw, 60, 2)
    require(count and word(raw, 58, 2) == 64 and sections + count*64 <= len(raw)
            and all(word(raw, sections+64*i+4) not in (4, 9, 11) for i in range(count)),
            "unexpected final relocation or dynamic symbol table")
    inert = [r[-1] for r in rows if r[6] == "UND"]
    retained = [name for name in edges["unreferenced"] if name not in providers]
    require((not inert or sorted(inert) == retained)
            and all(r[1:6] == ["0000000000000000", "0", "NOTYPE", "GLOBAL", "DEFAULT"]
                    for r in rows if r[6] == "UND"), "unaccounted undefined symbol")

    def symbol(name, kind, hidden=False):
        entry = p.one(r for r in rows if r[-1] == name)
        require(entry[3] == kind and int(entry[6]) > 0 and
                entry[4] in (("LOCAL", "GLOBAL") if hidden else ("GLOBAL",)) and
                entry[5] == ("HIDDEN" if hidden else "DEFAULT"), "unexpected linked symbol " + name)
        return int(entry[1], 16), int(entry[2])

    bodies, addresses = {}, {}
    for name in (entry, "_start", "observed_call", "finish", "invalid", "run", *providers,
                 *providers.values(), *helpers):
        addr, size = symbol(name, "FUNC", name in providers or (name == entry and hidden))
        require(addr and size and all(a + len(bodies[n]) <= addr or addr + size <= a
                                      for n, a in addresses.items()), "overlapping function extents")
        body = mapped(addr, size, (5,))
        if host and (name in providers or name in ("_start", entry)):
            require(body.startswith(bytes.fromhex("f30f1efa")), "missing ENDBR64")
        bodies[name], addresses[name] = body, addr
    require(word(raw, 24, 8) == addresses["_start"], "changed image entry")
    for wrapper, target in (("_start", "run"), *providers.items()):
        observer_edge(arch, addresses[wrapper], bodies[wrapper], addresses[target], wrapper == "_start", relax)
    addr, size = symbol("cases", "NOTYPE")
    require(size == 0 and not addr % 8 and mapped(addr, len(inputs), (4, 5)) == inputs, "changed fixture cases")
    guard = "fixture_fs" if host else "__stack_chk_guard"
    addr, size = symbol(guard, "OBJECT")
    require(not addr % (64 if host else 8) and size == (128 if host else 8)
            and any(s[1] == 6 and s[3]+s[5] <= addr and addr+size <= s[3]+s[6] for s in loads),
            "guard outside private writable storage")
    addresses[guard] = addr
    linked_edges = linked_calls(arch, original, bodies[entry], edges, addresses[entry],
                                addresses, relax, mapped)
    if inspect_observer:
        linked_edges.update(inspect_observer(arch, addresses, bodies, rows, symbol, relax))
    return dict(addresses=addresses, bytes=len(bodies[entry]), source_edges=edges,
                retained_unreferenced=sorted(inert), linked=linked_edges)


def build(lane, runner, original):
    build_observers(lane, runner, original, "sighold", grid(), BASELINES,
                    lambda *args, linker: linked(*args))


def build_observers(lane, runner, original, program, inputs, count, inspect_image):
    arch, machine = lane["arch"], lane["machine"]
    native = arch == "x86_64"
    folder, tools = runner.directory, lane["tool_pins"]
    assembler = checked(original["gcc_tools"]["assembler"])
    require(assembler.name == arch + "-linux-gnu-as", "unexpected target binutils")
    tools["bfd"] = pin(assembler.with_name(arch + "-linux-gnu-ld.bfd"))
    sdk = assembler.parent.parent / "lib/x86_64-linux-gnu"
    require(native or sdk.is_dir(), "missing cross binutils libraries")

    def command(label, argv, gnu=False):
        environment = runner.environment
        try:
            if gnu and not native:
                runner.environment = dict(environment, LD_LIBRARY_PATH=str(sdk))
            row = runner.command(argv, folder, label)
        finally:
            runner.environment = environment
        require(row["status"] == 0 and not row["stderr"]["bytes"], "failed " + label)
        return checked(row["stdout"])

    lane["versions"] = {}
    for name in tools:
        out = command(name + "-version", [checked(tools[name]), *(["-flavor", "gnu"] if name == "lld" else []),
                                          "--version"], name == "bfd")
        lane["versions"][name] = out.read_text().splitlines()[0]
    if not native:
        require(lane["versions"]["qemu"].startswith("qemu-" + arch + " version "), "wrong QEMU target")

    path = folder / "grid.bin"
    path.write_bytes(inputs)
    lane.update(cases=pin(path), observers=[])
    flags = {"x86_64": ["-fcf-protection=full"], "aarch64": [], "riscv64": ["-march=rv64gc", "-mabi=lp64d"]}
    # Observer-only options. No upstream source or guard option changes.
    for fixture in (f"glibc_{program}_observe.S", f"glibc_{program}_trace.c"):
        obj = folder / (fixture + ".o")
        command("compile-" + fixture,
                [checked(tools["cc"]), "--target=" + arch + "-unknown-linux-gnu", *flags[arch],
                 "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-nostdlib", "-O2",
                 "-fno-vectorize", "-fno-slp-vectorize", "-g0", "-Wall", "-Wextra", "-Werror",
                 "-DBASELINES=" + str(count), "-c", Path(__file__).with_name(fixture), "-o", obj])
        lane["observers"].append(pin(obj))
    for label, (producer, linker, mode) in matrix(arch).items():
        output = folder / label
        obj = checked(lane["objects"][producer])
        command("link-" + label, [checked(tools[linker]), *(["-flavor", "gnu"] if linker == "lld" else []),
                "--no-undefined", "-static", "-z", "noexecstack", *([] if native else ["--" + mode]),
                "-e", "_start", *map(checked, lane["observers"]), obj, "-o", output], linker == "bfd")
        image = p.linux.hosted.executable(output, machine)
        table = p.elf_table(runner, "elf-" + label, checked(image), "-s")
        proof = inspect_image(arch, checked(image), table, obj.read_bytes(), producer, mode == "relax",
                              linker=linker)
        lane["images"][label] = dict(producer=producer, linker=linker, relaxation=mode,
                                     image=image, entries=proof, runs=[])


def dispatch(lane, label, *, program="sighold"):
    arch = lane["arch"]
    require(arch in trace.ROUTES and lane["machine"] == trace.ROUTES[arch] and label in matrix(arch),
            "unknown image profile")
    row = lane["images"][label]
    producer, linker, mode = matrix(arch)[label]
    jump.expect(row, producer=producer, linker=linker, relaxation=mode)
    image = checked(row["image"])
    with image.open("rb") as stream:
        require(word(stream.read(64), 18, 2) == trace.ROUTES[arch], "wrong ISA at dispatch")
    require(p.linux.hosted.executable(image, trace.ROUTES[arch]) == row["image"], "wrong target at dispatch")
    if arch == "x86_64":
        require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", arch, 8)
                and sys.byteorder == "little" and "qemu" not in lane["tool_pins"], "requires native x86-64 Linux")
        return [str(image)]
    model = {"aarch64": "max", "riscv64": "rv64"}[arch]
    return [str(checked(lane["tool_pins"]["qemu"])), "-cpu", model, "-0", program, str(image)]


def execute(lane, runner):
    require(lane["images"].keys() == matrix(lane["arch"]).keys(), "incomplete link matrix")
    for label, row in lane["images"].items():
        for mode in range(6):
            argv = [*dispatch(lane, label), str(mode)]
            child = subprocess.run(argv, stdin=subprocess.DEVNULL, cwd=runner.directory,
                                   env=runner.environment, capture_output=True, timeout=25)
            output = runner.directory / f"{label}-{mode}.bin"
            output.write_bytes(child.stdout)
            run = dict(argv=argv, mode=mode, cwd=str(runner.directory), output=pin(output),
                       status=child.returncode, stderr_hex=child.stderr.hex())
            row["runs"].append(run)
            run["records"] = compare(mode, child.returncode, child.stdout, child.stderr)
    lane.update(images_checked=len(lane["images"]), normal_records=len(lane["images"]) * BASELINES,
                changed_guard_records=len(lane["images"]) * 5)


def compare_all(lanes):
    common = {}
    require(lanes.keys() == p.linux.ROUTES.keys(), "incomplete target matrix")
    for key, (_, arch, machine) in p.linux.ROUTES.items():
        lane = lanes[key]
        jump.expect(lane, arch=arch, machine=machine)
        require(lane["images"].keys() == matrix(arch).keys(), "missing link combination")
        for label, row in lane["images"].items():
            producer, linker, mode = matrix(arch)[label]
            jump.expect(row, producer=producer, linker=linker, relaxation=mode)
            require(len(row["runs"]) == 6, "missing scenario")
            for mode, run in enumerate(row["runs"]):
                jump.expect(run, mode=mode, status=97 if mode else 0, stderr_hex="",
                            records=1 if mode else BASELINES)
                raw = checked(run["output"]).read_bytes()
                require(raw == common.setdefault(mode, raw) == expected(mode), "cross-image difference at " + label)
    return BASELINES + 5


def recheck(report, inputs, source_key="sighold"):
    for item in (report[source_key], report["tools"], *report["helpers"], *report["tool_pins"].values()):
        checked(item)
    inputs.held(read(report[source_key]), report["tools"], checked(report[source_key]).parent)
    for lane in report["lanes"].values():
        p.gcc.recheck_logs(lane["commands"])
        for item in (lane["cases"], *lane["tool_pins"].values(), *lane["objects"].values(), *lane["observers"]):
            checked(item)
        for row in lane["images"].values():
            checked(row["image"])
            for run in row["runs"]:
                checked(run["output"])


def observe(report, directory):
    source = read(report["sighold"])
    require(source.get("schema") == PROFILE, "expected --sighold JSON from the original glibc sighold probe")
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    jump.expect(source, status="BLOCKED", failures=[], selected_units_readmitted=False,
                tls_profile=jump.TLS, toolchain=report["tools"], **jump.LIMITS)
    require(source["lanes"].keys() == p.linux.ROUTES.keys(), "missing sighold source lane")
    for lane in source["lanes"].values():
        require(lane.get("status") == "STACK_GUARD_BLOCKED",
                "original sighold requires a verified emitted diagnostic on all targets")
        jump.expect(lane["units"]["sighold"], status="VERIFIED_EMITTED_DIAGNOSTIC", lowered=False, verified=True)
    inputs = load("check_sighold_inputs")
    observe_guarded(report, directory, source, inputs, "sighold", build, execute)
    if not report["failures"]:
        paired = compare_all(report["lanes"])
        count = sum(len(lane["images"]) for lane in report["lanes"].values())
        require(count == 24, "incomplete diagnostic matrix")
        report.update(status="MATCHED", diagnostic_links=count, child_runs=count * 6,
                      normal_records=count * BASELINES, changed_guard_records=count * 5, paired_records=paired)


def observe_guarded(report, directory, source, inputs, source_key, build, execute, extra_helpers=()):
    """Recheck pinned inputs before and after static, child-only observations."""
    root = checked(report[source_key]).parent
    selected = inputs.held(source, report["tools"], root)
    config = read(report["tools"])
    report["platform"] = platform.platform()
    report["cpu"] = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                         if s.startswith("model name"))
    report["helpers"] = list(map(pin, [__file__, *[Path(__file__).with_name(name) for name in
          ("glibc_sighold_observe.S", f"glibc_{source_key}_trace.c", "check_atexit_handle.py")],
          *extra_helpers,
          inputs.__file__, inputs.HELPER, inputs.cross.__file__, trace.__file__, jump.__file__, p.__file__,
          p.gcc.__file__, p.linux.__file__, p.linux.hosted.__file__, p.linux.linux.__file__, p.imp.__file__,
          p.READELF, "/usr/bin/bwrap", sys.executable]))
    tools = report["tool_pins"] = {name: config["tools"][name] for name in
                                  ("cc", "lld", "llvm_library", "ocorec", "olangc", "qemu_aarch64", "qemu_riscv64")}
    runners = {}
    for key, (_, arch, machine) in p.linux.ROUTES.items():
        folder = directory / key
        folder.mkdir()
        native = arch == "x86_64"
        lane = report["lanes"][key] = dict(status="FAILED", commands=[], images={}, arch=arch, machine=machine,
                runner="native" if native else "QEMU user", tool_pins=dict(cc=tools["cc"], lld=tools["lld"]))
        runner = runners[key] = p.imp.Replay(lane, folder, config, None)
        lane["environment"] = runner.environment
        try:
            original = source["lanes"][key]
            lane["objects"] = inputs.paired(original, root / key, arch, selected[key], runner)
            require(lane["objects"].keys() == set(PRODUCERS), "missing producer")
            if not native:
                lane["tool_pins"]["qemu"] = tools["qemu_" + arch]
            build(lane, runner, original)
            lane["status"] = "LINKED"
        except Exception as exc:
            report["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    if report["failures"]:
        return
    recheck(report, inputs, source_key)
    for key, lane in report["lanes"].items():
        try:
            execute(lane, runners[key])
            if lane["status"] == "LINKED":
                lane["status"] = "MATCHED"
        except Exception as exc:
            lane["status"] = "FAILED"
            report["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    recheck(report, inputs, source_key)


def run(args):
    try:
        args.output.mkdir(mode=0o700, parents=True)
        directory = args.output.resolve(strict=True)
    except OSError as exc:
        print(f"cannot create a new output directory at {str(args.output)!r}: {exc.strerror}. "
              "Choose an unused --output path in a writable directory.", file=sys.stderr)
        return 2
    report = dict(schema="ostadix.glibc-sighold-traces/v1", status="FAILED", commands=[], failures=[], lanes={},
                  scope="Static diagnostic links with inert signal providers and synthetic guards in disposable "
                        "children. No live signal, guard initialization, real failure handler or runtime acceptance.",
                  stack_guard_provider_qualified=False, failure_handler_qualified=False,
                  selected_units_readmitted=False, runtime_link_performed=False,
                  **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
    try:
        report.update(sighold=pin(args.sighold), tools=pin(args.tools))
        observe(report, directory)
    except Exception as exc:
        report["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "traces.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"])))
    return 0 if report["status"] == "MATCHED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sighold", type=Path, required=True, help="trusted original sighold probe JSON")
    parser.add_argument("--tools", type=Path, required=True, help="matching pinned toolchain JSON")
    parser.add_argument("--output", type=Path, required=True, help="unused output directory")
    return run(parser.parse_args())


if __name__ == "__main__":
    sys.exit(main())
