#!/usr/bin/env python3
"""Compare live RV64 glibc setjmp and longjmp returns under QEMU user.

Use trusted reports from glibc-jump-asm and glibc-jumps --with-cross-unwind.
Keep original files and helper paths in place. Requires the original x86-64
Linux SDK, GNU ld, LLD and QEMU user. Link both GNU assembly objects and
three retained producers of each C body. Test helpers record inert signal
and unwind calls. No real signal operation, frame cleanup, target-native
execution or admission. Preserve report.json and all guest artifacts.
"""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import struct
import sys

SPEC = importlib.util.spec_from_file_location("restore", Path(__file__).with_name("rv64_longjmp_compare.py"))
restore = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(restore)
shared, save, edge = restore.shared, restore.shared.rv, restore.edge
asm, jump, trace = shared.asm, shared.jump, shared.trace
pin, checked, identity = shared.pin, shared.checked, shared.identity
require, expect = shared.require, shared.expect
FIXTURE = Path(__file__).with_suffix(".S")
LANE, U64 = restore.LANE, restore.U64
COUNT = len(save.ENTRIES)*len(restore.ENTRIES)*len(restore.VALUES)*2
ROW = 1856
PROFILES = {"both": (0, 0), "save_error": (-1, 0), "restore_error": (0, -1)}
CONTROLS = {"original": ("original", "original"), "zero": ("zero", "original"),
            "fp": ("fs", "original"), "gpr": ("original", "gpr"), "value": ("original", "value")}
LAYOUT = ["-Ttext=0x20000", "-Tdata=0x40000", "--section-start=.bss=0x100000", "-e", "_start"]


def case(n):
    pair, value = divmod(n, len(restore.VALUES))
    pair, mask = divmod(pair, 2)
    first, last = divmod(pair, len(restore.ENTRIES))
    return save.ENTRIES[first], restore.ENTRIES[last], mask, restore.VALUES[value]


def vector(n, labels=None):
    first, last, mask, value = case(n)
    distance = 16*(n % 32)
    if labels is not None:
        first, last = labels[first], labels[last]
        sp = labels["stack_top"] - distance
    else:
        sp = f"stack_top-{distance}"
    fp = (*save.restore.REGISTERS, 0x7fefffffffffffff)[n % 8]
    words = struct.unpack("<69Q", hashlib.shake_256(f"rv64-roundtrip/{n}".encode()).digest(552))
    fcsr = (n % 5) << 5 | (n % 32)
    modified = ((n + 2) % 5) << 5 | ((n + 1) % 32)
    # A 344-byte jmp_buf begins at byte 280, between two guard words.
    return (first, last, mask, value & U64, sp, 0x7700+n, 0x8800+n, fcsr, modified,
            *words[:24], fp, *words[24:], *([0]*153))


def include():
    return "".join(".quad " + ",".join(map(str, vector(n))) + "\n" for n in range(COUNT))


def expected(n, labels, profile, control):
    first, _, mask, value = case(n)
    v = vector(n, labels)
    data = bytearray(struct.pack("<232Q", *v))
    _, _, _, _, top, gp, tp, fp0, fp1, cookie = v[:10]
    regs, fp = v[10:22], v[22:34]
    pc, sp = labels["continued"], top-64
    env = labels["rows"] + ROW*n + 280
    saved = [pc, *regs, sp, *fp]
    if control == "fp":
        saved[20] = fp[7]
    if first in ("_setjmp", "__GI__setjmp"):
        mask = int(control == "zero")
    elif first == "setjmp":
        mask = 1
    active = mask and PROFILES[profile][0] == 0
    struct.pack_into("<26QI", data, 280, *saved, int(active))
    struct.pack_into("<Q", data, 632, 2)
    if mask:
        struct.pack_into("<4Q", data, 640, 1, 0, 0, env+216)
    if active:
        struct.pack_into("<16Q", data, 496, *range(16, 0, -1))
        struct.pack_into("<4Q", data, 696, 1, 2, env+216, 0)
    struct.pack_into("<3Q", data, 672, 1, env, value & U64)
    data[1496:1840] = data[280:624]
    struct.pack_into("<32Q", data, 728, pc, 0, sp, gp, tp, fp0, *regs, *fp, cookie, cookie ^ U64)
    struct.pack_into("<32Q", data, 984, labels["before_restore"], env, sp-256, gp, tp, fp1,
                     *([gp]*12), *([tp]*12), cookie ^ U64, cookie)
    if control == "gpr":
        saved[10] = saved[11]
    argument = (value or 1) & U64
    result = (argument + int(control == "value")) & U64
    struct.pack_into("<32Q", data, 1240, pc, result, sp, gp, tp, fp1, *saved[1:13], *saved[14:],
                     cookie, cookie ^ U64)
    struct.pack_into("<QQ", data, 1840, pc, argument)
    return data


def compare(data, labels, profile, control):
    require(control in CONTROLS and profile in PROFILES and len(data) == COUNT*ROW, "wrong profile or output size")
    changed = []
    for n in range(COUNT):
        row = data[n*ROW:(n+1)*ROW]
        require(row == expected(n, labels, profile, control), f"{profile} {control} row {n} differs")
        if control != "original" and row != expected(n, labels, profile, "original"):
            changed.append(n)
    require(len(changed) == {"original": 0, "zero": 160}.get(control, 400), "ineffective control")
    return changed


def object_profile(raw, alignment):
    restore.check_header(raw, 1)
    elf = jump.cross_elf()(raw, 243, 1)
    note = elf.sections[elf.index[".note.GNU-stack"]]
    require(note[1:4] == (1, 0, 0) and note[5:] == (0, 0, 0, 1, 0)
            and elf.sections[elf.index[".text"]][8] == alignment, "changed GNU stack note or alignment")
    return elf


def original_objects(directory, put, step, lane, objects):
    bodies = {}
    for kind, symbol, changes in (("save", "setjmp", save.ALTERED), ("restore", "__longjmp", restore.ALTERED)):
        action = lane["units"][symbol]
        source = checked(action["preprocessed"]).read_bytes()
        put(kind + ".s", source)
        raw = checked(action["object"]).read_bytes()
        original = jump.cross_text(jump.cross_elf()(raw, 243, 1))[1]
        for variant in (("original", "zero", "fs") if kind == "save" else ("original", "gpr", "value")):
            stem = f"{kind}-{variant}"
            obj = stem + ".o"
            if variant == "original":
                put(obj, raw)
            else:
                before, after = changes[variant]
                require(source.count(before.encode()) == 1, "unexpected control source")
                put(stem + ".s", source.replace(before.encode(), after.encode()))
                step("as", stem, [*restore.ASSEMBLE, "-o", obj, stem + ".s"], obj)
            raw = (directory / obj).read_bytes()
            elf = object_profile(raw, 4)
            table = step("readelf", stem+"-object", ["-W", "-s", "-r", "--debug-dump=frames", obj])
            if kind == "save":
                info = asm.inspect_elf(raw, 243, table.decode())
                save.check_object(info, variant)
                indexes = [r["index"] for r in info["relocations"][".text"]]
                require(indexes == [0, elf.symbol("__GI___sigsetjmp")[0], 0, 0, elf.symbol(shared.NAME)[0]],
                        "unexpected GNU save relocation target")
                shared.text_relocations(elf, elf.index[".text"])
                expected = bytearray(original)
                if variant == "zero":
                    struct.pack_into("<H", expected, 2, 0x4585)
                if variant == "fs":
                    struct.pack_into("<I", expected, 84, 0x0b753027)
                require(jump.cross_text(elf)[1] == expected, "wrong save control")
                bodies[stem] = original
            else:
                bodies[stem] = restore.assembly_code(raw, table.decode(), variant, original)
    for kind, reader in (("sigjmp", shared.object_code), ("longjmp", edge.object_code)):
        for origin, obj in objects[kind].items():
            raw = checked(obj).read_bytes()
            object_profile(raw, 4 if origin == "owned" else 2)
            stem = f"{kind}-{origin}"
            bodies[stem] = reader(raw, origin)
            put(stem + ".o", raw)
    return bodies


def observers(directory, put, step):
    put("observer.s", FIXTURE.read_bytes())
    put("vectors.inc", include().encode())
    for name, (first, last) in PROFILES.items():
        flags = ["--defsym", f"SAVE_REPLY={first}", "--defsym", f"RESTORE_REPLY={last}"]
        obj = name + ".o"
        step("as", name, [*restore.ASSEMBLE, *flags, "-o", obj, "observer.s"], obj)


def link(step, linker, before, after, profile, control):
    first, last = CONTROLS[control]
    stem = f"{linker}-{before}-{after}-{profile}-{control}"
    # The two save and restore entry families precede variable-sized code.
    # This keeps every vector, PC and jump-buffer byte directly comparable.
    inputs = [f"{profile}.o", f"save-{first}.o", f"longjmp-{after}.o",
              f"restore-{last}.o", f"sigjmp-{before}.o"]
    image = stem + ".elf"
    step(linker, stem+"-link", [*restore.OPTS, *LAYOUT, "-o", image, *inputs], image)
    table = step("readelf", stem+"-symbols", ["-Ws", "--debug-dump=frames", image])
    return stem, image, inputs, table.decode()


RECORDERS = {
    "both": "277556779aa9850eadc000833c75c3404c3a879d4f4c80ebb807c5610ff02eaf",
    "save_error": "39d2c5dad29b87e532e31e9ebfee03a80d94428e9dc503172c36a18a6050dbff",
    "restore_error": "51c5db78c547c33aa2e51f329d23bfc520cd8eb9a329dadbe946f5afcc3c013f",
}


def references(raw):
    """Check both entry names for every call, before alias resolution."""
    restore.check_header(raw, 1)
    elf = jump.cross_elf()(raw, 243, 1)
    data = elf.index[".data"]
    targets = [name for name, idx in elf.index.items() if elf.sections[idx][7] == data
               and (elf.sections[idx][1] in (4, 9, 19) or elf.sections[idx][2] & 0x40)]
    note = elf.sections[elf.index[".note.GNU-stack"]]
    require(targets == [".rela.data"] and elf.sections[data][5] == ROW*COUNT + 8
            and note[1:3] == (1, 0) and not note[5], "unexpected observer layout")
    names = (*save.ENTRIES, *restore.ENTRIES)
    for name in names:
        require(elf.symbol(name)[1:] == (16, 0, 0, 0, 0), "expected a named external entry")
    require(elf.symbol("rows")[1:] == (0, 0, data, 0, 0)
            and elf.symbol("stack_top")[1:] == (0, 0, elf.index[".bss"], 8192, 0), "wrong local data symbol")
    expected = []
    for n in range(COUNT):
        first, last, _, _ = case(n)
        for off, name, addend in ((0, first, 0), (8, last, 0), (32, "stack_top", -16*(n % 32))):
            expected.append((ROW*n+off, (elf.symbol(name)[0] << 32) | 2, addend))
    expected.append((ROW*COUNT, (elf.symbol("rows")[0] << 32) | 2, 0))
    require(list(elf.relocations(".rela.data")) == expected, "changed R_RISCV_64 routes or stack")


def linked(path, table, linker, before, after, profile, control, bodies):
    raw, segments = trace.static_segments(path, False)
    restore.check_header(raw, 2)
    require(struct.unpack_from("<Q", raw, 24)[0] == 0x20000 and not any(s[0] == 7 for s in segments)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6], "wrong entry, TLS or executable stack")
    for stack in (0x100000, 0x101000):
        shared.check_loads(segments, len(raw), stack)

    def payload(at, size, flags):
        s, = [s for s in segments if s[:2] == (1, flags) and s[3] <= at and at + size <= s[3] + s[5]]
        off = s[2] + at - s[3]
        return raw[off:off+size]

    restore.declarations(table, linker)
    symbols = [r for r in map(str.split, table.splitlines()) if len(r) == 8]
    sigjmp, longjmp = bodies["sigjmp-"+before], bodies["longjmp-"+after]
    labels = {}
    sizes = dict(_start=928, _longjmp_unwind=64, __GI___sigprocmask=144, __stack_chk_fail_local=8,
                 __sigjmp_save=len(sigjmp), __longjmp=104, **dict.fromkeys(restore.ENTRIES, len(longjmp)))
    sizes.update({name: size for name, (_, size) in save.BODIES.items()})
    for name in (*sizes, "continued", "before_restore", "stack_bottom", "stack_top", "rows", "rows_end", "cursor"):
        row, = [r for r in symbols if r[7] == name]
        require(int(row[6]) > 0, "unresolved symbol")
        if name in sizes:
            hidden = name in (*edge.STRONG, edge.TARGET, edge.MASK, restore.SENTINEL)
            binding = "WEAK" if name in (*edge.WEAK, "__GI__setjmp") else "GLOBAL"
            if hidden and linker == "lld":
                binding = "LOCAL"
            require(row[3:6] == ["FUNC", binding, "HIDDEN" if hidden else "DEFAULT"] and int(row[2]) == sizes[name],
                    "changed function " + name)
        labels[name] = int(row[1], 16)
    start, caller = 0x20478, 0x204e4
    target = 0x20628 if after == "owned" else 0x20524
    provider = target + (108 if before == "owned" else 106)
    expect(labels, _start=0x20000, continued=0x200a4, before_restore=0x2020c, _longjmp_unwind=0x203a0,
           __GI___sigprocmask=0x203e0, __stack_chk_fail_local=0x20470, __longjmp=target, __sigjmp_save=provider,
           stack_bottom=0x100000, stack_top=0x102000, rows=0x40000, rows_end=0xf5400, cursor=0xf5400,
           **dict.fromkeys(restore.ENTRIES, caller))
    require([labels[n]-start for n in save.ENTRIES] == [0, 4, 8, 8, 0], "changed GNU save aliases")
    require(asm.sha(payload(0x20000, start-0x20000, 5)) == RECORDERS[profile], "changed observer or helper")
    first, last = CONTROLS[control]
    save.check_code(payload(start, 108, 5), bodies["save-"+first], first, labels)
    restore.check_calls(payload(caller, len(longjmp), 5), longjmp, after, labels)
    require(payload(target, 104, 5) == bodies["restore-"+last], "changed GNU restore body")
    shared.check_call(payload(provider, len(sigjmp), 5), sigjmp, before, labels)
    frames = [(int(a, 16), int(b, 16)) for a, b in re.findall(
        r" FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", table)]
    require(sorted(frames) == [(start, start+4), (start+4, start+6), (start+8, caller),
                               (caller, caller+len(longjmp)), (target, target+104), (provider, provider+len(sigjmp))],
            "wrong frame extents")
    data = b"".join(struct.pack("<232Q", *vector(n, labels)) for n in range(COUNT))
    require(payload(labels["rows"], len(data)+8, 6) == data + struct.pack("<Q", labels["rows"]),
            "wrong initial inputs or cursor")
    return labels


def refusal(diagnostic, linker, missing):
    # A substring can confuse _setjmp with its internal alias.
    if linker == "bfd":
        names = re.findall(rb"undefined reference to \x60([^']+)'", diagnostic)
    else:
        names = re.findall(rb"(?m)^lld: error: undefined (?:hidden )?symbol: (\S+)$", diagnostic)
    require(set(names) == {name.encode() for name in missing}, "unexpected unresolved symbol set")


def omissions(step, directory, linker, origin):
    # Leave out one of the four original input objects. Require a linker
    # refusal and no result for each attempt. No omission attempt executes.
    inputs = ["save-original.o", f"longjmp-{origin}.o", "restore-original.o", f"sigjmp-{origin}.o"]
    for i, missing in enumerate((save.ENTRIES, restore.ENTRIES, (edge.TARGET,), (shared.NAME,))):
        name = f"{linker}-{origin}-omit-{i}"
        step(linker, name, [*restore.OPTS, *LAYOUT, "-o", name, "both.o", *inputs[:i], *inputs[i+1:]],
             name, missing[0])
        refusal((directory / (name+".stderr")).read_bytes(), linker, missing)


def helpers():
    return {**restore.helpers(), Path(__file__).name: identity(Path(__file__)), FIXTURE.name: identity(FIXTURE)}


def c_inputs(path, assembly, config):
    lane = assembly["lanes"][LANE]
    result, records, compilers = {}, {}, []
    for name, owner in (("sigjmp", edge.save.c_owner), ("longjmp", edge.c_owner)):
        objects, unit, compiler = shared.c_inputs(path, assembly, config, name=name)
        owner(asm.read(unit["claimed_module"]), unit)
        result[name] = objects
        records[name] = dict(objects, **{k: unit[k] for k in ("consumed_llvm", "source", "claimed_module")})
        compilers.append(compiler)
    require(compilers[0] == compilers[1], "crossed C compiler profiles")
    for symbol, digest in (("setjmp", save.SOURCE), ("__longjmp", save.restore.SOURCE)):
        action = lane["units"][symbol]
        original = path.resolve().parent / LANE / "product/capture/source-origin/source" / "sysdeps/riscv" / (symbol+".S")
        expect(action["original_source"], sha256=digest)
        require(checked(action["original_source"]).read_bytes() == original.read_bytes(), "crossed GNU capture")
        records[symbol] = {k: action[k] for k in ("original_source", "preprocessed", "object")}
    return result, records, compilers[0]


def observations(data, labels, profile, control):
    changed = compare(data, labels, profile, control)
    return dict(changed_rows=changed, bytes=len(data), sha256=asm.sha(data),
                save_mask_calls=sum(data[n*ROW+640] for n in range(COUNT)),
                restore_mask_calls=sum(data[n*ROW+696] for n in range(COUNT)))


def observe(args, out):
    require(platform.machine() == "x86_64" and platform.system() == "Linux", "requires Linux x86-64")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(r.split(":", 1)[1].strip() for r in Path("/proc/cpuinfo").read_text().splitlines()
                                if r.startswith("model name")), python=platform.python_version())
    files, directory = out["files"], args.output
    out.update(inputs=restore.inputs(args), helpers=helpers())
    assembly = shared.recheck_assembly(args.jump_asm, reference_required=False)
    config = asm.read(assembly["toolchain"])
    lane = assembly["lanes"][LANE]
    objects, records, compiler = c_inputs(args.jumps, assembly, config)
    out.update(compiler=compiler, tools=restore.tools_for(lane, config), units=records)
    put, step = shared.command_log(out, directory, config)
    for tool in out["tools"]:
        step(tool, tool+"-version", ["--version"])
    bodies = original_objects(directory, put, step, lane, objects)
    observers(directory, put, step)
    for profile in PROFILES:
        references((directory / (profile+".o")).read_bytes())

    grid = {}
    for linker in ("bfd", "lld"):
        for before in objects["sigjmp"]:
            omissions(step, directory, linker, before)
            for after in objects["longjmp"]:
                for profile in PROFILES:
                    for control in CONTROLS:
                        stem, image, inputs, table = link(step, linker, before, after, profile, control)
                        labels = linked(directory / image, table, linker, before, after, profile, control, bodies)
                        for name in (*inputs, image):
                            require(identity(directory / name) == files[name], "changed link input or image")
                        data = step("qemu", stem, ["-cpu", "rv64", image])
                        key = f"{profile}-{control}"
                        observed = observations(data, labels, profile, control)
                        require(grid.setdefault(key, data) == data, "linker or producer mismatch")
                        out["groups"].setdefault(key, observed)
                        out["runs"][stem] = dict(labels=labels, group=key, matched=COUNT)
    require(len(out["runs"]) == 270 and len(grid) == 15, "incomplete round-trip grid")
    for control in CONTROLS:
        full = grid["both-"+control]
        require(full == grid["restore_error-"+control], "restore mask result unexpectedly affected caller")
        failed = grid["save_error-"+control]
        changed = [n for n in range(COUNT) if full[n*ROW:(n+1)*ROW] != failed[n*ROW:(n+1)*ROW]]
        require(len(changed) == (320 if control == "zero" else 160), "wrong mask capture failure transitions")
        out["changed_on_save_error"][control] = changed
    for name, digest in files.items():
        require(identity(directory / name) == digest, "changed " + name)
    for tool in out["tools"].values():
        checked(tool)
    require(asm.exact(shared.recheck_assembly(args.jump_asm, reference_required=False)) == asm.exact(assembly)
            and c_inputs(args.jumps, assembly, config) == (objects, records, compiler)
            and out["inputs"] == restore.inputs(args) and out["helpers"] == helpers(), "changed reports or helpers")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--jump-asm", type=Path, required=True, help="trusted in-place jump-asm.json")
    parser.add_argument("--jumps", type=Path, required=True, help="matching cross-unwind jumps.json")
    parser.add_argument("--output", type=Path, required=True, help="new directory for report.json and raw files")
    args = parser.parse_args()
    try:
        args.output.mkdir(mode=0o700, parents=True)
    except OSError as exc:
        parser.error(f"choose a new writable output directory ({exc})")
    out = dict(schema="ostadix.rv64-jmp-roundtrip/v1", status="FAILED", commands=[], files={}, runs={},
               groups={}, changed_on_save_error={}, execution="qemu-user", cpu="rv64", target=LANE,
               save_entries=save.ENTRIES, restore_entries=restore.ENTRIES, values=restore.VALUES,
               masks=[0, 1], profiles=PROFILES, controls=CONTROLS, row_bytes=ROW, cases=COUNT,
               scope="Live matched returns in a private RV64 assembly caller. GNU setjmp.S and __longjmp.S "
                     "with retained C objects. Controlled unwind and signal helpers. No language caller lowering.",
               signal_provider="inert", unwind_provider="inert", signal_operations=False,
               machine_body_admitted=False, provider_closure=False, provider_qualified=False,
               returns_twice_qualified=False, native_execution_qualified=False,
               runtime_qualified=False, isa_equivalence_qualified=False, failures=[])
    try:
        observe(args, out)
        out["status"] = "OBSERVED"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__} {exc}")
    path = args.output / "report.json"
    path.write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(out["status"], path, identity(path)["sha256"])
    if out["failures"]:
        print(out["failures"][0], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
