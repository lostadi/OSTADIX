#!/usr/bin/env python3
"""Compare glibc RV64 longjmp.c and __longjmp.S under QEMU user.

Use trusted reports from glibc-jump-asm and glibc-jumps --with-cross-unwind.
Keep original files and helper paths in place. Requires the original x86-64 Linux SDK, GNU ld, LLD,
and QEMU user. Links three retained C objects to the configured GNU restore
body with inert unwind and signal recorders. Synthetic jump buffers target
fixed guest labels. No live unwind, signal changes, matching setjmp,
native execution or admission. Retain report.json and all raw files.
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

SPEC = importlib.util.spec_from_file_location("edge", Path(__file__).with_name("rv64_restore_edge.py"))
edge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(edge)
shared = edge.signal
asm, jump, trace = shared.asm, shared.jump, shared.trace
pin, checked, identity = shared.pin, shared.checked, shared.identity
require, expect = shared.require, shared.expect
FIXTURE = Path(__file__).with_suffix(".S")
ENTRIES = edge.STRONG + edge.WEAK
TARGET = edge.TARGET
LANE = shared.LANE
VALUES = edge.VALUES
U64 = (1 << 64) - 1
COUNT = len(ENTRIES)*2*len(VALUES)
ROW = 720
ALTERED = {
    "ra": ("ld ra, 0*8(a0)", "ld ra, 87*8(a0)"),
    "sp": ("ld sp, 13*8(a0)", "ld sp, 47*8(a0)"),
    "gpr": ("ld s9, 10*8(a0)", "ld s9, 11*8(a0)"),
    "fp": ("fld fs9, 14*8 + 9*8(a0)", "fld fs9, 14*8 +10*8(a0)"),
    "value": ("seqz a0, a1", "snez a0, a1"),
}
CONTROLS = ("original", *ALTERED, "flip")
OPTS = ["-m", "elf64lriscv", "-static", "--no-relax", "--build-id=none", "-z", "noexecstack"]
LAYOUT = ["-Ttext=0x20000", "-Tdata=0x40000", "--section-start=.bss=0x50000", "-e", "_start"]
ASSEMBLE = ["-march=rv64gc", "-mabi=lp64d", "--noexecstack"]


def vector(n, labels=None):
    """A private jump buffer with independently varied GPR, FPR and mask bytes."""
    entry, case = divmod(n, len(VALUES))
    entry, active = divmod(entry, 2)
    words = struct.unpack("<40Q", hashlib.shake_256(f"rv-restore/{n}".encode()).digest(320))
    fp = (*shared.rv.restore.REGISTERS, 0x7fefffffffffffff)[case]
    flag = (1 if case % 2 else 0x80000000) if active else 0

    def address(name, delta=0):
        if labels is not None:
            return labels[name] - delta
        return f"{name}-{delta}" if delta else name

    # Bytes 16..359 contain the jump buffer, including nonzero padding after
    # the 32-bit flag. Bytes 400..711 are reserved for observations.
    return (address(ENTRIES[entry]), VALUES[case] & U64, address("landed"), *words[:12],
            address("restore_top", 16*n), *words[12:23], fp, (0x72130000+n) << 32 | flag,
            *words[23:], 0x7700+n, 0x8800+n, ((n % 5) << 5) | (n % 32), address("entry_top", 16*n),
            *([0]*39), address("other_landing"))


def include():
    return "".join(".quad " + ",".join(map(str, vector(n))) + "\n" for n in range(COUNT))


def expected(n, labels, control):
    row = list(vector(n, labels))
    ptr = labels["rows"] + ROW*n + 16
    value = row[1]
    if control == "flip":
        row[28] = (row[28] & ~0xffffffff) | int(not (row[28] & 0xffffffff))
    active = bool(row[28] & 0xffffffff)
    row[50:53] = 1, ptr, value
    if active:
        row[53:57] = 1, 2, ptr+216, 0
    saved = row[2:28]
    if control == "ra":
        saved[0] = row[89]
    if control == "sp":
        saved[13] = row[49]
    if control == "gpr":
        saved[10] = saved[11]
    if control == "fp":
        saved[23] = saved[24]
    # longjmp.c maps zero to one before the transfer. __longjmp retains
    # that sign-extended argument in a1, even as it produces a0.
    argument = value or 1
    result = (argument + int(control == "value")) & U64
    row[57:89] = *saved, result, argument, *row[46:49], saved[0]
    return struct.pack("<90Q", *row)


def compare(data, labels, control):
    require(control in CONTROLS and len(data) == COUNT*ROW, "unexpected control or guest output size")
    changed = []
    for n in range(COUNT):
        row = data[ROW*n:ROW*(n+1)]
        require(row == expected(n, labels, control), f"{control} row {n} differs")
        if row != expected(n, labels, "original"):
            changed.append(n)
    require(len(changed) == (0 if control == "original" else COUNT), "ineffective control")
    return changed


def tools_for(lane, config):
    assembler = checked(lane["gcc_tools"]["assembler"])
    require(assembler.name == "riscv64-linux-gnu-as", "wrong GNU cross SDK")
    return {"as": pin(assembler), "bfd": pin(assembler.with_name("riscv64-linux-gnu-ld.bfd")),
            "lld": config["tools"]["lld"], "qemu": config["tools"]["qemu_riscv64"], "readelf": pin(asm.p.READELF)}


# The observer precedes the retained C caller. The original restore body
# follows the caller at its own aligned address with R_RISCV_ALIGN applied.
RECORDERS = {
    (0, False): "915e1f77da4860eb99a7f54eeee0fc5097a5c942804e0123d0061c7e11db8ffe",
    (0, True): "7b6e9659b6ffc62f1a65e3361508cdc5631ff4ad52bd9047cd2ea9eaeec50f06",
    (-1, False): "6ffa9e2512c8e2f58b5bbe6c569a5a0c6d48c0df0dab89c32ca7ffc8200a064c",
    (-1, True): "30147a2b01f7f7b97ffc1c518aa56e162b77dcd1d2d6a5621a67af7d91c2e9af",
}
CHANGES = dict(ra=(2, 0x2b853083), sp=(50, 0x17853103), gpr=(38, 0x05853c83),
               fp=(86, 0x0c053c87), value=(98, 0x00b03533))
# GNU C.BNEZ +18, C.BNEZ +4, C.J -32 and Clang C.BEQZ +18.
LOCAL = {"gcc": [(28, 0xeb89), (30, 0xe091), (62, 0xb7c5)], "clang": [(28, 0xc909)], "owned": []}
SENTINEL = "__stack_chk_fail_local"


def check_header(raw, kind):
    require(raw[:16] == b"\x7fELF\x02\x01\x01" + bytes(9) and len(raw) >= 64
            and struct.unpack_from("<HHI", raw, 16) == (kind, 243, 1)
            and struct.unpack_from("<I", raw, 48)[0] == 5, "wrong RV64GC LP64D ELF profile")


def assembly_code(raw, table, control, original):
    check_header(raw, 1)
    require(asm.sha(original) == shared.rv.restore.TEXT and control in ("original", *ALTERED),
            "unexpected restore input")
    elf = jump.cross_elf()(raw, 243, 1)
    section, code = jump.cross_text(elf)
    shared.text_relocations(elf, section)
    require(elf.sections[section][8] == 4 and not elf.sections[elf.index[".note.GNU-stack"]][5],
            "wrong restore profile")
    expected = bytearray(original)
    if control in CHANGES:
        struct.pack_into("<I", expected, *CHANGES[control])
    require(code == expected, "changed restore text")
    info = asm.inspect_elf(raw, 243, table)
    expect(info, definitions={TARGET: dict(binding="GLOBAL", offset=2, bytes=104)},
           undefined=[], fde_ranges=[[2, 106]])
    require(info["relocations"][".text"] == [dict(offset=0, kind=43, index=0, symbol="", addend=2)],
            "expected one R_RISCV_ALIGN")
    return code[2:106]


def check_calls(body, code, origin, labels):
    """Reconstruct three unrelaxed AUIPC/JALR pairs and the local compressed branches."""
    expected = bytearray(code)
    for name, place in zip(edge.CALLS, edge.SHAPES[origin][1], strict=True):
        delta = labels[name] - (labels[edge.OWNER] + place)
        require(delta % 2 == 0 and -(1 << 31) <= delta + 0x800 < 1 << 31, "invalid call displacement")
        struct.pack_into("<II", expected, place, ((delta + 0x800) & 0xfffff000) | 0x97,
                         ((delta & 0xfff) << 20) | 0x80e7)
    for place, half in LOCAL[origin]:
        struct.pack_into("<H", expected, place, half)
    require(body == expected, "changed C caller or transfer")


def declarations(table, linker, omitted=False):
    require(linker in ("bfd", "lld") and (not omitted or linker == "lld"), "wrong diagnostic link")
    expected = []
    if linker == "lld":
        for n in edge.EXTRA:
            if n != SENTINEL or omitted:
                bind, vis = ("GLOBAL", "DEFAULT") if n != SENTINEL else ("LOCAL", "HIDDEN")
                expected.append(["0000000000000000", "0", "NOTYPE", bind, vis, "UND", n])
    rows = [r[1:] for r in map(str.split, table.splitlines()) if len(r) >= 8 and r[6] == "UND"]
    require(sorted(rows) == sorted(expected), "unexpected undefined symbols")


def vector_relocations(elf):
    """Check each alias by name before the final link coalesces addresses."""
    text, data, stack = (elf.index[s] for s in (".text", ".data", ".bss"))
    targets = [name for name, idx in elf.index.items() if elf.sections[idx][7] == data
               and (elf.sections[idx][1] in (4, 9, 19) or elf.sections[idx][2] & 0x40)]
    require(targets == [".rela.data"] and elf.sections[data][5] == ROW*COUNT + 8,
            "unexpected observer data layout")
    for name in ENTRIES:
        require(elf.symbol(name)[1:] == (16, 0, 0, 0, 0), "expected a named external entry")
    for name, section, at in (("landed", text, 0xa0), ("other_landing", text, 0x98),
                              ("restore_top", stack, 4096), ("entry_top", stack, 8192), ("rows", data, 0)):
        require(elf.symbol(name)[1:] == (0, 0, section, at, 0), "changed observer symbol")
    expected = []
    for n in range(COUNT):
        entry = ENTRIES[n // (2*len(VALUES))]
        for offset, name, addend in ((0, entry, 0), (16, "landed", 0), (120, "restore_top", -16*n),
                                     (392, "entry_top", -16*n), (712, "other_landing", 0)):
            expected.append((n*ROW + offset, (elf.symbol(name)[0] << 32) | 2, addend))
    expected.append((COUNT*ROW, (elf.symbol("rows")[0] << 32) | 2, 0))
    require(list(elf.relocations(".rela.data")) == expected, "changed observer R_RISCV_64 references")



def linked(path, table, linker, control, restore, origin, code, response):
    raw, segments = trace.static_segments(path, False)
    check_header(raw, 2)
    require(struct.unpack_from("<Q", raw, 24)[0] == 0x20000
            and not any(s[0] == 7 for s in segments), "wrong RV64GC image")
    shared.check_loads(segments, len(raw), 0x50000)
    shared.check_loads(segments, len(raw), 0x51000)

    def payload(at, size, flags):
        s, = [s for s in segments if s[:2] == (1, flags) and s[3] <= at and at + size <= s[3] + s[5]]
        off = s[2] + at - s[3]
        return raw[off:off+size]

    declarations(table, linker)
    symbols = [r for r in map(str.split, table.splitlines()) if len(r) == 8]
    labels = {}
    sizes = dict(_start=380, _longjmp_unwind=72, __GI___sigprocmask=72, __stack_chk_fail_local=8, __longjmp=104)
    sizes.update(dict.fromkeys(ENTRIES, len(code)))
    for name in (*sizes, "unexpected_return", "landed", "other_landing", "rows", "rows_end", "cursor",
                 "restore_bottom", "restore_top", "entry_top"):
        row, = [r for r in symbols if r[7] == name]
        require(int(row[6]) > 0, "unresolved linked symbol")
        if name in sizes:
            hidden = name in (*edge.STRONG, TARGET, edge.MASK, SENTINEL)
            binding = "LOCAL" if hidden and linker == "lld" else "WEAK" if name in edge.WEAK else "GLOBAL"
            require(row[3:6] == ["FUNC", binding, "HIDDEN" if hidden else "DEFAULT"] and int(row[2]) == sizes[name],
                    "changed function " + name)
        labels[name] = int(row[1], 16)

    owner, target = 0x20214, 0x20358 if origin == "owned" else 0x20254
    expect(labels, _start=0x20000, unexpected_return=0x20090, other_landing=0x20098, landed=0x200a0,
           _longjmp_unwind=0x2017c, __GI___sigprocmask=0x201c4, __stack_chk_fail_local=0x2020c, __longjmp=target,
           rows=0x40000, rows_end=0x4e100, cursor=0x4e100, restore_bottom=0x50000, restore_top=0x51000,
           entry_top=0x52000, **dict.fromkeys(ENTRIES, owner))
    require(asm.sha(payload(0x20000, owner-0x20000, 5)) == RECORDERS[response, control == "flip"],
            "changed observer or helper")
    check_calls(payload(owner, len(code), 5), code, origin, labels)
    require(payload(target, 104, 5) == restore, "changed restore body")
    frames = [(int(a, 16), int(b, 16)) for a, b in re.findall(
        r" FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", table)]
    require(frames == [(owner, owner+len(code)), (target, target+104)], "changed frame extents")
    data = b"".join(struct.pack("<90Q", *vector(n, labels)) for n in range(COUNT))
    require(payload(labels["rows"], len(data)+8, 6) == data + struct.pack("<Q", labels["rows"]),
            "changed jump buffers or cursor")
    return labels


def controls(step, linker, origin):
    # Keep one import unresolved at a time. The three LLD images with a
    # declaration-only omission are inspected but never run.
    names = (*edge.CALLS, SENTINEL)
    for tag, missing in zip(("unwind", "mask", "target", "hidden"), names, strict=True):
        name = f"{linker}-{origin}-omit-{tag}"
        other = [f"--defsym={n}=0x{0x21000+4*i:x}" for i, n in enumerate(names) if n != missing]
        allowed = missing == SENTINEL and linker == "lld"
        step(linker, name, [*OPTS, "-e", edge.OWNER, "-o", name, origin + ".o", *other],
             name, None if allowed else missing)
        if allowed:
            table = step("readelf", name + "-symbols", ["-Ws", name])
            declarations(table.decode(), linker, omitted=True)


def inputs(args):
    return {k: identity(getattr(args, k)) for k in ("jumps", "jump_asm")}


def helpers():
    paths = map(Path, (__file__, edge.__file__, edge.save.__file__, edge.save.pair.__file__))
    return {**shared.helpers(FIXTURE), **{p.name: identity(p) for p in paths}}


def observe(args, out):
    require(platform.machine() == "x86_64" and platform.system() == "Linux", "requires Linux x86-64")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(r.split(":", 1)[1].strip() for r in Path("/proc/cpuinfo").read_text().splitlines()
                                if r.startswith("model name")), python=platform.python_version())
    files, directory = out["files"], args.output
    out.update(inputs=inputs(args), helpers=helpers())
    assembly = shared.recheck_assembly(args.jump_asm, reference_required=False)
    config = asm.read(assembly["toolchain"])
    lane = assembly["lanes"][LANE]
    action = lane["units"][TARGET]
    objects, unit, compiler = shared.c_inputs(args.jumps, assembly, config, name="longjmp")
    edge.c_owner(asm.read(unit["claimed_module"]), unit)
    source = args.jumps.resolve().parent / LANE / "product/capture/source-origin/source/sysdeps/riscv/__longjmp.S"
    expect(action["original_source"], sha256=shared.rv.restore.SOURCE)
    require(checked(action["original_source"]).read_bytes() == source.read_bytes(), "crossed GNU capture")
    out.update(compiler=compiler, tools=tools_for(lane, config))
    out["units"] = dict(objects, **{k: unit[k] for k in ("consumed_llvm", "source", "claimed_module")})
    out["units"].update(assembly=action["original_source"], gnu_object=action["object"],
                        configured=action["preprocessed"])
    put, step = shared.command_log(out, directory, config)
    for tool in out["tools"]:
        step(tool, tool + "-version", ["--version"])
    put("observer.s", FIXTURE.read_bytes())
    put("vectors.inc", include().encode())
    source = checked(action["preprocessed"]).read_bytes()
    put("original.s", source)
    obj = checked(action["object"]).read_bytes()
    put("original.o", obj)
    text = jump.cross_text(jump.cross_elf()(obj, 243, 1))[1]
    restores = {}
    for name in ("original", *ALTERED):
        filename = name + ".o"
        if name in ALTERED:
            before, after = ALTERED[name]
            require(source.count(before.encode()) == 1, "unexpected control source")
            put(name + ".s", source.replace(before.encode(), after.encode()))
            step("as", name, [*ASSEMBLE, "-o", filename, name + ".s"], filename)
        table = step("readelf", name + "-object", ["-W", "-s", "-r", "--debug-dump=frames", filename])
        restores[name] = assembly_code((directory / filename).read_bytes(), table.decode(), name, text)
    codes = {}
    for origin, obj in objects.items():
        raw = checked(obj).read_bytes()
        check_header(raw, 1)
        codes[origin] = edge.object_code(raw, origin)
        put(origin + ".o", raw)
    replies = (("success", 0), ("failure", -1))
    for label, value in replies:
        for suffix, flags in (("", []), ("-flip", ["--defsym", "FLIP=1"])):
            name = label + suffix
            obj = name + ".o"
            step("as", name, [*ASSEMBLE, "--defsym", f"RESPONSE={value}", *flags, "-o", obj, "observer.s"], obj)
            raw = (directory / obj).read_bytes()
            check_header(raw, 1)
            observer = jump.cross_elf()(raw, 243, 1)
            note = observer.sections[observer.index[".note.GNU-stack"]]
            require(note[1:3] == (1, 0) and not note[5], "wrong guest stack note")
            vector_relocations(observer)
    grid = {}
    for linker in ("bfd", "lld"):
        for origin, code in codes.items():
            controls(step, linker, origin)
            for label, response in replies:
                for control in CONTROLS:
                    stem = f"{linker}-{origin}-{label}-{control}"
                    image = stem + ".elf"
                    fixture = label + ("-flip.o" if control == "flip" else ".o")
                    variant = "original" if control == "flip" else control
                    linked_inputs = [fixture, origin + ".o", variant + ".o"]
                    step(linker, stem + "-link", [*OPTS, *LAYOUT, "-o", image, *linked_inputs], image)
                    table = step("readelf", stem + "-symbols", ["-Ws", "--debug-dump=frames", image])
                    labels = linked(directory / image, table.decode(), linker, control, restores[variant],
                                    origin, code, response)
                    for name in (*linked_inputs, image):
                        require(identity(directory / name) == files[name], "changed link input or image")
                    data = step("qemu", stem, ["-cpu", "rv64", image])
                    diffs = compare(data, labels, control)
                    # The C owner ignores the mask response. Compare entire
                    # records across both replies, both linkers and all C inputs.
                    require(grid.setdefault(control, data) == data, "linker, producer or mask response mismatch")
                    out["runs"][stem] = dict(labels=labels, matched=COUNT, changed=diffs)
    require(len(out["runs"]) == 84 and len(grid) == 7, "incomplete grid")
    for name, digest in files.items():
        require(identity(directory / name) == digest, "changed " + name)
    for tool in out["tools"].values():
        checked(tool)
    require(asm.exact(shared.recheck_assembly(args.jump_asm, reference_required=False)) == asm.exact(assembly)
            and shared.c_inputs(args.jumps, assembly, config, name="longjmp") == (objects, unit, compiler)
            and out["inputs"] == inputs(args) and out["helpers"] == helpers(), "changed reports or helpers")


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
    out = dict(schema="ostadix.rv64-longjmp-comparison/v1", status="FAILED", commands=[], files={}, runs={},
               execution="qemu-user", cpu="rv64", target=LANE, entries=ENTRIES, values=VALUES,
               row_bytes=ROW, cases=COUNT, signal_provider="inert", unwind_provider="inert", synthetic_buffers=True,
               scope="Private static links of retained longjmp.c objects with the original GNU __longjmp.S. "
                     "Inert unwind and signal recorders, synthetic guest landing PCs, no matching setjmp.",
               provider_closure=False, signal_operations=False, machine_body_admitted=False, provider_qualified=False,
               native_execution_qualified=False, runtime_qualified=False, isa_equivalence_qualified=False, failures=[])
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
