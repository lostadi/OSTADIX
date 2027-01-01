#!/usr/bin/env python3
"""Compare the original glibc AArch64 setjmp.S and three sigjmp.c objects.

Use trusted reports from glibc-jump-asm and glibc-jumps --with-cross-unwind.
Keep the original captures, helper paths, GNU cross SDK and LLVM tools in
place. Requires an x86-64 Linux host and QEMU user mode. GNU ld and LLD link
private images with a synthetic pointer guard and inert __GI___sigprocmask.
No signal operation, context restoration, native execution or admission.
Keep report.json and the raw files including the expected link refusals.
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

SPEC = importlib.util.spec_from_file_location("sigjmp", Path(__file__).with_name("rv64_sigjmp_compare.py"))
shared = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shared)
asm, trace, jump = shared.asm, shared.trace, shared.jump
pin, checked, identity = shared.pin, shared.checked, shared.identity
require, expect = shared.require, shared.expect

LANE, NAME, DEST = "aarch64-aapcs64", shared.NAME, shared.DEST
GUARD = "__pointer_chk_guard"
FIXTURE = Path(__file__).with_name("aarch64_sigjmp_observer.S")
ENTRIES = ("setjmp", "_setjmp", "__sigsetjmp", "__GI___sigsetjmp", "__GI__setjmp")
EXTENTS = ((0, 12), (64, 12), (128, 88), (128, 88), (64, 12))
MASKS = trace.VALUES
COUNT = len(ENTRIES) * len(MASKS)
ROW, WIDTH = 640, 224
SOURCE = "77b6ece6e2fc26f5afd3474edeea9fbc8c82e92f678210ec2279acdbb0af3453"
TEXT = "1e473d0a3ba47b5cc9f5673641164162ea83729eb050e915f605d509188d7a6a"
# Original C .text digest, bytes, CALL26 place and the undefined callee's visibility.
SHAPES = {
    "gcc": ("71a0861440779596c9f844cbc4b028806728b0f719355e37a78a17d654b9f668", 84, 52, 0),
    "clang": ("bcb00b34265ba7a2f1c42405fdb43ca13ac64b29f392564f64bb6ce0f00bd8d3", 72, 32, 2),
    "owned": ("60ccabe77b4740d28b83e2766bf52c1ef00684ae156ae7ac85b0b45c2988e04d", 316, 184, 2),
}
ALTERED = {
    "zero": ("mov x1, #0", "mov x1, #1"),
    "one": ("mov x1, #1", "mov x1, #0"),
    "lr": ("eor x4, x30, x3", "eor x4, x29, x3"),
    "sp": ("eor x5, x4, x3", "eor x5, x4, xzr"),
    "fp": ("stp d8, d9,", "stp d9, d8,"),
    "tail": ("b __sigjmp_save", "b changed_target"),
}
FP = (0, 1 << 63, 1, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000001234, 0x7ff0000000000001)


def vector(n, labels=None):
    entry, case = divmod(n, len(MASKS))
    target = ENTRIES[entry] if labels is None else labels[ENTRIES[entry]]
    sp = f"stack_top-{16*n}" if labels is None else labels["stack_top"] - 16*n
    env = f"buffers+{ROW*n+16}" if labels is None else labels["buffers"] + ROW*n + 16
    # AArch64 int arguments use W1. A nonzero high half must not activate the zero case.
    mask = (0x94780000 + n) << 32 | (MASKS[case] & 0xffffffff)
    words = struct.unpack("<19Q", hashlib.shake_256(f"a64-sigjmp/{n}".encode()).digest(152))
    return (target, mask, sp, env, 0x8100+n, 0x8200+n, (n % 4) << 22, n % 32, *words, FP[case])


def initial(n):
    return hashlib.shake_256(f"a64-row/{n}".encode()).digest(384) + bytes(ROW-384)


def include():
    lines = [".section .rodata", ".balign 8", "vectors:"]
    lines.extend(".quad " + ",".join(map(str, vector(n))) for n in range(COUNT))
    lines.extend(("vectors_end:", ".data", ".balign 16", "buffers:"))
    lines.extend(".quad " + ",".join(map(str, struct.unpack("<80Q", initial(n)))) for n in range(COUNT))
    return "\n".join([*lines, "buffers_end:", ""])


def expected(n, labels, control, response):
    _, mask, sp, env, x18, tp, fpcr, fpsr, guard, *rest = vector(n, labels)
    regs, fp = rest[:11], rest[11:]
    entry = ENTRIES[n // len(MASKS)]
    mask &= 0xffffffff
    if entry == "setjmp":
        mask = int(control != "one")
    elif entry in ("_setjmp", "__GI__setjmp"):
        mask = int(control == "zero")
    lr = regs[-1] if control == "lr" else labels["returned"]
    saved = fp.copy()
    if control == "fp":
        saved[0], saved[1] = saved[1], saved[0]
    data = bytearray(initial(n))
    struct.pack_into("<12Q", data, 16, *regs, lr ^ guard)
    # The unused slot at +96, alignment padding and both outer guards stay untouched.
    struct.pack_into("<9Q", data, 16+104, sp if control == "sp" else sp ^ guard, *saved)
    redirect = control == "tail"
    called = int(bool(mask) and not redirect)
    if not redirect:
        struct.pack_into("<I", data, 16+176, int(called and response == 0))
    if called and response == 0:
        struct.pack_into("<16Q", data, 16+184, *range(16, 0, -1))
    struct.pack_into("<12Q", data, 384, 0xfffffffe if redirect else 0, sp, x18, tp, fpcr, fpsr,
                     guard, called, 0, 0, env+184 if called else 0, 0)
    struct.pack_into("<19Q", data, 480, *regs, *fp)
    return data


def compare(raw, labels, control, response):
    require(control in ("original", *ALTERED) and type(response) is int and response in (0, -1),
            "unsupported control or response")
    require(len(raw) == COUNT * ROW, "unexpected guest output size")
    changed = []
    for n in range(COUNT):
        row = raw[n*ROW:(n+1)*ROW]
        require(row == expected(n, labels, control, response), f"{control} row {n} differs")
        if row != expected(n, labels, "original", response):
            changed.append(n)
    require(len(changed) == dict(original=0, zero=14, one=7, lr=35, sp=35, fp=35, tail=35)[control],
            "ineffective assembly control")
    return changed


def tools_for(lane, config):
    assembler = checked(lane["gcc_tools"]["assembler"])
    require(assembler.name == "aarch64-linux-gnu-as", "wrong cross assembler")
    return {"as": pin(assembler), "bfd": pin(assembler.with_name("aarch64-linux-gnu-ld.bfd")),
            "lld": config["tools"]["lld"], "qemu": config["tools"]["qemu_aarch64"], "readelf": pin(asm.p.READELF)}


OPTS = ["-m", "aarch64linux", "-static", "--no-relax", "--build-id=none", "-z", "noexecstack",
        "-z", "max-page-size=4096", "-z", "norelro"]
LAYOUT = ["-Ttext=0x20000", "--section-start=.rodata=0x30000", "-Tdata=0x40000",
          "--section-start=.bss=0x50000", "--section-start=.got=0x60000", "-e", "_start"]

# These linked observer bytes end before alignment padding for setjmp.S.
RECORDERS = {
    0: "8a7b1290666977e94250d69729255017e1464787199d7af046e660c00d184331",
    -1: "2d5c04f1aac53158a5af1a087ec7af821645e37855fc7bca0bb7b28bce524fd0",
}
CHANGES = {"zero": (68, 0xd2800021), "one": (4, 0xd2800001), "lr": (164, 0xca0303a4),
           "sp": (204, 0xca1f0085), "fp": (172, 0x6d072009)}


def assembly_code(raw, table, control, original):
    """Bind the complete configured save object, or one deliberate source change."""
    require(asm.sha(original) == TEXT and control in ("original", *ALTERED), "wrong source or control")
    expected = bytearray(original)
    if control in CHANGES:
        offset, word = CHANGES[control]
        struct.pack_into("<I", expected, offset, word)
    target = "changed_target" if control == "tail" else NAME
    elf = jump.cross_elf()(raw, 183, 1)
    object_profile(raw, elf, 64)
    shared.text_relocations(elf, elf.index[".text"])
    info = asm.inspect_elf(raw, 183, table)
    definitions = {name: dict(binding="GLOBAL", offset=start, bytes=size)
                   for name, (start, size) in zip(ENTRIES, EXTENTS, strict=True)}
    expect(info, definitions=definitions, undefined=[GUARD, target], text_sha256=asm.sha(expected),
           fde_ranges=[[0, 12], [64, 76], [128, 216]])
    rels = [(row["offset"], row["kind"], row["symbol"], row["addend"]) for row in info["relocations"][".text"]]
    require(rels == [(152, 311, GUARD, 0), (156, 312, GUARD, 0), (192, 311, GUARD, 0),
                     (196, 312, GUARD, 0), (212, 282, target, 0)], "unexpected save relocations")
    return bytes(expected)


def object_profile(raw, elf, alignment):
    text = elf.index[".text"]
    require(raw[7] == 0 and struct.unpack_from("<I", raw, 48)[0] == 0
            and elf.sections[text][8] == alignment and elf.sections[elf.index[".note.GNU-stack"]][1:3] == (1, 0),
            "wrong AArch64 ELF profile")


def object_code(raw, origin):
    elf = jump.cross_elf()(raw, 183, 1)
    object_profile(raw, elf, 16 if origin == "gcc" else 4)
    text, code = jump.cross_text(elf)
    digest, size, offset, visibility = SHAPES[origin]
    require(len(code) == size and asm.sha(code) == digest, "changed C text")
    callee = shared.c_symbols(elf, origin, text, code)
    (at, info, addend), = elf.relocations(".rela.text")
    require((at, info & 0xffffffff, addend) == (offset, 283, 0)
            and elf.symbols[info >> 32] == callee and callee[2] == visibility, "wrong CALL26 or visibility")
    return code


def branch(opcode, place, target):
    delta = target - place
    require(delta % 4 == 0 and -(1 << 27) <= delta < 1 << 27, "unaligned or out-of-range transfer")
    return opcode | ((delta >> 2) & 0x3ffffff)


def compare_code(body, linked_c, save, code, origin, target, labels, got):
    """Reconstruct the two GOT loads, the tail B and the C call. No relaxation."""
    expected = bytearray(save)
    start = labels["setjmp"]
    for at in (152, 192):
        pages = (got >> 12) - ((start + at) >> 12)
        require(-(1 << 20) <= pages < 1 << 20 and got % 8 == 0, "unrepresentable GOT entry")
        adrp = 0x90000002 | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5)
        load = 0xf9400042 | ((got & 0xfff) << 7)
        struct.pack_into("<II", expected, at, adrp, load)
    struct.pack_into("<I", expected, 212, branch(0x14000000, start + 212, labels[target]))
    require(body == expected, "changed GNU save or guard load")
    call = SHAPES[origin][2]
    provider = bytearray(code)
    struct.pack_into("<I", provider, call, branch(0x94000000, labels[NAME] + call, labels[DEST]))
    require(linked_c == provider, "changed sigjmp.c body or call")


def declarations(table, linker, omitted=False):
    # BFD drops these unused names. LLD retains them, even in a static image.
    require(linker in ("bfd", "lld") and (not omitted or linker == "lld"), "wrong diagnostic link")
    names = []
    if linker == "lld":
        names = [("GLOBAL", "DEFAULT", n) for n in ("__GI_memmove", "__GI_memset", "__GI_memcpy")]
        if omitted:
            names.append(("LOCAL", "HIDDEN", "__stack_chk_fail_local"))
    expected = [["0000000000000000", "0", "NOTYPE", bind, vis, "UND", name] for bind, vis, name in names]
    rows = [r[1:] for r in map(str.split, table.splitlines()) if len(r) >= 8 and r[6] == "UND"]
    require(sorted(rows) == sorted(expected), "unexpected undefined symbols")
    return sorted(n for _, _, n in names)


def linked(path, table, linker, control, save, origin, code, response):
    raw, segments = trace.static_segments(path, False)
    require(raw[:8] == b"\x7fELF\x02\x01\x01\x00" and struct.unpack_from("<H", raw, 18)[0] == 183
            and struct.unpack_from("<I", raw, 48)[0] == 0 and struct.unpack_from("<Q", raw, 24)[0] == 0x20000
            and not any(s[0] == 7 for s in segments), "wrong AArch64 guest")
    shared.check_loads(segments, len(raw), 0x50000)

    def payload(at, size, flags):
        s, = [s for s in segments if s[:2] == (1, flags) and s[3] <= at and at + size <= s[3] + s[5]]
        off = s[2] + at - s[3]
        return raw[off:off+size]

    declarations(table, linker)
    symbols = [r for r in map(str.split, table.splitlines()) if len(r) == 8]
    labels = {}
    for name in (*ENTRIES, NAME, DEST, GUARD, "__stack_chk_fail_local", "changed_target", "_start", "returned",
                 "vectors", "vectors_end", "buffers", "buffers_end", "cursor", "stack_bottom", "stack_top"):
        row, = [s for s in symbols if s[7] == name]
        require(int(row[6]) > 0, "undefined linked symbol")
        if name in (*ENTRIES, NAME):
            size = len(code) if name == NAME else EXTENTS[ENTRIES.index(name)][1]
            require(row[3:6] == ["FUNC", "GLOBAL", "DEFAULT"] and int(row[2]) == size, "changed function")
        if name in (DEST, "__stack_chk_fail_local"):
            require(row[3:6] == ["FUNC", "GLOBAL" if linker == "bfd" else "LOCAL", "HIDDEN"]
                    and int(row[2]) == (84 if name == DEST else 8), "wrong recorder")
        if name == GUARD:
            require(row[2:6] == ["8", "OBJECT", "GLOBAL", "DEFAULT"], "wrong guard")
        labels[name] = int(row[1], 16)

    start = 0x20180
    expect(labels, _start=0x20000, returned=0x20064, changed_target=0x20104, __stack_chk_fail_local=0x20160,
           __GI___sigprocmask=0x2010c, __sigjmp_save=0x20260 if origin == "gcc" else 0x20258,
           __pointer_chk_guard=0x45788, cursor=0x45780, stack_bottom=0x50000, stack_top=0x51000,
           buffers=0x40000, buffers_end=0x40000+COUNT*ROW, vectors=0x30000, vectors_end=0x30000+COUNT*WIDTH)
    require([labels[e] - start for e in ENTRIES] == [off for off, _ in EXTENTS], "changed aliases")
    frames = [(int(a, 16), int(b, 16)) for a, b in re.findall(
        r" FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", table)]
    require([r for r in frames if start <= r[0] < start + 216] ==
            [(start+off, start+off+size) for off, size in EXTENTS[:3]], "changed frame extents")
    require(asm.sha(payload(0x20000, 0x168, 5)) == RECORDERS[response], "observer bytes differ")
    # BFD reserves the first word. LLD places the guard address directly at the GOT base.
    got = 0x60008 if linker == "bfd" else 0x60000
    require(payload(got, 8, 6) == struct.pack("<Q", labels[GUARD]), "wrong guard pointer")
    target = "changed_target" if control == "tail" else NAME
    compare_code(payload(start, 216, 5), payload(labels[NAME], len(code), 5), save, code, origin, target, labels, got)
    require(payload(0x30000, COUNT * WIDTH, 4) ==
            b"".join(struct.pack("<28Q", *vector(n, labels)) for n in range(COUNT))
            and payload(0x40000, COUNT * ROW + 16, 6) == b"".join(map(initial, range(COUNT))) + bytes(16),
            "wrong vectors, buffers or guard")
    return labels


def inputs(args):
    return {k: identity(getattr(args, k)) for k in ("jumps", "jump_asm")}


def helpers():
    return {**shared.helpers(FIXTURE), Path(__file__).name: identity(Path(__file__))}


def controls(step, codes, linker):
    # Explicit addresses isolate each missing definition. No image from
    # these attempts, including the LLD omission case, is executed.
    guard = "--defsym=__pointer_chk_guard=0x45788"
    for tag, define, missing in (("no-c", guard, NAME), ("no-guard", "--defsym=__sigjmp_save=0x20258", GUARD)):
        name = f"{linker}-unresolved-{tag}"
        step(linker, name, [*OPTS, "-e", "setjmp", "-o", name, "original.o", define], name, missing)
    for tag in codes:
        name = f"{linker}-unresolved-{tag}"
        step(linker, name, [*OPTS, "-e", "setjmp", "-o", name, "original.o", tag + ".o",
                            guard, "--defsym=__stack_chk_fail_local=0x20160"], name, DEST)
        name = f"{linker}-omit-hidden-{tag}"
        step(linker, name, [*OPTS, "-e", "_start", "-o", name, "omit.o", "original.o", tag + ".o"],
             name, "__stack_chk_fail_local" if linker == "bfd" else None)
        if linker == "lld":
            table = step("readelf", name + "-symbols", ["-Ws", name])
            declarations(table.decode(), linker, omitted=True)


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
    action = lane["units"]["setjmp"]
    objects, unit, compiler = shared.c_inputs(args.jumps, assembly, config, LANE)
    source = args.jumps.resolve().parent / LANE / "product/capture/source-origin/source/sysdeps/aarch64/setjmp.S"
    expect(action["original_source"], sha256=SOURCE)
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
    text = jump.cross_text(jump.cross_elf()(obj, 183, 1))[1]
    assemble = ["-EL", "-mabi=lp64", "--noexecstack"]
    saves = {}
    for name in ("original", *ALTERED):
        filename = name + ".o"
        if name != "original":
            before, after = ALTERED[name]
            require(source.count(before.encode()) == 1, "unexpected control source")
            put(name + ".s", source.replace(before.encode(), after.encode()))
            step("as", name, [*assemble, "-o", filename, name + ".s"], filename)
        table = step("readelf", name + "-object", ["-W", "-s", "-r", "--debug-dump=frames", filename])
        saves[name] = assembly_code((directory / filename).read_bytes(), table.decode(), name, text)
    codes = {}
    for origin, obj in objects.items():
        body = checked(obj).read_bytes()
        codes[origin] = object_code(body, origin)
        put(origin + ".o", body)
    replies = (("success", 0), ("failure", -1))
    for label, value in replies:
        obj = label + ".o"
        step("as", label, [*assemble, "--defsym", f"RESPONSE={value}", "-o", obj, "observer.s"], obj)
    step("as", "omit", [*assemble, "--defsym", "RESPONSE=0", "--defsym", "OMIT_HIDDEN=1", "-o", "omit.o",
                         "observer.s"], "omit.o")
    grid = {}
    for linker in ("bfd", "lld"):
        controls(step, codes, linker)
        base = ["--image-base=0x10000"] if linker == "lld" else []
        for origin, code in codes.items():
            for label, response in replies:
                for control, save in saves.items():
                    stem = f"{linker}-{origin}-{label}-{control}"
                    image = stem + ".elf"
                    linked_inputs = [label + ".o", control + ".o", origin + ".o"]
                    step(linker, stem + "-link", [*OPTS, *base, *LAYOUT, "-o", image, *linked_inputs], image)
                    table = step("readelf", stem + "-symbols", ["-Ws", "--debug-dump=frames", image])
                    labels = linked(directory / image, table.decode(), linker, control, save, origin, code, response)
                    for name in (*linked_inputs, image):
                        require(identity(directory / name) == files[name], "changed link input or image")
                    data = step("qemu", stem, ["-cpu", "max", image])
                    diffs = compare(data, labels, control, response)
                    require(grid.setdefault((response, control), data) == data, "linker/producer mismatch")
                    out["runs"][stem] = dict(labels=labels, matched=COUNT, changed=diffs)
    changed = [n for n in range(COUNT) if grid[0, "original"][n*ROW:(n+1)*ROW]
               != grid[-1, "original"][n*ROW:(n+1)*ROW]]
    require(len(changed) == 19, "missing mask response transitions")
    out["changed_on_failure"] = changed
    for name, digest in files.items():
        require(identity(directory / name) == digest, "changed " + name)
    for tool in out["tools"].values():
        checked(tool)
    require(asm.exact(shared.recheck_assembly(args.jump_asm, reference_required=False)) == asm.exact(assembly)
            and shared.c_inputs(args.jumps, assembly, config, LANE) == (objects, unit, compiler)
            and out["inputs"] == inputs(args) and out["helpers"] == helpers(), "changed reports or helpers")
    require(len(out["runs"]) == 84 and len(grid) == 14, "incomplete grid")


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
    out = dict(schema="ostadix.aarch64-sigjmp-comparison/v1", status="FAILED", commands=[], files={}, runs={},
               execution="qemu-user", cpu="max", target=LANE, entries=ENTRIES, input_masks=MASKS,
               row_bytes=ROW, cases=COUNT, signal_provider="inert", pointer_guard="synthetic",
               provider_closure=False, signal_operations=False, context_restored=False,
               scope="Controlled links of the original GNU assembly with retained C objects. Synthetic pointer "
                     "guard, inert signal recorder and failure sentinel. No signal changes or context restoration.",
               machine_body_admitted=False, provider_qualified=False, native_execution_qualified=False,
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
