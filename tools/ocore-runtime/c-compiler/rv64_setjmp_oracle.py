#!/usr/bin/env python3
"""Record glibc's configured GNU RV64 setjmp entries under QEMU user.

Requires a trusted, complete, in-place glibc jump assembly capture and the
original SDK. Link the unchanged GNU object first. Separately link altered
controls. The inert __sigjmp_save observer records the incoming state and
does not implement the provider, return to the caller or touch a signal mask.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py").resolve())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


restore = sibling("rv64_longjmp_oracle")
asm, trace = restore.asm, restore.trace
require, checked, pin, identity = asm.require, asm.checked, asm.pin, restore.identity
SOURCE = "ac7109ff7bb2c30f096ca17b5f4d269b66d399e2b9a4a5514f69fe50e1bfe2a2"
TEXT = "8d1e9a0a8e757694f7b0ebb56ea85c8dededc601f0402649303eac664cbeabf2"
FIXTURE = Path(__file__).with_name("rv64_setjmp_observer.S")
ENTRIES = ("_setjmp", "setjmp", "__sigsetjmp", "__GI___sigsetjmp", "__GI__setjmp")
# Source substitutions keep all observed addresses fixed.
ALTERED = {
    "zero": ("li a1, 0", "li a1, 1"),
    "route": ("j __GI___sigsetjmp", "j setjmp"),
    "one": ("li a1, 1", "li a1, 0"),
    "ra": ("sd ra, 0*8(a0)", "sd sp, 0*8(a0)"),
    "fs": ("fsd fs6, 14*8 + 6*8(a0)", "fsd fs7, 14*8 + 6*8(a0)"),
    "tail": ("j __sigjmp_save", "j changed_target"),
}
COUNT = len(ENTRIES) * len(restore.CASES)
ROW = 640


def vector(n, labels=None):
    name, case = divmod(n, len(restore.CASES))
    entry = ENTRIES[name]
    # Match the raw integer and binary64 payloads of the restoration probe.
    v = restore.vector(case)
    target = entry if labels is None else labels[entry]
    top = "stack_top" if labels is None else labels["stack_top"]
    data = "buffers" if labels is None else labels["buffers"]
    sp = f"{top}-{16*n}" if labels is None else top-16*n
    env = f"{data}+{ROW*n+16}" if labels is None else data+ROW*n+16
    return (target, v[26], sp, 0x7700+n, 0x8800+n, ((case % 5) << 5) | n % 32,
            *v[1:13], *v[14:26], env)


def initial(n):
    return hashlib.shake_256(f"rv64-initial/{n}".encode()).digest(384) + bytes(ROW-384)


def include():
    lines = [".section .rodata", ".balign 8", "vectors:"]
    lines.extend(".quad " + ",".join(map(str, vector(n))) for n in range(COUNT))
    lines.extend(("vectors_end:", ".data", ".balign 16", "buffers:"))
    lines.extend(".quad " + ",".join(map(str, struct.unpack("<80Q", initial(n)))) for n in range(COUNT))
    return "\n".join([*lines, "buffers_end:", ""])


def expected(n, labels, control):
    _, mask, sp, gp, tp, fcsr, *rest = vector(n, labels)
    general, floating, env = rest[:12], rest[12:24], rest[24]
    entry = ENTRIES[n // len(restore.CASES)]
    if entry in ("_setjmp", "__GI__setjmp"):
        mask = int(control in ("zero", "route"))
    elif entry == "setjmp":
        mask = int(control != "one")
    ra = labels["unexpected_return"]
    save = [ra, *general, sp, *floating]
    if control == "ra":
        save[0] = sp
    if control == "fs":
        save[20] = floating[7]
    result = bytearray(initial(n))
    struct.pack_into("<26Q", result, 16, *save)
    pc = labels["changed_target" if control == "tail" else "__sigjmp_save"]
    struct.pack_into("<32Q", result, 384, pc, ra, sp, gp, tp, env, mask, fcsr, *general, *floating)
    return result


def compare(raw, labels, control):
    require(control in ("original", *ALTERED) and len(raw) == COUNT * ROW, "unexpected observation grid")
    changed = []
    for n in range(COUNT):
        row = raw[n*ROW:(n+1)*ROW]
        require(row == expected(n, labels, control), f"unexpected {control} observation {n}")
        if row != expected(n, labels, "original"):
            changed.append(n)
    require(bool(changed) == (control != "original"), "ineffective control")
    return changed


# Link both tools at the same explicit addresses.  Only the C.J and JAL
# relocations and two ALIGN removals distinguish the original linked body.
TEXT_BASE, VECTORS, BUFFERS, STACK = 0x20000, 0x30000, 0x40000, 0x50000
RECORDER = "569982b4158cdaa6a5fe1a7b4a46edd54b7cec78a8bc63f507c0cf1cc52d8402"
BODIES = {"_setjmp": (2, 4), "setjmp": (8, 2), "__sigsetjmp": (12, 100),
          "__GI___sigsetjmp": (12, 100), "__GI__setjmp": (2, 4)}


def check_object(elf, control):
    require(control in ("original", *ALTERED), "unknown setjmp control")
    target = "changed_target" if control == "tail" else "__sigjmp_save"
    branch = "setjmp" if control == "route" else "__GI___sigsetjmp"
    shapes = {name: dict(binding="WEAK" if name == "__GI__setjmp" else "GLOBAL", offset=offset, bytes=size)
              for name, (offset, size) in BODIES.items()}
    asm.expect(elf, definitions=shapes, undefined=[target], fde_ranges=[[2, 6], [8, 10], [12, 112]])
    if control == "original":
        asm.expect(elf, text_sha256=TEXT)
    rows = [(r["offset"], r["kind"], r["symbol"], r["addend"]) for r in elf["relocations"][".text"]]
    require(rows == [(0, 43, "", 2), (4, 45, branch, 0), (6, 43, "", 2),
                     (10, 43, "", 2), (108, 17, target, 0)], "changed GNU source transfer")


def check_code(body, original, control, labels):
    require(len(original) == 112 and asm.sha(original) == TEXT and control in ("original", *ALTERED),
            "unexpected reference text")
    expected = bytearray(original[2:6] + original[8:108])
    # C.J has displacement +6 normally, +2 for the changed route.
    struct.pack_into("<H", expected, 2, 0xa009 if control == "route" else 0xa019)
    if control == "zero":
        struct.pack_into("<H", expected, 0, 0x4585)
    elif control == "one":
        struct.pack_into("<H", expected, 4, 0x4581)
    elif control == "ra":
        struct.pack_into("<I", expected, 8, 0x00253023)
    elif control == "fs":
        struct.pack_into("<I", expected, 80, 0x0b753027)
    require(len(body) == 108 and body[:104] == expected, "changed save entries, C.J, fallthrough NOP or stores")
    # Decode the terminal JAL x0, preserving the incoming RA.
    word, = struct.unpack_from("<I", body, 104)
    displacement = ((word >> 31) * -(1 << 20) + (word & 0xff000)
                    + ((word >> 20) & 1) * 2048 + ((word >> 21) & 1023) * 2)
    target = labels["changed_target" if control == "tail" else "__sigjmp_save"]
    require(word & 4095 == 0x6f and labels["_setjmp"] + 104 + displacement == target,
            "wrong linked tail target or return register")


def linked(image, table, control, original):
    raw, segments = trace.static_segments(image, False)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", raw, 18)[0] == 243
            and struct.unpack_from("<I", raw, 48)[0] == 5
            and struct.unpack_from("<Q", raw, 24)[0] == TEXT_BASE
            and not any(s[0] == 7 for s in segments)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6], "wrong RV64GC image")
    loads = [s for s in segments if s[0] == 1]
    end = 0
    for _, flags, offset, base, _, size, memory, align in loads:
        require(flags in (4, 5, 6) and 0 <= size <= memory and memory and offset + size <= len(raw)
                and align >= 4096 and not align & (align-1) and not (offset-base) % align
                and end <= base and base + memory < 1 << 64, "invalid guest mapping")
        end = (base + memory + 4095) & ~4095
    require(any(s[1] == 6 and s[3] + s[5] <= STACK and STACK + 4096 <= s[3] + s[6] for s in loads),
            "missing isolated guest stack")

    def mapped(addr, count, flags):
        start, = [s[2] + addr - s[3] for s in loads
                  if s[1] == flags and s[3] <= addr and addr + count <= s[3] + s[5]]
        return raw[start:start+count]

    table = table.decode()
    rows = [r for r in map(str.split, table.splitlines()) if len(r) == 8]
    labels = {}
    functions = {"_start": (TEXT_BASE, 148), "changed_target": (TEXT_BASE+148, 8),
                 "__sigjmp_save": (TEXT_BASE+156, 196)}
    start = TEXT_BASE + 352
    for name, (off, size) in BODIES.items():
        functions[name] = (start + off - (2 if off == 2 else 4), size)
    local = dict(unexpected_return=TEXT_BASE+140, vectors=VECTORS, vectors_end=VECTORS+248*COUNT,
                 buffers=BUFFERS, buffers_end=BUFFERS+ROW*COUNT, stack_bottom=STACK, stack_top=STACK+4096)
    for name in (*functions, *local):
        row, = [r for r in rows if r[-1] == name]
        addr, size = int(row[1], 16), int(row[2])
        labels[name] = addr
        require(int(row[6]) > 0, "undefined symbol " + name)
        if name in functions:
            binding = "WEAK" if name == "__GI__setjmp" else "GLOBAL"
            require(row[3:6] == ["FUNC", binding, "DEFAULT"] and (addr, size) == functions[name],
                    "wrong linked function " + name)
        else:
            require(row[3:6] == ["NOTYPE", "LOCAL", "DEFAULT"] and size == 0 and addr == local[name],
                    "wrong fixture label " + name)
    frames = [(int(a, 16), int(b, 16)) for a, b in re.findall(r" FDE cie=0+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", table)]
    require(frames == [(start, start+4), (start+4, start+6), (start+8, start+108)], "changed linked FDE extents")
    require(asm.sha(mapped(TEXT_BASE, 352, 5)) == RECORDER, "changed guest recorder")
    check_code(mapped(start, 108, 5), original, control, labels)
    inputs = b"".join(struct.pack("<31Q", *vector(n, labels)) for n in range(COUNT))
    require(mapped(VECTORS, len(inputs), 4) == inputs
            and mapped(BUFFERS, ROW*COUNT, 6) == b"".join(map(initial, range(COUNT))), "wrong guest input")
    return labels


def observe(out, source, directory):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(r.split(":", 1)[1].strip() for r in Path("/proc/cpuinfo").read_text().splitlines()
                                if r.startswith("model name")), python=platform.python_version())
    helpers = list(map(Path, (__file__, restore.__file__, asm.__file__, trace.__file__, FIXTURE)))
    out.update(capture=identity(source), scripts={p.name: identity(p) for p in helpers})
    held = asm.recheck(source)
    lane = held["lanes"]["riscv64-lp64d"]
    action = lane["units"]["setjmp"]
    asm.expect(action, source="sysdeps/riscv/setjmp.S")
    asm.expect(action["original_source"], sha256=SOURCE)
    check_object(action["elf"], "original")
    config = asm.read(held["toolchain"])
    compiler = checked(lane["gcc_tools"]["assembler"])
    sdk = compiler.parent.parent / "lib/x86_64-linux-gnu"
    require(compiler.name == "riscv64-linux-gnu-as" and sdk.is_dir(), "wrong GNU cross SDK")
    tools = {"as": compiler, "bfd": compiler.with_name("riscv64-linux-gnu-ld.bfd"),
             "lld": checked(config["tools"]["lld"]), "qemu": checked(config["tools"]["qemu_riscv64"]),
             "readelf": Path(asm.p.READELF)}
    out["tools"] = {k: pin(v) for k, v in tools.items()}
    files = out["files"]

    def store(name, payload):
        (directory / name).write_bytes(payload)
        files[name] = identity(directory / name)

    for name, field in (("source.s", "preprocessed"), ("original.S", "original_source"), ("original.o", "object"),
                        ("macros.txt", "macros"), ("driver.txt", "driver")):
        store(name, checked(action[field]).read_bytes())
        asm.expect(action[field], **files[name])
    original = asm.jump.cross_elf()((directory / "original.o").read_bytes(), 243, 1)
    text = asm.jump.cross_text(original)[1]
    store("observer.s", FIXTURE.read_bytes())
    store("vectors.inc", include().encode())

    def step(tool, name, argv, product=None):
        env = {"LC_ALL": "C"}
        if tool in ("as", "bfd"):
            env["LD_LIBRARY_PATH"] = str(sdk)
        if tool == "lld":
            env["LD_LIBRARY_PATH"] = config["environment"]["LD_LIBRARY_PATH"]
            argv = ["-flavor", "gnu", *argv]
        proc = subprocess.run([checked(out["tools"][tool]), *argv], cwd=directory, env=env, timeout=30,
                              stdin=subprocess.DEVNULL, capture_output=True)
        store(name + ".stdout", proc.stdout)
        store(name + ".stderr", proc.stderr)
        out["commands"].append(dict(tool=tool, name=name, argv=argv, status=proc.returncode))
        require(proc.returncode == 0 and not proc.stderr, "failed " + name)
        if product:
            files[product] = identity(directory / product)
        return proc.stdout

    def assemble(name):
        step("as", name + "-assemble", ["-march=rv64gc", "-mabi=lp64d", "--noexecstack",
                                       "-o", name+".o", name+".s"], name+".o")

    versions = {"as": b"GNU assembler ", "bfd": b"GNU ld ", "lld": b"LLD ",
                "qemu": b"qemu-riscv64 version ", "readelf": b"GNU readelf "}
    for tool, prefix in versions.items():
        require(step(tool, tool, ["--version"]).startswith(prefix), "wrong version for " + tool)
    assemble("observer")
    configured = (directory / "source.s").read_bytes()
    for control in ("original", *ALTERED):
        if control != "original":
            before, after = (s.encode() for s in ALTERED[control])
            require(configured.count(before) == 1, "missing or ambiguous control " + control)
            store(control+".s", configured.replace(before, after))
            assemble(control)
        obj = control + ".o"
        table = step("readelf", control+"-object", ["-W", "-s", "-r", "--debug-dump=frames", obj])
        elf = asm.inspect_elf((directory / obj).read_bytes(), 243, table.decode())
        check_object(elf, control)
        if control == "original":
            require(elf == action["elf"], "original object metadata changed")
        result = out["observations"][control] = dict(object=elf, runs={})
        for linker in ("bfd", "lld"):
            stem = linker + "-" + control
            exe = stem + ".elf"
            step(linker, stem+"-link", ["-m", "elf64lriscv", "-static", "--no-relax", "--build-id=none",
                                        "-z", "noexecstack", "-Ttext=0x20000", "--section-start=.rodata=0x30000",
                                        "-Tdata=0x40000", "--section-start=.bss=0x50000",
                                        "-e", "_start", "-o", exe, "observer.o", obj], exe)
            table = step("readelf", stem+"-symbols", ["-Ws", "--debug-dump=frames", exe])
            labels = linked(directory / exe, table, control, text)
            for name in (exe, obj, "observer.o", "original.o"):
                require(identity(directory / name) == files[name], "changed link input or image")
            raw = step("qemu", stem+"-run", ["-cpu", "rv64", exe])
            changed = compare(raw, labels, control)
            result["runs"][linker] = dict(labels=labels, image=files[exe],
                                          output=files[stem+"-run.stdout"], changed_rows=changed)
        first, second = result["runs"].values()
        require(first["labels"] == second["labels"] and first["output"] == second["output"],
                "linkers differ on guest observation")
    for name, digest in files.items():
        require(identity(directory / name) == digest, "changed output file " + name)
    for item in out["tools"].values():
        checked(item)
    require({p.name: identity(p) for p in helpers} == out["scripts"] and
            files["observer.s"] == identity(FIXTURE), "changed helper")
    require(asm.recheck(source) == held and identity(source) == out["capture"], "capture changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--jump-asm", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = dict(schema="ostadix.rv64-setjmp-reference/v1", status="FAILED", execution="qemu-user", cpu="rv64",
               target="riscv64-lp64d", entries=ENTRIES, input_masks=restore.CASES, cases=COUNT, row_bytes=ROW,
               scope="GNU source reference only. Observe state at an inert tail target without executing glibc's "
                     "__sigjmp_save, changing a signal mask or returning to the caller.",
               unresolved_tail="__sigjmp_save", machine_body_admitted=False, native_execution_qualified=False,
               provider_qualified=False, runtime_qualified=False, isa_equivalence_qualified=False,
               failures=[], files={}, commands=[], observations={})
    try:
        args.output.mkdir(mode=0o700, parents=True)
    except OSError as exc:
        parser.error(f"choose a new writable output directory ({exc})")
    try:
        observe(out, args.jump_asm, args.output)
        out["status"] = "OBSERVED"
    except Exception as exc:
        out["failures"].append(str(exc))
    path = args.output / "reference.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(out["status"], path, identity(path)["sha256"])
    if out["failures"]:
        print(out["failures"][0], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
