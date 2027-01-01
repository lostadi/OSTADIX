#!/usr/bin/env python3
"""Observe the unchanged GNU RV64 __longjmp under QEMU user for a Rust replay.

Requires a trusted, complete, in-place glibc jump-assembly capture and its
original packages and tools. Links new static guests with the held cross SDK,
GNU ld and LLD. Runs only these guests under the matching QEMU. The synthetic
buffers contain static guest addresses. No setjmp, signals or O-core execution.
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


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py").resolve())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


asm = sibling("probe_glibc_jump_asm")
trace = sibling("check_glibc_jumps")
require, checked, pin = asm.require, asm.checked, asm.pin
FIXTURE = Path(__file__).with_name("rv64_longjmp_observer.S")
CASES = trace.VALUES
MASK = (1 << 64) - 1
TEXT = "c8d30bdf018fbb052e4a4db75cfe5b1e2043fc20feac197530ebf0fbbecca446"
SOURCE = "a079ee12e4c4039bf0d2cb78efe387477b4a8fdd1604f490daaef2f52292b542"
REGISTERS = (0, 1 << 63, 1, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000001234,
             0x7ff0000000000001)


def vector(i, labels=None):
    # Twelve independent GPRs and twelve raw FPRs including NaN payloads.
    words = struct.unpack("<24Q", hashlib.shake_256(f"rv64/{i}".encode()).digest(192))
    pc = "landed" if labels is None else labels["landed"]
    sp = f"restore_top-{16*i}" if labels is None else labels["restore_top"] - 16*i
    return (pc, *words[:12], sp, *words[12:23], REGISTERS[i], CASES[i] & MASK)


def linked(image, table, original):
    raw, segments = trace.static_segments(image, False)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", raw, 18)[0] == 243
            and struct.unpack_from("<I", raw, 48)[0] == 5
            and not any(s[0] == 7 for s in segments)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6], "wrong RV64GC image")
    loads = [s for s in segments if s[0] == 1]
    end = 0
    for _, flags, offset, base, _, size, memory, align in loads:
        require(flags in (4, 5, 6) and 0 < size <= memory and offset + size <= len(raw)
                and align >= 4096 and not align & (align-1) and not (offset-base) % align
                and end <= base and base + memory < 1 << 64, "invalid guest mapping")
        end = (base + memory + 4095) & ~4095

    def mapped(addr, count, perms):
        start, = [s[2] + addr - s[3] for s in loads
                  if s[1] in perms and s[3] <= addr and addr + count <= s[3] + s[5]]
        return raw[start:start+count]

    rows = [r for r in map(str.split, table.decode().splitlines()) if len(r) == 8]
    labels = {}
    for name in ("__longjmp", "_start", "fell_through", "landed", "vectors", "vectors_end",
                 "record", "cursor", "restore_top", "entry_top"):
        row, = [r for r in rows if r[-1] == name]
        require(int(row[6]) > 0, "undefined symbol " + name)
        labels[name] = address = int(row[1], 16)
        if name in ("__longjmp", "_start"):
            require(row[3:6] == ["FUNC", "GLOBAL", "DEFAULT"], "wrong entry")
            code = mapped(address, int(row[2]), (5,))
            if name == "__longjmp":
                require(code == original, "original GNU body changed at link")
            else:
                require(address == struct.unpack_from("<Q", raw, 24)[0], "wrong guest entry")
                end_pc = address + len(code)
    def pair(at, upper, lower):
        # Decode the no-relax AUIPC + ADDI/JALR in the actual linked recorder.
        hi, lo = struct.unpack("<ii", mapped(at, 8, (5,)))
        require(hi & 0xfff == upper and lo & 0xfffff == lower, "changed entry sequence")
        return at + (hi & ~0xfff) + (lo >> 20)

    pc = labels["_start"]
    require(pair(pc, 0x117, 0x10113) == labels["entry_top"]
            and pair(pc+8, 0x297, 0x28293) == labels["cursor"]
            and mapped(pc+16, 6, (5,)) == bytes.fromhex("03b502006c69")  # ld a0,0(t0) and c.ld a1,208(a0)
            and pair(pc+22, 0x097, 0x080e7) == labels["__longjmp"]
            and mapped(labels["cursor"], 8, (6,)) == struct.pack("<Q", labels["vectors"])
            and pc+30 == labels["fell_through"] < labels["landed"] < end_pc
            and labels["record"] + 256 + 4096 == labels["restore_top"]
            and not labels["landed"] % 2 and not labels["restore_top"] % 16
            and labels["entry_top"] == labels["restore_top"] + 4096
            and any(s[1] == 6 and s[3]+s[5] <= labels["record"]
                    and labels["entry_top"] <= s[3]+s[6] for s in loads), "wrong fixture stack or control")
    data = b"".join(struct.pack("<27Q", *vector(i, labels)) for i in range(len(CASES)))
    require(labels["vectors"] + len(data) == labels["vectors_end"]
            and mapped(labels["vectors"], len(data), (4, 5)) == data, "changed static input")
    return labels, data


def identity(path):
    data = path.read_bytes()
    return dict(bytes=len(data), sha256=asm.sha(data))


def observe(out, source, directory):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(r.split(":", 1)[1].strip() for r in Path("/proc/cpuinfo").read_text().splitlines()
                                if r.startswith("model name")), python=platform.python_version())
    held = asm.recheck(source)
    lane = held["lanes"]["riscv64-lp64d"]
    action = lane["units"]["__longjmp"]
    config = asm.read(held["toolchain"])
    asm.expect(action, source="sysdeps/riscv/__longjmp.S")
    asm.expect(action["original_source"], sha256=SOURCE)
    asm.expect(action["elf"], text_sha256=TEXT, undefined=[],
               definitions={"__longjmp": dict(binding="GLOBAL", offset=2, bytes=104)})
    compiler = checked(lane["gcc_tools"]["assembler"])
    sdk = compiler.parent.parent / "lib/x86_64-linux-gnu"
    require(compiler.name == "riscv64-linux-gnu-as" and sdk.is_dir(), "wrong GNU cross SDK")
    tools = {"as": compiler, "bfd": compiler.with_name("riscv64-linux-gnu-ld.bfd"),
             "lld": checked(config["tools"]["lld"]), "qemu": checked(config["tools"]["qemu_riscv64"]),
             "readelf": Path(asm.p.READELF)}
    out.update(capture=identity(source), script=identity(Path(__file__)), helper=identity(Path(asm.__file__)),
               segments=identity(Path(trace.__file__)), tools={k: pin(v) for k, v in tools.items()})
    files = out["files"]
    for name, field in (("source.s", "preprocessed"), ("original.S", "original_source"), ("original.o", "object"),
                        ("macros.txt", "macros"), ("driver.txt", "driver")):
        (directory / name).write_bytes(checked(action[field]).read_bytes())
        files[name] = identity(directory / name)
        asm.expect(action[field], **files[name])
    elf = asm.jump.cross_elf()((directory / "original.o").read_bytes(), 243, 1)
    text = elf.data(elf.index[".text"], 1)
    require(asm.sha(text) == TEXT and len(text) == 108, "wrong original text")
    (directory / "observer.s").write_bytes(FIXTURE.read_bytes())
    lines = [".quad " + ",".join(map(str, vector(i))) for i in range(len(CASES))]
    (directory / "vectors.inc").write_text("\n".join(lines) + "\n")
    for name in ("observer.s", "vectors.inc"):
        files[name] = identity(directory / name)

    def step(tool, name, argv, product=None):
        env = {"LC_ALL": "C"}
        if tool in ("as", "bfd"):
            env["LD_LIBRARY_PATH"] = str(sdk)
        if tool == "lld":
            env["LD_LIBRARY_PATH"] = config["environment"]["LD_LIBRARY_PATH"]
            argv = ["-flavor", "gnu", *argv]
        proc = subprocess.run([checked(out["tools"][tool]), *argv], cwd=directory, env=env, timeout=30,
                              stdin=subprocess.DEVNULL, capture_output=True)
        for ext, data in ((".stdout", proc.stdout), (".stderr", proc.stderr)):
            (directory / (name + ext)).write_bytes(data)
            files[name + ext] = identity(directory / (name + ext))
        out["commands"].append(dict(tool=tool, name=name, argv=argv, status=proc.returncode))
        require(proc.returncode == 0 and not proc.stderr, "failed " + name)
        if product:
            files[product] = identity(directory / product)
        return proc.stdout

    prefixes = dict(zip(tools, (b"GNU assembler ", b"GNU ld ", b"LLD ", b"qemu-riscv64 version ", b"GNU readelf ")))
    for tool, prefix in prefixes.items():
        require(step(tool, tool, ["--version"]).startswith(prefix), "wrong version for " + tool)
    step("as", "assemble", ["-march=rv64gc", "-mabi=lp64d", "--noexecstack", "-o", "observer.o", "observer.s"],
         "observer.o")
    for linker in ("bfd", "lld"):
        exe = linker + ".elf"
        step(linker, linker + "-link", ["-m", "elf64lriscv", "-static", "--no-relax", "--build-id=none", "-z",
                                       "noexecstack", "-e", "_start", "-o", exe, "observer.o", "original.o"], exe)
        table = step("readelf", linker + "-symbols", ["-Ws", exe])
        labels, data = linked(directory / exe, table, text[2:106])
        out["labels"][linker] = labels
        (directory / (linker + ".in")).write_bytes(data)
        files[linker + ".in"] = identity(directory / (linker + ".in"))
        for name in ("original.o", "observer.o", exe):
            require(identity(directory / name) == files[name], "changed link input or image")
        raw = step("qemu", linker + "-run", ["-cpu", "rv64", exe])
        expected = bytearray()
        for i in range(len(CASES)):
            *saved, n = vector(i, labels)
            expected.extend(struct.pack("<30Q", *saved, n or 1, n, labels["landed"], labels["vectors"] + 216*i))
        require(raw == expected, "unexpected register trace for " + linker)
    for name, digest in files.items():
        require(identity(directory / name) == digest, "changed file " + name)
    for item in out["tools"].values():
        checked(item)
    require(out["script"] == identity(Path(__file__)) and out["helper"] == identity(Path(asm.__file__))
            and out["segments"] == identity(Path(trace.__file__)) and files["observer.s"] == identity(FIXTURE),
            "helper changed")
    require(asm.recheck(source) == held and identity(source) == out["capture"], "capture changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--jump-asm", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = dict(schema="ostadix.rv64-longjmp-reference/v1", status="FAILED", execution="qemu-user", cpu="rv64",
               target="riscv64-lp64d", host={},
               cases=len(CASES), machine_body_admitted=False, native_execution_qualified=False,
               runtime_qualified=False, failures=[], files={}, commands=[], labels={})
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
