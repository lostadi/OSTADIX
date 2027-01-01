#!/usr/bin/env python3
"""Observe the final value selection of the configured AArch64 glibc __longjmp.

Requires a trusted, complete probe_glibc_jump_asm.py capture on x86-64 Linux,
its original prerequisites, AArch64 GNU ld.bfd beside the captured as and the
matching qemu-aarch64 with cortex-a53 support. No jump or stack restoration.
Keep the private output and all inputs. For a successful observation run

  export OCORE_AARCH64_CSEL_REPORT=/absolute/path/to/report.json
  export OCORE_AARCH64_CSEL_REPORT_SHA256=<printed digest>
  cargo test --locked -p ostadix-api --lib replay_pinned_aarch64_csel_observations -- --ignored

The Rust test consumes the retained bytes and never dispatches a saved command.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import platform
import struct
import sys

spec = importlib.util.spec_from_file_location(
    "probe", Path(__file__).with_name("probe_glibc_jump_asm.py").resolve(strict=True))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
pin, checked, require = probe.pin, probe.checked, probe.require

TRIPLET = " cmp x1, #0\n mov x0, #1\n csel x0, x1, x0, ne\n"
ENCODING = bytes.fromhex("3f0000f1200080d22010809a")
CONDITIONS = "eq ne cs cc mi pl vs vc hi ls ge lt gt le hs lo".split()
PAIRS = [
    (0, 0), (1, 1), (5, 0), (0, 1), (1, 2), (2, 1), (1 << 32, 1 << 32),
    (0x01ff_0033_aabb_1400, 0x7fff_ffff), (0x8000_0001, 0x8000_0000),
    (0x8000_0000_ffff_ffff, 0xffff_ffff), (0x1234, 0xffff_ffff_8000_0000),
    (0xaabb, 2**63 - 1), (2**64 - 1, 2**63), (0x1234, 2**64 - 1),
    (0xfedc_ba98_7654_3210, 0x0123_4567_89ab_cdef), (0xabcdef, 0x1234_5678_0000_0000),
]
VECTORS = [(x, y, flags) for x, y in PAIRS for flags in range(16)]
ROW, TEXT, DATA = 1600, 0x400000, 0x500000
STRIDE = ROW * len(VECTORS)


def cases():
    yield TRIPLET
    for changed in ("x0, x1, x0, eq", "x0, x0, x1, ne", "w0, w1, w0, ne"):
        yield TRIPLET.replace("x0, x1, x0, ne", changed)
    yield TRIPLET.replace("csel", "csinc")
    for reg in ("x", "w"):
        for cond in CONDITIONS:
            yield f" csel {reg}0, {reg}1, {reg}0, {cond}\n"
        for d, a, b in (("0", "zr", "1"), ("1", "1", "zr"), ("zr", "0", "1"), ("2", "1", "0")):
            yield f" csel {reg}{d}, {reg}{a}, {reg}{b}, ne\n"


def inputs():
    # 31 GPRs, NZCV, FPCR and FPSR. The second half is reserved for
    # observations. A fixed sentinel follows SP and precedes the vector bank.
    rows = []
    for i, (x, y, flags) in enumerate(VECTORS):
        raw = bytearray([0xa5] * ROW)
        seed = [0xc0de_1234_5678_0000 | (i << 8) | j for j in range(2, 31)]
        struct.pack_into("<34Q", raw, 0, x, y, *seed, flags << 28, (i % 4) << 22, i % 32)
        raw[576:1088] = bytes((i + j + j // 256) % 256 for j in range(512))
        rows.append(raw)
    return b"".join(rows)


def program(forms):
    # SP points at a fresh aligned fixture row. No live process stack is used.
    code = [".arch armv8-a", ".text", ".global _start", "_start:", "adrp x29,rows",
            "add x29,x29,:lo12:rows", "mov sp,x29"]
    for i, form in enumerate(forms):
        code.append(f"loop_{i}:")
        for k, name in enumerate(("nzcv", "fpcr", "fpsr")):
            code.extend((f"ldr x30,[sp,#{248+8*k}]", f"msr {name},x30"))
        code.extend(f"ldr q{j},[sp,#{576+j*16}]" for j in range(32))
        code.extend(f"ldp x{j},x{j+1},[sp,#{8*j}]" for j in range(0, 30, 2))
        code.extend(("ldr x30,[sp,#240]", f"subject_{i}:", form.rstrip("\n")))
        code.extend(f"stp x{j},x{j+1},[sp,#{272+8*j}]" for j in range(0, 30, 2))
        code.append("str x30,[sp,#512]")
        for k, name in enumerate(("nzcv", "fpcr", "fpsr")):
            code.extend((f"mrs x30,{name}", f"str x30,[sp,#{520+8*k}]"))
        code.extend(("mov x30,sp", "str x30,[sp,#544]"))
        code.extend(f"str q{j},[sp,#{1088+j*16}]" for j in range(32))
        code.extend((f"add x29,sp,#{ROW}", "mov sp,x29", f"adrp x30,rows+{(i+1)*STRIDE}",
                     f"add x30,x30,:lo12:rows+{(i+1)*STRIDE}", "cmp x29,x30", f"b.ne loop_{i}"))
    code.extend(("mov x0,#1", "adrp x1,rows", "add x1,x1,:lo12:rows", "sub x2,x29,x1",
                 "mov x8,#64", "svc #0", "cmp x0,x2", "cset x0,ne", "mov x8,#93", "svc #0",
                 ".data", ".balign 16", "rows:", '.incbin "inputs.bin"', ""))
    return "\n".join(code)


def predicted(form, regs, flags):
    # Derive outcomes from the actual condition spelling. CMP subtracts zero.
    if form.startswith(" cmp"):
        regs[0] = 1
        flags = 2 | ((regs[1] == 0) << 2) | ((regs[1] >> 63) << 3)
    n, z, c, v = [bool(flags & bit) for bit in (8, 4, 2, 1)]
    select = (z, not z, c, not c, n, not n, v, not v, c and not z, not c or z,
              n == v, n != v, not z and n == v, z or n != v, c, not c)
    op, dest, yes, no, cond = form.splitlines()[-1].replace(",", "").split()
    first = select[CONDITIONS.index(cond)]
    src = yes if first else no
    value = 0 if src.endswith("zr") else regs[int(src[1:])]
    value += op == "csinc" and not first
    if not dest.endswith("zr"):
        regs[int(dest[1:])] = value % (1 << (32 if dest.startswith("w") else 64))
    return flags


def compare(forms, vectors, raw):
    require(len(raw) == STRIDE * len(forms), "incomplete observation stream")
    changes = []
    for k, form in enumerate(forms):
        changed = 0
        for j, (_, _, flags) in enumerate(VECTORS):
            pos = k * STRIDE + j * ROW
            row = bytearray(vectors[j*ROW:(j+1)*ROW])
            regs = list(struct.unpack_from("<31Q", row))
            after = predicted(form, regs, flags)
            row[272:544] = row[:272]
            struct.pack_into("<32Q", row, 272, *regs, after << 28)
            struct.pack_into("<Q", row, 544, DATA + pos)
            row[1088:] = row[576:1088]
            require(raw[pos:pos+ROW] == row, f"guest state differs at form {k}, vector {j}")
            if 1 <= k <= 4:
                baseline = j * ROW + 272
                changed += raw[baseline:baseline+8] != row[272:280]
        if 1 <= k <= 4:
            require(changed, "undetected changed selection")
            changes.append(changed)
    return changes


def reference(unit):
    source = checked(unit["preprocessed"]).read_bytes()
    require(source.count(TRIPLET.encode()) == 1 and unit["source"] == "sysdeps/aarch64/__longjmp.S",
            "changed original selection")
    elf = probe.jump.cross_elf()(checked(unit["object"]).read_bytes(), 183, 1)
    code = elf.data(elf.index[".text"], 1)
    offset = len(code) - 16
    require(offset == 100 and probe.sha(code) == "2639a59b7eb1a56fa9cf7d07c6638c665fab989c2936556374c670cd58410627"
            and code[offset:] == ENCODING + bytes.fromhex("c0031fd6")
            and all(off + 8 <= offset for off, _, _ in elf.relocations(".rela.text")),
            "expected the original relocation-free final selection before br x30")
    return dict(offset=offset, encoding=ENCODING.hex(), source=unit["preprocessed"], object=unit["object"])


def encoding(form):
    op, dest, yes, no, cond = form.splitlines()[-1].replace(",", "").split()

    def reg(name):
        return 31 if name.endswith("zr") else int(name[1:])

    condition = {"hs": 2, "lo": 3}.get(cond, CONDITIONS.index(cond))
    word = (0x1a800000 | (dest.startswith("x") << 31) | reg(no) << 16 | condition << 12
            | (op == "csinc") << 10 | reg(yes) << 5 | reg(dest))
    return (ENCODING[:8] if form.startswith(" cmp") else b"") + struct.pack("<I", word)


def linked(obj, image, payload, forms):
    elf = probe.jump.cross_elf()(obj.read_bytes(), 183, 1)
    text = elf.index[".text"]
    offsets = []
    for i in range(len(forms)):
        _, info, vis, section, offset, size = elf.symbol(f"subject_{i}")
        require((info, vis, section, size) == (0, 0, text, 0), "wrong observation label")
        offsets.append(offset)
    raw = image.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HHIQ", raw, 16) == (2, 183, 1, TEXT),
            "expected static AArch64 ELF")
    start, = struct.unpack_from("<Q", raw, 32)
    width, count = struct.unpack_from("<HH", raw, 54)
    segments = [struct.unpack_from("<II6Q", raw, start + i*width) for i in range(count)]
    require(width == 56 and [s[1] for s in segments if s[0] == 0x6474e551] == [6]
            and not any(s[0] in (2, 3, 7) for s in segments), "wrong guest image profile")
    end, mapped = 0, {}
    for kind, flags, off, base, _, n, memory, align in segments:
        if kind != 1:
            continue
        require(flags in (4, 5, 6) and end <= base and 0 < n == memory and off + n <= len(raw)
                and align >= 4096 and not align & (align-1) and not (off-base) % align,
                "invalid guest mapping")
        end = (base + n + 4095) & ~4095
        for access, addr, length in ((5, TEXT, elf.sections[text][5]), (6, DATA, len(payload))):
            if access == flags and base <= addr and addr+length <= base+n:
                at = off + addr - base
                mapped[addr] = raw[at:at+length]
    require(mapped[DATA] == payload and offsets == sorted(set(offsets)), "wrong linked input")
    code, before = mapped[TEXT], elf.data(text, 1)
    for i, offset in enumerate(offsets):
        length = forms[i].count("\n") * 4
        inst = code[offset:offset+length]
        require(len(inst) == length and inst == encoding(forms[i]) == before[offset:offset+length]
                and (i or inst == ENCODING), "wrong linked subject")
    return offsets


def observe(out, capture, root):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                                if s.startswith("model name")), python=platform.python_version())
    out["capture"] = pin(capture)
    original = probe.recheck(capture)
    lane = original["lanes"]["aarch64-aapcs64"]
    out["reference"] = reference(lane["units"]["__longjmp"])
    assembler = checked(lane["gcc_tools"]["assembler"])
    require(assembler.name == "aarch64-linux-gnu-as", "missing original AArch64 GNU as")
    sdk = assembler.parent.parent / "lib/x86_64-linux-gnu"
    tools = out["tools"] = dict(assembler=pin(assembler), linker=pin(assembler.with_name("aarch64-linux-gnu-ld.bfd")),
                                 qemu=probe.read(original["toolchain"])["tools"]["qemu_aarch64"])
    out["helpers"] = [pin(__file__), *original["helpers"]]

    def run(tool, label, args):
        env = dict(LC_ALL="C", TZ="UTC")
        if tool != "qemu":
            env.update(LD_LIBRARY_PATH=str(sdk))
        item = probe.execute(out, root, label, [checked(tools[tool]), *args], env)
        require(item["stderr"]["bytes"] == 0, "unexpected diagnostics for " + label)
        return checked(item["stdout"])

    out["versions"] = {}
    for tool, prefix in (("assembler", "GNU assembler "), ("linker", "GNU ld "), ("qemu", "qemu-aarch64 ")):
        v = run(tool, tool, ["--version"]).read_text().splitlines()[0]
        require(v.startswith(prefix), "unexpected tool version")
        out["versions"][tool] = v
    forms = list(cases())
    vectors = inputs()
    payload = vectors * len(forms)
    out.update(forms=forms, vectors=len(VECTORS), row_bytes=ROW)
    (root / "inputs.bin").write_bytes(payload)
    (root / "observe.s").write_bytes(program(forms).encode())
    out["inputs"] = pin(root / "inputs.bin")
    out["source"] = pin(root / "observe.s")
    run("assembler", "assemble", ["-EL", "-mabi=lp64", "--noexecstack", "observe.s", "-o", "observe.o"])
    out["object"] = pin(root / "observe.o")
    run("linker", "link", ["-static", "--no-undefined", "--build-id=none", "-z", "noexecstack",
                            "-e", "_start", f"-Ttext={TEXT:#x}", f"-Tdata={DATA:#x}", "observe.o", "-o", "guest"])
    out["image"] = pin(root / "guest")
    out["offsets"] = linked(checked(out["object"]), checked(out["image"]), payload, forms)
    raw = run("qemu", "guest", ["-cpu", "cortex-a53", "./guest"]).read_bytes()
    out["changed_x0"] = compare(forms, vectors, raw)
    for item in (*out["helpers"], *tools.values(), out["reference"]["source"], out["reference"]["object"],
                 original["toolchain"], out["source"], out["inputs"], out["object"], out["image"], out["capture"]):
        checked(item)
    probe.p.gcc.recheck_logs(out["commands"])
    out.update(status="OBSERVED", execution="qemu-user", cpu="cortex-a53",
               target="aarch64-linux-gnu", comparisons=len(forms) * len(VECTORS))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--jump-asm", required=True, type=Path, help="trusted retained jump-asm.json")
    parser.add_argument("--output", required=True, type=Path, help="new private output directory")
    args = parser.parse_args()
    try:
        args.output.mkdir(mode=0o700, parents=True)
        root = args.output.resolve(strict=True)
    except OSError as exc:
        parser.error(f"choose a new writable output directory ({exc})")
    report = dict(schema="aarch64-csel-probe/v1", status="FAILED", commands=[], failures=[],
                  native_execution_qualified=False, machine_body_admitted=False, runtime_accepted=False,
                  generated_code_tested=False, provider_qualified=False, all_isa_identity_qualified=False)
    try:
        observe(report, args.jump_asm.resolve(strict=True), root)
    except Exception as exc:
        report["failures"].append(f"{type(exc).__name__}: {exc}")
        print(report["failures"][0], file=sys.stderr)
    path = root / "report.json"
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(report["status"], path, pin(path)["sha256"])
    return 0 if report["status"] == "OBSERVED" else 1


if __name__ == "__main__":
    sys.exit(main())
