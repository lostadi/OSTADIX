#!/usr/bin/env python3
"""Compare GNU AArch64 SME encodings and the original glibc ZA helper in QEMU user mode.

Requires an intact probe_glibc_jump_asm.py capture, all of its prerequisites,
x86-64 Linux, the captured GNU as, GNU ld.bfd beside it and the pinned QEMU
10.2.1 aarch64 user runner with -cpu max. Run with --jump-asm jump-asm.json
--output NEW_DIRECTORY. Keep the whole directory. Only the configured GNU
object and diagnostic GNU variants execute. No O-core emission or admission.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import platform
import re
import struct
import sys


spec = importlib.util.spec_from_file_location(
    "probe", Path(__file__).with_name("probe_glibc_jump_asm.py").resolve(strict=True))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
pin, checked, require = probe.pin, probe.checked, probe.require
GRID = "bb4de7683d948022366573205ba5526b39f6609bfc47f6b5523f37926509196d"
AS_FLAGS = ["-march=armv9-a+sme", "-EL", "-mabi=lp64", "--noexecstack"]
LD_FLAGS = ["-static", "--no-undefined", "-z", "noexecstack", "--build-id=none", "-e", "_start"]
BASE = "__arm_za_disable"
TARGET = "__libc_arm_za_disable"
SEED = bytes((i + 13 * (i >> 8) + 37) & 255 for i in range(65536))
TRACE_BYTES = 156608
FPSR_ON_SWITCH = 0x0800009f
CONTROL_CASES = [(64, 32, 1, 0, 32), (32, 64, 0, 0, 64), (64, 32, 1, 5, 32), (32, 64, 0, 4, 64)]


def sites():
    """Object-relative byte offsets and independently assembled named forms."""
    yield 20, "mrs x14, tpidr2_el0", "mrs x14, tpidr_el0"
    for i in range(16):
        def store(k):
            return f"str za[w15, {k}], [x16, #{k}, mul vl]"
        yield 60 + 4*i, store(i), store(i ^ 1)
    yield 128, "addsvl x16, x16, #16", "addsvl x16, x16, #15"
    yield 140, "msr tpidr2_el0, xzr", "nop"
    yield 144, "smstop za", "smstop sm"
    yield 160, "cntd x16", "cntw x16"
    yield 168, "smstop", "smstop za"


SITES = list(sites())
WORDS = [0xd53bd0ae, *range(0xe1206200, 0xe1206210), 0x04305a10, 0xd51bd0bf,
         0xd503447f, 0x04e0e3f0, 0xd503467f]
# ADDVL uses the current vector length. ADDSVL always uses the streaming length.
CONTROLS = [*SITES, (128, SITES[17][1], "addvl x16, x16, #16")]


def cases():
    """SVE bytes, SME bytes, SM, branch selector, full or partial ZA slice count."""
    for sve, svl in [(64, 32), (32, 64), (256, 16), (16, 128), (48, 256), (16, 16)]:
        for sm in (0, 1):
            for mode in range(7):
                yield sve, svl, sm, mode, svl
            if svl > 16:
                yield sve, svl, sm, 0, 16


def mnemonics():
    def reg(n, special):
        return f"x{n}" if n < 31 else special

    for i in range(32):
        yield f"mrs {reg(i, 'xzr')}, tpidr2_el0"
        yield f"msr tpidr2_el0, {reg(i, 'xzr')}"
    for w in range(12, 16):
        for i in range(32):
            for k in range(16):
                yield f"str za[w{w},{k}], [{reg(i, 'sp')}, #{k}, mul vl]"
    for d in range(32):
        for n in range(32):
            for k in range(-32, 32):
                yield f"addsvl {reg(d, 'sp')}, {reg(n, 'sp')}, #{k}"
    named = ["pow2", *(f"vl{x}" for x in (1, 2, 3, 4, 5, 6, 7, 8, 16, 32, 64, 128, 256)),
             "mul4", "mul3", "all"]
    for d in range(32):
        for pattern in named:
            for k in range(1, 17):
                yield f"cntd {reg(d, 'xzr')}, {pattern}, mul #{k}"
    yield from ("smstop sm", "smstop za", "smstop")


def elf(path):
    return probe.jump.cross_elf()(path.read_bytes(), 183, 1)


def section(obj, name):
    return obj.data(obj.index[name], 1)


def word(raw, off):
    return struct.unpack_from("<I", raw, off)[0]


def subject(source, original, control):
    captures = re.findall(r"(?m)^ \.inst (0x[0-9a-f]{8})$", source)
    require(len(captures) == len(SITES) == source.count(".inst") == len(set(captures)) == 22,
            "expected all 22 distinct encoded instructions")
    require(len(original) == 184 and [int(raw, 16) for raw in captures] == WORDS,
            "original .text length or instruction sequence changed")
    for raw, (offset, name, _) in zip(captures, SITES):
        require(word(original, offset) == int(raw, 16), "source word differs from captured object")
        if control is not None and CONTROLS[control][0] == offset:
            name = CONTROLS[control][2]
        source = source.replace(".inst " + raw, name)
    return source


def page_targets(body, start, message):
    """Decode the two linked A64 page pairs. Return the address of the GOT cell."""
    def page(off, reg):
        w = word(body, off)
        require(w & 0x9f00001f == 0x90000000 | reg, "expected ADRP")
        delta = ((w >> 29) & 3) | (((w >> 5) & 0x7ffff) << 2)
        if delta >= 1 << 20:
            delta -= 1 << 21
        return ((start+off) & ~4095) + (delta << 12)

    add = word(body, 176)
    require(add & 0xffc003ff == 0x91000000 and page(172, 0) + ((add >> 10) & 4095) == message,
            "wrong diagnostic address")
    load = word(body, 8)
    require(load & 0xffc003ff == 0xf94001ce, "expected X14 GOT load")
    return page(4, 14) + ((load >> 10) & 4095)*8


def image_data(image, labels, code):
    """Check static load mappings, linked instructions and resolved addresses."""
    raw = image.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HHI", raw, 16) == (2, 183, 1),
            "expected an AArch64 executable")
    entry, ph = struct.unpack_from("<QQ", raw, 24)
    width, count = struct.unpack_from("<HH", raw, 54)
    require(width == 56 and ph + width*count <= len(raw), "bad segment table")
    segments = [struct.unpack_from("<II6Q", raw, ph+i*width) for i in range(count)]
    require(not any(s[0] in (2, 3, 7) for s in segments)
            and [s[1] for s in segments if s[0] == 0x6474e551] == [6], "wrong guest profile")
    spans = [s for s in segments if s[0] == 1]
    require([s[1] for s in spans] == [5, 6], "expected separate RX and RW LOADs")
    end = 0
    for _, _, off, base, _, length, memory, alignment in spans:
        require(end <= base and 0 < length <= memory and off + length <= len(raw)
                and alignment >= 4096 and not alignment & (alignment-1)
                and not (base - off) % alignment, "bad guest mapping")
        end = (base + memory + 4095) & ~4095

    def rx(address, n):
        _, _, offset, base, _, length, _, _ = spans[0]
        require(base <= address and address+n <= base+length, "address outside RX")
        begin = offset + address - base
        return raw[begin:begin+n]

    names = ["_start", "packet", "trace", "trace_end", "fixture_stack_end", "save_area", "descriptor",
             "returned", TARGET, "seed", "za_observed", "__GI___libc_fatal", "_rtld_global_ro"]
    sym = {}
    for name in names:
        rows = [line.split() for line in labels.splitlines() if line.split()[-1:] == [name]]
        require(len(rows) == 1 and len(rows[0]) == 8 and rows[0][6].isdigit(), "missing or ambiguous " + name)
        sym[name] = int(rows[0][1], 16)
    msg = b"FATAL: __libc_arm_za_disable failed.\n\0"
    require(raw.count(msg) == 1, "expected one diagnostic message")
    sym["message"] = raw.index(msg) + spans[0][3] - spans[0][2]
    require(entry == sym["_start"] and rx(sym["seed"], len(SEED)) == SEED
            and rx(sym["message"], len(msg)) == msg, "guest entry, inputs or message changed")
    rw = spans[1]
    require(rw[3]+rw[5] <= sym["_rtld_global_ro"] and sym["_rtld_global_ro"]+560 == sym["packet"]
            and sym["packet"] + 40 <= sym["descriptor"]
            and sym["descriptor"]+16 <= sym["trace"] and sym["trace_end"] <= rw[3]+rw[6]
            and sym["trace_end"] == sym["fixture_stack_end"] == sym["trace"]+TRACE_BYTES
            and sym["trace"] % 16 == 0 and sym["save_area"] == sym["trace"]+25408
            and sym["za_observed"] == sym["trace"]+91008, "unexpected guest state layout")
    body = rx(sym[TARGET], len(code))
    require(all(word(body, i) == word(code, i) for i in range(0, len(code), 4)
                if i not in (4, 8, 172, 176, 180)), "unexpected linked instruction change")
    got = page_targets(body, sym[TARGET], sym["message"])
    require(got % 8 == 0 and rw[3] <= got and got+8 <= rw[3]+rw[5]
            and struct.unpack_from("<Q", raw, rw[2]+got-rw[3])[0] == sym["_rtld_global_ro"],
            "GOT cell does not select the captured fixture")
    for pc, to in [(sym["returned"]-4, sym[TARGET]), (sym[TARGET]+180, sym["__GI___libc_fatal"])]:
        require((to-pc) % 4 == 0 and -(1 << 27) <= to-pc < (1 << 27)
                and word(rx(pc, 4), 0) == 0x94000000 | (((to-pc)//4) & 0x03ffffff), "wrong BL destination")
    return sym, body


def expected(sym, case, control):
    """Build the full trace independently. Each operation runs in a fresh static QEMU guest."""
    sve, svl, sm, mode, n = case
    state = bytearray(TRACE_BYTES)
    # Both the set and get prctl results must equal the requested byte lengths.
    struct.pack_into("<4Q", state, 0, sve, svl, sve, svl)
    vl = svl if sm else sve
    desc, area = sym["descriptor"], sym["save_area"]
    # x0..30, sp, NZCV, TPIDR2, SVCR, FPCR, FPSR, descriptor and padding.
    g = [0x400+i for i in range(31)]
    g[20:27] = [desc, sym["packet"], *case]
    g[28] = sym["trace"]
    g += [sym["fixture_stack_end"], 0xb0000000, 0 if mode == 1 else desc, 2 | sm,
          0, 0, 0 if mode == 2 else area, 0 if mode == 3 else n, 0]
    if mode == 4:
        g[38] |= 0xb4 << 16
    if mode == 5:
        g[38] |= 0xb4 << 56
    struct.pack_into("<40Q", state, 32, *g)
    for k in range(32):
        state[768+k*vl:768+(k+1)*vl] = bytes([37+k])*vl
    state[8960:8960+2*vl] = b"\xff" * (2*vl)
    g[30] = sym["returned"]
    # TPIDR_EL0 is checked zero before and after, at offsets 672 and 680.
    # The diagnostic HWCAP2 flag is absent in case 6 only.
    g[14] = 0 if mode in (1, 6) or control == 0 else desc
    if g[14]:
        g[15] = 0
        g[16] = 0 if mode == 2 else area
        if mode in (4, 5):
            # The inert fatal sink observes the frame without returning.
            g[15] = 0xb4 if mode == 4 else 0xb4000000
            g[16] = vl // (4 if control == 20 else 8)
            struct.pack_into("<3Q", state, len(state)-32, g[29], g[30], g[16])
            g[31] -= 32
            g[29] = g[31]
            g[30] = sym[TARGET]+184
            g[0] = sym["message"]
            g[34] = sm if control == 21 else 0
        elif mode in (0, 3):
            g[17] = 0 if mode == 3 else n
            if mode == 0:
                require(n % 16 == 0 and 16 <= n <= svl <= 256, "invalid save count")
                g[15] = n
                g[32] = 0x60000000
                stride = 16*vl if control == 22 else (15 if control == 17 else 16)*svl
                for row in range(n):
                    if row % 16 + 1 == control:
                        continue  # adjacent slice duplicated instead of this row
                    start = 25408 + (row//16)*stride + (row % 16)*svl
                    require(start+svl <= 25408+65536, "save region overrun")
                    state[start:start+svl] = SEED[row*svl:(row+1)*svl]
                g[16] = area + stride * (n//16)
                if control != 18:
                    g[33] = 0
                g[34] = 2 if control == 19 else sm
    if g[34] & 2:
        state[91008:91008+svl*svl] = SEED[:svl*svl]
    if sm == (g[34] & 1):
        state[13056:25344] = state[768:13056]
    else:
        g[36] = FPSR_ON_SWITCH
    struct.pack_into("<40Q", state, 352, *g)
    return bytes(state)


def transitions():
    # Pinned qemu-aarch64 10.2.1 observation. A change of SM resets FPSR to
    # this observed bit pattern. No such rule is assumed for real hardware.
    f = FPSR_ON_SWITCH
    states = [(0, 0), (0, 2), (f, 3), (0, 3), (0, 1), (f, 0), (3, 0),
              (f, 1), (31, 1), (31, 3), (f, 0), (4, 0), (4, 2), (4, 0)]
    return b"".join(struct.pack("<2Q", value, svcr) for value, svcr in states)


def compare(path, predicted):
    actual = checked(path).read_bytes()
    require(len(actual) == len(predicted), "wrong observation length in " + path["path"])
    if actual != predicted:
        i = next(i for i, (x, y) in enumerate(zip(actual, predicted)) if x != y)
        raise ValueError(f"{path['path']} byte {i} expected {predicted[i]}, observed {actual[i]}")


def observe(out, capture, root):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                                if s.startswith("model name")), python=platform.python_version())
    out["capture"] = pin(capture)
    original = probe.recheck(capture)
    lane = original["lanes"]["aarch64-aapcs64"]
    unit = out["unit"] = {k: lane["units"][BASE][k] for k in ("object", "preprocessed", "pipeline_sha256")}
    source = checked(unit["preprocessed"]).read_bytes().decode()
    subject_path = checked(unit["object"])
    base = elf(subject_path)
    code = section(base, ".text")
    require([offset for offset, _, _ in base.relocations(".rela.text")] == [4, 8, 172, 176, 180],
            "unexpected relocation sites")
    assembler = checked(lane["gcc_tools"]["assembler"])
    require(assembler.name == "aarch64-linux-gnu-as", "missing original AArch64 GNU as")
    sdk = assembler.parent.parent / "lib/x86_64-linux-gnu"
    tools = out["tools"] = dict(assembler=pin(assembler), linker=pin(assembler.with_name("aarch64-linux-gnu-ld.bfd")),
                                 readelf=pin(probe.p.READELF),
                                 qemu=probe.read(original["toolchain"])["tools"]["qemu_aarch64"])
    files = out["files"] = {}
    out["helpers"] = [pin(__file__), *original["helpers"]]

    def run(tool, label, args, directory=root, payload=None):
        env = dict(LC_ALL="C", TZ="UTC")
        if tool in ("assembler", "linker"):
            env.update(LD_LIBRARY_PATH=str(sdk))
        row = probe.execute(out, directory, label, [checked(tools[tool]), *args], env, stdin=payload)
        require(row["stderr"]["bytes"] == 0, "unexpected diagnostics for " + label)
        return row["stdout"]

    def save(name, data):
        path = root / name
        with path.open("xb") as f:
            f.write(data)
        files[name] = pin(path)
        return files[name]

    out["versions"] = {}
    for tool, prefix in (("assembler", "GNU assembler "), ("linker", "GNU ld "), ("readelf", "GNU readelf "),
                         ("qemu", "qemu-aarch64 version 10.2.1 ")):
        version = checked(run(tool, tool, ["--version"])).read_text().splitlines()[0]
        require(version.startswith(prefix), "unexpected " + tool + " version")
        out["versions"][tool] = version

    # Bind all named fields to the independent grid in the Rust syntax test.
    save("grid.s", ("\n".join(mnemonics()) + "\n").encode())
    run("assembler", "grid", [*AS_FLAGS, "grid.s", "-o", "grid.o"])
    files["grid.o"] = pin(root / "grid.o")
    encoded = section(elf(checked(files["grid.o"])), ".text")
    save("grid.bin", encoded)
    require(len(encoded) == 76355*4 and probe.sha(encoded) == GRID, "GNU SME word grid differs")
    out["named_encodings"] = len(encoded)//4

    save("seed.bin", SEED)
    for name in ("transitions", "observer"):
        script = pin(Path(__file__).with_name(f"aarch64_sme_{name}.s"))
        out["helpers"].append(script)
        run("assembler", "assemble-" + name, [*AS_FLAGS, checked(script), "-o", name + ".o"])
        files[name + ".o"] = pin(root / (name + ".o"))
    run("linker", "link-transitions", [*LD_FLAGS, "transitions.o", "-o", "transitions"])
    files["transitions"] = pin(root / "transitions")
    for repeat in range(2):
        compare(run("qemu", f"switch-{repeat}", ["-cpu", "max", checked(files["transitions"])]), transitions())
    out["streaming_switch_fpsr"] = FPSR_ON_SWITCH

    baseline = {}
    out["cases"] = full = list(cases())
    out["control_cases"] = CONTROL_CASES
    require(len(set(full)) == len(full) == 92 and set(CONTROL_CASES) <= set(full), "case set differs")
    inputs = {case: save(f"packet-{i}.bin", struct.pack("<5Q", *case)) for i, case in enumerate(full)}
    targets = out["targets"] = {}
    for idx in range(-2, len(CONTROLS)):
        label = "original" if idx == -2 else "mnemonics" if idx == -1 else f"changed-{idx}"
        control = idx if idx >= 0 else None
        directory = root / label
        directory.mkdir()
        obs = targets[label] = dict(different=0, traces=[])
        path = subject_path
        if idx != -2:
            # The source is already preprocessed. Keep the exact original
            # logical DW_AT_comp_dir in a fresh directory without replaying argv.
            new = subject(source, code, control)
            src = save(label + "/subject.s", new.encode())
            path = directory / subject_path.name
            run("assembler", "assemble", [*AS_FLAGS, "--debug-prefix-map", f"{directory}=./misc",
                                           "--gdwarf-5", "-o", path], directory, src)
        obs["object"] = pin(path)
        obj = elf(checked(obs["object"]))
        current = section(obj, ".text")
        require(len(current) == len(code) and obj.relocations(".rela.text") == base.relocations(".rela.text")
                and section(obj, ".eh_frame") == section(base, ".eh_frame")
                and obj.relocations(".rela.eh_frame") == base.relocations(".rela.eh_frame"),
                "changed extents or frame")
        edits = [i for i in range(0, len(code), 4) if word(code, i) != word(current, i)]
        if control is None:
            require(not edits and obj.raw == base.raw, "mnemonics failed to reproduce the original object")
        else:
            offset, name, replacement = CONTROLS[control]
            require(edits == [offset], "control must change exactly one instruction")
            obs.update(offset=offset, mnemonic=name, replacement=replacement,
                       before=word(code, offset), after=word(current, offset))
        run("linker", "link", [*LD_FLAGS, checked(files["observer.o"]), path, "-o", "guest"], directory)
        obs["guest"] = pin(directory / "guest")
        guest = checked(obs["guest"])
        symbols = checked(run("readelf", "symbols", ["-Ws", guest], directory)).read_text()
        sym, body = image_data(guest, symbols, current)
        obs["body"] = body.hex()
        if idx == -2:
            out["labels"] = sym
        else:
            origin = targets["original"]
            first = bytes.fromhex(origin["body"])
            require(out["labels"] == sym and [i for i in range(0, len(body), 4)
                    if word(body, i) != word(first, i)] == edits, "changed guest labels or linkage")
            if idx == -1:
                require(obs["guest"]["sha256"] == origin["guest"]["sha256"], "guest image differs")
        for number, case in enumerate(full if control is None else CONTROL_CASES):
            trace = run("qemu", f"row-{number}", ["-cpu", "max", guest], directory, inputs[case])
            obs["traces"].append(trace)
            compare(trace, expected(sym, case, control))
            if idx == -2:
                baseline[case] = trace["sha256"]
            obs["different"] += int(baseline[case] != trace["sha256"])
        require(bool(obs["different"]) == (control is not None), "ineffective or unexpected change")
    for item in (*out["helpers"], *tools.values(), *files.values(), unit["object"], unit["preprocessed"],
                 original["toolchain"], out["capture"]):
        checked(item)
    for obs in targets.values():
        checked(obs["object"])
        checked(obs["guest"])
    probe.p.gcc.recheck_logs(out["commands"])
    out.update(status="OBSERVED", execution="qemu-user", cpu="max", target="aarch64-linux-gnu",
               comparisons=sum(len(o["traces"]) for o in targets.values()),
               differences=sum(o["different"] for o in targets.values()))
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
    report = dict(schema="aarch64-sme-probe/v1", status="FAILED", commands=[], failures=[],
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
