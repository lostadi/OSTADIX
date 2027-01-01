#!/usr/bin/env python3
"""Test-only RV64 QEMU user comparison of saved setjmp.S and sigjmp.c.

Provide trusted, complete, in-place reports from glibc-jump-asm, its
rv64_setjmp_oracle.py replay and glibc-jumps --with-cross-unwind.
Use the same glibc provider, archives, GNU SDK, Clang and LLVM inputs.
Requires x86-64 Linux. Links and executes RV64GC ELF files under QEMU user
with inert signal and failure fixtures. No signal changes, real nonlocal
transfer, target-native execution or provider admission. Keep report.json
and the raw files, including the expected link refusals.
"""
import argparse
import importlib.util
import json
import platform
import re
import shlex
import struct
import subprocess
import sys
from pathlib import Path

LANE = "riscv64-lp64d"
NAME, DEST = "__sigjmp_save", "__GI___sigprocmask"
FIXTURE = Path(__file__).with_name("rv64_sigjmp_observer.S")
# RV64 glibc 2.39. Each table entry pins the original text, one external
# CALL_PLT offset and local (place, relocation type, destination) tuples.
SHAPES = {
    "gcc": ("9d0b7d10db3e9232c5baf0f08056edff0ae01acad57ed7924cc886a16544e6f1", 38, [(12, 44, 30)]),
    "clang": ("d46ca433ab15e8da222c9aa1fd2a51f814a8882ee30ac2a393e044d26feca77a", 22, [(12, 44, 36), (34, 45, 38)]),
    "owned": ("641153ea46f0a55b25f15acffb61c422afffa8228e45a17526c4fab256d3532a", 194, []),
}

RECORDERS = {
    0: "a0f2a2bccfb4ae1cc0f13d20d5bd912cdbda236fa18b91e192bb4c1f4874769b",
    -1: "94363c6b65dde7314c16aec8fe2c380cf88a91493a16fad4c56ba5815aa8f8e2",
}
SPEC = importlib.util.spec_from_file_location("rv64_save", Path(__file__).with_name("rv64_setjmp_oracle.py"))
rv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rv)
asm, trace, jump = rv.asm, rv.trace, rv.asm.jump
cross = rv.sibling("check_cross_errno_inputs")
require, expect, pin, checked, identity = rv.require, asm.expect, rv.pin, rv.checked, rv.identity


def abi(module, arch="riscv64"):
    trace.check_abi(module, arch)
    jump.cross_profile(module, arch)
    for fn in module["functions"]:
        jump.cross_signal_cpu(fn, arch)
        expect(fn, alignment=0,
               params=[dict(id=i, ty=ty) for i, ty in enumerate(fn["signature"]["params"])])
    owner, decl = module["functions"]
    expect(owner, name=NAME, linkage="external", visibility="default", entry=0)
    require(owner["blocks"], "missing sigjmp body")
    expect(owner["blocks"][0], id=0)
    expect(decl, name=DEST, linkage="external", visibility="hidden", entry=None, blocks=[])


def c_inputs(source, assembly, config, lane_id=LANE, *, name="sigjmp"):
    """Reconcile one selected setjmp C action against recorded and retained bytes."""
    arch, target_abi = {"riscv64-lp64d": ("riscv64", "lp64d"),
                        "aarch64-aapcs64": ("aarch64", None)}[lane_id]
    require(name == "sigjmp" or (lane_id == LANE and name in ("longjmp", jump.UNWIND)), "unsupported jump action")
    holds = asm.read(pin(source))
    expect(holds, schema="ostadix.glibc-jump-cross-unwind-probe/v1", status="BLOCKED", failures=[],
           provider=assembly["provider"], selected_units_readmitted=True, tls_profile=jump.TLS, **jump.LIMITS)
    require(set(holds["lanes"]) == set(assembly["lanes"]), "incomplete target matrix")
    lane = holds["lanes"][lane_id]
    expect(lane, status="SELECTED_UNITS_READMITTED", gcc_tools=assembly["lanes"][lane_id]["gcc_tools"],
           cross_unwind_manifest=holds["cross_unwind_manifest"])
    names = set(jump.inventory.WITH_UNWIND)
    require(set(lane["units"]) == set(lane["gcc"]) == names, "wrong cross-unwind actions")
    root = source.resolve().parent / lane_id
    prod, mirror = root / "product", root / "configured"
    tree = prod / "capture/source-origin/source"
    u, gcc = lane["units"][name], lane["gcc"][name]
    if name == jump.UNWIND:
        for key, frozen in (("unwind_manifest", jump.UNWIND_MANIFEST),
                            ("cross_unwind_manifest", jump.CROSS_UNWIND_MANIFEST)):
            require(checked(holds[key]).read_bytes() == frozen.read_bytes(), "changed " + key)
        lock = {**asm.read(holds["unwind_manifest"])["targets"][lane_id],
                **asm.read(holds["cross_unwind_manifest"])["targets"][lane_id]}
        expect(u["source"], sha256=lock["source_sha256"])
    else:
        lock = asm.read(pin(jump.MANIFEST))["targets"][lane_id][name]
    rebuild = asm.read(holds["provider"])["objects"]
    old = asm.read(rebuild)["lanes"][lane_id]["compile"]
    build = Path(old["object"]["path"]).parents[1]
    roots = (Path(old["cwd"]).parent, build, checked(rebuild).parent / "packages" / arch,
             Path(config["clang_targets"][lane_id]["sysroot"]))
    # Recreate the upstream Make action from its output and dependency file.
    lines = (root / "make-jumps.stdout").read_text().splitlines()
    argv, = [shlex.split(line) for line in lines if f"-o {build}/setjmp/{name}.os " in line]
    require(pin(argv[0]) == lane["gcc_tools"]["producer"], "wrong GCC")
    expect(gcc, **jump.gcc_unit(roots, mirror, name, argv))
    expect(gcc, **lock["gcc"])
    expect(gcc["diagnostic_object"], **gcc["object"])
    expect(lane, lowering=pin(prod / "lowered/coverage.json"), capture=pin(prod / "capture/report.json"))
    coverage = asm.read(lane["lowering"])
    journal = asm.read(lane["capture"])
    expect(coverage, unit_lowering_complete=True, captured_unit_count=5, lowered_unit_count=5,
           symbol_closure_complete=False, **jump.GATES)
    expect(journal, capture_complete=True, unit_inventory_complete=True, issues=[], runtime_complete=False)
    require(len(coverage["units"]) == len(journal["units"]) == 5, "wrong action count")
    (i, row), = [(i, r) for i, r in enumerate(coverage["units"]) if r["id"] == u["id"]]
    d = prod / "lowered" / f"unit-{i:06}"
    expect(u, status="UNIT_READMITTED", source=pin(tree / lock["gcc"]["source"]),
           consumed_llvm=pin(d / "original-input.ll"), reference_object=pin(prod / f"build/setjmp/{name}.os"),
           object=pin(d / "module.o"), claimed_module=pin(d / "module.native-ir.json"),
           verification=pin(d / "verification.json"), metadata=pin(d / "llvm-metadata-diagnostics.json"))
    expect(u["source"], sha256=gcc["inputs"][0]["sha256"], bytes=gcc["inputs"][0]["bytes"])
    expect(u["consumed_llvm"], sha256=lock["llvm_sha256"])
    expect(row, verified=True, lowered=True, required_for_lowering=True, object=u["object"])
    receipt = row["source_action_contract"]
    compiler = receipt["compiler"]
    expect(coverage, compiler=compiler["path"], compiler_sha256=compiler["sha256"])
    module = asm.read(u["claimed_module"])
    expect(receipt, consumed_llvm=u["consumed_llvm"], emitted_object=u["object"],
           imported_mir=u["claimed_module"], original_llvm=u["original_llvm"], verification=u["verification"],
           imported_target=module["target"], final_byte_identity_stable=True, runtime_qualified=False,
           final_link_qualified=False)
    unit, = [r for r in journal["units"] if r["id"] == u["id"]]
    expect(unit, source=u["source"], producer="clang-llvm-v1")
    expect(unit["ir"], **u["original_llvm"])
    action, = [r for r in journal["invocations"] if r["id"] == receipt["original_action"]["id"]]
    expect(action, frontend=journal["tools"]["clang"], capture_worker=journal["capture_worker"]["artifact"],
           units=[unit])
    expect(action["frontend"], **config["tools"]["cc"])
    expect(receipt, original_unit=unit, original_action=action)
    obj, = action["outputs"]
    expect(obj, **u["reference_object"])
    local = asm.p.linux.linux.ROOT / "scripts/ocore_runtime_capture.py"
    require(checked(config["tools"]["capture_verifier"]).read_bytes() == local.read_bytes(),
            "wrong capture verifier")
    cross.verify_replay(asm.p.imp.load(local), action, {})
    deps = jump.original_dependencies(lane, root, action, unit, name)
    require(jump.digest_headers(deps, (tree, mirror, *roots[2:])) == lock["headers_sha256"],
            "changed Clang headers")
    expect(row["independent_object_reproduction"], status=0, exact_byte_identity=True,
           module_sha256=u["claimed_module"]["sha256"], input_files_match_verified_bytes=True,
           supplied_object_sha256=u["object"]["sha256"], reproduced_object_sha256=u["object"]["sha256"],
           native_execution_qualified=False)
    # The C capture can use a different O-core compiler. Verify its recorded
    # identities and readmission logs. Never run the recorded commands.
    tools = dict(config["tools"], ocorec=compiler)
    folder = root / f"readmit-{name}"
    trace.readmission(u, folder, tools)
    target = dict(id=lane_id, target=arch + "-unknown-none",
                  native_target=dict(pointer_bits=64, little_endian=True, triple=arch + "-unknown-linux-gnu",
                                     abi=target_abi))
    cross.unit_commands(u, gcc, folder, dict(config, tools=tools), target)
    require(checked(u["original_llvm"]).read_bytes() == checked(u["consumed_llvm"]).read_bytes()
            and checked(u["object"]).read_bytes() ==
            checked(u["readmission"]["fresh_owned_diagnostic_object"]).read_bytes(), "changed readmission bytes")
    expect(u, **jump.check_module(module, name, False, arch=arch))
    if name == "sigjmp":
        abi(module, arch)
    elif name == "longjmp":
        trace.check_abi(module, arch)
        jump.cross_profile(module, arch)
    return dict(gcc=gcc["object"], clang=u["reference_object"], owned=u["object"]), u, compiler


def text_relocations(elf, text):
    targets = [name for name, idx in elf.index.items() if elf.sections[idx][7] == text
               and (elf.sections[idx][1] in (4, 9, 19) or elf.sections[idx][2] & 0x40)]
    require(targets == [".rela.text"], "unexpected text relocations")


def c_symbols(elf, origin, text, code):
    symbol, = [s for s in elf.symbols if s[0] == NAME]
    callee, = [s for s in elf.symbols if s[0] == DEST]
    require(symbol == (NAME, 18, 0, text, 0, len(code))
            and callee == (DEST, 16, 0 if origin == "gcc" else 2, 0, 0, 0), "changed symbol")
    # GNU ld and LLD differ on a hidden undefined symbol even without a
    # relocation. Preserve the complete nonlocal symbol set for this probe.
    declarations = [(name, 16, 0, 0, 0, 0) for name in ("__GI_memmove", "__GI_memset", "__GI_memcpy")]
    declarations.append(("__stack_chk_fail_local", 16, 2, 0, 0, 0))
    require(sorted(s for s in elf.symbols if s[1] >> 4) == sorted([symbol, callee, *declarations]),
            "changed external declarations")
    text_relocations(elf, text)
    return callee


def object_code(raw, origin):
    elf = jump.cross_elf()(raw, 243, 1)
    text, code = jump.cross_text(elf)
    digest, offset, local = SHAPES[origin]
    require(asm.sha(code) == digest, "changed sigjmp text")
    callee = c_symbols(elf, origin, text, code)
    require(elf.sections[text][8] >= 2 and struct.unpack_from("<I", raw, 48)[0] == 5,
            "expected RVC double-float identity")
    rows = []
    for at, info, addend in elf.relocations(".rela.text"):
        target = elf.symbols[info >> 32]
        kind = info & 0xffffffff
        require(not addend, "nonzero addend")
        if kind == 19:
            require(target == callee, "wrong call")
        elif kind == 51:
            require(info == 51, "wrong relax")
        else:
            require(kind in (44, 45) and target[1:4] == (0, 0, text), "wrong branch")
        rows.append((at, kind, target[4]))
    expected = [(offset, 19, 0)]
    if origin != "owned":
        expected.append((offset, 51, 0))
    require(rows == sorted(local + expected), "wrong external or local references")
    return code


def check_loads(segments, length, stack=rv.STACK):
    loads = [s for s in segments if s[0] == 1]
    end = 0
    for _, flags, offset, base, _, size, memory, align in loads:
        require(flags in (4, 5, 6) and 0 <= size <= memory and memory and offset + size <= length
                and align >= 4096 and not align & (align - 1) and not (offset - base) % align
                and end <= base and base + memory < 1 << 64, "invalid guest mapping")
        end = (base + memory + 4095) & ~4095
    require(any(s[1] == 6 and s[3] + s[5] <= stack and stack + 4096 <= s[3] + s[6] for s in loads),
            "missing isolated guest stack")


def linked(path, table, control, original, origin, code, response):
    raw, segments = trace.static_segments(path, False)
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<H", raw, 18)[0] == 243
            and struct.unpack_from("<I", raw, 48)[0] == 5 and struct.unpack_from("<Q", raw, 24)[0] == 0x20000
            and not any(s[0] == 7 or s[:2] == (1, 7) for s in segments), "bad RV64GC image")
    check_loads(segments, len(raw))
    rows = [r for r in map(str.split, table.splitlines()) if len(r) == 8]
    labels = {}
    for name in (*rv.ENTRIES, NAME, DEST, "__stack_chk_fail_local", "changed_target", "_start", "returned", "vectors", "vectors_end",
                 "buffers", "buffers_end", "stack_bottom", "stack_top"):
        sym, = [s for s in rows if s[7] == name]
        require(int(sym[6]) > 0, "unresolved linked symbol")
        if name in (*rv.ENTRIES, NAME):
            require(sym[3:6] == ["FUNC", "WEAK" if name == "__GI__setjmp" else "GLOBAL", "DEFAULT"]
                    and int(sym[2]) == (len(code) if name == NAME else rv.BODIES[name][1]), "changed function")
        if name in (DEST, "__stack_chk_fail_local"):
            require(sym[3] == "FUNC" and sym[4] in ("LOCAL","GLOBAL") and sym[5] == "HIDDEN"
                    and int(sym[2]) == (80 if name == DEST else 8), "wrong inert fixture extent")
        labels[name] = int(sym[1], 16)

    def payload(at, size, flags):
        s, = [s for s in segments if s[:2] == (1, flags) and s[3] <= at and at + size <= s[3] + s[5]]
        p = s[2] + at - s[3]
        require(p + size <= len(raw), "short segment")
        return raw[p:p+size]

    start = labels["_setjmp"]
    require(labels["_start"] == 0x20000 and labels["returned"] == 0x20098
            and labels["changed_target"] == 0x20164 and labels[DEST] == 0x2016c
            and labels["__stack_chk_fail_local"] == 0x201bc and labels[NAME] == 0x20230
            and start == 0x201c4 and [labels[k] - start for k in rv.ENTRIES] == [0, 4, 8, 8, 0], "changed aliases")
    require(asm.sha(payload(rv.TEXT_BASE, start - rv.TEXT_BASE, 5)) == RECORDERS[response],
            "changed caller, downstream recorder or fail-stop")
    rv.check_code(payload(start, 108, 5), original, control, labels)
    frames = [(int(a, 16), int(b, 16)) for a, b in re.findall(
        r" FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", table)]
    require([r for r in frames if start <= r[0] < start + 108] ==
            [(start, start+4), (start+4, start+6), (start+8, start+108)], "changed frame extents")
    check_call(payload(labels[NAME], len(code), 5), code, origin, labels)
    require(labels["vectors"] == rv.VECTORS and labels["vectors_end"] == rv.VECTORS + rv.COUNT * 248
            and labels["buffers"] == rv.BUFFERS and labels["buffers_end"] == rv.BUFFERS + rv.COUNT * rv.ROW
            and labels["stack_bottom"] == rv.STACK and labels["stack_top"] == rv.STACK + 4096,
            "crossed input layout")
    require(payload(rv.VECTORS, rv.COUNT * 248, 4)
            == b"".join(struct.pack("<31Q", *rv.vector(n, labels)) for n in range(rv.COUNT))
            and payload(rv.BUFFERS, rv.COUNT * rv.ROW + 8, 6)
            == b"".join(map(rv.initial, range(rv.COUNT))) + bytes(8), "wrong fixture inputs")
    return labels


def check_call(linked, code, origin, labels):
    """No relaxation. Reconstruct CALL_PLT and the local compressed branch displacements."""
    _, call, local = SHAPES[origin]
    expected = bytearray(code)
    delta = labels[DEST] - labels[NAME] - call
    struct.pack_into("<II", expected, call, ((delta + 0x800) & 0xfffff000) | 0x97,
                     (delta & 0xfff) << 20 | 0x80e7)
    for at, kind, target in local:
        # The two observed displacements are small and forward.
        step = target - at
        if kind == 44:
            # GCC uses C.BNEZ and Clang uses C.BEQZ on a1.
            half = (0xe181 if origin == "gcc" else 0xc181) | ((step & 6) << 2) | ((step & 24) << 7)
        else:
            half = 0xa001 | ((step & 14) << 2)
        struct.pack_into("<H", expected, at, half)
    require(linked == expected, "changed provider code or call")


def expected(n, labels, control, response):
    # env starts at byte 16. The first 208 bytes belong to setjmp.S.
    # sigjmp.c stores a 32-bit flag at +208 and passes +216 for a 128-byte
    # mask. The recorder uses +344 onwards for separate observations.
    _, mask, sp, gp, tp, fcsr, *rest = rv.vector(n, labels)
    regs, fp, ptr = rest[:12], rest[12:24], rest[24]
    entry = rv.ENTRIES[n // len(rv.restore.CASES)]
    if entry in ("_setjmp", "__GI__setjmp"):
        mask = int(control in ("zero", "route"))
    elif entry == "setjmp":
        mask = int(control != "one")
    saved = [labels["returned"], *regs, sp, *fp]
    if control == "ra":
        saved[0] = sp
    if control == "fs":
        saved[20] = fp[7]
    row = bytearray(rv.initial(n))
    struct.pack_into("<26Q", row, 16, *saved)
    redirected = control == "tail"
    called = int(mask != 0 and not redirected)
    if not redirected:
        struct.pack_into("<I", row, 16 + 208, int(called and response == 0))
    if called:
        struct.pack_into("<Q", row, 16 + 344, ptr + 216)
        if response == 0:
            struct.pack_into("<16Q", row, 16 + 216, *range(16, 0, -1))
    struct.pack_into("<q31Q", row, 384, -2 if redirected else 0, sp, gp, tp, fcsr, called, 0, 0, *regs, *fp)
    return row


def compare(raw, labels, control, response):
    require(control in ("original", *rv.ALTERED) and type(response) is int and response in RECORDERS,
            "unsupported control or response")
    require(len(raw) == rv.COUNT * rv.ROW, "unexpected guest output size")
    changed = []
    for n in range(rv.COUNT):
        row = raw[n*rv.ROW:(n+1)*rv.ROW]
        require(row == expected(n, labels, control, response), f"{control} row {n} differs")
        if row != expected(n, labels, "original", response):
            changed.append(n)
    require(len(changed) == dict(original=0, zero=14, route=14, one=7, ra=35, fs=35, tail=35)[control],
            "ineffective control")
    return changed


def reference(path, capture, action, config):
    """Recheck the original guest grid before reusing its seven assembly inputs."""
    ref = asm.read(pin(path))
    expect(ref, schema="ostadix.rv64-setjmp-reference/v1", status="OBSERVED", failures=[],
           execution="qemu-user", cpu="rv64", target=LANE, cases=rv.COUNT, row_bytes=rv.ROW,
           input_masks=rv.restore.CASES, entries=rv.ENTRIES, capture=identity(capture),
           unresolved_tail=NAME, machine_body_admitted=False, native_execution_qualified=False,
           provider_qualified=False, runtime_qualified=False, isa_equivalence_qualified=False)
    base = path.parent
    helpers = (rv.__file__, rv.restore.__file__, asm.__file__, trace.__file__, rv.FIXTURE)
    expect(ref, scripts={Path(k).name: identity(Path(k)) for k in helpers})
    compiler = checked(action["assembler"])
    tools = {"as": compiler, "bfd": compiler.with_name("riscv64-linux-gnu-ld.bfd"),
             "lld": checked(config["tools"]["lld"]), "qemu": checked(config["tools"]["qemu_riscv64"]),
             "readelf": Path(asm.p.READELF)}
    expect(ref, tools={k: pin(p) for k, p in tools.items()})
    require(len(ref["commands"]) == 61 and set(ref["observations"]) == {"original", *rv.ALTERED},
            "incomplete reference")
    for command in ref["commands"]:
        expect(command, status=0)
    files = ref["files"]
    require(len(files) == 156 and all(Path(k).name == k for k in files), "wrong reference file set")
    for name, digest in files.items():
        require(identity(base / name) == digest, "changed reference file " + name)
    original = (base / "original.o").read_bytes()
    text = jump.cross_text(jump.cross_elf()(original, 243, 1))[1]
    for control, observed in ref["observations"].items():
        rv.check_object(observed["object"], control)
        require(set(observed["runs"]) == {"bfd", "lld"}, "wrong reference linker set")
        for linker, held in observed["runs"].items():
            stem = linker + "-" + control
            image, stdout = stem + ".elf", stem + "-run.stdout"
            labels = rv.linked(base / image, (base / (stem + "-symbols.stdout")).read_bytes(), control, text)
            changes = rv.compare((base / stdout).read_bytes(), labels, control)
            expect(held, labels=labels, image=files[image], output=files[stdout], changed_rows=changes)
    return ref, text


def inputs(args):
    return {k: identity(getattr(args, k)) for k in ("jumps", "reference", "jump_asm")}


def helpers(fixture=FIXTURE):
    files = (Path(__file__), fixture, Path(rv.__file__), Path(cross.__file__), Path(jump.__file__),
             Path(asm.__file__), Path(trace.__file__), Path(rv.restore.__file__), jump.MANIFEST)
    return {p.name: identity(p) for p in files}


def recheck_assembly(path, *, reference_required=True):
    try:
        return asm.recheck(path)
    except ValueError as exc:
        if str(exc) != "unexpected helpers":
            raise
        rerun = " and rerun rv64_setjmp_oracle.py for the new capture" if reference_required else ""
        raise ValueError(f"{exc}. glibc-jump-asm pins helper paths as well as bytes. "
                         f"Use the original checkout or recapture with this checkout{rerun}.") from exc


def command_log(out, directory, config):
    files = out["files"]

    def put(name, data):
        (directory / name).write_bytes(data)
        files[name] = identity(directory / name)

    def step(tool, name, argv, product=None, refusal=None):
        env = {"LC_ALL": "C"}
        if tool in ("as", "bfd"):
            env["LD_LIBRARY_PATH"] = str(checked(out["tools"]["as"]).parents[1] / "lib/x86_64-linux-gnu")
        elif tool == "lld":
            env["LD_LIBRARY_PATH"] = config["environment"]["LD_LIBRARY_PATH"]
            argv = ["-flavor", "gnu", *argv]
        p = subprocess.run([checked(out["tools"][tool]), *argv], cwd=directory, env=env, timeout=30,
                           stdin=subprocess.DEVNULL, capture_output=True)
        out["commands"].append(dict(tool=tool, argv=argv, name=name, status=p.returncode, refusal=refusal))
        put(name + ".stdout", p.stdout)
        put(name + ".stderr", p.stderr)
        if refusal:
            require(p.returncode == 1 and refusal.encode() in p.stderr and not (directory / product).exists(),
                    "unexpected linker outcome for " + name)
            return
        require(p.returncode == 0 and not p.stderr, "failed " + name)
        if product:
            files[product] = identity(directory / product)
        return p.stdout

    return put, step


def observe(args, out):
    require(platform.machine() == "x86_64" and platform.system() == "Linux", "requires Linux x86-64")
    out["host"] = dict(system=platform.system(), machine=platform.machine(), kernel=platform.release(),
                       cpu=next(r.split(":", 1)[1].strip() for r in Path("/proc/cpuinfo").read_text().splitlines()
                                if r.startswith("model name")), python=platform.python_version())
    files, directory = out["files"], args.output
    out.update(inputs=inputs(args), helpers=helpers())
    assembly = recheck_assembly(args.jump_asm)
    lane = assembly["lanes"][LANE]
    config = asm.read(assembly["toolchain"])
    action = lane["units"]["setjmp"]
    rv.check_object(action["elf"], "original")
    ref, text = reference(args.reference, args.jump_asm, lane["gcc_tools"], config)
    out["tools"] = ref["tools"]
    objects, unit, compiler = c_inputs(args.jumps, assembly, config)
    source = args.jumps.parent / LANE / "product/capture/source-origin/source/sysdeps/riscv/setjmp.S"
    require(checked(action["original_source"]).read_bytes() == source.read_bytes() and
            checked(action["object"]).read_bytes() == (args.reference.parent / "original.o").read_bytes(),
            "crossed GNU capture")
    out["compiler"] = compiler
    out["units"] = dict(objects, **{k: unit[k] for k in ("consumed_llvm", "source", "claimed_module")})
    out["units"].update(assembly=action["original_source"], gnu_object=action["object"])

    put, step = command_log(out, directory, config)
    put("observer.s", FIXTURE.read_bytes())
    put("vectors.inc", rv.include().encode())
    require(files["vectors.inc"] == ref["files"]["vectors.inc"], "changed save vector inputs")
    for name in ("original", *rv.ALTERED):
        obj = name + ".o"
        put(obj, (args.reference.parent / obj).read_bytes())
        require(files[obj] == ref["files"][obj], "changed input " + obj)
        table = step("readelf", name, ["-W", "-s", "-r", "--debug-dump=frames", obj])
        elf = asm.inspect_elf((directory / obj).read_bytes(), 243, table.decode())
        rv.check_object(elf, name)
        expect(ref["observations"][name], object=elf)
    codes = {}
    for origin, obj in objects.items():
        body = checked(obj).read_bytes()
        codes[origin] = object_code(body, origin)
        put(origin + ".o", body)
    assemble = ["-march=rv64gc", "-mabi=lp64d", "--noexecstack", "--defsym"]
    replies = (("success", 0), ("failure", -1))
    for label, value in replies:
        obj = label + ".o"
        step("as", label, [*assemble, f"RESPONSE={value}", "-o", obj, "observer.s"], obj)
    step("as", "omit", [*assemble, "RESPONSE=0", "--defsym", "OMIT_HIDDEN=1", "-o", "omit.o", "observer.s"],
         "omit.o")
    opts = ["-m", "elf64lriscv", "-static", "--no-relax", "--build-id=none", "-z", "noexecstack"]
    layout = ["-Ttext=0x20000", "--section-start=.rodata=0x30000", "-Tdata=0x40000",
              "--section-start=.bss=0x50000"]
    grid = {}
    for linker in ("bfd", "lld"):
        for tag, extra, missing in (("no-c", [], NAME), *((k, [k + ".o"], DEST) for k in codes)):
            name = f"{linker}-unresolved-{tag}"
            step(linker, name, [*opts, "-e", "_setjmp", "-o", name, "original.o", *extra], name, missing)
        # A hidden declaration with no referring relocation blocks BFD only.
        # Retain both outcomes. No image from this control is executed.
        for tag in codes:
            name = f"{linker}-omit-hidden-{tag}"
            step(linker, name, [*opts, "-e", "_start", "-o", name, "omit.o", "original.o", tag + ".o"],
                 name, "__stack_chk_fail_local" if linker == "bfd" else None)
        for origin, code in codes.items():
            for label, response in replies:
                for control in ("original", *rv.ALTERED):
                    stem = f"{linker}-{origin}-{label}-{control}"
                    image = stem + ".elf"
                    linked_inputs = [label + ".o", control + ".o", origin + ".o"]
                    step(linker, stem + "-link", [*opts, *layout, "-e", "_start", "-o", image, *linked_inputs], image)
                    table = step("readelf", stem + "-symbols", ["-Ws", "--debug-dump=frames", image])
                    labels = linked(directory / image, table.decode(), control, text, origin, code, response)
                    for name in (*linked_inputs, image):
                        require(identity(directory / name) == files[name], "changed link input or image")
                    data = step("qemu", stem, ["-cpu", "rv64", image])
                    diffs = compare(data, labels, control, response)
                    require(grid.setdefault((response, control), data) == data, "linker/producer mismatch")
                    out["runs"][stem] = dict(labels=labels, matched=rv.COUNT, changed=diffs)
    for response in (0, -1):
        require(grid[response, "zero"] == grid[response, "route"], "unexpectedly distinct outputs")
    changed = [n for n in range(rv.COUNT) if grid[0, "original"][n*rv.ROW:(n+1)*rv.ROW]
               != grid[-1, "original"][n*rv.ROW:(n+1)*rv.ROW]]
    require(len(changed) == 19, "missing mask response transitions")
    out["changed_on_failure"] = changed
    for name, digest in files.items():
        require(identity(directory / name) == digest, "changed " + name)
    for tool in out["tools"].values():
        checked(tool)
    require(asm.exact(recheck_assembly(args.jump_asm)) == asm.exact(assembly)
            and c_inputs(args.jumps, assembly, config)[0] == objects
            and reference(args.reference, args.jump_asm, lane["gcc_tools"], config)[0] == ref
            and out["inputs"] == inputs(args) and out["helpers"] == helpers(), "changed reports or helpers")
    require(len(out["runs"]) == 84 and len(grid) == 14, "incomplete grid")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("jumps", "reference", "jump-asm", "output"):
        parser.add_argument("--" + flag, required=True, type=Path)
    args = parser.parse_args()
    try:
        args.output.mkdir(mode=0o700, parents=True)
    except OSError as exc:
        parser.error(f"choose a new writable output directory ({exc})")
    out = dict(schema="ostadix.rv64-sigjmp-comparison/v1", status="FAILED", commands=[], files={}, runs={},
               execution="qemu-user", cpu="rv64", target=LANE, entries=rv.ENTRIES, input_masks=rv.restore.CASES,
               scope="Controlled links of the original GNU assembly with retained C objects. Inert signal recorder "
                     "and declaration-only failure fixture. No signal changes or context restoration.",
               machine_body_admitted=False, provider_qualified=False, native_execution_qualified=False,
               runtime_qualified=False, isa_equivalence_qualified=False, failures=[])
    try:
        observe(args, out)
        out["status"] = "OBSERVED"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__} {exc}")
    path = args.output / "report.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(out["status"], path, identity(path)["sha256"])
    if out["failures"]:
        print(out["failures"][0], file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
