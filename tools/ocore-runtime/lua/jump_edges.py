#!/usr/bin/env python3
"""Static observations of the hosted Lua glibc jump paths.

Read the three matching source maps, caller frame receipts and ELF images.
Check the selected direct edges and register slots. Keep indirect callbacks,
system calls and missing source candidates visible. No provider is admitted.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys

SPEC = importlib.util.spec_from_file_location("jump_host", Path(__file__).with_name("jump_host.py").resolve())
host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host)
FRAMES = importlib.util.spec_from_file_location("jump_frames", Path(host.__file__).with_name("jump_frames.py"))
replay = importlib.util.module_from_spec(FRAMES)
FRAMES.loader.exec_module(replay)
jump, src = host.jump, host.sources
pin, checked, read, require = src.pin, src.checked, src.read, src.require
ISA = {"x86_64-sysv": ("x86_64", 62), "aarch64-aapcs64": ("aarch64", 183), "riscv64-lp64d": ("rv64gc", 243)}
GATES = dict(configured_build_complete=False, source_provider_ownership_complete=False,
             provider_qualified=False, provider_closure=False, control_closure_complete=False,
             dependency_closure_complete=False, unwind_qualified=False, runtime_accepted=False,
             artifact_complete=False, runtime_complete=False,
             native_execution_qualified=False, all_isa_identity_qualified=False)


def file_bytes(data, machine, pc, size):
    """Translate one complete debug range through a unique executable PT_LOAD."""
    require(data[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", data, 16) == (3, machine)
            and type(pc) is int and type(size) is int and pc >= 0 and size > 0, "invalid glibc ELF/range")
    start, = struct.unpack_from("<Q", data, 32)
    stride, count = struct.unpack_from("<HH", data, 54)
    require(stride == 56 and start + stride * count <= len(data), "invalid program header extent")
    matches = []
    for i in range(count):
        kind, flags, offset, va, _, extent, memory, _ = struct.unpack_from("<II6Q", data, start + stride * i)
        if kind == 1 and flags & 1 and va <= pc and pc + size <= va + extent:
            require(extent <= memory and offset + extent <= len(data), "truncated code segment")
            matches.append(offset + pc - va)
    require(len(matches) == 1, "missing or ambiguous executable range")
    return data[matches[0]:matches[0] + size]


def instructions(text, pc, data, machine):
    """Check the disassembler's full instruction coverage against the ELF bytes."""
    rows = []
    for line in text.splitlines():
        m = re.fullmatch(r"\s*([\da-f]+): ([\da-f ]+)\t(.+)", line)
        if not m:
            continue
        address = int(m[1], 16)
        raw = bytes.fromhex(m[2])
        if machine != 62:
            raw = raw[::-1]  # LLVM prints LE instruction words in display order.
        op = " ".join(re.split(r"\s+(?:<|//)", m[3])[0].split())
        require(address == pc and raw and data.startswith(raw) and not op.startswith(("<", ".")),
                f"wrong or undecoded instruction at {pc:#x}")
        rows.append((pc, op))
        pc += len(raw)
        data = data[len(raw):]
    require(not data and rows, f"incomplete disassembly at {pc:#x}")
    return rows


def edge_contract(machine):
    jump_op, call = {62: ("jmp", "callq"), 183: ("b", "bl"), 243: ("j", "jal")}[machine]
    # AArch64 _setjmp jumps over __sigsetjmp's entry hint.
    edges = {
        "_setjmp": [(jump_op, "__sigsetjmp", 4 if machine == 183 else 0)],
        "__sigsetjmp": [(jump_op, "__sigjmp_save", 0)],
        "__sigjmp_save": [(call, "__sigprocmask", 0)],
        "_longjmp": [(call, name, 0) for name in ("_longjmp_unwind", "__longjmp", "__sigprocmask")],
        "_longjmp_unwind": [(jump_op, "__pthread_cleanup_upto", 0)],
        "__longjmp": [(call, "__libc_arm_za_disable", 0)] if machine == 183 else [],
        "__sigprocmask": [(call, "__pthread_sigmask", 0)],
        "__pthread_cleanup_upto": [],
        "__pthread_sigmask": [(call, None, None) if machine == 62 else (call, "__stack_chk_fail", 0)],
    }
    if machine == 183:
        edges["__libc_arm_za_disable"] = [(call, "__libc_fatal", 0)]
    if machine != 62:
        edges["__stack_chk_fail"] = edges["__libc_fatal"] = [(call, None, None)]
    return edges


def transfers(machine, sites, code, table):
    """Report external direct destinations and leave computed targets unbound."""
    edges, unresolved = [], []
    labels = {}
    for row in table.splitlines():
        f = row.split()
        if len(f) == 8 and f[3] == "FUNC" and f[6].isdigit() and f[2].isdigit() and int(f[2]) > 0:
            labels.setdefault(int(f[1], 16), []).append(f[7])
    expected = edge_contract(machine)
    for name, rows in code.items():
        observed = []
        for pc, insn in rows:
            op = insn.split()[0]
            if name == "__longjmp" and (pc, insn) == rows[-1]:
                require(insn == {62: "jmpq *%rdx", 183: "br x30", 243: "ret"}[machine], "wrong resume PC")
                unresolved.append(dict(site=pc, caller=name, instruction=insn, reason="resume_pc"))
                continue
            if op in {"syscall", "svc", "ecall"}:
                require(name == "__pthread_sigmask", "unexpected system transfer")
                unresolved.append(dict(site=pc, caller=name, instruction=insn, reason="system_call"))
                continue
            if not re.fullmatch(r"callq|j\w*|b|bl|br|blr|b\.\w+|[ct]bn?z|b(?:eq|ne|lt|ge|gt|le)\w*", op):
                continue
            target = insn.split()[-1]
            if not re.fullmatch("0x[0-9a-f]+", target):
                require(name == "__pthread_cleanup_upto", "unexpected indirect transfer")
                unresolved.append(dict(site=pc, caller=name, instruction=insn, reason="indirect"))
                continue
            address = int(target, 16)
            if sites[name]["address"] <= address < sites[name]["address"] + sites[name]["size"]:
                require(address in {a for a, _ in rows}, "local branch into instruction")
                continue
            # Keep names from the matched debug map. Do not use objdump's
            # nearest exported label to identify a hidden function.
            matches = [s for s in code if sites[s]["address"] <= address < sites[s]["address"] + sites[s]["size"]]
            require(len(matches) <= 1, "ambiguous direct transfer")
            if not matches:
                unresolved.append(dict(site=pc, caller=name, instruction=insn, reason="outside_source_map",
                                       debug_candidates=labels.get(address, [])))
                observed.append((op, None, None))
                continue
            callee = matches[0]
            delta = address - sites[callee]["address"]
            require(address in {a for a, _ in code[callee]}, "external branch into instruction")
            edges.append(dict(caller=name, site=pc, instruction=insn, callee=callee, offset=delta))
            observed.append((op, callee, delta))
        if name in expected:
            require(observed == expected[name], f"unexpected direct transfers from {name}: {observed}")
    require(expected.keys() == code.keys(), "missing or unexpected jump body")
    for reason in ("resume_pc", "system_call", "indirect"):
        require(sum(row["reason"] == reason for row in unresolved) == 1, "missing or ambiguous " + reason)
    return edges, unresolved


def buffer_layout(machine, layout, evidence):
    """Compare a checked caller subobject with the original provider's C probe."""
    machine_bytes = {62: 64, 183: 176, 243: 208}[machine]
    expected = jump.layout(f"{machine_bytes + 136} 8 {machine_bytes} {machine_bytes} "
                           f"{machine_bytes + 8} 128\n", machine_bytes)
    require(jump.check.exact_json(layout) == jump.check.exact_json(expected), "wrong jump-buffer probe")
    if "buffer_layout" not in evidence:
        return None
    require(jump.check.exact_json(evidence["buffer_layout"]) == jump.check.exact_json(expected),
            "caller buffer layout differs from provider probe")
    return expected


def paired_slots(machine, code, layout):
    """Check concrete memory operands. Staging registers do not prove pointer or TLS semantics."""
    save, restore = code["__sigsetjmp"], code["__longjmp"]

    def ops(rows):
        return [s for _, s in rows]

    def x86():
        for i, (source, dest) in enumerate(zip(
                ["rbx", "rax", "r12", "r13", "r14", "r15", "rdx", "rax"],
                ["rbx", "r9", "r12", "r13", "r14", "r15", "r8", "rdx"], strict=True)):
            mem = (hex(8 * i) if i else "") + "(%rdi)"
            yield 8 * i, f"movq %{source}, {mem}", f"movq {mem}, %{dest}"
        # Separate conditional CET slot outside __jmpbuf itself.
        yield 88, "movq %rax, 0x58(%rdi)", "movq 0x58(%rdi), %rcx"

    def a64():
        for i, pair in enumerate(["x19, x20", "x21, x22", "x23, x24", "x25, x26", "x27, x28",
                                  "x29, x4", None, "d8, d9", "d10, d11", "d12, d13", "d14, d15"]):
            if pair is None:
                yield 104, "str x5, [x0, #0x68]", "ldr x4, [x0, #0x68]"
            else:
                mem = f"[x0, #{16*i:#x}]" if i else "[x0]"
                yield 16*i, f"stp {pair}, {mem}", f"ldp {pair}, {mem}"

    def rv():
        regs = ["ra", *(f"s{i}" for i in range(12)), "sp", *(f"fs{i}" for i in range(12))]
        for i, reg in enumerate(regs):
            prefix = "f" if reg.startswith("f") else ""
            yield 8*i, f"{prefix}sd {reg}, {8*i:#x}(a0)", f"{prefix}ld {reg}, {8*i:#x}(a0)"

    buffer_layout(machine, layout, {})
    machine_bytes = layout["machine_bytes"]
    entry = {62: ["endbr64", "xorl %esi, %esi"], 183: ["nop", "mov x1, #0x0"], 243: ["li a1, 0x0"]}
    require(ops(code["_setjmp"])[:-1] == entry[machine] and (machine != 183 or save[0][1] == "nop"),
            "unexpected save entry or mask argument")
    rows = []
    for offset, store, load in {62: x86, 183: a64, 243: rv}[machine]():
        require(ops(save).count(store) == ops(restore).count(load) == 1,
                f"unpaired buffer access at offset {offset}")
        rows.append(dict(offset=offset, bytes=16 if store.startswith("stp ") else 8,
                         save=save[ops(save).index(store)], restore=restore[ops(restore).index(load)],
                         conditional_shadow_stack=offset >= machine_bytes))
    base = {62: "(%rdi)", 183: "[x0", 243: "(a0)"}[machine]
    for key, body in [("save", save), ("restore", restore)]:
        require(sorted(row[key] for row in rows) == [pair for pair in body if base in pair[1]],
                f"unexpected {key} buffer access")
    return rows


def inputs(out):
    inv, frames, native, cross = [read(out[name]) for name in ("inventory", "frames", "host", "cross")]
    report, _ = src.select_input(inv)
    for item, schema, status in (
        (frames, "ostadix.lua-jump-frames/v1", "FRAMES_MATCH"),
        (native, "ostadix.lua-host-jump-sources/v1", "HOST_SOURCE_CANDIDATES"),
        (cross, "ostadix.lua-noble-jump-sources/v1", "SOURCES_MAPPED"),
    ):
        require(item["schema"] == schema and item["status"] == status and item["failures"] == []
                and item["runtime_accepted"] is item["provider_closure"] is False
                and item["native_execution_qualified"] is item["all_isa_identity_qualified"] is False
                and all(item[key] is False for key in GATES.keys() & item.keys()), "unexpected " + schema)
    require(report["status"] == "RED" and report["runtime_complete"] is report["runtime_accepted"] is False
            and report["native_execution_qualified"] is report["all_isa_identity_qualified"] is False
            and report["tools_stable"] is report["isa_inputs_stable"] is True
            and all(row["status"] == "RED" for row in report["targets"]), "unexpected acceptance state")
    for item in (cross, native):
        require(item["configured_build_complete"] is item["source_provider_ownership_complete"] is False,
                "unexpected source qualification")
    require(cross["dependency_closure_complete"] is cross["provider_qualified"] is False
            and cross["artifact_complete"] is cross["runtime_complete"] is False, "unexpected provider gates")
    for path in (replay.__file__, replay.relocations.__file__, sys.executable):
        require(pin(path) in frames["helpers"], "caller frame or relocation checker differs")
    require(frames["frame_evidence_status"] == "REPRODUCED_FRAME_MATCH" and frames["unmet"] == replay.UNMET
            and frames["unwind_qualified"] is frames["cross_module_control_admitted"] is False
            and frames["provider_qualified"] is frames["library_exposure_admitted"] is False
            and frames["rust_ovalue_boundary_qualified"] is False, "unexpected frame gates")
    require(native["inventory"] == cross["inventory"] == out["inventory"]
            and frames["require_frame_receipt"] is True and frames["report"] == inv["report"]
            and frames["toolchain"] == inv["toolchain"] and native["package"] == host.PACKAGE,
            "crossed source, frame or inventory reports")
    require(frames["lanes"].keys() == inv["lanes"].keys() == ISA.keys()
            and cross["targets"].keys() == src.TARGETS.keys(), "unexpected lane inventory")
    check_frame_versions(frames)
    coverage = report["isa_coverage"]
    catalog = read(coverage["catalog"])
    check_catalog(catalog, coverage, report["targets"])
    profile = read(report["profile"])
    targets = jump.linux.check_catalog(report, profile)
    require(targets.keys() == ISA.keys(), "unexpected source or profile catalog")
    require(out["readelf"] == inv["readelf"] and
            Path(out["objdump"]["path"]) == checked(inv["tools"]["dis"]).with_name("llvm-objdump"),
            "unexpected reader tool")
    return inv, frames, native, cross, report, targets


def check_frame_versions(frames):
    """Enforce the same frame and buffer requirements on every replayed target."""
    strict = frames.get("require_frame_origins", False)
    require(type(strict) is bool, "invalid frame origin flag")
    versions = {lane["frame_evidence"]["schema"] for lane in frames["lanes"].values()}
    require(versions == {replay.EVIDENCE_V2} or (not strict and versions == {replay.EVIDENCE_V1}),
            "mixed or incompatible frame receipt versions")
    required = frames.get("require_buffer_candidates", False)
    candidates = {"buffer_candidate_sha256" in lane["frame_evidence"] for lane in frames["lanes"].values()}
    require(type(required) is bool and len(candidates) == 1, "invalid or mixed buffer evidence")
    require(not required or (strict and candidates == {True}), "missing required buffer candidates or frame origins")
    require(candidates == {False} or versions == {replay.EVIDENCE_V2}, "buffer candidates require frame origins")
    typed = frames.get("require_buffer_layout", False)
    layouts = {"buffer_layout" in lane["frame_evidence"] for lane in frames["lanes"].values()}
    require(type(typed) is bool and len(layouts) == 1, "invalid or mixed buffer layouts")
    require(layouts == {False} or candidates == {True}, "buffer layout requires candidates")
    require(not typed or (required and layouts == {True}), "missing required typed buffer layout")
    resume = frames.get("require_resume_flow", False)
    flows = {"resume_flow_sha256" in lane["frame_evidence"] for lane in frames["lanes"].values()}
    require(type(resume) is bool and len(flows) == 1, "invalid or mixed resume flow evidence")
    require(flows == {False} or layouts == {True}, "resume flow requires typed buffer layout")
    require(not resume or (typed and flows == {True}), "missing required resume flow")
    try:
        replay.check_rewind_versions(frames)
    except replay.check.Unmet as error:
        raise ValueError(str(error)) from error


def check_catalog(catalog, coverage, targets):
    ids = sorted(isa for isa, _ in ISA.values())
    require(catalog["schema"] == "ocore-target-catalog-v1"
            and sorted(item["id"] for item in catalog["targets"]) == ids
            and coverage["catalogs_match"] is True and sorted(coverage["implemented_isa_ids"]) == ids
            and sorted(coverage["source_isa_ids"]) == ids
            and sorted(t["id"] for t in targets) == sorted(ISA), "unsupported backend coverage")
    declared = {item["id"]: item["target"] for item in catalog["targets"]}
    require(all(t["requested_target"] == declared[ISA[t["id"]][0]] for t in targets), "crossed ISA profile")


def mapped_symbols(key, source, table, exports, result, inv):
    """Rebuild the line and unit identities from retained, pinned debug tool records."""
    _, machine = ISA[key]
    debug = checked(source["debug"])

    def retained(argv):
        row = jump.one(r for r in result["commands"] if r["argv"] == list(map(str, argv)))
        status = row["status"] if machine == 62 else row["exit_code"]
        require(type(status) is int and status == 0, "unsuccessful symbolization")
        if machine != 62:
            require(checked(row["tool"]) == argv[0], "changed debug reader")
        return checked(row["stdout"])

    if machine == 62:
        symbols = source["symbols"]
        ranges = host.symbol_ranges(table, exports)
        units = retained([checked(source["tools"]["llvm-dwarfdump"]), "--debug-info",
                          "--show-children", "--recurse-depth=0", debug])
        lines = retained([checked(source["tools"]["llvm-symbolizer"]), "--obj=" + str(debug),
                          "--output-style=JSON", "--no-inlines", *(hex(pc) for pc, _ in ranges.values())])
        tree = lines.parent / "source"
        for relative in set(host.UNITS.values()) | set(host.LINES.values()):
            require(checked(source["sources"][relative]) == tree / relative, "wrong host source")
        mapped = host.map_lines(ranges, host.compilation_units(units.read_text()),
                                json.loads(lines.read_bytes(), object_pairs_hook=src.unique), tree)
    else:
        symbols = source["sites"]
        names = src.expected_sources(src.TARGETS[key][1])
        nm = checked(inv["tools"]["nm"])
        text = retained([nm, "--format=posix", "--defined-only", debug]).read_text()
        pcs = [hex(pc) for pc, _ in src.addresses(names, text).values()]
        lines = retained([nm.with_name("llvm-symbolizer"), "--output-style=JSON", "--no-inlines",
                          "-e", debug, *pcs])
        trees = lines.parent.parent / "trees"
        mapped = src.debug_map(names, text, lines.read_text(), trees / "glibc", trees / "glibc-2.39")
    require(jump.check.exact_json(symbols) == jump.check.exact_json(mapped), "changed source map")
    rows = [line.split() for line in table.splitlines()]
    for name, row in symbols.items():
        found = [f for f in rows if len(f) == 8 and f[7] == name]
        require(len(found) == 1 and found[0][3] == "FUNC" and found[0][6].isdigit()
                and (int(found[0][1], 16), int(found[0][2])) == (row["address"], row["size"]),
                "wrong debug range for " + name)
    for name, text in exports.items():
        fields = text.split()
        require((int(fields[1], 16), int(fields[2])) == (symbols[name]["address"], symbols[name]["size"]),
                "crossed export " + name)
    return symbols


def lane(out, key, directory, inv, frames, native, cross, report, targets):
    result = out["lanes"][key] = {}
    directory.mkdir()

    def run(filename, tool, *args):
        row = jump.linux.command(out, directory, filename, [checked(out[tool]), *args], directory, jump.ENV)
        require(row["status"] == 0, filename + " failed")
        return checked(row["stdout"]).read_text()

    isa, machine = ISA[key]
    observed, frame = inv["lanes"][key], frames["lanes"][key]
    target = jump.one(r for r in report["targets"] if r["id"] == key)
    source = native if machine == 62 else cross["targets"][key]
    caller, libc = observed["ldo"], observed["libc"]
    evidence = frame["frame_evidence"]
    require(frame["id"] == caller["unit_id"] and frame["claimed_module"] == caller["module"]
            and frame["source"] == caller["source"] and frame["object"] == source["object"]
            and frame["lowering"] == observed["lowering"] == target["lowering"]
            and observed["capture"] == target["capture"] and caller == jump.source_requirements(target, machine),
            "crossed frame or ldo.c")
    raw = jump.one(u for u in target["units"] if u["id"] == frame["id"])
    require(raw["body_independently_checked"] is True and raw["source_inventory"] == frame["source_inventory"]
            and raw["module"] == frame["module"] and raw["claimed_module"] == frame["claimed_module"],
            "wrong independent input")
    coverage = read(frame["lowering"])
    row = jump.one(u for u in coverage["units"] if u["id"] == frame["id"])
    mapping = read(frame["mapped.json"])
    assembly, obj = replay.data(frame["mapped.s"]), replay.data(frame["mapped.o"])
    detail = replay.validate(targets[key], frame, row["nonlocal_control_requirements"],
                             read(raw["source_inventory"]), mapping, assembly, obj,
                             library=read(inv["toolchain"])["tools"]["llvm_library"],
                             require_origins=frames.get("require_frame_origins", False))
    actual = replay.verify_frame_receipt(coverage, frame, mapping, assembly, obj, targets[key],
                                         read(inv["toolchain"]), required=True,
                                         require_buffer=frames.get("require_buffer_candidates", False),
                                         require_layout=frames.get("require_buffer_layout", False),
                                         require_resume=frames.get("require_resume_flow", False),
                                         require_rewind=frames.get("require_rewind", False))
    require(jump.check.exact_json([detail, actual]) == jump.check.exact_json([frame["frame"], evidence]),
            "wrong caller receipt")
    for role, symbol in (("save", "_setjmp"), ("restore", "_longjmp")):
        call = frame["frame"][role]
        require(call["callee"] == symbol and call["signature"] == caller["declarations"][symbol]["signature"],
                "wrong caller ABI for " + symbol)
    checked(frame["object"])
    binary, debug = checked(libc["binary"]), checked(source["debug"])
    if machine == 62:
        require(source["libc"] == libc["binary"] and libc["binary"]["sha256"] == host.LIBC
                and source["build_id"] == libc["build_id"], "wrong host libc")
    else:
        package = source["observed"]["libc"]
        require(package["observed"] == libc["binary"] and checked(package["package"]).read_bytes()
                == binary.read_bytes() and source["ldo"] == caller and package["build_id"] == libc["build_id"],
                "wrong cross libc or caller")
    result.update(isa=isa, libc=libc["binary"], debug=source["debug"], object=frame["object"], frame=evidence)
    elf = run("libc", "readelf", "-W", "-d", "-n", "-V", "--dyn-syms", binary)
    table = run("debug", "readelf", "-W", "-n", "-s", debug)
    for text in (elf, table):
        require(re.findall(r"Build ID: ([0-9a-f]+)", text) == [libc["build_id"]], "wrong build ID")
    exports = jump.symbols(elf, jump.PROFILE[key][1], exports=True)
    require(exports == libc["exports"], "changed exports")
    sites = mapped_symbols(key, source, table, exports, native if machine == 62 else cross, inv)
    data, code = binary.read_bytes(), {}
    bodies = result["bodies"] = {}
    for name, symbol in sites.items():
        # Cancellation has its own implementation and _longjmp has an alias.
        # Neither is a second occurrence on the observed public path.
        if name in {"__libc_siglongjmp", "__libc_longjmp", "__longjmp_cancel"}:
            continue
        start, length = symbol["address"], symbol["size"]
        raw = file_bytes(data, machine, start, length)
        text = run(name, "objdump", "-d", "-j", ".text", "--no-debuginfod", "--debug-file-directory=/dev/null",
                   f"--start-address={start}", f"--stop-address={start + length}", binary)
        code[name] = instructions(text, start, raw, machine)
        bodies[name] = dict(address=start, bytes=length, sha256=hashlib.sha256(raw).hexdigest(),
                            instructions=len(code[name]), source=symbol.get("unit", symbol.get("relative")))
    result["direct"], result["unresolved"] = transfers(machine, sites, code, table)
    probe = observed["probe"]["jmp_buf"]
    result["pairs"] = paired_slots(machine, code, probe)
    matched = buffer_layout(machine, probe, actual)
    if matched is not None:
        result["buffer_layout"] = matched
    checked(libc["binary"])
    checked(source["debug"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("inventory", "frames", "host", "cross", "objdump", "output"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    out = dict(schema="ostadix.lua-hosted-jump-edges/v1", status="FAILED", lanes={}, failures=[], commands=[],
               scope="Static selected ELF transfers and operand pairs only. No path or semantic equivalence.",
               **GATES)
    try:
        for key in ("inventory", "frames", "host", "cross", "objdump"):
            out[key] = pin(getattr(args, key))
        out["readelf"] = pin(shutil.which("readelf", path=jump.ENV["PATH"]))
        out["helpers"] = [pin(__file__), *(pin(mod.__file__) for mod in
                                           (src, host, replay, replay.relocations, jump, jump.lua, jump.linux, jump.check))]
        selected = inputs(out)
        for key in selected[0]["lanes"]:
            try:
                lane(out, key, directory / key, *selected)
            except Exception as exc:
                out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
        keys = ("inventory", "frames", "host", "cross", "objdump", "readelf")
        for record in [*out["helpers"], *(out[k] for k in keys)]:
            checked(record)
        if not out["failures"] and out["lanes"].keys() == ISA.keys():
            out["status"] = "STATIC_OBSERVATIONS"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    (directory / "edges.json").write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps({"status": out["status"], "failures": out["failures"]}))
    return int(out["status"] != "STATIC_OBSERVATIONS")


if __name__ == "__main__":
    sys.exit(main())
