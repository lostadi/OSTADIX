#!/usr/bin/env python3
"""Check original Lua ldo.c jump call sites on every recorded Linux target.

Requires a trusted local Lua report. This checks the caller's code generation.
No jump provider, live frame lifetime, unwind or cross-module transfer is admitted.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import shutil
from pathlib import Path
import sys

SPEC = importlib.util.spec_from_file_location("lua_linux", Path(__file__).with_name("compare_linux.py"))
lua = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lua)
ELF = importlib.util.spec_from_file_location("jump_relocations", Path(__file__).with_name("jump_relocations.py"))
relocations = importlib.util.module_from_spec(ELF)
ELF.loader.exec_module(relocations)
linux, check, require, pin, read_json = lua.linux, lua.check, lua.require, lua.pin, lua.read_json

SCHEMA = "ostadix.lua-jump-frames/v1"
UNMET = [{"obligation": key, "status": "unmet"} for key in (
    "original_provider_implementation_and_recursive_closure",
    "original_jump_buffer_and_saved_state_abi",
    "signal_tls_unwind_and_target_feature_compatibility",
    "live_native_frames_and_rust_o_value_graph_boundary",
    "cross_module_control_and_provider_compatibility",
)]
GATES = dict(provider_qualified=False, library_exposure_admitted=False)
# Pinned ldo.c profile. The allocation includes Lua's previous handler and
# volatile status. Its size is deliberately not interpreted as sizeof(jmp_buf).
LAYOUT = {
    #           lua_longjmp, FP, return address, pointer arg, int result
    "x86_64": (216, "rbp", "rip", "rdi", "rax"),
    "aarch64": (328, "x29", "x30", "x0", "x0"),
    "riscv64": (360, "s0", "ra", "a0", "a0"),
}
SAVE, THROW = "luaD_rawrunprotected", "luaD_throw"
PTR, I32 = dict(kind="pointer", address_space=0), dict(kind="int", bits=32)


def fields(row, **expected):
    for key, value in expected.items():
        require(key in row and check.exact_json(row[key]) == check.exact_json(value), f"unexpected {key}")


def data(item):
    return check.pinned_isa_buffer(item)[1]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def value(index):
    return dict(kind="value", id=index)


def handler(body, ptr, saving):
    """Check the pinned Lua state's handler chain on both branches."""
    entry = body["blocks"][0]
    ins = entry["instructions"]
    field, start = (7, 6) if saving else (2, 0)
    fields(ins[start], result=dict(id=field, ty=ptr))
    address = ins[start]["operation"]
    fields(address, op="gep", base=value(0), inbounds=True)
    fields(address["offset"], kind="int", bits="88")
    fields(ins[start + 1], result=dict(id=field + 1, ty=ptr))
    fields(ins[start + 1]["operation"], op="load", pointer=value(field), alignment=8)
    if saving:
        # The previous handler goes in the first word of the new stack
        # record. Either return path must restore it before lifetime.end.
        fields(ins[3]["operation"], op="lifetime", pointer=value(3), end=False)
        fields(ins[8]["operation"], op="store", pointer=value(3), value=value(8))
        fields(ins[9]["operation"], op="store", pointer=value(field), value=value(3))
        join = body["blocks"][2]["instructions"]
        fields(join[0], result=dict(id=12, ty=ptr))
        fields(join[0]["operation"], op="load", pointer=value(3))
        fields(join[1]["operation"], op="store", pointer=value(field), value=value(12))
        fields(join[4]["operation"], op="lifetime", pointer=value(3), end=True)
    else:
        fields(ins[2]["result"], id=4)
        fields(ins[2]["operation"], op="i_cmp", predicate="eq", lhs=value(3),
               rhs=dict(kind="null", ty=ptr))
        fields(entry["terminator"], op="branch", condition=value(4), on_true=2, on_false=1)


def call(module, original, requirements, arch, saving):
    """Bind the LLVM inventory, verified MIR and raw control requirements."""
    caller, symbol, block, ordinal = (SAVE, "_setjmp", 0, 11) if saving else (THROW, "_longjmp", 1, 3)
    (ci, body), = [(i, f) for i, f in enumerate(module["functions"]) if f["name"] == caller]
    (di, decl), = [(i, f) for i, f in enumerate(module["functions"]) if f["name"] == symbol]
    site = dict(caller_function_index=ci, block=block, instruction=ordinal)
    effect = dict(returns_twice=saving)
    ext = ["signext"] if arch == "riscv64" else []
    attributes = dict(params=[[]] if saving else [[], ext], result=ext if saving else [])
    kind = dict(kind="function", variadic=False, params=[PTR] if saving else [PTR, I32],
                result=I32 if saving else dict(kind="void"))
    canonical = dict(kind, abi="c", param_attributes=attributes["params"],
                     result_attributes=attributes["result"], return_storage=None)
    args = [value(9)] if saving else [value(6), dict(kind="int", type=I32, bits="1")]
    result_id = 10 if saving else None
    source = original["functions"][caller]
    direct, = [c for c in source["direct_call_sites"] if c["callee"] == symbol]
    control, = [c for c in source["control_call_sites"] if c["callee"].get("name") == symbol]
    fields(original["functions"][symbol], defined=False, linkage="external", type=kind,
           calling_convention=0, control_effects=effect, extension_attributes=attributes)
    fields(direct, block=block, source_instruction=ordinal, kind="call", type=kind, arg_types=kind["params"],
           args=args, result_id=result_id, calling_convention=0, extension_attributes=attributes)
    fields(control, op="call", block=block, args=args, result_id=result_id, result_type=kind["result"],
           control_effects=effect, callee=dict(kind="symbol", name=symbol, type=PTR))

    types = module["types"]
    ptr, integer = types.index(PTR), types.index(I32)
    signature = dict(params=[types.index(t) for t in kind["params"]], result=types.index(kind["result"]),
                     variadic=False, abi="c", param_attributes=attributes["params"],
                     result_attributes=attributes["result"], return_storage=None)
    operand = dict(kind="symbol", name=symbol, ty=ptr)
    operands = [value(9)] if saving else [value(6), dict(kind="int", ty=integer, bits="1")]
    result = dict(id=10, ty=integer) if saving else None
    handler(body, ptr, saving)
    fields(decl, linkage="external", signature=signature, entry=None, blocks=[])
    fields(body["blocks"][block], id=block)
    instructions = body["blocks"][block]["instructions"]
    ins = instructions[ordinal]
    fields(ins, result=result)
    fields(ins["operation"], op="call", signature=signature, callee=operand, args=operands)
    for raw in (decl, ins["operation"]):
        fields(raw.get("control_effects", {"returns_twice": False}), **effect)
    fields(instructions[ordinal - 1], result=dict(id=operands[0]["id"], ty=ptr))
    buffer = instructions[ordinal - 1]["operation"]
    fields(buffer, op="gep", base=value(3), inbounds=True)
    fields(buffer["offset"], kind="int", bits="8")
    # Lua writes a byte in the enclosing structure before the transfer. The
    # branch on the resumed result must join the same volatile status load.
    status, offset = (6, 4) if saving else (5, 0)
    fields(instructions[offset], result=dict(id=status, ty=ptr))
    address = instructions[offset]["operation"]
    fields(address, op="gep", base=value(3), inbounds=True)
    fields(address["offset"], kind="int", bits=str(LAYOUT[arch][0] - 8))
    initial = dict(kind="int", ty=types.index(dict(kind="int", bits=8)), bits="0")
    fields(instructions[offset + 1]["operation"], op="store", volatile=True,
           pointer=value(status), value=initial if saving else value(1))
    if saving:
        fields(instructions[ordinal + 1]["operation"], op="i_cmp", predicate="eq", lhs=value(10),
               rhs=dict(kind="int", ty=integer, bits="0"))
        fields(body["blocks"][0]["terminator"], op="branch", condition=value(11), on_true=1, on_false=2)
        fields(body["blocks"][1]["terminator"], op="jump", target=2)
        read = body["blocks"][2]["instructions"][3]
        fields(read["operation"], op="load", volatile=True, pointer=value(status))
        fields(body["blocks"][2]["terminator"], op="return", value=value(read["result"]["id"]))
    else:
        fields(body["blocks"][block]["terminator"], op="unreachable")

    functions = requirements["functions"]
    fields(functions[di], function_index=di, symbol=symbol, definition_present=False,
           raw_declaration_effects=effect, canonical_signature=canonical, source_abi=decl["source_abi"])
    fields(functions[ci], function_index=ci, symbol=caller, definition_present=True)
    claim, = [c for c in functions[ci]["call_sites"] if c["callee"].get("symbol") == symbol]
    fields(claim, site=dict(site, kind="call"), original_arguments=operands, original_callee_operand=operand,
           callee=dict(kind="direct_function", symbol=symbol, function_index=di, definition_present=False),
           canonical_signature=canonical, raw_direct_declaration_effects=effect, raw_site_effects=effect,
           same_module_effective_returns_twice=saving)
    if saving:
        provider, = requirements["returns_twice_provider_requirements"]
        fields(provider, symbol=symbol, function_index=di, original_definition_present=False, status="unmet",
               effective_local_sites=[claim["site"]], canonical_signature=canonical, raw_declaration_effects=effect)
    else:
        fields(claim, nonlocal_call_abi_plan=None)
    return site, body, claim, dict(callee=symbol, callee_function_index=di, declaration_effects=effect,
                                  call_effects=effect, signature=signature, arguments=operands, result=result)


def check_layout(arch, module, body, claim, frame, site):
    size, fp, ra, arg, ret = LAYOUT[arch]
    ptr = module["types"].index(PTR)
    fields(body["blocks"][0]["instructions"][0], result=dict(id=3, ty=ptr),
           operation=dict(op="alloca", size=size, alignment=8))
    # Account for every scalar SSA slot, including incoming parameters. Check
    # the *entire* disjoint layout rather than only the result and argument.
    values = body["params"] + [i["result"] for b in body["blocks"] for i in b["instructions"] if i["result"]]
    regions = []
    for index, item in enumerate(values):
        fields(item, id=index)
        ty = module["types"][item["ty"]]
        width = 64 if ty == PTR else ty["bits"]
        offset = -8 * (index + 1)
        chunk = dict(leaf=0, bit_offset=0, value_bits=width, offset_from_fp=offset, storage_bytes=8)
        regions.append(dict(role="ssa_spill", value=index, ty=item["ty"], offset_from_fp=offset,
                            bytes=8, alignment=8, chunks=[chunk]))
    total = len(values) * 8 + size
    regions.append(dict(role="fixed_original_alloca", value=3, ty=ptr, offset_from_fp=-total,
                        bytes=size, alignment=8, chunks=[]))
    fixed = (total + 15) & ~15
    saved = [dict(register=r, offset_from_fp=i * 8, bytes=8) for i, r in enumerate([fp, ra])]
    fields(frame, function=SAVE, signature=body["signature"], source_abi=body["source_abi"],
           declaration_effects=dict(returns_twice=False), frame_pointer=fp, stack_pointer="rsp" if fp == "rbp" else "sp",
           saved_frame_registers=saved, entry_sp_from_fp=8 if fp == "rbp" else 16, incoming_stack_base=16,
           regions=regions, stack_alignment=16, fixed_frame_bytes=fixed, steady_sp_from_fp=-fixed)
    fields(site, continuation_sp_from_fp=-fixed, outgoing_stack_bytes=0, stack_restore_after_resume=True,
           result_capture_after_resume=True)
    rv = arch == "riscv64"
    common = dict(leaf=0, offset=0, bit_offset=0, nan_box=False)
    common["class"] = "General"
    pointer = dict(common, param=0, ty=ptr, location=dict(Register=arg),
                   extension="None", location_bits=64, value_bits=64)
    result = dict(common, param=None, ty=module["types"].index(I32), location=dict(Register=ret),
                  extension="Sign" if rv else "None", location_bits=64 if rv else 32, value_bits=32)
    plan = dict(args=[pointer], results=[result], storage=None, stack_bytes=0, stack_alignment=16, variadic=None)
    fields(site, abi_plan=plan)
    canonical = dict(plan, args=[dict(pointer, ty=PTR)], results=[dict(result, ty=I32)])
    fields(claim, nonlocal_call_abi_plan=dict(status="planned", canonical_transport=canonical))
    registers, extension, bits = {
        "x86_64": (("rdi", "rsi", "rdx"), "None", 8),
        "aarch64": (("x0", "x1", "x2"), "Any", 32),
        "riscv64": (("a0", "a1", "a2"), "Zero", 64),
    }[arch]
    params = [dict(pointer, param=i, location=dict(Register=r)) for i, r in enumerate(registers)]
    status = dict(result, ty=module["types"].index(dict(kind="int", bits=8)), extension=extension,
                  location_bits=bits, value_bits=8)
    fields(frame, entry_abi_plan=dict(plan, args=params, results=[status]))
    return fixed


def check_assembly(arch, assembly, sites, save, throw, site, fixed):
    def span(caller, location, kind="instruction"):
        index = location["caller_function_index"]
        part, = [s for s in sites if s["function_index"] == index and s["kind"] == kind
                 and s["block"] == location.get("block") and s["instruction"] == location.get("instruction")]
        fields(part, function=caller)
        lo, hi = part["assembly_start"], part["assembly_end"]
        require(0 <= lo < hi <= len(assembly), "invalid mapped instruction range")
        return lo, assembly[lo:hi]

    # Exact emitted instruction sequences for the selected compiler profile.
    # Check both call transports, including the ordinary restore call whose
    # declaration has no returns_twice effect and no nonlocal frame record.
    if arch == "x86_64":
        prefix, adjust = ["push rbp", "mov rbp, rsp", f"mov r11, {fixed}"], "sub rsp, r11"
        load = "mov rax, qword ptr [rbp + -{}]\n  mov rdi, rax"
        capture = "mov rax, rax\n  mov eax, eax\n  mov qword ptr [rbp + -88], rax"
        one = "mov rax, 1\n  mov eax, eax\n  mov eax, eax\n  mov rsi, rax"
    elif arch == "aarch64":
        prefix, adjust = ["stp x29, x30, [sp, #-16]!", "mov x29, sp", f"movz x17, #{fixed}"], "sub sp, sp, x17"
        load = "ldur x9, [x29, #-{}]\n  mov x0, x9"
        capture = "mov x9, x0\n  ubfx x9, x9, #0, #32\n  stur x9, [x29, #-88]"
        one = "movz x9, #1\n  ubfx x9, x9, #0, #32\n  ubfx x9, x9, #0, #32\n  mov x1, x9"
    else:
        prefix = ["addi sp, sp, -16", "sd ra, 8(sp)", "sd s0, 0(sp)", "mv s0, sp", f"li ra, {fixed}"]
        adjust = "sub sp, sp, ra"
        load = "ld t0, -{}(s0)\n  mv a0, t0"
        capture = "mv t0, a0\n  slli t0, t0, 32\n  srli t0, t0, 32\n  sd t0, -88(s0)"
        one = "li t0, 1\n  slli t0, t0, 32\n  srli t0, t0, 32\n  slli t0, t0, 32\n  srai t0, t0, 32\n  mv a1, t0"
    ci = save["caller_function_index"]
    _, prologue = span(SAVE, dict(caller_function_index=ci), "function_prologue")
    instructions = [s.strip() for s in prologue.decode().splitlines() if s.startswith("  ") and not s.strip().startswith(".")]
    require(instructions[:len(prefix)] == prefix and adjust in instructions, "frame prologue differs")
    op = "bl" if arch == "aarch64" else "call"
    label = f".Locore_native_0_{ci}_nonlocal_b0_i11"
    start, emitted = span(SAVE, save)
    setup, invoke, resume = f"  {load.format(80)}\n", f"  {op} _setjmp\n", f"{label}:\n"
    require(emitted == f"{setup}{invoke}{resume}  {capture}\n".encode(), "save transport differs")
    call_start = start + len(setup)
    call_end = call_start + len(invoke)
    fields(site, call_assembly_start=call_start, call_assembly_end=call_end, resume_label=label,
           resume_assembly_start=call_end, resume_assembly_end=call_end + len(resume))
    _, emitted = span(THROW, throw)
    require(emitted == f"  {load.format(56)}\n  {one}\n  {op} _longjmp\n".encode(), "restore transport differs")


def decoder_argv(arch, lane, library):
    obj = lane["mapped.o"]
    return [str(Path(sys.executable).resolve()), "-IB", str(Path(relocations.__file__).resolve()),
            "--decode-trusted", arch, library["path"], library["sha256"], obj["path"], obj["sha256"]]


def validate(target, lane, requirements, original, witness, assembly, obj, *, library):
    arch = linux.ROUTES[target["id"]][1]
    raw = data(lane["claimed_module"])
    require(raw == data(lane["module"]), "independently readmitted module differs")
    module = check.unique_json(raw)
    fields(module, target=target["native_target"])
    fields(witness, format="ocore-native-artifact-map-v1", module_file_sha256=digest(raw),
           artifact_kind="object", artifact_bytes=len(obj), artifact_sha256=digest(obj))
    require(witness["native_module_json"].encode() == raw, "map embeds a different module")
    # The native verifier hashes the supplied object. An internally consistent
    # replacement must still agree byte-for-byte with both original emissions.
    require(obj == data(lane["object"]) == data(lane["fresh_owned_diagnostic_object"]), "ELF bytes differ")
    source_hash = module["provenance"]["input_sha256"]
    fields(original, source=lane["original_llvm"])
    fields(original["source"], sha256=source_hash)
    fields(requirements, schema="ocore-native-control-requirements-v1", unit_id=lane["id"],
           module_file_sha256=digest(raw), input_sha256=source_hash, source_target=module["target"],
           has_nonlocal_effects=True, unmet=UNMET, rust_ovalue_boundary_qualified=False,
           frame_or_assembly_proof_included=False, **GATES)
    compact = json.dumps(module, ensure_ascii=False, separators=(",", ":")).encode()
    shared = dict(target=target["target"], input_sha256=source_hash, module_sha256=digest(compact),
                  assembly_sha256=digest(assembly), assembly_bytes=len(assembly))
    fields(witness["assembly"], format="ocore-native-assembly-map-v1", **shared)
    control = witness["nonlocal_control"]
    fields(control, format="ocore-native-nonlocal-frame-v1", source_target=module["target"],
           has_nonlocal_effects=True, **shared, **GATES)
    save, body, claim, expected = call(module, original, requirements, arch, True)
    throw, _, _, restore = call(module, original, requirements, arch, False)
    frame, = control["functions"]
    site, = frame["call_sites"]
    fields(frame, function_index=save["caller_function_index"])
    fields(site, block=save["block"], instruction=save["instruction"], **expected)
    provider, = control["original_provider_obligations"]
    di = expected["callee_function_index"]
    fields(provider, symbol="_setjmp", function_index=di, original_definition_present=False,
           declaration_effects=expected["declaration_effects"], signature=expected["signature"],
           source_abi=module["functions"][di]["source_abi"], effective_sites=[save], **GATES)
    require(provider["required_context"], "missing original provider obligations")
    fixed = check_layout(arch, module, body, claim, frame, site)
    check_assembly(arch, assembly, witness["assembly"]["sites"], save, throw, site, fixed)
    calls = relocations.inspect(arch, obj)
    decoder = lane["decoder"]
    directory = Path(lane["mapped.o"]["path"]).parent
    fields(decoder, argv=decoder_argv(arch, lane, library), cwd=str(directory), environment=linux.hosted.ENV, status=0)
    for key in ("stdout", "stderr"):
        fields(decoder[key], path=str(directory / ("decode." + key)))
    require(not data(decoder["stderr"]), "LLVM disassembler emitted diagnostics")
    receipt = read_json(decoder["stdout"])
    fields(receipt, arch=arch, library_sha256=library["sha256"], object_sha256=digest(obj))
    relocations.boundaries(arch, calls, receipt["instructions"])
    return dict(save=dict(save, **expected), restore=dict(throw, **restore), fixed_frame_bytes=fixed,
                object_calls=calls,
                continuation_sp_from_fp=-fixed, resume_label=site["resume_label"], abi_plan=site["abi_plan"],
                required_context=provider["required_context"], unmet=UNMET, **GATES)


FRAME_SCHEMA = "ocore-native-nonlocal-frame-evidence-v1"


def verify_frame_receipt(coverage, lane, witness, assembly, obj, target, config, *, required):
    """Join the recorded olangc result with the independent ocorec remap.

    The verified Lua profile has just one affected object (ldo.c). Reproduce
    the exact expected fields from the selected files and toolchain. Never
    dispatch a saved command or use a recorded input path as authority.
    """
    fields(coverage, schema="ocore-runtime-lowering-v1", output_kind="obj", requested_target=target["target"])
    rows = coverage["units"]
    affected = [u["id"] for u in rows if u["nonlocal_control_requirements"]["has_nonlocal_effects"] is True]
    owners = [u["id"] for u in rows if "nonlocal_frame_evidence" in u]
    require(affected == [lane["id"]], "unexpected nonlocal Lua units")
    unit, = [u for u in rows if u["id"] == lane["id"]]
    fields(unit, verified=True, lowered=False, object=lane["object"])
    if "nonlocal_frame_evidence_schema" not in coverage:
        require(not required and not owners and "independent_object_reproduction" not in unit,
                "missing nonlocal frame evidence schema")
        return dict(status="LEGACY_DIAGNOSTIC_ONLY", schema=None, **GATES)
    fields(coverage, nonlocal_frame_evidence_schema=FRAME_SCHEMA, provider_admission_complete=False,
           unit_lowering_complete=False, lowering_complete=False, symbol_closure_complete=False,
           dependency_closure_complete=False, native_module_dependency_closure_complete=False,
           module_set_complete=False, artifact_complete=False, link_performed=False,
           runtime_complete=False, native_execution_qualified=False)
    inventory = coverage["nonlocal_control_inventory"]
    fields(inventory, source_inventory_complete=True, provider_admission_complete=False,
           provider_qualified=False, control_closure_complete=False, admitted=False)
    fields(inventory["exposure"], complete=False, admitted=False)
    require(owners == affected and "independent_object_reproduction" in unit,
            "missing or crossed nonlocal frame evidence")

    raw = witness["native_module_json"].encode()
    module = check.unique_json(raw)
    module_sha, obj_sha = digest(raw), digest(obj)
    fields(unit["input"], sha256=module["provenance"]["input_sha256"])
    base = Path(lane["object"]["path"]).parent
    fields(lane["object"], path=str(base / "module.o"), bytes=len(obj), sha256=obj_sha)
    fields(lane["claimed_module"], path=str(base / "module.native-ir.json"), bytes=len(raw), sha256=module_sha)
    fields(unit["module"], path=lane["claimed_module"]["path"], sha256=module_sha,
           provenance=module["provenance"], target=target["native_target"])
    frame = dict(schema=FRAME_SCHEMA, unit_id=lane["id"], module_file_sha256=module_sha,
                 object_sha256=obj_sha, object_bytes=len(obj), report=witness["nonlocal_control"],
                 rust_ovalue_boundary_qualified=False, control_closure_complete=False,
                 runtime_accepted=False, **GATES)
    fields(unit, nonlocal_frame_evidence=frame)

    receipt = unit["independent_object_reproduction"]
    folder = Path(receipt["evidence_directory"])
    require(folder.parent == base / "object-reproduction"
            and re.fullmatch(r"attempt-[0-9]+-[0-9]+-[0-9]+", folder.name)
            and folder.resolve(strict=True) == folder, "crossed object reproduction directory")

    def retained(name):
        path = folder / name
        require(path.is_file() and path.resolve(strict=True) == path, f"missing or redirected {name}")
        return path.read_bytes()

    def observed(name, expected):
        require(retained(name) == expected, f"reproduced {name} differs")
        sha = digest(expected)
        return dict(path=str(folder / name), expected_sha256=sha, observed_sha256=sha,
                    expected_bytes=len(expected), observed_bytes=len(expected), read_error=None,
                    exact_match=True, retained_mismatch=None)

    snapshot = dict(module=observed("module.native.json", raw), assembly=observed("module.s", assembly))
    require(retained("module.o") == obj, "reproduced module.o differs")
    # Both object inventory and frame collection re-verify the inputs.
    verifies = list(folder.glob("inputs-verify-*"))
    serial = int(folder.name.rsplit("-", 1)[1])
    sequences = {int(m[1]) for path in verifies
                 if (m := re.fullmatch(r"inputs-verify-[0-9]+-([0-9]+)\.json", path.name))}
    require(len(sequences) == len(verifies) >= 2 and min(sequences) > serial,
            "missing or malformed verification observations")
    for name in ["inputs-before.json", "inputs-after.json", *(p.name for p in verifies)]:
        require(check.exact_json(check.unique_json(retained(name))) == check.exact_json(snapshot),
                f"wrong observations in {name}")

    env = dict(linux.hosted.ENV, **config["environment"])
    clang = shutil.which("clang", path=env["PATH"])
    compiler = config["tools"][target["frontend_tools"]["--native-runtime-cc"]]
    require(clang and str(Path(clang).resolve(strict=True)) == compiler["path"], "wrong selected assembler")
    abi = ["-march=rv64gc", "-mabi=lp64d"] if target["id"] == "riscv64-lp64d" else []
    asm, output = str(folder / "module.s"), str(folder / "module.o")
    argv = [clang, "-target", target["target"] + "-elf", "-ffreestanding", "-fno-stack-protector",
            "-c", "-x", "assembler", *abi, asm, "-o", output]
    environment = {k: {"Unix": list(env[k].encode())} if k in env else None for k in ("PATH", "LD_LIBRARY_PATH")}
    common = dict(module_sha256=module_sha, target=target["target"], frontend_target_and_profiles=module["target"],
                  semantics=module["semantics"], assembly_sha256=digest(assembly), supplied_object_sha256=obj_sha,
                  assembler_selection_policy="ocore-driver-which-clang-v1", assembler_invoked=clang,
                  assembler_resolved=compiler["path"], assembler_sha256=compiler["sha256"], argv=argv,
                  cwd=str(Path(lane["lowering"]["path"]).parents[2]), evidence_directory=str(folder),
                  inputs_before=snapshot, **environment,
                  input_file_guard_scope="full-byte observations; no sealed-file or TOCTOU protection")
    invocation = dict(common, format="ocore-independent-object-invocation-v1",
                      module_path=snapshot["module"]["path"], assembly_path=asm, object_path=output)
    require(check.exact_json(check.unique_json(retained("invocation.json"))) == check.exact_json(invocation),
            "object reproduction invocation differs")
    expected = dict(common, format="ocore-independent-object-reproduction-v1", assembly_map=witness["assembly"],
                    status=0, assembler_stable=True, stdout_sha256=digest(retained("stdout")),
                    stderr_sha256=digest(retained("stderr")), reproduced_object_sha256=obj_sha,
                    exact_byte_identity=True, inputs_after=snapshot, input_files_match_verified_bytes=True,
                    assembler_correctness_qualified=False, assembler_shared_library_closure_qualified=False,
                    native_execution_qualified=False)
    fields(unit, independent_object_reproduction=expected)
    payload = retained("receipt.json")
    require(check.exact_json(check.unique_json(payload)) == check.exact_json(expected),
            "retained object receipt differs")
    return dict(status="REPRODUCED_FRAME_MATCH", schema=FRAME_SCHEMA,
                frame_sha256=digest(check.exact_json(frame)), receipt_sha256=digest(payload),
                verification_observations=len(verifies), **GATES)


def run_lane(result, out, report, config, target):
    name = target["id"]
    directory = out / name
    directory.mkdir()
    inputs = lua.inputs(result["report"], target, config["tools"])
    obj, = [o["object"] for o in inputs["objects"] if o["source"] == "ldo.c"]
    row, = [r for r in report["targets"] if r["id"] == name]
    coverage = read_json(row["lowering"])
    unit, = [u for u in coverage["units"] if u["object"] == obj]
    ev, = [e for e in row["units"] if e["id"] == unit["id"]]
    require(unit["verified"] is True and unit["lowered"] is False and ev["body_independently_checked"] is True
            and {"_setjmp", "_longjmp"} <= set(unit["object_inventory"]["undefined_symbols"]),
            "expected verified ldo.c body with unresolved jump providers")
    lane = result["lanes"][name] = {k: ev[k] for k in ("id", "claimed_module", "module", "source_inventory",
                                                        "fresh_owned_diagnostic_object")}
    lane.update(object=obj, original_llvm=ev["import_snapshot"]["original_llvm"], lowering=row["lowering"],
                failure=unit["failure"], source=unit["source_action_contract"]["original_unit"]["source"])
    require(Path(check.checked(lane["source"])["path"]).name == "ldo.c"
            and lane["claimed_module"] == pin(Path(obj["path"]).with_name("module.native-ir.json")),
            "crossed ldo.c source or module")
    argv = [config["tools"]["ocorec"]["path"], lane["claimed_module"]["path"],
            "--input-kind", "native-ir", "--target", target["target"]]
    env = dict(linux.hosted.ENV, **config["environment"])

    def run(tag, args, expected=0):
        log = linux.command(result, directory, tag, [*argv, *args], directory, env)
        require(log["status"] == expected, f"{tag} exited {log['status']}, expected {expected}")
        return log

    run("emit", ["--emit", "obj", "-o", "mapped.o", "--keep-asm", "--native-map", "mapped.json"])
    for filename in ("mapped.json", "mapped.s", "mapped.o"):
        lane[filename] = pin(directory / filename)
    args = ["--map-assembly", "mapped.s", "--map-artifact", "mapped.o"]
    run("verify", ["--verify-native-map", "mapped.json", *args])
    witness = read_json(lane["mapped.json"])
    assembly, artifact = data(lane["mapped.s"]), data(lane["mapped.o"])
    # Only the trusted frame producer dispatches the pinned LLVM disassembler.
    # Offline consumers recheck this record without loading any shared library.
    library = check.checked(config["tools"]["llvm_library"])
    arch = linux.ROUTES[name][1]
    lane["decoder"] = linux.command(result, directory, "decode", decoder_argv(arch, lane, library),
                                     directory, linux.hosted.ENV)
    check.checked(library)
    require(lane["decoder"]["status"] == 0, "LLVM disassembly failed, see decode.stderr")
    lane["frame"] = validate(target, lane, unit["nonlocal_control_requirements"], read_json(ev["source_inventory"]),
                             witness, assembly, artifact, library=library)
    lane["frame_evidence"] = verify_frame_receipt(coverage, lane, witness, assembly, artifact, target, config,
                                                   required=result["require_frame_receipt"])
    witness["nonlocal_control"]["functions"][0]["call_sites"][0]["result_capture_after_resume"] = False
    (directory / "bad.json").write_text(json.dumps(witness))
    lane["bad.json"] = pin(directory / "bad.json")
    bad = run("reject", ["--verify-native-map", "bad.json", *args], 1)
    require(b"nonlocal report" in data(bad["stderr"]), "wrong verifier rejection")
    for item in lane.values():
        if isinstance(item, dict) and "sha256" in item:
            check.checked(item)


def compare(result, out):
    report = read_json(result["report"])
    require(report["tools_stable"] is True and report["isa_inputs_stable"] is True and report["finished_epoch"]
            and report["profile"] == pin(lua.PROFILE), "requires a finalized Lua report")
    targets = linux.check_catalog(report, read_json(report["profile"]))
    require(sorted(r["id"] for r in report["targets"]) == sorted(targets), "unexpected target inventory")
    config = read_json(report["toolchain"])
    require(config["tools"] == report["tools_before"] and set(config["environment"]) <= {"PATH", "LD_LIBRARY_PATH"},
            "wrong toolchain or environment")
    result["toolchain"] = report["toolchain"]
    result["sysroot"] = linux.linux.verify_sysroot(config)
    result["helpers"] = [pin(p) for p in (__file__, relocations.__file__, sys.executable, lua.__file__,
                                          linux.__file__, linux.linux.__file__, linux.hosted.__file__, check.__file__, check.OBJECT_ROUTING,
                                          linux.isa.__file__, linux.REGISTRY)]
    pins = [result["report"], report["profile"], report["toolchain"], *result["helpers"], *config["tools"].values()]
    for item in pins:
        check.checked(item)
    for name, target in targets.items():
        try:
            run_lane(result, out, report, config, target)
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    for item in pins:
        check.checked(item)
    for lane in result["lanes"].values():
        if "decoder" in lane:
            for key in ("stdout", "stderr"):
                check.checked(lane["decoder"][key])
    linux.linux.verify_sysroot(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--require-frame-receipt", action="store_true",
                        help="require verified olangc object and frame evidence on every target, refusing legacy runs")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = dict(require_frame_receipt=args.require_frame_receipt, schema=SCHEMA, status="FAILED", report=pin(args.report), commands=[], lanes={}, failures=[],
                  runtime_accepted=False, native_execution_qualified=False, all_isa_identity_qualified=False,
                  provider_closure=False, unwind_qualified=False, cross_module_control_admitted=False,
                  rust_ovalue_boundary_qualified=False, unmet=UNMET, **GATES)
    try:
        compare(result, out)
        if not result["failures"]:
            states = {lane["frame_evidence"]["status"] for lane in result["lanes"].values()}
            require(len(states) == 1, "mixed or missing frame evidence versions")
            result["frame_evidence_status"] = states.pop()
            result["status"] = "FRAMES_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "frames.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"],
                      "frame_evidence_status": result.get("frame_evidence_status")}))
    return int(result["status"] != "FRAMES_MATCH")


if __name__ == "__main__":
    sys.exit(main())
