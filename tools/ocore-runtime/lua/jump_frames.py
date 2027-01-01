#!/usr/bin/env python3
"""Check original Lua ldo.c jump call sites on every recorded Linux target.

Use the same checkout that created the trusted Lua report. This checks the caller's code generation.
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
SAVE, THROW, REWIND = "luaD_rawrunprotected", "luaD_throw", "luaD_throwbaselevel"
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


def unconstrained(body):
    # An empty list of target constraints is omitted by the MIR serializer.
    # A constraint with an empty set of callees is a different claim.
    fields(body, alignment=0)
    require(body.get("call_target_constraints", []) == [], "unexpected call_target_constraints")


def noreturn_fields(module):
    # A retained pre-change import explicitly recorded this erasure. Do not
    # silently treat an absent attribute in a current import as legacy.
    old = "_longjmp: attribute index 4294967295: erased optimization assumption noreturn=0"
    if old in module["provenance"]["refinements"]:
        return {}
    return dict(control_effects=dict(returns_twice=False, noreturn=True))


def buffer_layout(body, types, arch, original=None, *, required=False):
    """Require the pinned caller's nested types before measuring the saved object."""
    operation = body["blocks"][0]["instructions"][0]["operation"]
    typed = "source_layout" in operation
    if original is not None:
        require(("nonlocal_allocas" in original) == typed, "crossed source and MIR buffer layout")
    if not typed:
        require(not required, "missing typed buffer layout")
        return {}

    # The source record is {previous, jmp_buf[1], status}. In all three
    # LP64 ABIs the saved registers and sigset contain eight-byte words.
    def array(length, element):
        return dict(kind="array", len=length, element=element)

    def record(*fields):
        return dict(kind="struct", packed=False, fields=list(fields))

    wide = dict(kind="int", bits=64)
    if arch == "riscv64":
        # ra, s0..s11, sp and fs0..fs11
        registers = array(1, record(wide, array(12, wide), wide, array(12, dict(kind="float", bits=64))))
        words = 1 + 12 + 1 + 12
    else:
        words = {"x86_64": 8, "aarch64": 22}[arch]
        registers = array(words, wide)
    mask = record(array(16, wide))
    environment = record(registers, I32, mask)
    outer = record(PTR, array(1, environment), dict(kind="int", bits=8))
    machine = words * 8
    # Four bytes of padding follow the i32 flag to align the saved mask.
    mask_offset, mask_bytes = machine + 8, 16 * 8
    extent = mask_offset + mask_bytes
    size = 8 + extent + 8
    require(size == LAYOUT[arch][0], "unexpected typed record extent")
    if original is not None:
        fields(original, nonlocal_allocas=[dict(block=0, result_id=3, element=outer,
                                                count=1, size=size, alignment=8)])

    def match(index, shape):
        require(type(index) is int and 0 <= index < len(types), "invalid buffer type index")
        ty = types[index]
        if shape["kind"] == "array":
            require("element" in ty, "missing buffer array")
            match(ty["element"], shape["element"])
            shape = dict(shape, element=ty["element"])
        elif shape["kind"] == "struct":
            ids = ty.get("fields")
            require(isinstance(ids, list) and len(ids) == len(shape["fields"]), "unexpected buffer fields")
            for child, field in zip(ids, shape["fields"], strict=True):
                match(child, field)
            shape = dict(shape, fields=ids)
        require(check.exact_json(ty) == check.exact_json(shape), "unexpected buffer type")

    claim = operation["source_layout"]
    require(isinstance(claim, dict) and set(claim) == {"count", "element"}, "invalid buffer layout")
    fields(claim, count=1)
    match(claim["element"], outer)
    fields(operation, op="alloca", alignment=8, size=size)
    return dict(buffer_layout=dict(bytes=extent, alignment=8, machine_bytes=machine,
                                   mask_flag_offset=machine, mask_offset=mask_offset, mask_bytes=mask_bytes))


def handler(body, types, arch, saving, terminal, original=None):
    """Match the pinned caller's complete typed CFG, including the null fallback.

    Equality of static address expressions does not identify the live handler
    at run time. In particular the callback can change the handler chain.
    """
    # Resolve local type IDs without accepting False as address space zero.
    encoded = [check.exact_json(t) for t in types]
    ptr, void, bit, byte, word, wide = [
        encoded.index(check.exact_json(t)) for t in
        (PTR, dict(kind="void"), dict(kind="int", bits=1), dict(kind="int", bits=8), I32,
         dict(kind="int", bits=64))]

    def extension(ty):
        if ty == byte and arch in ("riscv64", "x86_64"):
            return ["zeroext"]
        if ty == word and arch == "riscv64":
            return ["signext"]
        return []

    def signature(result, *params):
        return dict(params=list(params), result=result, abi="c", variadic=False, return_storage=None,
                    param_attributes=[extension(t) for t in params], result_attributes=extension(result))

    def ins(index, ty, op, **arguments):
        result = None if ty == void else dict(id=index, ty=ty)
        return dict(result=result, operation=dict(op=op, **arguments))

    def gep(index, base, offset):
        # Negative offsets in the downward stack reads are unsigned i64 bits.
        return ins(index, ptr, "gep", base=value(base), inbounds=True,
                   offset=dict(kind="int", ty=wide, bits=str(offset % (1 << 64))))

    def load(index, address, ty=ptr, volatile=False):
        return ins(index, ty, "load", pointer=value(address), alignment=8, volatile=volatile)

    def store(address, operand, alignment=8, volatile=False):
        return ins(None, void, "store", pointer=value(address), value=operand,
                   alignment=alignment, volatile=volatile)

    def call_ins(index, callee, sig, *args, **effects):
        target = dict(kind="symbol", name=callee, ty=ptr) if isinstance(callee, str) else value(callee)
        return ins(index, sig["result"], "call", callee=target, signature=sig, args=list(args), **effects)

    def equal(index, lhs, rhs):
        return ins(index, bit, "i_cmp", predicate="eq", lhs=value(lhs), rhs=rhs)

    def branch(condition, yes, no):
        return dict(op="branch", condition=value(condition), on_true=yes, on_false=no)

    def block(index, instructions, terminator):
        return dict(id=index, instructions=instructions, terminator=terminator)

    size = LAYOUT[arch][0]
    status = size - 8
    handler_field = 88
    if saving:
        # Save nCcalls and the previous handler, publish the record, then
        # on either return path restore both before reading the status.
        layout = {}
        if buffer_layout(body, types, arch, original):
            layout["source_layout"] = body["blocks"][0]["instructions"][0]["operation"]["source_layout"]
        sig = signature(byte, ptr, ptr, ptr)
        blocks = [
            block(0, [
                ins(3, ptr, "alloca", size=size, alignment=8, **layout),
                gep(4, 0, 176), load(5, 4, word),
                ins(None, void, "lifetime", pointer=value(3), end=False),
                gep(6, 3, status), store(6, dict(kind="int", ty=byte, bits="0"), volatile=True),
                gep(7, 0, handler_field), load(8, 7), store(3, value(8)), store(7, value(3)),
                gep(9, 3, 8),
                call_ins(10, "_setjmp", signature(word, ptr), value(9), control_effects=dict(returns_twice=True)),
                equal(11, 10, dict(kind="int", ty=word, bits="0")),
            ], branch(11, 1, 2)),
            block(1, [call_ins(None, 1, signature(void, ptr, ptr), value(0), value(2))], dict(op="jump", target=2)),
            block(2, [
                load(12, 3), store(7, value(12)), store(4, value(5)), load(13, 6, byte, volatile=True),
                ins(None, void, "lifetime", pointer=value(3), end=True),
            ], dict(op="return", value=value(13))),
        ]
    else:
        sig = signature(void, ptr, byte)
        null = dict(kind="null", ty=ptr)
        stop = dict(op="unreachable")
        main = 1416  # main thread inside the pinned global_State layout
        blocks = [
            block(0, [gep(2, 0, handler_field), load(3, 2), equal(4, 3, null)], branch(4, 2, 1)),
            block(1, [
                gep(5, 3, status), store(5, value(1), volatile=True), gep(6, 3, 8),
                call_ins(None, "_longjmp", signature(void, ptr, word), value(6),
                         dict(kind="int", ty=word, bits="1"), **terminal),
            ], stop),
            # Null handler: reset this thread. If the main thread has a
            # handler, copy the error object to its stack and rethrow there.
            block(2, [
                gep(7, 0, 24), load(8, 7),
                call_ins(9, "luaE_resetthread", signature(byte, ptr, byte), value(0), value(1)),
                gep(10, 0, 11), store(10, value(9), alignment=1),
                gep(11, 8, main + handler_field), load(12, 11), equal(13, 12, null),
            ], branch(13, 4, 3)),
            block(3, [
                gep(14, 8, main), gep(15, 8, main + 16), load(16, 15), gep(17, 16, 16), store(15, value(17)),
                gep(18, 0, 16), load(19, 18), gep(20, 19, -16), load(21, 20, wide), store(16, value(21)),
                gep(22, 19, -8), load(23, 22, byte), gep(24, 16, 8), store(24, value(23)),
                call_ins(None, THROW, sig, value(14), value(9), **terminal),
            ], stop),
            block(4, [gep(25, 8, 256), load(26, 25), equal(27, 26, null)], branch(27, 6, 5)),
            block(5, [call_ins(28, 26, signature(word, ptr), value(0))], dict(op="jump", target=6)),
            block(6, [call_ins(None, "abort", signature(void), **terminal)], stop),
        ]

    unconstrained(body)
    fields(body, name=SAVE if saving else THROW, entry=0, linkage="external", visibility="hidden",
           comdat=None, managed_method=None, exception_handling=None, intrinsic=None, signature=sig,
           params=[dict(id=i, ty=ty) for i, ty in enumerate(sig["params"])])
    require(isinstance(body["blocks"], list) and len(body["blocks"]) == len(blocks),
            f"unexpected {body['name']} block count")
    for actual, expected in zip(body["blocks"], blocks):
        require(check.exact_json(actual) == check.exact_json(expected),
                f"unexpected {body['name']} block {expected['id']}")
    require(check.exact_json(body.get("control_effects")) == check.exact_json(
            None if saving else terminal.get("control_effects")),
            "unexpected handler control_effects")


def original_caller(originals, module, functions, ci):
    """Project the checked handler's ordinary calls into the original LLVM inventories.

    In these two bodies the instruction ordinals agree, including the lifetime
    intrinsics. An indirect SSA operand identifies no particular live callee.
    """
    body, types = module["functions"][ci], module["types"]
    source, caller = originals[body["name"]], functions[ci]

    def signature(sig):
        kind = dict(kind="function", params=[types[t] for t in sig["params"]],
                    result=types[sig["result"]], variadic=False)
        attrs = dict(params=sig["param_attributes"], result=sig["result_attributes"])
        return kind, attrs, dict(kind, abi="c", param_attributes=attrs["params"],
                                 result_attributes=attrs["result"], return_storage=None)

    def operand(arg):
        raw = dict(arg)
        if "ty" in raw:
            raw["type"] = types[raw.pop("ty")]
        return raw

    ordinary = dict(returns_twice=False)
    declaration = body.get("control_effects", ordinary)
    abi = body.get("source_abi")
    require(isinstance(abi, dict) and all(isinstance(abi.get(k), str) and abi[k]
                                         for k in ("target_cpu", "target_features")), "missing source_abi")
    kind, attrs, canonical = signature(body["signature"])
    fields(source, defined=True, linkage="external", visibility="hidden", alignment=0, intrinsic_id=0,
           calling_convention=0, type=kind, extension_attributes=attrs, control_effects=declaration,
           source_abi=body["source_abi"], block_ids=[b["id"] for b in body["blocks"]],
           indirect_branches=[], phis=[])
    fields(caller, canonical_signature=canonical, linkage="external", raw_declaration_effects=declaration)
    direct, indirect, controls = [], [], []
    sites = caller["call_sites"]
    for block in body["blocks"]:
        for ordinal, ins in enumerate(block["instructions"]):
            op = ins["operation"]
            if op["op"] != "call":
                continue
            kind, attrs, canonical = signature(op["signature"])
            callee = operand(op["callee"])
            args = [operand(a) for a in op["args"]]
            result = ins["result"]["id"] if ins["result"] else None
            effect = op.get("control_effects", ordinary)
            require(len(controls) < len(sites), "missing call_sites")
            claim = sites[len(controls)]
            fields(claim, site=dict(caller_function_index=ci, block=block["id"], instruction=ordinal, kind="call"),
                   original_callee_operand=op["callee"], original_arguments=op["args"],
                   canonical_signature=canonical, raw_site_effects=effect)
            controls.append(dict(op="call", block=block["id"], callee=callee, args=args,
                                 result_id=result, result_type=kind["result"], control_effects=effect))
            row = dict(block=block["id"], source_instruction=ordinal, result_id=result, type=kind,
                       calling_convention=0, args=args, callees=None)
            if callee["kind"] == "value":
                indirect.append(dict(row, op="call", callee=callee))
                fields(claim, callee=dict(kind="non_direct_unresolved"), raw_direct_declaration_effects=None,
                       same_module_effective_returns_twice=False, nonlocal_call_abi_plan=None)
            else:
                direct.append(dict(row, kind="call", callee=callee["name"], arg_types=kind["params"],
                                   extension_attributes=attrs, z_ext_producers={}))
                matches = [(i, f) for i, f in enumerate(module["functions"]) if f["name"] == callee["name"]]
                require(len(matches) == 1, "missing or duplicate direct callee")
                index, target = matches[0]
                # In these pinned handlers each direct declaration and its
                # call happen to agree. Check the two independently.
                require(check.exact_json(target.get("control_effects", ordinary)) == check.exact_json(effect),
                        "unexpected direct declaration control_effects")
                fields(originals[callee["name"]], control_effects=effect)
                fields(functions[index], function_index=index, symbol=callee["name"],
                       raw_declaration_effects=effect)
                fields(claim, callee=dict(kind="direct_function", symbol=callee["name"], function_index=index,
                                          definition_present=target["entry"] is not None),
                       raw_direct_declaration_effects=effect, same_module_effective_returns_twice=effect["returns_twice"])
                if not effect["returns_twice"]:
                    fields(claim, nonlocal_call_abi_plan=None)
    require(len(controls) == len(sites), "extra call_sites")
    for key, expected in (("direct_call_sites", direct), ("ssa_indirect_calls", indirect),
                          ("control_call_sites", controls)):
        rows = source[key]
        require(isinstance(rows, list) and len(rows) == len(expected), f"unexpected {key}")
        for row, wanted in zip(rows, expected):
            fields(row, **wanted)
            require(row.keys() == wanted.keys(), f"unexpected {key} fields")


def call(module, original, requirements, arch, saving):
    """Bind the LLVM inventory, verified MIR and raw control requirements."""
    caller, symbol, block, ordinal = (SAVE, "_setjmp", 0, 11) if saving else (THROW, "_longjmp", 1, 3)
    (ci, body), = [(i, f) for i, f in enumerate(module["functions"]) if f["name"] == caller]
    (di, decl), = [(i, f) for i, f in enumerate(module["functions"]) if f["name"] == symbol]
    site = dict(caller_function_index=ci, block=block, instruction=ordinal)
    terminal = noreturn_fields(module)
    effect = dict(returns_twice=True) if saving else terminal.get("control_effects", dict(returns_twice=False))
    ext = ["signext"] if arch == "riscv64" else []
    attributes = dict(params=[[]] if saving else [[], ext], result=ext if saving else [])
    kind = dict(kind="function", variadic=False, params=[PTR] if saving else [PTR, I32],
                result=I32 if saving else dict(kind="void"))
    canonical = dict(kind, abi="c", param_attributes=attributes["params"],
                     result_attributes=attributes["result"], return_storage=None)
    fields(original["functions"][symbol], defined=False, linkage="external", visibility="default",
           alignment=0, intrinsic_id=0, type=kind, calling_convention=0, control_effects=effect,
           extension_attributes=attributes, source_abi=decl["source_abi"], block_ids=[],
           direct_call_sites=[], control_call_sites=[], ssa_indirect_calls=[])

    types = module["types"]
    ptr, integer = types.index(PTR), types.index(I32)
    signature = dict(params=[types.index(t) for t in kind["params"]], result=types.index(kind["result"]),
                     variadic=False, abi="c", param_attributes=attributes["params"],
                     result_attributes=attributes["result"], return_storage=None)
    operand = dict(kind="symbol", name=symbol, ty=ptr)
    operands = [value(9)] if saving else [value(6), dict(kind="int", ty=integer, bits="1")]
    result = dict(id=10, ty=integer) if saving else None
    handler(body, types, arch, saving, terminal, original["functions"][caller])
    fields(decl, linkage="external", visibility="default", alignment=0, signature=signature,
           entry=None, blocks=[], source_abi=body["source_abi"])
    fields(body["blocks"][block], id=block)
    instructions = body["blocks"][block]["instructions"]
    ins = instructions[ordinal]
    fields(ins, result=result)
    fields(ins["operation"], op="call", signature=signature, callee=operand, args=operands)
    for raw in (decl, ins["operation"]):
        require(check.exact_json(raw.get("control_effects", {"returns_twice": False})) == check.exact_json(effect),
                "unexpected jump control_effects")
    functions = requirements["functions"]
    fields(functions[di], function_index=di, symbol=symbol, definition_present=False,
           raw_declaration_effects=effect, canonical_signature=canonical, source_abi=decl["source_abi"])
    fields(functions[ci], function_index=ci, symbol=caller, definition_present=True, source_abi=body["source_abi"],
           source_call_target_constraints=[])
    original_caller(original["functions"], module, functions, ci)
    claim = functions[ci]["call_sites"][0]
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
    allocation = body["blocks"][0]["instructions"][0]
    expected = dict(op="alloca", size=size, alignment=8)
    if buffer_layout(body, module["types"], arch):
        expected["source_layout"] = allocation["operation"]["source_layout"]
    fields(allocation, result=dict(id=3, ty=ptr), operation=expected)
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


FRAME_V1 = "ocore-native-nonlocal-frame-v1"
FRAME_V2 = "ocore-native-nonlocal-frame-v2"
EVIDENCE_V1 = "ocore-native-nonlocal-frame-evidence-v1"
EVIDENCE_V2 = "ocore-native-nonlocal-frame-evidence-v2"


def frame_schema(control, *, require_origins=False):
    version = control.get("format")
    require(version in (FRAME_V1, FRAME_V2), "unexpected nonlocal frame format")
    v2 = version == FRAME_V2
    require(not require_origins or v2, "required v2 nonlocal frame origins")
    for frame in control["functions"]:
        for site in frame["call_sites"]:
            require(("argument_origins" in site) == v2, "argument_origins disagree with frame format")
            if v2:
                origins = site["argument_origins"]
                require(isinstance(origins, list) and len(origins) == len(site["arguments"]),
                        "argument_origins count differs from call arguments")
    return EVIDENCE_V2 if v2 else EVIDENCE_V1


def check_origins(site, base, schema):
    # handler() independently checks the %3 -> %9 +8 path in the original
    # profile's verified MIR. base is the independently checked FP offset
    # of the allocation, not the spill slot holding either pointer.
    if schema == EVIDENCE_V1:
        return {}
    expected = [dict(kind="fixed_original_alloca", value=9, allocation=3,
                     allocation_offset=8, offset_from_fp=base + 8)]
    fields(site, argument_origins=expected)
    return dict(argument_origins=expected)


def check_assembly(arch, assembly, sites, save, throw, site, fixed, base):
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
        allocation = f"lea r11, [rbp + {base}]\n  mov rax, r11\n  mov qword ptr [rbp + -32], rax"
        gep = "mov rax, qword ptr [rbp + -32]\n  mov rcx, 8\n  add rax, rcx\n  mov qword ptr [rbp + -80], rax"
        load = "mov rax, qword ptr [rbp + -{}]\n  mov rdi, rax"
        capture = "mov rax, rax\n  mov eax, eax\n  mov qword ptr [rbp + -88], rax"
        one = "mov rax, 1\n  mov eax, eax\n  mov eax, eax\n  mov rsi, rax"
    elif arch == "aarch64":
        prefix, adjust = ["stp x29, x30, [sp, #-16]!", "mov x29, sp", f"movz x17, #{fixed}"], "sub sp, sp, x17"
        allocation = f"sub x17, x29, #{-base}\n  mov x9, x17\n  stur x9, [x29, #-32]"
        gep = "ldur x9, [x29, #-32]\n  movz x10, #8\n  add x9, x9, x10\n  stur x9, [x29, #-80]"
        load = "ldur x9, [x29, #-{}]\n  mov x0, x9"
        capture = "mov x9, x0\n  ubfx x9, x9, #0, #32\n  stur x9, [x29, #-88]"
        one = "movz x9, #1\n  ubfx x9, x9, #0, #32\n  ubfx x9, x9, #0, #32\n  mov x1, x9"
    else:
        prefix = ["addi sp, sp, -16", "sd ra, 8(sp)", "sd s0, 0(sp)", "mv s0, sp", f"li ra, {fixed}"]
        adjust = "sub sp, sp, ra"
        allocation = f"addi ra, s0, {base}\n  mv t0, ra\n  sd t0, -32(s0)"
        gep = "ld t0, -32(s0)\n  li t1, 8\n  add t0, t0, t1\n  sd t0, -80(s0)"
        load = "ld t0, -{}(s0)\n  mv a0, t0"
        capture = "mv t0, a0\n  slli t0, t0, 32\n  srli t0, t0, 32\n  sd t0, -88(s0)"
        one = "li t0, 1\n  slli t0, t0, 32\n  srli t0, t0, 32\n  slli t0, t0, 32\n  srai t0, t0, 32\n  mv a1, t0"
    ci = save["caller_function_index"]
    _, prologue = span(SAVE, dict(caller_function_index=ci), "function_prologue")
    instructions = [s.strip() for s in prologue.decode().splitlines() if s.startswith("  ") and not s.strip().startswith(".")]
    require(instructions[:len(prefix)] == prefix and adjust in instructions, "frame prologue differs")
    # Check address construction as well as final argument transport.
    for index, expected in [(0, allocation), (10, gep)]:
        _, emitted = span(SAVE, dict(save, instruction=index))
        require(emitted == f"  {expected}\n".encode(), "save address construction differs")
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


def handler_rewind(module, original, requirements, arch):
    """Check the pinned ldo.c rewind in the inventory, verified MIR and call requirements."""
    fields(original, target_triple=module["target"]["triple"], data_layout=module["target"]["data_layout"])
    source = original["functions"][REWIND]
    byte, void = dict(kind="int", bits=8), dict(kind="void")
    encoded = [check.exact_json(t) for t in module["types"]]
    ptr, status, flag, offset, result = [
        encoded.index(check.exact_json(t)) for t in
        (PTR, byte, dict(kind="int", bits=1), dict(kind="int", bits=64), void)]
    attrs = dict(params=[[], [] if arch == "aarch64" else ["zeroext"]], result=[])
    kind = dict(kind="function", params=[PTR, byte], result=void, variadic=False)
    canonical = dict(kind, abi="c", param_attributes=attrs["params"], result_attributes=[], return_storage=None)
    signature = dict(params=[ptr, status], result=result, variadic=False, abi="c",
                     param_attributes=attrs["params"], result_attributes=[], return_storage=None)
    terminal = noreturn_fields(module)
    effect = terminal.get("control_effects", dict(returns_twice=False))
    args = [value(0), value(1)]
    operand = dict(kind="symbol", name=THROW, ty=ptr)

    def definition(name):
        matches = [(i, f) for i, f in enumerate(module["functions"]) if f["name"] == name]
        require(len(matches) == 1, f"missing or duplicate {name}")
        index, body = matches[0]
        unconstrained(body)
        fields(original["functions"][name], defined=True, linkage="external", visibility="hidden",
               type=kind, calling_convention=0, extension_attributes=attrs, control_effects=effect,
               source_abi=source["source_abi"])
        fields(body, entry=0, linkage="external", visibility="hidden", comdat=None, intrinsic=None,
               managed_method=None, exception_handling=None, signature=signature, source_abi=source["source_abi"],
               params=[dict(id=0, ty=ptr), dict(id=1, ty=status)])
        require(check.exact_json(body.get("control_effects")) == check.exact_json(terminal.get("control_effects")),
                "unexpected rewind control_effects")
        fields(requirements["functions"][index], function_index=index, symbol=name, definition_present=True,
               linkage="external", raw_declaration_effects=effect, canonical_signature=canonical,
               source_abi=source["source_abi"], nonlocal_entry_abi_plan=None)
        return index, body

    ci, body = definition(REWIND)
    di, _ = definition(THROW)
    site = dict(caller_function_index=ci, block=4, instruction=0, kind="call")
    fields(source, block_ids=list(range(5)), primitive_graph_counts=dict(gep=1, i_cmp=3),
           symbol_references=[THROW], ssa_indirect_calls=[], indirect_branches=[], intrinsic_sites=[],
           direct_call_sites=[dict(callee=THROW, kind="call", block=4, source_instruction=0, result_id=None,
                                   type=kind, calling_convention=0, extension_attributes=attrs,
                                   arg_types=kind["params"], args=args, z_ext_producers={}, callees=None)],
           control_call_sites=[dict(op="call", block=4, callee=dict(kind="symbol", name=THROW, type=PTR),
                                    result_id=None, result_type=void, args=args, control_effects=effect)])
    direct = dict(kind="direct_function", symbol=THROW, function_index=di, definition_present=True)
    fields(requirements["functions"][ci], referenced_symbols=[THROW], direct_call_dependencies=[THROW],
           source_call_target_constraints=[], block_address_dependencies=[],
           call_sites=[dict(site=site, original_arguments=args, original_callee_operand=operand, callee=direct,
                            canonical_signature=canonical, raw_site_effects=effect,
                            raw_direct_declaration_effects=effect,
                            same_module_effective_returns_twice=False, nonlocal_call_abi_plan=None)])

    # Match the PHI by predecessor, preserving multiplicity. A missing backedge,
    # a duplicate or crossed incoming values must fail regardless of list order.
    incoming = [dict(block=1, value=value(5)), dict(block=2, value=value(8))]

    def edges(row):
        actual = row.get("incoming")
        require(any(check.exact_json(actual) == check.exact_json(order) for order in (incoming, incoming[::-1])),
                "wrong rewind PHI edges")
        return actual

    require(len(source["phis"]) == 1, "wrong rewind PHI inventory")
    fields(source["phis"][0], block=2, result_id=7, result_type=PTR)
    edges(source["phis"][0])
    blocks = body["blocks"]
    require([len(b["instructions"]) for b in blocks] == [3, 2, 3, 1, 1], "wrong rewind block shape")
    for index, block in enumerate(blocks):
        fields(block, id=index)

    def ins(block, index, result, op, **operands):
        fields(blocks[block]["instructions"][index], result=result, operation=dict(op=op, **operands))

    ins(0, 0, dict(id=2, ty=ptr), "gep", base=value(0), inbounds=True,
        offset=dict(kind="int", ty=offset, bits="88"))
    phi = blocks[2]["instructions"][0]["operation"]
    ins(2, 0, dict(id=7, ty=ptr), "phi", incoming=edges(phi))
    # L->errorJmp and its first previous link may be null. Either bypasses
    # the store. Only the loop's terminal *current* handler gets published.
    for block, index, pointer, loaded, yes, no in [(0, 1, 2, 3, 4, 1), (1, 0, 3, 5, 4, 2), (2, 1, 7, 8, 3, 2)]:
        ins(block, index, dict(id=loaded, ty=ptr), "load", pointer=value(pointer), alignment=8, volatile=False)
        ins(block, index + 1, dict(id=loaded + 1, ty=flag), "i_cmp", predicate="eq",
            lhs=value(loaded), rhs=dict(kind="null", ty=ptr))
        fields(blocks[block], terminator=dict(op="branch", condition=value(loaded + 1), on_true=yes, on_false=no))
    ins(3, 0, None, "store", pointer=value(2), value=value(7), alignment=8, volatile=False)
    fields(blocks[3], terminator=dict(op="jump", target=4))
    ins(4, 0, None, "call", callee=operand, signature=signature, args=args, **terminal)
    fields(blocks[4], terminator=dict(op="unreachable"))
    return dict(function=REWIND, state_handler_offset=88, previous_offset=0,
                phi=dict(block=2, result_id=7, result_type=PTR, incoming=incoming),
                store=dict(block=3, instruction=0, pointer=value(2), value=value(7)),
                forward=dict(site=site, callee=THROW, callee_function_index=di, arguments=args),
                restore_pairing="unresolved")


def validate(target, lane, requirements, original, witness, assembly, obj, *, library, require_origins=False):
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
    schema = frame_schema(control, require_origins=require_origins)
    fields(control, source_target=module["target"],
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
    base = frame["regions"][-1]["offset_from_fp"]
    expected.update(check_origins(site, base, schema))
    check_assembly(arch, assembly, witness["assembly"]["sites"], save, throw, site, fixed, base)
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
                object_calls=calls, handler_rewind=handler_rewind(module, original, requirements, arch),
                continuation_sp_from_fp=-fixed, resume_label=site["resume_label"], abi_plan=site["abi_plan"],
                required_context=provider["required_context"], unmet=UNMET, **GATES)


def buffer_candidate(rows, lane, module, arch, *, required):
    """Check the exact SSA path independently reconstructed in handler() and validate()."""
    owners = [u for u in rows if "nonlocal_buffer_candidates" in u]
    if not owners and not required:
        return {}  # Historical frame receipts predate the data-flow check.
    require(len(owners) == 1 and owners[0]["id"] == lane["id"], "missing or crossed buffer candidates")
    save, terminal = lane["frame"]["save"], lane["frame"]["restore"]
    require("argument_origins" in save and noreturn_fields(module), "missing raw call or origin evidence")
    origin, = save["argument_origins"]
    transport, = lane["frame"]["abi_plan"]["args"]
    size = LAYOUT[arch][0]
    functions = module["functions"]
    source = functions[save["caller_function_index"]]["source_abi"]
    require(re.fullmatch(r"[a-zA-Z0-9_.-]+", source["target_cpu"])
            and all(re.fullmatch(r"[+-][a-zA-Z0-9_.-]+", token) for token in source["target_features"].split(",")),
            "malformed buffer source ABI")
    for call_site in (save, terminal):
        for key in ("caller_function_index", "callee_function_index"):
            function = functions[call_site[key]]
            unconstrained(function)
            fields(function, source_abi=source, intrinsic=None, managed_method=None, exception_handling=None)
    # The state formal in each function is a separate SSA value. This does
    # not pair particular dynamic invocations, including after handler rewind.
    publication = dict(function_index=save["caller_function_index"], block=0, state_parameter=0,
                       slot=7, previous=8, publish_instruction=9, call_instruction=11,
                       callee_function_index=save["callee_function_index"], origin=origin, allocation_bytes=size)
    guarded = dict(function_index=terminal["caller_function_index"], guard_block=0, state_parameter=0,
                   slot=2, load_instruction=1, loaded=3, block=1, status_parameter=1, status_offset=size - 8,
                   call_instruction=3, argument=6, callee_function_index=terminal["callee_function_index"],
                   integer_bits="1")
    wanted = dict(state_field_offset=88, publication=publication, terminal=guarded,
                  buffer_transport=transport, live_handler_proved=False, provider_qualified=False)
    fields(owners[0], nonlocal_buffer_candidates=[wanted])
    return dict(buffer_candidate_sha256=digest(check.exact_json(wanted)))


def resume_candidate(rows, lane, arch, *, required):
    """Replay the split and join against the independently checked Lua blocks and spill layout."""
    key = "nonlocal_resume_candidates"
    owners = [u for u in rows if key in u]
    if not owners and not required:
        return {}  # Historic reports retain the earlier publication check.
    require(len(owners) == 1 and owners[0]["id"] == lane["id"], "missing or crossed resume flow")
    frame = lane["frame"]
    # handler() checks the exact compare, branch, callback, five cleanup
    # operations and return. validate() checks all spill offsets and widths.
    inputs = [dict(role=name, value=i, offset_from_fp=-8 * (i + 1), bytes=8)
              for name, i in (("allocation_pointer", 3), ("link_slot", 7), ("state_field", 4),
                              ("state_snapshot", 5), ("status_pointer", 6))]
    wanted = dict(schema="ocore-nonlocal-resume-flow-v1", function_index=frame["save"]["caller_function_index"],
                  save_block=0, save_instruction=11, result=10, resume_label=frame["resume_label"],
                  continuation_sp_from_fp=frame["continuation_sp_from_fp"], zero_callback_block=1,
                  nonzero_join_block=2, state_parameter=0, callback_parameter=1, context_parameter=2,
                  allocation=3, link_offset=88, snapshot_offset=176, volatile_status_offset=LAYOUT[arch][0] - 8,
                  status_result=13, join_inputs=inputs, live_handler_proved=False, provider_qualified=False,
                  control_closure_complete=False)
    fields(owners[0], nonlocal_resume_candidates=[wanted])
    return dict(resume_flow_sha256=digest(check.exact_json(wanted)))


def rewind_candidate(rows, lane, module, original, arch, *, required):
    """Bind the compiler's rewind claim to the checked original PHI, store and local throw."""
    key = "nonlocal_rewind_candidates"
    owners = [u for u in rows if key in u]
    if not owners and not required:
        return {}  # Historical reports may include resume evidence alone.
    require(len(owners) == 1 and owners[0]["id"] == lane["id"], "missing or crossed handler rewind")
    frame = lane["frame"]
    record = handler_rewind(module, original, owners[0]["nonlocal_control_requirements"], arch)
    fields(frame, handler_rewind=record)
    forward, phi = record["forward"], record["phi"]
    fields(frame["restore"], caller_function_index=forward["callee_function_index"])
    index = forward["site"]["caller_function_index"]
    body = module["functions"][index]
    entry = body["blocks"][body["entry"]]
    # handler_rewind validates both predecessor edges and returns them in
    # canonical order, independent of their order in LLVM or the verified MIR.
    first, back = phi["incoming"]
    wanted = dict(schema="ocore-nonlocal-rewind-v1", function_index=index,
                  publication_function_index=frame["save"]["caller_function_index"],
                  terminal_function_index=forward["callee_function_index"],
                  state_parameter=forward["arguments"][0]["id"], status_parameter=forward["arguments"][1]["id"],
                  link_offset=record["state_handler_offset"], previous_offset=record["previous_offset"],
                  entry_block=body["entry"], slot=record["store"]["pointer"]["id"],
                  head=entry["instructions"][1]["result"]["id"], first_block=first["block"],
                  first_previous=first["value"]["id"], loop_block=phi["block"], current=phi["result_id"],
                  next=back["value"]["id"], store_block=record["store"]["block"],
                  forward_block=forward["site"]["block"], live_handler_proved=False,
                  provider_qualified=False, control_closure_complete=False)
    fields(owners[0], nonlocal_rewind_candidates=[wanted])
    return dict(rewind_sha256=digest(check.exact_json(wanted)))


def check_rewind_versions(result):
    """A rewind record must accompany a checked resume on every target or none."""
    required = result.get("require_rewind", False)
    receipts = [lane["frame_evidence"] for lane in result["lanes"].values()]
    present = {"rewind_sha256" in receipt for receipt in receipts}
    require(type(required) is bool and len(present) == 1, "invalid or mixed handler rewind evidence")
    require(not required or (result.get("require_resume_flow") is True and present == {True}),
            "missing required handler rewind or resume flow")
    if present == {True}:
        for receipt in receipts:
            for key in ("rewind_sha256", "resume_flow_sha256"):
                value = receipt.get(key)
                require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value),
                        "handler rewind requires rewind and resume flow digests")


def verify_frame_receipt(coverage, lane, witness, assembly, obj, target, config, *,
                         required, require_buffer=False, require_layout=False, require_resume=False,
                         require_rewind=False):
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
    schema = frame_schema(witness["nonlocal_control"])
    require_resume = require_resume or require_rewind
    require_layout = require_layout or require_resume
    require_buffer = require_buffer or require_layout
    if "nonlocal_frame_evidence_schema" not in coverage:
        require(schema == EVIDENCE_V1 and not required and not owners and not require_buffer
                and not any("nonlocal_buffer_candidates" in u or "nonlocal_resume_candidates" in u
                            or "nonlocal_rewind_candidates" in u for u in rows)
                and "independent_object_reproduction" not in unit,
                "missing nonlocal frame evidence schema")
        return dict(status="LEGACY_DIAGNOSTIC_ONLY", schema=None, **GATES)
    fields(coverage, nonlocal_frame_evidence_schema=schema, provider_admission_complete=False,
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
    frame = dict(schema=schema, unit_id=lane["id"], module_file_sha256=module_sha,
                 object_sha256=obj_sha, object_bytes=len(obj), report=witness["nonlocal_control"],
                 rust_ovalue_boundary_qualified=False, control_closure_complete=False,
                 runtime_accepted=False, **GATES)
    fields(unit, nonlocal_frame_evidence=frame)
    arch = linux.ROUTES[target["id"]][1]
    candidate = buffer_candidate(rows, lane, module, arch, required=require_buffer)
    body, = [f for f in module["functions"] if f["name"] == SAVE]
    original = read_json(lane["source_inventory"])
    layout = buffer_layout(body, module["types"], arch, original["functions"][SAVE], required=require_layout)
    require(not layout or candidate, "missing candidate for typed buffer layout")
    candidate.update(layout)
    resume = resume_candidate(rows, lane, arch, required=require_resume)
    require(not resume or layout, "resume flow requires typed buffer layout")
    candidate.update(resume)
    rewind = rewind_candidate(rows, lane, module, original, arch, required=require_rewind)
    require(not rewind or resume, "handler rewind requires resume flow")
    candidate.update(rewind)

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
    return dict(status="REPRODUCED_FRAME_MATCH", schema=schema,
                frame_sha256=digest(check.exact_json(frame)), receipt_sha256=digest(payload),
                verification_observations=len(verifies), **candidate, **GATES)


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
                             witness, assembly, artifact, library=library,
                             require_origins=result["require_frame_origins"])
    lane["frame_evidence"] = verify_frame_receipt(coverage, lane, witness, assembly, artifact, target, config,
                                                   required=result["require_frame_receipt"],
                                                   require_buffer=result["require_buffer_candidates"],
                                                   require_layout=result["require_buffer_layout"],
                                                   require_resume=result.get("require_resume_flow", False),
                                                   require_rewind=result.get("require_rewind", False))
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
    require(report["tools_stable"] is True and report["isa_inputs_stable"] is True and report["finished_epoch"],
            "requires a finalized Lua report")
    require(report["profile"] == pin(lua.PROFILE),
            "Lua profile or path differs. Run this command in the original checkout with its pinned profile.")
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
    if not result["failures"]:
        check_rewind_versions(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("run", metavar="RUN", type=Path, nargs="?",
                        help="trusted Lua runtime-check directory or report.json, requires typed buffer layouts")
    inputs.add_argument("--report", type=Path, help="report.json for explicit evidence selection or historical replay")
    parser.add_argument("--output", type=Path, required=True, help="new directory for frames.json and reproduced objects")
    parser.add_argument("--require-frame-receipt", action="store_true",
                        help="require verified olangc object and frame evidence on every target, refusing legacy runs")
    parser.add_argument("--require-frame-origins", action="store_true",
                        help="require reproduced frame receipts and fixed save argument addresses on every target")
    parser.add_argument("--require-buffer-candidates", action="store_true",
                        help="require the verified frame, fixed address and matching SSA candidate on every target")
    parser.add_argument("--require-buffer-layout", action="store_true",
                        help="require the matching LLVM and MIR nested buffer layout on every target")
    parser.add_argument("--require-resume-flow", action="store_true",
                        help="require both return paths, the cleanup and all live join inputs on every target")
    parser.add_argument("--require-rewind", action="store_true",
                        help="require resume flow and verified previous-handler traversal on every target")
    args = parser.parse_args()
    if args.require_rewind:
        args.require_resume_flow = True
    if args.require_resume_flow:
        args.require_buffer_layout = True
    if args.run is not None:
        args.report = args.run / "report.json" if args.run.is_dir() else args.run
        args.require_buffer_layout = True
    if not args.report.is_file():
        parser.error(f"expected a trusted Lua runtime-check report at {str(args.report)!r}")
    try:
        report = pin(args.report)
    except OSError as exc:
        parser.error(f"cannot read report at {str(args.report)!r}: {exc.strerror}")
    candidates_required = args.require_buffer_candidates or args.require_buffer_layout
    origins_required = args.require_frame_origins or candidates_required
    try:
        args.output.mkdir(parents=True)
        out = args.output.resolve(strict=True)
    except OSError as exc:
        parser.error(f"cannot create a new output directory at {str(args.output)!r}: {exc.strerror}")
    result = dict(require_frame_receipt=args.require_frame_receipt or origins_required,
                  require_frame_origins=origins_required, require_buffer_candidates=candidates_required,
                  require_buffer_layout=args.require_buffer_layout, require_resume_flow=args.require_resume_flow,
                  require_rewind=args.require_rewind, schema=SCHEMA, status="FAILED",
                  report=report, commands=[], lanes={}, failures=[],
                  runtime_accepted=False, native_execution_qualified=False, all_isa_identity_qualified=False,
                  provider_closure=False, unwind_qualified=False, cross_module_control_admitted=False,
                  rust_ovalue_boundary_qualified=False, unmet=UNMET, **GATES)
    try:
        compare(result, out)
        if not result["failures"]:
            states = {lane["frame_evidence"]["status"] for lane in result["lanes"].values()}
            require(len(states) == 1, "mixed or missing frame evidence versions")
            origins = {"argument_origins" in lane["frame"]["save"] for lane in result["lanes"].values()}
            require(len(origins) == 1, "mixed frame argument origin evidence")
            candidates = {"buffer_candidate_sha256" in lane["frame_evidence"] for lane in result["lanes"].values()}
            require(len(candidates) == 1, "mixed buffer candidates")
            layouts = {"buffer_layout" in lane["frame_evidence"] for lane in result["lanes"].values()}
            require(len(layouts) == 1, "mixed buffer layouts")
            flows = {"resume_flow_sha256" in lane["frame_evidence"] for lane in result["lanes"].values()}
            require(len(flows) == 1, "mixed resume flow evidence")
            result["frame_evidence_status"] = states.pop()
            result["status"] = "FRAMES_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "frames.json").write_text(json.dumps(result, indent=2) + "\n")
    summary = dict(status=result["status"], failures=result["failures"],
                   frame_evidence_status=result.get("frame_evidence_status"))
    if args.run is not None:
        summary.update(frames=str(out / "frames.json"), runtime_accepted=False, provider_closure=False)
        if result["status"] == "FRAMES_MATCH":
            summary["buffer_layouts"] = {k: lane["frame_evidence"]["buffer_layout"]
                                         for k, lane in result["lanes"].items()}
    print(json.dumps(summary))
    return int(result["status"] != "FRAMES_MATCH")


if __name__ == "__main__":
    sys.exit(main())
