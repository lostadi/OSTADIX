"""Check the reciprocal RV64 C to assembly interface in rv64_save_edge.py.

The selected profiles have a shared GNU jump-buffer layout. This module
compares static declarations and operations. A continuation is never resumed.
"""
from importlib import util
import json
from pathlib import Path
import struct


SPEC = util.spec_from_file_location("save", Path(__file__).with_name("rv64_save_edge.py"))
save = util.module_from_spec(SPEC)
SPEC.loader.exec_module(save)
expect, require, same = save.expect, save.require, save.same
jump, signal = save.jump, save.signal
OWNER, TARGET, UNWIND, MASK = "__libc_siglongjmp", "__longjmp", "_longjmp_unwind", save.MASK
STRONG, WEAK = (OWNER, "__libc_longjmp"), ("_longjmp", "longjmp", "siglongjmp")
CALLS = (UNWIND, MASK, TARGET)
NORETURN = dict(returns_twice=False, noreturn=True)
VALUES = (-2147483648, -13, -2, -1, 0, 1, 2, 2147483647)
# Original configured glibc 2.39 caller objects. Offsets are in CALLS order.
SHAPES = {
    "gcc": ("7e9d09aa553d6062c6fd5decf3b4a370ff1bf4cc450ca10b5576f36cdc0519ae",
            (16, 54, 38), [(28, 44, 46), (30, 44, 34), (62, 45, 30)]),
    "clang": ("2467df7fa09e9c89375fc0294c58693fc9ab49f1a0b06e2b9e408c6fc42e6efd",
              (16, 38, 54), [(28, 44, 46)]),
    "owned": ("8d7bfc73be2d57581f8fa15e45213e2e6acdde3f8967cee7702d7f724dffa86b", (96, 238, 314), [])}
EXTRA = ("__GI_memcpy", "__GI_memmove", "__GI_memset", "__stack_chk_fail_local")


def object_code(raw, origin):
    """Bind the exact original, companion and emitted relocatable caller profiles."""
    elf = jump.cross_elf()(raw, 243, 1)
    text, code = jump.cross_text(elf)
    digest, offsets, local = SHAPES[origin]
    stack = elf.sections[elf.index[".note.GNU-stack"]]
    require(save.asm.sha(code) == digest and struct.unpack_from("<I", raw, 48)[0] == 5
            and raw[7:16] == bytes(9) and elf.sections[text][8] == (4 if origin == "owned" else 2)
            and stack[1:4] == (1, 0, 0) and stack[5:] == (0, 0, 0, 1, 0),
            "unexpected RV64GC double-float caller or GNU stack metadata")
    signal.text_relocations(elf, text)
    hidden = {TARGET, "__stack_chk_fail_local"}
    if origin != "gcc":
        hidden.add(MASK)
    definitions = [(n, 18 if n in STRONG else 34, 2 if n in STRONG else 0, text, 0, len(code))
                   for n in STRONG + WEAK]
    imports = [(n, 16, 2 if n in hidden else 0, 0, 0, 0) for n in CALLS + EXTRA]
    require(sorted(s for s in elf.symbols if s[1] >> 4) == sorted(definitions + imports),
            "changed RV64 restore owner, alias or external declaration")
    found = []
    expected = list(local)
    for n, offset in zip(CALLS, offsets):
        expected.append((offset, 19, n))
        if origin != "owned":
            expected.append((offset, 51, 0))
        require(struct.unpack_from("<II", code, offset) == (0x97, 0x80e7), "expected AUIPC + JALR through ra")
    for offset, info, addend in elf.relocations(".rela.text"):
        kind, index = info & 0xffffffff, info >> 32
        symbol = elf.symbols[index]
        require(addend == 0, "changed restore addend")
        if kind == 19:
            require(symbol in imports, "expected R_RISCV_CALL_PLT against external declaration")
            target = symbol[0]
        elif kind == 51:
            require(index == 0, "changed R_RISCV_RELAX")
            target = 0
        else:
            require(kind in (44, 45) and symbol[1:4] == (0, 0, text), "wrong local restore relocation")
            target = symbol[4]
        found.append((offset, kind, target))
    same(found, sorted(expected), "changed caller relocations")
    return code


def value(i):
    return dict(kind="value", id=i)


def integer(i):
    return dict(kind="int", ty=2, bits=str(i))


def c_owner(module, unit):
    """Check the exact unwind, conditional signal restore and noreturn call in longjmp.c."""
    expect(module, format="ocore-native-module-v1", target=save.C_TARGET, globals=[], comdats=[],
           stack_protection=[dict(function=OWNER, kind="sspstrong", buffer_size=8)])
    expect(module["provenance"], frontend="LLVM IR", input_sha256=unit["consumed_llvm"]["sha256"])
    signal.trace.check_abi(module, "riscv64")
    jump.cross_unwind_caller(module, "riscv64")
    owner, unwind, mask, dest, maximum = module["functions"]
    for i, (fn, name) in enumerate(zip(module["functions"], (OWNER, *CALLS, "llvm.umax.i32"))):
        expect(fn, name=name, linkage="external", alignment=0, comdat=None,
               visibility="hidden" if name in (OWNER, MASK, TARGET) else "default",
               exception_handling=None, managed_method=None, entry=None if i else 0,
               intrinsic=name if fn is maximum else None,
               params=[dict(id=k, ty=t) for k, t in enumerate(fn["signature"]["params"])])
        if i:
            expect(fn, blocks=[])
        if fn is maximum:
            require("source_abi" not in fn, "unexpected intrinsic ABI")
        else:
            expect(fn, source_abi=unwind["source_abi"])
        if name in (OWNER, TARGET):
            expect(fn, control_effects=NORETURN)
        else:
            require("control_effects" not in fn, "unexpected restore declaration effects")
    expect(dest, signature=owner["signature"])
    expect(maximum, signature=dict(abi="c", params=[2, 2], result=2, result_attributes=[],
                                    param_attributes=[[], []], return_storage=None, variadic=False))
    expect(module, aliases=[dict(name=n, aliasee=OWNER, ty=6, linkage="weak" if n in WEAK else "external",
                                 visibility="default" if n in WEAK else "hidden") for n in (*STRONG[1:], *WEAK)])
    for i, bits in ((3, 1), (5, 64)):
        expect(jump.source_type(module, i), kind="int", bits=bits)

    def step(i, ty, op, **kwargs):
        result = None if i is None else dict(id=i, ty=ty)
        return dict(result=result, operation=dict(op=op, **kwargs))

    def gep(i, offset):
        return step(i, 0, "gep", base=value(0), offset=dict(kind="int", ty=5, bits=str(offset)), inbounds=True)

    def call(fn, args, result=None, **effects):
        return step(result, fn["signature"]["result"], "call",
                    callee=dict(kind="symbol", ty=0, name=fn["name"]), signature=fn["signature"],
                    args=args, **effects)

    first, conditional, end = owner["blocks"]
    expect(first, id=0, instructions=[
        call(unwind, [value(0), value(1)]), gep(2, 208),
        step(3, 2, "load", pointer=value(2), alignment=8, volatile=False),
        step(4, 3, "i_cmp", predicate="eq", lhs=value(3), rhs=integer(0))],
        terminator=dict(op="branch", condition=value(4), on_true=2, on_false=1))
    expect(conditional, id=1, instructions=[
        gep(5, 216), call(mask, [integer(2), value(5), dict(kind="null", ty=0)], result=6)],
        terminator=dict(op="jump", target=2))
    expect(end, id=2, instructions=[
        step(7, 2, "integer_min_max", kind="umax", lhs=value(1), rhs=integer(1)),
        call(dest, [value(0), value(7)], control_effects=NORETURN)], terminator=dict(op="unreachable"))
    return save.canonical(module, owner)


def caller_receipt(coverage, unit, module, row):
    """Reconcile C cohort selection while preserving the missing hidden definition."""
    table = coverage["symbol_inventory"]
    expect(table, closed=False)
    owner = json.dumps([coverage["name"], unit["id"]], separators=(",", ":"))
    signature = c_owner(module, unit)

    def rows(key, name):
        return [item for item in table[key] if item["symbol"] == name]

    for name in (*STRONG, *WEAK):
        linkage = "external" if name in STRONG else "weak"
        candidate = dict(unit=owner, linkage=linkage, contract=signature, alignment=0,
                         alias_of=None if name == OWNER else OWNER, comdat=None, retained_group=True)
        same(rows("definitions", name), [dict(candidate, storage_layout=None, symbol=name)],
             "inconsistent longjmp definition")
        resolution = dict(symbol=name, candidates=[dict(candidate, ordinal=0)], selected_unit=owner,
                          selected_linkage=linkage, compatible=True,
                          rule="strong definition overrides weak definitions" if name in STRONG else
                               "first weak definition in supplied module order")
        same(rows("export_resolutions", name), [resolution], "changed longjmp owner or alias selection")
        same(rows("control_bindings", name), [dict(symbol=name, unit=owner, definition=True, required=NORETURN,
             candidate_unit=owner, candidate=NORETURN, compatible=True)], "changed noreturn control binding")
        same(table["image_visibility"][name], "hidden" if name in STRONG else "default",
             "changed longjmp visibility")
    require(table["image_visibility"][TARGET] == "hidden" and all(not rows(k, TARGET) for k in
            ("definitions", "export_resolutions", "control_bindings")), "unexpected __longjmp provider")
    declaration = dict(unit=owner, symbol=TARGET, contract=signature, abi_adaptation=None, resolved_unit=None,
                       compatible=False, storage_refinement=None)
    same(rows("declarations", TARGET), [declaration], "expected an unresolved hidden declaration")
    same(rows("definition_references", TARGET), [dict(unit=owner, definition=name, symbol=TARGET, builtin=False,
         resolved_unit=None, resolved=False) for name in STRONG + WEAK], "unexpected __longjmp references")

    control = row["nonlocal_control_requirements"]
    expect(control, schema="ocore-native-control-requirements-v1", unit_id=unit["id"], source_target=save.C_TARGET,
           module_file_sha256=unit["claimed_module"]["sha256"], input_sha256=unit["consumed_llvm"]["sha256"],
           has_nonlocal_effects=False, returns_twice_provider_requirements=[], function_count=5, call_site_count=3,
           unresolved_call_site_count=0, unmet=[], provider_qualified=False, library_exposure_admitted=False,
           rust_ovalue_boundary_qualified=False, frame_or_assembly_proof_included=False)
    for i, (facts, fn) in enumerate(zip(control["functions"], module["functions"], strict=True)):
        deps = sorted(CALLS) if i == 0 else []
        expect(facts, function_index=i, symbol=fn["name"], definition_present=not i,
               linkage="external", source_abi=fn.get("source_abi"), canonical_signature=save.canonical(module, fn),
               raw_declaration_effects=fn.get("control_effects", dict(returns_twice=False)),
               nonlocal_entry_abi_plan=None, referenced_symbols=deps, direct_call_dependencies=deps,
               block_address_dependencies=[], source_call_target_constraints=[])
        if i:
            expect(facts, call_sites=[])
    sites = control["functions"][0]["call_sites"]
    for block, (site, target, index) in enumerate(zip(sites, CALLS, (0, 1, 1), strict=True)):
        op = module["functions"][0]["blocks"][block]["instructions"][index]["operation"]
        callee = control["functions"][block + 1]
        expect(site, site=dict(caller_function_index=0, block=block, instruction=index, kind="call"),
               callee=dict(kind="direct_function", symbol=target, function_index=block+1, definition_present=False),
               original_callee_operand=op["callee"], original_arguments=op["args"],
               canonical_signature=callee["canonical_signature"], same_module_effective_returns_twice=False,
               raw_direct_declaration_effects=callee["raw_declaration_effects"], nonlocal_call_abi_plan=None,
               raw_site_effects=op.get("control_effects", dict(returns_twice=False)))
    return declaration


def caller_objects(unit, selected, row, module):
    inventory = row["object_inventory"]
    expect(row["source_action_contract"], object_inventory=inventory, original_abi_qualified=False,
           preexec_tool_closure_qualified=False, runtime_qualified=False, final_link_qualified=False)
    extra = [dict(name=n, typed_declaration=False, source_visibility=None,
                  effective_visibility="hidden" if n == "__stack_chk_fail_local" else "default",
                  untyped_operational_use_admitted=False) for n in EXTRA]
    expect(inventory["elf_module_symbols"], profile="undefined_symbols_v1", cross_unit_alias_exports=[],
           raw_assembly_sha256=module["elf_module_symbols"]["raw_sha256"],
           statement_count=len(module["elf_module_symbols"]["statements"]), undefined_obligations=extra,
           provider_qualification=False, owned_object_reproduction_required=True)
    evidence = {}
    for origin in SHAPES:
        raw = save.checked(selected[origin]).read_bytes()
        code = object_code(raw, origin)
        elf = jump.cross_elf()(raw, 243, 1)
        extent = [elf.index[".text"], 0, len(code)]
        expected = dict(entries={n: extent for n in STRONG + WEAK},
                        bindings={n: ["GLOBAL", "HIDDEN"] if n in STRONG else ["WEAK", "DEFAULT"]
                                  for n in STRONG + WEAK},
                        required_references={UNWIND: "DEFAULT", TARGET: "HIDDEN",
                                            MASK: "DEFAULT" if origin == "gcc" else "HIDDEN"})
        same(unit["symbol_evidence"][origin], expected, "changed restore ELF inventory")
        if origin == "owned":
            definitions = [dict(name=n, kind=2, binding=1 if n in STRONG else 2,
                                visibility=2 if n in STRONG else 0, bytes=len(code), comdat=None)
                           for n in sorted(STRONG + WEAK)]
            expect(inventory, definitions=definitions, undefined_symbols=sorted(CALLS + EXTRA),
                   code_and_cfi_relocations="structural_only", section_groups=[])
        evidence[origin] = dict(text=save.pair.identity(code), relocation="R_RISCV_CALL_PLT",
                                offset=SHAPES[origin][1][2], index=elf.symbol(TARGET)[0],
                                undefined=TARGET, visibility="hidden", addend=0)
    return evidence


def register_slots(stores, loads, interface):
    """Read V10 output views in jump-buffer order, independently of the V11 store list."""
    ra, sp, a0, *pairs = interface["exits"][0]["outputs"]
    registers = [ra, *pairs[::2], sp, *pairs[1::2]]
    require(len(registers) == 26, "incomplete register interface")
    for n, (reg, store, load) in enumerate(zip(registers, stores, loads, strict=True)):
        expect(store, record=131+n, primitives=5, decoded=dict(operation="store", base=a0, src=reg, offset=n*8))
        expect(load, record=114+n, primitives=5,
               decoded=dict(operation="load", base=a0, dst=reg, displacement=n*8))
    return registers


def restore_entry(replay, observation, saved):
    """Pair exact V10 loads with the V11 stores in source and register order."""
    unit, ver = replay["unit"], replay["verification"]
    expect(ver, target="rv64gc", checked_records=145, checked_bodies=1, unresolved_layout_sections=1,
           unresolved_external_symbols=0, provider_qualified=False, ordinary_native_admission=False,
           target_relocation_realization_verified=False, original_unit_completeness_verified=False,
           isa_equivalence_qualified=False, artifact_qualified=False, runtime_qualified=False,
           instruction_semantics_verified=False, native_realization_verified=False)
    continuation = dict(body=0, stack_load=127, transfer=142, stack_pointer=55, program_counter=115)
    expect(ver, unresolved_rv64_continuations=[continuation])
    expect(unit, profile=saved["profile"])
    expect(unit["declarations"], external_obligations=[])
    symbol, = unit["declarations"]["symbols"]
    expect(symbol, id=0, name=dict(name="named", value=TARGET), kind="function", visibility="default",
           binding="global", definition=dict(definition="body", section=0, body=0))
    body, = unit["bodies"]
    expect(body, id=0, symbol=0)
    contract = body["contract"]
    expect(contract, format="ocore-machine-body-contract-v10", symbol=TARGET, interface=save.pair.restore.interface(),
           profile=saved["profile"])
    block, = contract["blocks"]
    expect(block["terminator"], source_item=142, state=144,
           control=dict(control="restore_context", stack_pointer=55, program_counter=115))
    loads = observation["instructions"]
    stores = saved["stores"]
    ops = block["instructions"]
    require(len(stores) == 26 and len(loads) == 29 and len(ops) == 144, "incomplete restore selection")
    ra, sp, a0 = contract["interface"]["exits"][0]["outputs"][:3]
    a1 = contract["interface"]["entry"]["initialized"][-1]

    def step(pos, item, op, result=None, bits=64):
        expect(ops[pos], source_item=item, state_in=pos, state_out=pos+1, operation=op,
               result=dict(id=result, bits=bits) if result is not None else None)

    def write(dst, src):
        return dict(op="write_register", view=dst, value=src, mode="whole_storage")

    def constant(val):
        return dict(op="constant", little_endian=list(val.to_bytes(8, "little")))

    for n, reg in enumerate(register_slots(stores, loads[:26], contract["interface"])):
        base, value_id = 5*n, 4*n
        step(base, 114+n, dict(op="read_register", view=a0), value_id)
        step(base+1, 114+n, constant(n*8), value_id+1)
        step(base+2, 114+n, dict(op="binary", kind="wrapping_add", lhs=value_id, rhs=value_id+1), value_id+2)
        step(base+3, 114+n, dict(op="load", address=value_id+2, alignment=1), value_id+3)
        step(base+4, 114+n, dict(op="restore_rv64_stack", value=55) if reg == sp else write(reg, value_id+3))
    expect(loads[26], record=140, primitives=5, decoded=dict(operation="seqz", dst=a0, src=a1))
    expect(loads[27], record=141, primitives=4, decoded=dict(operation="add", dst=a0, lhs=a0, rhs=a1))
    expect(loads[28], record=142, primitives=5, decoded=dict(operation="ret"))
    step(130, 140, dict(op="read_register", view=a1), 104)
    step(131, 140, constant(0), 105)
    step(132, 140, dict(op="compare", kind="equal", lhs=104, rhs=105), 106, 1)
    step(133, 140, dict(op="cast", kind="zero_extend", value=106), 107)
    step(134, 140, write(a0, 107))
    step(135, 141, dict(op="read_register", view=a0), 108)
    step(136, 141, dict(op="read_register", view=a1), 109)
    step(137, 141, dict(op="binary", kind="wrapping_add", lhs=108, rhs=109), 110)
    step(138, 141, write(a0, 110))
    step(139, 142, dict(op="read_register", view=ra), 111)
    step(140, 142, constant(0), 112)
    step(141, 142, dict(op="binary", kind="wrapping_add", lhs=111, rhs=112), 113)
    step(142, 142, constant((1 << 64)-2), 114)
    step(143, 142, dict(op="binary", kind="and", lhs=113, rhs=114), 115)
    return dict(continuation=continuation, saved_registers=len(stores), bytes=8*len(stores), symbol=TARGET,
                binding="global", visibility="default", primitive_count=len(ops))


def result_case(val):
    """Compare the C expression val ?: 1 to the verified umax, sign extension and SEQZ+ADD."""
    require(type(val) is int and -(1 << 31) <= val < 1 << 31, "expected a signed i32")
    expected = val if val else 1
    mask = (1 << 64)-1
    unsigned = val & 0xffffffff
    word = max(unsigned, 1)  # Negative C values have the high bit set and remain unchanged.
    signed = word if word < 0x80000000 else word - (1 << 32)
    a1 = signed & mask
    a0 = (a1 + int(a1 == 0)) & mask
    require(signed == expected and a0 == expected & mask, "changed restore value")
    return dict(input_i32=val, expected_i32=expected, umax_u32=word, x11=f"{a1:016x}", x10=f"{a0:016x}")


def compare(source, module, save_report, save_replay, restore_report, restore_replay, selection):
    """Leave the unresolved C declaration and the GNU continuation visible together."""
    coverage = save.read(source["lowering"])
    unit = source["unit"]
    row, = [entry for entry in coverage["units"] if entry["id"] == unit["id"]]
    declaration = caller_receipt(coverage, unit, module, row)
    objects = caller_objects(unit, source["objects"], row, module)
    saved = dict(profile=save_replay["unit"]["profile"], stores=save_report["instructions"][3:-1])
    restored = restore_entry(restore_replay, restore_report, saved)
    raw = save.pair.file_bytes(Path(selection["path"]))
    expect(selection, identity=save.pair.identity(raw))
    elf = jump.cross_elf()(raw, 243, 1)
    text, code = jump.cross_text(elf)
    index, info, visibility, section, start, length = elf.symbol(TARGET)
    expect(restore_report["alignment"], source_item=110, relocation_section=elf.index[".rela.text"],
           riscv_align_addend=2, trailing_zero_bytes=2)
    require(len(code) == 108 and code[:2] == bytes((1, 0)) and code[106:] == bytes(2)
            and list(elf.relocations(".rela.text")) == [(0, 43, 2)], "changed GNU alignment, gap or padding")
    require((info, visibility, section, start, length) == (18, 0, text, 2, 104),
            "expected global default __longjmp in GNU assembly")
    expect(restore_report["frame"], symbol=dict(symbol_table=elf.index[".symtab"], symbol_index=index),
           extent=dict(section_index=text, start=start, size=length))
    same(declaration["symbol"], restored["symbol"], "crossed __longjmp name")
    return dict(c_declaration=declaration, callers=objects, assembly=restored,
                entry_names=list(STRONG + WEAK), values=[result_case(val) for val in VALUES],
                fields=dict(mask_saved_offset=208, mask_pointer_offset=216),
                obligations=["The hidden C declaration still needs an actual link to the default-visible GNU symbol.",
                             "The saved context must belong to a live frame and remain valid and accessible.",
                             "Unwind, signal handling, SP restoration, continuation and execution remain open."])
