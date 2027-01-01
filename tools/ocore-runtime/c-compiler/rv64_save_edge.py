#!/usr/bin/env python3
"""Check a static RV64 glibc save transfer against the imported sigjmp.c owner.

Supply a trusted glibc-jump-rv64-pair --gnu-objects pair.json and the
matching glibc-jumps --with-cross-unwind jumps.json. Keep their original
files and separately retained SHA-256 values. Run on x86-64 Linux with
bubblewrap, the original LLVM parser and the matching compiler checkout.
Only the selected host compilers run on configured assembly and typed inputs.
The check does not bind a symbol, link, execute target code or admit a provider.
See edge.json for the evidence, caller preconditions and open obligations.
"""
import argparse
from importlib import util
import json
from pathlib import Path
import platform
import sys


def sibling(stem):
    spec = util.spec_from_file_location(stem, Path(__file__).with_name(stem + ".py"))
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pair = sibling("rv64_jump_pair")
signal = sibling("rv64_sigjmp_compare")
asm, jump, p = signal.asm, signal.jump, signal.asm.p
expect, require, read, pin, checked, exact = asm.expect, asm.require, asm.read, asm.pin, asm.checked, asm.exact
LANE = pair.LANE
OWNER, MASK = signal.NAME, signal.DEST
READER = Path(__file__).resolve().parents[3] / "tests" / "ocore_llvm_source_inventory.py"
# Frozen compiler/reader profile of these upstream captures. A different
# LLVM library requires a separate profile, even with matching report paths.
PARSER = "ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09"
C_TARGET = dict(triple="riscv64-unknown-linux-gnu", data_layout="e-m:e-p:64:64-i64:64-i128:128-n32:64-S128",
                pointer_bits=64, little_endian=True, abi="lp64d", tls_profile=jump.TLS.replace("-", "_"),
                atomic_profile=None, strict_fp_profile="integer_only_v1")
GATES = dict(pair.GATES, dependency_closure_complete=False, target_code_executed=False,
             final_link_verified=False, original_abi_qualified=False, symbol_binding_verified=False)


def readmit(out, directory, tool, unit, config):
    """Use local verifier code and fixed command construction. Never replay saved argv."""
    parser = config["tools"]["llvm_library"]
    expect(parser, sha256=PARSER)
    checked(parser)
    helper = pin(READER)
    expect(config["tools"]["inventory_helper"], bytes=helper["bytes"], sha256=helper["sha256"])
    spec = dict(id=LANE, target=pair.TARGET, native_target=C_TARGET,
                import_profiles={"--tls-profile": jump.TLS})
    pair.checked_tool(tool)
    tools = dict(ocorec=tool["resolved"], llvm_library=parser)
    lane = out["readmission"] = dict(clang=dict(original_llvm=unit["consumed_llvm"]),
                                    claimed_module=unit["claimed_module"], metadata=unit["metadata"],
                                    commands=[], reader=helper, tools=tools)
    directory.mkdir()
    runner = p.imp.Replay(lane, directory, dict(tools=tools, environment={"PATH": "/usr/bin:/bin"}),
                          p.imp.load(READER))
    result = lane["result"] = p.check.Runner.readmit_unit(
        runner, lane["clang"], lane["claimed_module"], spec, directory)
    expect(result, status="GREEN", complete_olangc_artifact=False, original_inputs=[unit["consumed_llvm"]],
           claimed_module=lane["claimed_module"], **p.provider_proof(runner, spec))
    require(checked(result["fresh_owned_diagnostic_object"]).read_bytes() == checked(unit["object"]).read_bytes(),
            "fresh RV64 object differs from held C import")
    checked(parser)
    checked(helper)
    pair.checked_tool(tool)
    return read(result["module"])


def same(value, expected, reason):
    require(exact(value) == exact(expected), reason)


def local_paths(replay, observation):
    """Check both wrapper routes and the two local entry aliases before reporting cases."""
    unit = replay["unit"]
    declarations = unit["declarations"]["symbols"]
    require(len(declarations) == len(observation["symbols"]) == 6, "changed symbol inventory")
    paths = cases()
    # The exact object profile includes a two-byte alignment slot outside
    # setjmp's extent. R_RISCV_ALIGN is a linker obligation even for C.NOP.
    extents = [dict(section_index=1, start=start, size=size) for start, size in [(2, 4), (8, 2), (12, 100)]]
    for i, (body, slot) in enumerate([(0, 64), (1, 66), (2, 67), (2, 65), (0, 69)]):
        alias = i >= 3
        name = paths[body]["entries"][int(alias)]
        definition = (dict(definition="alias", target=body, addend=0) if alias else
                      dict(definition="body", body=body, section=0))
        expect(declarations[i], id=i, name=dict(name="named", value=name), definition=definition,
               binding="weak" if i == 4 else "global", visibility="default", kind="no_type" if alias else "function")
        expect(observation["symbols"][i], name=name, source=i, definition=definition, extent=extents[body],
               object=dict(symbol_table=18, symbol_index=slot))
        expect(unit["bodies"][body], id=body, symbol=body)
    for rec, body in [(115, 0), (123, 1), (127, None), (158, 2)]:
        expect(replay["records"][rec], id=rec, represented=True, body=body,
               kind="alignment" if body is None else "instruction")
    branch, = [r for r in observation["relocations"] if r["record"] == 115]
    expect(branch, kind=45, section_offset=4, symbol=observation["symbols"][3]["object"], addend=0)
    alignment, = [r for r in observation["relocations"] if r["record"] == 127]
    expect(alignment, kind=43, section_offset=10, symbol=dict(symbol_table=18, symbol_index=0), addend=2)


def save_exit(replay, observation):
    """Only the configured three-body profile is selected. A pending jump stays pending."""
    typed, ver = replay["unit"], replay["verification"]
    expect(typed["profile"], architecture="rv64", abi="riscv_lp64d", address_bits=64, byte_order="little",
           entry_stack_alignment=16, entry_stack_remainder=0, features=["user_register_bits"], cfi="required")
    local_paths(replay, observation)
    expect(ver, unresolved_external_symbols=1, ordinary_native_admission=False, provider_qualified=False,
           runtime_qualified=False, artifact_qualified=False, native_realization_verified=False,
           isa_equivalence_qualified=False,
           target_relocation_realization_verified=False, instruction_semantics_verified=False)
    pair.open_edges(True, ver)
    edges = ver["unresolved_rv64_transfers"]
    terminal = edges[2]
    expect(terminal, body=2, record=158,
           target=dict(route="named_jump", name=OWNER, symbol=5))
    expect(ver["rv64_entry_checks"][2], destination=dict(kind="undefined"))
    expect(edges[1]["target"], alignment=127, entry=129)
    decl = typed["declarations"]
    expect(decl, external_obligations=[dict(symbol=5, uses=[{"use": "declaration"},
           dict(use="instruction", record=158, operand=0, atom=0)])])
    symbol, = [s for s in decl["symbols"] if s["id"] == 5]
    expect(symbol, name=dict(name="named", value=OWNER), binding="global", kind="no_type", visibility="default",
           definition=dict(definition="undefined"))
    undefined, = [row for row in observation["symbols"] if row["name"] == OWNER]
    expect(undefined, source=5, definition=symbol["definition"], extent=None,
           object=dict(symbol_table=18, symbol_index=68))
    fixup, = [r for r in observation["relocations"] if r["record"] == terminal["record"]]
    expect(fixup, kind=17, symbol=undefined["object"], section_offset=108, addend=0)

    rows = observation["instructions"]
    require(len(rows) == 30, "incomplete GNU transfer")
    expect(rows[-1], record=158, word=0xf95ff06f, width=4, primitives=0, section_offset=108,
           decoded=dict(operation="jump", placeholder=-108))
    # A no-link JAL does not replace ra. Check the input register guarantees
    # and exact operations behind the two constant-producing wrappers.
    blocks = []
    for body, edge, entry in zip(typed["bodies"], edges, ("_setjmp", "setjmp", "__sigsetjmp"), strict=True):
        idx = edge["body"]
        expect(body, id=idx)
        kind = "rv64_pending_fallthrough" if idx == 1 else "rv64_pending_jump"
        contract = body["contract"]
        expect(contract, format="ocore-machine-body-contract-v11", symbol=entry,
               profile=typed["profile"], interface=pair.save.interface(kind))
        block, = contract["blocks"]
        expect(block["terminator"], source_item=edge["record"],
               control=dict(control="rv64_pending_transfer", target=edge["target"]))
        blocks.append(block["instructions"])
    interface = typed["bodies"][2]["contract"]["interface"]
    exit_, = interface["exits"]
    a0, a1 = exit_["outputs"]
    expect(rows[1], record=115, section_offset=4, width=2, word=0xa021, primitives=0,
           decoded=dict(operation="jump", placeholder=8))
    for n, rec, index in [(0, 114, 0), (1, 123, 2)]:
        expect(rows[index], record=rec, width=2, word=0x4581 + 4 * n, primitives=2,
               decoded=dict(operation="li", dst=a1, value=n))
        const, write = blocks[n]
        expect(const, source_item=rec, state_in=0, state_out=1, result=dict(id=0, bits=64),
               operation=dict(op="constant", little_endian=[n, 0, 0, 0, 0, 0, 0, 0]))
        expect(write, source_item=rec, state_in=1, state_out=2, result=None,
               operation=dict(op="write_register", view=a1, value=0, mode="whole_storage"))
    # The third body saves exactly ra, the twelve integer saved registers,
    # sp and twelve floating saved registers. No writes to either argument.
    ra, sp, *pairs = exit_["preserved"]
    saved = [ra, *pairs[::2], sp, *pairs[1::2]]
    require(len(blocks[2]) == 5 * len(saved), "unexpected primitive count in final body")
    for index, (row, src) in enumerate(zip(rows[3:-1], saved, strict=True)):
        expect(row, record=131 + index, primitives=5,
               decoded=dict(operation="store", offset=index * 8, src=src, base=a0))
        base = 4 * index
        sequence = [
            dict(op="read_register", view=a0),
            dict(op="constant", little_endian=list((index * 8).to_bytes(8, "little"))),
            dict(op="binary", kind="wrapping_add", lhs=base, rhs=base + 1),
            dict(op="read_register", view=src),
            dict(op="store", address=base + 2, value=base + 3, alignment=1)]
        for j, op in enumerate(sequence):
            step = 5 * index + j
            result = None if j == 4 else dict(id=base + j, bits=64)
            expect(blocks[2][step], source_item=131 + index, state_in=step, state_out=step + 1,
                   result=result, operation=op)
    return dict(symbol=OWNER, terminal=terminal, gnu_target=undefined, relocation=fixup,
                exit=exit_, pending=edges, wrapper_a1_values=[0, 1], stored_bytes=8 * len(saved))


def c_owner(module, unit):
    """Check the exact C calling convention and the two buffer address uses."""
    expect(module, format="ocore-native-module-v1", target=C_TARGET, globals=[], aliases=[], comdats=[],
           stack_protection=[dict(function=OWNER, kind="sspstrong", buffer_size=8)])
    expect(module["provenance"], input_sha256=unit["consumed_llvm"]["sha256"], frontend="LLVM IR")
    signal.abi(module)
    owner, mask = module["functions"]
    for fn in (owner, mask):
        expect(fn, alignment=0, comdat=None, intrinsic=None, managed_method=None, exception_handling=None,
               params=[dict(id=n, ty=t) for n, t in enumerate(fn["signature"]["params"])])
        require("control_effects" not in fn, "unexpected C control effects")
    # The fresh full typed comparison owns body identity. These accesses
    # additionally relate the ABI to the end of the assembly save area.
    entry, call, finish = owner["blocks"]
    expect(entry, id=0)
    expect(call, id=1)
    expect(finish, id=2)
    ptr, integer = owner["signature"]["params"]
    def field(inst, offset):
        op = inst["operation"]
        expect(inst["result"], ty=ptr)
        expect(op, op="gep", base=dict(kind="value", id=0), inbounds=True)
        expect(op["offset"], kind="int", bits=str(offset))
        expect(jump.source_type(module, op["offset"]["ty"]), kind="int", bits=64)
        return dict(kind="value", id=inst["result"]["id"])
    status_addr = field(finish["instructions"][-2], 208)
    mask_addr = field(call["instructions"][0], 216)
    expect(call["instructions"][1]["operation"], op="call", callee=dict(kind="symbol", name=MASK, ty=ptr),
           args=[dict(kind="int", ty=integer, bits="0"), dict(kind="null", ty=ptr), mask_addr],
           signature=mask["signature"])
    status = finish["instructions"][-1]["operation"]
    expect(status, op="store", pointer=status_addr, alignment=8, volatile=False)
    expect(status["value"], kind="value")
    expect(finish["instructions"][0]["result"], ty=integer, id=status["value"]["id"])
    expect(finish["terminator"], op="return", value=dict(kind="int", ty=integer, bits="0"))
    return canonical(module, owner)


def canonical(module, function):
    sig = function["signature"]
    return dict(sig, kind="function", params=[jump.source_type(module, t) for t in sig["params"]],
                result=jump.source_type(module, sig["result"]))


def object_evidence(unit, row, module):
    """Compare the overlapping C, object and control inventories."""
    inventory = row["object_inventory"]
    action = row["source_action_contract"]
    expect(action, object_inventory=inventory, original_abi_qualified=False,
           preexec_tool_closure_qualified=False, runtime_qualified=False, final_link_qualified=False)
    obj = checked(unit["object"]).read_bytes()
    code = signal.object_code(obj, "owned")
    elf = jump.cross_elf()(obj, 243, 1)
    index, info, visibility, section, offset, size = elf.symbol(OWNER)
    require((info, visibility, section, offset, size) == (18, 0, elf.index[".text"], 0, len(code)),
            "missing owned C function")
    same(unit["symbol_evidence"]["owned"], dict(entries={OWNER: [section, offset, size]},
         bindings={OWNER: ["GLOBAL", "DEFAULT"]}, required_references={MASK: "HIDDEN"}),
         "different C symbol observation")
    undefined = sorted(s[0] for s in elf.symbols if s[0] and s[3] == 0)
    expect(inventory, definitions=[dict(name=OWNER, kind=2, binding=1, visibility=0, bytes=size, comdat=None)],
           code_and_cfi_relocations="structural_only", section_groups=[], undefined_symbols=undefined)
    extra = ["__GI_memcpy", "__GI_memmove", "__GI_memset", "__stack_chk_fail_local"]
    same(undefined, sorted([MASK, *extra]), "changed C undefined symbols")
    obligations = [dict(name=s, typed_declaration=False, source_visibility=None,
                        effective_visibility="hidden" if s == "__stack_chk_fail_local" else "default",
                        untyped_operational_use_admitted=False) for s in extra]
    symbols = module["elf_module_symbols"]
    expect(inventory["elf_module_symbols"], raw_assembly_sha256=symbols["raw_sha256"],
           statement_count=len(symbols["statements"]), profile="undefined_symbols_v1", cross_unit_alias_exports=[],
           undefined_obligations=obligations, owned_object_reproduction_required=True, provider_qualification=False)
    control = row["nonlocal_control_requirements"]
    expect(control, schema="ocore-native-control-requirements-v1", unit_id=unit["id"], source_target=C_TARGET,
           input_sha256=unit["consumed_llvm"]["sha256"],
           module_file_sha256=unit["claimed_module"]["sha256"], function_count=2, call_site_count=1,
           unresolved_call_site_count=0, has_nonlocal_effects=False, returns_twice_provider_requirements=[],
           unmet=[], provider_qualified=False, library_exposure_admitted=False, rust_ovalue_boundary_qualified=False,
           frame_or_assembly_proof_included=False)
    owner, decl = control["functions"]
    ordinary = dict(returns_twice=False)
    for idx, (fn, ir) in enumerate(zip((owner, decl), module["functions"], strict=True)):
        deps = [] if idx else [MASK]
        expect(fn, function_index=idx, symbol=ir["name"], definition_present=bool(ir["blocks"]),
               linkage="external", source_abi=ir["source_abi"], canonical_signature=canonical(module, ir),
               direct_call_dependencies=deps, referenced_symbols=deps, block_address_dependencies=[],
               source_call_target_constraints=[], nonlocal_entry_abi_plan=None, raw_declaration_effects=ordinary)
    expect(decl, call_sites=[])
    call = module["functions"][0]["blocks"][1]["instructions"][1]["operation"]
    site, = owner["call_sites"]
    expect(site, site=dict(caller_function_index=0, block=1, instruction=1, kind="call"),
           original_callee_operand=call["callee"], original_arguments=call["args"],
           canonical_signature=decl["canonical_signature"],
           callee=dict(kind="direct_function", symbol=MASK, function_index=1, definition_present=False),
           raw_site_effects=ordinary, raw_direct_declaration_effects=ordinary,
           same_module_effective_returns_twice=False, nonlocal_call_abi_plan=None)
    return dict(symbol=OWNER, symbol_table=elf.index[".symtab"], symbol_index=index, section=section,
                start=offset, bytes=size, code_and_cfi_relocations="structural_only",
                undefined=undefined, module_assembly_obligations=obligations)


def export(lane, coverage, module):
    """The C cohort selected a unique definition. This does not bind the assembly edge."""
    expect(coverage, schema="ocore-runtime-lowering-v1", architecture="riscv64",
           name="glibc-shared-jump-unwind-actions-" + LANE, unit_lowering_complete=True,
           provider_admission_complete=True, symbol_closure_complete=False, module_set_complete=False,
           artifact_complete=False, runtime_complete=False, link_performed=False)
    expect(lane, signal_resolution=jump.signal_resolution(coverage, lane["units"], arch="riscv64"))
    unit = lane["units"]["sigjmp"]
    contract = c_owner(module, unit)
    selection = json.dumps([coverage["name"], unit["id"]], separators=(",", ":"))
    table = coverage["symbol_inventory"]
    candidate = dict(unit=selection, linkage="external", contract=contract, alignment=0,
                     alias_of=None, comdat=None, retained_group=True)
    def rows(key):
        return [item for item in table[key] if item["symbol"] == OWNER]
    same(rows("definitions"), [dict(candidate, storage_layout=None, symbol=OWNER)], "C definition differs")
    resolution = dict(symbol=OWNER, candidates=[dict(candidate, ordinal=0)], selected_unit=selection,
                      selected_linkage="external", rule="strong definition overrides weak definitions", compatible=True)
    same(rows("export_resolutions"), [resolution], "ambiguous or changed C export")
    require(table["image_visibility"][OWNER] == "default" and not rows("control_bindings")
            and not rows("declarations"), "changed preemption or C transfer contract")
    refs = [ref for ref in table["definition_references"] if ref["definition"] == OWNER]
    same(refs, [dict(unit=selection, symbol=MASK, definition=OWNER, resolved=True,
                     resolved_unit=lane["signal_resolution"]["resolved_unit"], builtin=False)],
         "inconsistent C dependency")
    row, = [item for item in coverage["units"] if item["id"] == unit["id"]]
    return dict(export=resolution, reference=refs[0], image_visibility="default",
                owned_object=object_evidence(unit, row, module), cohort_provider_admission_complete=True,
                symbol_closure_complete=False, runtime_complete=False)


def recorded(folder, name, spec, tools, old, recipe):
    """Recheck one held pair member and command identity, without dispatch."""
    unit = folder / "unit"
    saved = folder / "recipe.json"
    expect(old, replay_matched=True, recipe=pin(saved))
    same(read(old["recipe"]), recipe, "changed recipe")
    report = read(pin(unit / "report.json"))
    expect(report, schema="ocore-native-assembly-unit-report-v1", target=pair.TARGET, status="RECONSTRUCTED",
           records=165 if name == "setjmp" else 145, syntax_problems=[], declaration_issues=[], failures=[],
           original_source_authenticated=False, frontend_invoked=False, original_unit_completeness_qualified=False,
           selected_floor_authority_authenticated=False, dependency_closure_complete=False, **pair.GATES)
    owner = spec.syntax.parent / LANE / name
    require(pair.read_floor(unit, "recipe.json", report["recipe"]) == saved.read_bytes()
            and pair.read_floor(unit, "configured.s", report["configured"]) ==
            pair.file_bytes(owner / recipe["configured"]), "held configured input or recipe changed")
    selection = unit / "selection.json"
    target = folder / "replay.json"
    expected = [
        ("olangc", ["--native-runtime", "--native-runtime-output", "machine-unit", saved, "--native-isa",
                    "riscv64", "--native-runtime-source", owner, "-o", unit]),
        ("ocorec", [unit / "configured.s", "--input-kind", "configured-assembly", "--assembly-selection",
                    selection, "--assembly-selection-sha256", pin(selection)["sha256"], "--target", pair.TARGET,
                    "--emit", "machine-unit", "-o", target])]
    for (key, argv), step in zip(expected, old["commands"], strict=True):
        # Inspect pinned prior executables only. They are never selected from a report.
        tool = tools[key]
        expect(tool, resolved=pin(Path(tool["argv0"])))
        expect(step, argv=[tool["argv0"], *map(str, argv)], cwd=str(folder), exit_code=0,
               stdout=pin(folder / (key + ".stdout")), stderr=pin(folder / (key + ".stderr")))
    replay = read(pin(target))
    expect(old, **pair.compare(name, folder, recipe, report, replay))
    return report["gnu_rv64_object"]


def selection(held, path, output):
    expect(held, schema="ostadix.rv64-jump-pair/v1", status="REPLAYED", failures=[],
           target_code_executed=False, **pair.GATES)
    require(held.get("gnu_objects") is True, "rerun glibc-jump-rv64-pair with --gnu-objects")
    require(set(held["units"]) == set(pair.UNITS), "incomplete jump pair")
    inputs = held["inputs"]
    spec = argparse.Namespace(syntax=checked(inputs["syntax"]), jump_asm=checked(inputs["jump_asm"]),
                              syntax_sha256=inputs["syntax"]["sha256"], jump_asm_sha256=inputs["jump_asm"]["sha256"],
                              output=output, gnu_objects=True)
    expect(held["requested"], syntax_sha256=spec.syntax_sha256, jump_asm_sha256=spec.jump_asm_sha256)
    current, recipes = pair.select(spec)
    same(current, inputs, "crossed input reports")
    observations = {name: recorded(path.parent / name, name, spec, held["compilers"],
                                   held["units"][name], recipe) for name, recipe in recipes.items()}
    return spec, recipes, observations


def c_selection(path, assembly, *, name="sigjmp"):
    config = read(assembly["toolchain"])
    objects, unit, compiler = signal.c_inputs(path, assembly, config, name=name)
    member = {"sigjmp": "setjmp", "longjmp": "__longjmp"}[name]
    root = path.parent / LANE
    source = root / f"product/capture/source-origin/source/sysdeps/riscv/{member}.S"
    original = assembly["lanes"][LANE]["units"][member]
    require(checked(original["original_source"]).read_bytes() == source.read_bytes(),
            "C and GNU source trees differ")
    lane = read(pin(path))["lanes"][LANE]
    expect(lane, lowering=pin(root / "product/lowered/coverage.json"))
    return config, dict(objects=objects, compiler=compiler, unit=unit, lowering=lane["lowering"],
                        source=pin(source), original=original["original_source"]), lane


def cases():
    return [
        dict(entries=["_setjmp", "__GI__setjmp"], body_path=[0, 2], x11="constant zero"),
        dict(entries=["setjmp"], body_path=[1, 2], x11="constant one"),
        dict(entries=["__sigsetjmp", "__GI___sigsetjmp"], body_path=[2],
             x11="caller must supply a sign-extended i32")]


def check(args, out):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "requires x86-64 Linux")
    root = args.output
    for role in ("pair", "jumps"):
        out["inputs"][role] = pin(getattr(args, role))
        expect(out["inputs"][role], sha256=getattr(args, role + "_sha256"))
    original = read(out["inputs"]["pair"])
    spec, recipes, observations = selection(original, args.pair, root)
    out["assembly_inputs"] = original["inputs"]
    assembly = read(original["inputs"]["jump_asm"])
    config, source, lane = c_selection(args.jumps, assembly)
    out["c_selection"] = source
    out["compilers"] = tools = {name: pair.compiler(name, getattr(args, name)) for name in ("olangc", "ocorec")}
    def reconstruct(name, result):
        result["reconstruction"] = fresh = dict(replay_matched=False)
        pair.reconstruct(spec, name, recipes[name], tools, fresh)
        observed = read(fresh["report"])["gnu_rv64_object"]
        same(observed, observations[name], "fresh GNU comparison differs from selected source edge")
        same(fresh["typed_unit"], original["units"][name]["typed_unit"], "fresh machine unit differs")
        return observed, read(fresh["replay"])

    save, replay = reconstruct("setjmp", out)
    obj = recipes["setjmp"]["gnu_rv64_object"]
    data = pair.file_bytes(Path(obj["path"]))
    expect(obj, identity=pair.identity(data))
    elf = jump.cross_elf()(data, 243, 1)
    require(elf.data(elf.index[".text"], 1)[10:12] == bytes((1, 0)), "changed fallthrough C.NOP")
    outgoing = save_exit(replay, save)
    module = readmit(out, root / "readmission", tools["ocorec"], source["unit"], config)
    cohort = export(lane, read(source["lowering"]), module)
    require(outgoing["symbol"] == cohort["owned_object"]["symbol"], "crossed transfer target")
    edge = dict(assembly=outgoing, c_definition=cohort,
                c_inputs=["x10 pointer AS0", "x11 sign-extended i32"],
                c_result="x10 sign-extended i32", paths=cases(),
                fields=dict(mask_saved_offset=208, mask_pointer_offset=216),
                obligations=["The caller must supply ra, a 16-byte aligned stack and valid GP, TP and FP context.",
                             "x10 must address a writable 8-byte aligned jump buffer of at least 344 bytes.",
                             "Local paths require actual symbol binding, alignment and layout.",
                             "The C symbol has default visibility. Its runtime owner is unbound.",
                             "Signal handling, unwind, provider closure and runtime execution remain open."])
    if args.with_restore:
        restore = sibling("rv64_restore_edge")
        out["restore"] = extra = {}
        restored, second = reconstruct("__longjmp", extra)
        config2, caller, lane2 = c_selection(args.jumps, assembly, name="longjmp")
        extra["c_selection"] = caller
        same(config2, config, "different toolchain for C restore")
        same(lane2, lane, "crossed C action cohorts")
        same(caller["compiler"], source["compiler"], "different compiler for C caller")
        require(caller["unit"]["id"] != source["unit"]["id"], "repeated C action")
        imported = readmit(extra, root / "readmission-restore", tools["ocorec"], caller["unit"], config)
        reciprocal = restore.compare(caller, imported, save, replay, restored, second,
                                     recipes["__longjmp"]["gnu_rv64_object"])
        same(c_selection(args.jumps, assembly, name="longjmp")[1], caller, "C restore selection changed")
        same(reciprocal["fields"], edge["fields"], "conflicting jump-buffer fields")
    for tool in tools.values():
        pair.checked_tool(tool)
    for record in out["inputs"].values():
        checked(record)
    for selection_result in ([out, extra] if args.with_restore else [out]):
        fresh = selection_result["reconstruction"]
        for role in ("report", "recipe", "artifact", "replay"):
            checked(fresh[role])
        result = selection_result["readmission"]["result"]
        for role in ("module", "verification", "fresh_owned_diagnostic_object", "claimed_verification",
                     "original_ir_readmission", "preservation", "source_inventory", "metadata_diagnostic_receipt"):
            checked(result[role])
        for item in selection_result["readmission"]["commands"] + fresh["commands"]:
            checked(item["stdout"])
            checked(item["stderr"])
    same(selection(original, args.pair, root)[1:], (recipes, observations), "assembly selection changed")
    same(c_selection(args.jumps, assembly)[1], source, "C source selection changed")
    if args.with_restore:
        out.update(restore_interface_checked=True, restore_edge=reciprocal)
    out.update(status="CHECKED", static_interface_checked=True, edge=edge)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("pair", "jumps"):
        parser.add_argument("--" + key, required=True, type=Path)
        parser.add_argument("--" + key + "-sha256", required=True)
    for tool in ("olangc", "ocorec"):
        parser.add_argument("--" + tool, type=Path)
    parser.add_argument("--with-restore", action="store_true",
                        help="also re-import longjmp.c, check the GNU restore layout and compare signed values")
    parser.add_argument("--output", required=True, type=Path, help="new directory outside both inputs")
    args = parser.parse_args()
    try:
        for path in (args.pair, args.jumps):
            require(not args.output.resolve().is_relative_to(path.resolve().parent),
                    "keep output outside the input directories")
        args.output.mkdir(mode=0o700, parents=True)
        args.output = args.output.resolve(strict=True)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(f"choose a new writable output directory ({exc})")
    out = dict(schema="ostadix.rv64-save-edge/v1", status="FAILED", static_interface_checked=False,
               profile="glibc-2.39-rv64gc-lp64d-static-save-v1", failures=[], inputs={}, **GATES)
    if args.with_restore:
        out.update(schema="ostadix.rv64-save-restore-edges/v1", restore_interface_checked=False,
                   profile="glibc-2.39-rv64gc-lp64d-static-save-restore-v1")
    try:
        args.pair = args.pair.resolve(strict=True)
        args.jumps = args.jumps.resolve(strict=True)
        check(args, out)
    # Both acceptance.Unmet and independent InventoryMismatch derive from
    # AssertionError. Preserve the failing step and the logs for each.
    except (*pair.ERRORS, AssertionError) as exc:
        out["failures"].append(str(exc))
    path = args.output / "edge.json"
    pair.syntax.save(path, out)
    print(json.dumps(dict(report=str(path), status=out["status"], failures=out["failures"],
                          static_interface_checked=out["static_interface_checked"], **GATES,
                          **(dict(restore_interface_checked=out["restore_interface_checked"])
                             if args.with_restore else {}))))
    return int(out["status"] != "CHECKED")


if __name__ == "__main__":
    sys.exit(main())
