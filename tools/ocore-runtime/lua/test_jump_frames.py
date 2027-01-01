"""Mutate the actual retained Lua caller maps without executing target code."""
import argparse
import importlib.util
from pathlib import Path
import sys
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("jump_frames", Path(__file__).with_name("jump_frames.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)


def receipt_controls(coverage, lane, witness, assembly, obj, target, config, expected):
    args = (coverage, lane, witness, assembly, obj, target, config)
    check = jump.verify_frame_receipt
    current = "nonlocal_frame_evidence_schema" in coverage
    buffer = "buffer_candidate_sha256" in expected
    typed = "buffer_layout" in expected
    resume = "resume_flow_sha256" in expected
    rewind = "rewind_sha256" in expected
    jump.fields({"result": check(*args, required=current, require_buffer=buffer,
                                require_layout=typed, require_resume=resume, require_rewind=rewind)}, result=expected)
    count = 0

    def refused(why, *, strict=False, require_buffer=buffer, require_layout=False, require_resume=False,
                require_rewind=False):
        nonlocal count
        try:
            check(*args, required=strict, require_buffer=require_buffer, require_layout=require_layout,
                  require_resume=require_resume, require_rewind=require_rewind)
        except jump.check.Unmet as exc:
            jump.require(why in str(exc), f"wrong frame receipt refusal: {exc}")
            count += 1
            return
        raise AssertionError(f"accepted invalid frame evidence: {why}")

    if not current:
        refused("missing nonlocal frame evidence schema", strict=True)
        return count
    unit, = [u for u in coverage["units"] if u["id"] == lane["id"]]
    other = next(u for u in coverage["units"] if u["id"] != lane["id"])
    receipt = unit["independent_object_reproduction"]
    if buffer and not typed:
        refused("missing typed buffer layout", require_layout=True)
    frame = unit["nonlocal_frame_evidence"]
    missing = object()

    def reject(row, key, value, why):
        old = row.pop(key, missing)
        try:
            if value is not missing:
                row[key] = value
            refused(why)
        finally:
            row.pop(key, None)
            if old is not missing:
                row[key] = old

    reject(coverage, "nonlocal_frame_evidence_schema", missing, "missing nonlocal frame evidence schema")
    reject(coverage, "nonlocal_frame_evidence_schema", "v0", "unexpected nonlocal_frame_evidence_schema")
    v2 = expected["schema"] == jump.EVIDENCE_V2
    crossed = jump.EVIDENCE_V1 if v2 else jump.EVIDENCE_V2
    reject(coverage, "nonlocal_frame_evidence_schema", crossed, "unexpected nonlocal_frame_evidence_schema")
    reject(frame, "schema", crossed, "unexpected nonlocal_frame_evidence")
    reject(frame["report"], "format", jump.FRAME_V1 if v2 else jump.FRAME_V2,
           "unexpected nonlocal_frame_evidence")
    reject(unit, "nonlocal_frame_evidence", missing, "missing or crossed")
    reject(other, "nonlocal_frame_evidence", frame, "missing or crossed")
    reject(unit, "independent_object_reproduction", missing, "missing or crossed")
    reject(unit, "lowered", True, "unexpected lowered")
    reject(coverage, "runtime_complete", True, "unexpected runtime_complete")
    reject(coverage, "module_set_complete", True, "unexpected module_set_complete")
    reject(coverage, "native_execution_qualified", True, "unexpected native_execution_qualified")
    reject(coverage["nonlocal_control_inventory"], "admitted", True, "unexpected admitted")
    reject(unit["nonlocal_control_requirements"], "has_nonlocal_effects", False, "nonlocal Lua units")
    site = frame["report"]["functions"][0]["call_sites"][0]
    for row, key, bad in [
            (frame, "unit_id", other["id"]), (frame, "provider_qualified", True),
            (frame, "runtime_accepted", 0), (frame, "control_closure_complete", True),
            (frame, "object_sha256", "0" * 64), (frame, "module_file_sha256", "0" * 64),
            (frame, "object_bytes", len(obj) + 1), (site, "result_capture_after_resume", False),
            (site, "continuation_sp_from_fp", 0), (frame["report"], "functions", [])]:
        reject(row, key, bad, "unexpected nonlocal_frame_evidence")

    if buffer:
        key = "nonlocal_buffer_candidates"
        candidate, = unit[key]
        pub, terminal = candidate["publication"], candidate["terminal"]
        for attr, bad, why in [
                ("target_cpu", " ", "malformed buffer source ABI"),
                ("target_features", "bare", "malformed buffer source ABI"),
                ("intrinsic", "substitute", "unexpected intrinsic"),
                ("call_target_constraints", [{}], "unexpected call_target_constraints")]:
            module = jump.check.unique_json(witness["native_module_json"].encode())
            for edge in (pub, terminal):
                for which in ("function_index", "callee_function_index"):
                    function = module["functions"][edge[which]]
                    if attr in ("target_cpu", "target_features"):
                        function["source_abi"][attr] = bad
                    elif which == "callee_function_index":
                        function[attr] = bad
            try:
                jump.buffer_candidate(coverage["units"], lane, module, jump.linux.ROUTES[target["id"]][1],
                                      required=True)
            except jump.check.Unmet as exc:
                jump.require(why in str(exc), f"wrong buffer refusal: {exc}")
                count += 1
            else:
                raise AssertionError(f"accepted invalid buffer source: {attr}")
        reject(unit, key, missing, "missing or crossed buffer candidates")
        reject(other, key, unit[key], "missing or crossed buffer candidates")
        for row, field, bad in [
                (unit, key, []), (unit, key, unit[key] * 2),
                (candidate, "provider_qualified", True), (candidate, "live_handler_proved", True),
                (candidate, "state_field_offset", 0), (candidate, "buffer_transport", {}),
                (pub, "function_index", terminal["function_index"]), (pub, "previous", 3),
                (pub, "slot", 2), (pub, "publish_instruction", 8), (pub, "allocation_bytes", 1),
                (pub["origin"], "allocation_offset", 0), (terminal, "status_offset", 8),
                (terminal, "guard_block", False), (terminal, "argument", 3),
                (terminal, "integer_bits", "0"), (terminal, "loaded", 2),
                (terminal, "callee_function_index", pub["callee_function_index"])]:
            reject(row, field, bad, "unexpected nonlocal_buffer_candidates")
    else:
        refused("missing or crossed buffer candidates", require_buffer=True)

    if resume:
        key = "nonlocal_resume_candidates"
        flow, = unit[key]
        crossed = unit.pop(key)
        refused("missing or crossed resume flow", require_resume=True)
        other[key] = crossed
        refused("missing or crossed resume flow")
        unit[key] = other.pop(key)
        for field in list(flow):
            reject(flow, field, missing, "unexpected nonlocal_resume_candidates")
        for row in flow["join_inputs"]:
            for field in list(row):
                reject(row, field, False, "unexpected nonlocal_resume_candidates")
        reject(flow, "join_inputs", flow["join_inputs"][::-1], "unexpected nonlocal_resume_candidates")
        reject(flow, "save_block", False, "unexpected nonlocal_resume_candidates")
        reject(flow, "provider_qualified", True, "unexpected nonlocal_resume_candidates")
    elif typed:
        refused("missing or crossed resume flow", require_resume=True)

    key = "nonlocal_rewind_candidates"
    if rewind:
        record, = unit[key]
        entries = unit.pop(key)
        refused("missing or crossed handler rewind", require_rewind=True)
        other[key] = entries
        refused("missing or crossed handler rewind")
        unit[key] = other.pop(key)
        reject(other, key, entries, "missing or crossed handler rewind")
        for invalid in (None, [], entries * 2, [dict(record, restore_pairing="innermost")]):
            reject(unit, key, invalid, "unexpected nonlocal_rewind_candidates")
        for field, actual in list(record.items()):
            reject(record, field, missing, "unexpected nonlocal_rewind_candidates")
            bad = not actual if type(actual) is bool else actual + 1 if type(actual) is int else "v0"
            reject(record, field, bad, "unexpected nonlocal_rewind_candidates")
        reject(record, "entry_block", False, "unexpected nonlocal_rewind_candidates")
        reject(record, "current", record["next"], "unexpected nonlocal_rewind_candidates")
        reject(record, "terminal_function_index", record["publication_function_index"],
               "unexpected nonlocal_rewind_candidates")
        reject(unit, "nonlocal_resume_candidates", missing, "handler rewind requires resume flow")
        reject(lane["frame"]["handler_rewind"], "restore_pairing", "innermost", "unexpected handler_rewind")
    elif resume:
        refused("missing or crossed handler rewind", require_rewind=True)

    folder = Path(receipt["evidence_directory"])
    reject(receipt, "evidence_directory", str(folder.parent.parent / folder.name), "crossed object reproduction")
    for key, bad in [
            ("exact_byte_identity", False), ("status", False), ("assembler_stable", False),
            ("assembler_sha256", "0" * 64), ("argv", receipt["argv"] + ["-fPIC"]),
            ("assembly_map", {}), ("inputs_before", {}), ("inputs_after", {}),
            ("reproduced_object_sha256", "0" * 64), ("native_execution_qualified", True)]:
        reject(receipt, key, bad, "unexpected independent_object_reproduction")

    # Alter reads in this process only. Do not change retained evidence.
    with patch.object(Path, "glob", return_value=[folder / "inputs-verify-1-1.json"]):
        refused("missing or malformed verification observations")
    original = Path.read_bytes
    for name, why in [
            ("module.s", "reproduced module.s"), ("module.o", "reproduced module.o"),
            ("module.native.json", "reproduced module.native.json"),
            ("inputs-before.json", "wrong observations"), ("inputs-after.json", "wrong observations"),
            (next(folder.glob("inputs-verify-*.json")).name, "wrong observations"),
            ("invocation.json", "invocation differs"), ("receipt.json", "retained object receipt differs"),
            ("stdout", "unexpected independent_object_reproduction"),
            ("stderr", "unexpected independent_object_reproduction")]:
        with patch.object(Path, "read_bytes", lambda path: b"{}" if path == folder / name else original(path)):
            refused(why)
    return count


def controls(target, lane, other, config):
    coverage = jump.read_json(lane["lowering"])
    unit, = [u for u in coverage["units"] if u["id"] == lane["id"]]
    req = unit["nonlocal_control_requirements"]
    source = jump.read_json(lane["source_inventory"])
    witness = jump.read_json(lane["mapped.json"])
    assembly, obj = jump.data(lane["mapped.s"]), jump.data(lane["mapped.o"])
    control = witness["nonlocal_control"]
    frame, = control["functions"]
    site, = frame["call_sites"]

    def validate(*args):
        return jump.validate(*args, library=config["tools"]["llvm_library"])

    args = (target, lane, req, source, witness)
    jump.fields(lane, frame=validate(*args, assembly, obj))
    count = receipt_controls(coverage, lane, witness, assembly, obj, target, config, lane["frame_evidence"])

    absent = object()

    def reject(label, expected, *changes, code=assembly, artifact=obj, check_handler=None, probe=None):
        nonlocal count
        previous = [(row, key, row.get(key, absent) if isinstance(row, dict) else row[key])
                    for row, key, _ in changes]
        try:
            for row, key, value in changes:
                row[key] = value
            if probe is not None:
                probe()
            elif check_handler is not None:
                jump.handler(*check_handler)
            else:
                validate(*args, code, artifact)
        except jump.check.Unmet as error:
            if expected not in str(error):
                raise AssertionError(f"{label} failed for the wrong reason: {error}") from error
            count += 1
            return
        finally:
            for row, key, value in previous:
                if value is absent:
                    del row[key]
                else:
                    row[key] = value
        raise AssertionError(f"accepted {label}")

    decoder = lane["decoder"]
    for key, value in (("argv", other["decoder"]["argv"]), ("cwd", other["decoder"]["cwd"]),
                       ("environment", {}), ("status", False)):
        reject("changed decoder " + key, "unexpected " + key, (decoder, key, value))
    for stream in ("stdout", "stderr"):
        reject("crossed decoder " + stream, "unexpected path", (decoder, stream, other["decoder"][stream]))
        reject("changed decoder " + stream, "file bytes differ", (decoder[stream], "sha256", "0" * 64))

    module = jump.read_json(lane["module"])
    types = module["types"]
    arch = jump.linux.ROUTES[target["id"]][1]
    for name, saving in [(jump.SAVE, True), (jump.THROW, False)]:
        body, = [f for f in module["functions"] if f["name"] == name]
        blocks = body["blocks"]
        entry = blocks[0]
        ins = entry["instructions"]
        args_handler = (body, types, arch, saving, jump.noreturn_fields(module))
        # Exercise the isolated typed-body checks, independent of file pins.
        jump.handler(*args_handler)

        def changed(label, row, key, replacement, expected="block"):
            reject(f"{name} {label}", expected, (row, key, replacement), check_handler=args_handler)

        def clear(address):
            null = dict(kind="null", ty=types.index(jump.PTR))
            return dict(result=None, operation=dict(op="store", pointer=jump.value(address),
                                                    value=null, alignment=8, volatile=False))

        index = 6 if saving else 0
        changed("handler field", ins[index]["operation"]["offset"], "bits", "80")
        changed("wrong entry", body, "entry", 1, "entry")
        changed("changed alignment", body, "alignment", False, "alignment")
        constraint = dict(site=dict(function=name, block=1 if saving else 5, instruction=0,
                                    instruction_count=1, source_instruction=0), callees=[])
        changed("invented indirect constraint", body, "call_target_constraints", [constraint],
                "call_target_constraints")
        caller, = [f for f in req["functions"] if f["symbol"] == name]
        reject(f"{name} invented target set", "source_call_target_constraints",
               (caller, "source_call_target_constraints", [constraint]))
        changed("extra block", body, "blocks", blocks + [dict(blocks[-1], id=len(blocks))])
        changed("duplicated block id", blocks[1], "id", 0)
        changed("boolean offset type", ins[index]["operation"]["offset"], "ty", False)
        changed("lost alignment", ins[index + 1]["operation"], "alignment", 1)
        changed("misdirected guard", entry["terminator"], "on_true", entry["terminator"]["on_false"])
        if saving:
            callback = blocks[1]["instructions"]
            join = blocks[2]["instructions"]
            changed("previous handler", ins[8]["operation"], "value", jump.value(3))
            changed("handler publication", ins[9]["operation"], "pointer", jump.value(4))
            if "buffer_layout" in lane["frame_evidence"]:
                claim = ins[0]["operation"]["source_layout"]
                rows = source["functions"][jump.SAVE]["nonlocal_allocas"]
                changed("layout element", claim, "element", -1, "buffer type index")
                changed("layout count", claim, "count", True, "count")
                changed("typed allocation extent", ins[0]["operation"], "size", 1, "size")
                outer = types[claim["element"]]
                array = types[outer["fields"][1]]
                env = types[array["element"]]
                changed("array count", array, "len", True, "buffer type")
                changed("packing", outer, "packed", 0, "buffer type")
                changed("field order", env, "fields", env["fields"][::-1], "buffer")
                changed("aliased type", array, "element", claim["element"], "buffer")
                for field, bad in (("alignment", 4), ("size", 1), ("element", jump.I32),
                                   ("count", True), ("result_id", 0), ("block", False)):
                    reject("original layout " + field, "nonlocal_allocas", (rows[0], field, bad))
                reject("unexpected source tag", "nonlocal_allocas", (rows[0], "bytes", 8))
                reject("duplicated source layout", "nonlocal_allocas",
                       (source["functions"][jump.SAVE], "nonlocal_allocas", rows * 2))
            changed("handler restore", join[1]["operation"], "value", jump.value(3))
            changed("lost lifetime end", join[4]["operation"], "end", False)
            changed("premature end", blocks[1], "instructions", [join[4], *callback])
            changed("lifetime restart", blocks[2], "instructions", [*join, ins[3]])
            for address in (3, 7):
                changed(f"clobbered link %{address}", blocks[1], "instructions", [*callback, clear(address)])
            changed("premature publication", entry, "instructions", [*ins[:8], ins[9], ins[8], *ins[10:]])
            changed("callback branch", blocks[1]["terminator"], "target", 0)
            changed("callback state", callback[0]["operation"]["args"], 0, jump.value(2))
            changed("callback target", callback[0]["operation"], "callee", jump.value(2))
            changed("nCcalls restore", join[2]["operation"], "value", jump.value(10))
            changed("status volatility", join[3]["operation"], "volatile", False)
            changed("buffer offset", ins[10]["operation"]["offset"], "bits", "16")
        else:
            def op(block, ordinal):
                return blocks[block]["instructions"][ordinal]["operation"]

            changed("clobbered lookup", entry, "instructions", [*ins, clear(2)])
            throwing = blocks[1]["instructions"]
            changed("jump tail", blocks[1], "instructions", [*throwing, throwing[1]])
            changed("premature jump", blocks[1], "instructions", [throwing[i] for i in (0, 2, 3, 1)])
            changed("status volatility", op(1, 1), "volatile", False)
            changed("buffer offset", op(1, 2)["offset"], "bits", "16")
            changed("reset state", op(2, 2)["args"], 0, jump.value(8))
            changed("main handler", op(2, 5)["offset"], "bits", "88")
            changed("null path reentry", blocks[2]["terminator"], "on_false", 1)
            changed("copy distance", op(3, 7)["offset"], "bits", "16")
            changed("copy width", blocks[3]["instructions"][8]["result"], "ty", types.index(jump.I32))
            changed("rethrow thread", op(3, 14)["args"], 0, jump.value(0))
            changed("rethrow status", op(3, 14)["args"], 1, jump.value(1))
            changed("panic branch", blocks[4]["terminator"], "on_true", 5)
            changed("panic argument", op(5, 0)["args"], 0, jump.value(8))
            changed("panic ABI", op(5, 0)["signature"], "result_attributes",
                    [] if arch == "riscv64" else ["signext"])
            changed("lost abort", blocks[6], "instructions", [])

    # Recompute hashes so these cases exercise independent artifact and
    # instruction validation instead of trivial map hash mismatches.
    swapped = jump.data(other["mapped.o"])
    reject("cross-ISA ELF", "ELF bytes differ", (witness, "artifact_sha256", jump.digest(swapped)),
           (witness, "artifact_bytes", len(swapped)), artifact=swapped)
    reject("cross-ISA embedded module", "different module",
           (witness, "native_module_json", jump.data(other["module"]).decode()))
    for symbol, tag in [(b"_setjmp", "save"), (b"_longjmp", "restore")]:
        altered = assembly.replace(symbol, symbol[:-1] + b"X")
        reject(tag, f"{tag} transport", (control, "assembly_sha256", jump.digest(altered)),
               (witness["assembly"], "assembly_sha256", jump.digest(altered)), code=altered)
    before, after = {
        "x86_64": (b"mov rsi, rax", b"mov rdi, rax"),
        "aarch64": (b"mov x1, x9", b"mov x2, x9"),
        "riscv64": (b"srai t0, t0, 32", b"srli t0, t0, 32"),
    }[jump.linux.ROUTES[target["id"]][1]]
    altered = assembly.replace(before, after)
    reject("restore argument transport", "restore transport", (control, "assembly_sha256", jump.digest(altered)),
           (witness["assembly"], "assembly_sha256", jump.digest(altered)), code=altered)

    for index in (0, 10):
        part, = [s for s in witness["assembly"]["sites"] if s["function"] == jump.SAVE
                 and s["block"] == 0 and s["kind"] == "instruction" and s["instruction"] == index]
        where = assembly.index(b" ", part["assembly_start"] + 3, part["assembly_end"])
        altered = assembly[:where] + b"!" + assembly[where + 1:]
        reject(f"address construction {index}", "save address construction",
               (control, "assembly_sha256", jump.digest(altered)),
               (witness["assembly"], "assembly_sha256", jump.digest(altered)), code=altered)

    legacy = {k: v for k, v in site.items() if k != "argument_origins"}
    current = dict(legacy, argument_origins=site.get("argument_origins", [dict(kind="unknown")]))
    v1 = dict(control, format=jump.FRAME_V1, functions=[dict(frame, call_sites=[legacy])])
    jump.require(jump.frame_schema(v1) == jump.EVIDENCE_V1, "invalid legacy frame schema")
    reject("legacy in strict mode", "required v2", probe=lambda: jump.frame_schema(v1, require_origins=True))
    reject("unknown frame version", "unexpected nonlocal frame format", (control, "format", "v0"))
    reject("origins in v1", "argument_origins", (control, "format", jump.FRAME_V1),
           (frame, "call_sites", [current]))
    reject("missing origins in v2", "argument_origins", (control, "format", jump.FRAME_V2),
           (frame, "call_sites", [legacy]))
    reject("missing second site origins", "argument_origins", (control, "format", jump.FRAME_V2),
           (frame, "call_sites", [current, legacy]))
    if "argument_origins" in site:
        origin, = site["argument_origins"]
        for bad in ([], [origin, origin], [dict(kind="unknown")], [dict(origin, value=3)],
                    [dict(origin, allocation=9)], [dict(origin, allocation_offset=0)],
                    [dict(origin, offset_from_fp=-80)], [dict(origin, buffer_bytes=frame["regions"][-1]["bytes"])]):
            reject("changed save origin", "argument_origins", (site, "argument_origins", bad))

    pair = site["abi_plan"]
    original = source["functions"]
    save, = [s for s in original[jump.SAVE]["control_call_sites"] if s["callee"].get("name") == "_setjmp"]
    throw, = [s for s in original[jump.THROW]["direct_call_sites"] if s["callee"] == "_longjmp"]
    extension = [] if throw["extension_attributes"]["params"][1] else ["signext"]
    reject("original save declaration", "control_effects",
           (original["_setjmp"]["control_effects"], "returns_twice", False))
    reject("original save site", "control_effects", (save["control_effects"], "returns_twice", False))
    reject("restore argument", "args", (throw["args"][1], "bits", "0"))
    reject("restore extension", "extension_attributes", (throw["extension_attributes"], "params", [[], extension]))
    reject("missing provider", "unmet", (req, "unmet", req["unmet"][1:]))
    reject("assumed admission", "provider_qualified", (control["original_provider_obligations"][0],
                                                        "provider_qualified", True))
    reject("crossed caller", "function_index", (frame, "function_index", lane["frame"]["restore"]["caller_function_index"]))
    reject("wrong block", "block", (site, "block", 1))
    reject("missing site effect", "call_effects", (site["call_effects"], "returns_twice", False))
    reject("wrong argument register", "abi_plan", (pair["args"][0]["location"], "Register", "sp"))
    reject("wrong return register", "abi_plan", (pair["results"][0]["location"], "Register", "sp"))
    reject("wrong return extension", "abi_plan", (pair["results"][0], "extension", "Sign" if extension else "None"))
    reject("wrong caller entry", "entry_abi_plan", (frame["entry_abi_plan"]["args"][0]["location"], "Register", "sp"))
    reject("admitted boundary", "rust_ovalue_boundary_qualified", (req, "rust_ovalue_boundary_qualified", True))
    reject("qualified provider", "provider_qualified", (control, "provider_qualified", True))
    reject("lost alloca", "regions", (frame, "regions", frame["regions"][:-1]))
    reject("wrong alloca size", "regions", (frame["regions"][-1], "bytes", 8))
    reject("overlapping spills", "regions", (frame["regions"][1], "offset_from_fp", -8))
    reject("lost return address", "saved_frame_registers", (frame, "saved_frame_registers", []))
    reject("wrong stack depth", "continuation_sp_from_fp", (site, "continuation_sp_from_fp", -16))
    reject("resume inside call", "resume_assembly_start", (site, "resume_assembly_start", site["call_assembly_start"]))
    reject("capture before resume", "result_capture_after_resume", (site, "result_capture_after_resume", False))
    reject("early stack restore", "stack_restore_after_resume", (site, "stack_restore_after_resume", False))
    original_controls(module, source, req, arch, reject)
    rewind_controls(module, source, req, jump.linux.ROUTES[target["id"]][1], lane["frame"], reject)
    print(f"{target['id']}: verified jump frame and rejected {count} mutations")


def original_controls(module, source, req, arch, reject):
    """Exercise original-inventory checks in isolation, without file pins or the rewind check."""
    for name, symbol, saving in [(jump.SAVE, "_setjmp", True), (jump.THROW, "_longjmp", False)]:
        def check():
            jump.call(module, source, req, arch, saving)

        def invalid(label, why, *changes):
            reject(f"{name} {label}", why, *changes, probe=check)

        check()
        caller = source["functions"][name]
        decl = source["functions"][symbol]
        claim, = [fn for fn in req["functions"] if fn["symbol"] == name]
        for label, row in [("caller", caller), ("declaration", decl)]:
            for key, bad in [("defined", not row["defined"]), ("source_abi", {}),
                             ("visibility", "protected"), ("calling_convention", False),
                             ("type", dict(row["type"], variadic=True))]:
                invalid(f"{label} {key}", key, (row, key, bad))
        invalid("wrong block order", "block_ids", (caller, "block_ids", caller["block_ids"][::-1]))
        invalid("wrong entry extensions", "extension_attributes", (caller, "extension_attributes", {}))
        invalid("wrong canonical entry", "canonical_signature", (claim, "canonical_signature", {}))

        indirect, = caller["ssa_indirect_calls"]
        control, = [s for s in caller["control_call_sites"] if s["callee"]["kind"] == "value"]
        site, = [s for s in claim["call_sites"] if s["callee"]["kind"] == "non_direct_unresolved"]
        invalid("missing callback", "ssa_indirect_calls", (caller, "ssa_indirect_calls", []))
        invalid("duplicate callback", "control_call_sites",
                (caller, "control_call_sites", caller["control_call_sites"] + [control]))
        invalid("callback result", "result_id", (indirect, "result_id", 0))
        invalid("callback target", "callee", (control, "callee", jump.value(0)))
        invalid("callback state", "args", (control["args"], 0, jump.value(2)))
        invalid("invented callback constraint", "callees", (indirect, "callees", []))
        invalid("callback signature", "type", (indirect, "type", dict(indirect["type"], params=[])))
        invalid("callback ordinal", "source_instruction", (indirect, "source_instruction", False))
        invalid("callback pointer", "original_callee_operand", (site, "original_callee_operand", jump.value(0)))
        invalid("invented callee", "callee", (site, "callee", dict(kind="direct_function", symbol=symbol)))
        invalid("crossed callback args", "args", (indirect["args"], 0, jump.value(2)))
        # Even coordinated substitutions in every original view must disagree with the checked MIR.
        wrong = [jump.value(2), jump.value(2)] if saving else [jump.value(14)]
        invalid("rebound callback args", "original_arguments", (indirect, "args", wrong),
                (control, "args", wrong), (site, "original_arguments", wrong))
        if not saving:
            if jump.noreturn_fields(module):
                ordinary = dict(returns_twice=False)
                invalid("missing no-return declaration", "control_effects", (decl, "control_effects", ordinary))
                for callee in ("_longjmp", "abort", jump.THROW):
                    transfer, = [s for s in caller["control_call_sites"] if s["callee"].get("name") == callee]
                    invalid(f"lost noreturn on {callee}", "control_effects", (transfer, "control_effects", ordinary))
                abort, = [fn for fn in req["functions"] if fn["symbol"] == "abort"]
                invalid("lost abort source effect", "control_effects",
                        (source["functions"]["abort"], "control_effects", ordinary))
                invalid("lost abort requirement", "raw_declaration_effects",
                        (abort, "raw_declaration_effects", ordinary))
                invalid("restore marked as a save", "raw_site_effects",
                        (claim["call_sites"][0], "raw_site_effects", dict(returns_twice=True)))
            rethrow, = [s for s in caller["direct_call_sites"] if s["callee"] == jump.THROW]
            recursive, = [s for s in claim["call_sites"] if s["callee"].get("symbol") == jump.THROW]
            invalid("crossed rethrow index", "callee", (recursive["callee"], "function_index", 0))
            invalid("rethrow on current state", "args", (rethrow["args"], 0, jump.value(0)))


def rewind_controls(module, source, req, arch, frame, reject):
    """Exercise the checker directly so changed MIR reaches it despite the outer pins."""
    def check():
        jump.fields(frame, handler_rewind=jump.handler_rewind(module, source, req, arch))

    def invalid(label, why, *changes):
        reject(label, why, *changes, probe=check)

    original = source["functions"][jump.REWIND]
    body, = [f for f in module["functions"] if f["name"] == jump.REWIND]
    claim, = [f for f in req["functions"] if f["symbol"] == jump.REWIND]
    blocks = body["blocks"]
    entry, previous, loop, publish, forward = [b["instructions"] for b in blocks]
    phi = loop[0]["operation"]
    store = publish[0]["operation"]
    call = forward[0]["operation"]
    check()
    for where, row in [("original", original["phis"][0]), ("MIR", phi)]:
        incoming = row["incoming"]
        try:
            row["incoming"] = incoming[::-1]
            check()  # List order has no meaning, the predecessor/value pairs do.
        finally:
            row["incoming"] = incoming
        a, b = incoming
        for label, bad in [("missing", [a]), ("duplicate", [b, b]),
                           ("crossed", [dict(a, value=b["value"]), dict(b, value=a["value"])])]:
            invalid(f"{where} {label} rewind PHI edges", "PHI edges", (row, "incoming", bad))
    invalid("original PHI type", "result_type", (original["phis"][0], "result_type", jump.I32))
    invalid("original state", "direct_call_sites",
            (original["direct_call_sites"][0], "args", [jump.value(3), jump.value(1)]))
    invalid("original status", "control_call_sites", (original["control_call_sites"][0], "args", [jump.value(0)]))
    invalid("crossed throw requirement", "call_sites",
            (claim["call_sites"][0]["callee"], "function_index", claim["function_index"]))
    invalid("lost source ABI", "source_abi", (body, "source_abi", {}))
    invalid("changed call extension", "operation", (call["signature"], "param_attributes", [[], ["signext"]]))
    invalid("crossed rewind entry", "entry", (body, "entry", 1))
    invalid("invented rewind constraint", "call_target_constraints", (body, "call_target_constraints", [{}]))
    invalid("extra rewind block", "block shape", (body, "blocks", blocks + [blocks[-1]]))
    invalid("early publication", "block shape", (blocks[1], "instructions", previous + publish))
    invalid("different state field", "operation", (entry[0]["operation"]["offset"], "bits", "80"))
    invalid("handler link on state", "operation", (previous[0]["operation"], "pointer", jump.value(0)))
    invalid("wrong PHI type", "result", (loop[0]["result"], "ty", module["types"].index(jump.I32)))
    invalid("no progress", "operation", (loop[1]["operation"], "pointer", jump.value(3)))
    for i in range(3):
        block = blocks[i]
        invalid(f"rewind predicate {i}", "operation", (block["instructions"][-1]["operation"], "predicate", "ne"))
        term = block["terminator"]
        invalid(f"reversed guard {i}", "terminator",
                (term, "on_true", term["on_false"]), (term, "on_false", term["on_true"]))
    invalid("publish innermost handler", "operation", (store, "value", jump.value(3)))
    invalid("publish null link", "operation", (store, "value", jump.value(8)))
    invalid("overwrite previous", "operation", (store, "pointer", jump.value(7)))
    invalid("repeat rewind", "terminator", (blocks[3]["terminator"], "target", 0))
    invalid("throw on handler", "operation", (call, "args", [jump.value(3), jump.value(1)]))
    invalid("replace status", "operation", (call, "args", [jump.value(0), jump.value(4)]))
    invalid("recursive rewind", "operation", (call["callee"], "name", jump.REWIND))
    invalid("assume throw returns", "terminator", (blocks[4], "terminator", dict(op="return", value=None)))
    invalid("pair next restore with innermost save", "unexpected handler_rewind",
            (frame["handler_rewind"], "restore_pairing", "innermost"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frames", type=Path, required=True)
    result = jump.read_json(jump.pin(parser.parse_args().frames))
    jump.fields(result, schema=jump.SCHEMA, status="FRAMES_MATCH", failures=[], unmet=jump.UNMET,
                runtime_accepted=False, unwind_qualified=False, provider_closure=False,
                native_execution_qualified=False, all_isa_identity_qualified=False,
                cross_module_control_admitted=False, rust_ovalue_boundary_qualified=False, **jump.GATES)
    for path in (jump.__file__, jump.relocations.__file__, sys.executable):
        jump.require(jump.pin(path) in result["helpers"], "frame checker changed")
    report = jump.read_json(result["report"])
    targets = jump.linux.check_catalog(report, jump.read_json(report["profile"]))
    jump.fields(result, toolchain=report["toolchain"])
    config = jump.read_json(result["toolchain"])
    lanes = result["lanes"]
    jump.require(set(lanes) == set(targets), "missing target evidence")
    statuses = {lane["frame_evidence"]["status"] for lane in lanes.values()}
    jump.require(statuses == {result["frame_evidence_status"]}, "mixed frame evidence versions")
    origins = {"argument_origins" in lane["frame"]["save"] for lane in lanes.values()}
    jump.require(len(origins) == 1, "mixed frame argument origin evidence")
    strict = result.get("require_frame_origins", False)
    jump.require(type(strict) is bool, "invalid frame origin requirement")
    candidates = {"buffer_candidate_sha256" in lane["frame_evidence"] for lane in lanes.values()}
    required = result.get("require_buffer_candidates", False)
    jump.require(type(required) is bool and len(candidates) == 1, "invalid or mixed buffer evidence")
    layouts = {"buffer_layout" in lane["frame_evidence"] for lane in lanes.values()}
    layout_required = result.get("require_buffer_layout", False)
    jump.require(type(layout_required) is bool and len(layouts) == 1, "invalid or mixed buffer layouts")
    flows = {"resume_flow_sha256" in lane["frame_evidence"] for lane in lanes.values()}
    resume = result.get("require_resume_flow", False)
    jump.require(type(resume) is bool and len(flows) == 1, "invalid or mixed resume flow evidence")
    jump.require(flows == {False} or layouts == {True}, "resume flow lacks typed layout")
    jump.require(not resume or (layout_required and flows == {True}), "missing required resume flow")
    jump.check_rewind_versions(result)
    if layout_required:
        jump.require(required and layouts == {True}, "missing required buffer layout or candidates")
    if required:
        jump.require(strict and candidates == {True}, "missing required buffer candidates or frame origins")
    if strict:
        jump.require(origins == {True} and result["require_frame_receipt"] is True
                     and all(lane["frame_evidence"]["schema"] == jump.EVIDENCE_V2 for lane in lanes.values()),
                     "missing required frame argument origins or receipts")
    if result["require_frame_receipt"]:
        jump.require(statuses == {"REPRODUCED_FRAME_MATCH"}, "unexpected legacy frame evidence")
    for name, target in targets.items():
        row, = [r for r in report["targets"] if r["id"] == name]
        jump.fields(lanes[name], lowering=row["lowering"])
        controls(target, lanes[name], next(lane for key, lane in lanes.items() if key != name), config)


if __name__ == "__main__":
    main()
