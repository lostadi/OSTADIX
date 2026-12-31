"""Mutate the actual retained Lua caller maps without executing target code."""
import argparse
import importlib.util
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("jump_frames", Path(__file__).with_name("jump_frames.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)


def controls(target, lane, other):
    unit, = [u for u in jump.read_json(lane["lowering"])["units"] if u["id"] == lane["id"]]
    req = unit["nonlocal_control_requirements"]
    source = jump.read_json(lane["source_inventory"])
    witness = jump.read_json(lane["mapped.json"])
    assembly, obj = jump.data(lane["mapped.s"]), jump.data(lane["mapped.o"])
    control = witness["nonlocal_control"]
    frame, = control["functions"]
    site, = frame["call_sites"]
    validate = jump.validate
    args = (target, lane, req, source, witness)
    jump.fields(lane, frame=validate(*args, assembly, obj))
    count = 0

    def reject(label, expected, *changes, code=assembly, artifact=obj, check_handler=None):
        nonlocal count
        previous = [(row, key, row[key]) for row, key, _ in changes]
        try:
            for row, key, value in changes:
                row[key] = value
            if check_handler is not None:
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
                row[key] = value
        raise AssertionError(f"accepted {label}")

    module = jump.read_json(lane["module"])
    ptr = module["types"].index(jump.PTR)
    for name, saving, index in [(jump.SAVE, True, 6), (jump.THROW, False, 0)]:
        body, = [f for f in module["functions"] if f["name"] == name]
        entry = body["blocks"][0]
        ins = entry["instructions"]
        args_handler = (body, ptr, saving)
        reject(f"{name} handler field", "bits", (ins[index]["operation"]["offset"], "bits", "80"),
               check_handler=args_handler)
        if saving:
            join = body["blocks"][2]["instructions"]
            reject("previous handler", "value", (ins[8]["operation"], "value", jump.value(3)),
                   check_handler=args_handler)
            reject("handler publication", "pointer", (ins[9]["operation"], "pointer", jump.value(4)),
                   check_handler=args_handler)
            reject("handler restore", "value", (join[1]["operation"], "value", jump.value(3)),
                   check_handler=args_handler)
            reject("lost lifetime end", "end", (join[4]["operation"], "end", False),
                   check_handler=args_handler)
        else:
            reject("null handler", "on_true", (entry["terminator"], "on_true", 1),
                   check_handler=args_handler)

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
    print(f"{target['id']}: verified jump frame and rejected {count} mutations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frames", type=Path, required=True)
    result = jump.read_json(jump.pin(parser.parse_args().frames))
    jump.fields(result, schema=jump.SCHEMA, status="FRAMES_MATCH", failures=[], unmet=jump.UNMET,
                runtime_accepted=False, unwind_qualified=False, provider_closure=False, **jump.GATES)
    jump.require(jump.pin(jump.__file__) in result["helpers"], "frame checker changed")
    report = jump.read_json(result["report"])
    targets = jump.linux.check_catalog(report, jump.read_json(report["profile"]))
    lanes = result["lanes"]
    jump.require(set(lanes) == set(targets), "missing target evidence")
    for name, target in targets.items():
        controls(target, lanes[name], next(lane for key, lane in lanes.items() if key != name))


if __name__ == "__main__":
    main()
