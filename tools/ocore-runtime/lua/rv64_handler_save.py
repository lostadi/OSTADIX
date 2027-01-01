"""Reconstruct the configured glibc RV64 save for the nested Lua observer.

Keep the original unresolved tail to __sigjmp_save. Only the test links
resolve it, using one of the three checked C objects for each comparison.
"""
import importlib.util
import json
from pathlib import Path

CHECK = Path(__file__).resolve().parents[1] / "c-compiler/rv64_save_compare.py"
SPEC = importlib.util.spec_from_file_location("rv64_save_compare", CHECK)
save = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(save)
pair, oracle = save.pair, save.oracle
require, pin, checked = save.require, save.pin, save.checked


def original(unit, action, held):
    require(unit.name == "unit" and unit.parent.name == "setjmp", "expected setjmp/unit")
    report = json.loads(pair.file_bytes(unit / "report.json"))
    save.check_report(report)
    recipe = json.loads(pair.read_floor(unit, "recipe.json", report["recipe"]))
    selection = json.loads(pair.read_floor(unit, "selection.json", report["replay_selection"]))
    require(held == pin(unit / "selection.json"), "selection changed")
    for role, key in (("decoded_assembly", "preprocessed"), ("frontend_event", "driver"),
                      ("build_configuration", "macros")):
        require(selection["source"][role] == pair.identity(checked(action[key]).read_bytes()),
                "configured input mismatch for " + key)
    require(pin(checked(action["original_source"]))["sha256"] == oracle.SOURCE
            and Path(recipe["gnu_rv64_object"]["path"]) == checked(action["object"]),
            "wrong GNU setjmp source or object")
    oracle.check_object(action["elf"], "original")
    return recipe, report


def build(h, command, env, config, readelf, record, folder, path, digest):
    selected = pin(path)
    path = checked(selected)
    require(selected["sha256"] == digest and path.name == "selection.json", "wrong setjmp selection or SHA-256")
    unit = path.parent
    compiler = config["tools"]["ocorec"]
    lane = h.read_json(record["assembly"])["lanes"][pair.LANE]
    assembler = lane["gcc_tools"]["assembler"]
    action = lane["units"]["setjmp"]
    recipe, report = original(unit, action, selected)
    evidence = record["save"] = dict(schema="ostadix.rv64-lua-selected-save/v1", status="FAILED",
        selection=selected, compiler=compiler, assembler=assembler, runs={},
        helpers=[pin(p) for p in (__file__, CHECK, pair.__file__, pair.syntax.__file__, oracle.__file__,
                                  oracle.restore.__file__, oracle.asm.__file__, oracle.trace.__file__)],
        live_handler_proved=False, control_closure_complete=False, provider_qualified=False,
        unwind_qualified=False, native_execution_qualified=False, unresolved_tail="__sigjmp_save",
        scope="Only the save uses selected assembly. GNU restore and test cleanup remain.")
    argv = [checked(compiler), unit / "configured.s", "--input-kind", "configured-assembly",
            "--assembly-selection", path, "--assembly-selection-sha256", digest, "--target", pair.TARGET]
    for emit in ("machine-unit", "rv64-save"):
        output = folder / ("save-" + emit + ".json")
        step = command("save-" + emit, [*argv, "--emit", emit, "-o", output], env)
        require(not h.frames.data(step["stderr"]), "unexpected configured reconstruction diagnostics")
        evidence[emit] = pin(output)
    fresh = h.frames.data(evidence["machine-unit"])
    summary = save.checked_summary(unit, recipe, report, fresh)
    pair.expect(summary["gnu_object"], instructions=30)
    evidence["original"] = summary
    data = save.diagnostic(json.loads(fresh), h.read_json(evidence["rv64-save"]))
    refused = folder / "save-refused.s"
    step = command("save-ordinary-asm", [*argv, "--emit", "asm", "-o", refused], env, success=False)
    require(step["status"] == 1 and not refused.exists()
            and b"ocore-configured-machine-unit-plan-failure-v1" in h.frames.data(step["stderr"]),
            "ordinary assembly must remain refused")
    evidence["ordinary_assembly_refusal"] = step["stderr"]
    source, obj = folder / "selected-save.s", folder / "selected-save.o"
    source.write_bytes(data)
    evidence["source"] = pin(source)
    tool = checked(assembler)
    step = command("save-object", [tool, "-march=rv64gc", "-misa-spec=20191213", "-mabi=lp64d",
                                  "--noexecstack", "-o", obj, source],
                   dict(LC_ALL="C", LD_LIBRARY_PATH=str(tool.parents[1] / "lib/x86_64-linux-gnu")))
    require(not h.frames.data(step["stderr"]), "unexpected save assembly diagnostics")
    evidence["object"] = pin(obj)
    before, after = h.frames.data(action["object"]), h.frames.data(evidence["object"])
    evidence["matches"] = save.compare_objects(before, after)
    evidence["rejected"] = save.altered_controls(before, after)
    table = command("save-elf", [checked(readelf), "-W", "-s", "-r",
                                 "--debug-dump=frames", obj])
    require(not h.frames.data(table["stderr"]), "unexpected save ELF diagnostics")
    evidence["elf"] = oracle.asm.inspect_elf(after, 243, h.frames.data(table["stdout"]).decode())
    oracle.check_object(evidence["elf"], "original")
    require(original(unit, action, selected) == (recipe, report)
            and save.checked_summary(unit, recipe, report, fresh) == summary, "changed configured save inputs")
    return evidence["object"]
