"""Select the complete configured GNU RV64 restore for the Lua jump comparison.

Use the retained __longjmp/unit/selection.json from glibc-jump-rv64-pair --gnu-objects.
The independent GNU reference and the unresolved V10 obligation remain intact.
"""
import importlib.util
import json
from pathlib import Path

CHECK = Path(__file__).resolve().parents[1] / "c-compiler/rv64_save_compare.py"
SPEC = importlib.util.spec_from_file_location("rv64_save_compare", CHECK)
save = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(save)
pair = save.pair
require, pin, checked = pair.require, pair.pin, pair.syntax.checked
FORMAT = "ocore-configured-rv64-restore-diagnostic-v1"


def check_diagnostic(replay, candidate):
    """Require the same reconstruction, including all unresolved obligations."""
    extra = candidate["restore"]
    common = {k: v for k, v in candidate.items() if k != "restore"}
    require(common.get("format") == FORMAT, "wrong restore diagnostic format")
    common["format"] = "ocore-configured-machine-unit-construction-v1"
    require(pair.syntax.exact(common) == pair.syntax.exact(replay), "restore construction differs")
    ver = replay["verification"]
    require(ver["ordinary_native_admission"] is False and ver["provider_qualified"] is False
            and ver["native_realization_verified"] is False, "restore improperly admitted")
    pair.open_edges(False, ver)
    data = extra["assembly"].encode("ascii")
    require(data and pair.syntax.exact(extra) == pair.syntax.exact(dict(
        assembly=extra["assembly"], assembly_identity=pair.identity(data),
        instruction_records=list(range(114, 143)), live_handler_proved=False,
        control_closure_complete=False, provider_qualified=False, unwind_qualified=False)),
        "wrong restore coverage, assembly identity or admission flags")
    return data


def original(folder, action, held, compiler):
    require(folder.name == "unit" and folder.parent.name == "__longjmp", "expected __longjmp/unit")
    recipe = json.loads(pair.file_bytes(folder / "recipe.json"))
    report = json.loads(pair.file_bytes(folder / "report.json"))
    pair.expect(report, schema="ocore-native-assembly-unit-report-v1", target=pair.TARGET,
                status="RECONSTRUCTED", records=145, failures=[], syntax_problems=[],
                declaration_issues=[], original_source_authenticated=False, frontend_invoked=False,
                selected_floor_authority_authenticated=False, dependency_closure_complete=False,
                original_unit_completeness_qualified=False, **pair.GATES)
    pair.read_floor(folder, "recipe.json", report["recipe"])
    selection = json.loads(pair.read_floor(folder, "selection.json", report["replay_selection"]))
    require(held == pin(folder / "selection.json"), "selection changed")
    for role, key in (("decoded_assembly", "preprocessed"), ("frontend_event", "driver"),
                      ("build_configuration", "macros")):
        require(selection["source"][role] == pair.identity(checked(action[key]).read_bytes()),
                "configured input mismatch for " + key)
    obj = recipe["gnu_rv64_object"]
    require(Path(obj["path"]) == checked(action["object"]), "crossed original GNU object")
    checked(compiler)
    return recipe, report


def selected_object(raw, expected):
    """Check LLVM 22 LP64D text and the sole frame relocation before linking."""
    elf = pair.syntax.assembly.jump.cross_elf()(raw, 243, 1)
    require(raw[7:16] == bytes(9) and raw[24:32] == bytes(8),
            "unexpected ELF ABI identification or relocatable entry point")
    require(set(elf.index) == {"", ".text", ".strtab", ".symtab", ".note.GNU-stack",
                               ".riscv.attributes", ".eh_frame", ".rela.eh_frame"},
            "unsupported selected object sections")
    text = elf.index[".text"]
    code = elf.data(text, 1)
    require(elf.sections[text][2:4] == (6, 0) and elf.sections[text][8] == 4
            and elf.symbol("__longjmp")[1:] == (18, 0, text, 0, 104)
            and [s[0] for s in elf.symbols if s[1] >> 4] == ["__longjmp"],
            "wrong selected function, visibility or extent")
    require(pair.identity(code) == expected, "selected text differs from GNU restore")
    require(elf.sections[elf.index[".note.GNU-stack"]][2] == 0
            and elf.sections[elf.index[".eh_frame"]][2] == 2
            and not elf.data(elf.index[".note.GNU-stack"], 1), "invalid stack or frame sections")
    # A single R_RISCV_32_PCREL binds the FDE to the selected function's start.
    # This checks the emitted extent only. It cannot establish native unwind.
    frame = elf.data(elf.index[".eh_frame"], 1)
    # LLVM 22 emits this single zR CIE (PC-relative sdata4 and CFA x2 + 0).
    # Its FDE has zero relocation placeholder and no extra instructions.
    cie = bytes.fromhex("10000000 00000000 017a5200 01780101 1b0c0200")
    fde = bytes.fromhex("10000000 18000000 00000000") + len(code).to_bytes(4, "little") + bytes(4)
    require(frame == cie + fde, "wrong selected CIE or FDE")
    reloc, = elf.relocations(".rela.eh_frame")
    offset, info, addend = reloc
    require((len(frame), offset, info & 0xffffffff, addend) == (40, 28, 57, 0)
            and info >> 32 < len(elf.symbols) and elf.symbols[info >> 32][1:] == (0, 0, text, 0, 0),
            "wrong selected FDE relocation")
    return elf


def altered_controls(raw, elf, expected):
    frame = elf.sections[elf.index[".eh_frame"]][4]
    offsets = {"os_abi": 7, "abi_version": 8, "isa": 18, "entry": 24, "abi": 48,
               "instruction": elf.sections[elf.index[".text"]][4],
               "cie_length": frame, "cie_id": frame + 4, "encoding": frame + 16,
               "fde_length": frame + 20, "fde_cie": frame + 24, "placeholder": frame + 28,
               "frame_extent": frame + 32,
               "frame_relocation": elf.sections[elf.index[".rela.eh_frame"]][4] + 8}
    rejected = {}
    for name, offset in offsets.items():
        altered = bytearray(raw)
        altered[offset] ^= 1
        try:
            selected_object(bytes(altered), expected)
        except ValueError as error:
            rejected[name] = dict(offset=offset, xor=1, diagnostic=str(error))
        else:
            raise ValueError("accepted changed restore " + name)
    return rejected


def build(h, command, env, flags, config, record, folder, path, digest):
    selected = pin(path)
    require(selected["sha256"] == digest and path.name == "selection.json",
            "wrong __longjmp selection or SHA-256")
    path = checked(selected)
    unit = path.parent
    compiler = config["tools"]["ocorec"]
    action = h.read_json(record["assembly"])["lanes"][pair.LANE]["units"]["__longjmp"]
    recipe, report = original(unit, action, selected, compiler)
    evidence = record["restore"] = dict(schema="ostadix.rv64-lua-selected-restore/v1", status="FAILED",
        selection=selected, compiler=compiler, helpers=[pin(__file__), pin(CHECK), pin(pair.__file__), pin(pair.syntax.__file__)], runs={},
        live_handler_proved=False, control_closure_complete=False, provider_qualified=False,
        unwind_qualified=False, native_execution_qualified=False,
        scope="Only the RV64 restore uses selected assembly. GNU save and test cleanup remain.")
    argv = [checked(compiler), unit / "configured.s", "--input-kind", "configured-assembly",
            "--assembly-selection", path, "--assembly-selection-sha256", digest, "--target", pair.TARGET]
    objects = []
    for emit in ("machine-unit", "rv64-restore"):
        name = folder / (emit + ".json")
        step = command(emit, [*argv, "--emit", emit, "-o", name], env)
        require(not h.frames.data(step["stderr"]), "unexpected configured reconstruction diagnostics")
        evidence[emit] = pin(name)
        objects.append(h.read_json(evidence[emit]))
    replay, candidate = objects
    fresh = h.frames.data(evidence["machine-unit"])
    require(pair.syntax.exact(json.loads(fresh)) == pair.syntax.exact(replay), "changed restore replay")
    summary = save.checked_summary(unit, recipe, report, fresh, name="__longjmp")
    require(summary["gnu_object"]["instructions"] == 29, "missing GNU object comparison")
    evidence["original"] = summary
    data = check_diagnostic(replay, candidate)
    rejected = folder / "refused.s"
    step = command("ordinary-asm", [*argv, "--emit", "asm", "-o", rejected], env, success=False)
    require(step["status"] == 1 and not rejected.exists()
            and b"ocore-configured-machine-unit-plan-failure-v1" in h.frames.data(step["stderr"]),
            "ordinary assembly must remain refused")
    evidence["ordinary_assembly_refusal"] = step["stderr"]
    source, obj = folder / "selected.s", folder / "selected.o"
    source.write_bytes(data)
    evidence["source"] = pin(source)
    cc = checked(config["tools"]["cc"])
    step = command("selected-object", [cc, *flags[:-1], "-c", source, "-o", obj], env)
    require(not h.frames.data(step["stderr"]), "unexpected restore assembly diagnostics")
    evidence["object"] = pin(obj)
    raw = h.frames.data(evidence["object"])
    expected = summary["gnu_object"]["code"]
    elf = selected_object(raw, expected)
    evidence["code"] = expected
    evidence["rejected"] = altered_controls(raw, elf, expected)
    require(original(unit, action, selected, compiler) == (recipe, report)
            and save.checked_summary(unit, recipe, report, fresh, name="__longjmp") == summary,
            "changed configured inputs")
    return evidence["object"]
