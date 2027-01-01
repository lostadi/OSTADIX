#!/usr/bin/env python3
"""Reconstruct and replay glibc RV64 setjmp and __longjmp together.

Use trusted aggregate syntax.json and jump-asm.json with independently
retained SHA-256 values. Keep the original helper paths and hashes intact.
If the tools moved, recapture from the active checkout. Only the selected host
olangc and ocorec run. No target code runs. Use --gnu-objects to also
compare both original GNU objects. Keep the complete output directory.
REPLAYED means both structural checks agreed. Transfers, unwind and
provider admission remain open. Both compilers must support rv64_entry_checks. See pair.json for results and failures.
"""

import argparse
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


SPEC = importlib.util.spec_from_file_location("save", Path(__file__).with_name("rv64_setjmp_recipe.py"))
save = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(save)
restore, syntax = save.restore, save.syntax
pin, identity, expect, require = syntax.pin, syntax.identity, syntax.expect, syntax.require
LANE = restore.LANE
TARGET = "riscv64-unknown-none"
UNITS = {"setjmp": save, "__longjmp": restore}
GATES = dict(provider_qualified=False, runtime_qualified=False, isa_equivalence_qualified=False,
             ordinary_native_admission=False, native_execution_qualified=False)
ERRORS = (OSError, ValueError, RuntimeError, TypeError, KeyError, IndexError, AttributeError, subprocess.SubprocessError)


def compiler(name, override):
    # The shared catalog supplies its resolved defaults before user options.
    # Allow the same checkout to be used directly with python3 -I.
    root = Path(__file__).resolve().parents[3]
    paths = [override] if override else [root / "target" / profile / name for profile in ("release", "debug")]
    if not override and (found := shutil.which(name)):
        paths.append(Path(found))
    for path in paths:
        if path.is_file() and os.access(path, os.X_OK):
            return dict(argv0=str(path.absolute()), resolved=pin(path))
    raise ValueError(f"{name} executable unavailable, use --{name} PATH to select a compiled binary")


def select(args):
    """Bind both helpers to one capture, including on the source-only path."""
    paths = {}
    for key in ("syntax", "jump_asm"):
        path = getattr(args, key).resolve(strict=True)
        require(path.is_file(), f"expected regular file {path}")
        paths[key] = pin(path)
        require(paths[key]["sha256"] == getattr(args, key + "_sha256"), f"{key} SHA-256 differs")
    observed = json.loads(restore.pinned(args.syntax, paths["syntax"]))
    capture = json.loads(restore.pinned(args.jump_asm, paths["jump_asm"]))
    try:
        expect(observed, capture=paths["jump_asm"])
        require(capture["helpers"] and capture["helpers"][0] in observed["helpers"], "missing capture helper")
        for helper in capture["helpers"] + observed["helpers"]:
            syntax.checked(helper)
    except ERRORS as exc:
        raise ValueError(f"{exc}. glibc-jump-asm binds original capture and helper paths and hashes. "
                         "Keep files and tools in place or recapture from the active checkout.") from exc
    asm = syntax.assembly
    expect(capture, schema=asm.SCHEMA, scope=asm.SCOPE, status="BLOCKED", failures=[], **asm.GATES)
    lane = capture["lanes"][LANE]
    expect(lane, arch="riscv64", machine=243, status="ASSEMBLY_CAPTURED")
    recipes = {}
    options = (args.jump_asm, args.jump_asm_sha256) if args.gnu_objects else ()
    for name, helper in UNITS.items():
        recipe = helper.select(args.syntax, args.syntax_sha256, *options)
        require(("gnu_rv64_object" in recipe) == args.gnu_objects, f"{name} object selection differs")
        unit = lane["units"][name]
        expect(unit, status="REPRODUCED")
        owner = args.syntax.parent / LANE / name
        for key, file in (("preprocessed", name + ".s"), ("macros", "macros"), ("driver", "pipeline")):
            expect(unit[key], **identity((owner / file).read_bytes()))
        recipes[name] = recipe
    return paths, recipes


def checked_tool(tool):
    executable = Path(tool["argv0"])
    require(pin(executable) == tool["resolved"], f"compiler changed: {executable}")
    return executable


def invoke(folder, name, tool, argv, steps):
    executable = checked_tool(tool)
    command = [str(executable), *map(str, argv)]
    event = dict(argv=command, cwd=str(folder), exit_code=None)
    steps.append(event)
    with (folder / (name + ".stdout")).open("xb") as out, \
            (folder / (name + ".stderr")).open("xb") as err:
        try:
            job = subprocess.run(command, cwd=folder, stdin=subprocess.DEVNULL, stdout=out, stderr=err, timeout=180)
            event["exit_code"] = job.returncode
        finally:
            event.update(stdout=pin(out.name), stderr=pin(err.name))
            checked_tool(tool)
    require(job.returncode == 0, f"{executable.name} exited {job.returncode}, see {err.name}")


def file_bytes(path):
    require(path.resolve(strict=True) == path and path.is_file(), f"expected regular file {path}")
    return path.read_bytes()


def read_floor(folder, name, row):
    raw = file_bytes(folder / name)
    expect(row, path=name, identity=identity(raw))
    return raw


def embedded(row):
    raw = bytes(row["bytes"])
    expect(row, identity=identity(raw))
    return raw


def comparison(name, obj, held, replay):
    """Bind the compiler's diagnostics to the held bytes and replayed source records."""
    saving = name == "setjmp"
    kind = "save" if saving else "restore"
    source = replay["selection"]["source"]
    expect(obj, schema=f"ocore-gnu-rv64-{kind}-object-observation-v1",
           structural_report=replay["verification"], inputs=replay["inputs"],
           build_configuration=source["build_configuration"], frontend_event=source["frontend_event"])
    frames = obj["frames" if saving else "frame"]
    expect(frames, register_update=2, established_cfa_offset=None)
    strict = frames["strict"]
    raw = strict["raw_object"] if saving else strict
    expect(raw, object_bytes=held["identity"]["bytes"], object_sha256=held["identity"]["sha256"],
           machine=243, elf_flags=5, unwind_execution_verified=False, fde_pc_verified=False,
           fde_rules_executed=False, object_provenance_verified=False, source_profile_admitted=False)
    expect(strict if saving else frames, source_function_identity_verified=False, final_linked_addresses_verified=False)
    data = file_bytes(Path(held["path"]))
    expect(held, identity=identity(data))
    elf = syntax.assembly.jump.cross_elf()(data, 243, 1)
    text = elf.data(elf.index[".text"], 1)
    expect(obj, code=identity(text if saving else text[2:106]))
    extents = [entry["extent"] for entry in frames["entries"]] if saving else [frames["extent"]]
    if saving:
        expect(strict, all_defined_functions_matched=False)
        symbols = replay["unit"]["declarations"]["symbols"]
        for symbol, row in zip(symbols, obj["symbols"], strict=True):
            key = symbol["name"]["value"]
            index, _, _, section, start, size = elf.symbol(key)
            extent = dict(section_index=section, start=start, size=size) if section else None
            expect(row, name=key, source=symbol["id"], definition=symbol["definition"], extent=extent,
                   object=dict(symbol_table=elf.index[".symtab"], symbol_index=index))
        for record, (off, info, addend), row in zip((110, 115, 119, 127, 158), elf.relocations(".rela.text"),
                                                    obj["relocations"], strict=True):
            expect(row, record=record, section_offset=off, kind=info & 0xffffffff, addend=addend,
                   symbol=dict(symbol_table=elf.index[".symtab"], symbol_index=info >> 32))
    else:
        expect(frames, symbol=dict(symbol_table=held["symbol_table"], symbol_index=held["symbol_index"]),
               function_name=list(name.encode()))
    counts = Counter(op["source_item"] for body in replay["unit"]["bodies"]
                     for block in body["contract"]["blocks"] for op in block["instructions"])
    observed = Counter()
    rows = iter(obj["instructions"])
    for body, extent in zip(replay["unit"]["bodies"], extents, strict=True):
        _, _, _, section, start, size = elf.symbol(body["contract"]["symbol"])
        expect(extent, section_index=section, start=start, size=size)
        offset = start
        for record in replay["records"]:
            if record["kind"] != "instruction" or record["body"] != body["id"]:
                continue
            row = next(rows, None)
            require(row and row["width"] in (2, 4), "missing GNU instruction or invalid width")
            end = offset + row["width"]
            expect(row, record=record["id"], source_span=record["span"], section_offset=offset,
                   word=int.from_bytes(text[offset:end], "little"), primitives=counts[record["id"]])
            observed[record["id"]] = row["primitives"]
            offset = end
        require(offset == start + size, "GNU instruction extents differ")
    require(next(rows, None) is None and observed == counts and len(observed) == (30 if saving else 29),
            f"incomplete GNU comparison for {name}")
    return dict(selection=held, code=obj["code"], instructions=len(observed), frame_extents=extents,
                cfa_offset_known=False, primitives=sum(counts.values()))


def open_edges(saving, ver):
    if not saving:
        (resume,) = ver["unresolved_rv64_continuations"]
        expect(resume, body=0, stack_load=127, transfer=142)
        return
    expected = [(115, "named_jump", "__GI___sigsetjmp", [3, 2]),
                (123, "fallthrough", "__sigsetjmp", [2]), (158, "named_jump", "__sigjmp_save", [5])]
    require(ver.get("rv64_entry_checks"), "missing rv64_entry_checks, rebuild both olangc and ocorec")
    rows = zip(expected, ver["unresolved_rv64_transfers"], ver["rv64_entry_checks"], strict=True)
    for i, ((record, route, name, path), site, check) in enumerate(rows):
        expect(site, body=i, record=record)
        expect(site["target"], route=route, name=name, symbol=path[0])
        expect(check, caller=i, record=record, symbol_path=path)
        if i < 2:
            expect(check["destination"], kind="candidate", body=2, required_non_pc=28, missing=[],
                   needs_target_pc=True, stack_pointer_preserved=True, needs_ordered_memory=True,
                   caller_has_ordered_memory=True)
        else:
            expect(check["destination"], kind="undefined")


def compare(name, folder, recipe, report, replay):
    """Compare the artifact, all selected files and the independent compiler replay."""
    unit = folder / "unit"
    selected = read_floor(unit, "selection.json", report["replay_selection"])
    selection = json.loads(selected)
    expect(selection, format="ocore-configured-assembly-construction-selection-v1", owner=str(unit))
    expect(selection["source"], unit_id=name)
    raw = read_floor(unit, "machine-unit.json", report["artifact"])
    artifact = json.loads(raw)
    expect(artifact, format="ocore-configured-machine-unit-source-artifact-v1", target="rv64gc",
           profile=selection["profile"], source=selection["source"])
    typed = json.loads(embedded(artifact["typed_unit"]))
    ver = report["verification"]
    expect(replay, format="ocore-configured-machine-unit-construction-v1", target=TARGET, selection=selection,
           unit=typed, verification=ver, qualification=False, original_inventory_authenticated=False,
           source_or_native_admission=False, complete_runtime_or_provider=False)
    files = {"selection.json": selected}
    for key, filename, desc in (("configured_assembly", "configured.s", report["configured"]),
                                ("syntax_inventory", "syntax.json", selection["syntax_inventory"]),
                                ("unit_inventory", "unit.json", selection["unit_inventory"])):
        data = read_floor(unit, filename, desc)
        require(embedded(artifact[key]) == data == bytes(replay[key + "_bytes"]), f"changed {filename}")
        files[filename] = data
    expect(selection["syntax_inventory"], identity=recipe["syntax_inventory"])
    syntax_id, unit_id = selection["syntax_inventory"]["identity"], selection["unit_inventory"]["identity"]
    expect(replay["inputs"], configured=identity(files["configured.s"]), syntax_floor=syntax_id,
           selected_syntax_floor=syntax_id, unit_floor=unit_id, selected_unit_floor=unit_id,
           body_floors=[[f["body"], f["identity"]] for f in selection["body_inventories"]])
    expect(replay["syntax_inventory_origin"], mode="caller-selected-inventory",
           producer_attribution_proven=False, unit_or_abi_inventory_derived=False)
    expect(selection["source"], decoded_assembly=identity(files["configured.s"]))
    bodies = recipe["bodies"]
    for prior, floor, packed, found, body in zip(bodies, selection["body_inventories"],
                                                artifact["body_inventories"], replay["bodies"],
                                                typed["bodies"], strict=True):
        idx = prior["id"]
        filename = f"body-{idx}.json"
        data = read_floor(unit, filename, floor)
        expect(floor, body=idx)
        expect(packed, body=idx)
        require(embedded(packed["inventory"]) == data == bytes(body["selected_inventory_json"]),
                f"changed {filename}")
        files[filename] = data
        expect(found, id=idx, constructed=True, required_records=prior["record_ids"])
        expect(body, id=idx)
        expect(body["contract"], symbol=prior["symbol"], interface=prior["interface"])
    for (file, data), row in zip(files.items(), replay["consumed_files"], strict=True):
        expect(row, path=str(unit / file), identity=identity(data))

    saving = name == "setjmp"
    records = 165 if saving else 145
    expect(ver, target="rv64gc", checked_records=records, checked_bodies=len(bodies),
           checked_symbols=6 if saving else 1, unresolved_external_symbols=int(saving),
           unresolved_layout_sections=1, structural_coverage_relative_to_selected_inventory=True,
           source_custody_verified=False, inventory_authority_verified=False,
           original_unit_completeness_verified=False, instruction_semantics_verified=False,
           directive_semantics_verified=False, target_relocation_realization_verified=False,
           native_realization_verified=False, artifact_qualified=False,
           **{k: v for k, v in GATES.items() if k != "native_execution_qualified"})
    owners = {record: body["id"] for body in bodies for record in body["record_ids"]}
    for i, record, original in zip(range(records), replay["records"], typed["declarations"]["records"], strict=True):
        expect(original, id=i)
        expect(record, id=i, kind=original["kind"], span=original["span"], origins=original["origins"],
               body=owners.get(i), represented=True)
    open_edges(saving, ver)
    symbols = typed["declarations"]["symbols"]
    require(len(symbols) == ver["checked_symbols"], "incomplete symbol inventory")
    summary = dict(report=pin(unit / "report.json"), replay=pin(folder / "replay.json"),
                   artifact=pin(unit / "machine-unit.json"), typed_unit=artifact["typed_unit"]["identity"],
                   entries=[dict(name=s["name"]["value"], binding=s["binding"],
                                 definition=s["definition"]) for s in symbols],
                   verification=ver, replay_matched=True)
    require(("gnu_rv64_object" in recipe) == ("gnu_rv64_object" in report), "GNU object mode differs")
    if "gnu_rv64_object" in recipe:
        summary["gnu_object"] = comparison(name, report["gnu_rv64_object"], recipe["gnu_rv64_object"], replay)
    return summary


def reconstruct(args, name, recipe, tools, result):
    folder = args.output / name
    folder.mkdir()
    unit = folder / "unit"
    owner = args.syntax.parent / LANE / name
    request = folder / "recipe.json"
    result["recipe"] = syntax.save(request, recipe)
    steps = result["commands"] = []
    invoke(folder, "olangc", tools["olangc"], ["--native-runtime", "--native-runtime-output", "machine-unit", request,
           "--native-isa", "riscv64", "--native-runtime-source", owner, "-o", unit], steps)
    report_raw = file_bytes(unit / "report.json")
    report = json.loads(report_raw)
    expect(report, schema="ocore-native-assembly-unit-report-v1", target=TARGET, status="RECONSTRUCTED",
           records=165 if name == "setjmp" else 145, syntax_problems=[], declaration_issues=[], failures=[],
           original_source_authenticated=False, frontend_invoked=False, original_unit_completeness_qualified=False,
           selected_floor_authority_authenticated=False, dependency_closure_complete=False, **GATES)
    require(read_floor(unit, "recipe.json", report["recipe"]) == restore.pinned(request, result["recipe"]),
            "recipe copy differs")
    require(read_floor(unit, "configured.s", report["configured"]) == file_bytes(owner / recipe["configured"]),
            "configured source differs")
    selection = read_floor(unit, "selection.json", report["replay_selection"])
    replay = folder / "replay.json"
    invoke(folder, "ocorec", tools["ocorec"], [unit / "configured.s", "--input-kind", "configured-assembly",
           "--assembly-selection", unit / "selection.json", "--assembly-selection-sha256", identity(selection)["sha256"],
           "--target", TARGET, "--emit", "machine-unit", "-o", replay], steps)
    require(file_bytes(unit / "report.json") == report_raw, "compiler report changed during replay")
    result.update(compare(name, folder, recipe, report, json.loads(file_bytes(replay))))


def run(args, report):
    inputs, recipes = select(args)
    report["inputs"] = inputs
    tools = report["compilers"] = {}
    for tool in ("olangc", "ocorec"):
        tools[tool] = compiler(tool, getattr(args, tool))
    for name, recipe in recipes.items():
        result = report["units"][name] = {"replay_matched": False}
        try:
            reconstruct(args, name, recipe, tools, result)
        except ERRORS as exc:
            report["failures"].append(f"{name}: {exc}")
    for tool in tools.values():
        checked_tool(tool)
    require(syntax.exact(select(args)) == syntax.exact((inputs, recipes)), "inputs changed during comparison")
    for result in report["units"].values():
        if result["replay_matched"]:
            for key in ("recipe", "report", "artifact", "replay"):
                syntax.checked(result[key])
    if not report["failures"]:
        require(set(report["units"]) == set(UNITS) and all(u["replay_matched"] for u in report["units"].values()),
                "incomplete pair")
        report["status"] = "REPLAYED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("syntax", "jump-asm"):
        parser.add_argument("--" + name, required=True, type=Path)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--gnu-objects", action="store_true", help="compare both original GNU objects")
    for name in ("olangc", "ocorec"):
        parser.add_argument("--" + name, type=Path, help=f"explicit compiled {name} path")
    parser.add_argument("--output", required=True, type=Path, help="new directory outside both captures")
    args = parser.parse_args()
    try:
        for path in (args.syntax, args.jump_asm):
            require(not args.output.resolve().is_relative_to(path.resolve().parent),
                    "keep output outside the input directories")
        args.output.mkdir(mode=0o700, parents=True)
        args.output = args.output.resolve(strict=True)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(f"choose a new writable output directory ({exc})")
    report = dict(schema="ostadix.rv64-jump-pair/v1", status="FAILED", gnu_objects=args.gnu_objects,
                  requested=dict(syntax=str(args.syntax), syntax_sha256=args.syntax_sha256,
                                 jump_asm=str(args.jump_asm), jump_asm_sha256=args.jump_asm_sha256),
                  units={}, failures=[], target_code_executed=False, **GATES)
    try:
        args.syntax = args.syntax.resolve(strict=True)
        args.jump_asm = args.jump_asm.resolve(strict=True)
        run(args, report)
    except ERRORS as exc:
        report["failures"].append(str(exc))
    path = args.output / "pair.json"
    syntax.save(path, report)
    summary = {}
    for name, unit in report["units"].items():
        item = summary[name] = dict(replay_matched=unit["replay_matched"])
        if item["replay_matched"]:
            item["artifact"] = unit["artifact"]
            item.update({k: v for k, v in unit["verification"].items()
                         if k.startswith("unresolved_") or k == "rv64_entry_checks"})
            if "gnu_object" in unit:
                item["compared_instructions"] = unit["gnu_object"]["instructions"]
    print(json.dumps(dict(report=str(path), status=report["status"], failures=report["failures"],
                          units=summary, target_code_executed=False, **GATES), allow_nan=False))
    return int(report["status"] != "REPLAYED")


if __name__ == "__main__":
    sys.exit(main())
