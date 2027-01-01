#!/usr/bin/env python3
"""Restage a trusted original Lua acceptance run through the real provider group.

Use a local complete RED --report and a built --olangc with its sibling ocorec.
The trusted build tools and original Make recipes run again. No Lua executable
runs here. Compare group calls, exposure and callbacks with component evidence.
Read validation.json for each target. RETURNS_TWICE_BLOCKED is the expected
result. Jump providers and execution remain unqualified.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


control = helper("nonlocal_inventory", HERE / "test_nonlocal_inventory.py")
check = helper("acceptance", HERE.parent / "acceptance/check_runtime.py")
require, fields, pin = control.require, control.fields, check.artifact
PROFILE = HERE.parent / "acceptance/lua.profile.json"
RECIPE = HERE / "full.recipe.json"
READER = HERE.parents[2] / "src/bin/olangc/native_runtime/source_inventory.py"


def save(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def file_pin(path):
    record = pin(path)
    return {key: record[key] for key in ("path", "sha256")}


def stage(directory, olangc, source, config, target, missing):
    directory.mkdir()
    roles = target["frontend_tools"]
    tools = config["tools"]
    parser = tools["llvm_library"]
    selected = {"python": file_pin(sys.executable), "llvm_library": file_pin(parser["path"]),
                "compiler_sha256": check.digest(olangc.with_name("ocorec"))}
    for name in ("rustc", "cargo"):
        path = shutil.which(name)
        require(path, "missing provider plan tool " + name)
        selected[name] = file_pin(path)
    for name in ("cc", "cxx", "llvm-nm", "llvm-dis"):
        tool = check.checked(tools[roles["--native-runtime-" + name]])
        selected[name.replace("-", "_")] = file_pin(tool["path"])
    root = {"id": "lua", "recipe": file_pin(RECIPE), "source": str(source), "dependencies": {},
            "unit_inventory": "absent-inventory.json" if missing else target["unit_inventory"]}
    plan = directory / "plan.json"
    save(plan, dict(schema="ocore-native-provider-plan-v1", tools=selected, root="lua", components=[root]))
    product = directory / "product"
    argv = list(map(str, [olangc, RECIPE.resolve(), "--native-runtime", "--native-runtime-source", source,
                          "--native-runtime-provider-plan", plan, "--native-runtime-output", "ir",
                          "--native-isa", target["target"], "--native-runtime-jobs", target["jobs"],
                          "--llvm-library", parser["path"], "--llvm-sha256", parser["sha256"], "-o", product]))
    env = dict(config["environment"], LC_ALL="C", TZ="UTC", GIT_NO_REPLACE_OBJECTS="1")
    flags = config["clang_targets"].get(target["id"])
    if flags:
        env["OCORE_CLANG_TARGET_FLAGS"] = json.dumps(check.clang_target_flags(target, flags))
    with (directory / "stdout").open("wb") as stdout, (directory / "stderr").open("wb") as stderr:
        result = subprocess.run(argv, cwd=directory, env=env, stdout=stdout, stderr=stderr)
    save(directory / "command.json", dict(argv=argv, environment=env, exit_code=result.returncode,
                                         stdout=pin(directory / "stdout"), stderr=pin(directory / "stderr")))
    require(result.returncode == 1, f"unexpected olangc exit {result.returncode}")
    receipt = control.decode((product / "provider-group.json").read_bytes())
    fields(receipt, schema="ocore-native-provider-group-v1", plan_sha256=check.digest(plan),
           requested_output_kind="ir", source_group_complete=False, lowering_complete=False,
           source_group_artifact=None, artifact_complete=False, native_execution_qualified=False,
           runtime_complete=False, object_reemission_complete=False)
    require(not (product / "source-group.native-ir.json").exists()
            and not list(product.rglob("runtime.native-ir.json")), "published an incomplete group")
    component, = receipt["components"]
    fields(component, id="lua", recipe=root["recipe"], source=str(source), staged=False,
           source_inventory_complete=not missing)
    require(receipt["issues"] == ["lua: " + component["failure"]], "unexpected provider issues")
    return component, product / "component-000000", selected, candidates(receipt, missing)


def inventory(directory, entry, tools, original, native, preserved, reader):
    evidence = entry["evidence"]
    process = control.decode((directory / "process.json").read_bytes())
    result = control.decode((directory / "inventory.json").read_bytes())
    fields(evidence, process=process, preservation=result)
    llvm = pin(directory / "original.ll")
    module = pin(directory / "module.native-ir.json")
    fields(original["ir"], bytes=llvm["bytes"], sha256=llvm["sha256"])
    fields(native["module"], sha256=module["sha256"])
    fields(process, success=True, exit_code=0, original_sha256=llvm["sha256"], native_sha256=module["sha256"],
           helper_sha256=reader, python=tools["python"], llvm_library=tools["llvm_library"])
    require(check.digest(directory / "source_inventory.py") == reader, "embedded reader differs")
    fields(result["interpreter"], sha256=tools["python"]["sha256"])
    fields(result, schema="ocore-independent-source-inventory-v1", source=llvm,
           provider_resolution_complete=False, executable_semantics_qualified=False)
    # The private reader consumes a new copy of the exact original bytes.
    fields(result, **dict(control.read(preserved), source=llvm))


def inventory_order(component, capture):
    # Staging keeps ordinary units in capture order, then appends pending
    # bodies. Derive both groups from the original Lua sources.
    pending, = [u["id"] for u in capture["units"] if Path(u["source"]["path"]).name == "ldo.c"]
    fields(component, pending_control_units=[pending])
    ids = capture["lowering_unit_ids"]
    expected = [unit for unit in ids if unit != pending] + [pending]
    entries = component["source_inventories"]
    require(len(entries) == len(set(ids)) == len(ids) == 34, "missing or duplicate inventory")
    for ordinal, (unit, entry) in enumerate(zip(expected, entries, strict=True)):
        # fields compares JSON types strictly, including false versus 0.
        fields(entry, id=unit, ordinal=ordinal, pending_control=unit == pending)
    return {entry["id"]: entry for entry in entries}


def candidates(receipt, missing):
    key = "nonlocal_control_candidates"
    if missing:
        require(key not in receipt, "group candidates without an original inventory")
        return None
    require(isinstance(receipt.get(key), dict), "missing group control candidates")
    return receipt[key]


def group_candidates(group, capture, coverage, pending):
    """Check this single-component plan with the component's original capture order."""
    inventory = coverage["nonlocal_control_inventory"]
    callbacks = coverage["nonlocal_callback_bindings"]
    blocked = dict(admitted=False, control_closure_complete=False, provider_qualified=False)
    fields(inventory, schema="ocore-native-nonlocal-control-inventory-v1", source_inventory_complete=True,
           module_count=34, failures=[], provider_admission_complete=False, **blocked)
    fields(inventory["exposure"], admitted=False, complete=False, conflicts=[])
    fields(callbacks, schema="ocore-native-nonlocal-callback-bindings-v1", supplied_modules_intact=True, **blocked)
    require(callbacks["sites"] and callbacks["pointer_transfers"], "missing Lua callback evidence")
    target = coverage["units"][0]["module"]["target"]
    identities, modules = {}, []
    count = unresolved = 0
    for source, native, item in zip(capture["units"], coverage["units"], inventory["modules"], strict=True):
        name = source["id"]
        local = control.packed([capture["name"], name])
        unit = identities[local] = control.packed(["lua", name])
        module = native["module"]
        fields(module, target=target)
        req = native["nonlocal_control_requirements"]
        fields(req, unit_id=name, source_target=target, input_sha256=source["ir"]["sha256"],
               module_file_sha256=module["sha256"], has_nonlocal_effects=name == pending,
               provider_qualified=False, library_exposure_admitted=False)
        fields(item, unit=local, module_file_sha256=module["sha256"], has_nonlocal_effects=name == pending,
               call_site_count=req["call_site_count"], unresolved_call_site_count=req["unresolved_call_site_count"])
        count += req["call_site_count"]
        unresolved += req["unresolved_call_site_count"]
        modules.append(dict(component="lua", source_id=name, unit=unit, pending_control=name == pending,
                            input_sha256=source["ir"]["sha256"], module_file_sha256=module["sha256"]))
    fields(inventory, call_site_count=count, unresolved_call_site_count=unresolved)

    # Only the module namespace and its ordered digest change between
    # component and plan. Do not substitute strings in arbitrary fields.
    def translate(value):
        if isinstance(value, list):
            return [translate(item) for item in value]
        if isinstance(value, dict):
            return {key: identities[item] if key in ("unit", "candidate_unit", "next_unit") and item is not None
                    else translate(item) for key, item in value.items()}
        return value

    def digest(rows):
        return control.callback_digest([[m["unit"], m["module_file_sha256"]] for m in rows])

    fields(callbacks, ordered_module_identities_sha256=digest(inventory["modules"]))
    expected_callbacks = dict(translate(callbacks), ordered_module_identities_sha256=digest(modules))
    calls = translate(inventory["calls"])
    exposure = translate(inventory["exposure"])
    for symbol in ("_setjmp", "_longjmp"):
        call, = [c for c in calls if c["symbol"] == symbol]
        fields(call, unit=control.packed(["lua", pending]), candidate_unit=None, candidate_function_index=None,
               candidate_returns_twice=None, same_module_effective_returns_twice=symbol == "_setjmp")
    require(isinstance(group.get("scope"), str) and group["scope"], "missing group scope")
    expected = dict(schema="ocore-native-group-control-candidates-v1", scope=group["scope"], modules=modules,
                    module_count=34, source_inventory_complete=True, failures=[], target=target, call_site_count=count,
                    calls=calls, exposure=exposure, callbacks=expected_callbacks, **blocked)

    mismatch = "group control candidates differ in "

    def compare():
        require(group.keys() == expected.keys(), mismatch + "field membership")
        for key, value in expected.items():
            control.same(group[key], value, mismatch + key)

    compare()
    rejected = []
    save, = [c for c in group["calls"] if c["symbol"] == "_setjmp"]
    held, = [m for m in group["modules"] if m["pending_control"]]
    for label, record, key, value, reason in (
        ("missing unit", group, "modules", group["modules"][:-1], "modules"),
        ("reordered units", group, "modules", group["modules"][::-1], "modules"),
        ("lost pending unit", held, "pending_control", False, "modules"),
        ("wrong source", held, "input_sha256", None, "modules"),
        ("wrong target", group, "target", None, "target"),
        ("invented jump provider", save, "candidate_unit", save["unit"], "calls"),
        ("missing call", group, "calls", group["calls"][:-1], "calls"),
        ("lost witnesses", group["exposure"], "witnesses", [], "exposure"),
        ("stale callback digest", group["callbacks"], "ordered_module_identities_sha256",
         callbacks["ordered_module_identities_sha256"], "callbacks"),
        ("missing callback", group["callbacks"], "sites", [], "callbacks"),
        ("lost transfers", group["callbacks"], "pointer_transfers", [], "callbacks"),
        ("callback admission", group["callbacks"], "admitted", True, "callbacks"),
    ):
        control.mutate(rejected, label, record, key, value, compare, mismatch + reason)
    for key in blocked:
        control.mutate(rejected, "false " + key, group, key, True, compare, mismatch + key)
    return dict(module_count=len(modules), call_site_count=count, selected_calls=len(calls),
                candidates=sum(c["candidate_unit"] is not None for c in calls),
                candidate_edges=exposure["candidate_edge_count"], unbound_sites=len(exposure["unbound_sites"]),
                witnesses=len(exposure["witnesses"]), callback_sites=len(callbacks["sites"]),
                pointer_transfers=len(callbacks["pointer_transfers"]), controls_rejected=rejected, **blocked)


def check_reference(summary, reference):
    # Fresh captures can change IDs and tie-breaking order. Aggregate membership
    # must still agree with the independently reconstructed original graph.
    fields(summary, module_count=reference["module_count"], call_site_count=reference["call_site_count"],
           selected_calls=reference["selected_calls"], candidates=reference["candidates"],
           candidate_edges=reference["exposure"]["candidate_edges"],
           unbound_sites=reference["exposure"]["unbound_sites"],
           witnesses=reference["exposure"]["witnesses"], callback_sites=1,
           pointer_transfers=reference["callbacks"]["pointer_transfers"]["reported"])


def verify(directory, component, selected, compiler, parser, target, lane, group):
    source = control.decode((directory / "source-recipe.json").read_bytes())
    capture_pin = pin(directory / "capture/report.json")
    coverage_pin = pin(directory / "lowered/coverage.json")
    fields(source, success=False, capture_complete=True, source_units_staged_complete=False,
           provider_group_finalization_deferred=True, capture_report=capture_pin,
           lowering_receipt=coverage_pin, output_kind="ir")
    fields(component, capture_complete=True, unit_lowering_complete=False, coverage=coverage_pin["path"])
    require("returns_twice" in component["failure"] and not component.get("source_inventory_failures"),
            "wrong provider group blocker")
    capture, coverage = control.read(capture_pin), control.read(coverage_pin)
    verification = control.read(source["capture_reverification"])
    fields(verification, admitted_report=capture_pin)
    check.check_capture_replay(dict(verification, report=verification["admitted_report"]), capture_pin, capture,
                               control.decode(RECIPE.read_bytes()), pin(RECIPE), source["source"],
                               directory / "build" / target["unit_inventory"], source["capture_worker"])
    fields(coverage, capture_complete=True, requested_target=target["target"], output_kind="ir",
           name=capture["name"], provider_admission_complete=False, dependencies=[], dependency_modules=[],
           unit_lowering_complete=False, symbol_closure_complete=False, provider_group_finalization_deferred=True,
           module_set_complete=False, module_set_artifact=None, lowering_complete=False, runtime_complete=False)
    check.check_selected_units(capture, coverage)
    by_id = inventory_order(component, capture)
    pending_id, = component["pending_control_units"]
    symbols = coverage["symbol_inventory"]
    fields(symbols, source_inventory_complete=False, inventory_complete=False, closed=False)
    # The pending ID must also be absent from nested candidates and references.
    require(symbols["definitions"] and pending_id not in control.packed(symbols),
            "ordinary symbol inventory missing or includes the pending Lua unit")
    ids = capture["lowering_unit_ids"]
    control.membership({"units": [by_id[unit] for unit in ids]}, capture, coverage)
    fields(coverage, captured_unit_count=34, lowered_unit_count=33, required_lowering_unit_count=34,
           native_execution_qualified=False, artifact_complete=False, link_performed=False)
    for key in ("capture_reverification", "source_action_capture_postguard"):
        fields(coverage[key], verified=True, admitted_report=capture_pin, lowering_unit_ids=ids)
    old = control.read(lane["capture"])
    retained = {unit["source"]["path"]: (unit, checked)
                for unit, checked in zip(old["units"], lane["units"], strict=True)}
    require(len(retained) == 34 and set(retained) == {u["source"]["path"] for u in capture["units"]},
            "changed Lua source set")
    reader = check.digest(READER)
    for i, (unit, native) in enumerate(zip(capture["units"], coverage["units"], strict=True)):
        entry = by_id[unit["id"]]
        ordinal = entry["ordinal"]
        prior, checked = retained[unit["source"]["path"]]
        fields(unit, source=prior["source"])
        fields(unit["ir"], sha256=prior["ir"]["sha256"])
        check.checked(unit["source"])
        action, = [a for a in capture["invocations"] if any(u["id"] == unit["id"] for u in a.get("units", []))]
        check.import_snapshot(directory, capture_pin, unit, i, action, native, coverage, compiler, target, parser)
        inventory(directory / f"inventory-{ordinal:06d}", entry, selected, unit, native, checked["preservation"], reader)
        pending = Path(unit["source"]["path"]).name == "ldo.c"
        fields(native, verified=True, lowered=not pending)
        require(native.get("pending_control_verification", False) is pending, "wrong pending unit")
        if pending:
            for term in ("returns_twice", "cross-module control effects", "original jump-provider compatibility"):
                require(all(term in error for error in (native["failure"], component["failure"],
                        checked["lowering_failure"])), "missing ldo.c control gate: " + term)
            fields(coverage, issues=[f"unit {unit['id']}: {native['failure']}"])
    require(len(list(directory.glob("inventory-*"))) == 34, "missing or extra independent inventory")
    return group_candidates(group, capture, coverage, pending_id)


def negative(directory, component):
    source = control.decode((directory / "source-recipe.json").read_bytes())
    capture = control.read(source["capture_report"])
    fields(source, success=False, capture_complete=False, lowering_receipt=None, error=component["failure"],
           capture_report=pin(directory / "capture/report.json"),
           unit_inventory=str(directory / "build/absent-inventory.json"))
    fields(capture, capture_complete=False, unit_inventory_complete=False)
    require(len(capture["units"]) == 34 and "full build-generated source-unit inventory is required and unavailable"
            in capture["issues"] and not component.get("source_inventories") and not component.get("pending_control_units")
            and not list(directory.glob("inventory-*")) and not (directory / "lowered").exists(),
            "missing original inventory did not stop staging")


def run(args):
    source_report = pin(args.report)
    report = control.read(source_report)
    source = Path(report["selected_source_checkout"]).resolve(strict=True)
    out = args.output.resolve()
    require(out != source and source not in out.parents, "output must be outside the original checkout")
    out.mkdir(parents=True, exist_ok=False)
    reference = control.validate(args.report, require_transfers=True)
    save(out / "reference.json", reference)
    fields(reference, status="DIAGNOSTIC_MATCH", report=source_report, failures=[])
    fields(report["profile"], sha256=check.digest(PROFILE))
    profile = check.validate_profile(check.resolve_profile_inputs(
        control.decode(PROFILE.read_bytes()), PROFILE.resolve(), source))
    fields(profile["implementation"], recipe=pin(RECIPE))
    targets = profile["targets"]
    require(sorted(t["id"] for t in targets) == sorted(control.LANES), "unexpected profile targets")
    config = control.read(report["toolchain"])
    fields(config, schema=check.TOOL_SCHEMA, tools=report["tools_before"])
    require(config["tools"] == report["tools_after"] and "OCORE_CLANG_TARGET_FLAGS" not in config["environment"],
            "unstable tools or undeclared target flags")
    for key in ("llvm_library", "sysroot_manifest"):
        check.checked(config["tools"][key])
    for role, name in (("lld", "ld.lld"), ("ar", "llvm-ar"), ("ranlib", "llvm-ranlib")):
        path = shutil.which(name, path=config["environment"]["PATH"])
        require(path and pin(path) == config["tools"][role], "changed original tool " + name)
    driver = args.olangc.resolve(strict=True)
    compiler = pin(driver.with_name("ocorec"))
    result = dict(schema="ostadix.lua-provider-stage-test/v1", report=source_report,
                  olangc=pin(driver), ocorec=compiler, reference_controls=reference["controls_rejected"],
                  targets=[], failures=[], runtime_complete=False, provider_qualified=False, artifact_complete=False)
    for target in targets:
        name = target["id"]
        lane, = [item for item in report["targets"] if item["id"] == name]
        row = dict(id=name)
        result["targets"].append(row)
        for missing in (False, True):
            case = name + ("-missing" if missing else "")
            try:
                component, directory, tools, group = stage(out / case, driver, source, config, target, missing)
                if missing:
                    negative(directory, component)
                    row["missing_inventory_rejected"] = True
                else:
                    summary = verify(directory, component, tools, compiler, config["tools"]["llvm_library"],
                                     target, lane, group)
                    previous, = [item for item in reference["targets"] if item["id"] == name]
                    check_reference(summary, previous)
                    row["nonlocal_control_candidates"] = summary
                    row.update(inventories=len(component["source_inventories"]),
                               pending=component["pending_control_units"], blocker=component["failure"])
                row["omission" if missing else "group"] = pin(directory.parent / "provider-group.json")
            except Exception as exc:
                result["failures"].append(dict(case=case, error=type(exc).__name__, detail=str(exc)))
                print(case, type(exc).__name__, exc, file=sys.stderr)
    for record in (source_report, result["olangc"], compiler, report["toolchain"]):
        check.checked(record)
    result["status"] = "FAILED" if result["failures"] else "RETURNS_TWICE_BLOCKED"
    save(out / "validation.json", result)
    print("Report", out / "validation.json")
    for row in result["targets"]:
        if summary := row.get("nonlocal_control_candidates"):
            print(row["id"], summary["selected_calls"], "affected calls,", summary["unbound_sites"],
                  "unbound sites,", summary["pointer_transfers"], "pointer transfers, no admission")
    print(result["status"], sum(r.get("inventories", 0) for r in result["targets"]), "inventories,",
          sum(r.get("missing_inventory_rejected", False) for r in result["targets"]), "omissions rejected")
    return int(bool(result["failures"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True, help="trusted completed Lua runtime-check report")
    parser.add_argument("--olangc", type=Path, required=True, help="built compiler with adjacent ocorec")
    parser.add_argument("--output", type=Path, required=True, help="new directory for fresh stages and logs")
    sys.exit(run(parser.parse_args()))
