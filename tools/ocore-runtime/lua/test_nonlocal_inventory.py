"""Check the Lua nonlocal-control diagnostic from a complete retained RED run.

This test never executes the recorded programs. It independently reconstructs
the ordinary candidate relationships in this Lua profile, then mutates the
diagnostic to test rejection. It makes no provider or control-flow proof.
"""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
import math
from pathlib import Path


# The current Lua test profile has no dependency modules or weak/linkonce
# definitions. Reject unmodeled inputs, including future backend additions.
LANES = {"x86_64-sysv": ("x86_64", "x86_64"),
         "aarch64-aapcs64": ("aarch64", "aarch64"),
         "riscv64-lp64d": ("rv64gc", "riscv64")}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        seen = set()
        for key, _ in pairs:
            require(key not in seen, "duplicate JSON key " + key)
            seen.add(key)
    return result


def decode(content):
    def reject(token):
        raise ValueError("nonfinite JSON number " + token)

    return json.loads(content, object_pairs_hook=unique, parse_constant=reject)


def packed(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


def same(got, expected, label):
    # JSON booleans must not compare equal to integers.
    require(packed(got) == packed(expected), label)


def fields(record, **expected):
    for key, value in expected.items():
        same(record[key], value, key)


def pin(path, content):
    return dict(path=str(path), bytes=len(content), sha256=sha256(content).hexdigest())


def data(record):
    path = Path(record["path"])
    require(path.resolve(strict=True) == path and path.is_file(), "noncanonical file")
    content = path.read_bytes()
    fields(record, **pin(path, content))
    return content


def read(record):
    return decode(data(record))


def mutate(rejections, label, record, key, value, check, reason):
    old, record[key] = record[key], value
    try:
        check()
    except ValueError as exc:
        require(str(exc) == reason, f"{label} failed for unexpected reason {exc}")
        rejections.append(label)
    else:
        raise ValueError("mutation escaped: " + label)
    finally:
        record[key] = old


def effect(record):
    flag = record.get("control_effects", {}).get("returns_twice", False)
    require(type(flag) is bool, "invalid control effect")
    return flag


def signature(types, sig):
    def expand(index):
        require(type(index) is int and 0 <= index < len(types), "invalid ABI type")
        ty = types[index].copy()
        if "fields" in ty:
            ty["fields"] = list(map(expand, ty["fields"]))
        if "element" in ty:
            ty["element"] = expand(ty["element"])
        return ty

    fields(sig, return_storage=None)
    # Variadic argument attributes can extend past the fixed declaration.
    attributes = sig["param_attributes"][:len(sig["params"])]
    return dict(kind="function", params=list(map(expand, sig["params"])),
                result=expand(sig["result"]), abi=sig["abi"], variadic=sig["variadic"],
                param_attributes=[sorted(a) for a in attributes]
                + [[] for _ in range(len(sig["params"]) - len(attributes))],
                result_attributes=sorted(sig["result_attributes"]), return_storage=None)


def verified_inputs(original, row, checked, arch, capture):
    contract = row["source_action_contract"]
    fields(contract["capture"], report=capture)
    fields(contract, original_unit=original, final_byte_identity_stable=True,
           final_link_qualified=False, runtime_qualified=False)
    fields(row, input=original["ir"], verified=True, required_for_lowering=True)
    fields(checked, body_independently_checked=True, original_inputs=[contract["original_llvm"]],
           claimed_module=contract["imported_mir"])
    fields(original["ir"], **contract["original_llvm"])
    data(original["ir"])
    source = read(checked["source_inventory"])
    fields(source, source=contract["original_llvm"], target_triple=original["ir"]["target_triple"],
           data_layout=original["ir"]["data_layout"])
    require(source["target_triple"].split("-")[0] == arch, "source ISA")
    content = data(checked["module"])
    require(content == data(checked["claimed_module"]), "independent MIR differs")
    module = decode(content)
    fields(row["module"], path=checked["claimed_module"]["path"],
           sha256=checked["module"]["sha256"], target=module["target"])
    fields(module["target"], triple=source["target_triple"], data_layout=source["data_layout"])
    fields(module["provenance"], input_sha256=source["source"]["sha256"])
    fields(contract["verification"], path=row["verification_receipt"],
           sha256=row["verification_sha256"])
    receipt = data(checked["verification"])
    require(receipt == data(checked["claimed_verification"]) == data(contract["verification"]),
            "independent verification differs")
    fields(decode(receipt), verified=True,
           module_sha256=checked["module"]["sha256"], target=module["target"])
    return module, source["functions"]


def inspect_unit(unit, row, module, originals):
    req = row["nonlocal_control_requirements"]
    funcs = module["functions"]
    index = {fn["name"]: i for i, fn in enumerate(funcs)}
    require(len(index) == len(funcs) == len(req["functions"])
            and set(index) == set(originals), "function membership")
    fields(module, aliases=[], comdats=[])
    definitions = {}
    calls = []
    affected = False
    effective = defaultdict(list)
    for i, (fn, reported) in enumerate(zip(funcs, req["functions"])):
        name = fn["name"]
        defined = fn["entry"] is not None
        abi = signature(module["types"], fn["signature"])
        decl = {"returns_twice": effect(fn)}
        affected |= effect(fn)
        fields(originals[name], control_effects=decl, defined=defined)
        fields(reported, symbol=name, function_index=i, linkage=fn["linkage"],
               definition_present=defined, raw_declaration_effects=decl,
               canonical_signature=abi)
        require(fn["linkage"] in ("external", "internal"), "unsupported linkage")
        if defined:
            definitions[name] = (unit, i, effect(fn), abi, fn["linkage"])
        visited = []
        sites = iter(reported["call_sites"])
        for block in fn["blocks"]:
            require(block["terminator"]["op"] != "invoke", "unexpected invoke in Lua")
            for j, inst in enumerate(block["instructions"]):
                op = inst["operation"]
                if op["op"] != "call":
                    continue
                site = dict(caller_function_index=i, block=block["id"], instruction=j, kind="call")
                operand = op["callee"]
                require(operand["kind"] in ("symbol", "value"), "unmodeled callee")
                symbol = operand["name"] if operand["kind"] == "symbol" else None
                target = funcs[index[symbol]] if symbol is not None else None
                raw = effect(op)
                affected |= raw
                declared = effect(target) if target else None
                local = raw or declared is True
                if local and target:
                    effective[symbol].append(site)
                callee = (dict(kind="direct_function", symbol=symbol,
                               function_index=index[symbol], definition_present=target["entry"] is not None)
                          if target else dict(kind="non_direct_unresolved"))
                record = next(sites, None)
                require(record is not None, "missing per-function site")
                fields(record, site=site, original_callee_operand=operand, callee=callee,
                       original_arguments=op["args"],
                       canonical_signature=signature(module["types"], op["signature"]),
                       raw_site_effects={"returns_twice": raw},
                       raw_direct_declaration_effects={"returns_twice": declared} if target else None,
                       same_module_effective_returns_twice=local)
                # LLVM's inventory keeps intrinsic uses separate from ordinary calls.
                if not (target and originals[symbol]["intrinsic_id"]):
                    visited.append((block["id"], symbol, raw))
                else:
                    require(not local, "effectful intrinsic")
                calls.append((dict(unit=unit, site=site, symbol=symbol, raw_site_returns_twice=raw,
                                   raw_declaration_returns_twice=declared,
                                   same_module_effective_returns_twice=local),
                              signature(module["types"], target["signature"]) if target else None))
        require(not list(sites), "extra per-function site")
        same(visited, [(s["block"], s["callee"].get("name"), effect(s))
                       for s in originals[name]["control_call_sites"]], "original control sites")
    providers = [dict(function_index=i, symbol=fn["name"], original_definition_present=fn["entry"] is not None,
                      raw_declaration_effects={"returns_twice": effect(fn)},
                      canonical_signature=signature(module["types"], fn["signature"]),
                      effective_local_sites=effective[fn["name"]], status="unmet")
                 for i, fn in enumerate(funcs) if effect(fn) or fn["name"] in effective]
    summary = dict(module_file_sha256=row["module"]["sha256"], has_nonlocal_effects=affected,
                   call_site_count=len(calls),
                   unresolved_call_site_count=sum(c["symbol"] is None for c, _ in calls))
    fields(req, schema="ocore-native-control-requirements-v1", unit_id=row["id"],
           input_sha256=row["input"]["sha256"], source_target=module["target"],
           function_count=len(funcs), returns_twice_provider_requirements=providers,
           provider_qualified=False, library_exposure_admitted=False,
           rust_ovalue_boundary_qualified=False, frame_or_assembly_proof_included=False, **summary)
    require(bool(req["unmet"]) == affected and all(r["status"] == "unmet" for r in req["unmet"]),
            "control obligations")
    return dict(unit=unit, **summary), definitions, calls


def membership(lane, captured, lowering):
    ids = captured["lowering_unit_ids"]
    require(len(ids) == len(set(ids)) == 34, "missing or duplicate Lua modules")
    for rows in (captured["units"], lowering["units"], lane["units"]):
        same([row["id"] for row in rows], ids, "ordered unit membership")
    rules = captured["required_units"]
    require(all(r["complete"] is True and r["captured_unit_ids"] for r in rules)
            and {i for r in rules for i in r["captured_unit_ids"]} == set(ids),
            "required unit membership")


def reconstruct(lane, captured, lowering, bad):
    membership(lane, captured, lowering)
    mutate(bad, "missing independent verification", lane, "units", lane["units"][:-1],
           lambda: membership(lane, captured, lowering), "ordered unit membership")
    modules, calls, definitions, exports = [], [], {}, {}
    for original, row, checked in zip(captured["units"], lowering["units"], lane["units"]):
        unit = packed([captured["name"], row["id"]])
        try:
            module, originals = verified_inputs(original, row, checked, lowering["architecture"],
                                                 lane["capture"])
            info, defined, sites = inspect_unit(unit, row, module, originals)
        except Exception as exc:
            raise ValueError(f"{unit} {type(exc).__name__} {exc}") from exc
        modules.append(info)
        calls.extend(sites)
        for name, entry in defined.items():
            definitions[unit, name] = entry
            if entry[-1] == "external":
                require(name not in exports, "ambiguous external definition")
                exports[name] = entry
        fields(row, lowered=not info["has_nonlocal_effects"])
        fields(checked, status="RED" if info["has_nonlocal_effects"] else "GREEN")
        if info["has_nonlocal_effects"]:
            require(Path(original["source"]["path"]).name == "ldo.c"
                    and "returns_twice symbol closure" in row["failure"], "unexpected failure")

            # Change the independent LLVM side while leaving the diagnostic,
            # per-module requirements and MIR untouched.
            def inspect():
                inspect_unit(unit, row, module, originals)

            declaration, = [fn for fn in originals.values() if effect(fn)]
            site, = [s for fn in originals.values() for s in fn["control_call_sites"] if effect(s)]
            mutate(bad, "LLVM declaration mismatch", declaration["control_effects"],
                   "returns_twice", False, inspect, "control_effects")
            mutate(bad, "LLVM site mismatch", site["control_effects"],
                   "returns_twice", False, inspect, "original control sites")
            mutate(bad, "unmodeled aliases", module, "aliases", [{}], inspect, "aliases")
    affected, = [m["unit"] for m in modules if m["has_nonlocal_effects"]]
    selected = []
    for call, abi in calls:
        unit, symbol = call["unit"], call["symbol"]
        candidate = definitions.get((unit, symbol), exports.get(symbol))
        if candidate:
            same(candidate[3], abi, "declared versus defined ABI")
        if unit == affected or (candidate and candidate[0] == affected):
            target, index, flag = candidate[:3] if candidate else (None, None, None)
            selected.append(dict(call, candidate_unit=target, candidate_function_index=index,
                                 candidate_returns_twice=flag))
    return dict(schema="ocore-native-nonlocal-control-inventory-v1", modules=modules, calls=selected,
                module_count=len(modules), call_site_count=len(calls),
                unresolved_call_site_count=sum(c["symbol"] is None for c, _ in calls), failures=[],
                source_inventory_complete=True, provider_admission_complete=False,
                admitted=False, provider_qualified=False, control_closure_complete=False)


def check_lane(lane):
    arch = LANES[lane["id"]][1]
    fields(lane, status="RED", requested_target=arch + "-unknown-none")
    captured, lowering = read(lane["capture"]), read(lane["lowering"])
    fields(captured, schema="ocore-runtime-capture-v1", capture_complete=True,
           unit_inventory_complete=True, unit_roles_complete=True)
    fields(lowering, schema="ocore-runtime-lowering-v1", capture_complete=True,
           capture_report=lane["capture"]["path"], capture_sha256=lane["capture"]["sha256"],
           name=captured["name"], architecture=arch, requested_target=lane["requested_target"],
           captured_unit_count=34, required_lowering_unit_count=34, lowered_unit_count=33,
           source_lowering_preflight_complete=True, provider_admission_complete=False,
           dependency_modules=[], dependencies=[], module_set_artifact=None,
           symbol_closure_complete=False, unit_lowering_complete=False, lowering_complete=False,
           dependency_closure_complete=False, module_set_complete=False, artifact_complete=False,
           link_performed=False, runtime_complete=False, native_execution_qualified=False)
    fields(lowering["symbol_inventory"], closed=False, inventory_complete=False,
           source_inventory_complete=False)
    for k in ("capture_reverification", "source_action_capture_postguard"):
        fields(lowering[k], verified=True, admitted_report=lane["capture"],
               lowering_unit_ids=captured["lowering_unit_ids"])
    rejected = []
    expected = reconstruct(lane, captured, lowering, rejected)
    observed = lowering.get("nonlocal_control_inventory")
    require(isinstance(observed, dict), "missing nonlocal control inventory")
    require(isinstance(observed.get("scope"), str) and observed["scope"], "missing inventory scope")
    expected["scope"] = observed["scope"]
    match(observed, expected)
    return summarize(lane, observed, expected, rejected)


def match(observed, expected):
    same(observed, expected, "diagnostic differs from verified MIR")


def summarize(lane, observed, expected, bad):
    modules, calls = observed["modules"], observed["calls"]
    affected, = [m for m in modules if m["has_nonlocal_effects"]]
    inbound = [c for c in calls if c["unit"] != affected["unit"]]
    indirect = [c for c in calls if c["symbol"] is None]
    candidates = [c for c in calls if c["candidate_unit"] is not None]
    jumps = [c for c in calls if c["symbol"] in ("_setjmp", "_longjmp")]
    save, = [c for c in jumps if c["symbol"] == "_setjmp"]
    restore, = [c for c in jumps if c["symbol"] == "_longjmp"]
    fields(save, candidate_unit=None, raw_site_returns_twice=True,
           raw_declaration_returns_twice=True, same_module_effective_returns_twice=True)
    fields(restore, candidate_unit=None, raw_site_returns_twice=False,
           raw_declaration_returns_twice=False, same_module_effective_returns_twice=False)
    require(inbound and candidates and indirect, "missing call classes")
    require(all(c["candidate_unit"] == affected["unit"] for c in inbound), "inbound target")

    # Compare each mutated diagnostic with the independently reconstructed
    # data, bypassing hashes so a stale pin cannot mask the intended failure.
    def reject(label, record, key, value):
        mutate(bad, label, record, key, value, lambda: match(observed, expected),
               "diagnostic differs from verified MIR")

    reject("missing affected module", observed, "modules", [m for m in modules if m != affected])
    reject("missing unrelated module", observed, "modules", [affected])
    reject("duplicate module", observed, "modules", modules + modules[:1])
    reject("swapped digest", affected, "module_file_sha256",
           next(m["module_file_sha256"] for m in modules if m != affected))
    reject("lost effect", affected, "has_nonlocal_effects", False)
    reject("missing inbound calls", observed, "calls", [c for c in calls if c not in inbound])
    reject("missing indirect calls", observed, "calls", [c for c in calls if c not in indirect])
    reject("reordered calls", observed, "calls", list(reversed(calls)))
    reject("misclassified indirect", indirect[0], "symbol", save["symbol"])
    reject("invented indirect candidate", indirect[0], "candidate_unit", affected["unit"])
    reject("lost unresolved calls", observed, "unresolved_call_site_count", 0)
    reject("invented jump provider", save, "candidate_unit", affected["unit"])
    reject("lost site attribute", save, "raw_site_returns_twice", False)
    reject("lost declaration attribute", save, "raw_declaration_returns_twice", False)
    reject("lost effective attribute", save, "same_module_effective_returns_twice", False)
    reject("invented restore effect", restore, "raw_site_returns_twice", True)
    reject("wrong incoming candidate", inbound[0], "candidate_unit", inbound[0]["unit"])
    reject("wrong function", inbound[0], "candidate_function_index", None)
    reject("candidate effect mismatch", inbound[0], "candidate_returns_twice",
           not inbound[0]["candidate_returns_twice"])
    reject("wrong site", save["site"], "instruction", save["site"]["instruction"] + 1)
    reject("boolean index", save["site"], "block", False)
    for key in ("provider_admission_complete", "provider_qualified", "control_closure_complete", "admitted"):
        reject("false " + key, observed, key, True)
    return dict(id=lane["id"], capture=lane["capture"], lowering=lane["lowering"],
                module_count=len(modules), call_site_count=observed["call_site_count"],
                unresolved_call_site_count=observed["unresolved_call_site_count"],
                selected_calls=len(calls), outgoing=len(calls) - len(inbound), incoming=len(inbound),
                indirect=len(indirect), candidates=len(candidates),
                missing_direct_candidates=len(calls) - len(indirect) - len(candidates),
                controls=bad)


def check_matrix(report):
    finished = report.get("finished_epoch")
    require(type(finished) in (int, float) and finished > 0 and math.isfinite(finished),
            "invalid finished_epoch")
    fields(report, schema="ocore-original-runtime-acceptance-result-v1",
           name="complete-original-lua", stage="complete", status="RED", complete=False,
           runtime_accepted=False, runtime_complete=False, semantic_equivalence_qualified=False,
           native_execution_qualified=False, all_isa_identity_qualified=False,
           tools_stable=True, isa_inputs_stable=True)
    catalog = sorted(isa for isa, _ in LANES.values())
    fields(report["isa_coverage"], catalogs_match=True, matrix_gaps={}, catalog_differences={},
           source_isa_ids=catalog, implemented_isa_ids=catalog)
    same(sorted(lane["id"] for lane in report["targets"]), sorted(LANES), "target matrix")


def matrix_controls(report, rejected):
    check_matrix(report)
    mutate(rejected, "missing lane", report, "targets", report["targets"][:-1],
           lambda: check_matrix(report), "target matrix")
    isa = report["isa_coverage"]
    mutate(rejected, "added backend omitted", isa, "source_isa_ids", isa["source_isa_ids"] + ["new"],
           lambda: check_matrix(report), "source_isa_ids")
    for invalid in (False, 0, -1, math.inf, math.nan):
        mutate(rejected, f"invalid completion time {invalid}", report, "finished_epoch", invalid,
               lambda: check_matrix(report), "invalid finished_epoch")
    try:
        decode('{"a":{"finished_epoch":1,"finished_epoch":2}}')
    except ValueError as exc:
        require(str(exc) == "duplicate JSON key finished_epoch", "unexpected duplicate error")
        rejected.append("duplicate JSON key")
    else:
        raise ValueError("duplicate JSON key accepted")


def validate(path):
    failures, lanes, rejected = [], [], []
    result = dict(schema="ostadix.lua-nonlocal-diagnostic-check/v1",
                  checker=pin(Path(__file__).resolve(), Path(__file__).read_bytes()),
                  report=None, targets=lanes, failures=failures, matrix_controls=rejected,
                  status="FAILED", controls_rejected=0, provider_qualified=False,
                  control_closure_complete=False, runtime_accepted=False, runtime_complete=False,
                  admitted=False, artifact_complete=False, native_execution_qualified=False)

    def failure(where, exc):
        failures.append(dict(location=where, error=type(exc).__name__, detail=str(exc)))

    try:
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        result["report"] = pin(path, raw)
        report = decode(raw)
        targets = report["targets"]
        require(isinstance(targets, list), "invalid targets")
    except Exception as exc:
        failure("report", exc)
        return result
    try:
        matrix_controls(report, rejected)
    except Exception as exc:
        failure("matrix", exc)
    for i, lane in enumerate(targets):
        label = lane.get("id") if isinstance(lane, dict) else None
        if not isinstance(label, str):
            label = f"targets[{i}]"
        try:
            row = check_lane(lane)
        except Exception as exc:
            failure(label, exc)
            lanes.append(dict(id=label, status="FAILED", failure=failures[-1]))
        else:
            lanes.append(dict(row, status="DIAGNOSTIC_MATCH"))
            result["controls_rejected"] += len(row["controls"])
    for missing in sorted(set(LANES) - {lane["id"] for lane in lanes}):
        failure(missing, ValueError("missing required target"))
        lanes.append(dict(id=missing, status="FAILED", failure=failures[-1]))
    result["controls_rejected"] += len(rejected)
    if not failures and lanes and len(lanes) == len(LANES):
        result["status"] = "DIAGNOSTIC_MATCH"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    result = validate(args.report)
    (args.output / "validation.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    passed = sum(lane["status"] == "DIAGNOSTIC_MATCH" for lane in result["targets"])
    print(f"{result['status']} {passed} lanes matched, {result['controls_rejected']} controls rejected")
    for item in result["failures"]:
        print(item["location"], item["error"], item["detail"])
    if result["status"] == "FAILED":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
