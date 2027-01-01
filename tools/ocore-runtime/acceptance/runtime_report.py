#!/usr/bin/env python3
"""Summarize an original runtime or compiler acceptance run without replaying it.

Supply the runtime-check output directory or report.json. A successful read
says nothing about acceptance. Use runtime-check for the actual acceptance gate.
"""
import argparse
from collections import Counter
from graphlib import TopologicalSorter
import hashlib
import itertools
import json
import re
import math
from pathlib import Path
import sys


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load(data):
    def invalid(value):
        raise ValueError(f"invalid JSON number {value}")
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def rows(items, key):
    if not isinstance(items, list):
        raise ValueError(f"expected a list of records with {key}")
    seen = set()
    for item in items:
        value = item.get(key) if isinstance(item, dict) else None
        if not isinstance(value, str) or not value or value in seen:
            raise ValueError(f"missing or repeated {key} in report")
        seen.add(value)
    return items


def local_product(directory, target, key, relative):
    """Read a colocated product only. Never follow a path supplied by report JSON."""
    pin = target.get(key)
    if not pin:
        return None
    folder = hashlib.sha256(target["id"].encode()).hexdigest()
    path = directory / folder / "source-product" / relative
    try:
        if path.resolve(strict=True) != path or not path.is_file():
            return None
        if type(pin["bytes"]) is not int or path.stat().st_size != pin["bytes"]:
            return None
        data = path.read_bytes()
        if len(data) == pin["bytes"] and hashlib.sha256(data).hexdigest() == pin["sha256"]:
            return load(data)
    except (OSError, KeyError, AttributeError, TypeError, RuntimeError, ValueError):
        pass
    return None


def source_names(directory, target):
    # A standalone report can always show unit IDs without a capture.
    try:
        capture = local_product(directory, target, "capture", "capture/report.json")
        return {unit["id"]: Path(unit["source"]["path"]).name
                for unit in rows(capture["units"], "id")}
    except (KeyError, AttributeError, TypeError, ValueError):
        return {}


def exposure_details(info, modules, names, affected, trace):
    """Follow the saved next hops. Never infer the absence of a control effect."""
    def index(value):
        return type(value) is int and value >= 0

    graph = info["exposure"]
    edges = graph["candidate_edge_count"]
    unbound, conflicts, witnesses = graph["unbound_sites"], graph["conflicts"], graph["witnesses"]
    if (graph["schema"] != "ocore-native-nonlocal-exposure-v1"
            or graph["complete"] is not False or graph["admitted"] is not False
            or not all(isinstance(x, list) for x in (unbound, conflicts, witnesses))
            or not index(edges) or edges + len(unbound) != info["call_site_count"]):
        raise ValueError("invalid nonlocal exposure counts or admission claim")

    def key(row):
        site = row["site"]
        if site is not None and set(site) != {"caller_function_index", "block", "instruction", "kind"}:
            raise ValueError("invalid exposure site fields")
        return row["unit"], json.dumps(site, sort_keys=True, allow_nan=False)

    relevant = {key(c): c for c in info["calls"]}
    missing = {key(c) for c in unbound}
    if len(missing) != len(unbound) or any(u not in modules for u, _ in missing):
        raise ValueError("invalid unbound exposure sites")
    by_id = {}
    for w in witnesses:
        if set(w) != {"unit", "function_index", "symbol", "distance", "reason", "site",
                      "next_unit", "next_function_index"}:
            raise ValueError("unexpected exposure witness fields")
        unit, function = w["unit"], w["function_index"]
        if (unit not in modules or not index(function) or (unit, function) in by_id
                or not isinstance(w["symbol"], str) or not w["symbol"] or not index(w["distance"])):
            raise ValueError("invalid or repeated exposure witness")
        by_id[unit, function] = w

    def successor(w):
        return w["next_unit"], w["next_function_index"]

    for w in witnesses:
        site, reason = w["site"], w["reason"]
        node = successor(w)
        if reason == "definition":
            if site is not None:
                raise ValueError("unexpected exposure site for definition")
        elif (reason not in ("caller", "site") or not isinstance(site, dict)
              or not index(site["caller_function_index"]) or site["caller_function_index"] != w["function_index"]
              or not index(site["block"])
              or not ((site["kind"] == "call" and index(site["instruction"]))
                      or (site["kind"] == "invoke" and site["instruction"] is None))):
            raise ValueError("invalid exposure site")
        site_id = key(w)
        call = relevant.get(site_id)
        if reason == "caller":
            if (site_id in missing or not index(node[1]) or node not in by_id or by_id[node]["distance"] + 1 != w["distance"]):
                raise ValueError("missing or inconsistent exposure path")
            # The retained direct-call table covers both directions at
            # affected modules. Other edges require the full replay oracle.
            if call is not None or w["unit"] in affected or node[0] in affected:
                if (not call or not index(call["candidate_function_index"])
                        or (call["candidate_unit"], call["candidate_function_index"]) != node
                        or call["symbol"] != by_id[node]["symbol"]
                        or call.get("same_module_effective_returns_twice") is not False):
                    raise ValueError("inconsistent exposure call binding")
        elif (node != (None, None) or w["distance"] != 0 or w["unit"] not in affected
              or (reason == "site" and (not call or call.get("same_module_effective_returns_twice") is not True))):
            raise ValueError("invalid exposure endpoint")

    summary = {"functions": len(witnesses), "modules": len({w["unit"] for w in witnesses}),
               "max_distance": max((w["distance"] for w in witnesses), default=None),
               "candidate_calls": edges, "unbound_calls": len(unbound), "conflicts": len(conflicts),
               "admitted": False, "complete": False}
    if trace is not None:
        paths = []
        for w in witnesses:
            if w["symbol"] != trace:
                continue
            path = []
            while True:
                path.append({**w, "source": names.get(w["unit"])})
                if w["distance"] == 0:
                    break
                w = by_id[successor(w)]
            paths.append(path)
        summary["trace"] = {"symbol": trace, "paths": paths}
    return summary


FRAME_SCHEMA = "ocore-native-nonlocal-frame-evidence-v2"
FRAME_FORMATS = {
    "ocore-native-nonlocal-frame-evidence-v1": "ocore-native-nonlocal-frame-v1",
    FRAME_SCHEMA: "ocore-native-nonlocal-frame-v2",
}


def frame_arguments(fn, declaration, shapes):
    """Cross-check the saved v2 argument and frame records, without reconstructing MIR."""
    def check(ok):
        if not ok:
            raise ValueError("inconsistent nonlocal frame argument origins")

    def unsigned(value):
        return type(value) is int and 0 <= value < 1 << 64

    def same(left, right):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)

    def bind(ty, shape):
        # Distinct IDs may denote equal types. A single module-local ID
        # cannot acquire two different canonical shapes.
        check(unsigned(ty) and isinstance(shape, dict) and same(shapes.setdefault(ty, shape), shape))

    pointer = {"kind": "pointer", "address_space": 0}
    # A value's spill and its original allocation may have the same SSA ID.
    # Only the latter describes storage to which a supplied address can refer.
    fixed = fn["fixed_frame_bytes"]
    check(unsigned(fixed) and fixed < 1 << 63 and fixed % 16 == 0 and isinstance(fn["regions"], list))
    regions, spans = {}, []
    for region in fn["regions"]:
        base, size, alignment = region["offset_from_fp"], region["bytes"], region["alignment"]
        check(type(base) is int and unsigned(size) and -fixed <= base <= base + size <= 0)
        check(unsigned(alignment) and alignment in (1, 2, 4, 8, 16) and base % alignment == 0)
        if size:
            spans.append((base, base + size))
        if region["role"] in ("ssa_spill", "fixed_original_alloca"):
            key = region["role"], region["value"]
            check(unsigned(region["value"]) and unsigned(region["ty"]) and key not in regions)
            if region["role"] == "ssa_spill":
                check(alignment == 8 and size > 0 and size % 8 == 0)
            regions[key] = region
    spans.sort()
    check(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])))

    calls = {}
    for call in declaration["call_sites"]:
        if call["same_module_effective_returns_twice"] is True:
            where = call["site"]
            key = where["block"], where["instruction"]
            check(all(map(unsigned, key)) and key not in calls and where["kind"] == "call"
                  and same(where["caller_function_index"], fn["function_index"]))
            calls[key] = call
    sites, known = [], {}
    for site in fn["call_sites"]:
        key = site["block"], site["instruction"]
        check(key in calls)
        call = calls.pop(key)
        callee, signature = call["callee"], call["canonical_signature"]
        args, origins = site["arguments"], site["argument_origins"]
        params, storage, saved = signature["params"], signature["return_storage"], site["signature"]
        check(callee["kind"] == "direct_function" and callee["symbol"] == site["callee"]
              and same(callee["function_index"], site["callee_function_index"])
              and isinstance(args, list) and same(args, call["original_arguments"])
              and isinstance(origins, list) and len(origins) == len(args)
              and isinstance(params, list) and type(signature["variadic"]) is bool
              and isinstance(saved["params"], list)
              and len(saved["params"]) == len(params) and saved["variadic"] is signature["variadic"]
              and (len(args) >= len(params) if signature["variadic"] else len(args) == len(params)))
        for ty, shape in zip(saved["params"], params):
            bind(ty, shape)
        sret = None if storage is None else storage["param"]
        if storage is not None:
            check(unsigned(sret) and sret < len(params))
        actual = saved["return_storage"]
        check((actual is None and storage is None) or
              (isinstance(actual, dict) and storage is not None and same(actual["param"], sret)))
        supplied = {}
        for index, (arg, origin) in enumerate(zip(args, origins)):
            if arg["kind"] == "value":
                value = arg["id"]
                check(unsigned(value) and ("ssa_spill", value) in regions)
                if index < len(params):
                    bind(regions["ssa_spill", value]["ty"], params[index])
                # A cold site can report unknown for an otherwise known
                # value. Within one site only the sret operand is special.
                if index != sret:
                    check(same(supplied.setdefault(value, origin), origin))
            if origin == {"kind": "unknown"}:
                continue
            check(isinstance(origin, dict) and set(origin) == {
                "kind", "value", "allocation", "allocation_offset", "offset_from_fp"})
            value, allocation, delta = origin["value"], origin["allocation"], origin["allocation_offset"]
            check(origin["kind"] == "fixed_original_alloca" and index != sret
                  and all(map(unsigned, (value, allocation, delta))) and type(origin["offset_from_fp"]) is int
                  and same(arg, {"kind": "value", "id": value})
                  and (index >= len(params) or same(params[index], pointer)))
            region = regions.get(("fixed_original_alloca", allocation))
            check(region is not None and ("ssa_spill", allocation) in regions
                  and regions["ssa_spill", value]["bytes"] == regions["ssa_spill", allocation]["bytes"] == 8
                  and regions["ssa_spill", allocation]["ty"] == region["ty"]
                  and (("fixed_original_alloca", value) not in regions or value == allocation)
                  and delta < region["bytes"] and (value != allocation or delta == 0)
                  and origin["offset_from_fp"] == region["offset_from_fp"] + delta
                  and same(known.setdefault(value, origin), origin))
            bind(region["ty"], pointer)
            bind(regions["ssa_spill", value]["ty"], pointer)
        sites.append(dict(function=fn["function"], block=site["block"], instruction=site["instruction"],
                          callee=site["callee"], argument_origins=origins))
    check(not calls)
    return sites


def buffer_details(candidates, functions, declarations):
    """Join saved calls and regions. The frame oracle separately checks the MIR."""
    def check(ok):
        if not ok:
            raise ValueError("inconsistent nonlocal buffer candidate")

    def same(left, right):
        return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)

    def indices(record, keys, extra=()):
        check(isinstance(record, dict) and set(record) == set(keys) | set(extra)
              and all(type(record[k]) is int and 0 <= record[k] < 2**64 for k in keys))

    pointer = dict(kind="pointer", address_space=0)
    word = dict(kind="int", bits=32)

    def direct(side, saving):
        caller, callee = (by_id[side[k]] for k in ("function_index", "callee_function_index"))
        call = calls[side["function_index"], side["block"], side["call_instruction"]]
        params, sig = caller["canonical_signature"]["params"], callee["canonical_signature"]
        flags = {"returns_twice": True} if saving else {"returns_twice": False, "noreturn": True}
        check(caller["definition_present"] is True and callee["definition_present"] is False
              and callee["linkage"] == "external" and call["callee"]["definition_present"] is False
              and same(caller["source_abi"], callee["source_abi"])
              and side["state_parameter"] < len(params) and same(params[side["state_parameter"]], pointer)
              and (saving or (side["status_parameter"] < len(params)
                              and same(params[side["status_parameter"]], dict(kind="int", bits=8))))
              and same(sig, call["canonical_signature"]) and sig["abi"] == "c"
              and sig["variadic"] is False and sig["return_storage"] is None
              and same(sig["params"], [pointer] if saving else [pointer, word])
              and same(sig["result"], word if saving else dict(kind="void"))
              and call["site"]["kind"] == "call" and call["callee"]["kind"] == "direct_function"
              and call["callee"]["symbol"] == callee["symbol"]
              and same(call["callee"]["function_index"], callee["function_index"])
              and call["same_module_effective_returns_twice"] is saving
              and all(same(e, flags) for e in (call["raw_site_effects"], callee["raw_declaration_effects"],
                                               call["raw_direct_declaration_effects"])))
        return caller["symbol"], callee["symbol"], call

    check(isinstance(candidates, list))
    if not candidates:
        return []
    by_id = {f["function_index"]: f for f in declarations.values()}
    frames = {f["function_index"]: f for f in functions}
    calls = {}
    for idx in {side["function_index"] for c in candidates for side in (c["publication"], c["terminal"])}:
        for call in by_id[idx]["call_sites"]:
            site = call["site"]
            key = idx, site["block"], site["instruction"]
            check(key not in calls and same(site["caller_function_index"], idx)
                  and type(site["block"]) is type(site["instruction"]) is int)
            calls[key] = call
    results, seen = [], set()
    for candidate in candidates:
        indices(candidate, ["state_field_offset"], ["publication", "terminal", "buffer_transport",
                                                    "live_handler_proved", "provider_qualified"])
        check(candidate["live_handler_proved"] is candidate["provider_qualified"] is False)
        save, stop = candidate["publication"], candidate["terminal"]
        common = ["function_index", "block", "state_parameter", "slot", "call_instruction", "callee_function_index"]
        indices(save, common + ["previous", "publish_instruction", "allocation_bytes"], ["origin"])
        indices(stop, common + ["guard_block", "load_instruction", "loaded", "status_parameter",
                                "status_offset", "argument"], ["integer_bits"])
        key = tuple(end[k] for end in (save, stop) for k in ("function_index", "block", "call_instruction"))
        check(key not in seen)
        seen.add(key)
        origin, size, field = save["origin"], save["allocation_bytes"], candidate["state_field_offset"]
        caller, provider, _ = direct(save, True)
        thrower, terminal, call = direct(stop, False)
        check(same(by_id[save["function_index"]]["source_abi"], by_id[stop["function_index"]]["source_abi"]))
        frame = frames[save["function_index"]]
        site, = [s for s in frame["call_sites"]
                 if (s["block"], s["instruction"]) == (save["block"], save["call_instruction"])]
        check(site["callee"] == provider and same(site["argument_origins"], [origin])
              and origin["kind"] == "fixed_original_alloca"
              and isinstance(candidate["buffer_transport"], dict)
              and same(site["abi_plan"]["args"], [candidate["buffer_transport"]])
              and any(r["role"] == "fixed_original_alloca" and r["value"] == origin["allocation"]
                      and r["bytes"] == size for r in frame["regions"]))
        value, number = call["original_arguments"]
        bits = stop["integer_bits"]
        delta, status = origin["allocation_offset"], stop["status_offset"]
        check(field < 2**63 and field % 8 == delta % 8 == status % 8 == 0
              and 8 <= delta < status < min(size, 2**63)
              and len({save["previous"], save["slot"], origin["allocation"], origin["value"]}) == 4
              and len({stop["loaded"], stop["slot"], stop["argument"]}) == 3
              and save["call_instruction"] >= 5 and save["publish_instruction"] + 2 == save["call_instruction"]
              and stop["guard_block"] != stop["block"] and stop["load_instruction"] == 1
              and stop["call_instruction"] == 3 and stop["status_parameter"] != stop["state_parameter"]
              and same(value, {"kind": "value", "id": stop["argument"]})
              and number["kind"] == "int" and number["bits"] == bits and isinstance(bits, str)
              and re.fullmatch(r"[0-9]+", bits) and 0 < int(bits) < 2**32)
        results.append(dict(publisher=caller, save=provider, caller=thrower, terminal=terminal,
                            state_field_offset=field, buffer_offset=delta, status_offset=status,
                            allocation_bytes=size, live_handler_proved=False, provider_qualified=False))
    return results


def frame_details(coverage, target, affected, names):
    """Summarize saved receipt fields only. The frame oracle replays the files."""
    units = rows(coverage.get("units", []), "id")
    owners = {u["id"] for u in units if "nonlocal_frame_evidence" in u}
    candidates = {u["id"] for u in units if "nonlocal_buffer_candidates" in u}
    if candidates and (candidates != owners or coverage.get("nonlocal_frame_evidence_schema") != FRAME_SCHEMA):
        raise ValueError("unmatched nonlocal buffer candidates")
    local = {u["id"]: json.dumps([coverage["name"], u["id"]], separators=(",", ":"), ensure_ascii=False)
             for u in units}
    if "nonlocal_frame_evidence_schema" not in coverage:
        if owners or any(local[u["id"]] in affected and "independent_object_reproduction" in u for u in units):
            raise ValueError("missing nonlocal frame evidence schema")
        return {"available": False, "reason": "No versioned nonlocal frame receipts recorded"}

    def check(ok):
        if not ok:
            raise ValueError("inconsistent nonlocal frame or object reproduction receipt")

    def same_hash(first, *others):
        check(isinstance(first, str) and re.fullmatch("[0-9a-f]{64}", first) and all(h == first for h in others))

    info = coverage["nonlocal_control_inventory"]
    schema = coverage["nonlocal_frame_evidence_schema"]
    check(isinstance(schema, str) and schema in FRAME_FORMATS and coverage["output_kind"] == "obj"
          and owners and {local[u] for u in owners} == affected
          and type(info["provider_admission_complete"]) is bool
          and coverage["provider_admission_complete"] is info["provider_admission_complete"]
          and all(coverage[k] is False for k in (
              "native_execution_qualified", "artifact_complete", "runtime_complete", "module_set_complete",
              "link_performed", "unit_lowering_complete", "lowering_complete", "symbol_closure_complete",
              "dependency_closure_complete", "native_module_dependency_closure_complete")))
    modules = {m["unit"]: m for m in info["modules"]}
    effective = {u: [] for u in affected}
    for c in info["calls"]:
        if c["unit"] in affected and c.get("same_module_effective_returns_twice") is True:
            site = c["site"]
            effective[c["unit"]].append((site["caller_function_index"], site["block"], site["instruction"], c["symbol"]))
    recorded = {u["id"]: u for u in target["units"]}
    if owners - recorded.keys():
        return {"available": False, "reason": "Missing source rows for saved nonlocal frame evidence"}
    summaries = []
    for unit in units:
        uid = unit["id"]
        if uid not in owners:
            check(unit.get("nonlocal_control_requirements", {}).get("has_nonlocal_effects") is not True)
            continue
        frame, obj = unit["nonlocal_frame_evidence"], unit["object"]
        report, receipt = frame["report"], unit["independent_object_reproduction"]
        mapping, req = receipt["assembly_map"], unit["nonlocal_control_requirements"]
        check(unit["verified"] is True and unit["lowered"] is False and recorded[uid]["status"] == "RED"
              and frame["schema"] == schema and frame["unit_id"] == req["unit_id"] == uid
              and report["format"] == FRAME_FORMATS[schema]
              and receipt["format"] == "ocore-independent-object-reproduction-v1"
              and mapping["format"] == "ocore-native-assembly-map-v1"
              and report["target"] == receipt["target"] == mapping["target"] == target["requested_target"]
              and req["source_target"] == report["source_target"] == unit["module"]["target"]
              == receipt["frontend_target_and_profiles"]
              and req["has_nonlocal_effects"] is report["has_nonlocal_effects"] is True
              and req["rust_ovalue_boundary_qualified"] is req["frame_or_assembly_proof_included"] is False
              and type(receipt["status"]) is int and receipt["status"] == 0
              and all(receipt[k] is True for k in ("assembler_stable", "input_files_match_verified_bytes",
                                                    "exact_byte_identity"))
              and all(receipt[k] is False for k in ("native_execution_qualified", "assembler_correctness_qualified",
                                                     "assembler_shared_library_closure_qualified"))
              and all(frame[k] is False for k in ("control_closure_complete", "runtime_accepted",
                                                   "rust_ovalue_boundary_qualified")))
        same_hash(frame["module_file_sha256"], unit["module"]["sha256"], req["module_file_sha256"],
                  modules[local[uid]]["module_file_sha256"], receipt["module_sha256"])
        same_hash(report["input_sha256"], unit["input"]["sha256"], mapping["input_sha256"], req["input_sha256"])
        same_hash(report["module_sha256"], mapping["module_sha256"])
        same_hash(report["assembly_sha256"], mapping["assembly_sha256"], receipt["assembly_sha256"])
        same_hash(frame["object_sha256"], obj["sha256"], receipt["supplied_object_sha256"],
                  receipt["reproduced_object_sha256"])
        for a, b in ((frame["object_bytes"], obj["bytes"]), (report["assembly_bytes"], mapping["assembly_bytes"])):
            check(type(a) is type(b) is int and a == b > 0)
        providers = rows(report["original_provider_obligations"], "symbol")
        required = rows(req["returns_twice_provider_requirements"], "symbol")
        check(providers and [p["symbol"] for p in providers] == [p["symbol"] for p in required]
              and all(p["provider_qualified"] is p["library_exposure_admitted"] is False
                      for p in [frame, report, req, *providers]))
        declarations = {f["symbol"]: f for f in rows(req["functions"], "symbol")}
        check(all(type(f["function_index"]) is int and f["function_index"] == i
                  for i, f in enumerate(declarations.values())))
        obligations, expected = [], []
        for p, r in zip(providers, required):
            decl = declarations[p["symbol"]]
            check(type(p["function_index"]) is type(r["function_index"]) is int
                  and p["function_index"] == r["function_index"] == decl["function_index"]
                  and type(p["original_definition_present"]) is bool
                  and p["original_definition_present"] is r["original_definition_present"] is decl["definition_present"]
                  and r["status"] == "unmet")
            for output, entries in ((obligations, p["effective_sites"]), (expected, r["effective_local_sites"])):
                check(isinstance(entries, list))
                output.extend((s["caller_function_index"], s["block"], s["instruction"], p["symbol"]) for s in entries)
        functions = rows(report["functions"], "function")
        sites = []
        shapes = {}
        argument_sites = [] if schema == FRAME_SCHEMA else None
        for fn in functions:
            decl = declarations[fn["function"]]
            check(type(fn["function_index"]) is int and fn["function_index"] == decl["function_index"]
                  and decl["definition_present"] is True and isinstance(fn["call_sites"], list)
                  and (fn["call_sites"] or decl["raw_declaration_effects"]["returns_twice"] is True))
            if argument_sites is not None:
                argument_sites.extend(frame_arguments(fn, decl, shapes))
            for site in fn["call_sites"]:
                check(("argument_origins" in site) == (argument_sites is not None))
                check(site["result_capture_after_resume"] is site["stack_restore_after_resume"] is True
                      and type(site["callee_function_index"]) is int
                      and site["callee_function_index"] == declarations[site["callee"]]["function_index"])
                sites.append((fn["function_index"], site["block"], site["instruction"], site["callee"]))
        calls = effective[local[uid]]
        check(all(type(i) is int and i >= 0 for site in sites + expected + obligations + calls for i in site[:3])
              and len(set(sites)) == len(sites)
              and Counter(sites) == Counter(expected) == Counter(obligations) == Counter(calls))
        summaries.append({"id": uid, "source": names.get(uid), "reported_exact_byte_identity": True,
                          "object_sha256": obj["sha256"], "object_bytes": obj["bytes"],
                          "assembly_sha256": report["assembly_sha256"],
                          "frame_functions": [fn["function"] for fn in functions], "resume_sites": len(sites),
                          "argument_sites": argument_sites,
                          "unqualified_providers": [p["symbol"] for p in providers]})
        if uid in candidates:
            summaries[-1]["buffer_candidates"] = buffer_details(
                unit["nonlocal_buffer_candidates"], functions, declarations)
    return {"available": True, "schema": schema, "units": summaries, "control_closure_complete": False,
            "library_exposure_admitted": False, "rust_ovalue_boundary_qualified": False}


def callback_details(coverage, info):
    """Inspect saved argument positions. This cannot verify the underlying MIR."""
    receipt = coverage["nonlocal_callback_bindings"]
    component, units = coverage["name"], coverage["units"]
    def check(ok):
        if not ok:
            raise ValueError("invalid nonlocal callback receipt")

    def index(n):
        return type(n) is int and n >= 0

    def coordinate(unit, site):
        check(set(site) == {"caller_function_index", "block", "instruction", "kind"}
              and index(site["caller_function_index"]) and index(site["block"])
              and ((site["kind"] == "call" and index(site["instruction"]))
                   or (site["kind"] == "invoke" and site["instruction"] is None)))
        return unit, site["caller_function_index"], site["block"], site["instruction"]

    modules = {m["unit"]: m["module_file_sha256"] for m in info["modules"]}
    encoded = json.dumps(list(modules.items()), ensure_ascii=False, separators=(",", ":")).encode()
    intact = receipt["supplied_modules_intact"]
    check(receipt["schema"] == "ocore-native-nonlocal-callback-bindings-v1"
          and all(receipt[k] is False for k in ("admitted", "control_closure_complete", "provider_qualified"))
          and all(frame_hash(digest) for digest in modules.values())
          and receipt["ordered_module_identities_sha256"] == hashlib.sha256(encoded).hexdigest()
          and type(intact) is bool and isinstance(receipt["sites"], list)
          and (not intact or (info["source_inventory_complete"] is True and not info["failures"])))

    # Only the current component necessarily has local function records.
    # A provider can reuse a unit ID, so match the component and module too.
    local = {}
    check(isinstance(component, str) and component)
    for row in rows(units, "id"):
        unit = json.dumps([component, row["id"]], ensure_ascii=False, separators=(",", ":"))
        if row.get("required_for_lowering") is False:
            continue
        if unit not in modules:
            check(not intact)
            continue
        req = row.get("nonlocal_control_requirements")
        check(req and req["unit_id"] == row["id"] and req["module_file_sha256"] == modules[unit])
        functions = dict(enumerate(req["functions"]))
        check(all(index(f["function_index"]) and f["function_index"] == i for i, f in functions.items()))
        local[unit] = functions
    count = coverage.get("required_lowering_unit_count", len(local))
    check(not intact or (index(count) and count == len(local) and count > 0))

    symbols, contracts = {}, {}

    def function(row):
        key = row["unit"], row["function_index"]
        name = row["symbol"]
        check(key[0] in modules and row["module_file_sha256"] == modules[key[0]]
              and index(key[1]) and isinstance(name, str) and name
              and symbols.setdefault(key, name) == name)
        if key[0] in local:
            record = local[key[0]].get(key[1])
            check(record and record["definition_present"] is True and record["symbol"] == name)
        return key

    def local_call(key, symbol):
        if key[0] not in local:
            return None
        function = local[key[0]][key[1]]
        matches = [c for c in function["call_sites"] if coordinate(key[0], c["site"]) == key]
        check(len(matches) == 1)
        call = matches[0]
        callee = call["callee"]
        check(call["same_module_effective_returns_twice"] is False
              and callee["kind"] == ("direct_function" if symbol else "non_direct_unresolved")
              and callee.get("symbol") == symbol)
        check(isinstance(call["original_arguments"], list))
        return call

    def parameter(node, pos):
        check(index(pos))
        if node[0] in local:
            params = local[node[0]][node[1]]["canonical_signature"]["params"]
            check(pos < len(params) and params[pos]["kind"] == "pointer"
                  and index(params[pos]["address_space"]) and params[pos]["address_space"] == 0)

    # SSA value IDs and positions must correspond one-to-one in a function.
    # Only independent MIR replay can establish the actual mapping.
    by_position, by_value = {}, {}

    def forwarded(src, pos, operand):
        parameter(src, pos)
        if src[0] in local:
            check(isinstance(operand, dict) and operand["kind"] == "value" and index(operand["id"]))
            value = operand["id"]
            check(by_position.setdefault((src, pos), value) == value
                  and by_value.setdefault((src, value), pos) == pos)

    def argument(src, origin, operand):
        check(isinstance(origin, dict) and len(origin) == 1)
        if "forwarded_parameter" in origin:
            forwarded(src, origin["forwarded_parameter"], operand)
        else:
            check("local_function_index" in origin and index(origin["local_function_index"]))
            if src[0] in local:
                f = local[src[0]].get(origin["local_function_index"])
                check(f and f["definition_present"] is True and f["linkage"] in ("private", "internal")
                      and operand["kind"] == "symbol" and operand["name"] == f["symbol"])

    calls = {coordinate(c["unit"], c["site"]): c for c in info["calls"]}
    affected = {m["unit"] for m in info["modules"] if m["has_nonlocal_effects"]}
    incoming = {}
    for key, c in calls.items():
        if c["symbol"] is not None:
            incoming.setdefault(c["symbol"], set()).add(key)
    protected = {k[:2] for k, c in calls.items() if c["same_module_effective_returns_twice"] is True}
    pending = {k for k, c in calls.items() if k[:2] in protected and c["symbol"] is None}
    sites = []
    for row in receipt["sites"]:
        caller = function(row["caller"])
        site = coordinate(caller[0], row["site"])
        check(site[:2] == caller and site in pending)
        pending.remove(site)
        item = dict(unit=caller[0], function=row["caller"]["symbol"], site=row["site"], failure=row["failure"])
        sites.append(item)
        binding = row["binding"]
        if binding is None:
            check(isinstance(row["failure"], str) and row["failure"].strip())
            continue
        check(intact and site[-1] is not None and row["failure"] is None and index(binding["parameter"])
              and frame_hash(binding["contract_sha256"]) and isinstance(binding["targets"], list)
              and isinstance(binding["edges"], list) and binding["edges"])
        targets = {function(t) for t in binding["targets"]}
        check(targets and len(targets) == len(binding["targets"]))
        # Cross-check each receiver/parameter and local target against the
        # supplied identities. Forwarded inputs can live in another module.
        check(calls[site]["same_module_effective_returns_twice"] is False)
        call = local_call(site, None)
        forwarded(caller, binding["parameter"], call and call["original_callee_operand"])
        actuals = call and call["original_arguments"]
        root = (caller, binding["parameter"])
        received, forwarding, literals, edges = {}, {}, set(), set()
        for edge in binding["edges"]:
            src, dest = function(edge["caller"]), function(edge["receiver"])
            pos, origin = edge["parameter"], edge["origin"]
            key = coordinate(src[0], edge["site"])
            parameter(dest, pos)
            if dest[0] in local:
                check(local[dest[0]][dest[1]]["linkage"] == "external")
            contract = edge["receiver_contract_sha256"]
            check(frame_hash(contract) and contracts.setdefault(dest, contract) == contract
                  and key[:2] == src and key[-1] is not None and (key, pos) not in edges)
            edges.add((key, pos))
            state = (dest, pos)
            received.setdefault(state, set()).add(key)
            direct = local_call(key, symbols[dest])
            args = direct and direct["original_arguments"]
            check(args is None or pos < len(args))
            argument(src, origin, None if args is None else args[pos])
            if key in calls:
                candidate = calls[key]
                check(index(candidate["candidate_function_index"])
                      and (candidate["candidate_unit"], candidate["candidate_function_index"]) == dest
                      and candidate["symbol"] == symbols[dest]
                      and candidate["same_module_effective_returns_twice"] is False
                      and candidate["candidate_returns_twice"] is False)
            else:
                check(src[0] not in affected and dest[0] not in affected)
            if "forwarded_parameter" in origin:
                forwarding.setdefault(state, set()).add((src, origin["forwarded_parameter"]))
            else:
                literals.add((src[0], origin["local_function_index"]))
        # Traverse only from this call. Disconnected paths, missing incoming
        # sites and cycles (even ones with literal inputs) invalidate the set.
        graph = TopologicalSorter()
        stack, seen = [root], set()
        while stack:
            state = stack.pop()
            if state in seen:
                continue
            seen.add(state)
            check(state in received and incoming.get(symbols[state[0]], set()) <= received[state])
            sources = forwarding.get(state, ())
            graph.add(state, *sources)
            stack.extend(sources)
        graph.prepare()
        check(received.keys() == seen and targets == literals)
        origins = binding.get("argument_origins")
        if "argument_origins" in binding:
            check(isinstance(origins, list) and (actuals is None or len(origins) == len(actuals)))
            for i, origin in enumerate(origins):
                if origin is not None:
                    argument(caller, origin, None if actuals is None else actuals[i])
        item.update(parameter=binding["parameter"], argument_origins=origins,
                    candidate_targets=len(targets), incoming_edges=len(edges))
    check(not pending)
    return dict(sites=sites, supplied_modules_intact=intact, admitted=False, independently_verified=False)


def noreturn_details(coverage, target, names, trace):
    """Raw promises in saved unit requirements. No dynamic control or provider inference."""
    units = coverage.get("units", [])

    def marked(req):
        for fn in req.get("functions", []):
            if "noreturn" in fn.get("raw_declaration_effects", {}):
                return True
            for call in fn.get("call_sites", []):
                if any("noreturn" in (call.get(key) or {}) for key in
                       ("raw_site_effects", "raw_direct_declaration_effects")):
                    return True
        return False

    # Old and current receipts share a schema. Absence cannot establish zero.
    if not any(marked(u.get("nonlocal_control_requirements", {})) for u in units):
        return None

    def check(ok):
        if not ok:
            raise ValueError("inconsistent saved noreturn evidence")

    def index(i):
        return type(i) is int and 0 <= i < 2**64

    def pin(row):
        check(index(row["bytes"]) and row["bytes"] > 0)
        return row["bytes"], row["sha256"]

    def flags(raw):
        check(isinstance(raw, dict) and "returns_twice" in raw
              and raw.keys() <= {"returns_twice", "noreturn"}
              and type(raw["returns_twice"]) is bool and raw.get("noreturn", True) is True)
        return raw.get("noreturn", False)

    origins = ("declaration", "definition", "call", "invoke")
    counts = dict.fromkeys(origins, 0)
    samples = {key: [] for key in origins}
    matched, limit = 0, 6

    def example(origin, pointer, **where):
        nonlocal matched
        counts[origin] += 1
        if trace is not None and trace not in (where["function"], where.get("callee")):
            return
        matched += 1
        if len(samples[origin]) < limit:
            for key, value in where.items():
                if isinstance(value, str) and ("/" in value or "\\" in value):
                    where[key] = "(path omitted)"
                elif isinstance(value, str) and len(value) > 64:
                    where[key] = value[:63] + "…"
            samples[origin].append(dict(origin=origin, pointer=pointer, **where))

    check(coverage["schema"] == "ocore-runtime-lowering-v1"
          and coverage["requested_target"] == target["requested_target"]
          and coverage["capture_sha256"] == target["capture"]["sha256"]
          and re.fullmatch("[0-9a-f]{64}", coverage["capture_sha256"])
          and index(coverage["captured_unit_count"]) and coverage["captured_unit_count"] == len(units)
          and index(coverage["required_lowering_unit_count"]))
    recorded = {u["id"]: u for u in target["units"]}
    ids = {u["id"] for u in rows(units, "id")}
    excluded = {u["unit_id"] for u in rows(coverage["non_lowering_units"], "unit_id")}
    # runtime-check adds a synthetic failure row for each uncaptured recipe rule.
    for uid in recorded.keys() - ids:
        check(uid.startswith("missing-original-rule:") and recorded[uid] == dict(
            id=uid, status="RED", diagnostic="original recipe requires this implementation even though capture omitted it"))
    check((not names or ids - excluded <= names.keys()) and excluded <= ids and all(
        u.get("required_for_lowering") is (u["id"] not in excluded) for u in units))
    ordered = [(i, u) for i, u in enumerate(units) if u["id"] not in excluded]
    check(coverage["required_lowering_unit_count"] == len(ordered)
          and all("nonlocal_control_requirements" not in u for u in units if u["id"] in excluded))
    if any(u.get("verified") is False or ("failure" in u and "module" not in u) for _, u in ordered):
        return dict(available=False, reason="Incomplete saved lowering. No noreturn totals available.")
    summary = {m["unit"]: m for m in coverage.get("nonlocal_control_inventory", {}).get("modules", [])}
    # Prefer examples in the units already identified by the control inventory.
    ordered.sort(key=lambda pair: pair[1]["nonlocal_control_requirements"]["has_nonlocal_effects"] is not True)
    for ui, unit in ordered:
        uid, req, module = unit["id"], unit["nonlocal_control_requirements"], unit["module"]
        digest, source = req["module_file_sha256"], req["input_sha256"]
        check(unit["verified"] is True and unit["required_for_lowering"] is True
              and req["schema"] == "ocore-native-control-requirements-v1" and req["unit_id"] == uid
              and re.fullmatch("[0-9a-f]{64}", digest) and digest == module["sha256"]
              and re.fullmatch("[0-9a-f]{64}", source)
              and source == unit["input"]["sha256"] == module["provenance"]["input_sha256"]
              and req["source_target"] == module["target"]
              and module["target"]["triple"] == unit["input"]["target_triple"]
              and module["target"]["data_layout"] == unit["input"]["data_layout"]
              and module["target"]["triple"].split("-")[0] == coverage["requested_target"].split("-")[0]
              and all(req[k] is False for k in ("provider_qualified", "library_exposure_admitted",
                  "rust_ovalue_boundary_qualified", "frame_or_assembly_proof_included")))
        saved = recorded.get(uid, {})
        if "original_inputs" in saved:
            check([pin(item) for item in saved["original_inputs"]] == [pin(unit["input"])])
        outputs = [saved[k] for k in ("claimed_module", "module") if k in saved]
        if "source_action_contract" in unit:
            contract = unit["source_action_contract"]
            check(pin(contract["capture"]["report"]) == pin(target["capture"])
                  and contract["original_unit"]["id"] == uid
                  and pin(contract["original_llvm"]) == pin(contract["consumed_llvm"]) == pin(unit["input"])
                  and contract["imported_target"] == module["target"])
            outputs.append(contract["imported_mir"])
        check(len({pin(item) for item in outputs}) <= 1 and all(item["sha256"] == digest for item in outputs))
        if summary:
            key = json.dumps([coverage["name"], uid], separators=(",", ":"), ensure_ascii=False)
            check(summary[key]["module_file_sha256"] == digest and all(summary[key][k] == req[k]
                  for k in ("has_nonlocal_effects", "call_site_count", "unresolved_call_site_count")))
        functions = rows(req["functions"], "symbol")
        check(index(req["function_count"]) and len(functions) == req["function_count"]
              and index(module["provenance"]["source_function_count"])
              and len(functions) == module["provenance"]["source_function_count"])
        symbols = {fn["symbol"] for fn in functions}
        calls = unresolved = 0
        affected = False
        for fi, fn in enumerate(functions):
            pointer = f"/units/{ui}/nonlocal_control_requirements/functions/{fi}"
            where = dict(source=names.get(uid), function=fn["symbol"])
            defined = fn["definition_present"]
            check(type(defined) is bool and index(fn["function_index"]) and fn["function_index"] == fi
                  and isinstance(fn["call_sites"], list) and (defined or not fn["call_sites"]))
            if flags(fn["raw_declaration_effects"]):
                example("definition" if defined else "declaration", pointer + "/raw_declaration_effects", **where)
            affected |= fn["raw_declaration_effects"]["returns_twice"]
            seen = set()
            for ci, call in enumerate(fn["call_sites"]):
                calls += 1
                site, callee = call["site"], call["callee"]
                kind, block, ins = site["kind"], site["block"], site["instruction"]
                check(index(site["caller_function_index"]) and site["caller_function_index"] == fi and index(block)
                      and ((kind == "call" and index(ins)) or (kind == "invoke" and ins is None))
                      and (block, ins) not in seen)
                seen.add((block, ins))
                raw, declared = call["raw_site_effects"], call["raw_direct_declaration_effects"]
                name = callee.get("symbol")
                operand = call["original_callee_operand"]
                if callee["kind"] == "direct_function":
                    at = callee["function_index"]
                    check(index(at) and at < len(functions))
                    other = functions[at]
                    flags(declared)
                    check(name == other["symbol"] and callee["definition_present"] is other["definition_present"]
                          and declared == other["raw_declaration_effects"])
                else:
                    unresolved += 1
                    check(declared is None and name not in symbols and callee["kind"] in
                          ("direct_alias_unresolved", "named_symbol_unresolved", "non_direct_unresolved"))
                if callee["kind"] == "non_direct_unresolved":
                    check(set(callee) == {"kind"} and operand["kind"] in
                          ("value", "pointer_bits", "symbol_offset", "null", "undef", "poison"))
                else:
                    check(isinstance(name, str) and name and operand["kind"] == "symbol" and operand["name"] == name)
                # Unannotated invokes use null. Calls always have an effect record.
                if raw is None:
                    check(kind == "invoke")
                elif flags(raw):
                    example(kind, f"{pointer}/call_sites/{ci}/raw_site_effects",
                            **where, block=block, instruction=ins, callee=name)
                else:
                    check(kind == "call")
                twice = (raw or {}).get("returns_twice", False) or (declared or {}).get("returns_twice", False)
                check(call["same_module_effective_returns_twice"] is twice
                      and (not twice or (kind == "call" and callee["kind"] == "direct_function")))
                affected |= twice
        check(index(req["call_site_count"]) and calls == req["call_site_count"]
              and index(req["unresolved_call_site_count"]) and unresolved == req["unresolved_call_site_count"]
              and req["has_nonlocal_effects"] is affected)

    examples = [x for group in itertools.zip_longest(*samples.values()) for x in group if x][:limit]
    folder = hashlib.sha256(target["id"].encode()).hexdigest()
    return dict(available=True, counts=counts, units=len(ordered), excluded_units=len(excluded),
                matched=matched, omitted=matched-len(examples), examples=examples,
                record=f"{folder}/source-product/lowered/coverage.json", record_sha256=target["lowering"]["sha256"],
                scope="Recorded noreturn promises only. No transfer or provider inferred.")


def control_details(coverage, target, names, trace=None):
    """Extract reported counts, never approval, from a matching lowering receipt."""
    if coverage is None:
        return {"available": False, "reason": "Missing, unreadable or changed local lowering report"}
    if not isinstance(coverage, dict):
        raise ValueError("invalid local lowering report")
    if "nonlocal_control_inventory" not in coverage:
        if "nonlocal_callback_bindings" in coverage:
            raise ValueError("callback bindings without a control inventory")
        units = coverage.get("units", [])
        if ("nonlocal_frame_evidence_schema" in coverage or any("nonlocal_frame_evidence" in u or "nonlocal_buffer_candidates" in u for u in units)):
            raise ValueError("nonlocal frame evidence without control inventory")
        if any(u.get("nonlocal_control_requirements", {}).get("has_nonlocal_effects") for u in units):
            return {"available": False, "reason": "No nonlocal control inventory or frame receipts recorded"}
        return None
    if (coverage.get("schema") != "ocore-runtime-lowering-v1" or not target.get("requested_target")
            or coverage.get("requested_target") != target["requested_target"]
            or not target.get("capture", {}).get("sha256")
            or coverage.get("capture_sha256") != target["capture"]["sha256"]):
        raise ValueError("nonlocal control inventory does not match the target and capture")
    info = coverage["nonlocal_control_inventory"]
    if (info["schema"] != "ocore-native-nonlocal-control-inventory-v1"
            or not all(info[key] is False for key in ("admitted", "control_closure_complete", "provider_qualified"))
            or target["status"] == "GREEN"):
        raise ValueError("unexpected nonlocal control inventory or admission claim")
    modules = rows(info["modules"], "unit")

    def counts(row):
        calls, unresolved = row["call_site_count"], row["unresolved_call_site_count"]
        if type(calls) is not int or type(unresolved) is not int or not 0 <= unresolved <= calls:
            raise ValueError("invalid nonlocal call counts")
        return calls, unresolved

    calls, unresolved = counts(info)
    per_module = [counts(module) for module in modules]
    if (type(info["module_count"]) is not int or len(modules) != info["module_count"]
            or calls != sum(pair[0] for pair in per_module) or unresolved != sum(pair[1] for pair in per_module)
            or any(type(m["has_nonlocal_effects"]) is not bool for m in modules)
            or not isinstance(info["failures"], list)):
        raise ValueError("inconsistent nonlocal control inventory")
    # The raw census counts non-direct sites in every module. Symbol
    # candidates are recorded only for calls into or out of affected ones.
    counts_by_unit = {m["unit"]: m["call_site_count"] for m in modules}
    affected = {m["unit"] for m in modules if m["has_nonlocal_effects"]}
    if not affected and not info["failures"]:
        raise ValueError("empty affected-module inventory")
    relevant = info["calls"]
    if not isinstance(relevant, list) or len(relevant) > calls:
        raise ValueError("invalid nonlocal call inventory")
    missing, inbound, symbols, seen = 0, 0, set(), set()
    for row in relevant:
        unit, candidate, name = row["unit"], row["candidate_unit"], row["symbol"]
        site = (unit, json.dumps(row["site"], sort_keys=True, allow_nan=False))
        if (unit not in counts_by_unit or not isinstance(row["site"], dict)
                or (candidate is not None and (candidate not in counts_by_unit or not name))
                or (name is not None and not isinstance(name, str)) or site in seen
                or (unit not in affected and candidate not in affected)):
            raise ValueError("unexpected or repeated nonlocal call")
        seen.add(site)
        counts_by_unit[unit] -= 1
        if candidate is None:
            missing += 1
            if name:
                symbols.add(name)
        elif unit not in affected:
            inbound += 1
    if any(n < 0 or (unit in affected and n) for unit, n in counts_by_unit.items()):
        raise ValueError("incomplete affected-module call inventory")
    # Match olangc's pair encoding. A provider in a different component
    # can have the same unit ID and must never inherit a local source name.
    sources = {}
    if isinstance(coverage.get("name"), str):
        for unit, name in names.items():
            identity = json.dumps([coverage["name"], unit], separators=(",", ":"), ensure_ascii=False)
            if identity in counts_by_unit:
                sources[identity] = name
    summary = {"available": True, "admitted": False, "modules": len(modules), "calls": calls,
               "affected_sources": {u: name for u, name in sources.items() if u in affected},
               "unresolved_before_linking": unresolved, "inventory_failures": len(info["failures"]),
               "affected_units": [u for u in counts_by_unit if u in affected],
               "relevant_calls": len(relevant), "incoming_candidates": inbound,
               "calls_without_candidate": missing, "symbols_without_candidate": sorted(symbols)}

    if (coverage.get("output_kind") == "obj" or "nonlocal_frame_evidence_schema" in coverage
            or any("nonlocal_frame_evidence" in u or "nonlocal_buffer_candidates" in u for u in coverage.get("units", []))):
        summary["frame_evidence"] = frame_details(coverage, target, affected, names)
    if "exposure" in info:
        summary["exposure"] = exposure_details(info, counts_by_unit, sources, affected, trace)
    if "nonlocal_callback_bindings" in coverage:
        summary["callbacks"] = callback_details(coverage, info)
    return summary


def archive_details(target):
    """Cross-check reported selections only. Never open a path from a stage."""
    by_name = {s["name"]: s for s in target["stages"]}
    links = by_name.get("observed_reference_link_inputs", {})
    if links.get("status") != "GREEN":
        return []
    programs = links.get("evidence", {}).get("programs", [])
    if not any("source_archives" in p for p in programs):
        return []

    def check(ok):
        if not ok:
            raise ValueError("inconsistent reference archive selection")

    stage = by_name.get("original_archive_membership", {})
    check(stage.get("status") == "GREEN")
    archives = stage["evidence"]["archives"]
    check(isinstance(archives, list) and len(archives) == 1)
    record = archives[0]
    output = record["output"]
    check(saved_object_pin(output))
    path = Path(output["path"])
    programs = rows(programs, "name")
    libraries = [p for p in programs if "archive_members" in p]
    check(len(libraries) == 1)
    library = libraries[0]
    members = rows(record["members"], "unit")
    check(members and library["output"] == output and saved_object_pin(library["output"])
          and all(record[key] == library[key] for key in ("archiver", "indexer"))
          and json.dumps(library["archive_members"], sort_keys=True) == json.dumps(members, sort_keys=True))
    candidates = {}
    for i, edge in enumerate(members):
        item = edge["archive_member"]
        name = item["member"]
        check(type(item["index"]) is int and item["index"] == i and type(item["bytes"]) is int
              and re.fullmatch(r"[\w.+-]+", name, re.ASCII)
              and saved_object_pin(edge["object"], str(path.parent / name))
              and all(item[k] == edge["object"][k] for k in ("sha256", "bytes")))
        candidates[f"{path.name}({name})"] = edge["unit"]
    check(len(candidates) == len(members))
    known = {u["id"] for u in target["units"]}
    summaries = []
    for p in programs:
        if "source_archives" not in p:
            continue
        check(p is not library and isinstance(p["source_archives"], list) and len(p["source_archives"]) == 1)
        src = p["source_archives"][0]
        direct = rows(p["inputs"], "unit")
        roots = {Path(edge["object"]["path"]).name: edge["unit"] for edge in direct}
        symbols = {name: entry["unit"] for name, entry in src["original_symbols"].items()}
        check(direct and len(roots) == len(direct) and len(set(symbols.values())) == len(direct) + len(members)
              and symbols == roots | candidates and set(symbols.values()) <= known
              and saved_object_pin(src["archive"]) and src["archive"] == output
              and src["style"] in ("gnu", "lld") and saved_object_pin(src["archive_trace"]))
        # Nested LLD reasons may precede their parent. Compare sets first, then
        # project the partition onto archive order, never onto reason row order.
        reasons = rows(src["reasons"], "extracted")
        selected = {row["extracted"] for row in reasons}
        check(selected <= candidates.keys())
        children = {}
        for row in reasons:
            check(isinstance(row["symbol"], str) and row["symbol"])
            children.setdefault(row["reference"], []).append(row["extracted"])
        pending = list(roots)
        while pending:
            pending.extend(children.pop(pending.pop(), []))
        check(not children and src["selected_units"] == [u for key, u in candidates.items() if key in selected]
              and src["unselected_units"] == [u for key, u in candidates.items() if key not in selected])
        unused = [edge["archive_member"]["member"] for edge, name in zip(members, candidates)
                  if name not in selected]
        summaries.append(dict(program=p["name"], archive=path.name, members=len(members),
                              selected=len(selected), unselected_members=unused, trace_style=src["style"]))
    return summaries


def reference_name(name):
    return isinstance(name, str) and name not in (".", "..") and re.fullmatch(r"[a-zA-Z0-9_.+-]+", name)


def provider_indices(indices):
    return (isinstance(indices, list) and all(type(i) is int and i >= 0 for i in indices)
            and indices == sorted(set(indices)))


def reference_inputs(target, category):
    """Reconcile saved name edges only. No provider, trace or executable is opened."""
    stages = {s["name"]: s for s in rows(target["stages"], "name")}
    stage = stages.get("observed_reference_" + category, {})
    if stage.get("status") != "GREEN":
        return

    def check(ok):
        if not ok:
            raise ValueError("inconsistent reference " + category.replace("_", " "))

    def programs(key):
        record = stages.get("observed_reference_" + key, {})
        check(record.get("status") == "GREEN")
        evidence = record["evidence"]
        check(evidence["dependency_closure_complete"] is False and evidence["native_execution_qualified"] is False)
        if key == "dynamic_inputs":
            check(set(evidence) <= {"programs", "dependency_closure_complete", "native_execution_qualified", "scope"})
        elif key == "archive_inputs":
            check(evidence["source_provider_ownership_complete"] is False and set(evidence) <= {
                "programs", "source_provider_ownership_complete", "dependency_closure_complete",
                "native_execution_qualified", "scope"})
        else:
            check(evidence["complete_olangc_artifact"] is False)
        return rows(evidence["programs"], "name")

    links, roles, recorded = (programs(key) for key in ("link_inputs", "output_roles", category))
    # Match the ELF profiles recorded by reference_dynamic_elf. A consistent
    # copy of a different target's rows would otherwise pass the joins below.
    profile = {
        "x86_64-unknown-none": (62, "/lib64/ld-linux-x86-64.so.2"),
        "aarch64-unknown-none": (183, "/lib/ld-linux-aarch64.so.1"),
        "riscv64-unknown-none": (243, "/lib/ld-linux-riscv64-lp64d.so.1"),
    }.get(target["requested_target"])
    check(profile is not None)
    check([p["name"] for p in roles] == [p["name"] for p in links])
    check(recorded and [p["name"] for p in recorded] == [r["name"] for r in roles if r["kind"] == "program"])
    rows(recorded, "linker")
    check(saved_object_pin(target["capture"]))
    capture = Path(target["capture"]["path"]).parent
    check(capture.parts[-3:] == (hashlib.sha256(target["id"].encode()).hexdigest(), "source-product", "capture")
          and target["capture"]["path"] == str(capture / "report.json"))
    observations = iter(recorded)
    for link, role in zip(links, roles):
        check(saved_object_pin(role["output"]) and saved_object_pin(link["output"])
              and role["output"] == link["output"])
        if role["kind"] == "library":
            check(role["format"] == "static_archive" and "archive_members" in link)
            continue
        check(role["kind"] == "program" and role["format"] == "elf_pie")
        p = next(observations)
        check(saved_object_pin(p["output"]) and p["output"] == role["output"]
              and capture.parent / "build" in Path(p["output"]["path"]).parents
              and p["linker"] == role["linker"] == link["linker"] and reference_name(p["linker"])
              and saved_object_pin(link["dependency_trace"], str(capture / "units" / p["linker"] / "link.d"))
              and (role["elf_machine"], role["interpreter"]) == profile)
        external = link["external_provider_indices"]
        inputs = rows(link["inputs"], "unit")
        archives = link.get("source_archives", [])
        units = [i["unit"] for i in inputs] + [u for a in archives for u in a["selected_units"]]
        check(inputs and all(isinstance(a["selected_units"], list) for a in archives)
              and all(isinstance(u, str) and u for u in units)
              and len(set(units)) == len(units) and units == role["linked_units"])
        direct = [i["provider_index"] for i in inputs + archives]
        empty = [i["provider_index"] for i in link.get("empty_external_archives", [])]
        check(provider_indices(external) and provider_indices(direct)
              and provider_indices(empty) and set(empty) <= set(external)
              and sorted(external + direct) == list(range(len(external) + len(direct))))
        yield link, role, p, capture


def dynamic_details(target):
    def check(ok):
        if not ok:
            raise ValueError("inconsistent reference dynamic inputs")

    summaries = []
    for link, role, p, capture in reference_inputs(target, "dynamic_inputs"):
        check(set(p) == {"name", "output", "linker", "interpreter", "needed", "reached", "other_shared_inputs"}
              and p["interpreter"] == role["interpreter"] and p["needed"] == role["needed"]
              and isinstance(p["needed"], list) and p["needed"] and all(map(reference_name, p["needed"])))
        loader = p["interpreter"].rsplit("/", 1)[1]
        check(reference_name(loader))
        available = set(link["external_provider_indices"]) - {
            i["provider_index"] for i in link.get("empty_external_archives", [])}
        shared = {}
        seen, paths = set(), set()
        reached, other = p["reached"], p["other_shared_inputs"]
        check(isinstance(reached, list) and isinstance(other, list))
        for item in rows(reached + other, "soname"):
            original, snapshot = item["original"], item["snapshot"]
            name, indices, needed = item["soname"], item["provider_indices"], item["needed"]
            check(set(item) == {"elf_machine", "elf_flags", "interpreter", "needed", "soname",
                                "original", "snapshot", "provider_indices"}
                  and reference_name(name) and isinstance(needed, list) and all(map(reference_name, needed))
                  and item["interpreter"] in (None, p["interpreter"])
                  and all(type(obj[k]) is int for obj in (item, role) for k in ("elf_machine", "elf_flags"))
                  and item["elf_machine"] == role["elf_machine"] > 0
                  and all(obj["elf_flags"] in ((4, 5) if role["elf_machine"] == 243 else (0,))
                          for obj in (item, role))
                  and saved_object_pin(original) and original["bytes"] >= 64
                  and original["sha256"] not in seen and original["path"] not in paths
                  and saved_object_pin(snapshot, str(capture / "native-inputs" / original["sha256"]))
                  and all(original[k] == snapshot[k] for k in ("bytes", "sha256"))
                  and indices and provider_indices(indices) and set(indices) <= available)
            seen.add(original["sha256"])
            paths.add(original["path"])
            available.difference_update(indices)
            shared[name] = dict(soname=name, provider_indices=indices, needed=needed)

        # Follow the executable's interpreter and each ordered NEEDED list.
        # A shared object can itself have PT_INTERP. It adds no program root.
        pending = [loader, *p["needed"]]
        walked = {}
        for name in pending:
            if name not in walked:
                check(name in shared)
                walked[name] = shared[name]
                pending.extend(shared[name]["needed"])
        check(list(walked) == [item["soname"] for item in reached]
              and provider_indices([item["provider_indices"][0] for item in other]))
        summaries.append(dict(program=p["name"], interpreter=loader, needed=p["needed"],
                              reached=list(walked.values()), other_shared_inputs=[shared[s["soname"]] for s in other]))
    return summaries


def external_archive_details(target, dynamic):
    """Project saved extraction reasons in trace order, without opening recorded paths."""
    def check(ok):
        if not ok:
            raise ValueError("inconsistent reference archive inputs")

    summaries = []
    for link, role, p, capture in reference_inputs(target, "archive_inputs"):
        trace = {"gnu": "link.map", "lld": "why-extract.tsv"}.get(p["style"])
        check(trace and reference_name(p["name"]) and saved_object_pin(role["archive_trace"])
              and saved_object_pin(p["archive_trace"], str(capture / "units" / p["linker"] / trace))
              and p["archive_trace"] == role["archive_trace"])
        source = link.get("source_archives", [])
        selected = rows(p["selections"], "extracted")
        check(type(p["verified_source_rows"]) is int
              and p["verified_source_rows"] == sum(len(a["reasons"]) for a in source)
              and all(a["style"] == p["style"] and a["archive_trace"] == p["archive_trace"] for a in source)
              and bool(selected) != bool(p["verified_source_rows"]))

        # Repeated archive occurrences count once per position. A selection
        # needs one unambiguous position, distinct from every shared object.
        available = set(link["external_provider_indices"])
        for graph in dynamic:
            if graph["program"] == p["name"]:
                for record in graph["reached"] + graph["other_shared_inputs"]:
                    available.difference_update(record["provider_indices"])
        empty = {i["provider_index"]: i["original"] for i in link.get("empty_external_archives", [])}
        check(isinstance(p["archives"], list))
        archives, by_index, originals = [], {}, {}
        for a in p["archives"]:
            original, snapshot = a["original"], a["snapshot"]
            indices, count = a["provider_indices"], a["member_count"]
            check(saved_object_pin(original) and original["path"] not in originals
                  and saved_object_pin(snapshot, str(capture / "native-inputs" / original["sha256"]))
                  and all(original[k] == snapshot[k] for k in ("bytes", "sha256"))
                  and type(count) is int and count >= 0 and original["bytes"] >= 8 + 60 * count
                  and indices and provider_indices(indices) and set(indices) <= available)
            name = Path(original["path"]).name
            check(reference_name(name))
            originals[original["path"]] = indices
            for i in indices:
                if i in empty:
                    check(original == empty.pop(i) and count == 0 and original["bytes"] == 8
                          and original["sha256"] == hashlib.sha256(b"!<arch>\n").hexdigest())
                else:
                    check(count > 0)
                by_index[i] = a
            available.difference_update(indices)
            archives.append(dict(archive=name, provider_indices=indices, member_count=count))
        check(not empty and provider_indices([a["provider_indices"][0] for a in archives]))

        direct = {Path(i["object"]["path"]).name: i["object"] for i in link["inputs"]}
        check(len(direct) == len(link["inputs"]) and all(reference_name(name) and saved_object_pin(
            pin, str(capture.parent / "build" / name)) for name, pin in direct.items()))
        inspected = p["inspected"]
        pins = dict(direct) if selected else {}
        children, seen, reasons, aliases = {}, set(), [], {}
        for pos, row in enumerate(selected):
            i, member = row["provider_index"], row["member"]
            ordinal, start, size = member["member_ordinal"], member["data_offset"], member["bytes"]
            origin, label, symbol = row["reference"], row["extracted"], row["symbol"]
            a = by_index.get(i)
            # The trace can spell a symlink differently from its original.
            # The provider position joins them. Never resolve the alias here.
            alias = row["archive"]
            check(re.fullmatch(r"/[^()\s]+", alias) and not alias.startswith("//")
                  and str(Path(alias)) == alias and ".." not in Path(alias).parts and reference_name(Path(alias).name)
                  and aliases.setdefault(i, alias) == alias and originals.setdefault(alias, [i]) == [i])
            check(type(row["trace_index"]) is int and row["trace_index"] == pos
                  and type(i) is int and a and a["provider_indices"] == [i]
                  and type(ordinal) is int and 0 <= ordinal < a["member_count"] and (i, ordinal) not in seen
                  and type(start) is int and start >= 68 + 60 * ordinal and start % 2 == 0
                  and type(size) is int and size >= 64 and start + size <= a["original"]["bytes"]
                  and re.fullmatch(r"[A-Za-z0-9_.$+-]+", member["member"]) and member["member"] not in (".", "..")
                  and label == alias + "(" + member["member"] + ")"
                  and re.fullmatch(r"[A-Za-z_.$][A-Za-z_.$0-9]*", symbol))
            seen.add((i, ordinal))
            pins[label] = member
            children.setdefault(origin, []).append(label)
            reasons.append(dict(trace_index=pos, reference=Path(origin).name, symbol=symbol, provider_index=i,
                                archive=Path(alias).name, member=member["member"], member_ordinal=ordinal))
        # LLD can report a nested extraction before its parent. Check the
        # saved reasons form a rooted graph and agree with inspected symbols.
        pending = list(direct)
        while pending:
            pending.extend(children.pop(pending.pop(), []))
        check(not children and inspected.keys() == pins.keys())
        owners = {}
        for name, facts in inspected.items():
            obj = facts["object"]
            check(type(obj["bytes"]) is int and all(obj[k] == pins[name][k] for k in ("bytes", "sha256"))
                  and frame_hash(obj["sha256"]) and obj["elf_machine"] == role["elf_machine"]
                  and all(type(obj[k]) is int for k in ("elf_type", "elf_machine", "elf_class_bits", "elf_flags"))
                  and obj["elf_type"] == 1 and obj["elf_class_bits"] == 64 and obj["little_endian"] is True
                  and obj["elf_flags"] in ((4, 5) if obj["elf_machine"] == 243 else (0,))
                  and obj["target_abi"] == ("lp64d" if obj["elf_machine"] == 243 else None)
                  and all(isinstance(facts[key], list) and facts[key] == sorted(set(facts[key]))
                          for key in ("defined", "undefined"))
                  and not set(facts["defined"]).intersection(facts["undefined"]))
            for symbol in facts["defined"]:
                owners.setdefault(symbol, []).append(name)
        for row in selected:
            check(row["symbol"] in inspected[row["reference"]]["undefined"]
                  and owners.get(row["symbol"]) == [row["extracted"]])
        summaries.append(dict(program=p["name"], trace_style=p["style"], archive_occurrences=len(by_index),
                              member_occurrences=sum(a["member_count"] for a in by_index.values()),
                              archives=archives, selections=reasons,
                              scope="Reported reasons only. Ownership and dependency closure remain unverified."))
    return summaries


def stages(items, details):
    result = []
    for row in rows(items, "name"):
        stage = {"name": row["name"], "status": row["status"]}
        if details and "diagnostic" in row:
            stage["diagnostic"] = row["diagnostic"]
        result.append(stage)
    return result


def isa_ids(coverage, key):
    values = coverage.get(key, [])
    if (not isinstance(values, list) or not all(isinstance(v, str) and v for v in values)
            or len(set(values)) != len(values)):
        raise ValueError(f"expected unique ISA names for {key}")
    return values


def check_reported_success(report, summary, coverage):
    # Reject contradictions visible in the document. This inspector cannot
    # authenticate evidence or replace the acceptance runner.
    required = set(summary["required_isa_ids"])
    implemented = set(summary["implemented_isa_ids"])
    profiles = rows(coverage.get("profile_rows", []), "target_id")
    if not (summary["checkpoint"] == "finished" and not summary["failures"]
            and report.get("complete") is True and report.get("runtime_accepted") is True
            and report.get("tools_stable") is True and report.get("isa_inputs_stable") is True
            and coverage.get("semantic_equivalence_qualified") is True
            and report.get("semantic_equivalence_qualified") is True
            and report.get("all_isa_identity_qualified") is True
            and summary["global_stages"] and all(s["status"] == "GREEN" for s in summary["global_stages"])
            and required and required <= implemented == {p["isa"] for p in profiles}
            and {p["target_id"] for p in profiles} == {t["id"] for t in report["targets"]}
            and all(p["status"] == "GREEN" and p["semantic_equivalence_qualified"] is True for p in profiles)):
        raise ValueError("inconsistent reported acceptance")


LEAF_SCHEMA = "ostadix.chibicc-integer-leaves/v1"
REPORT_MODES = {
    "report.json": ("without --assembly or --frames", ("ocore-original-runtime-acceptance-result-v1",)),
    "inventory.json": ("with --assembly", ("ostadix.chibicc-cc1-inventory/v1", "ostadix.chibicc-cc1-inventory/v2")),
    "frames.json": ("with --frames", ("ostadix.chibicc-cc1-frames/v1", "ostadix.chibicc-cc1-frames/v2",
                                        "ostadix.chibicc-cc1-frames/v3")),
}
LUA_FRAME_NOTE = ("Lua jump_frames.py uses a separate format. For Lua control paths use the original "
                  "runtime-check report.json and --trace lua_pcallk. For replay instructions use o lua-frames --help.")


def saved_input(path, requested, *, leaves=False):
    """Suggest a mode only for a recognized schema. Never switch modes or follow a peer path."""
    leaf_input = leaves or requested == "selection.json"
    if leaf_input and path.is_symlink():
        raise ValueError("redirected integer leaf report")
    if path.is_dir():
        path = path / requested
        if leaf_input and path.is_symlink():
            raise ValueError("redirected integer leaf report")
        if not leaf_input and not path.is_symlink() and not path.exists():
            choices = []
            lua = False
            for name, (option, schemas) in REPORT_MODES.items():
                other = path.parent / name
                if name == requested or other.is_symlink() or not other.is_file():
                    continue
                try:
                    schema = load(other.read_bytes()).get("schema")
                except (OSError, AttributeError, ValueError, RecursionError):
                    continue
                if name == "report.json" and schema == LEAF_SCHEMA:
                    choices.append("report.json with --leaves")
                if schema in schemas:
                    choices.append(f"{name} {option}")
                lua |= schema == "ostadix.lua-jump-frames/v1"
            if choices:
                raise ValueError(f"Missing {requested}. Choose " + " or ".join(choices))
            if lua:
                raise ValueError(LUA_FRAME_NOTE)
    if requested == "frames.json" and path.is_symlink():
        raise ValueError("redirected frame report")
    path = path.resolve(strict=True)
    if not path.is_file():
        raise ValueError("expected a regular report file")
    raw = path.read_bytes()
    report = load(raw)
    if report.get("schema") == LEAF_SCHEMA and not leaves:
        raise ValueError("Use --leaves to inspect an integer leaf report.json")
    if leaves and report.get("schema") != LEAF_SCHEMA:
        raise ValueError("--leaves needs report.json from check_integer_leaves.py")
    if report.get("schema") == "ostadix.lua-jump-frames/v1":
        raise ValueError(LUA_FRAME_NOTE)
    for name, (option, schemas) in REPORT_MODES.items():
        if requested != name and report.get("schema") in schemas:
            raise ValueError(f"Expected {requested}. Read this {name} file {option}")
    return path, raw, report


SOURCE_STAGE = "olangc_owned_source_pipeline"


def source_commands(report):
    """Index the runner's saved source invocations once. Ambiguous targets stay unknown."""
    commands = report.get("commands")
    found = {}
    if isinstance(commands, list):
        for index, row in enumerate(commands):
            if not isinstance(row, dict) or not isinstance(row.get("cwd"), str):
                continue
            if isinstance(row.get("argv"), list) and "--native-runtime" in row["argv"]:
                folder = row["cwd"].rsplit("/", 1)[-1]
                found[folder] = (index, row) if folder not in found else None
    return found


def source_command(report, target, commands):
    """Project saved metadata only. Never open logs or expose recorded paths or argv."""
    try:
        folder = hashlib.sha256(target["id"].encode()).hexdigest()
        match = commands.get(folder)
        if not match:
            return None
        index, row = match
        cwd, argv, code, log = row["cwd"], row["argv"], row["exit_code"], row["stderr"]
        isa = target["requested_target"]
        identity, = (s["evidence"] for s in target["stages"]
                     if s["name"] == "pinned_source_and_recipe_identity" and s["status"] == "GREEN")
        stage, = (s["status"] for s in target["stages"] if s["name"] == SOURCE_STAGE)
        llvm = report["tools_before"]["llvm_library"]
        output = cwd + "/source-product"
        # Match the source_argv layout without resolving paths, including on a
        # copy of a report moved away from the machine that produced it.
        if not (cwd.startswith("/") and not cwd.startswith("//") and cwd.isprintable() and str(Path(cwd)) == cwd
                and all(isinstance(a, str) and a and a.isprintable() for a in argv)
                and argv[:6] == [report["tools_before"]["olangc"]["path"], identity["recipe"]["path"],
                                "--native-runtime", "--native-runtime-source", identity["source"],
                                "--native-runtime-output"]
                and identity["source"] == report["selected_source_checkout"]
                and argv[6] in ("obj", "ir") and argv[7:9] == ["--native-isa", isa]
                and argv[9:17:2] == ["--native-runtime-unit-inventory", "--native-runtime-jobs",
                                     "--llvm-library", "--llvm-sha256"]
                and re.fullmatch(r"[1-9][0-9]*", argv[12])
                and re.fullmatch(r"[a-f0-9]{64}", argv[16])
                and argv[14:17:2] == [llvm["path"], llvm["sha256"]]
                and not any(value.startswith("-") for value in argv[4::2])
                and argv[17:19] == ["-o", output] and len(argv) % 2 == 1
                and len(set(argv[3::2])) == len(argv[3::2])
                and all(re.fullmatch(r"--(?:native-runtime-(?:cc|cxx|rustc|cargo|llvm-nm|llvm-dis)|"
                                     r"(?:atomic|tls|wide-volatile|linux-syscall)-profile)", flag)
                        for flag in argv[19::2])
                and type(code) is int and -(2**31) <= code < 2**31
                and row.get("timed_out", False) is False
                and (stage == "RED" or (code == 0 and stage in ("UNVERIFIED", "GREEN")))
                and saved_object_pin(log, cwd + "/source-pipeline.stderr", empty=log["bytes"] == 0)
                and log["bytes"] < 2**64):
            return None
        for key, suffix in (("source_receipt", "/source-recipe.json"), ("capture", "/capture/report.json"),
                            ("lowering", "/lowered/coverage.json")):
            if key in target and target[key]["path"] != output + suffix:
                return None

        # Recognize the runner's Clang flag list. An absent list says nothing
        # about plain char on the native compiler or in the resulting program.
        override = None
        if "clang_target_flags" in row:
            flags = row["clang_target_flags"]
            patterns = [r"--target=[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,3}", r"--sysroot=/[A-Za-z0-9_./+-]+",
                        r"--gcc-install-dir=/[A-Za-z0-9_./+-]+"]
            if (not isinstance(flags, list) or not 4 <= len(flags) <= 7
                    or not flags[0].startswith("--target=" + isa.split("-", 1)[0] + "-")):
                return None
            if len(flags) >= 6:
                patterns.extend([r"-march=[A-Za-z0-9][A-Za-z0-9_.+-]*", r"-mabi=[A-Za-z0-9][A-Za-z0-9_.+-]*"])
            override = "signed" if "-fsigned-char" in flags else "none"
            if override == "signed":
                patterns.append("-fsigned-char")
            patterns.append("-fuse-ld=lld")
            if len(flags) != len(patterns) or not all(re.fullmatch(p, f) for p, f in zip(patterns, flags)):
                return None
            for flag in flags[1:3]:
                path = flag.split("=", 1)[1]
                if path.startswith("//") or ".." in Path(path).parts or str(Path(path)) != path:
                    return None
        return dict(command_index=index, exit_code=code, clang_plain_char_override=override,
                    stderr=dict(relative_path=folder + "/source-pipeline.stderr", bytes=log["bytes"],
                                sha256=log["sha256"]))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return None  # Older and unfinished checkpoints can lack command evidence.


def replay_inventory(report, summary):
    """Check the saved metadata only. Do not open any pinned file."""
    profiles = report.get("isa_coverage", {}).get("profile_rows")
    tools = report.get("tools_before")
    targets = report["targets"]
    return (isinstance(profiles, list) and len(profiles) == len(targets)
            and all(isinstance(row, dict) and isinstance(row.get("target_id"), str)
                    and isinstance(row.get("isa"), str) for row in profiles)
            and {row["target_id"] for row in profiles} == {t["id"] for t in targets}
            and {row["isa"] for row in profiles} == set(summary["implemented_isa_ids"])
            and saved_object_pin(report.get("profile"))
            and isinstance(tools, dict)
            and all(saved_object_pin(tools.get(tool)) for tool in ("olangc", "ocorec", "llvm_library"))
            and all(saved_object_pin(t.get("lowering"))
                    and all(u["status"] in ("GREEN", "RED") for u in t["units"]) for t in targets))


def summarize(path, details=False, trace=None, *, suggestions=False, first=False):
    inspect = details or trace is not None
    path, data, report = saved_input(path, "report.json")
    if report["schema"] != "ocore-original-runtime-acceptance-result-v1":
        raise ValueError("expected a runtime-check report.json")
    end = report.get("finished_epoch")
    finished = (report.get("stage") == "complete" and type(end) in (float, int)
                and math.isfinite(end) and end > 0)
    coverage = report.get("isa_coverage", {})
    result = {
        "schema": "ostadix.runtime-report/v1", "inspection_only": True,
        "report_sha256": hashlib.sha256(data).hexdigest(), "name": report["name"],
        "checkpoint": "finished" if finished else "incomplete",
        "reported_status": report["status"],
        "tools_stable": report.get("tools_stable"), "isa_inputs_stable": report.get("isa_inputs_stable"),
        "required_isa_ids": isa_ids(coverage, "required_isa_ids"),
        "implemented_isa_ids": isa_ids(coverage, "implemented_isa_ids"),
        "global_stages": stages(report.get("global_stages", []), details),
        "failures": report.get("failures", []), "targets": [],
    }
    if not isinstance(result["failures"], list):
        raise ValueError("expected a list of runtime failures")
    if report["status"] not in ("GREEN", "RED"):
        raise ValueError("unknown acceptance status")
    if report["status"] == "GREEN":
        check_reported_success(report, result, coverage)
    commands = source_commands(report)
    for target in rows(report["targets"], "id"):
        units = rows(target["units"], "id")
        selected = next((s for s in target["stages"] if s["name"] == "complete_original_unit_selection"
                         and s["status"] == "GREEN"), None)
        expected = selected["evidence"]["required_units"] if selected else None
        if selected and (type(expected) is not int or expected <= 0):
            raise ValueError("invalid required unit count")
        passed = sum(unit["status"] == "GREEN" for unit in units)
        checked = sum(u.get("body_independently_checked") is True for u in units)
        if report.get("status") == "GREEN" and not (target["status"] == "GREEN" and units
                and expected == len(units) == passed == checked
                and all(s["status"] == "GREEN" for s in target["stages"])):
            raise ValueError("reported acceptance conflicts with target inventory")
        failures = []
        names = source_names(path.parent, target) if inspect or passed != len(units) else {}
        for unit in units:
            if unit["status"] != "GREEN":
                failures.append({"id": unit["id"], "source": names.get(unit["id"]),
                                 "diagnostic": unit.get("lowering_failure") or unit.get("diagnostic")})
        result["targets"].append({
            "id": target["id"], "reported_status": target["status"],
            "required_units": expected, "recorded_units": len(units), "green_units": passed,
            "independently_checked_bodies": checked,
            "open_units": failures, "stages": stages(target["stages"], details),
        })
        if any(s["name"] == SOURCE_STAGE for s in target["stages"]):
            result["targets"][-1]["source_command"] = source_command(report, target, commands)
        if details:
            archives = archive_details(target)
            if archives:
                result["targets"][-1]["reference_archives"] = archives
            dynamic = dynamic_details(target)
            if dynamic:
                result["targets"][-1]["reference_dynamic_inputs"] = dynamic
            external = external_archive_details(target, dynamic)
            if external:
                result["targets"][-1]["reference_archive_inputs"] = external
        if inspect:
            lowering = local_product(path.parent, target, "lowering", "lowered/coverage.json")
            controls = (control_details(lowering, target, names, trace) if target.get("lowering")
                        else {"available": False, "reason": "No lowering report recorded"})
            if controls is not None:
                result["targets"][-1]["nonlocal_control"] = controls
            if lowering and (raw := noreturn_details(lowering, target, names, trace)):
                result["targets"][-1]["raw_noreturn"] = raw
        if trace is not None and "exposure" not in result["targets"][-1].get("nonlocal_control", {}):
            result["targets"][-1]["trace_unavailable"] = "No saved nonlocal paths available for this target"
    versions = {(frame["schema"], any("buffer_candidates" in u for u in frame["units"]))
                for target in result["targets"]
                if (frame := target.get("nonlocal_control", {}).get("frame_evidence")) and frame["available"]}
    if len(versions) > 1:
        raise ValueError("mixed nonlocal frame evidence versions")
    if trace is not None:
        result["trace_symbol"] = trace
    if first:
        return first_action(result, path.parent, report["targets"])
    if suggestions and report["name"] == "complete-original-lua":
        result["replay_inventory"] = replay_inventory(report, result)
    return result


# Suggestions are fixed text. Never turn report fields into shell or MCP calls.
STAGE_GUIDANCE = {
    "dynamic_isa_coverage_prerequisites": "Inspect isa_coverage for missing targets, ABI profiles, runners and reference pairs.",
    "pinned_source_and_recipe_identity": "Compare the clean checkout revision and recipe digest with the profile pins.",
    "olangc_owned_source_pipeline": "Inspect the recorded olangc exit code, stderr and reported lowering failures.",
    "independent_capture_admission": "Compare the capture verifier log with the original frontend and tool pins.",
    "original_source_and_build": "Inspect the upstream build log and compare its outputs with the declared recipe.",
    "complete_original_unit_selection": "Compare required build rules with captured units, including generated sources.",
    "original_archive_membership": "Compare archive member names and digests with the original object inventory.",
    "observed_reference_link_inputs": "Check the original linker inputs and archive extraction reasons against source objects.",
    "observed_reference_output_roles": "Compare program and library roles with the pinned executable and archive evidence.",
    "observed_reference_archive_inputs": "Compare the linker map with the selected archive members and their original symbols.",
    "observed_reference_dynamic_inputs": "Check the interpreter and each needed library against the captured linker inputs.",
    "original_program_graph": "Follow transitive dependencies from each original program and library.",
    "independently_verified_original_bodies": "Inspect independent verification failures against each original input digest.",
    "all_original_units_independently_checked": "Check each open unit for missing lowering, verification or object evidence.",
    "ordered_olangc_object_inputs": "Compare ordered compiler object inputs with the observed reference link.",
    "emitted_object_symbol_inventory": "Compare defined and undefined symbols for the recorded target ABI.",
    "original_provider_and_native_symbol_closure": "Trace unresolved symbols to declared providers and check ABI compatibility.",
    "complete_olangc_artifact": "Check the artifact manifest for missing modules, initializers, resources and bindings.",
    "resources_and_reference_vs_owned_behavior": "Check resource pins and compare recorded original and owned outputs per target.",
    "compiler_output_routing": "Follow compiler-generated outputs through O-core import and verification.",
    "jit_generation": "Check generated code for a recorded O-core import and verification result.",
    "jit_publication": "Inspect evidence for publishing verified code on each matching target.",
    "jit_invalidation": "Check that the records cover invalidation of every published code version.",
    "original_sources_unchanged": "Compare the original checkout and recipe identities before and after the run.",
}


def inspection_example(*flags):
    """Fixed argument templates only. Report fields never become arguments."""
    return dict(cli=["o", "runtime-report", "RUN", *flags],
                mcp=dict(tool="o_cli", arguments=dict(command="runtime-report",
                                                     args=["RUN", *flags, "--json"])))


def next_examples(report):
    examples = {"inspect": [inspection_example("--details")]}
    targets = report["targets"]
    if report["name"] != "complete-original-lua" or not any(
            u["source"] == "ldo.c" for t in targets for u in t["open_units"]):
        return examples
    examples["inspect"].append(inspection_example("--trace", "lua_pcallk"))
    # A complete set of saved input rows still says nothing about availability
    # of the compiler, typed frame receipts or the original checkout today.
    if (report.get("replay_inventory") is True and report["reported_status"] == "RED"
            and report["checkpoint"] == "finished" and report["failures"] == []
            and report["tools_stable"] is True and report["isa_inputs_stable"] is True
            and all(t["reported_status"] == "RED"
                    and t["required_units"] == t["recorded_units"] == t["independently_checked_bodies"]
                    and [u["source"] for u in t["open_units"]] == ["ldo.c"] for t in targets)):
        args = ["RUN", "--output", "NEW_DIR"]
        examples["replay"] = dict(
            cli=["o", "lua-frames", *args],
            mcp=dict(tool="o_cli", arguments=dict(command="lua-frames", args=args, background=True)),
            inspection_only=False, requires_trusted_run=True,
            guidance="Runs the compiler. Use a trusted run from this checkout and an unused output directory. "
                     "Typed frame evidence is required. A match leaves runtime acceptance open.")
    return examples


def next_actions(report):
    """Group open stages by recorded status without inferring progress or readiness."""
    result = {k: report[k] for k in ("name", "reported_status", "checkpoint", "report_sha256", "inspection_only",
                                     "required_isa_ids", "implemented_isa_ids")}
    actions = []
    result.update(schema="ostadix.runtime-actions/v1", actions=actions)

    def add(kind, guidance, **evidence):
        actions.append(dict(kind=kind, guidance=guidance, evidence=evidence))

    finished = report["checkpoint"] == "finished"
    if not finished:
        add("checkpoint", "Check the original job status before any retry. The report may still be changing.",
            checkpoint=report["checkpoint"])
    stability = {k: report[k] for k in ("tools_stable", "isa_inputs_stable")
                 if report[k] is False or (finished and report[k] is not True)}
    if stability:
        add("inputs", "Compare tool and ISA input digests before and after the run. Missing records leave stability unknown.",
            **stability)
    if report["failures"]:
        add("failures", "Read the saved top-level failures before interpreting target results.",
            count=len(report["failures"]))
    if not report["targets"]:
        add("targets", "No target results were recorded. Check the original runner log and profile.", recorded=0)

    groups = {}

    def collect(stages, target_id=None):
        for stage in stages:
            if stage["status"] == "GREEN":
                continue
            scope = "global" if target_id is None else "target"
            ids = groups.setdefault((scope, stage["name"], stage["status"]), [])
            if target_id is not None:
                ids.append(target_id)

    collect(report["global_stages"])
    for target in report["targets"]:
        collect(target["stages"], target["id"])
        units = target["open_units"]
        if units:
            first = units[0]
            add("units", "Use --details to inspect the open units.",
                target=target["id"], count=len(units), first_id=first["id"], first_source=first["source"])
        required, recorded = target["required_units"], target["recorded_units"]
        if required is not None and recorded != required:
            add("inventory", "Compare the recorded inventory with the required unit list. Counts alone cannot identify missing units.",
                target=target["id"], recorded=recorded, required=required)
        elif target["reported_status"] != "GREEN" and not units and all(s["status"] == "GREEN" for s in target["stages"]):
            add("target", "Check the target log for missing stages or an interrupted inventory.",
                target=target["id"], status=target["reported_status"])
    commands = {t["id"]: t.get("source_command") for t in report["targets"]}
    for (scope, name, status), ids in groups.items():
        hint = STAGE_GUIDANCE.get(name) if status in ("RED", "UNVERIFIED") else None
        evidence = dict(scope=scope, stage=name, status=status, targets=ids)
        if scope == "target" and name == SOURCE_STAGE:
            evidence["source_commands"] = {key: commands[key] for key in ids}
        add("stage", hint or "Unrecognized stage or status. Inspect the saved diagnostic and runner version.",
            **evidence)
    if not actions and report["reported_status"] != "GREEN":
        add("report", "No recorded open stage explains this result. Inspect the original report and runner log.",
            status=report["reported_status"])
    if actions:
        result["examples"] = next_examples(report)
    return result


def first_action(report, directory, targets):
    """Project the same ordered checks as --next. Never suggest a replay."""
    plan = next_actions(report)
    actions = plan.pop("actions")
    plan.pop("examples", None)
    action = actions[0] if actions else None
    inspect = None
    if action and action["kind"] != "checkpoint":
        inspect = inspection_example("--details")
        evidence = action["evidence"]
        if (plan["name"] == "complete-original-lua" and action["kind"] == "units"
                and evidence["first_source"] == "ldo.c"):
            # A capture can name ldo.c without retaining any paths. Check only this target.
            target = next(t for t in targets if t["id"] == evidence["target"])
            lowering = local_product(directory, target, "lowering", "lowered/coverage.json")
            controls = control_details(lowering, target, {}, "lua_pcallk")
            if controls and controls.get("exposure", {}).get("trace", {}).get("paths"):
                inspect = inspection_example("--trace", "lua_pcallk")
    return dict(plan, schema="ostadix.runtime-first/v1", action=action,
                remaining_actions=max(0, len(actions) - 1), inspect=inspect)


def render_source_command(command, prefix="  "):
    if command is None:
        print(prefix + "Saved olangc command unavailable or ambiguous")
        return
    override = {"signed": "-fsigned-char", "none": "none", None: "unknown"}[command["clang_plain_char_override"]]
    print(f"{prefix}Reported olangc  commands[{command['command_index']}]  exit {command['exit_code']}  "
          f"Clang plain char override  {override}")
    stderr = command["stderr"]
    print(f"      stderr  {stderr['bytes']} bytes  {stderr['relative_path']}")


def render_actions(report):
    print(f"{display(report['name'])}  {report['reported_status']}  ({report['checkpoint']} report)")
    print("Saved evidence only. No build or verification was run.")
    if report["required_isa_ids"] and report["implemented_isa_ids"]:
        gaps = sorted(set(report["required_isa_ids"]) - set(report["implemented_isa_ids"]))
        if gaps:
            print("Required ISAs absent from saved backend list   " + ", ".join(map(display, gaps)))
    actions = report.get("actions")
    if actions is None:
        actions = [report["action"]] if report["action"] else []
    if not actions:
        print("No open stages recorded. This view does not verify acceptance.")
    previous_scope = None
    for item in actions:
        data = item["evidence"]
        if item["kind"] == "stage":
            scope = (data["scope"], data["targets"])
            if previous_scope != scope:
                heading = "Targets  " + ", ".join(data["targets"]) if data["scope"] == "target" else "Global checks"
                print(f"\n{display(heading)}")
                previous_scope = scope
            print(f"  {display(data['status']):<10}  {display(data['stage'])}")
            print(f"    {item['guidance']}")
            for target, command in data.get("source_commands", {}).items():
                render_source_command(command, f"    {display(target)}  ")
            continue
        elif item["kind"] == "units":
            label = f"{data['target']}  {data['count']} open  {data['first_source'] or data['first_id']}"
        elif item["kind"] == "inventory":
            label = f"{data['target']}  {data['recorded']} recorded, {data['required']} required"
        elif item["kind"] == "target":
            label = f"{data['target']}  {data['status']}"
        elif item["kind"] == "inputs":
            label = ", ".join(data)
        elif item["kind"] == "failures":
            label = f"Recorded failures  {data['count']}"
        else:
            label = item["kind"]
        print(f"  {display(label)}  {item['guidance']}")
    if inspect := report.get("inspect"):
        print("  " + " ".join(inspect["cli"]) + "  (replace RUN with the same path)")
    if remaining := report.get("remaining_actions"):
        print(f"Additional actions  {remaining}  Use --next for the full list.")
    if examples := report.get("examples"):
        print("\nInspect saved results (replace RUN with the directory or report.json)")
        for example in examples["inspect"]:
            print("  " + " ".join(example["cli"]))
        if replay := examples.get("replay"):
            print("\nOptional frame check")
            print("  " + replay["guidance"])
            print("  " + " ".join(replay["cli"]))


def display(value):
    # Keep diagnostics on a single line without terminal control sequences.
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(value))


def render(report, details=False):
    print(f"{display(report['name'])}  {display(report['reported_status'])}  ({report['checkpoint']} report)")
    print("Saved results only. No build or verification was run.")
    print("Required ISAs   ", ", ".join(map(display, report["required_isa_ids"])) or "unknown")
    print("Implemented ISAs", ", ".join(map(display, report["implemented_isa_ids"])) or "unknown")
    if report["checkpoint"] == "finished" and (report["tools_stable"] is not True
                                                or report["isa_inputs_stable"] is not True):
        print("Tool or ISA input stability was not established.")

    def opened(items):
        for row in items:
            if row["status"] != "GREEN":
                print(f"  {display(row['status']):10} {display(row['name'])}")
                if row.get("diagnostic"):
                    print("             " + display(row["diagnostic"]))

    opened(report["global_stages"])
    for failure in report["failures"]:
        print("  " + display(failure))
    if not report["targets"]:
        print("No target results recorded.")
    shared = {}
    for target in report["targets"]:
        total = target["required_units"]
        print(f"\n{display(target['id'])}  {display(target['reported_status'])}  "
              f"{display(total) if total is not None else 'unknown'} required, "
              f"{target['recorded_units']} recorded, {target['independently_checked_bodies']} bodies checked, "
              f"{target['green_units']} units green")
        if "source_command" in target:
            render_source_command(target["source_command"])
        for unit in target["open_units"]:
            name = unit["source"] or unit["id"]
            print(f"  {display(name)}  {display(unit['diagnostic'] or 'No diagnostic recorded yet')}")
        raw = target.get("raw_noreturn")
        if raw and not raw["available"]:
            print("  " + raw["reason"])
        elif raw:
            counts = raw["counts"]
            print(f"  Recorded noreturn promises in {raw['units']} saved lowering units  {counts['declaration']} declarations, "
                  f"{counts['definition']} definitions, {counts['call']} call sites, {counts['invoke']} invoke sites")
            if raw["excluded_units"]:
                print(f"    {raw['excluded_units']} captured units outside lowering scope.")
            print("    No transfer or provider inferred. Saved records in " + raw["record"])
            if "trace_symbol" in report:
                print(f"    {raw['matched']} matching rows. Counts above cover all saved lowering units.")
            for row in raw["examples"]:
                location = ""
                if "block" in row:
                    pos = "terminator" if row["instruction"] is None else f"instruction {row['instruction']}"
                    location = f" block {row['block']} {pos} to {display(row['callee'] or '(indirect)')}"
                name = display(row["source"]) + " " if row["source"] else ""
                print(f"    {row['origin']}  {name}{display(row['function'])}{location}  {row['pointer']}")
            if raw["omitted"]:
                print(f"    {raw['omitted']} more rows in the saved record.")
        controls = target.get("nonlocal_control")
        if controls and not controls["available"]:
            print("  " + display(controls["reason"]))
        frames = (controls or {}).get("frame_evidence")
        if frames and frames["available"]:
            for unit in frames["units"]:
                name = display(unit["source"] or unit["id"])
                providers = ", ".join(map(display, unit["unqualified_providers"]))
                print(f"  {name}  Reported object match ({unit['object_bytes']} bytes), "
                      f"frames {len(unit['frame_functions'])}, resume sites {unit['resume_sites']}")
                if unit["argument_sites"] is None and unit["resume_sites"]:
                    print("    Frame argument origins were not recorded.")
                for site in unit["argument_sites"] or []:
                    args = ["unknown" if origin["kind"] == "unknown" else
                            f"%{origin['value']} from allocation %{origin['allocation']} + "
                            f"{origin['allocation_offset']} bytes (FP{origin['offset_from_fp']:+d})"
                            for origin in site["argument_origins"]]
                    print(f"    Reported frame arguments  {display(site['function'])} "
                          f"block {site['block']} instruction {site['instruction']} to {display(site['callee'])}"
                          f"  {', '.join(args) or 'no arguments'}")
                for pair in unit.get("buffer_candidates", []):
                    print(f"    Candidate buffer  {display(pair['publisher'])} to {display(pair['save'])}"
                          f" and {display(pair['caller'])} to {display(pair['terminal'])}"
                          f"  state +{pair['state_field_offset']}, buffer +{pair['buffer_offset']}, "
                          f"status +{pair['status_offset']} bytes. Handler lifetime unproved.")
                print(f"    Unqualified returns_twice providers  {providers}. Library and Rust/OValue entry remain open.")
        elif frames:
            print("  " + display(frames["reason"]))
        for row in (controls or {}).get("callbacks", {}).get("sites", []):
            name = display(row["function"])
            if row["failure"] is not None:
                print(f"  {name}   No callback binding   {display(row['failure'])}")
                continue
            print(f"  {name}   Callback parameter {row['parameter']}   "
                  f"{row['candidate_targets']} possible targets   {row['incoming_edges']} incoming edges")
            origins = row["argument_origins"]
            if origins is None:
                print("    Argument origins were not recorded.")
            elif origins:
                print("    Arguments in call order   " + ", ".join(
                    "unknown" if arg is None else f"parameter {arg['forwarded_parameter']}"
                    if "forwarded_parameter" in arg else f"local function {arg['local_function_index']}"
                    for arg in origins))
        exposure = (controls or {}).get("exposure")
        if exposure:
            print(f"  Candidate paths to nonlocal control from {exposure['functions']} functions in "
                  f"{exposure['modules']} modules. {exposure['unbound_calls']} unbound calls, "
                  f"{exposure['conflicts']} declaration conflicts.")
            if "trace" in exposure:
                paths = exposure["trace"]["paths"]
                if not paths:
                    print(f"    No recorded path for {display(report['trace_symbol'])}. Coverage is incomplete.")
                for path in paths:
                    labels = (f"{display(w['symbol'])} ({display(w['source'] or w['unit'])})" for w in path)
                    print("    " + " -> ".join(labels))
        elif "trace_unavailable" in target:
            print("  " + target["trace_unavailable"])
        if details:
            for archive in target.get("reference_archives", []):
                print(f"  Reported reference link for {display(archive['program'])}  "
                      f"{display(archive['archive'])}  {archive['selected']} of {archive['members']} members selected")
                if archive["unselected_members"]:
                    print("    Unselected in archive order  " + ", ".join(map(display, archive["unselected_members"])))
            for item in target.get("reference_archive_inputs", []):
                reasons = item["selections"]
                print(f"  Reported external archives for {item['program']}  {item['archive_occurrences']} occurrences, "
                      f"{item['member_occurrences']} member occurrences, "
                      f"{len(reasons)} extraction reason{'s' if len(reasons) != 1 else ''}")
                for archive in item["archives"]:
                    print(f"    {archive['archive']}  provider indices {archive['provider_indices']}  "
                          f"members per occurrence {archive['member_count']}")
                for row in reasons[:8]:
                    print(f"    {row['reference']} needs {row['symbol']} -> {row['archive']}({row['member']})  "
                          f"provider {row['provider_index']}, member ordinal {row['member_ordinal']}")
                if len(reasons) > 8:
                    print(f"    {len(reasons)-8} more reasons. Add --json for all rows in trace order.")
                print("    " + item["scope"])
            for item in target.get("reference_dynamic_inputs", []):
                print(f"  Reported ELF names for {display(item['program'])}  interpreter {item['interpreter']}")
                print("    NEEDED  " + ", ".join(item["needed"]))
                for group, label in (("reached", "Reached"), ("other_shared_inputs", "Other shared input")):
                    for lib in item[group]:
                        print(f"    {label}  {lib['soname']}  provider indices {lib['provider_indices']}  "
                              f"NEEDED  {', '.join(lib['needed']) or 'none'}")
                print("    Loader selection and provider closure remain unverified.")
            if controls and controls["available"]:
                print(f"  Nonlocal control not admitted. {controls['modules']} modules, "
                      f"{controls['calls']} calls, {controls['unresolved_before_linking']} unresolved before linking, "
                      f"{controls['inventory_failures']} inventory failures")
                print(f"    {controls['relevant_calls']} calls into or from affected modules, "
                      f"{controls['incoming_candidates']} incoming candidates, "
                      f"{controls['calls_without_candidate']} calls without candidates")
                if controls["symbols_without_candidate"]:
                    print("    Missing candidates for " + ", ".join(map(display, controls["symbols_without_candidate"])))
                for unit in controls["affected_units"]:
                    source = controls["affected_sources"].get(unit)
                    label = f"{display(source)}  " if source else ""
                    print(f"    Affected unit {label}{display(unit)}")
            opened(target["stages"])
        else:
            for stage in target["stages"]:
                if stage["status"] != "GREEN":
                    shared.setdefault((stage["status"], stage["name"]), []).append(target["id"])
    if shared:
        print("\nOpen stages (use --details for diagnostics)")
        for (state, name), targets in shared.items():
            scope = "all listed targets" if len(targets) == len(report["targets"]) else ", ".join(map(display, targets))
            print(f"  {display(state):10} {display(name)}  ({scope})")


def assembly_comparisons(report, digests):
    """Reconcile the saved pair verdicts with the assembly identities in each ledger."""
    lanes = report["lanes"]
    cases = report["case_order"]
    pairs = {frozenset(((name, "reference"), (name, "diagnostic"))) for name in lanes}
    for kind in ("diagnostic", "reference"):
        pairs.update(frozenset(pair) for pair in itertools.combinations(((name, kind) for name in lanes), 2))
    for row in report["comparisons"]:
        left, right = tuple(row["left"]), tuple(row["right"])
        pair = frozenset((left, right))
        changes = row["differences"]
        if (pair not in pairs or type(row["cases"]) is not int or row["cases"] != len(cases)
                or not isinstance(changes, dict) or not changes.keys() <= set(cases)):
            raise ValueError("wrong or duplicate compiler comparison")
        pairs.remove(pair)
        for case in cases:
            keys = changes.get(case, [])
            if (not isinstance(keys, list) or (case in changes and not keys)
                    or keys != [k for k in ("stdout", "stderr", "assembly") if k in keys]
                    or ("assembly" in keys) != (digests[left, case] != digests[right, case])):
                raise ValueError("compiler comparison disagrees with recorded assembly")
    if pairs:
        raise ValueError("missing compiler comparison")


SYMBOL_REASON = "unresolved x86 RIP-relative symbol, layout and relocation"


def check_symbolic_reference(ref, site, token):
    """Bind one saved reference to a rejection. Never open the assembly path."""
    direct = token in ("lea", "leaq")
    if (not isinstance(ref, dict)
            or set(ref) != {"record", "start", "end", "operand", "atom", "symbol", "kind", "destination"}
            or any(type(ref[k]) is not int for k in ("record", "start", "end", "operand", "atom"))
            or (ref["record"], ref["start"], ref["end"]) != site or ref["operand"] or ref["atom"]
            or not (direct or token in ("mov", "movq"))
            or ref["kind"] != ("direct_pc_rel32" if direct else "got_slot_pc_rel32")
            or not isinstance(ref["symbol"], str) or ref["symbol"] in (".", "_GLOBAL_OFFSET_TABLE_")
            or not re.fullmatch(r"[a-zA-Z_.][a-zA-Z0-9_.]*", ref["symbol"])
            or not isinstance(ref["destination"], str)
            or not re.fullmatch(r"r(?:[abcd]x|[sd]i|bp|[89]|1[0-5])", ref["destination"])):
        raise ValueError("invalid or mismatched unresolved symbolic reference")
    modifier = "" if direct else "@GOTPCREL"
    shortest = token + " " + ref["symbol"] + modifier + "(%rip),%" + ref["destination"]
    if len(shortest) > ref["end"] - ref["start"]:
        raise ValueError("symbolic reference cannot fit the recorded instruction span")


GNU_SCOPE = "GNU as x86-64 objects only. No O-core output routing or execution."
GNU_FORMS = ("same_section", "pc32_section", "pc32_symbol", "gotpcrel")


def saved_object_pin(pin, path=None, *, empty=False):
    """Compare saved metadata only. Never open an assembler, object, listing or log."""
    return (isinstance(pin, dict) and set(pin) == {"path", "bytes", "sha256"}
            and isinstance(pin["path"], str) and pin["path"].startswith("/") and "\0" not in pin["path"]
            and ".." not in Path(pin["path"]).parts and (path is None or pin["path"] == path)
            and type(pin["bytes"]) is int and pin["bytes"] >= 0 and (pin["bytes"] == 0) == empty
            and isinstance(pin["sha256"], str) and re.fullmatch("[a-f0-9]{64}", pin["sha256"])
            and (pin["sha256"] == hashlib.sha256(b"").hexdigest()) == empty)


def reference_objects(report, v2):
    keys = {"reference_assembler", "object_checker", "reference_scope", "reference_objects_checked",
            "selected_reference_sites", "unselected_text_relocations"}
    lanes = report["lanes"].values()
    if not keys.intersection(report) and not any("reference_objects" in info for info in lanes):
        return False
    if (not v2 or not keys.issubset(report) or report["reference_scope"] != GNU_SCOPE
            or not all(saved_object_pin(report[k]) for k in ("reference_assembler", "object_checker"))
            or any(not isinstance(info.get("reference_objects"), list)
                   or len(info["reference_objects"]) != info["recorded"] for info in lanes)):
        raise ValueError("incomplete GNU object observations")
    return True


def saved_object_counts(assembler, info, index, unit, assembly, references, prior):
    """Reconcile each recorded observation with its corresponding unresolved sites."""
    obs = info["reference_objects"][index]
    reader = info["reader"]
    base = reader["cwd"]
    directory = f"{base}/object-{index:03d}"
    argv = [assembler["path"], "--64", "-L", "-mrelax-relocations=no", "-aln", "--debug-prefix-map",
            f"{directory}=.", "--listing-lhs-width=4", "--listing-cont-lines=0", "-o", "original.o", "-"]
    if (not isinstance(obs, dict) or set(obs) != {"unit", "status", "argv", "cwd", "environment", "stdin",
            "exit", "stdout", "stderr", "object", "bindings", "forms", "selected", "unselected_text_relocations"}
            or obs["unit"] != unit or obs["status"] != "REFERENCE_OBJECT_MATCH"
            or type(obs["exit"]) is not int or obs["exit"] != 0 or obs["argv"] != argv or obs["cwd"] != directory
            or obs["environment"] != {"PATH": "/usr/bin:/bin", "TZ": "UTC", "LC_ALL": "C", "GIT_NO_REPLACE_OBJECTS": "1"}
            or not saved_object_pin(reader["stdout"], f"{base}/records.jsonl")
            or not saved_object_pin(obs["stdin"]) or obs["stdin"] != assembly
            or not saved_object_pin(obs["stdout"], f"{directory}/listing")
            or not saved_object_pin(obs["stderr"], f"{directory}/stderr", empty=True)
            or not saved_object_pin(obs["object"], f"{directory}/original.o")
            or not saved_object_pin(obs["bindings"], f"{directory}/references.json")):
        raise ValueError("invalid GNU object observation or command")
    forms = obs["forms"]
    extra = obs["unselected_text_relocations"]
    if (not isinstance(forms, dict) or not forms.keys() <= set(GNU_FORMS)
            or any(type(n) is not int or n <= 0 for n in forms.values())
            or type(obs["selected"]) is not int or obs["selected"] != len(references)
            or sum(forms.values()) != len(references) or type(extra) is not int or extra < 0
            or forms.get("gotpcrel", 0) != sum(ref["kind"] == "got_slot_pc_rel32" for ref in references)):
        raise ValueError("GNU object counts disagree with unresolved sites")
    # The ELF64 header and every selected or unselected Rela entry must fit.
    relocated = len(references) - forms.get("same_section", 0) + extra
    if obs["object"]["bytes"] < 64 + 24 * relocated:
        raise ValueError("GNU relocations exceed the reported object size")
    counts = dict(objects=1, selected_reference_sites=len(references), unselected_text_relocations=extra, **forms)
    # Identical inputs to the pinned assembler with a remapped debug directory
    # must agree across compiler hosts and across both sides of a comparison.
    pins = [(obs[k]["bytes"], obs[k]["sha256"]) for k in ("stdout", "object", "bindings")]
    sites = hashlib.sha256(json.dumps(references, sort_keys=True).encode()).digest()
    witness = (assembly["bytes"], pins, sites, counts)
    if prior.setdefault(assembly["sha256"], witness) != witness:
        raise ValueError("conflicting GNU observations for identical assembly")
    return counts


def inspect_assembly(path, source=None):
    """Read the saved CC1 inventory and its colocated ledgers, without dispatch."""
    path, raw, report = saved_input(path, "inventory.json")

    def require(ok, why):
        if not ok:
            raise ValueError(why)

    def count(n):
        require(type(n) is int and n >= 0, "invalid assembly count")
        return n

    v2 = report["schema"] == "ostadix.chibicc-cc1-inventory/v2"
    require((v2 or report["schema"] == "ostadix.chibicc-cc1-inventory/v1")
            and report["generated_target"] == "x86_64-sysv", "expected a chibicc assembly inventory")
    require(report["status"] == "INVENTORIED" and report["inventory_complete"] is True
            and report["failures"] == [], "incomplete assembly inventory, inspect failures in inventory.json")
    require(all(report[k] is False for k in ("unit_admitted", "generated_program_lowered", "runtime_accepted",
            "native_execution_qualified", "compiler_output_routed_through_ocore", "all_isa_identity_qualified")),
            "unexpected qualification in diagnostic inventory")
    cases = report["case_order"]
    lanes = report["lanes"]
    require(isinstance(lanes, dict) and lanes and isinstance(cases, list) and cases
            and all(isinstance(case, str) and case for case in cases)
            and len(set(cases)) == len(cases)
            and count(report["recorded"]) == count(report["expected_outputs"]) == len(lanes) * len(cases) * 2,
            "inconsistent assembly file inventory")
    if source is not None:
        require(source in cases, "unknown source, use an exact case from --assembly --details")
    different = sum(len(pair["differences"]) for pair in report["comparisons"])
    require(report["comparisons"] and report["comparison_status"] == ("FAILED" if different else "HOSTED_MATCH")
            and isinstance(report["comparison_failures"], list)
            and bool(report["comparison_failures"]) == bool(different), "inconsistent original comparison")
    observe = reference_objects(report, v2)
    objects, selected_objects, prior_objects = Counter(), Counter(), {}
    symbolic = {}
    result = dict(schema="ostadix.assembly-report/v1", inspection_only=True, inventory_schema=report["schema"],
                  inventory_sha256=hashlib.sha256(raw).hexdigest(), generated_target=report["generated_target"],
                  comparison_status=report["comparison_status"], comparison_differences=different,
                  plain_char_profile=report["plain_char_profile"], source=source, available_sources=cases,
                  all_files=report["recorded"], selected_files=0, typed_files=0, hosts=[],
                  unit_admitted=False, compiler_output_routed_through_ocore=False)
    require(report["plain_char_profile"] in ("target-default", "signed"), "unknown char profile")
    digests = {}
    targets = None
    issues = {}
    fields = ("records", "instructions", "syntax_problems", "instruction_syntax_unavailable",
              "isolated_lift_rejected", "isolated_lift_supported")
    for lane, info in lanes.items():
        require(lane and lane.isascii() and all(c.isalnum() or c in "-_" for c in lane), "invalid host identifier")
        require(count(info["recorded"]) == count(info["requests"]) == len(cases) * 2
                and info["failures"] == [] and count(info["reader"]["exit"]) == 0, "incomplete host ledger")
        # Ignore absolute paths and commands from the report, even when copied
        # to another machine. Only a fixed sibling below this directory is read.
        ledger = path.parent / lane / "records.jsonl"
        pin = info["reader"]["stdout"]
        require(ledger.resolve(strict=True) == ledger and ledger.is_file(), "expected a local assembly ledger")
        data = ledger.read_bytes()
        require(len(data) == count(pin["bytes"]) and hashlib.sha256(data).hexdigest() == pin["sha256"],
                "assembly ledger digest differs")
        expected = [(kind, case) for kind in ("reference", "diagnostic") for case in cases]
        totals = Counter()
        descriptions = Counter()
        selected = Counter()
        for index_in_lane, ((kind, case), line) in enumerate(zip(expected, data.splitlines(), strict=True)):
            record = load(line)
            unit = f"{lane}/{kind}/{case}.s"
            row = record["result"]
            assembly = record["input"]["assembly"]
            require(count(assembly["bytes"]) > 0 and re.fullmatch("[0-9a-f]{64}", assembly["sha256"])
                    and row["profile"]["architecture"] == "x86_64", "invalid assembly target or identity")
            digests[(lane, kind), case] = (assembly["bytes"], assembly["sha256"])
            require(record["input"]["unit"] == unit and row["coverage"] is True and row["unit_admitted"] is False
                    and row["runtime_accepted"] is False and row["compiler_output_routed_through_ocore"] is False,
                    "wrong or incomplete assembly record")
            # The saved backend roster is an independent cross-check on the
            # list of host lanes. This viewer never discovers or runs tools.
            if targets is None:
                targets = row["targets"]
                names = {architecture for _, architecture, _ in targets}
                require(len(names) == len(targets) == len(lanes)
                        and names == {name.split("-", 1)[0] for name in lanes}, "missing compiler host")
            require(row["targets"] == targets, "inconsistent backend roster")
            counts = {k: count(row[k]) for k in fields}
            require(sum(count(n) for n in row["categories"].values()) == row["records"]
                    and 0 < row["instructions"] == row["categories"]["Instruction"] <= row["records"]
                    and sum(row[k] for k in fields[3:]) == row["instructions"]
                    and row["instruction_syntax_unavailable"] <= row["syntax_problems"]
                    and row["syntax_supported"] is (row["syntax_problems"] == 0)
                    and isinstance(row["issues"], list) and isinstance(row["sites"], list)
                    and len(row["sites"]) == row["syntax_problems"] + row["isolated_lift_rejected"],
                    "inconsistent instruction inventory")
            if v2:
                require(set(row) == {*fields, "targets", "profile", "floor", "coverage", "syntax_supported",
                                     "categories", "symbolic_lift_unresolved", "symbolic_references", "issues",
                                     "sites", "required_features", "unit_admitted", "runtime_accepted",
                                     "compiler_output_routed_through_ocore"}
                        and all(isinstance(i, dict) and set(i) == {"token", "kind", "reason"} for i in row["issues"]),
                        "unexpected v2 assembly record or issue fields")
                profile = row["profile"]
                require(profile["abi"] == "sysv_amd64" and profile["byte_order"] == "little"
                        and count(profile["address_bits"]) == 64, "invalid x86-64 assembly profile")
                require(isinstance(row["symbolic_references"], list)
                        and count(row["symbolic_lift_unresolved"]) == len(row["symbolic_references"])
                        <= counts["isolated_lift_rejected"], "invalid symbolic rejection count")
                counts["symbolic_lift_unresolved"] = row["symbolic_lift_unresolved"]
            else:
                require("symbolic_lift_unresolved" not in row and "symbolic_references" not in row,
                        "symbolic ledger requires inventory v2")
            references = row.get("symbolic_references", [])
            consumed = 0
            previous_symbolic = None
            totals.update(counts)
            include = source is None or source == case
            if include:
                selected.update(counts)
                result["selected_files"] += 1
                result["typed_files"] += row["syntax_supported"]
            last = None
            seen = set()
            rejected = 0
            for ordinal, start, end, index in row["sites"]:
                require(count(ordinal) < row["records"] and count(index) < len(row["issues"])
                        and count(start) < count(end) <= assembly["bytes"]
                        and (last is None or (ordinal > last[0] and start >= last[2])
                             or ((ordinal, start, end) == last[:3] and index > last[3])),
                        "invalid assembly issue site")
                require(ordinal != previous_symbolic, "duplicate symbolic issue site")
                previous = last
                last = (ordinal, start, end, index)
                seen.add(index)
                reason = row["issues"][index]
                key = (reason["token"], reason["kind"], reason["reason"])
                require(all(isinstance(v, str) and v for v in key), "invalid issue description")
                descriptions[key[1:]] += 1
                rejected += key[1] == "InstructionLift"
                if key[2] == SYMBOL_REASON:
                    require(key[1] == "InstructionLift" and consumed < len(references)
                            and (previous is None or previous[0] != ordinal), "missing or duplicate symbolic issue")
                    ref = references[consumed]
                    check_symbolic_reference(ref, last[:3], key[0])
                    consumed += 1
                    previous_symbolic = ordinal
                    if include:
                        if ref["kind"] not in symbolic:
                            symbolic[ref["kind"]] = dict(kind=ref["kind"], sites=0, first=dict(unit=unit, **ref))
                        symbolic[ref["kind"]]["sites"] += 1
                if not include:
                    continue
                group = issues.setdefault(key, dict(token=key[0], kind=key[1], reason=key[2], sites=0,
                    first=dict(unit=unit, record=ordinal, start=start, end=end)))
                group["sites"] += 1
            require(consumed == len(references), "unmatched symbolic references")
            if observe:
                observed = saved_object_counts(report["reference_assembler"], info, index_in_lane, unit,
                                               assembly, references, prior_objects)
                objects.update(observed)
                if include:
                    selected_objects.update(observed)
            require(len(seen) == len(row["issues"]) and rejected == row["isolated_lift_rejected"],
                    "inconsistent rejection ledger")
        require(isinstance(info["counts"], dict) and info["counts"].keys() == totals.keys()
                and all(count(info["counts"][k]) == totals[k] for k in totals), "assembly ledger total differs")
        if v2 or "issues" in info:
            expected = [dict(kind=k, reason=r, sites=n) for (k, r), n in sorted(descriptions.items())]
            require(info.get("issues") == expected and all(type(row["sites"]) is int for row in info["issues"]),
                    "assembly issue totals differ")
        result["hosts"].append(dict(id=lane, **selected))
    assembly_comparisons(report, digests)
    if observe:
        require(count(report["reference_objects_checked"]) == objects["objects"] == report["recorded"]
                and count(report["selected_reference_sites"]) == objects["selected_reference_sites"] > 0
                and count(report["unselected_text_relocations"]) == objects["unselected_text_relocations"],
                "GNU object totals differ")
        result["reference_objects"] = dict(objects=selected_objects["objects"], independently_verified=False,
            selected_reference_sites=selected_objects["selected_reference_sites"],
            unselected_text_relocations=selected_objects["unselected_text_relocations"],
            forms={key: selected_objects[key] for key in GNU_FORMS})
    result["symbolic_references"] = [symbolic[k] for k in sorted(symbolic)] if v2 else None
    result["issues"] = sorted(issues.values(), key=lambda g: (-g["sites"], g["token"], g["kind"], g["reason"]))
    return result


def render_assembly(report, details):
    print(f"Generated {display(report['generated_target'])} assembly   {display(report['plain_char_profile'])} char profile")
    print(f"Original comparison across all files   {report['comparison_status']}   {report['comparison_differences']} differences")
    print("Saved instruction probes only. No complete unit was admitted or executed.")
    if report["source"] is not None:
        print(f"Source   {display(report['source'])}")
    print(f"{report['selected_files']} of {report['all_files']} files selected, {report['typed_files']} with complete syntax")
    for host in report["hosts"]:
        subset = (f" ({host['symbolic_lift_unresolved']} unresolved references)"
                  if "symbolic_lift_unresolved" in host else "")
        print(f"  {host['id']} compiler host   {host['instructions']} instructions, "
              f"{host['isolated_lift_supported']} isolated lifts, {host['isolated_lift_rejected']} rejected{subset}, "
              f"{host['instruction_syntax_unavailable']} unparsed")
    if report["symbolic_references"] is None:
        print("Symbolic references were not inventoried in v1.")
    for group in report["symbolic_references"] or []:
        first = group["first"]
        name = "direct PC-relative" if group["kind"] == "direct_pc_rel32" else "GOT slot"
        print(f"  {group['sites']:7}  Unresolved {name} references. First {display(first['symbol'])} "
              f"to %{first['destination']} in {display(first['unit'])}, bytes [{first['start']}, {first['end']})")
    if "reference_objects" in report:
        observed = report["reference_objects"]
        forms = observed["forms"]
        print(f"Saved GNU as observations   {observed['objects']} objects, "
              f"{observed['selected_reference_sites']} symbolic sites, "
              f"{observed['unselected_text_relocations']} other .text relocations")
        print(f"  Same section {forms['same_section']}, PC32 section {forms['pc32_section']}, "
              f"PC32 symbol {forms['pc32_symbol']}, GOTPCREL {forms['gotpcrel']}. Objects were not rechecked.")
    issues = [group for group in report["issues"] if details or group["reason"] != SYMBOL_REASON]
    for group in issues if details else issues[:5]:
        print(f"  {group['sites']:7}  {display(group['token'])}  {display(group['reason'])}")
        if details:
            first = group["first"]
            print(f"           First site in {display(first['unit'])}, bytes [{first['start']}, {first['end']})")
    if details:
        print("Available sources   " + ", ".join(map(display, report["available_sources"])))
    elif len(issues) > 5:
        print(f"  {len(issues)-5} more groups. Use --details for all groups or --source FILE for one input.")


FRAME_GATES = ("unit_admitted", "generated_program_lowered", "runtime_accepted",
               "native_execution_qualified", "compiler_output_routed_through_ocore", "all_isa_identity_qualified")
FRAME_COUNTS = ("functions", "broad_rejected", "broad_constructed", "integer_rejected", "integer_constructed")


def frame_require(ok, message):
    if not ok:
        raise ValueError(message)


def frame_number(n):
    frame_require(type(n) is int and n >= 0, "invalid count or offset")
    return n


def frame_rows(directory, name, pin):
    # Never consult a producer path, including when a saved run has moved.
    path = directory / name
    frame_require(not directory.is_symlink() and not path.is_symlink() and path.resolve(strict=True) == path
                  and path.is_file(), f"expected a local {name} ledger")
    raw = path.read_bytes()
    frame_require(saved_object_pin(pin) and raw.endswith(b"\n") and len(raw) == frame_number(pin["bytes"])
                  and hashlib.sha256(raw).hexdigest() == pin["sha256"], f"changed or incomplete frame ledger {name}")
    return raw.splitlines()


FRAME_SYNTAX_KINDS = ("UnsupportedInstruction", "UnsupportedDirective", "UnexpandedMacroOrConditional",
                      "UnsupportedPreprocessor", "Operand", "DuplicateLabel", "UnresolvedNumericLabel",
                      "UndeclaredStateFeature")
FRAME_ISSUE_STAGES = {
    "declarations": ("source-observation", "instruction-reference", "declarations"),
    "construction": ("input", "reader", "join", "instruction-reference", "declarations", "body",
                     "tail_selection", "unit"),
}


def check_frame_rejection(row, records=None):
    """Only the live probe can bound record IDs from the original assembly."""
    reason, issues = row.get("reason"), row.get("detail")
    frame_require(row.get("stage") == "rejected" and set(row) == {"stage", "reason", "detail"}
                  and reason in ("syntax", *FRAME_ISSUE_STAGES) and isinstance(issues, list) and issues,
                  "missing frame rejection evidence")
    for issue in issues:
        frame_require(isinstance(issue, dict) and isinstance(issue.get("reason"), str)
                      and issue["reason"].strip(), "missing frame issue reason")
        record = issue.get("record")
        frame_require((reason != "syntax" and record is None)
                      or (type(record) is int and record >= 0 and (records is None or record < records)),
                      "invalid frame issue record")
        if reason == "syntax":
            frame_require(set(issue) == {"record", "kind", "reason"} and issue["kind"] in FRAME_SYNTAX_KINDS,
                          "invalid frame syntax problem")
        else:
            frame_require(set(issue) == {"record", "body", "stage", "reason"}
                          and issue["stage"] in FRAME_ISSUE_STAGES[reason]
                          and (issue["body"] is None or type(issue["body"]) is int and issue["body"] == 0),
                          "invalid frame construction issue")


def frame_hash(value):
    return re.fullmatch("[0-9a-f]{64}", value) and value != hashlib.sha256(b"").hexdigest()


DIVIDE_FAULTS = "unresolved_x86_divide_faults"


REPEAT_STORES = "unresolved_x86_repeat_stores"
FRAME_SITES = (DIVIDE_FAULTS, REPEAT_STORES)
ISOLATED_JUMPS = "isolated_x86_jumps"


def frame_sites(result, size, kinds):
    """Check the saved shape only. The live probe binds sites to the assembly."""
    positions = []
    for kind in kinds:
        sites = result[kind]
        frame_require(isinstance(sites, list) and sites, "missing frame site")
        previous = 3  # Four header records precede the first instruction.
        for site in sites:
            span = site["span"]
            record = frame_number(site["record"])
            fields = {"bits", "signed"} if kind == DIVIDE_FAULTS else {"setup"}
            frame_require(set(site) == {"record", "body", "span"} | fields
                          and frame_number(site["body"]) == 0 and previous < record < result["records"] - 1
                          and set(span) == {"start", "end"}
                          and frame_number(span["start"]) < frame_number(span["end"]) <= size,
                          "invalid frame site or record order")
            if kind == DIVIDE_FAULTS:
                frame_require(frame_number(site["bits"]) in (32, 64) and type(site["signed"]) is bool,
                              "invalid divide width or sign")
                # Shortest spellings are div %r8 (64-bit) and div %eax (32-bit).
                minimum = 7 + int(site["signed"]) + int(site["bits"] == 32)
            else:
                setup = site["setup"]
                offset = setup["rbp_offset"]
                frame_require(set(setup) == {"count", "rbp_offset", "byte"}
                              and type(offset) is int and -(1 << 31) < offset < 0
                              and 0 < frame_number(setup["count"]) <= -offset
                              and frame_number(setup["byte"]) < 256,
                              "invalid repeat store or write beyond the frame")
                minimum = len("rep stosb")
            frame_require(span["end"] - span["start"] >= minimum, "site cannot contain the reported instruction")
            positions.append((record, span["start"], span["end"], kind))
            previous = record
    # A V9 frame can contain both kinds, interleaved in source order.
    previous, end = 3, 0
    for record, start, stop, kind in sorted(positions):
        if kind == REPEAT_STORES:
            # Four headers, the prologue and the three contiguous setup operations.
            frame_require(record >= 10 and previous < record - 3, "missing space for repeat setup")
        frame_require(previous < record and end <= start, "overlapping or out-of-order frame sites")
        previous, end = record, stop
    frame_require(len(positions) + result["locations"] + result["unresolved"] < result["records"],
                  "site count exceeds function records")


def frame_stage(profile, result, size, version=1):
    if result["stage"] == "rejected":
        check_frame_rejection(result, size)
        return result["reason"]
    fields = {"stage", "format", "records", "locations", "unresolved", "digest"}
    kinds = []
    if version >= 3 and result["format"] == "ocore-machine-body-contract-v9":
        frame_require(result.get("entry_policy") == "sysv_df_clear_private_frame",
                      "missing private frame or direction flag assumption")
        fields.add("entry_policy")
        kinds.append(REPEAT_STORES)
        if DIVIDE_FAULTS in result:
            kinds.append(DIVIDE_FAULTS)
    elif version >= 2 and result["format"] == "ocore-machine-body-contract-v8":
        kinds.append(DIVIDE_FAULTS)
    elif version >= 3 and ISOLATED_JUMPS in result:
        fields.add(ISOLATED_JUMPS)
    fields.update(kinds)
    frame_require(profile == "integer" and result["stage"] == "constructed" and set(result) == fields
                  and (kinds or result["format"] == "ocore-machine-body-contract-v7")
                  and 5 <= frame_number(result["records"]) <= size
                  and result["records"] > frame_number(result["locations"]) + frame_number(result["unresolved"])
                  and set(result["digest"]) == {"bytes", "sha256"} and frame_number(result["digest"]["bytes"]) > 0
                  and frame_hash(result["digest"]["sha256"]), "invalid frame construction")
    if kinds:
        frame_sites(result, size, kinds)
    if ISOLATED_JUMPS in fields:
        # Saved ledgers alone cannot bind a label to the original assembly.
        jumps = result[ISOLATED_JUMPS]
        frame_require(isinstance(jumps, list) and jumps and not result["unresolved"],
                      "invalid isolated jump list")
        records, targets = set(), set()
        previous = 5
        for jump in jumps:
            frame_require(isinstance(jump, dict) and set(jump) == {"record", "target_record"},
                          "invalid isolated jump site")
            site, target = frame_number(jump["record"]), frame_number(jump["target_record"])
            frame_require(previous + 3 <= site <= result["records"] - 5 and 7 <= target <= result["records"] - 4,
                          "unordered or out-of-range isolated jump")
            previous = site
            records.add(site)
            targets.add(target)
        frame_require(records.isdisjoint(targets) and all(site - 1 not in targets for site in records)
                      and len(records | targets) + result["locations"] + 4 < result["records"],
                      "invalid isolated jump target")
    return "constructed"


def frame_counts(counts, expected, fields):
    frame_require(set(counts) <= set(fields)
                  and all(k in counts for k in FRAME_SITES if k in fields)
                  and all(frame_number(counts.get(k, 0)) == expected[k] for k in fields),
                  "inconsistent frame totals")


def inspect_frames(path, source=None, function=None):
    """Summarize saved observations. Never inspect external assembly or run the probe."""
    path, raw, report = saved_input(path, "frames.json")
    return frame_inventory(path, raw, report, source, function)


def frame_inventory(path, raw, report, source, function, *, proposals=None, diagnostics=None):
    """Selection records extend the same frame inventory with one decision per range."""
    differences = frame_number(report["comparison_differences"])
    selecting = proposals is not None
    if selecting:
        version, status = 3, "SELECTIONS_RECORDED"
    else:
        schemas = REPORT_MODES["frames.json"][1]
        frame_require(report["schema"] in schemas, "unknown CC1 frame report schema")
        version, status = schemas.index(report["schema"]) + 1, "FRAME_PROBES_RECORDED"
    fields = (*FRAME_COUNTS, *FRAME_SITES[:version - 1])
    if selecting:
        fields += ("unavailable", "refused", "selected")
    frame_require(report["status"] == status
                  and report["failures"] == [] and all(report[k] is False for k in FRAME_GATES)
                  and report["plain_char_profile"] in ("target-default", "signed")
                  and report["comparison_status"] == ("FAILED" if differences else "HOSTED_MATCH"),
                  "incomplete or contradictory CC1 frame observations")
    available = report["case_order"]
    frame_require(isinstance(available, list) and available and all(isinstance(case, str) and case for case in available)
                  and len(set(available)) == len(available) and isinstance(report["comparisons"], list)
                  and sum(len(pair["differences"]) for pair in report["comparisons"]) == differences,
                  "inconsistent frame comparison roster")
    total, selected, stages = Counter(), Counter(), Counter()
    isolated = []
    files = 0
    digests = {}
    seen = {}
    ranges = {}
    samples = {}
    for lane, info in report["lanes"].items():
        frame_require(re.fullmatch("[A-Za-z0-9_-]+", lane), "invalid frame host")
        folder = path.parent / lane
        command = info["command"]
        requests = frame_rows(folder, "requests.jsonl", command["stdin"])
        responses = frame_rows(folder, "records.jsonl", command["stdout"])
        errors = folder / "stderr"
        frame_require(errors.resolve(strict=True) == errors and errors.is_file() and errors.stat().st_size == 0,
                      "missing, redirected or nonempty frame stderr")
        options = ["--stdin-jsonl"] + (["--select-x86-leaves"] if selecting else [])
        frame_require(saved_object_pin(report["example"])
                      and command["argv"] == [report["example"]["path"], *options]
                      and frame_number(command["exit"]) == 0 and saved_object_pin(command["stderr"], empty=True)
                      and frame_number(info["requested"]) == frame_number(info["recorded"]) == len(requests)
                      and len(requests) > 0 and len(requests) % 2 == 0, "incomplete frame command")
        counts = Counter()
        cases = []
        for index, (request, response) in enumerate(zip(requests, responses, strict=True)):
            event, row = load(request), load(response)
            result = row["result"]
            kind = "reference" if index < len(requests) // 2 else "diagnostic"
            prefix = f"{lane}/{kind}/"
            unit = event["unit"]
            assembly = event["assembly"]
            frame_require(set(event) == {"unit", "assembly", "configuration", "event"}
                          and unit.startswith(prefix) and unit.endswith(".s") and saved_object_pin(assembly)
                          and all(set(event[k]) == {"bytes", "sha256"} and frame_number(event[k]["bytes"]) > 0
                                  and frame_hash(event[k]["sha256"]) for k in ("configuration", "event"))
                          and set(row) == {"input", "result"}
                          and json.dumps(row["input"], sort_keys=True, allow_nan=False) == json.dumps(event, sort_keys=True)
                          and set(result) == {"functions", "unit_admitted", "compiler_output_routed_through_ocore", "runtime_accepted"}
                          and all(result[k] is False for k in result.keys() - {"functions"})
                          and isinstance(result["functions"], list), "invalid frame input or outcome")
            case = unit[len(prefix):-2]
            cases.append(case)
            digests[(lane, kind), case] = (assembly["bytes"], assembly["sha256"])
            files += 1
            previous = None
            signature = []
            for item in rows(result["functions"], "name"):
                name = item["name"]
                start, end = frame_number(item["start"]), frame_number(item["end"])
                keys = {"name", "start", "end", "sha256", "broad", "integer"}
                if selecting:
                    keys.add("leaf")
                frame_require(set(item) == keys
                              and re.fullmatch(r"[a-zA-Z0-9_]+", name) and start < end <= assembly["bytes"]
                              and (previous is None or previous == start) and frame_hash(item["sha256"]),
                              "invalid or noncontiguous function range")
                previous = end
                include = source in (None, case) and function in (None, name)
                counts["functions"] += 1
                selected["functions"] += int(include)
                signature.append((name, start, end, item["sha256"]))
                for profile in ("broad", "integer"):
                    value = item[profile]
                    outcome = frame_stage(profile, value, end - start, version)
                    if include:
                        isolated.extend(dict(unit=unit, function=name, **site)
                                        for site in value.get(ISOLATED_JUMPS, ()))
                    for group in FRAME_SITES:
                        if group not in value:
                            continue
                        sites = value[group]
                        counts[group] += len(sites)
                        if include:
                            selected[group] += len(sites)
                            samples.setdefault(group, dict(unit=unit, name=name,
                                               start=start + sites[0]["span"]["start"],
                                               end=start + sites[0]["span"]["end"], first_issue=None))
                    key = profile + ("_constructed" if outcome == "constructed" else "_rejected")
                    counts[key] += 1
                    if include:
                        selected[key] += 1
                        stage = profile + "_" + outcome
                        stages[stage] += 1
                        samples.setdefault(stage, dict(unit=unit, name=name, start=start, end=end,
                                                      first_issue=value["detail"][0] if outcome != "constructed" else None))
                    # Unit digests bind a particular frontend event. Compare only observations.
                    signature.append({k: v for k, v in value.items() if k != "digest"})
                if selecting:
                    state = selected_leaf(event, item, proposals)
                    if diagnostics is not None:
                        diagnostics.observe(unit, case, item)
                    counts[state] += 1
                    selected[state] += 1
                    signature.append(item["leaf"])
                outcomes = signature[-3:] if selecting else signature[-2:]
                outcome_hash = hashlib.sha256(json.dumps(outcomes, sort_keys=True, allow_nan=False).encode()).digest()
                observation = (name, end - start, outcome_hash)
                frame_require(ranges.setdefault(item["sha256"], observation) == observation,
                              "conflicting observations for identical function bytes")
            frame_require(previous in (None, assembly["bytes"]), "truncated function range")
            witness = (assembly["bytes"], hashlib.sha256(json.dumps(signature, sort_keys=True, allow_nan=False).encode()).digest())
            frame_require(seen.setdefault(assembly["sha256"], witness) == witness, "conflicting observations for identical assembly")
        half = len(requests) // 2
        frame_require(cases[:half] == cases[half:] == available, "inconsistent frame source roster")
        frame_counts(info["counts"], counts, fields)
        total.update(counts)
    frame_counts(report["counts"], total, fields)
    assembly_comparisons(report, digests)
    frame_require(files == frame_number(report["expected"]) == frame_number(report["recorded"]) > 0
                  and total["functions"] > 0, "empty or incomplete frame inventory")
    frame_require((source is None or source in available) and (function is None or selected["functions"]),
                  "unknown frame source or function")
    return dict(schema=f"ostadix.frame-report/v{version}",
                inspection_only=True, independently_verified=False,
                report_sha256=hashlib.sha256(raw).hexdigest(), comparison_status=report["comparison_status"],
                comparison_differences=differences, plain_char_profile=report["plain_char_profile"],
                source=source, function=function, all_files=files, all_functions=total["functions"],
                counts={k: selected[k] for k in fields}, stages=stages, first=samples,
                available_sources=available, **({ISOLATED_JUMPS: isolated} if isolated else {}),
                **dict.fromkeys(FRAME_GATES, False))


def render_frames(report, details):
    counts = report["counts"]
    print(f"Saved x86-64 function ranges   {report['plain_char_profile']} char profile")
    print(f"Original comparison   {report['comparison_status']}   {report['comparison_differences']} differences")
    print(f"Selected {counts['functions']} of {report['all_functions']} occurrences across {report['all_files']} assembly files")
    for profile in ("broad", "integer"):
        print(f"  {profile:8}   {counts[profile + '_constructed']} constructed   {counts[profile + '_rejected']} rejected")
    if DIVIDE_FAULTS in counts:
        print(f"  {counts[DIVIDE_FAULTS]} unresolved integer divide fault sites. No native fault delivery verified.")
    if REPEAT_STORES in counts:
        print(f"  {counts[REPEAT_STORES]} unresolved repeat stores. Assumes private stack storage and a clear direction flag.")
    jumps = report.get(ISOLATED_JUMPS, ())
    if jumps:
        print(f"  {len(jumps)} isolated direct jumps retained in reconstructed frames. No leaf emission.")
    print("Structural observations only. Whole-file lowering and native execution remain unverified.")
    if details:
        for jump in jumps:
            print(f"  {display(jump['unit'])}   {display(jump['function'])}   "
                  f"jump record {jump['record']} to label record {jump['target_record']}")
        for stage, sample in sorted(report["first"].items()):
            count = counts[stage] if stage in FRAME_SITES else report["stages"][stage]
            print(f"  {stage} ({count})   {display(sample['unit'])}   "
                  f"{display(sample['name'])}   bytes [{sample['start']}, {sample['end']})")
            if sample["first_issue"]:
                print("    " + display(sample["first_issue"]["reason"]))
        print("Available sources   " + ", ".join(map(display, report["available_sources"])))


def leaf_command(command, assembler, *, replay=False):
    cwd = command["cwd"]
    frame_require(isinstance(cwd, str) and Path(cwd).anchor == "/" and str(Path(cwd)) == cwd
                  and command["argv"] == [assembler["path"], "--64", "-L", "-mrelax-relocations=no", "-aln",
                                          "--debug-prefix-map", cwd + "=.", "--listing-lhs-width=4",
                                          "--listing-cont-lines=0", "-o", "original.o", "-"]
                  and command["environment"] == dict(PATH="/usr/bin:/bin", TZ="UTC", LC_ALL="C",
                                                      GIT_NO_REPLACE_OBJECTS="1"),
                  "unexpected recorded leaf assembler invocation")
    frame_require(frame_number(command["exit"]) == 0 and saved_object_pin(command["stdout"], cwd + "/listing")
                  and saved_object_pin(command["stderr"], cwd + "/stderr", empty=True),
                  "unsuccessful recorded leaf assembly")
    # Early replay commands omitted both paths. The inventory always has full pins.
    inputs = (command["stdin"], command["object"])
    if replay and all(set(p) == {"bytes", "sha256"} for p in inputs):
        frame_require(all(frame_number(p["bytes"]) > 0 and frame_hash(p["sha256"]) for p in inputs),
                      "invalid leaf identity")
    else:
        frame_require(saved_object_pin(command["stdin"], cwd + "/input.s" if replay else None)
                      and saved_object_pin(command["object"], cwd + "/original.o"), "crossed leaf command pins")
    return [(command[k]["bytes"], command[k]["sha256"]) for k in ("stdin", "stdout", "object")]


def leaf_match(row):
    original = row["original"]
    text = original["text"]
    size = frame_number(text["bytes"])
    frame_require(set(original) == {"instructions", "labels", "text"} and set(text) == {"bytes", "sha256"}
                  and isinstance(original["instructions"], list) and isinstance(original["labels"], list),
                  "invalid leaf text evidence")
    starts = [frame_number(n) for n in original["instructions"]]
    labels = [frame_number(n) for n in original["labels"]]
    frame_require(row["binding"] in ("local", "global") and frame_hash(text["sha256"])
                  and frame_number(row["original_text_end"]) - frame_number(row["original_text_start"]) == size
                  and starts and starts[0] == 0 and starts[-1] == size - 1
                  and all(1 <= b - a <= 15 for a, b in zip(starts, starts[1:]))
                  and labels == sorted(labels) and set(labels) <= set(starts)
                  and json.dumps(original, sort_keys=True) == json.dumps(row["proposed"], sort_keys=True),
                  "contradictory leaf bytes or instruction and label offsets")


def selected_leaf(event, item, proposals):
    """Rebuild the proposal from the saved selector row. Never read the original assembly."""
    leaf, body = item["leaf"], item["integer"]
    state = leaf["state"]
    if body["stage"] == "rejected":
        frame_require(leaf == {"state": "unavailable"}, "rejected frame has a selection")
    elif state == "refused":
        frame_require(set(leaf) == {"state", "reason"} and isinstance(leaf["reason"], str)
                      and leaf["reason"].strip(), "missing leaf refusal reason")
        frame_require((leaf["reason"] == "isolated jumps are reconstruction only") == (ISOLATED_JUMPS in body),
                      "inconsistent isolated jump refusal")
    else:
        frame_require(state == "selected" and set(leaf) == {"state", "assembly", "records"}
                      and body["format"] == "ocore-machine-body-contract-v7" and body["unresolved"] == 0
                      and ISOLATED_JUMPS not in body
                      and isinstance(leaf["records"], list) and 0 < len(leaf["records"]) == body["records"],
                      "invalid selected integer leaf")
        assembly = leaf["assembly"].encode("ascii")
        directive = assembly.partition(b" ")[0]
        binding = {b".local": "local", b".globl": "global"}.get(directive)
        first = leaf["records"][0]
        declaration = directive + b" " + item["name"].encode("ascii") + b"\n"
        frame_require(binding and assembly.startswith(declaration) and first["end"] == len(declaration)
                      and first["source"]["kind"] == "symbol"
                      and first["source"]["effects"] == [dict(effect="binding", symbol=0, binding=binding)]
                      and frame_number(first["source"]["effects"][0]["symbol"]) == 0,
                      "inconsistent selected function binding")
        cursor = locations = 0
        for record in leaf["records"]:
            first, last = frame_number(record["start"]), frame_number(record["end"])
            debug = record["source"]["kind"] == "debug"
            frame_require(cursor == first <= last <= len(assembly) and (first == last) == debug
                          and (debug or assembly[first:last].endswith(b"\n") and assembly[first:last].count(b"\n") == 1),
                          "inconsistent selected assembly spans")
            cursor = last
            locations += int(debug)
        frame_require(cursor == len(assembly) and locations == body["locations"], "incomplete selected assembly map")
        proposals.append(dict(input=event, function=item["name"], source_sha256=item["sha256"],
                              start=item["start"], end=item["end"], assembly=leaf["assembly"]))
    return state


class SelectionDiagnostics:
    """Group one recorded reason per in-scope occurrence without counting later issues again."""

    def __init__(self, source, function):
        self.source = source
        self.function = function
        self.counts = Counter(functions=0, unavailable=0, refused=0, selected=0)
        self.groups = {}
        self.multiple_issues = 0

    def observe(self, unit, case, item):
        if self.source not in (None, case) or self.function not in (None, item["name"]):
            return
        leaf = item["leaf"]
        state = leaf["state"]
        self.counts["functions"] += 1
        self.counts[state] += 1
        if state == "selected":
            return
        if state == "unavailable":
            frame = item["integer"]
            issue = frame["detail"][0]
            self.multiple_issues += int(len(frame["detail"]) > 1)
            stage, reason = frame["reason"], issue["reason"]
            kind = issue.get("kind", issue.get("stage"))
        else:
            stage, kind, reason, issue = "selector", None, leaf["reason"], None
        key = (state, stage, kind, reason)
        group = self.groups.setdefault(key, dict(state=state, stage=stage, kind=kind, reason=reason, count=0))
        group["count"] += 1
        first = group.get("first")
        if first is None or (unit, item["start"]) < (first["unit"], first["start"]):
            group["first"] = dict(source=case, function=item["name"], unit=unit,
                                  start=item["start"], end=item["end"], issue=issue)

    def summary(self):
        frame_require(self.counts["functions"], "unknown leaf source or function")
        groups = sorted(self.groups.values(), key=lambda g: (-g["count"], g["state"], g["stage"], g["kind"], g["reason"]))
        return dict(source=self.source, function=self.function, counts=self.counts,
                    multiple_issues=self.multiple_issues, groups=groups)


def paired_selection(path, check, source=None, function=None, details=False):
    """Reconcile the local ledgers with the selector and the supplied check report."""
    path, raw, report = saved_input(path, "selection.json")
    frame_require(report["schema"] == "ostadix.chibicc-leaf-selection/v1",
                  "--selection needs selection.json from select_integer_leaves.py")
    for key in ("inventory", "comparison", "required", "proposals"):
        pin = report[key]
        frame_require(saved_object_pin(pin) and saved_object_pin(check.get(key))
                      and all(pin[k] == check[key][k] for k in ("bytes", "sha256")),
                      f"selection and check have different {key} identities")
    frame_require(all(report[k] == check[k] for k in ("plain_char_profile", "comparison_status", "comparison_differences")),
                  "selection and check have different comparison profiles")
    proposals = []
    diagnostics = None
    if details or source is not None or function is not None:
        diagnostics = SelectionDiagnostics(source, function)
    summary = frame_inventory(path, raw, report, None, None, proposals=proposals, diagnostics=diagnostics)
    distinct = frame_number(report["distinct_selected_ranges"])
    frame_require(0 < len(proposals) == check["required_occurrences"] == summary["counts"]["selected"]
                  and distinct == len({p["source_sha256"] for p in proposals}), "inconsistent selection totals")

    # Compare full records with the producer's canonical JSON encoding, including
    # types. Reading only the pinned hashes would miss a contradictory selector.
    def encode(value):
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

    units = {row["unit"]: row for row in check["units"]}
    frame_require(set(units) == {p["input"]["unit"] for p in proposals}, "different selected units in check")
    expected = {}
    required = frame_rows(path.parent, "required.jsonl", report["required"])
    actual = frame_rows(path.parent, "proposals.jsonl", report["proposals"])
    for proposal, need, given in zip(proposals, required, actual, strict=True):
        identity = proposal.copy()
        assembly = identity.pop("assembly").encode("ascii")
        digest = hashlib.sha256(assembly).hexdigest()
        frame_require(given == encode(proposal) and need == encode(dict(identity, assembly_sha256=digest)),
                      "selection differs from required or proposed occurrence")
        event = identity.pop("input")
        unit = event["unit"]
        saved = units[unit]
        if saved["status"] == "REASSEMBLED" or "input" in saved:
            frame_require(encode(event) == encode(saved["input"]), "crossed selected unit input")
        if saved["status"] == "REASSEMBLED":
            expected[unit, proposal["start"]] = (identity, assembly, digest)
    for row in check["occurrences"]:
        key = (row["unit"], row["start"])
        frame_require(key in expected, "unselected occurrence in check")
        identity, assembly, digest = expected.pop(key)
        frame_require(all(row[k] == value for k, value in identity.items()), "crossed selected function range")
        if row["status"] == "TEXT_MATCH":
            pin = row["command"]["stdin"]
            frame_require((pin["bytes"], pin["sha256"]) == (len(assembly), digest),
                          "checked proposal differs from selection")
            lines = assembly.splitlines()
            name = row["function"].encode("ascii")
            directive = b".local " if row["binding"] == "local" else b".globl "
            frame_require(lines[:4] == [directive + name, b".text", b".type " + name + b", @function", name + b":"],
                          "unexpected selected function declaration")
            starts = row["original"]["instructions"]
            labels, count = [], 0
            for line in lines[4:]:
                frame_require(count < len(starts), "extra selected instructions or labels")
                if line.endswith(b":"):
                    labels.append(starts[count])
                else:
                    count += 1
            frame_require(count == len(starts) and labels == row["original"]["labels"],
                          "selected instruction or label positions differ from object")
    frame_require(not expected, "missing selected occurrence in check")
    result = dict(report_sha256=summary["report_sha256"], all_files=summary["all_files"],
                  distinct_selected_ranges=distinct, counts=summary["counts"])
    if diagnostics is not None:
        result["diagnostics"] = diagnostics.summary()
    return result


def inspect_leaves(path, source=None, function=None, details=False, selection=None):
    """Read supplied reports and local ledgers. All producer paths and commands are inert."""
    _, raw, report = saved_input(path, "report.json", leaves=True)
    status, failures = report["status"], report["failures"]
    frame_require(status in ("MANIFEST_TEXT_MATCH", "FAILED")
                  and all(report[key] is False for key in FRAME_GATES)
                  and isinstance(failures, list) and bool(failures) == (status == "FAILED")
                  and all(set(f) == {"location", "error", "detail"}
                          and all(isinstance(s, str) for s in f.values()) for f in failures),
                  "invalid integer leaf report status, failures or qualification flags")
    comparison = ("comparison_status", "comparison_differences", "plain_char_profile")
    if status != "FAILED" or report["units"] or any(k in report for k in comparison):
        differences = frame_number(report["comparison_differences"])
        frame_require(report["comparison_status"] == ("FAILED" if differences else "HOSTED_MATCH")
                      and report["plain_char_profile"] in ("signed", "target-default")
                      and all(saved_object_pin(report[k]) for k in ("inventory", "required", "proposals",
                                                                   "assembler", "comparison")),
                      "inconsistent leaf manifest or original comparison")
    # Compare recorded paths lexically. A saved check may have moved since replay.
    replay_roots = set()

    def replay(row, folder):
        command = row["command"]
        identities = leaf_command(command, report["assembler"], replay=True)
        cwd = Path(command["cwd"])
        replay_roots.add(cwd.parent)
        frame_require(cwd.name == folder and len(replay_roots) == 1, "crossed leaf replay directory")
        return identities

    units, original_sizes, text_ranges, origins = {}, {}, {}, {}
    originals, emitted, object_text = {}, {}, {}
    for index, item in enumerate(rows(report["units"], "unit"), 1):
        unit = item["unit"]
        frame_require(re.fullmatch(r"[A-Za-z0-9_-]+/(reference|diagnostic)/.+\.s", unit)
                      and item["status"] in ("FAILED", "REASSEMBLED"), "invalid leaf input")
        if item["status"] == "REASSEMBLED":
            event, saved = item["input"], item["saved"]
            frame_require(event["unit"] == saved["unit"] == unit and event["assembly"] == saved["stdin"]
                          and saved["status"] == "REFERENCE_OBJECT_MATCH"
                          and saved_object_pin(saved["bindings"], saved["cwd"] + "/references.json"), "crossed leaf input")
            source_pin, listing, obj = leaf_command(saved, report["assembler"])
            bindings = saved["bindings"]
            evidence = listing, obj, bindings["bytes"], bindings["sha256"]
            frame_require([source_pin, listing, obj] == replay(item, f"source-{index:04}")
                          and originals.setdefault(source_pin, evidence) == evidence,
                          "crossed or conflicting original assembly outputs")
            original_sizes[unit] = saved["object"]["bytes"]
            units[unit] = source_pin
    grouped, spans, seen = {}, {}, {}
    matched = 0
    occurrences = report["occurrences"]
    frame_require(isinstance(occurrences, list), "invalid leaf occurrences")
    for index, row in enumerate(occurrences, 1):
        unit, name = row["unit"], row["function"]
        start, end = frame_number(row["start"]), frame_number(row["end"])
        frame_require(unit in units and start < end <= units[unit][0] and frame_hash(row["source_sha256"])
                      and isinstance(name, str) and name and row["status"] in ("FAILED", "TEXT_MATCH"),
                      "invalid leaf occurrence")
        spans.setdefault(unit, []).append((start, end))
        ok = row["status"] == "TEXT_MATCH"
        if ok:
            leaf_match(row)
            proposal, listing, obj = replay(row, f"proposal-{index:04}")
            # Repeated input with the same assembler options must reproduce
            # the same listing, object and selected text across all hosts.
            evidence = listing, obj, row["original"]
            frame_require(emitted.setdefault(proposal, evidence) == evidence
                          and object_text.setdefault(obj, row["original"]) == row["original"],
                          "conflicting outputs for identical proposal bytes")
            frame_require(row["original_text_end"] <= original_sizes[unit]
                          and row["original"]["text"]["bytes"] <= obj[0], "leaf text exceeds object size")
            line = frame_number(row["original_first_line"])
            location = start, end, line, row["original_text_start"], row["original_text_end"]
            origin = name, row["source_sha256"], location
            frame_require(1 <= line <= start + 1 and (line == 1) == (start == 0)
                          and origins.setdefault((units[unit], start), origin) == origin,
                          "inconsistent original leaf location")
            text_ranges.setdefault(unit, []).append(location)
            witness = (name, end - start, row["binding"], row["original"])
            frame_require(seen.setdefault(row["source_sha256"], witness) == witness,
                          "conflicting matches for identical leaf bytes")
            matched += 1
        case = unit.split("/", 2)[2][:-2]
        if source in (None, case) and function in (None, name):
            group = grouped.setdefault((case, name), dict(source=case, function=name, recorded=0, matched=0))
            group["recorded"] += 1
            group["matched"] += int(ok)
    for intervals in spans.values():
        intervals.sort()
        frame_require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), "overlapping leaf ranges")
    for ranges in text_ranges.values():
        ranges.sort()
        # Each original function owns a nonempty interval up to the next symbol.
        for left, right in zip(ranges, ranges[1:]):
            _, end, line, _, limit = left
            start, _, next_line, begin, _ = right
            frame_require(line < next_line and limit <= begin and (end == start) == (limit == begin),
                          "inconsistent leaf lines or text ranges")
    failed_units = len(report["units"]) - len(units)
    required = report.get("required_occurrences")
    if required is None:
        frame_require(failures and not report["units"] and not any(k in report for k in comparison),
                      "missing leaf manifest count")
    else:
        frame_require(frame_number(required) >= max(1, len(occurrences) + failed_units), "invalid selected count")
    frame_require(frame_number(report["matched"]) == matched and spans.keys() == units.keys()
                  and (failures or matched == required),
                  "inconsistent leaf manifest counts")
    # A paired selector can also find a function with no checked proposal.
    frame_require(selection is not None or grouped or (source is None and function is None),
                  "unknown leaf source or function")
    result = dict(schema="ostadix.leaf-report/v1", inspection_only=True, independently_verified=False,
                  report_sha256=hashlib.sha256(raw).hexdigest(), reported_status=status, failure_count=len(failures),
                  scope="Supplied manifest only. Selection completeness, lowering, compiler output routing and execution remain open.",
                  required_occurrences=required, recorded=len(occurrences), matched=matched,
                  **{k: report.get(k) for k in comparison}, **dict.fromkeys(FRAME_GATES, False))
    if selection is not None:
        result["selection"] = paired_selection(selection, report, source, function, details)
    if details or source is not None or function is not None:
        result.update(functions=[grouped[k] for k in sorted(grouped)], failures=failures)
    return result


def render_leaves(report):
    print(f"Saved x86-64 integer leaves   {report['reported_status']}")
    print("Unverified report. No objects were inspected or programs run.")
    diagnostics = report.get("selection", {}).get("diagnostics")
    if diagnostics and (diagnostics["source"] is not None or diagnostics["function"] is not None):
        print("Whole report totals")
    if "selection" in report:
        selection = report["selection"]
        counts = selection["counts"]
        print(f"Selector   {selection['all_files']} files   {counts['functions']} functions   "
              f"{counts['unavailable']} unavailable   {counts['refused']} refused   "
              f"{counts['selected']} selected   {selection['distinct_selected_ranges']} distinct ranges")
    print(f"Manifest   {report['required_occurrences'] or 'unknown'} selected   {report['recorded']} recorded   "
          f"{report['matched']} matched   failures {report['failure_count']}")
    if report["comparison_status"]:
        print(f"Original comparison   {report['comparison_status']}   {report['comparison_differences']} differences   "
              f"{report['plain_char_profile']} char profile")
    else:
        print("Original comparison not recorded")
    print(report["scope"])
    if diagnostics:
        counts = diagnostics["counts"]
        filters = "   ".join(f"{k} {display(diagnostics[k])}" for k in ("source", "function")
                             if diagnostics[k] is not None)
        if filters:
            print(f"Filtered details   {filters}   {counts['unavailable']} unavailable   "
                  f"{counts['refused']} refused   {counts['selected']} selected")
        if diagnostics["groups"]:
            print(f"First recorded reason per occurrence   {diagnostics['multiple_issues']} with additional issues")
            if not filters:
                print("Use --source FILE --function NAME to inspect an example.")
            for group in diagnostics["groups"]:
                stage = group["stage"] + (f" / {group['kind']}" if group["kind"] else "")
                print(f"  {group['count']} {group['state']}   {display(stage)}   {display(group['reason'])}")
                first = group["first"]
                print(f"    {display(first['source'])}   {display(first['function'])}   "
                      f"{display(first['unit'])}   bytes [{first['start']}, {first['end']})")
        if report.get("functions"):
            print("Checked occurrences by source and function")
    for row in report.get("functions", []):
        print(f"  {display(row['source'])}   {display(row['function'])}   {row['matched']}/{row['recorded']} matched")
    for row in report.get("failures", []):
        print(f"  {display(row['location'])}   {display(row['error'])}   {display(row['detail'])}")


def frontend_file(directory, relative, pin, *, decode=False):
    """Read a colocated file with the saved digest. Paths in JSON are inert."""
    path = directory / relative
    if (not isinstance(pin, dict) or type(pin.get("bytes")) is not int
            or path.resolve(strict=True) != path or not path.is_file()
            or path.stat().st_size != pin["bytes"]):
        raise ValueError(f"missing or changed frontend evidence in {relative}")
    digest = hashlib.sha256()
    data = bytearray()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            if decode:
                data.extend(chunk)
    if digest.hexdigest() != pin["sha256"]:
        raise ValueError(f"changed frontend evidence in {relative}")
    return load(data) if decode else digest.hexdigest()


def frontend_profiles(summary, target):
    if set(summary) != {"profiles", "captured_units", "missing_profiles", "matches_requested_target"}:
        raise ValueError("unexpected frontend summary fields")
    profiles = summary["profiles"]
    count, missing = summary["captured_units"], summary["missing_profiles"]
    if (not isinstance(profiles, list) or type(count) is not int
            or type(missing) is not int or not 0 <= missing <= count):
        raise ValueError("invalid frontend profile counts")
    seen = set()
    for row in profiles:
        key = row["target_triple"], row["data_layout"]
        if (set(row) != {"target_triple", "data_layout", "units"}
                or not all(isinstance(s, str) and s for s in key) or key in seen
                or type(row["units"]) is not int or row["units"] <= 0):
            raise ValueError("invalid or repeated frontend profile")
        seen.add(key)
    matches = missing == 0 and len(profiles) == 1 and profiles[0]["target_triple"] == target
    if (sum(row["units"] for row in profiles) + missing != count
            or summary["matches_requested_target"] is not matches):
        raise ValueError("inconsistent profile total or target match")
    return matches


def verified_frontend_profiles(report, summary, verification, receipt):
    """Recount each verified unit from the saved report, including probes."""
    units = rows(report["units"], "id")
    if (report["schema"] != "ocore-runtime-capture-v1" or report["capture_complete"] is not True
            or report["unit_inventory_complete"] is not True or report["issues"] != []
            or report["failed_required_units"] != [] or report["uncaptured_outputs"] != []):
        raise ValueError("expected a complete saved source capture")
    lowering = report["lowering_unit_ids"]
    other = [item["unit_id"] for item in rows(report["non_lowering_units"], "unit_id")]
    if (report["unit_roles_complete"] is not True or report["unclassified_unit_ids"] != []
            or not isinstance(lowering, list) or not lowering
            or lowering != verification["lowering_unit_ids"] or other != verification["non_lowering_unit_ids"]
            or len(lowering) + len(other) != len(units)
            or set(lowering + other) != {unit["id"] for unit in units}
            or (other and report["runtime_output_membership"]["complete"] is not True)):
        raise ValueError("capture verification unit IDs or roles differ")
    if any(report[key] is not False for key in ("ocore_lowering_complete", "runtime_complete",
                                                "native_execution_qualified", "dependency_closure_complete")):
        raise ValueError("unexpected lowering or execution claim")
    worker = report["capture_worker"]
    if (verification["inventory"] != report["unit_inventory"]["file"]
            or not (verification["capture_worker_sha256"] == worker["artifact"]["sha256"]
                    == receipt["capture_worker"]["sha256"])
            or not (verification["producer_registry_sha256"] == worker["producer_registry"]["artifact"]["sha256"]
                    == receipt["producer_registry"]["sha256"])):
        raise ValueError("verification inputs differ from capture")
    # The verifier records the canonical JSON digest in addition to the
    # original file digest. Encode incrementally to avoid a second full copy.
    digest = hashlib.sha256()
    for chunk in json.JSONEncoder(sort_keys=True, separators=(",", ":")).iterencode(report):
        digest.update(chunk.encode())
    if digest.hexdigest() != verification["report_content_sha256"]:
        raise ValueError("capture content differs from verification")
    profiles = Counter((u["ir"]["target_triple"], u["ir"]["data_layout"]) for u in units)
    observed = [{"target_triple": t, "data_layout": layout, "units": n}
                for (t, layout), n in sorted(profiles.items())]
    if summary["profiles"] != observed:
        raise ValueError("saved LLVM profiles differ from capture")


def inspect_frontend(path):
    """Inspect a saved compiler diagnostic without admitting a capture."""
    if path.is_dir():
        path = path / "source-recipe.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular source-recipe.json")
    path = path.resolve(strict=True)
    data = path.read_bytes()
    receipt = load(data)

    def check(ok, reason):
        if not ok:
            raise ValueError(f"inconsistent frontend receipt ({reason})")

    check(receipt["schema"] == "ocore-source-frontend-diagnostic-v1"
          and receipt["output_kind"] == "frontend-diagnostic", "expected olangc frontend-diagnostic")
    target = receipt["requested_target"]
    stage = receipt["stage"]
    complete = stage == "capture_verified"
    check(isinstance(target, str) and target and stage in {"capture", "capture_verification", "capture_verified"}
          and receipt["success"] is complete and receipt["capture_complete"] is complete
          and type(receipt["worker_capture_complete"]) is bool, "stage")
    check(receipt["lowered_directory"] is None and receipt["lowering_receipt"] is None
          and all(receipt[key] is False for key in ("lowering_complete", "link_performed", "artifact_complete",
              "dependency_closure_complete", "runtime_complete", "native_execution_qualified")), "lowering or execution")
    error = receipt.get("error")
    check(error is None if complete else isinstance(error, str) and error.strip(),
          "expected a finished diagnostic with a result or error")
    captured = receipt["capture_report"]
    worker_complete = receipt["worker_capture_complete"]
    summary = receipt["frontend"]
    if (captured is not None or worker_complete or summary is not None
            or receipt.get("capture_process") is not None):
        invocation = receipt["capture_invocation"]
        process = receipt["capture_process"]
        check(invocation["schema"] == "ocore-source-capture-invocation-v1"
              and invocation["requested_target"] == target
              and invocation["requested_output_kind"] == receipt["output_kind"], "capture invocation")
        code = process["exit_code"]
        check((code is None or type(code) is int) and process["success"] is (code == 0), "worker exit")
        if captured is not None:
            check(process["input_postguards"]["success"] is True
                  and process["input_postguards"]["errors"] == [], "capture inputs")
        check(stage == "capture" or process["success"], "worker failed before verification")
    report_hash = None
    if captured is not None:
        report = frontend_file(path.parent, "capture/report.json", captured, decode=complete)
        report_hash = captured["sha256"]
    if summary is not None:
        check(report_hash, "profiles without report")
        frontend_profiles(summary, target)
    check(not worker_complete or summary is not None, "worker result without profiles")
    check(stage == "capture" or worker_complete, "missing worker result")
    check(complete or "capture_verification" not in receipt, "unexpected verification")
    verification_hash = None
    if complete:
        check(summary["matches_requested_target"], "target match")
        verification = frontend_file(path.parent, "capture-reverification.json",
                                     receipt["capture_verification"], decode=True)
        check(verification["schema"] == "ocore-runtime-capture-verification-v1"
              and verification["verified"] is True and verification["admitted_report"] == captured
              and type(verification["provenance_unit_count"]) is int
              and verification["provenance_unit_count"] == summary["captured_units"]
              and all(verification[key] is False for key in ("runtime_complete",
                      "dependency_closure_complete", "native_execution_qualified")), "capture reverification")
        verified_frontend_profiles(report, summary, verification, receipt)
        verification_hash = receipt["capture_verification"]["sha256"]
    return dict(schema="ostadix.frontend-report/v1", inspection_only=True, stage=stage,
                requested_target=target, reported_capture_complete=complete,
                worker_capture_complete=worker_complete, frontend=summary, error=error,
                receipt_sha256=hashlib.sha256(data).hexdigest(), capture_report_sha256=report_hash,
                reverification_sha256=verification_hash, runtime_accepted=False,
                scope="Observed LLVM units may include probes. No O-core lowering or execution qualification.")


def render_frontend(result, details):
    outcome = "capture verified" if result["reported_capture_complete"] else "capture failed"
    print(f"Saved frontend diagnostic for {display(result['requested_target'])} — {outcome}")
    summary = result["frontend"]
    if summary is not None:
        if summary["captured_units"]:
            print(f"  {summary['captured_units']} observed LLVM units, {summary['missing_profiles']} "
                  "without a profile.")
            if summary["matches_requested_target"]:
                print("  All observed units report the requested target and one common layout.")
            else:
                hint = "" if details else " Use --details to compare layouts."
                print(f"  The observed profiles differ or are incomplete.{hint}")
        else:
            print("  No LLVM units were observed.")
        for profile in summary["profiles"]:
            print(f"  {display(profile['target_triple'])}  {profile['units']} units")
            if details:
                print(f"    {display(profile['data_layout'])}")
    if result["error"]:
        print(f"  {display(result['error'])}")
    if details:
        for label, field in (("Receipt", "receipt_sha256"), ("Report", "capture_report_sha256"),
                             ("Reverification", "reverification_sha256")):
            if result[field]:
                print(f"  {label} SHA-256  {result[field]}")
    print(result["scope"])


def main():
    parser = argparse.ArgumentParser(
        prog="o runtime-report",
        usage="""%(prog)s RUN [--first | --next | --details] [--json]
       %(prog)s CAPTURE --frontend [--details] [--json]
       %(prog)s RUN --trace SYMBOL [--details] [--json]
       %(prog)s INVENTORY --assembly [--source FILE] [--details] [--json]
       %(prog)s FRAMES --frames [--source FILE] [--function NAME]
                        [--details] [--json]
       %(prog)s CHECK --leaves [--selection SELECTION]
                        [--source FILE] [--function NAME] [--details] [--json]""",
        description="""Read saved evidence without rerunning the build. A successful read can
show a RED result. Use o runtime-check for the acceptance decision.""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Inspect a saved runtime-check directory from the shell or local MCP bridge
  o runtime-report RUN --first
  o runtime-report RUN --next
  ostadix-mcp-client --cli runtime-report RUN --next --json
  o runtime-report RUN --trace lua_pcallk
  o runtime-report CAPTURE --frontend --details

See o guide reports for examples and matching MCP calls.
For direct Python use, replace o runtime-report with
  python3 -IB tools/ocore-runtime/acceptance/runtime_report.py""")
    parser.add_argument("run", type=Path, metavar="PATH", help="output directory or saved file for the chosen view")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--first", action="store_true", help="show the first action from --next and count the rest")
    inputs.add_argument("--next", action="store_true", help="group open runtime-check stages and suggest evidence to inspect")
    inputs.add_argument("--frontend", action="store_true",
                        help="inspect a finished olangc frontend-diagnostic directory or source-recipe.json")
    inputs.add_argument("--leaves", action="store_true", help="inspect a saved integer leaf check directory or report.json")
    inputs.add_argument("--frames", action="store_true", help="inspect a CC1 function probe directory or frames.json")
    inputs.add_argument("--assembly", action="store_true",
                        help="read a generated chibicc inventory directory or inventory.json")
    parser.add_argument("--selection", metavar="SELECTION", type=Path,
                        help="with --leaves, reconcile a saved selector directory or selection.json and its ledgers")
    parser.add_argument("--source", metavar="FILE", help="filter --assembly, --frames or --leaves by exact C source name")
    parser.add_argument("--function", metavar="NAME", help="filter --frames or --leaves by exact function name")
    parser.add_argument("--json", action="store_true", help="emit a structured summary for agents")
    parser.add_argument("--details", action="store_true", help="include stage diagnostics, reference archives, raw noreturn promises, nonlocal control counts, assembly issue groups, leaf matches by function or selection reasons")
    parser.add_argument("--trace", metavar="SYMBOL",
                        help="show saved paths to nonlocal control and raw noreturn rows matching an exact function name")
    args = parser.parse_args()
    if (args.first or args.next) and (args.details or args.trace is not None):
        flag = "--first" if args.first else "--next"
        parser.error(f"{flag} is a compact view. Use --details or --trace separately")
    if args.trace == "":
        parser.error("--trace needs a nonempty function name")
    if (args.frontend or args.assembly or args.frames or args.leaves) and args.trace is not None:
        parser.error("--trace needs a runtime-check report")
    if args.selection is not None and not args.leaves:
        parser.error("--selection requires --leaves")
    if args.function is not None and not (args.frames or args.leaves):
        parser.error("--function requires --frames or --leaves")
    if args.source is not None and not (args.assembly or args.frames or args.leaves):
        parser.error("--source requires --assembly, --frames or --leaves")
    try:
        result = (inspect_frontend(args.run) if args.frontend
                  else inspect_leaves(args.run, args.source, args.function, args.details, args.selection) if args.leaves
                  else inspect_frames(args.run, args.source, args.function) if args.frames
                  else inspect_assembly(args.run, args.source) if args.assembly
                  else summarize(args.run, args.details, args.trace, suggestions=args.next, first=args.first))
        if args.next:
            result = next_actions(result)
        if args.json:
            print(json.dumps(result, allow_nan=False))
        elif args.first or args.next:
            render_actions(result)
        elif args.frontend:
            render_frontend(result, args.details)
        elif args.leaves:
            render_leaves(result)
        elif args.frames:
            render_frames(result, args.details)
        elif args.assembly:
            render_assembly(result, args.details)
        else:
            render(result, args.details)
    except (OSError, AttributeError, KeyError, TypeError, RuntimeError, ValueError, OverflowError) as error:
        message = f"Cannot read runtime report ({error})"
        print(json.dumps({"error": message}) if args.json else display(message), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
