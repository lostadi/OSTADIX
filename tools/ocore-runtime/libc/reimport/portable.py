"""Create a local path-free display copy of a checked reimport diagnostic."""

from collections import Counter
from hashlib import sha256
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check import (
    TLS,
    ATOMIC,
    atomic_summary,
    check_atomic_target,
    replay_inventory,
    rows,
    PROFILE_FIELDS,
    run_profile,
    check_target,
    check_verification,
    unit_profile,
    check_lane_inputs,
    check_meta,
    object_status,
    valid,
    read,
    require,
    info,
    canonical,
    PROFILES,
)


def display_argv(stage, argv, python):
    """Only abbreviate an interpreter alias after checking the pinned target."""
    if stage != "direct_import":
        return argv
    executable = Path(argv[0])
    require(executable.is_absolute() and executable.resolve(strict=True) == Path(python["path"]),
            "unexpected direct import interpreter")
    return ["$PYTHON", *argv[1:]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "audit", "trust", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    run, audit, approved, output = args.run.resolve(), args.audit, args.trust, args.output
    pilot = args.probe
    before = read(run / "inputs.json")
    report = read(run / "report.json")
    checked = read(audit)
    trusted = read(approved)
    check_meta(before, report, run, pilot)
    output.mkdir(parents=True, exist_ok=False)
    source = before["argv"][before["argv"].index("--source") + 1]
    root = before["cwd"]
    tools = {Path(p["path"]).name: p["sha256"] for p in before["tools"]}
    diagnostics = {}
    summary = {
        k: report[k]
        for k in (
            "source_revision",
            "jobs",
            "probe",
            "status",
            "counts",
            "units",
            "runtime_accepted",
            "target_program_executed",
            "tools_stable",
        )
    }
    summary.update(
        schema="ostadix.musl-reimport-display/v1",
        scope="original capture diagnostic only",
        raw_report_sha256=info(run / "report.json")["sha256"],
        artifact_audit_sha256=info(audit)["sha256"],
        trusted_partitions_sha256=info(approved)["sha256"],
        validations={Path(v["path"]).name: v["sha256"] for v in trusted["validation"]},
        evidence_kept_locally="raw command lines, outputs, inventories, ELF objects, capture paths, original error locations",
        tools=tools,
        profiles={},
    )

    selected = run_profile(before)
    if selected:
        summary[PROFILE_FIELDS[selected]] = selected

    def clean(text, substitutions):
        for a, b in substitutions:
            text = text.replace(a, b)
        require(
            all(mark not in text for mark in ("/tmp/", "/home/", "/.cache/", "/root/")), "private path in display"
        )
        return text

    def reason(text, substitutions):
        raw = clean(text, substitutions)
        key = sha256(raw.encode()).hexdigest()
        diagnostics[key] = raw
        return key

    total = 0
    with (output / "units.jsonl").open("xb") as stream:
        for isa in PROFILES:
            lane = report["lanes"][isa]
            stats = checked[isa]
            valid(stats["summary"], run / isa / "summary.json")
            valid(lane["results"], run / isa / "results.jsonl")
            require(
                lane == read(run / isa / "summary.json") and lane["counts"] == stats["counts"], "outdated audit"
            )
            objects = {e["sha256"]: e for e in stats["objects"]}
            proofs = trusted["profiles"][isa]
            inputs = read(run / isa / "inputs.json")
            check_lane_inputs(inputs, isa, proofs, before["tools"][1])
            require(inputs["receipts"] == lane["receipts"], "display and input receipts differ")
            target = dict(
                raw_summary_sha256=stats["summary"]["sha256"],
                raw_results_sha256=lane["results"]["sha256"],
                original_capture_sha256=lane["original_report"]["sha256"],
                original_inventory_sha256=lane["original_inventory"]["sha256"],
                receipts=proofs,
                required=lane["required"],
                counts=stats["counts"],
                configure_units=len(lane["configure_ids"]),
                failed_requirements=len(lane["failed_required_units"]),
                object_outcomes=stats["object_outcomes"],
                frontend_triple=PROFILES[isa]["triple"],
                phases={},
            )
            if selected == TLS:
                target["thread_read_modules"] = target["thread_read_sites"] = 0
            if selected == ATOMIC:
                scan = atomic_summary(rows(run / isa / "results.jsonl"))
                require(canonical(stats["atomic_scan"]) == canonical(scan), "changed atomic scan")
                target["atomic_scan"] = scan
            summary["profiles"][isa] = target
            causes = Counter()
            outcomes = Counter()
            with (run / isa / "results.jsonl").open("rb") as sourcefile:
                count = 0
                for line in sourcefile:
                    item = json.loads(line)
                    result = {
                        k: item[k]
                        for k in (
                            "isa",
                            "entry",
                            "unit",
                            "source",
                            "kind",
                            "event",
                            "source_sha256",
                            "abi_row_sha256",
                            "event_sha256",
                            "status",
                            "ilp32_diagnostic",
                        )
                        if k in item
                    }
                    applied = unit_profile(item, isa, selected)
                    if applied:
                        result[PROFILE_FIELDS[applied]] = applied
                    if "atomic_scan" in item:
                        result["atomic_scan"] = item["atomic_scan"]
                    if applied in (TLS, ATOMIC) and "receipt" in item:
                        base = run / isa / item["entry"]
                        valid(item["module"], base / "module.mir")
                        valid(item["receipt"], base / "verification.json")
                        module = read(base / "module.mir")
                        receipt = read(base / "verification.json")
                        check_target(module["target"], applied)
                        if applied == ATOMIC:
                            inventory = None
                            if item["reader"]["status"] == "RECORDED":
                                valid(item["reader"]["artifact"], base / "inventory.json")
                                inventory = replay_inventory(read(base / "inventory.json"), Path(item["ir"]["path"]),
                                                             before["tools"][1])
                            check_atomic_target(module, inventory)
                            if inventory and inventory.get("x86_inline_atomics"):
                                sites = inventory["x86_inline_atomics"]
                                result["inline_atomic_operations"] = [s["operation"]["op"] for s in sites]
                        check_verification(receipt, module, item["module"]["sha256"])
                        if "required_platform_interfaces" in receipt:
                            interfaces = receipt["required_platform_interfaces"]
                            result["required_platform_interfaces"] = interfaces
                            result["platform_resource_closure_complete"] = receipt["platform_resource_closure_complete"]
                            target["thread_read_modules"] += 1
                            target["thread_read_sites"] += len(interfaces[0]["sites"])
                    result["raw_row_sha256"] = sha256(line).hexdigest()
                    result["object_status"] = object_status(
                        item, objects.get(item.get("object_artifact", {}).get("sha256"))
                    )
                    repl = [
                        (before["tools"][i]["path"], tag)
                        for i, tag in enumerate(("$OCOREC", "$LLVM_LIBRARY", "$PYTHON"))
                    ]
                    repl += [(str(run / isa / item["entry"]), "$CASE"), (root, "$ROOT"), (source, "$MUSL_SOURCE")]
                    if "ir" in item:
                        repl.insert(0, (item["ir"]["path"], "$INPUT"))
                    if "unsupported" in item:
                        result["unsupported"] = [reason(text, repl) for text in item["unsupported"]]
                    for key in ("ir", "module", "receipt", "object_artifact"):
                        if key in item:
                            result[key + "_sha256"] = item[key]["sha256"]
                    for key in ("reader", "preservation"):
                        if key not in item:
                            continue
                        record = result[key] = {}
                        for field in ("status", "error_type"):
                            if field in item[key]:
                                record[field] = item[key][field]
                        if "artifact" in item[key]:
                            record["sha256"] = item[key]["artifact"]["sha256"]
                        if "diagnostic" in item[key]:
                            detail = item[key]["diagnostic"]
                            if item[key]["error_type"] == "KeyError" and detail.isdigit():
                                record["diagnostic_sha256"] = sha256(detail.encode()).hexdigest()
                                detail = "missing SSA result, numeric key retained in raw diagnostic"
                            record["diagnostic"] = reason(detail, repl)
                    for stage in ("import", "verification", "object", "direct_import"):
                        if stage not in item:
                            continue
                        actual = item[stage]
                        argv = actual["argv"]
                        shown = display_argv(stage, argv, before["tools"][2])
                        template = {"cwd": clean(actual["cwd"], repl), "argv": [clean(arg, repl) for arg in shown]}
                        require(target["phases"].setdefault(stage, template) == template, "new command variant")
                        record = result[stage] = {
                            "exit": actual["exit_code"],
                            "argv_sha256": sha256(canonical(argv)).hexdigest(),
                        }
                        for field in ("stderr", "stdout"):
                            original = actual[field]
                            if original["bytes"]:
                                record[field + "_sha256"] = original["sha256"]
                                if actual["exit_code"]:
                                    valid(original, Path(original["path"]))
                                    raw = Path(original["path"]).read_text()
                                    record[field] = reason(raw, repl)
                                    if field == "stderr":
                                        try:
                                            key = json.loads(raw[raw.index('{"error"') :].splitlines()[0])["error"][
                                                "message"
                                            ]
                                        except (ValueError, KeyError):
                                            key = raw.splitlines()[0]
                                            if applied:
                                                key = next(
                                                    (s[7:] for s in raw.splitlines() if s.startswith("cause: ")),
                                                    key,
                                                )
                                        causes[(stage, clean(key, repl))] += 1
                    outcomes[result["object_status"]] += 1
                    stream.write(canonical(result))
                    count += 1
                total += count
                require(count == lane["required"], "missing lane record")
            require(
                dict(outcomes) == stats["object_outcomes"]
                and outcomes["ELF_CHECKED"] == len(stats["objects"]) == stats["elf_count"],
                "object audit differs",
            )
            target["refusals"] = [dict(stage=k[0], reason=k[1], count=v) for k, v in causes.most_common()]
            print(isa, count, target["object_outcomes"], causes.most_common(2))
    require(total == report["units"], "incomplete display")
    summary["diagnostics"] = diagnostics
    summary["units_sha256"] = info(output / "units.jsonl")["sha256"]
    text = clean(json.dumps(summary, sort_keys=True, indent=2) + "\n", [])
    clean((output / "units.jsonl").read_text(), [])
    (output / "display.json").write_text(text)
    print(total, summary["status"], summary["units_sha256"], len(diagnostics))


if __name__ == "__main__":
    main()
