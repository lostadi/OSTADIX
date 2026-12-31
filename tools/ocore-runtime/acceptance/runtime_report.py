#!/usr/bin/env python3
"""Summarize an original runtime or compiler acceptance run without replaying it.

Supply the runtime-check output directory or report.json. A successful read
says nothing about acceptance. Use runtime-check for the actual acceptance gate.
"""
import argparse
import hashlib
import json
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


def source_names(directory, target):
    """Only read the known local capture if it still matches the saved digest.

    Never open a path from report JSON. A copied standalone report can always
    be displayed by unit ID without its source tree, tools or capture.
    """
    pin = target.get("capture")
    if not pin:
        return {}
    folder = hashlib.sha256(target["id"].encode()).hexdigest()
    path = directory / folder / "source-product/capture/report.json"
    try:
        if path.resolve(strict=True) != path or not path.is_file():
            return {}
        data = path.read_bytes()
        if len(data) != pin["bytes"] or hashlib.sha256(data).hexdigest() != pin["sha256"]:
            return {}
        return {unit["id"]: Path(unit["source"]["path"]).name
                for unit in rows(load(data)["units"], "id")}
    except (OSError, KeyError, AttributeError, TypeError, RuntimeError, ValueError):
        return {}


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


def summarize(path, details=False):
    if path.is_dir():
        path = path / "report.json"
    path = path.resolve(strict=True)
    if not path.is_file():
        raise ValueError("expected a regular report file")
    data = path.read_bytes()
    report = load(data)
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
    if report["status"] not in ("GREEN", "RED"):
        raise ValueError("unknown acceptance status")
    if report["status"] == "GREEN":
        check_reported_success(report, result, coverage)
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
        names = source_names(path.parent, target) if passed != len(units) else {}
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
    return result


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
        for unit in target["open_units"]:
            name = unit["source"] or unit["id"]
            print(f"  {display(name)}  {display(unit['diagnostic'] or 'No diagnostic recorded yet')}")
        if details:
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path, help="runtime-check directory or report.json")
    parser.add_argument("--json", action="store_true", help="emit a structured summary for agents")
    parser.add_argument("--details", action="store_true", help="include individual stage diagnostics")
    args = parser.parse_args()
    try:
        result = summarize(args.run, args.details)
        if args.json:
            print(json.dumps(result, allow_nan=False))
        else:
            render(result, args.details)
    except (OSError, AttributeError, KeyError, TypeError, RuntimeError, ValueError, OverflowError) as error:
        message = f"Cannot read runtime report ({error})"
        print(json.dumps({"error": message}) if args.json else display(message), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
