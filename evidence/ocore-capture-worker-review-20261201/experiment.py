#!/usr/bin/env python3
"""Differential experiment on one capture-worker revision.

Usage:  python3 -I -B experiment.py WORKER.py REPO_ROOT LABEL

WORKER.py must sit next to its own ocore_producer_registry.json. REPO_ROOT
supplies only the real-frontend fixture, tools/ocore-runtime/test_capture.py.
LABEL names the revision in the output.

Part 1 calls check_requirements and partition_units directly on synthetic
events. Part 2 runs a real capture with this worker (the host clang, and a
recipe that selects no assembly policy), then edits one journal event by hand
and asks the same worker to rebuild and verify the report.

The script prints what the worker returns. It makes no claim of its own.
"""
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def synthetic(worker):
    source = Path("/fixture/source")
    ir = {"path": "/j/units/e1/unit-0.ll", "target_triple": "x86_64-unknown-linux-musl", "format": "llvm-text"}
    base = {"id": "e1:0", "source": {"path": str(source / "a.c")}, "kind": "clang"}

    def run(events):
        requirements = [{"id": "r1", "kind": "clang", "source": "a.c"}]
        required = worker.check_requirements(copy.deepcopy(requirements), events, source)
        # The filter make_report applies when the recipe selects no assembly policy.
        units = [unit for event in events for unit in event.get("units", []) if "ir" in unit]
        try:
            partition = worker.partition_units(units, required, None, None, events, [], source)
        except Exception as error:  # retained, not hidden
            return {"partition_error": repr(error), "required_complete": required[0]["complete"],
                    "captured_unit_ids": required[0]["captured_unit_ids"]}
        return {"required_complete": required[0]["complete"],
                "captured_unit_ids": required[0]["captured_unit_ids"],
                "units_the_report_would_carry": [unit["id"] for unit in units],
                "lowering_unit_ids": partition["lowering_unit_ids"],
                "roles_complete": partition["complete"], "partition_issues": partition["issues"]}

    def event(identity, units):
        return {"id": identity, "kind": "clang", "exit_code": 0, "state": "finished", "capture_errors": [],
                "sources": [{"path": str(source / "a.c")}], "units": units}

    cases = {
        "A unit with ir": [event("e1", [{**base, "ir": ir}])],
        "B unit with no ir and no new key": [event("e1", [dict(base)])],
        "C unit with no ir, representation=llvm": [event("e1", [{**base, "representation": "llvm"}])],
        "D unit with no ir, configured_assembly key": [event("e1", [{**base, "configured_assembly": {}}])],
        "E same id: ir unit in e1, keyed no-ir unit in e2": [
            event("e1", [{**base, "ir": ir}]),
            event("e2", [{**base, "representation": "llvm"}])],
        "F same id: keyed no-ir unit in e1, ir unit in e2": [
            event("e1", [{**base, "representation": "llvm"}]),
            event("e2", [{**base, "ir": ir}])],
    }
    return {name: run(events) for name, events in cases.items()}


def real_session(worker, worker_path, repo_root):
    """Real capture with this worker, then one hand edit of its journal (case C)."""
    fixture = load_module(repo_root / "tools/ocore-runtime/test_capture.py", "capture_fixture")
    # The fixture must drive this worker revision, not the repository's current one.
    fixture.capture = worker
    fixture.SCRIPT = worker_path

    class Holder(fixture.NativeCaptureTests):
        def runTest(self):
            pass

    holder = Holder()
    holder.setUp()
    out = {}
    try:
        result, report = holder.execute()
        out["unedited_capture"] = {
            "capture_exit": result.returncode, "schema": report["schema"],
            "capture_complete": report["capture_complete"], "units": len(report["units"]),
            "lowering_unit_ids": len(report["lowering_unit_ids"]),
            "failed_required_units": [item["id"] for item in report["failed_required_units"]]}
        if result.returncode != 0:
            return out
        target = None
        for path in sorted((holder.output / "events").glob("*.json")):
            event = json.loads(path.read_text())
            if any(unit.get("source", {}).get("path", "").endswith("one.c") for unit in event.get("units", [])):
                target = (path, event)
        path, event = target
        victim = event["units"][0]
        names = {victim["id"]: "<edited unit>"}
        edited = {key: value for key, value in victim.items() if key != "ir"}
        edited["representation"] = "llvm"
        event["units"] = [edited]
        path.write_text(json.dumps(event, sort_keys=True, indent=2) + "\n")
        out["edit"] = {"source": "one.c", "unit_keys_before": sorted(victim), "unit_keys_after": sorted(edited)}

        def named(text):  # unit ids are random per run; keep the output comparable
            for identity, label in names.items():
                text = text.replace(identity, label)
            return text

        try:
            rebuilt = worker.make_report(holder.output, persist=True)
            for unit in rebuilt["units"]:
                names.setdefault(unit["id"], "<other unit>")
            out["rebuilt_report"] = {
                "capture_complete": rebuilt["capture_complete"],
                "unit_roles_complete": rebuilt["unit_roles_complete"],
                "unit_inventory_complete": rebuilt["unit_inventory_complete"],
                "edited_unit_in_report_units": victim["id"] in [unit["id"] for unit in rebuilt["units"]],
                "edited_unit_in_lowering_unit_ids": victim["id"] in rebuilt["lowering_unit_ids"],
                "required_units": [{"id": item["id"], "complete": item["complete"],
                                    "captured_unit_ids": [named(value) for value in item["captured_unit_ids"]]}
                                   for item in rebuilt["required_units"]],
                "failed_required_units": [item["id"] for item in rebuilt["failed_required_units"]],
                "issues": [named(issue) for issue in rebuilt["issues"]]}
        except Exception as error:
            out["rebuilt_report"] = {"error": named(repr(error))}
        try:
            receipt = worker.verify_partition(holder.output / "report.json")
            out["verify_partition"] = {
                "verified": receipt.get("verified"),
                "edited_unit_in_lowering_unit_ids": victim["id"] in receipt.get("lowering_unit_ids", [])}
        except Exception as error:
            out["verify_partition"] = {"refused": named(str(error))}
    finally:
        holder.tearDown()
    return out


def main(argv):
    worker_path, repo_root, label = Path(argv[1]).resolve(), Path(argv[2]).resolve(), argv[3]
    raw = worker_path.read_bytes()
    worker = load_module(worker_path, "worker_under_experiment")
    result = {"worker": {"label": label, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
              "synthetic": synthetic(worker), "real_session": real_session(worker, worker_path, repo_root)}
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
