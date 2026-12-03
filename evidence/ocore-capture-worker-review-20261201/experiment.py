#!/usr/bin/env python3
"""Differential experiment on one capture-worker revision.

Usage:  python3 -I -B experiment.py WORKER.py REPO_ROOT LABEL

WORKER.py must sit next to its own ocore_producer_registry.json. REPO_ROOT
supplies only the real-frontend fixture, tools/ocore-runtime/test_capture.py.
LABEL names the revision in the output.

Part 1 (synthetic) calls check_requirements and partition_units directly. It
applies by hand the unit filter make_report uses when a recipe selects no
assembly policy, so it tests those two functions, not make_report.

Part 2 (journal_units) runs a real capture with this worker (host clang, a
recipe that selects no assembly policy), then edits one journal unit at a
time and asks the same worker to rebuild and verify the report. It starts
with a control: the unedited report must verify.

Part 3 (owner) runs the fixture's capture in which an inventory rule wrongly
declares a linked unit a host tool, which the worker refuses. It then adds a
journal event whose unit only reuses that unit's id and asks whether the
refusal still stands.

The script prints what the worker returns. It makes no claim of its own.
Unit ids are random per run, so they are printed as placeholders.
"""
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

IDENTITY_POLICY = "clang-identity-assembly-v1"  # literal: older revisions have no constant
CONTRIBUTION = "excluded unit contributes to a declared runtime output"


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
        "B unit with no ir and no key": [event("e1", [dict(base)])],
        "C unit with no ir, representation=llvm": [event("e1", [{**base, "representation": "llvm"}])],
        "D unit with no ir, configured_assembly key": [event("e1", [{**base, "configured_assembly": {}}])],
        "E same id: ir unit in e1, keyed no-ir unit in e2": [
            event("e1", [{**base, "ir": ir}]), event("e2", [{**base, "representation": "llvm"}])],
        "F same id: keyed no-ir unit in e1, ir unit in e2": [
            event("e1", [{**base, "representation": "llvm"}]), event("e2", [{**base, "ir": ir}])],
        "G same id: ir unit in e1, no-ir unit with no key in e2": [
            event("e1", [{**base, "ir": ir}]), event("e2", [dict(base)])],
    }
    return {name: run(events) for name, events in cases.items()}


class Session:
    """One real capture driven through the repository's fixture with this worker."""

    def __init__(self, worker, worker_path, repo_root, mode):
        fixture = load_module(repo_root / "tools/ocore-runtime/test_capture.py", "capture_fixture")
        fixture.capture = worker  # the fixture must drive this revision, not the repository's
        fixture.SCRIPT = worker_path

        class Holder(fixture.NativeCaptureTests):
            def runTest(self):
                pass

        self.worker, self.holder = worker, Holder()
        self.holder.setUp()
        self.result, self.report = self.holder.execute(mode=mode)
        self.events = self.holder.output / "events"
        self.names = {}

    def close(self):
        self.holder.tearDown()

    def event_for(self, suffix):
        for path in sorted(self.events.glob("*.json")):
            event = json.loads(path.read_text())
            if any(unit.get("source", {}).get("path", "").endswith(suffix) for unit in event.get("units", [])):
                return path, event
        raise RuntimeError("no journal unit for " + suffix)

    def named(self, text):
        for identity, label in self.names.items():
            text = text.replace(identity, label)
        return text

    def issues(self, report):
        return [CONTRIBUTION if CONTRIBUTION in issue else self.named(issue) for issue in report["issues"]]

    def rebuild_and_verify(self):
        out = {}
        try:
            rebuilt = self.worker.make_report(self.holder.output, persist=True)
            out.update(capture_complete=rebuilt["capture_complete"],
                       unit_roles_complete=rebuilt["unit_roles_complete"],
                       report_unit_ids=sorted(self.named(unit["id"]) for unit in rebuilt["units"]),
                       lowering_unit_ids=sorted(self.named(value) for value in rebuilt["lowering_unit_ids"]),
                       non_lowering_unit_ids=sorted(self.named(row["unit_id"]) for row in rebuilt["non_lowering_units"]),
                       failed_required_units=[item["id"] for item in rebuilt["failed_required_units"]],
                       issues=self.issues(rebuilt))
        except Exception as error:
            out["make_report_raised"] = self.named(repr(error))
        try:
            receipt = self.worker.verify_partition(self.holder.output / "report.json")
            out["verify_partition"] = "verified" if receipt.get("verified") is True else "not verified"
        except Exception as error:
            out["verify_partition"] = "refused"
            out["verify_partition_reason"] = self.named(str(error))[:300]
        return out


def journal_units(worker, worker_path, repo_root):
    session = Session(worker, worker_path, repo_root, "normal")
    out = {}
    try:
        out["unedited_capture"] = {"capture_exit": session.result.returncode, "schema": session.report["schema"],
                                   "capture_complete": session.report["capture_complete"],
                                   "units": len(session.report["units"])}
        if session.result.returncode != 0:
            return out
        path, event = session.event_for("one.c")
        other_path, other_event = session.event_for("two.cpp")
        victim, other = event["units"][0], other_event["units"][0]
        session.names.update({victim["id"]: "<one.c unit>", other["id"]: "<two.cpp unit>"})
        out["control_unedited"] = session.rebuild_and_verify()
        original = path.read_bytes()
        stub = {key: value for key, value in victim.items() if key != "ir"}
        reuse = {"id": other["id"], "source": other["source"], "kind": other["kind"], "producer": other["producer"]}
        edits = {
            "one.c unit loses ir, no key": [stub],
            "one.c unit loses ir, representation=llvm": [{**stub, "representation": "llvm"}],
            "one.c unit loses ir, representation=configured-assembly": [{**stub, "representation": "configured-assembly"}],
            "one.c unit loses ir, configured_assembly={}": [{**stub, "configured_assembly": {}}],
            "one.c unit loses ir, identity capture_policy": [{**stub, "capture_policy": IDENTITY_POLICY}],
            "extra unit reuses the two.cpp unit id, representation=llvm": [victim, {**reuse, "representation": "llvm"}],
            "extra unit reuses the two.cpp unit id, no key": [victim, reuse],
        }
        out["edits"] = {}
        for name, units in edits.items():
            edited = copy.deepcopy(event)
            edited["units"] = units
            path.write_text(json.dumps(edited, sort_keys=True, indent=2) + "\n")
            try:
                out["edits"][name] = session.rebuild_and_verify()
            finally:
                path.write_bytes(original)
        out["control_restored"] = session.rebuild_and_verify()
    finally:
        session.close()
    return out


def owner(worker, worker_path, repo_root):
    out = {}
    for variant in ("stub with no key, event sorts last", "stub with no key, event sorts first",
                    "stub with representation=llvm, event sorts last", "added event with no units, sorts last"):
        session = Session(worker, worker_path, repo_root, "omit-cold")
        try:
            path, event = session.event_for("extra.c")
            victim = event["units"][0]
            session.names[victim["id"]] = "<extra.c unit>"
            row = {"unedited": {"capture_exit": session.result.returncode,
                                "capture_complete": session.report["capture_complete"],
                                "issues": session.issues(session.report)}}
            added = copy.deepcopy(event)
            added["id"] = "f" * 32
            for key in ("outputs", "link_inputs", "native_tool_invocation_ids"):
                if key in added:
                    added[key] = type(added[key])()
            stub = {key: value for key, value in victim.items() if key != "ir"}
            if "representation" in variant:
                stub["representation"] = "llvm"
            added["units"] = [] if "no units" in variant else [stub]
            name = ("0000" if "first" in variant else "zzzz") + "-added.json"
            (session.events / name).write_text(json.dumps(added, sort_keys=True, indent=2) + "\n")
            row["with_added_event"] = session.rebuild_and_verify()
            out[variant] = row
        finally:
            session.close()
    return out


def main(argv):
    worker_path, repo_root, label = Path(argv[1]).resolve(), Path(argv[2]).resolve(), argv[3]
    raw = worker_path.read_bytes()
    worker = load_module(worker_path, "worker_under_experiment")
    result = {"worker": {"label": label, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
              "synthetic": synthetic(worker),
              "journal_units": journal_units(worker, worker_path, repo_root),
              "owner": owner(worker, worker_path, repo_root)}
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
