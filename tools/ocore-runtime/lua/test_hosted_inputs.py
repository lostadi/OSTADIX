"""Reject altered hosted Lua reports without executing their binaries."""
import argparse
from copy import deepcopy
import importlib.util
from pathlib import Path
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("lua_linux", Path(__file__).with_name("compare_linux.py"))
lua = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lua)


def controls(path, name):
    report_pin = lua.pin(path)
    report = lua.read_json(report_pin)
    spec = lua.linux.check_catalog(report, lua.read_json(report["profile"]))[name]
    tools = report["tools_before"]
    lua.inputs(report_pin, spec, tools)
    count = 0

    def reject(label, mutate):
        nonlocal count
        candidate = deepcopy(report)
        row, = [t for t in candidate["targets"] if t["id"] == name]
        stages = {s["name"]: s for s in row["stages"]}
        archive, = stages["original_archive_membership"]["evidence"]["archives"]
        mutate(row, stages, archive)

        def read(item):
            return candidate if item == report_pin else lua.read_json(item)

        with patch.object(lua.linux.hosted, "read_json", read):
            try:
                lua.inputs(report_pin, spec, tools)
            except lua.check.Unmet:
                count += 1
                return
        raise AssertionError(f"accepted {label}")

    reject("crossed target", lambda r, s, a: r.update(requested_target="wrong-target"))
    reject("unverified identity", lambda r, s, a: s["pinned_source_and_recipe_identity"].update(status="RED"))
    reject("unadmitted capture", lambda r, s, a: s["independent_capture_admission"].update(status="RED"))
    reject("crossed source receipt", lambda r, s, a: r.update(source_receipt=r["capture"]))
    reject("missing unit", lambda r, s, a: r["units"].pop())
    reject("wrong archive", lambda r, s, a: a.update(output=r["capture"]))
    reject("unproven extraction", lambda r, s, a: a.update(extraction_verified=True))
    reject("reordered members", lambda r, s, a: a["members"].reverse())
    reject("omitted cold member", lambda r, s, a: a["members"].remove(
        next(m for m in a["members"] if m["archive_member"]["member"] == "ltests.o")))
    reject("crossed object", lambda r, s, a: r["units"][0].update(
        fresh_owned_diagnostic_object=r["units"][1]["fresh_owned_diagnostic_object"]))
    print(f"{name}: verified 34 inputs and rejected {count} altered reports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--target-id", choices=lua.linux.ROUTES, required=True)
    args = parser.parse_args()
    controls(args.report, args.target_id)
