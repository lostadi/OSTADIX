"""Find the original x86-64 musl memcpy event in a trusted static capture.

Lookup reads files only. A measured SHA-256 detects later changes when you
keep it separately. It cannot establish where the capture came from.
The Rust model and original native reference have different workloads.
Neither runs a lowered implementation.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


KIT = Path(__file__).resolve().parent
ROOT = KIT.parents[2]
SOURCE = "src/string/x86_64/memcpy.s"
OBJECT = "obj/src/string/x86_64/memcpy.lo"
SOURCE_SHA = "790bdd75f7736c83ed7a21f8813b20454ead1ccfc49e806a88692d2a471024eb"
OBJECT_SHA = "4524681fac9d6f73046ee991b0cb39e5d1384c2302ce97ebd61a39164df33a22"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def distinct(fields):
    row = dict(fields)
    require(len(row) == len(fields), "duplicate JSON field")
    return row


def verify_file(path, record, digest):
    require(path.is_file() and path.resolve() == path and record["path"] == str(path),
            f"missing or changed original path {path}")
    data = path.read_bytes()
    require(type(record["bytes"]) is int and record["bytes"] == len(data)
            and record["sha256"] == hashlib.sha256(data).hexdigest() == digest,
            f"expected the pinned original bytes of {path}")


def lookup(lane, expected=None):
    build = lane.resolve() / "build"
    inventory = json.loads((build / "unit-inventory.json").read_bytes(), object_pairs_hook=distinct)
    require(inventory["schema"] == "ocore-runtime-unit-inventory-v1" and inventory["complete"] is True,
            "need a complete musl build inventory")
    rows = [row for row in inventory["units"] if row["source"] == SOURCE]
    require(len(rows) == 1, f"expected one {SOURCE} entry in the x86_64 lane, found {len(rows)}")
    unit = rows[0]
    require(sum(other["id"] == unit["id"] for other in inventory["units"]) == 1, "duplicate memcpy unit ID")
    plans = [p for p in inventory["original_source_units"] if p["id"] == unit["id"]]
    observed = [o for o in inventory["observed_frontend_invocations"] if o["entry"] == unit["id"]]
    require(len(plans) == len(observed) == 1, "expected one original memcpy action and observation")
    plan, observation = plans[0], observed[0]
    event_id = observation["event"]
    require(re.fullmatch("[0-9a-f]{32}", event_id) and unit["invocation_ids"] == [event_id],
            "expected one matching capture event ID")
    path = build.parent / "capture/events" / (event_id + ".json")
    require(path.is_file() and path.resolve() == path, f"missing or changed event path {path}")
    raw = path.read_bytes()
    measured = hashlib.sha256(raw).hexdigest()
    require(expected is None or measured == expected, "event SHA-256 differs from --event-sha256")
    event = json.loads(raw, object_pairs_hook=distinct)
    source = Path(plan["source"]["path"])
    obj = build / OBJECT
    args = plan["argv"]
    require(unit["role"] == "runtime-libc-startup-or-compiler-helper"
            and unit["kind"] == event["kind"] == "clang" and plan["source_kind"] == "assembly"
            and event["classification"] == "compile" and event["translation_required"] is True
            and event["producer"] == "clang-llvm-v1" and event["id"] == event_id
            and unit["build_step"] == event["build_step"]["name"] == "build-original-libc"
            and event["state"] == "finished" and type(event["exit_code"]) is int
            and type(observation["exit_code"]) is int and event["exit_code"] == observation["exit_code"] == 0,
            "expected a successful original Clang compile")
    require(source.is_absolute() and source.parts[-4:] == Path(SOURCE).parts
            and event["sources"] == [plan["source"]] and plan["output"] == str(obj)
            and event["cwd"] == plan["directory"] == str(build)
            and isinstance(args, list) and all(isinstance(s, str) for s in args) and len(args) >= 5
            and event["argv"] == event["expanded_argv"] == args
            and args[0] == "--target=x86_64-unknown-linux-musl" and args[-4:] == ["-c", "-o", OBJECT, str(source)]
            and isinstance(event["outputs"], list) and len(event["outputs"]) == 1
            and event["outputs"] == observation["native_outputs"],
            "memcpy source, target, command or output differs from the original plan")
    verify_file(source, plan["source"], SOURCE_SHA)
    verify_file(obj, event["outputs"][0], OBJECT_SHA)
    return dict(status="EVENT_FOUND", event=str(path), event_sha256=measured, compared_with_prior=expected is not None,
                source=str(source), object=str(obj), lowered_execution=False)


def run_check(row, model):
    env = os.environ.copy()
    for key in ("source", "object", "event", "event_sha256"):
        env["OCORE_MUSL_MEMCPY_" + key.upper()] = row[key]
    if model:
        env.pop("RUST_TEST_NOCAPTURE", None)
        command = ["cargo", "test", "--locked", "-p", "ostadix-api", "--lib", "string_moves::",
                   "--", "--include-ignored", "--format", "pretty", "--color", "never"]
    else:
        command = ["bash", str(KIT / "check_memcpy_reference.sh")]
    result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True)
    sys.stderr.write(result.stdout)
    require(result.returncode == 0, f"{command[0]} exited with status {result.returncode}")
    if model:
        prefix = "test ocore::native_machine_lift_x86_64::tests::string_moves::"
        tests = [line for line in result.stdout.splitlines() if line.startswith(prefix) and line.endswith(" ... ok")]
        require(len(tests) == len(set(tests)) == 7 and prefix + "original_musl_x86_memcpy ... ok" in tests
                and "test result: ok. 7 passed; 0 failed; 0 ignored;" in result.stdout,
                "expected seven passing string-move tests including original_musl_x86_memcpy")
        row.update(status="MODEL_PASSED", tests_passed=len(tests))
    else:
        exits = [line for line in result.stdout.splitlines() if line.startswith("BAD=")]
        require(exits == [f"BAD={i} exit={v}" for i, v in enumerate((0, 11, 12, 13, 14))],
                "missing or incorrect native reference exits")
        row.update(status="REFERENCE_PASSED", cases=69632, error_controls=4)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lane", type=Path, required=True, help="x86_64 directory containing build and capture")
    parser.add_argument("--event-sha256", metavar="DIGEST", help="optional earlier event SHA-256 to compare before testing")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--model", action="store_true", help="use Cargo and Rust 1.97.1 to build and run seven model tests")
    actions.add_argument("--reference", action="store_true", help="build and run temporary original-object probes on native "
                         "x86-64 Linux with Bash, GNU coreutils, Clang and LLD 22.1.6 on PATH")
    args = parser.parse_args()
    try:
        row = lookup(args.lane, args.event_sha256)
        if args.model or args.reference:
            run_check(row, args.model)
        print(json.dumps(row))
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        parser.exit(1, f"musl-memcpy failed: {error}\n")


if __name__ == "__main__":
    main()
