#!/usr/bin/env python3
"""Account for the sole original nptl/pthread_sigmask.os action and its LLVM replay."""

import argparse
import hashlib
import json
from pathlib import Path
import re


RULE = dict(kind="clang", source="nptl/pthread_sigmask.c", role="runtime", build_step="build-pthread_sigmask")
OBJECT = "nptl/pthread_sigmask.os"


def pin(path):
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError("missing or redirected pthread_sigmask input")
    return dict(path=str(path), bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def inventory(recipe, source, build, events):
    event, = events
    unit, = event["units"]
    output, = event["outputs"]
    src, obj = pin(source / RULE["source"]), pin(build / OBJECT)
    command = recipe["commands"][1]
    expected = [s.format(source=source, build=build) for s in command["argv"][1:]]
    if not (recipe["coverage"]["required_units"] == [dict(RULE, id="pthread_sigmask")]
            and recipe["coverage"]["required_outputs"] == [OBJECT]
            and command["name"] == RULE["build_step"] and command["argv"][0] == "{cc}"
            and event["build_step"] == dict(name=RULE["build_step"], index=1)
            and type(event["build_step"]["index"]) is int and re.fullmatch("[0-9a-f]{32}", event["id"])
            and event["state"] == "finished" and event["translation_required"] is True
            and event["classification"] == "compile" and event["capture_errors"] == []
            and event["driver_kind"] == event["kind"] == unit["kind"] == "clang"
            and event["argv"] == event["expanded_argv"] == expected and event["cwd"] == str(source / "nptl")
            and event["sources"] == [src] and unit["source"] == src and src in unit["dependencies"]
            and event["producer"] == unit["producer"] == "clang-llvm-v1"
            and event["compiler"] == event["frontend"]["invoked_path"] == unit["replay_argv"][0]
            and unit["id"] == event["id"] + ":0" and all(output[k] == v for k, v in obj.items())
            and all(type(code) is int and code == 0 for code in (event["exit_code"], unit["replay_exit_code"]))):
        raise ValueError("changed original pthread_sigmask action or output")
    return dict(schema="ocore-runtime-unit-inventory-v1", complete=True,
                scope="one glibc shared pthread_sigmask action without provider closure",
                units=[dict(RULE, id="original-pthread_sigmask")], runtime_outputs=[obj], non_lowering_units=[])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("recipe", "source", "build", "capture"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    recipe = json.loads(args.recipe.read_bytes())
    if recipe["source_inventory_helper"] != pin(Path(__file__).resolve()):
        raise ValueError("changed pthread_sigmask inventory helper")
    events = [json.loads(path.read_bytes()) for path in (args.capture / "events").glob("*.json")]
    result = inventory(recipe, args.source, args.build, events)
    with (args.build / "unit-inventory.json").open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
