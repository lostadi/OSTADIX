#!/usr/bin/env python3
"""Check the compiler journal against two selected shared glibc Make actions."""
import argparse
import hashlib
import json
import re
from pathlib import Path


UNITS = ("sigjmp", "longjmp")


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(path):
    check(path.resolve(strict=True) == path and path.is_file(), f"redirected or missing {path}")
    return dict(path=str(path), bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def inventory(recipe, source, build, events):
    expected = recipe["coverage"]["required_units"]
    check(len(expected) == len(events) == len(UNITS), "missing or extra shared action")
    check(len({event["id"] for event in events}) == len(UNITS), "duplicate compiler invocation")
    outputs, units = [], []
    for index, (name, rule) in enumerate(zip(UNITS, expected), 1):
        step = "build-" + name
        check(rule == dict(id=name, kind="clang", source=rule["source"], role="runtime", build_step=step)
              and recipe["commands"][index]["name"] == step, "wrong shared action")
        event, = [e for e in events if e["build_step"] == dict(index=index, name=step)]
        argv = [s.format(source=source, build=build) for s in recipe["commands"][index]["argv"][1:]]
        check(type(event["build_step"]["index"]) is int and re.fullmatch("[0-9a-f]{32}", event["id"])
              and event["translation_required"] is True and event["driver_kind"] == "clang"
              and event["state"] == "finished" and event["classification"] == "compile" and event["kind"] == "clang"
              and type(event["exit_code"]) is int and event["exit_code"] == 0 and event["capture_errors"] == []
              and event["argv"] == event["expanded_argv"] == argv and event["cwd"] == str(source / "setjmp"),
              "changed compiler invocation")
        unit, = event["units"]
        src = pin(source / rule["source"])
        check(event["sources"] == [src] and unit["source"] == src and src in unit["dependencies"]
              and unit["id"] == event["id"] + ":0" and unit["kind"] == "clang"
              and event["producer"] == unit["producer"] == "clang-llvm-v1"
              and event["compiler"] == event["frontend"]["invoked_path"] == unit["replay_argv"][0]
              and type(unit["replay_exit_code"]) is int and unit["replay_exit_code"] == 0,
              "wrong source or failed LLVM capture")
        obj = pin(build / "setjmp" / (name + ".os"))
        output, = event["outputs"]
        check(all(output[k] == v for k, v in obj.items()), "changed shared object")
        units.append(dict(rule, id="original-" + name))
        outputs.append(obj)
    return dict(schema="ocore-runtime-unit-inventory-v1", complete=True,
                scope="two selected glibc shared C actions, excluding assembly and dependency closure",
                units=units, runtime_outputs=outputs, non_lowering_units=[])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("recipe", type=Path)
    parser.add_argument("source", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("capture", type=Path)
    args = parser.parse_args()
    recipe = json.loads(args.recipe.read_bytes())
    check(recipe["source_inventory_helper"] == pin(Path(__file__).resolve()), "inventory helper differs")
    events = [json.loads(path.read_bytes()) for path in (args.capture / "events").glob("*.json")]
    result = inventory(recipe, args.source, args.build, events)
    with (args.build / "unit-inventory.json").open("x") as out:
        json.dump(result, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
