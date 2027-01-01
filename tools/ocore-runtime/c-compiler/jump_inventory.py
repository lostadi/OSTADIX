#!/usr/bin/env python3
"""Check the compiler journal against selected shared glibc Make actions."""
import argparse
import hashlib
import json
import re
from pathlib import Path


UNITS = ("sigjmp", "longjmp")
SIGNAL = "sigprocmask"
GROUP = (*UNITS, SIGNAL)
GROUP_NAME = "glibc-shared-jump-signal-actions-"
ERRNO = "errno"
WITH_ERRNO = (*UNITS, ERRNO, SIGNAL)
ERRNO_GROUP = "glibc-shared-jump-errno-actions-"
UNWIND = "jmp-unwind"
WITH_UNWIND = (*UNITS, UNWIND, ERRNO, SIGNAL)
UNWIND_GROUP = "glibc-shared-jump-unwind-actions-"
CLEANUP = "pthread_cleanup_upto"
WITH_CLEANUP = (*WITH_UNWIND, CLEANUP)
CLEANUP_GROUP = "glibc-shared-jump-cleanup-actions-"


def folder(name):
    return {SIGNAL: "signal", ERRNO: "csu", CLEANUP: "nptl"}.get(name, "setjmp")


def actions(recipe):
    name = recipe.get("name", "")
    if name.startswith(CLEANUP_GROUP):
        return WITH_CLEANUP
    if name.startswith(UNWIND_GROUP):
        return WITH_UNWIND
    if name.startswith(ERRNO_GROUP):
        return WITH_ERRNO
    return GROUP if name.startswith(GROUP_NAME) else UNITS


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(path):
    check(path.resolve(strict=True) == path and path.is_file(), f"redirected or missing {path}")
    return dict(path=str(path), bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def journal(recipe, source, build, events, *, stopped_at=None):
    names = actions(recipe)
    expected = recipe["coverage"]["required_units"]
    if stopped_at is not None:
        check((names, stopped_at) in ((WITH_ERRNO, ERRNO), (WITH_UNWIND, UNWIND), (WITH_CLEANUP, UNWIND))
              and [r["id"] for r in expected] == list(names), "changed required action list")
        commands = recipe["commands"]
        check(len(commands) > len(names), "missing later required action")
        count = names.index(stopped_at) + 1
        for index, name in enumerate(names[count:], count + 1):
            step, subdir = "build-" + name, folder(name)
            src = {ERRNO: "csu/errno.c", SIGNAL: "sysdeps/unix/sysv/linux/sigprocmask.c",
                   CLEANUP: "nptl/pthread_cleanup_upto.c"}[name]
            spelling = "../" + src if name == SIGNAL else name + ".c"
            check(expected[index - 1] == dict(id=name, source=src, kind="clang", role="runtime", build_step=step),
                  "changed unattempted source rule")
            command = commands[index]
            argv = command.get("argv", [])
            output = "{build}/" + subdir + "/" + name + ".os"
            check(command.get("name") == step and command.get("cwd") == "{source}/" + subdir
                  and argv[:1] == ["{cc}"] and spelling in argv and "-c" in argv
                  and any(pair == ("-o", output) for pair in zip(argv, argv[1:])),
                  "changed unattempted command")
        expected, names = expected[:count], names[:count]
    check(len(expected) == len(events) == len(names), "missing or extra shared action")
    check(len({event["id"] for event in events}) == len(names), "duplicate compiler invocation")
    for index, (name, rule) in enumerate(zip(names, expected), 1):
        step = "build-" + name
        check(rule == dict(id=name, kind="clang", source=rule["source"], role="runtime", build_step=step)
              and recipe["commands"][index]["name"] == step, "wrong shared action")
        event, = [e for e in events if e["build_step"] == dict(index=index, name=step)]
        argv = [s.format(source=source, build=build) for s in recipe["commands"][index]["argv"][1:]]
        check(type(event["build_step"]["index"]) is int and re.fullmatch("[0-9a-f]{32}", event["id"])
              and event["translation_required"] is True and event["driver_kind"] == "clang"
              and event["state"] == "finished" and event["classification"] == "compile" and event["kind"] == "clang"
              and type(event["exit_code"]) is int and event["capture_errors"] == []
              and event["argv"] == event["expanded_argv"] == argv and event["cwd"] == str(source / folder(name)),
              "changed compiler invocation")
        src = pin(source / rule["source"])
        check(event["sources"] == [src] and event["producer"] == "clang-llvm-v1"
              and event["compiler"] == event["frontend"]["invoked_path"], "wrong source or producer")
        yield name, rule, event, src


def completed(name, event, src, build):
    check(event["exit_code"] == 0, "failed compiler invocation")
    unit, = event["units"]
    check(unit["source"] == src and src in unit["dependencies"]
          and unit["id"] == event["id"] + ":0" and unit["kind"] == "clang"
          and event["producer"] == unit["producer"]
          and event["compiler"] == unit["replay_argv"][0]
          and type(unit["replay_exit_code"]) is int and unit["replay_exit_code"] == 0,
          "wrong source or failed LLVM capture")
    obj = pin(build / folder(name) / (name + ".os"))
    output, = event["outputs"]
    check(all(output[k] == v for k, v in obj.items()), "changed shared object")
    return obj


def inventory(recipe, source, build, events):
    outputs, units = [], []
    for name, rule, event, src in journal(recipe, source, build, events):
        obj = completed(name, event, src, build)
        units.append(dict(rule, id="original-" + name))
        outputs.append(obj)
    return dict(schema="ocore-runtime-unit-inventory-v1", complete=True,
                scope={UNITS: "two", GROUP: "three", WITH_ERRNO: "four", WITH_UNWIND: "five",
                       WITH_CLEANUP: "six"}[actions(recipe)]
                      + " selected glibc shared C actions, excluding assembly and dependency closure",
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
