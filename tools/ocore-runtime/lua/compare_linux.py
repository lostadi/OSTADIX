#!/usr/bin/env python3
"""Exercise all original Lua objects against trusted hosted Linux providers.

This diagnostic explicitly links every emitted object, including ldo.o. It
requires independent body verification but cannot grant provider admission,
archive extraction, runtime acceptance or native execution qualification.
"""
import argparse
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("hosted_linux", ROOT / "c-compiler/compare_linux.py")
linux = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(linux)
check, pin, require = linux.check, linux.pin, linux.require
read_json = linux.hosted.read_json
PROFILE = ROOT / "acceptance/lua.profile.json"
REVISION = "0b29f408433e92953cc72b1d3e06c7ac8139e439"

# Expectations are independent of either executable. No path, time, locale or
# floating-point text normalization. The last field marks a required jump.
CASES = {
    "compile": ('local f=assert(load("return function(x) return x*x end"))(); '
                'print(_VERSION,assert(load(string.dump(f,true)))(9))', 0, b"Lua 5.5\t81\n", b"", False),
    "collect": ('local t={} for i=1,4096 do t[i]="k"..i end collectgarbage("collect"); '
                'print(#t,t[1],t[4096])', 0, b"4096\tk1\tk4096\n", b"", False),
    "pack": ('io.write(string.pack(">fd",1.5,-0.0),string.pack("<df",-2.25,0.5))',
             0, bytes.fromhex("3fc00000 8000000000000000 00000000000002c0 0000003f"), b"", False),
    "coroutine": ('local c=coroutine.create(function() coroutine.yield(42); return 19 end); '
                  'print(coroutine.resume(c));print(coroutine.resume(c))',
                  0, b"true\t42\ntrue\t19\n", b"", True),
    "protected": ('print(pcall(function() error("jump",0) end))', 0, b"false\tjump\n", b"", True),
    "nested": ('local function f(n) if n==0 then error("deep",0) end return 1+f(n-1) end '
               'print(xpcall(f,function(s) return s.."!" end,32))', 0, b"false\tdeep!\n", b"", True),
    "close": ('local t={__close=function() print("closed") end}; print(pcall(function() '
              'local x <close> = setmetatable({},t); error("bye",0) end))',
              0, b"closed\nfalse\tbye\n", b"", True),
    "exit": ('io.stderr:write("intentional exit\\n");os.exit(37)', 37, b"", b"intentional exit\n", False),
}
BROKEN = b"""#include <setjmp.h>
#include <stdlib.h>
_Noreturn void __wrap__longjmp(jmp_buf env, int n) {
    (void)env;
    (void)n;
    _Exit(76);
}
"""


def inputs(report_pin, target, tools):
    report, spec, row, generated, capture, inventory, evidence_for = linux.hosted.validated_capture(
        report_pin, PROFILE, REVISION, target["id"])
    require(spec == target and tools == report["tools_before"], "crossed target or tools")
    require(row.get("lowering") == pin(generated / "lowered/coverage.json")
            == read_json(row["source_receipt"])["lowering_receipt"], "lowering pin differs")
    coverage = read_json(row["lowering"])
    require(coverage.get("schema") == "ocore-runtime-lowering-v1", "unexpected lowering schema")
    check.check_selected_units(capture, coverage)
    check.check_recipe_partition(read_json(evidence_for("pinned_source_and_recipe_identity")["recipe"]),
                                 capture, inventory)
    ids = capture["lowering_unit_ids"]
    require(coverage["requested_target"] == target["target"] and coverage["output_kind"] == "obj"
            and len(ids) == 34 and ids == [u["id"] for u in capture["units"]]
            and ids == [u["id"] for u in coverage["units"]], "incomplete original Lua units")
    selection = evidence_for("complete_original_unit_selection")
    require(selection["capture"] == row["capture"] and selection["required_units"] == 34, "incomplete selection")
    proof = check.checked_original_bodies({"status": "GREEN", "evidence": selection}, row["units"], ids)
    require(proof == evidence_for("independently_verified_original_bodies"), "body receipt differs")
    checker_pin = report["isa_inputs_before"][str(check.OBJECT_ROUTING)]
    archives = check.check_reference_archives(capture, inventory, target, generated / "build", tools, checker_pin)
    require(check.exact_json(archives) == check.exact_json(evidence_for("original_archive_membership")),
            "archive evidence differs")
    archive, = archives["archives"]
    check.checked(archive["output"])
    members = archive["members"]
    require(len(members) == 33 and len({m["unit"] for m in members}) == 33, "archive inventory differs")
    route = check.routing_checker(checker_pin)
    objects = {}
    for i, (unit, native, evidence) in enumerate(zip(capture["units"], coverage["units"], row["units"], strict=True)):
        name = Path(check.checked(unit["source"])["path"]).name
        check.check_lowering_result(native)
        if not native["lowered"]:
            require(name == "ldo.c" and native["failure"] == (
                        "returns_twice symbol closure requires verified cross-module control effects "
                        "and original jump-provider compatibility; closure is not admitted")
                    and evidence["lowering_failure"] == native["failure"], "unexpected lowering failure")
        require((evidence["status"] == "GREEN") == native["lowered"], "contradictory unit status")
        action, = [a for a in capture["invocations"] if any(u["id"] == unit["id"] for u in a.get("units", []))]
        snapshot = check.import_snapshot(generated, row["capture"], unit, i, action, native, coverage,
                                         tools["ocorec"], target, tools["llvm_library"])
        require(snapshot == evidence["import_snapshot"], "crossed source action")
        directory = generated / "lowered" / f"unit-{i:06d}"
        obj = directory / "module.o"
        require(native["emit_argv"] == route.emission_args(directory / "module.native-ir.json", target, obj),
                "unexpected object emission")
        folder = generated.parent / "independent" / hashlib.sha256(unit["id"].encode()).hexdigest()
        linux.hosted.verify_readmission(evidence, folder, snapshot, native["module"], report, target)
        fresh = folder / "diagnostic.o"
        objects[unit["id"]] = {"source": name, "object": route.compare_objects(
            obj, fresh, native["object"], evidence, target, check.check_diagnostic_object)}
    main, = set(ids) - {m["unit"] for m in members}
    ordered = [objects[main], *(objects[m["unit"]] for m in members)]
    require(["original-lua-" + Path(r["source"]).stem for r in ordered[1:] + ordered[:1]]
            == target["programs"][1]["required_units"], "source or member order differs")
    ref, = [p for p in evidence_for("original_source_and_build")["reference_outputs"]
            if Path(p["path"]) == generated / "build/lua"]
    require(ref in capture["runtime_output_membership"]["roots"], "missing reference root")
    return {"reference": check.checked(ref), "objects": ordered, "lowering_failures": proof["lowering_failures"]}


def run_lane(result, out, target, config):
    name = target["id"]
    _, arch, machine = linux.ROUTES[name]
    tools = config["tools"]
    directory = out / name
    directory.mkdir()
    lane = result["lanes"][name] = inputs(result["report"], target, tools)
    env = dict(linux.hosted.ENV, **config["environment"])
    compiler = check.checked(tools[target["frontend_tools"]["--native-runtime-cc"]])["path"]
    flags, prefix = [], []
    if machine != 62:
        settings = config["clang_targets"][name]
        flags = check.clang_target_flags(target, settings)
        loader = Path(settings["sysroot"]) / "usr" / (arch + "-linux-gnu")
        prefix = [check.checked(tools["qemu_" + arch])["path"]]
        if arch == "riscv64":
            prefix += ["-cpu", "rv64"]
        prefix += ["-L", loader]
    lane["execution"] = "native" if not prefix else "qemu-user"
    objects = [r["object"]["path"] for r in lane["objects"]]
    link = [compiler, *flags, "-pie", "-Wl,-z,text", "-Wl,-E", *objects, "-lm", "-ldl"]
    missing = linux.command(result, directory, "missing", [*link, "-Wl,--wrap=_setjmp", "-o", "missing"],
                            directory, env)
    require(missing["status"] != 0 and b"__wrap__setjmp" in check.pinned_isa_buffer(missing["stderr"])[1],
            "missing jump provider was not diagnosed")
    for key, extra in [("diagnostic", []), ("broken", [out / "broken.c", "-Wl,--wrap=_longjmp"])]:
        path = directory / ("lua-" + key)
        log = linux.command(result, directory, "link-" + key, [*link, *extra, "-o", path], directory, env)
        require(log["status"] == 0, f"{name} {key} link failed")
        lane[key] = pin(path)
    for kind in ("reference", "diagnostic", "broken"):
        binary = Path(lane[kind]["path"])
        require(linux.hosted.executable(binary, machine, require_dyn=True) == lane[kind]
                and not linux.copy_relocations(lane[kind], machine), "wrong PIE identity or COPY relocation")
    runs = lane["runs"] = {}
    for kind in ("reference", "diagnostic", "broken"):
        runs[kind] = {}
        for case, (script, code, stdout, stderr, jumps) in CASES.items():
            log = linux.command(result, directory, kind + "-" + case,
                                [*prefix, lane[kind]["path"], "-E", "-e", script], directory, linux.hosted.ENV)
            actual = (log["status"], *(check.pinned_isa_buffer(log[k])[1] for k in ("stdout", "stderr")))
            expected = (76, b"", b"") if kind == "broken" and jumps else (code, stdout, stderr)
            runs[kind][case] = {"match": actual == expected, "status": actual[0],
                                "stdout": log["stdout"]["sha256"], "stderr": log["stderr"]["sha256"]}
            if actual != expected:
                result["failures"].append(f"{name} {kind} {case}: defined outcome differs")
    for item in [lane["reference"], lane["diagnostic"], lane["broken"], *(r["object"] for r in lane["objects"])]:
        check.checked(item)


def compare(result, out):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63-1),
            "requires an x86-64 Linux host with QEMU user mode")
    report = read_json(result["report"])
    require(report["tools_stable"] is True and report["isa_inputs_stable"] is True and report["finished_epoch"]
            and report["profile"] == pin(PROFILE), "requires a finalized Lua report")
    targets = linux.check_catalog(report, read_json(report["profile"]))
    require(len(report["targets"]) == len(targets) and {t["id"] for t in report["targets"]} == set(targets),
            "unexpected target inventory")
    result["host"] = {"isa": platform.machine(), "kernel": platform.release(),
                      "cpu": next(line.partition(":")[2].strip() for line in
                                  Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name"))}
    config = read_json(report["toolchain"])
    require(config["tools"] == report["tools_before"] and set(config["environment"]) <= {"PATH", "LD_LIBRARY_PATH"},
            "wrong toolchain or environment")
    result["tools"] = config["tools"]
    path = config["environment"]["PATH"]
    require(pin(shutil.which("ld.lld", path=path)) == result["tools"]["lld"], "wrong LLD")
    result["host_tools"] = {k: pin(Path(shutil.which(k, path=path)).resolve()) for k in ("ld", "git")}
    result["sysroot"] = linux.linux.verify_sysroot(config)
    result["helpers"] = [pin(p) for p in (__file__, linux.__file__, linux.linux.__file__, linux.hosted.__file__,
                                          check.__file__, check.OBJECT_ROUTING, linux.isa.__file__)]
    (out / "broken.c").write_bytes(BROKEN)
    result["negative_provider"] = pin(out / "broken.c")
    for item in result["tools"].values():
        check.checked(item)
    for name, target in targets.items():
        try:
            run_lane(result, out, target, config)
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    for left, right in itertools.combinations(targets, 2):
        a, b = (result["lanes"].get(k, {}).get("runs", {}).get("diagnostic", {}) for k in (left, right))
        match = a == b and a.keys() == CASES.keys() and all(v["match"] for v in a.values())
        result["pairs"].append({"left": left, "right": right, "match": match})
        if not match:
            result["failures"].append(f"missing or differing diagnostic observations for {left} and {right}")
    for item in [*result["tools"].values(), *result["host_tools"].values(), *result["helpers"],
                 result["negative_provider"], result["report"], report["profile"], report["toolchain"]]:
        check.checked(item)
    linux.linux.verify_sysroot(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = {"schema": "ostadix.lua-hosted-diagnostic/v1", "status": "FAILED", "report": pin(args.report),
              "commands": [], "lanes": {}, "pairs": [], "failures": [], "runtime_accepted": False,
              "native_execution_qualified": False, "provider_closure": False, "all_isa_identity_qualified": False}
    try:
        compare(result, out)
        if not result["failures"]:
            result["status"] = "HOSTED_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "HOSTED_MATCH")


if __name__ == "__main__":
    sys.exit(main())
