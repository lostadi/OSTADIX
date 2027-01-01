#!/usr/bin/env python3
"""Compile the original glibc signal/sighold.c action from each trusted build.

Copies of the configured builds run the original Make commands.
The separate olangc recipe uses Clang with the static Linux TLS profile
and the original early strtod declarations on the two cross targets.
Requires Linux x86-64, bubblewrap, Make, GNU readelf and the original SDKs.
No target execution or link. Exit 1 means BLOCKED. Use glibc-sighold-trace
only if all three targets report STACK_GUARD_BLOCKED in sighold.json.
IMPORT_BLOCKED lacks a diagnostic object. Exit 2 indicates an output,
build or evidence error.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import sys

spec = importlib.util.spec_from_file_location("inputs", Path(__file__).with_name("check_sighold_inputs.py"))
inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inputs)
jump, p, trace = inputs.jump, inputs.p, inputs.trace
pin, checked, read, require, expect, exact = jump.pin, jump.checked, jump.read, jump.require, jump.expect, jump.exact


def readmit(record, target, config, base, gcc, *, check=inputs):
    folder = base / ("readmit-" + check.ACTION.name)
    folder.mkdir()
    profile = p.provider_target(target, None)
    profile["import_profiles"] = {"--tls-profile": jump.TLS}
    profile["native_target"]["tls_profile"] = jump.TLS.replace("-", "_")
    if check.ACTION.syscall_profile:
        profile["import_profiles"]["--linux-syscall-profile"] = check.ACTION.syscall_profile
        profile["native_target"].update(strict_fp_profile="integer_linux_syscall_v1",
                                        linux_syscall_profile=check.ACTION.syscall_profile.replace("-", "_"))
    library = p.imp.load(checked(config["tools"]["inventory_helper"]))
    record["commands"] = []
    runner = p.imp.Replay(record, folder, config, library)
    receipt = record["readmission"] = p.check.Runner.readmit_unit(
        runner, record["clang"], record["claimed_module"], profile, folder)
    expect(receipt, status="GREEN", complete_olangc_artifact=False, **p.provider_proof(runner, profile))
    arch = p.linux.ROUTES[target["id"]][1]
    record["symbol_evidence"] = {}
    for key, item in inputs.objects(record, gcc).items():
        text = p.elf_table(runner, "symbols-" + key, checked(item), "-s")
        record["symbol_evidence"][key] = check.symbols(text, arch, key)
    record["interface"] = check.contract(read(record["claimed_module"]), arch)
    if check.ACTION.syscall_profile:
        record["external_relocations"] = check.references(inputs.objects(record, gcc), arch)


def run_lane(lane, base, roots, original, selected, target, held, config, package, *, check=inputs):
    profile = check.ACTION
    host = target["id"] == jump.lock.KEY
    source, build, _, _ = roots
    lane["files"] = jump.copy_package(package, original, base / "packages")
    lane["gcc_tools"] = {key: held[key] for key in ("producer", "frontend", "assembler")}
    mirror = base / "configured"
    shutil.copytree(build, mirror, symlinks=True)
    require(jump.lock.tree(build) == jump.lock.tree(mirror), "changed private build")
    for label, argv in inputs.make_steps(roots, base, host, spec=profile):
        row = p.linux.command(lane, base, label, argv, base, held["environment"])
        expect(row, status=0)
    lane.update(inputs.gcc_action(lane, base, target, roots, held["environment"], selected, spec=profile))
    if not host:
        data, _ = jump.early_strtod(source, read(pin(jump.EARLY_MANIFEST)))
        path = base / "declarations/hidden.h"
        path.parent.mkdir()
        with path.open("xb") as header:
            header.write(data)
    gcc = lane["gcc"][profile.name]
    recipe = inputs.recipe(gcc, roots, base, target, config, package, spec=profile)
    file = base / "recipe.json"
    file.write_text(json.dumps(recipe, indent=2) + "\n")
    lane["recipe"] = pin(file)
    runner = p.imp.Replay(lane, base, config, None)
    row = runner.command(jump.compiler_command(base, target, config, recipe, static_tls=True) + profile.flags, base, "compile")
    checked(lane["recipe"])
    expect(row, status=1)
    fields, unit, coverage = inputs.capture(lane, base, target, roots, package, selected, config, spec=profile)
    lane.update(fields, units={profile.name: unit})
    if unit["status"] == inputs.IMPORT:
        lane["status"] = inputs.IMPORT
    else:
        readmit(unit, target, config, base, gcc, check=check)
        check.diagnostic(unit, coverage, target, lane["capture"], base, config, gcc)
        lane["status"] = profile.blocked


def observe(out, directory, archives, *, check=inputs):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires Linux x86-64")
    context = jump.inputs.setup(checked(out["provider"]))
    config = read(out["toolchain"])
    jump.lock.toolchain(config, context["config"])
    jump.lock.catalog(out, directory, context, config)
    for target in context["targets"].values():
        for role in target["frontend_tools"].values():
            expect(config["tools"], **{role: context["config"]["tools"][role]})
    out["helpers"] = inputs.helpers(spec=check.ACTION)
    manifests, packages = inputs.manifests(out, spec=check.ACTION)
    earlier = {}
    for key, target in context["targets"].items():
        base = directory / key
        lane = out["lanes"][key] = dict(status="FAILED", commands=[])
        try:
            base.mkdir(mode=0o700)
            held = earlier[key] = jump.inputs.lane(context, key)
            kind = "host" if key == jump.lock.KEY else "cross"
            roots = inputs.roots(held, context["base"], config, key)
            run_lane(lane, base, roots, archives[kind], manifests[key], target, held, config, packages[kind], check=check)
        except Exception as error:
            lane["status"] = "FAILED"
            out["failures"].append(f"{key}: {type(error).__name__}: {error}")
    fresh = jump.inputs.setup(checked(out["provider"]))
    for key, lane in out["lanes"].items():
        try:
            p.gcc.recheck_logs(lane["commands"])
            if key in earlier:
                require(exact(jump.inputs.lane(fresh, key)) == exact(earlier[key]), "changed original inputs")
                if lane["status"] != "FAILED":
                    jump.recheck(lane, directory / key, earlier[key])
                    for unit in lane["units"].values():
                        checked(unit["reference_object"])
                    if "early_declaration" in lane:
                        extra = lane["early_declaration"]
                        for item in (extra["generated"], *extra["inputs"].values(), *extra["captured_inputs"].values()):
                            checked(item)
        except Exception as error:
            lane["status"] = "FAILED"
            out["failures"].append(f"{key}: {type(error).__name__}: {error}")
    for item in (out["manifest"], out["packages"], out["early_manifest"], out["source_registry"], out["toolchain"],
                 *out["helpers"], *config["tools"].values()):
        checked(item)
    p.gcc.recheck_logs(out["commands"])
    if not out["failures"]:
        out["status"] = "BLOCKED"


def main(check=inputs, description=__doc__):
    report_name = check.ACTION.label + ".json"
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    for flag, detail in (
        ("--provider", "trusted provider.json from probe_cxa_atexit.py"),
        ("--tools", "matching toolchain JSON from prepare_linux_tools.py"),
        ("--host-archives", "directory of pinned host glibc source packages"),
        ("--cross-archives", "directory of pinned cross glibc source packages"),
        ("--output", f"unused output directory for {report_name} and artifacts"),
    ):
        parser.add_argument(flag, type=Path, required=True, help=detail)
    args = parser.parse_args()
    try:
        args.output.mkdir(mode=0o700, parents=True)
        directory = args.output.resolve(strict=True)
    except OSError as exc:
        print(f"cannot create a new output directory at {str(args.output)!r}: {exc.strerror}. "
              "Choose an unused --output path in a writable directory.", file=sys.stderr)
        return 2
    out = dict(schema=check.ACTION.profile, status="FAILED", commands=[], lanes={}, failures=[],
               selected_units_readmitted=False, tls_profile=jump.TLS, **jump.LIMITS)
    if check.ACTION.syscall_profile:
        out["linux_syscall_profile"] = check.ACTION.syscall_profile
    try:
        out.update(provider=pin(args.provider), toolchain=pin(args.tools), manifest=pin(check.ACTION.manifest),
                   early_manifest=pin(jump.EARLY_MANIFEST), packages=pin(jump.MANIFEST))
        observe(out, directory, dict(host=args.host_archives, cross=args.cross_archives), check=check)
    except Exception as error:
        out["failures"].append(f"{type(error).__name__}: {error}")
    report = directory / report_name
    report.write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(report), status=out["status"], failures=out["failures"],
                          selected_units_readmitted=False, lanes={k: v["status"] for k, v in out["lanes"].items()})))
    return 2 if out["failures"] else 1


if __name__ == "__main__":
    sys.exit(main())
