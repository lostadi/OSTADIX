#!/usr/bin/env python3
"""Trace retained glibc __cxa_atexit calls to the original nptl/lowlevellock.os build.

Use trusted local probe_cxa_atexit.py evidence with its unchanged checkout,
source and tool pins, Linux x86-64, bubblewrap and a fresh prepare_linux_tools.py
manifest. Requires the coherent RAM and raw Linux user syscall profiles for
the x86-64 diagnostic. No linkage, target execution or provider admission.
Exit 1 with an explicit blocker for each unprobed target, 2 for errors.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import sys


SPEC = importlib.util.spec_from_file_location("gcc_pipe_inputs", Path(__file__).with_name("gcc_pipe_inputs.py"))
inputs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inputs)
p = inputs.probe
pin, checked, read, require, exact = p.pin, p.checked, p.read, p.require, p.exact
tree = p.glibc.tree_identity
KEY = "x86_64-sysv"
SOURCE = "lowlevellock.c"
OBJECT = Path("nptl/lowlevellock.os")
# The lock unit adds exactly one system header to the consumer's host SDK.
STDARG = dict(path="/usr/lib/gcc/x86_64-linux-gnu/15/include/stdarg.h", bytes=4310,
              sha256="3014f1490722369be2ab7e10a3bd88a53435083fea5fc30fb8b6f87520684bb7")
# Ordered original actions and dependency paths. glibc.action_digest replaces
# build/source/SDK roots, while Clang outputs use the same markers as cxa.
ACTIONS = {
    "gcc": "d2721b825d5c669311c44cbe8edc09af32b5209544fca4308746b990efef7f06",
    "clang": "37e4c289e5d2b34cc050fa80552ef91855e1335425f7c74438d08c95809c0ce5",
}


def toolchain(config, original):
    """Only the new compiler and independent source reader supply new semantics."""
    tools = config["tools"]
    capture = checked(tools["capture_verifier"])
    require(config["schema"] == p.check.TOOL_SCHEMA
            and exact(config["environment"]) == exact(original["environment"])
            and exact(config["clang_targets"]) == exact(original["clang_targets"])
            and all(exact(tools[k]) == exact(original["tools"][k]) for k in ("llvm_library", "cc_x86_64"))
            and tools["capture_verifier"]["sha256"] == original["tools"]["capture_verifier"]["sha256"]
            and capture.parts[-2:] == ("scripts", "ocore_runtime_capture.py")
            and checked(tools["inventory_helper"]) == capture.parents[1] / "tests/ocore_llvm_source_inventory.py",
            "changed capture, parser, target, inventory location or environment")
    for key in ("ocorec", "llvm_library", "cc_x86_64"):
        checked(tools[key])


def system_headers(consumer, provider):
    def system(unit):
        return [item for item in unit["includes"] if Path(item["path"]).is_relative_to("/usr")]

    checked(STDARG)
    require(sorted(map(exact, system(provider))) == sorted(map(exact, [*system(consumer), STDARG])),
            "changed original system headers")


def action(stage, roots, mirror, argv, fields, depfile):
    source, build, sdk, sysroot = roots
    cwd, pins, logical = source / "nptl", [], []
    require(fields[1] == SOURCE, "wrong lock translation unit")
    for name in fields[1:]:
        path = Path(os.path.abspath(cwd / name))
        physical = mirror / path.relative_to(build) if path.is_relative_to(build) else path
        item = pin(physical)
        actual = Path(item["path"])
        require(any(actual.is_relative_to(root) for root in (source, mirror, sdk, sysroot)),
                "unexpected lock dependency")
        pins.append(item)
        upstream = build / actual.relative_to(mirror) if actual.is_relative_to(mirror) else actual
        logical.append(dict(item, path=str(upstream)))
    unit = dict(argv=argv, source=logical[0], includes=logical[1:])
    digest = p.glibc.action_digest({SOURCE: unit}, *roots)
    require(digest == ACTIONS[stage] and pins[0] == pin(cwd / SOURCE),
            "changed lock compiler action or ordered dependencies")
    return dict(action_sha256=digest, source=pins[0], includes=pins[1:], argv=argv,
                cwd=str(cwd), dependencies=pin(depfile))


def generated(build, mirror):
    """Make adds its subdirectory, two constant headers and their dependencies."""
    new = {OBJECT, OBJECT.with_suffix(".os.dt"), Path("nptl/multidir.mk")}
    new.update(Path(name + suffix) for name in ("descr-const", "unwindbuf") for suffix in (".h", ".h.d"))
    return generated_files(build, mirror, Path("nptl"), new)


def generated_files(build, mirror, subdirectory, new, *additional):
    """Check the exact private Make outputs and all unchanged configured inputs."""
    for name in additional:
        path = mirror / name
        require(path.is_dir() and path.resolve(strict=True) == path and not (build / name).exists(),
                "unexpected generated directory")
    for path in new:
        output = mirror / path
        require(output.resolve(strict=True) == output and output.stat().st_nlink == 1 and output.is_file()
                and not (build / path).exists(), "unexpected or linked Make output")
    original = {item.relative_to(build) for item in build.rglob("*")}
    require({item.relative_to(mirror) for item in mirror.rglob("*")} == original | new | {subdirectory, *additional},
            "unexpected generated inputs")
    for path in original:
        before, after = build / path, mirror / path
        if before.is_symlink():
            require(after.is_symlink() and os.readlink(before) == os.readlink(after), "changed build symlink")
        else:
            require(not after.is_symlink() and ((before.is_dir() and after.is_dir()) or
                    (before.is_file() and after.is_file() and before.read_bytes() == after.read_bytes())),
                    "changed original build input")
    return [pin(mirror / item) for item in sorted(new)]


def make(runner, held, roots, mirror, spec):
    d, lane = runner.directory, runner.lane
    source, build, _, _ = roots
    cwd, target, obj = source / "nptl", build / OBJECT, mirror / OBJECT
    lane["build_before"] = tree(build)
    shutil.copytree(build, mirror, symlinks=True)
    require(tree(mirror) == lane["build_before"] and not (mirror / "nptl").exists()
            and not (mirror / "nptl").is_symlink(), "expected an unused nptl target")
    # Reconstruct the validated shared libc Make sandbox; never run stored argv.
    args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--bind", mirror, build, "--unshare-net", "--chdir", build, "--",
            "/usr/bin/make", "-r", "-C", cwd, "objdir=" + str(build), target]
    log = p.linux.command(lane, d, "make", args, d, held["environment"])
    require(log["status"] == 0 and not log["stderr"]["bytes"] and obj.resolve(strict=True) == obj
            and obj.stat().st_nlink == 1, "lowlevellock Make failed or produced a linked output")
    lines = checked(log["stdout"]).read_text().splitlines()
    argv = p.one(shlex.split(line) for line in lines if f"-o {target} " in line)
    require(lines[0] == f"make: Entering directory '{cwd}'" and lines[-1] == f"make: Leaving directory '{cwd}'"
            and argv == shlex.split(lines[-2]) and pin(argv[0]) == held["producer"]
            and argv[-8:] == ["-o", str(target), "-MD", "-MP", "-MF", str(target) + ".dt", "-MT", str(target)],
            "changed lock Make target")
    dep = obj.with_suffix(".os.dt")
    lane["gcc"] = action("gcc", roots, mirror, argv, p.glibc.dependencies(target, dep.read_text()), dep)
    lane["gcc"]["object"] = p.check.check_diagnostic_object(obj, spec)
    lane["generated"] = generated(build, mirror)
    lane["private_build"] = tree(mirror)
    return obj


def frontend(runner, capture, roots, mirror, spec):
    d, lane = runner.directory, runner.lane
    cwd, build = roots[0] / "nptl", roots[1]
    llvm, dep = d / "original-input.ll", d / "clang.d"
    flags = ["--target=" + spec["native_target"]["triple"], *lane["gcc"]["argv"][1:]]
    sources = capture.clang_inputs(flags, cwd)
    require(sources == [cwd / SOURCE], "ambiguous lock source")
    replay = capture.clang_replay(flags, sources[0], sources, cwd, llvm, dep)
    cc = lane["frontend"] = runner.tools["cc_x86_64"]
    args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--ro-bind", mirror, build, "--bind", d, d, "--unshare-net", "--chdir", cwd, "--", checked(cc), *replay]
    row = p.linux.command(lane, d, "clang", args, d, runner.environment)
    rejected = p.rejection(lane, "clang", row)
    fields = dep.read_text().replace("\\\n", " ").split()
    require(fields[:2] == [str(llvm) + ":", SOURCE], "changed Clang dependency target")
    normal = ["$llvm" if arg == str(llvm) else "$dependencies" if arg == str(dep) else arg for arg in replay]
    unit = lane["clang"] = action("clang", roots, mirror, normal, fields, dep)
    require(unit["source"] == lane["gcc"]["source"], "crossed lock source")
    if rejected:
        require(not llvm.exists() and not llvm.is_symlink(), "failed Clang left partial output")
        return
    unit["original_llvm"] = pin(llvm)
    other = p.linux.command(lane, d, "clang-repeat", args, d, runner.environment)
    require(other["status"] == 0 and all(not log["stdout"]["bytes"] and
            log["stderr"]["sha256"] == inputs.TOOLS["x86_64"][3] for log in (row, other))
            and pin(llvm) == unit["original_llvm"] and pin(dep) == unit["dependencies"],
            "unstable Clang inputs or output")


def target_profile(spec):
    target = p.provider_target(spec, p.ATOMIC_PROFILE)
    target["import_profiles"]["--linux-syscall-profile"] = "linux-user-raw-v1"
    target["native_target"].update(strict_fp_profile="integer_linux_syscall_v1",
                                   linux_syscall_profile="linux_user_raw_v1")
    return target


def futex_sites(source, verification):
    """Join the four original wrapper sites to explicit unresolved Linux requirements."""
    expected = []
    for suffix, block, ptr, mask, value, width in (
            ("wait_private", 2, 5, 128, 2, 64), ("wait", 2, 7, 128, 2, 64),
            ("wake_private", 0, 1, 129, 1, 32), ("wake", 0, 3, 129, 1, 32)):
        name = "__GI___lll_lock_" + suffix
        row = p.one(source["functions"][name]["linux_syscalls"])
        command = constant(32, mask)
        chain = []
        if not suffix.endswith("_private"):
            xor = dict(op="binary", kind="xor", flags=[], lhs=dict(kind="value", id=1), rhs=command)
            chain.append(dict(block=block, source_instruction=0, result=ptr - 1,
                              type=dict(kind="int", bits=32), operation=xor))
            command = dict(kind="value", id=ptr - 1)
        cast = dict(op="cast", kind="ptr_to_int", value=dict(kind="value", id=0))
        chain.append(dict(block=block, source_instruction=len(chain), result=ptr,
                          type=dict(kind="int", bits=64), operation=cast))
        args = [constant(64, 202), dict(kind="value", id=ptr), command, constant(32, value), constant(width, 0)]
        site = dict(function=name, block=block, source_instruction=len(chain))
        require(exact(row["site"]) == exact(site) and exact(row["futex_inputs"]) == exact(chain)
                and exact(row["args"]) == exact(args), "changed lock inputs or site " + name)
        expected.append(dict(function=name, block=block, instruction=len(chain), arity=4, constant_number="202"))
    contract = dict(schema="ocore.linux-provider-requirement/v1", architecture="x86_64", profile="linux_user_raw_v1",
                    execution_environment="linux_compatible_user_process_v1", privilege="user_mode_only", sites=expected)
    require(verification["platform_resource_closure_complete"] is False
            and exact(verification["required_platform_interfaces"]) == exact([contract]),
            "changed Linux lock provider obligations")
    return contract


def constant(width, value):
    return dict(kind="int", type=dict(kind="int", bits=width), bits=str(value))


def readmit(runner, spec):
    d, lane = runner.directory, runner.lane
    llvm, lib = lane["clang"]["original_llvm"], runner.tools["llvm_library"]
    target = target_profile(spec)
    lane["target"] = target["native_target"]
    lane["provider_import_profiles"] = target["import_profiles"]
    mir, metadata = d / "module.native-ir.json", d / "import-metadata.json"
    args = [checked(runner.tools["ocorec"]), checked(llvm), "--input-kind", "llvm-ir", "--emit", "mir",
            "--target", p.X86, "--llvm-library", checked(lib), "--llvm-sha256", lib["sha256"],
            "-o", mir, "--llvm-metadata-diagnostics", metadata]
    for option, value in target["import_profiles"].items():
        args += [option, value]
    child = runner.command(args, d, "import-provider")
    lane["metadata"] = pin(metadata)
    receipt = read(lane["metadata"])
    complete = receipt["import_complete"]
    require(receipt["schema"] == "ocore.raw-llvm-metadata-diagnostics/v1"
            and exact(receipt["parser"]) == exact(dict(sha256=lib["sha256"], version=[22, 1, 6]))
            and receipt["input_sha256"] == llvm["sha256"]
            and exact(receipt["input_bytes"]) == exact(llvm["bytes"])
            and complete is (child["status"] == 0) and complete is ("error" not in receipt),
            "failed verification or unbound LLVM diagnostics")
    if p.rejection(lane, "import", child):
        require(not mir.exists() and not mir.is_symlink(), "failed import left a module")
        return
    lane["claimed_module"] = pin(mir)
    result = p.check.Runner.readmit_unit(runner, lane["clang"], lane["claimed_module"], target, d)
    require(result["status"] == "GREEN" and result["complete_olangc_artifact"] is False
            and result["original_inputs"] == [llvm] and result["claimed_module"] == lane["claimed_module"]
            and all(result[k] == v for k, v in p.provider_proof(runner, target).items()),
            "incomplete lock unit readmission")
    lane["platform_requirement"] = futex_sites(read(result["source_inventory"]), read(result["verification"]))
    lane["readmission"] = result


def probe(lane, d, context, held, config, bindings):
    spec = context["targets"][KEY]
    consumer = context["directory"] / KEY
    roots = Path(held["cwd"]).parent, Path(held["mount"]), Path("/usr/lib/gcc"), Path("/usr")
    mirror = d / "configured"
    d.mkdir()
    lane["gcc_tools"] = {k: held[k] for k in ("producer", "frontend", "assembler")}
    runner = p.imp.Replay(lane, d, config, p.imp.load(checked(config["tools"]["inventory_helper"])))
    caller = context["report"]["lanes"][KEY]
    checked(STDARG)
    obj = make(runner, held, roots, mirror, spec)
    system_headers(caller["gcc"], lane["gcc"])
    lane["binding"] = bindings.inspect(consumer, obj, None)
    frontend(runner, p.imp.load(checked(config["tools"]["capture_verifier"])), roots, mirror, spec)
    system_headers(caller["clang"], lane["clang"])
    if "blocked" not in lane:
        readmit(runner, spec)
    if "readmission" in lane:
        complete = bindings.inspect(consumer, obj, d)
        require(complete["owned_definitions"] and
                exact(dict(complete, owned_definitions=None)) == exact(lane["binding"]),
                "changed consumer or missing lock definition")
        lane["binding"] = complete
    lane["status"] = "BLOCKED" if "blocked" in lane else "UNIT_READMITTED"


def catalog(out, directory, context, config):
    require(context["targets"].keys() == p.linux.ROUTES.keys() and KEY in p.linux.ROUTES,
            "incomplete lock target set")
    registry = checked(config["tools"]["capture_verifier"]).parents[1] / "crates/ostadix-api/src/ocore/common.rs"
    out["source_registry"] = pin(registry)
    source = p.linux.isa.registry_catalog(registry.read_text())
    selected = checked(config["tools"]["ocorec"])
    row = p.imp.Replay(out, directory, config, None).command([selected, "--list-targets"], directory, "targets")
    require(row["status"] == 0, "failed compiler target catalog")
    current = read(row["stdout"])
    p.linux.isa.validate_catalog(current)
    require(exact(current) == exact(read(context["report"]["commands"][0]["stdout"]))
            and not p.linux.isa.catalog_differences(source, current), "changed compiler target catalog")


def observe(out, directory):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires Linux x86-64")
    bindings = p.imp.load(Path(__file__).with_name("lock_bindings.py"))
    out["helpers"] = [pin(path) for path in (__file__, inputs.__file__, p.__file__, bindings.__file__,
                       bindings.crt.__file__, bindings.crt.tables.__file__, p.check.__file__,
                       "/usr/bin/bwrap", "/usr/bin/make", sys.executable)]
    context = inputs.setup(checked(out["provider"]))
    out["consumer_toolchain"] = context["report"]["toolchain"]
    config = read(out["toolchain"])
    toolchain(config, context["config"])
    catalog(out, directory, context, config)
    observations = {}
    for key in context["targets"]:
        lane = out["lanes"][key] = dict(status="FAILED", commands=[])
        try:
            held = inputs.lane(context, key)
            observations[key] = held
            if key == KEY:
                require(held["blocked"] is None, "missing x86-64 lock consumer")
                probe(lane, directory / key, context, held, config, bindings)
            else:
                require(held["blocked"], "unreviewed lock target " + key)
                lane.update(status="UNPROBED", consumer_blocked=held["blocked"])
        except Exception as exc:
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    # Recheck original inputs after all writable subprocesses, including
    # the consumer evidence and the captured compiler's blocked targets.
    fresh = inputs.setup(checked(out["provider"]))
    for key, previous in observations.items():
        lane = out["lanes"][key]
        try:
            require(exact(inputs.lane(fresh, key)) == exact(previous), "changed consumer evidence")
            p.gcc.recheck_logs(lane["commands"])
            if key == KEY and lane["status"] != "FAILED":
                d = directory / key
                p.recheck(lane, Path(previous["mount"]), d / "configured")
                root = d if "readmission" in lane else None
                final = bindings.inspect(fresh["directory"] / key, d / "configured" / OBJECT, root)
                require(exact(final) == exact(lane["binding"]), "changed lock binding")
        except Exception as exc:
            lane["status"] = "FAILED"
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    p.gcc.recheck_logs(out["commands"])
    toolchain(read(out["toolchain"]), fresh["config"])
    for item in [out["source_registry"], *out["helpers"]]:
        checked(item)
    if not out["failures"]:
        out["status"] = "BLOCKED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--provider", required=True, type=Path)
    parser.add_argument("--tools", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    directory = args.output.resolve()
    if args.output.is_symlink() or directory.is_relative_to(args.provider.resolve().parent):
        parser.error("place a new output directory outside the original consumer directory")
    try:
        directory.mkdir()
    except OSError as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.glibc-lowlevellock-probe/v1", status="FAILED", lanes={}, failures=[], commands=[],
               scope="Static lock call and selected unit diagnostics only. No link, runtime or scheduler proof.",
               runtime_accepted=False, native_execution_qualified=False, dependency_closure_complete=False,
               linked_provider_identity_verified=False, source_provider_ownership_complete=False,
               compiler_semantics_qualified=False, platform_resource_closure_complete=False)
    try:
        p.linux.linux.directory(directory)
        out.update(provider=pin(args.provider), toolchain=pin(args.tools))
        observe(out, directory)
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "lowlevellock.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"],
                          lanes={key: lane["status"] for key, lane in out["lanes"].items()})))
    return 1 if out["status"] == "BLOCKED" else 2


if __name__ == "__main__":
    sys.exit(main())
