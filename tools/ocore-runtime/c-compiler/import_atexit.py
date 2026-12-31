#!/usr/bin/env python3
"""Replay the unchanged glibc atexit.c builds from rebuild_atexit.py with Clang.

Use trusted local inputs and tools only. Keep the original chibicc capture,
GCC build directory, sources, SDKs and tools in place. --toolchain selects
the import tools explicitly, allowing a newer O-core compiler and inventory
reader for a retained GCC comparison. No linking or target execution.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


gcc = load(Path(__file__).with_name("rebuild_atexit.py"))
glibc, linux, check, src = gcc.glibc, gcc.linux, gcc.check, gcc.src
pin, checked, read, require, exact = src.pin, src.checked, src.read, src.require, gcc.exact
ROOT = linux.linux.ROOT
# Clang 22.1.6, original hardening and debug info. Ordered canonical command
# and dependency names, then exact LLVM bytes. GCC identities remain separate.
PROFILES = {
    "aarch64": ("8078025fbfa12059fceddef262995cee406110e4f54c2dd6beed31e756dc3fec",
                "bb5d0f8b278833223005cd868a78959165e0242ac2adc6f0244adb7547b8c00b"),
    "riscv64": ("5d1d263c1603975cba2b82623028059232f959d6efec2bf09f48493a37276cd9",
                "f236d57974380764c32d3bdc16fe58d85fbab1044da881255c29d5dc4f1321f6"),
    "x86_64": ("e429384305f069c6b9e5678a2029c41edd134f88c369858ed387580e864f5ea1",
               "aad20e7c996c4c57882c572688cee58c897e1e532994608821bdcfd86a904447"),
}
# Original ordered build commands, working directories, environments and
# retained log/tool/configuration paths, relative to the three input roots.
GCC_COMMANDS = {
    "aarch64": "bb370321ebddad245459eeb26f8227af3a7627f1cc5677c4a39ac2e071a5d346",
    "riscv64": "db66f60925fedd244fa5537e95e9c26c80f56b073fe2c9f79a0d75587594eb01",
    "x86_64": "0b12a3319ee99480edc64e47d065a2f2f2d112c706740c17edc8562fd7675820",
}


# Trusted rebuild_atexit.py Noble recipe. Both variants bind the signed
# release, all index/package URLs and identities, ordered commands and log
# locations. With --cache there are no curl commands. Host tool and log
# contents are rechecked against their own capture pins.
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
PACKAGE_RECIPES = {
    "1e71165341cff78e089e1e23c3bef29aaf8154bed1492def5ec434c46334e2a7",  # cached
    "6b65a69a208ba26ba9bca4b677a7ecdb32a6515b583d435ee0c3ca05ff039764",  # fetched
}


def package_recipe(obj, root):
    commands = [dict(argv=row["argv"], cwd=row["cwd"], tool=row["tool"]["path"],
                     stdout=row["stdout"]["path"], stderr=row["stderr"]["path"])
                for row in obj["commands"]]
    raw = exact(dict(commands=commands, inputs=obj["inputs"], release=obj["release"],
                     release_date=obj["release_date"], signer=obj["signer"]))
    require(b"$" not in raw, "ambiguous package path")
    return hashlib.sha256(raw.replace(str(root).encode(), b"$packages")).hexdigest()


def package_evidence(obj, root):
    require(package_recipe(obj, root) in PACKAGE_RECIPES and obj["keyring"] == pin(KEYRING)
            and obj["signer"] == src.UBUNTU and obj["inputs"]["InRelease"]["file"]["sha256"] == src.RELEASE,
            "changed signed package inputs or extraction recipe")
    for item in [obj["release"], *(record["file"] for record in obj["inputs"].values())]:
        checked(item)
    for row in obj["commands"]:
        require(type(row["exit_code"]) is int and row["exit_code"] == 0 and row["tool"] == pin(row["argv"][0]),
                "failed package command or changed tool")
        checked(row["stderr"])
        log = checked(row["stdout"])
        if log == root / "logs/release.stdout":
            src.verified_signer(log.read_text(), src.UBUNTU)


def gcc_commands(lane, base, source, root):
    data = dict(commands=[dict(argv=row["argv"], cwd=row["cwd"], environment=row["environment"],
                               stdout=row["stdout"]["path"], stderr=row["stderr"]["path"])
                          for row in lane["commands"]],
                inputs=[item["path"] for item in [*lane["tools"], *lane["configuration"], *lane["build_inputs"]]])
    raw = exact(data)
    require(b"$" not in raw, "ambiguous build path")
    for path, label in ((source, b"$source"), (base, b"$base"), (root, b"$sysroot")):
        raw = raw.replace(str(path).encode(), label)
    return hashlib.sha256(raw).hexdigest()


def toolchain(config, original):
    tools = config["tools"]
    require(config["schema"] == check.TOOL_SCHEMA and config["environment"] == original["environment"]
            and exact(config["clang_targets"]) == exact(original["clang_targets"])
            and all(tools[key] == original["tools"][key] for key in
                    ("cc", "cc_aarch64", "cc_x86_64", "llvm_library", "nm", "capture_verifier"))
            and tools["capture_verifier"] == pin(ROOT / "scripts/ocore_runtime_capture.py")
            and tools["inventory_helper"] == pin(ROOT / "tests/ocore_llvm_source_inventory.py"),
            "changed capture frontend, parser, SDK, environment or verification helper")
    for key in ("cc", "cc_aarch64", "cc_x86_64", "llvm_library", "nm", "ocorec", "capture_verifier", "inventory_helper"):
        checked(tools[key])
    return linux.linux.verify_sysroot(config)


def inputs(obj, directory):
    require(obj["schema"] == "ostadix.chibicc-glibc-atexit/v1" and obj["status"] == "SELECTED_OBJECTS_MATCHED"
            and obj["failures"] == [] and set(obj["lanes"]) == set(linux.ROUTES)
            and obj["helpers"][0] == pin(gcc.__file__) and all(obj[key] is False for key in (
                "runtime_accepted", "compiler_semantics_qualified", "source_provider_ownership_complete",
                "native_execution_qualified", "dependency_closure_complete")),
            "incomplete or mismatched GCC rebuild")
    helpers = [gcc.__file__, glibc.__file__, gcc.lse.__file__, src.__file__, linux.__file__,
               linux.linux.__file__, linux.isa.__file__, linux.hosted.__file__, check.__file__, check.OBJECT_ROUTING]
    require(exact(obj["helpers"]) == exact([pin(p) for p in helpers]), "changed GCC helper inventory")
    package_evidence(obj, directory / "packages")
    require(sorted(item["sha256"] for item in obj["sources"].values()) == sorted([gcc.HOST, glibc.SOURCE])
            and all(glibc.tree_identity(Path(path)) == identity for path, identity in obj["sources"].items())
            and set(obj["sdks"]) == {"awk", *gcc.SDKS}, "changed glibc source or SDK set")
    for name, digest in dict(gcc.SDKS, awk=gcc.AWK).items():
        identity = obj["sdks"][name]
        require(identity["sha256"] == digest and glibc.tree_identity(directory / "packages" / name) == identity,
                "changed SDK " + name)
    for lane in obj["lanes"].values():
        gcc.recheck_logs(lane["commands"])
        unit = lane["compile"]
        for item in [*lane["tools"], *lane["configuration"], *lane["build_inputs"], unit["source"],
                     *unit["includes"], unit["dependencies"], unit["object"]]:
            checked(item)


def original(obj, base, key, target, checker, config):
    """Reconstruct the matching archive selection, Make invocation and GCC inputs."""
    arch = linux.ROUTES[key][1]
    lane = obj["lanes"][key]
    require(lane["identical"] is True and exact(lane["reference"]) == exact(gcc.original(obj["report"], key, checker))
            and lane["original"]["sha256"] == lane["reference"]["selection"]["member"]["sha256"],
            "changed GCC comparison or archive reference")
    gcc.compare(dict(lane), base / key, target)
    source = Path(gcc.one(p for p, item in obj["sources"].items()
                          if item["sha256"] == (gcc.HOST if arch == "x86_64" else glibc.SOURCE)))
    require(gcc_commands(lane, base, source, config["clang_targets"][gcc.lse.KEY]["sysroot"]) == GCC_COMMANDS[arch],
            "changed GCC build commands or input paths")
    build = base / key / "build"
    if arch == "x86_64":
        sdk, sysroot = Path("/usr/lib/gcc"), Path("/usr")
        cc = ["/usr/bin/x86_64-linux-gnu-gcc", "-Wl,--hash-style=both", "-U_FILE_OFFSET_BITS", "-U_TIME_BITS"]
    else:
        sdk, sysroot = base / "packages" / arch, Path(config["clang_targets"][key]["sysroot"])
        cc = [str(sdk / "usr/bin" / (arch + "-linux-gnu-gcc-13")), "--sysroot=" + str(sysroot)]
    roots = source, build, sdk, sysroot
    make = lane["commands"][-2]
    require(all(type(c["status"]) is int and c["status"] == 0 for c in lane["commands"])
            and make["stdout"] == pin(base / key / "make.stdout") and make["environment"]["CC"] == " ".join(cc),
            "missing original Make command or logs")
    command = gcc.action(*roots, checked(make["stdout"]).read_text(), cc)
    require(exact(command) == exact(lane["compile"]) and
            glibc.action_digest({gcc.NAME: command}, *roots) == lane["action_sha256"] == gcc.ACTIONS[arch],
            "changed GCC inputs or flags")
    return command, roots


def replay_args(capture, key, target, config, command, llvm, dep):
    arch = linux.ROUTES[key][1]
    cwd = Path(command["cwd"])
    source = checked(command["source"])
    flags = ["--target=" + target["native_target"]["triple"]]
    if arch != "x86_64":
        profile = config["clang_targets"][key]
        flags += ["--gcc-install-dir=" + profile["gcc_install_dir"]]
        if arch == "riscv64":
            flags += ["-march=" + profile["march"], "-mabi=" + profile["mabi"]]
    # plain_char in the chibicc manifest applies to the consuming program.
    # Only the original glibc Make command supplies provider language options.
    flags += command["argv"][1:]
    sources = capture.clang_inputs(flags, cwd)
    require(sources == [source] and source == cwd / "atexit.c", "ambiguous original translation unit")
    return capture.clang_replay(flags, source, sources, cwd, llvm, dep)


def replay_inputs(arch, command, roots, args, llvm, dep):
    """Clang and GCC have distinct ordered dependency lists on this profile."""
    fields = dep.read_text().replace("\\\n", " ").split()
    require(fields[:2] == [str(llvm) + ":", "atexit.c"], "missing Clang inputs")
    expected = {item["path"]: item for item in command["includes"]}
    if arch == "x86_64":
        # GCC's __USE_EXTERN_INLINES additionally takes this conditional include.
        del expected[str(roots[0] / "bits/stdlib-bsearch.h")]
    paths = [str((Path(command["cwd"]) / s).resolve(strict=True)) for s in fields[2:]]
    require(len(paths) == len(set(paths)) and set(paths) == set(expected), "changed Clang dependency set")
    includes = [expected[path] for path in paths]
    for item in [command["source"], *includes]:
        checked(item)
    argv = ["$llvm" if s == str(llvm) else "$dependencies" if s == str(dep) else s for s in args]
    unit = dict(argv=argv, source=command["source"], includes=includes)
    digest = glibc.action_digest({"atexit.c": unit}, *roots)
    require((digest, pin(llvm)["sha256"]) == PROFILES[arch], "changed Clang action, dependency order or LLVM")
    return dict(action_sha256=digest, dependencies=pin(dep), source=command["source"], includes=includes,
                original_llvm=pin(llvm))


def validate_body(module, arch):
    """Require the actual callback, null, loaded DSO value and exact return path."""
    protection = [dict(function="atexit", kind="sspstrong", buffer_size=8)]
    cet = dict(cf_protection_return=1, cf_protection_branch=1) if arch == "x86_64" else None
    require("aarch64_branch_protection" not in module
            and ("x86_branch_protection" in module) == (cet is not None)
            and exact(module.get("stack_protection")) == exact(protection)
            and exact(module.get("x86_branch_protection")) == exact(cet), "missing or changed hardening")
    require(exact(module["types"]) == exact([dict(kind="pointer", address_space=0), dict(kind="int", bits=32)])
            and not module["aliases"] and not module["comdats"] and len(module["functions"]) == 2
            and exact(module["globals"]) == exact([dict(name="__dso_handle", ty=0, linkage="external",
                visibility="hidden", comdat=None, alignment=8, constant=False, thread_local=False,
                tls_model=None, initializer=None)]), "unexpected glibc symbol contract")

    def signature(count):
        return dict(params=[0] * count, result=1, abi="c", variadic=False,
                    param_attributes=[[]] * count, result_attributes=["signext"] if arch == "riscv64" else [],
                    return_storage=None)

    def symbol(name):
        return dict(kind="symbol", ty=0, name=name)

    f, provider = module["functions"]
    load_op = dict(op="load", pointer=symbol("__dso_handle"), alignment=8, volatile=False)
    call = dict(op="call", callee=symbol("__cxa_atexit"), signature=signature(3),
                args=[dict(kind="value", id=0), dict(kind="null", ty=0), dict(kind="value", id=1)])
    block = dict(id=0, instructions=[dict(result=dict(id=1, ty=0), operation=load_op),
                                    dict(result=dict(id=2, ty=1), operation=call)],
                 terminator=dict(op="return", value=dict(kind="value", id=2)))
    require(f["name"] == "atexit" and f["visibility"] == "hidden" and exact(f["params"]) == exact([dict(id=0, ty=0)])
            and exact(f["entry"]) == exact(0) and provider["entry"] is None
            and exact(f["signature"]) == exact(signature(1)) and exact(f["blocks"]) == exact([block])
            and provider["name"] == "__cxa_atexit" and provider["visibility"] == "default"
            and exact(provider["signature"]) == exact(signature(3)) and provider["blocks"] == []
            and all(item["linkage"] == "external" and item["comdat"] is None and not item.get("control_effects")
                    for item in (f, provider)), "changed registration or provider ABI")


class Replay:
    """Use ordinary original-unit readmission with isolated child working directories."""

    def __init__(self, lane, directory, config, inventory):
        self.lane = lane
        self.directory = directory
        self.inventory, self.reader = inventory, None
        self.tools = config["tools"]
        self.environment = dict(config["environment"], HOME=str(directory), TMPDIR=str(directory),
                                LANG="C", LC_ALL="C", TZ="UTC", PYTHONDONTWRITEBYTECODE="1")

    def command(self, argv, directory, label):
        d = self.directory
        wrapped = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                   "--bind", d, d, "--unshare-net", "--chdir", directory, "--", *argv]
        row = linux.command(self.lane, d, label, wrapped, d, self.environment)
        row["exit_code"] = row["status"]
        return row

    def run(self, key, target, config, capture, checker, command, roots):
        lane, d = self.lane, self.directory
        arch = linux.ROUTES[key][1]
        llvm, dep, mir = d / "original-input.ll", d / "deps.d", d / "module.native-ir.json"
        flags = replay_args(capture, key, target, config, command, llvm, dep)
        frontend = self.tools[target["frontend_tools"]["--native-runtime-cc"]]
        lane["frontend"] = frontend
        lane["chibicc_plain_char"] = config["clang_targets"].get(key, {}).get("plain_char", "target_default")
        lane["glibc_plain_char"] = "target_default"
        child = self.command([checked(frontend), *flags], Path(command["cwd"]), "clang")
        require(child["status"] == 0, "Clang replay failed")
        unit = lane["capture"] = replay_inputs(arch, command, roots, flags, llvm, dep)
        target = dict(target, native_target=dict(target["native_target"], strict_fp_profile="integer_only_v1"))
        lane["target"] = target["native_target"]
        lib = self.tools["llvm_library"]
        args = [checked(self.tools["ocorec"]), llvm, "--input-kind", "llvm-ir", "--emit", "mir",
                "--target", target["target"], "--llvm-library", checked(lib), "--llvm-sha256", lib["sha256"],
                "-o", mir]
        require(not target["import_profiles"], "unsupported import profile")
        imported = self.command(args, d, "import")
        require(imported["status"] == 0, "original hardened LLVM import failed")
        claimed = lane["claimed_module"] = pin(mir)
        result = lane["readmission"] = check.Runner.readmit_unit(self, unit, claimed, target, d)
        validate_body(read(result["module"]), arch)
        obj = result["fresh_owned_diagnostic_object"]
        nm = self.command([checked(self.tools["nm"]), "--extern-only", "--format=posix", checked(obj)], d, "symbols")
        require(nm["status"] == 0 and nm["stderr"]["bytes"] == 0, "owned diagnostic symbol read failed")
        defined, undefined = checker.original_symbols(checked(nm["stdout"]).read_bytes())
        lane["symbols"] = dict(defined=sorted(defined), undefined=sorted(undefined))
        require(defined == {"atexit"} and undefined == {"__dso_handle", "__cxa_atexit"},
                "changed owned symbol boundary")
        require(exact(replay_inputs(arch, command, roots, flags, llvm, dep)) == exact(unit),
                "Clang capture changed during readmission")
        checked(obj)
        lane["verified"] = True


def observe(out, args, directory):
    out["objects"] = pin(args.objects)
    out["toolchain"] = pin(args.toolchain)
    obj, config = read(out["objects"]), read(out["toolchain"])
    base = Path(out["objects"]["path"]).parent
    inputs(obj, base)
    report = read(obj["report"])
    original_config, targets, checker = gcc.inputs(report)
    require(exact(report["toolchain"]) == exact(obj["toolchain"]), "changed GCC capture toolchain")
    out["sysroot"] = toolchain(config, original_config)
    require(obj["sysroot"]["sha256"] == out["sysroot"]["sha256"], "mismatched sysroot")
    out["helpers"] = [pin(item) for item in (__file__, gcc.__file__, check.__file__, glibc.__file__,
                                            "/usr/bin/bwrap", "/usr/bin/python3")]
    capture = load(checked(config["tools"]["capture_verifier"]))
    inventory = load(checked(config["tools"]["inventory_helper"]))
    runner = Replay(out, directory, config, inventory)
    catalog = runner.command([checked(runner.tools["ocorec"]), "--list-targets"], directory, "targets")
    require(catalog["status"] == 0 and exact(read(catalog["stdout"])) == exact(read(report["isa_coverage"]["catalog"])),
            "changed selected compiler target catalog")
    for key, target in targets.items():
        lane = out["lanes"][key] = dict(verified=False, commands=[])
        try:
            dest = directory / key
            dest.mkdir()
            command, roots = original(obj, base, key, target, checker, config)
            lane["gcc"] = dict(source=command["source"], object=command["object"],
                               action_sha256=obj["lanes"][key]["action_sha256"],
                               original=obj["lanes"][key]["original"], stripped=obj["lanes"][key]["stripped"])
            Replay(lane, dest, config, inventory).run(key, target, config, capture, checker, command, roots)
        except Exception as exc:
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    gcc.recheck_logs(out["commands"])
    for key, lane in out["lanes"].items():
        gcc.recheck_logs(lane["commands"])
        gcc.compare(dict(obj["lanes"][key]), base / key, targets[key])
    for item in [out["objects"], out["toolchain"], obj["report"], *out["helpers"]]:
        checked(item)
    inputs(obj, base)
    require(toolchain(config, original_config) == out["sysroot"], "toolchain changed")
    require(out["lanes"].keys() == linux.ROUTES.keys(), "missing target")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("objects", "toolchain", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.is_relative_to(args.objects.resolve().parent):
        parser.error("place output outside the GCC rebuild directory")
    try:
        directory.mkdir()
        linux.linux.directory(directory)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.glibc-atexit-import/v1", status="FAILED", lanes={}, failures=[], commands=[],
               runtime_accepted=False, native_execution_qualified=False, dependency_closure_complete=False,
               source_provider_ownership_complete=False, compiler_semantics_qualified=False,
               scope="One unchanged glibc source and retained build configuration per target. "
                     "Clang replay and O-core original-unit readmission only. GCC member identity is separate. "
                     "No final link, provider closure, execution or semantic qualification.")
    try:
        observe(out, args, directory)
        if not out["failures"] and all(lane["verified"] for lane in out["lanes"].values()):
            out["status"] = "SELECTED_UNITS_VERIFIED"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "imports.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"])))
    return int(out["status"] != "SELECTED_UNITS_VERIFIED")


if __name__ == "__main__":
    sys.exit(main())
