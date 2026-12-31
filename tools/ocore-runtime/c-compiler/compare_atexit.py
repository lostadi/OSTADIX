#!/usr/bin/env python3
"""Compare glibc atexit registration against an explicit test-only provider.

Requires trusted local import_atexit.py outputs, the original files and tools
in place, an x86-64 Linux host, bubblewrap and static QEMU user emulators.
The test does not invoke a callback or run a real exit-handler implementation.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys


SPEC = importlib.util.spec_from_file_location("import_atexit", Path(__file__).with_name("import_atexit.py"))
imp = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(imp)
require, pin, checked, read, exact = imp.require, imp.pin, imp.checked, imp.read, imp.exact
gcc, linux, check = imp.gcc, imp.linux, imp.check
PROBE = Path(__file__).with_name("atexit_probe.c")
POLICIES = {"x86_64": None, "aarch64": "cortex-a72", "riscv64": "rv64"}
VARIANTS = ("gcc_member", "clang_ir", "ocore")
# Independent expected callback ID, DSO token ID and signed reply per invocation.
CASES = ((1, 1, 0), (1, 2, 1), (2, 2, -1), (2, 0, -(1 << 31)), (1, 0, (1 << 31) - 1),
         (2, 1, -91), (1, 1, 0x12345678), (2, 2, -70001))
ROW = struct.Struct("<IIIIiI")


def expected(changed):
    return b"".join(ROW.pack(1, callback, 0, token, answer ^ int(changed), 0)
                    for callback, token, answer in CASES)


def compare(raw, stderr, status, changed):
    require(type(status) is int and status == 0 and stderr == b"", "unexpected exit status or diagnostics")
    require(raw == expected(changed), "registration trace differs from the independent oracle")
    return list(ROW.iter_unpack(raw))


def static_image(raw, machine):
    """Guard the target before dispatch. No interpreter, dynamic loader or writable code."""
    require(len(raw) >= 64 and raw[:7] == b"\x7fELF\x02\x01\x01" and machine in {62, 183, 243}
            and struct.unpack_from("<HHI", raw, 16) == (2, machine, 1), "expected matching ELF64 ET_EXEC")
    entry, offset = struct.unpack_from("<QQ", raw, 24)
    flags, header, size, count = struct.unpack_from("<IHHH", raw, 48)
    require(flags == (5 if machine == 243 else 0) and header == offset == 64 and size == 56
            and count and offset + count * size <= len(raw), "unexpected ABI or program headers")
    entries, stacks = 0, []
    for kind, bits, start, address, _, filesz, memsz, _ in struct.iter_unpack(
            "<IIQQQQQQ", raw[offset:offset + count * size]):
        require(kind not in (2, 3), "dynamic or interpreted probe")
        if kind == 0x6474e551:
            stacks.append(bits)
        if kind == 1:
            require(filesz <= memsz and start + filesz <= len(raw) and bits in {4, 5, 6}, "invalid load segment")
            if address <= entry < address + memsz:
                require(bits == 5 and entry < address + filesz, "invalid entry point")
                entries += 1
    require(entries == 1 and stacks == [6], "missing executable entry or non-executable stack")


def dispatch(key, image, tools, changed):
    _, arch, machine = linux.ROUTES[key]
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and struct.calcsize("P") == 8,
            "requires Linux x86-64 LP64")
    static_image(checked(image).read_bytes(), machine)
    prefix = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
              "--ro-bind", image["path"], "/probe"]
    cpu = POLICIES[arch]
    route = []
    if cpu is not None:
        emulator = checked(tools["qemu_" + arch])
        require(machine in {183, 243} and emulator.name == "qemu-" + arch, "unexpected emulator")
        prefix += ["--ro-bind", str(emulator), "/emulator"]
        route = ["/emulator", "-cpu", cpu]
    else:
        require(machine == 62 and arch == "x86_64", "foreign native execution refused")
    return [*prefix, "--", *route, "/probe", *(["change-provider-reply"] if changed else [])]


def observe_execution(run, directory, key, image, tools, changed):
    label = "changed" if changed else "original"
    argv = dispatch(key, image, tools, changed)
    row = run[label] = dict(argv=argv, cwd=str(directory), environment={"LC_ALL": "C"}, status=None)
    out, err = (directory / (label + suffix) for suffix in (".stdout", ".stderr"))
    try:
        with out.open("xb") as stdout, err.open("xb") as stderr:
            row["status"] = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                           timeout=10, cwd=directory, env=row["environment"]).returncode
    finally:
        row.update(stdout=pin(out), stderr=pin(err))
    checked(image)
    raw = checked(row["stdout"]).read_bytes()
    row["trace"] = compare(raw, checked(row["stderr"]).read_bytes(), row["status"], changed)
    return raw


def compile_probes(runner, key, spec, source, checker):
    """Compile only the harness and the unchanged Clang LLVM control."""
    d, tools = runner.directory, runner.tools
    arch = linux.ROUTES[key][1]
    cc = checked(tools[spec["frontend_tools"]["--native-runtime-cc"]])
    common = [cc, "--target=" + spec["native_target"]["triple"]]
    flags = []
    if arch == "riscv64":
        common += ["-march=rv64gc", "-mabi=lp64d"]
        flags += ["-mno-relax", "-msmall-data-limit=0"]
    if arch == "x86_64":
        flags += ["-fcf-protection=full"]
    harness, clang = d / "test-provider.o", d / "clang.o"
    command = runner.command([*common, *flags, "-std=c11", "-Wall", "-Werror", "-ffreestanding", "-nostdinc",
                              "-fno-builtin", "-fno-pic", "-fno-pie", "-fstack-protector-strong",
                              "-fvisibility=hidden", "-O2", "-c", PROBE.resolve(), "-o", harness], d, "harness")
    require(command["status"] == 0, "test provider compile failed")
    command = runner.command([*common, "-fPIC", "-O3" if arch == "x86_64" else "-O2", "-c", checked(source),
                              "-o", clang], d, "clang")
    require(command["status"] == 0, "Clang IR control compile failed")
    for name, path in (("harness", harness), ("clang", clang)):
        check.check_diagnostic_object(path, spec)
        symbols = runner.command([checked(tools["nm"]), "--extern-only", "--format=posix", path], d, name + "-nm")
        require(symbols["status"] == 0 and symbols["stderr"]["bytes"] == 0, "unexpected llvm-nm result")
        expected_symbols = (({"__dso_handle", "__cxa_atexit", "_start", "exercise"}, {"atexit"})
                            if path == harness else ({"atexit"}, {"__dso_handle", "__cxa_atexit"}))
        require(checker.original_symbols(checked(symbols["stdout"]).read_bytes()) == expected_symbols,
                "unexpected registration symbols")
    return pin(harness), pin(clang)


def run_variant(runner, key, variant, harness, obj):
    directory = runner.directory / variant
    directory.mkdir()
    exe = directory / "probe"
    run = runner.lane["runs"][variant] = dict(object=obj)
    tools = runner.tools
    cet = ["-z", "cet-report=error"] if linux.ROUTES[key][1] == "x86_64" else []
    command = runner.command([checked(tools["lld"]), "-flavor", "gnu", "-static", "-e", "_start",
                              "--no-undefined", "--no-relax", "-z", "noexecstack", *cet,
                              "-o", exe, checked(harness), checked(obj)], directory, "link-" + variant)
    require(command["status"] == 0 and command["stderr"]["bytes"] == 0, "static probe link failed")
    image = run["image"] = pin(exe)
    checked(harness)
    checked(obj)
    return tuple(observe_execution(run, directory, key, image, tools, changed) for changed in (False, True))


def held_commands(saved, directory, config, operations):
    """Check the ordered import invocations, including every sandbox and log."""
    env = imp.Replay({}, directory, config, None).environment
    expected_rows = []
    for name, cwd, args in operations:
        argv = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                "--bind", directory, directory, "--unshare-net", "--chdir", cwd, "--", *args]
        expected_rows.append(dict(argv=list(map(str, argv)), cwd=str(directory), environment=env,
                                  status=0, exit_code=0, stdout=pin(directory / (name + ".stdout")),
                                  stderr=pin(directory / (name + ".stderr"))))
    require(expected_rows and exact(saved) == exact(expected_rows), "changed import command, status or logs")


def readmission_commands(runner, held):
    """Project this fresh replay's actual command sequence back onto its original directory."""
    for row in runner.lane["commands"]:
        label = Path(row["stdout"]["path"]).stem
        argv = row["argv"][row["argv"].index("--") + 1:]
        args = [held / Path(s).relative_to(runner.directory) if Path(s).is_relative_to(runner.directory) else s
                for s in argv]
        yield label, held, args


def held_readmission(imported, fresh, held):
    """Match the entire prior readmission, including the nested diagnostic receipts."""
    def command(label):
        path = str(held / (label + ".stdout"))
        return gcc.one(row for row in imported["commands"] if row["stdout"]["path"] == path)

    def counterpart(record):
        # All ordinary artifacts are byte-identical. Keep typed ELF and
        # metadata fields in the comparison as well as the file identity.
        saved = dict(record, path=str(held / Path(record["path"]).name))
        checked({k: saved[k] for k in ("path", "bytes", "sha256")})
        return saved

    expected_state = dict(fresh)
    for field in ("module", "claimed_verification", "verification", "source_inventory", "preservation",
                  "fresh_owned_diagnostic_object", "diagnostic_object_profile", "metadata_diagnostics"):
        expected_state[field] = counterpart(fresh[field])

    def receipt(field, **changes):
        # These two receipts contain output paths and command logs. Bind the
        # original paths and already checked commands before comparing fields.
        record = fresh[field]
        saved = pin(held / Path(record["path"]).name)
        require(exact(read(saved)) == exact(dict(read(record), **changes)), "changed " + field)
        expected_state[field] = saved

    metadata = expected_state["metadata_diagnostics"]
    require(metadata["validated"] is True, "expected validated LLVM metadata")
    capability = read(fresh["metadata_diagnostic_receipt"])["capability"]
    receipt("metadata_diagnostic_receipt", diagnostics=metadata,
            capability=dict(capability, command=command("metadata-diagnostics-help")))
    admission = read(fresh["original_ir_readmission"])
    receipt("original_ir_readmission", fresh_module=expected_state["module"],
            claimed_typed_canonical=counterpart(admission["claimed_typed_canonical"]),
            claimed_verification=expected_state["claimed_verification"],
            fresh_import_command=command("import-original"), metadata_diagnostics=metadata,
            metadata_diagnostic_receipt=expected_state["metadata_diagnostic_receipt"])
    require(exact(imported["readmission"]) == exact(expected_state), "changed import readmission evidence")


def original_inputs(runner, imported, root, obj, base, spec, checker, capture, config):
    """Rebuild the GCC selection and re-admit the exact protected Clang input."""
    key = spec["id"]
    _, arch, _ = linux.ROUTES[key]
    held = root / key
    command, roots = imp.original(obj, base, key, spec, checker, config)
    selected = obj["lanes"][key]
    target = dict(spec, native_target=dict(spec["native_target"], strict_fp_profile="integer_only_v1"))
    expected_gcc = dict(source=command["source"], object=command["object"], action_sha256=selected["action_sha256"],
                        original=selected["original"], stripped=selected["stripped"])
    require(imported["verified"] is True and exact(imported["gcc"]) == exact(expected_gcc)
            and exact(imported["target"]) == exact(target["native_target"])
            and imported["frontend"] == runner.tools[spec["frontend_tools"]["--native-runtime-cc"]]
            and imported["glibc_plain_char"] == "target_default"
            and imported["chibicc_plain_char"] == config["clang_targets"].get(key, {}).get("plain_char", "target_default"),
            "crossed import inputs or target")
    llvm, dep = held / "original-input.ll", held / "deps.d"
    flags = imp.replay_args(capture, key, spec, config, command, llvm, dep)
    unit = imp.replay_inputs(arch, command, roots, flags, llvm, dep)
    require(exact(imported["capture"]) == exact(unit) and imported["claimed_module"] == pin(held / "module.native-ir.json"),
            "stale or crossed captured unit")
    saved = imported["readmission"]
    require(saved["status"] == "GREEN" and saved["complete_olangc_artifact"] is False
            and saved["original_inputs"] == [unit["original_llvm"]]
            and saved["claimed_module"] == imported["claimed_module"], "expected original-unit readmission")
    fresh = runner.lane["readmission"] = check.Runner.readmit_unit(runner, unit, imported["claimed_module"],
                                                                  target, runner.directory)
    imp.validate_body(read(fresh["module"]), arch)
    lib = runner.tools["llvm_library"]
    import_argv = [runner.tools["ocorec"]["path"], llvm, "--input-kind", "llvm-ir", "--emit", "mir",
                   "--target", target["target"], "--llvm-library", lib["path"], "--llvm-sha256", lib["sha256"],
                   "-o", held / "module.native-ir.json"]
    nm = [runner.tools["nm"]["path"], "--extern-only", "--format=posix", held / "diagnostic.o"]
    held_commands(imported["commands"], held, config, [
        ("clang", command["cwd"], [imported["frontend"]["path"], *flags]),
        ("import", held, import_argv), *readmission_commands(runner, held), ("symbols", held, nm)])
    definitions, dependencies = checker.original_symbols((held / "symbols.stdout").read_bytes())
    require(definitions == {"atexit"} and dependencies == {"__dso_handle", "__cxa_atexit"}
            and imported["symbols"] == dict(defined=sorted(definitions), undefined=sorted(dependencies)),
            "changed import symbol evidence")
    held_readmission(imported, fresh, held)
    return pin(base / key / gcc.NAME), unit["original_llvm"], fresh["fresh_owned_diagnostic_object"]


def host():
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and struct.calcsize("P") == 8,
            "requires Linux x86-64 LP64")
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    for block in Path("/proc/cpuinfo").read_text().split("\n\n"):
        fields = {k.strip(): v.strip() for k, v in (line.split(":", 1) for line in block.splitlines() if ":" in line)}
        if fields.get("processor") == str(cpu) and fields.get("model name"):
            return dict(isa=platform.machine(), kernel=platform.release(), cpu={k: fields[k] for k in
                        ("processor", "vendor_id", "model name", "cpu family", "model", "stepping", "microcode", "flags")
                        if k in fields})
    raise ValueError("missing host CPU identity")


def trusted_setup(out, directory):
    imports = read(out["imports"])
    helpers = [pin(p) for p in (imp.__file__, gcc.__file__, check.__file__, imp.glibc.__file__,
                                "/usr/bin/bwrap", "/usr/bin/python3")]
    require(imports["schema"] == "ostadix.glibc-atexit-import/v1" and imports["status"] == "SELECTED_UNITS_VERIFIED"
            and imports["failures"] == [] and imports["lanes"].keys() == linux.ROUTES.keys()
            and exact(helpers) == exact(imports["helpers"]) and all(imports[key] is False for key in (
                "runtime_accepted", "compiler_semantics_qualified", "source_provider_ownership_complete",
                "native_execution_qualified", "dependency_closure_complete")), "incomplete or unrecognized glibc import")
    obj, config = read(imports["objects"]), read(imports["toolchain"])
    base = Path(imports["objects"]["path"]).parent
    imp.inputs(obj, base)
    report = read(obj["report"])
    original, targets, checker = gcc.inputs(report)
    require(obj["toolchain"] == report["toolchain"] and imp.toolchain(config, original) == imports["sysroot"]
            and imports["sysroot"]["sha256"] == obj["sysroot"]["sha256"], "changed capture or SDK")
    tools = config["tools"]
    for role in ("lld", "qemu_aarch64", "qemu_riscv64"):
        require(tools[role] == original["tools"][role], "changed linker or QEMU")
        linux.hosted.executable(checked(tools[role]), 62)
    out.update(objects=imports["objects"], toolchain=imports["toolchain"],
               helpers=[pin(p) for p in (__file__, PROBE, sys.executable, "/usr/bin/bwrap", imp.__file__)])
    inventory = imp.load(checked(tools["inventory_helper"]))
    capture = imp.load(checked(tools["capture_verifier"]))
    runner = imp.Replay(out, directory, config, inventory)
    held = Path(out["imports"]["path"]).parent
    held_commands(imports["commands"], held, config,
                  [("targets", held, [tools["ocorec"]["path"], "--list-targets"])])
    catalog = runner.command([checked(tools["ocorec"]), "--list-targets"], directory, "targets")
    require(catalog["status"] == 0 and exact(read(catalog["stdout"])) == exact(read(imports["commands"][0]["stdout"]))
            == exact(read(report["isa_coverage"]["catalog"])),
            "compiler and source target catalog differ")
    return imports, obj, config, base, targets, checker, inventory, capture


def observe(out, directory):
    out["host"] = host()
    imports, obj, config, base, targets, checker, inventory, capture = trusted_setup(out, directory)
    root = Path(out["imports"]["path"]).parent
    comparisons = {}
    for key, spec in targets.items():
        _, arch, _ = linux.ROUTES[key]
        lane = out["lanes"][key] = dict(execution="native" if arch == "x86_64" else "qemu-user",
                                        qemu_cpu=POLICIES[arch], commands=[], runs={})
        try:
            d = directory / key
            d.mkdir()
            runner = imp.Replay(lane, d, config, inventory)
            member, source, owned = original_inputs(runner, imports["lanes"][key], root, obj, base, spec,
                                                    checker, capture, config)
            harness, clang = compile_probes(runner, key, spec, source, checker)
            lane.update(harness=harness, llvm=source)
            for name, provider in zip(VARIANTS, (member, clang, owned), strict=True):
                try:
                    comparisons[key, name] = run_variant(runner, key, name, harness, provider)
                except Exception as exc:
                    out["failures"].append(f"{key}/{name}: {type(exc).__name__}: {exc}")
            checked(source)
        except Exception as exc:
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    for item in [out["imports"], out["toolchain"], out["objects"], *out["helpers"], *imports["helpers"],
                 *config["tools"].values()]:
        checked(item)
    for lane in [out, *out["lanes"].values(), imports, *imports["lanes"].values()]:
        gcc.recheck_logs(lane["commands"])
    if not out["failures"]:
        for lane in out["lanes"].values():
            checked(lane["harness"])
            for run in lane["runs"].values():
                checked(run["image"])
                checked(run["object"])
                gcc.recheck_logs([run["original"], run["changed"]])
        require(comparisons.keys() == {(k, v) for k in linux.ROUTES for v in VARIANTS}
                and set(comparisons.values()) == {(expected(False), expected(True))},
                "incomplete or different registration traces")
        out["status"] = "REGISTRATION_TRACES_MATCHED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--imports", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.is_relative_to(args.imports.resolve().parent):
        parser.error("place output outside the import directory")
    try:
        directory.mkdir()
    except OSError as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.glibc-atexit-comparison/v1", status="FAILED", failures=[], commands=[], lanes={},
               expected={mode: list(ROW.iter_unpack(expected(changed)))
                         for mode, changed in (("original", False), ("changed", True))},
               fields=["registrations", "callback_id", "nonnull_argument", "handle_id", "signed_reply", "invoked"],
               scope="Static test harness and mock __cxa_atexit. Eight calls and one changed-reply control "
                     "per object. No real registration provider, exit, loader or CET runtime qualification.",
               runtime_accepted=False, native_execution_qualified=False, dependency_closure_complete=False,
               source_provider_ownership_complete=False, compiler_semantics_qualified=False)
    try:
        out["imports"] = pin(args.imports)
        observe(out, directory)
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "registration.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"])))
    return int(out["status"] != "REGISTRATION_TRACES_MATCHED")


if __name__ == "__main__":
    sys.exit(main())
