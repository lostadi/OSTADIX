"""Reconstruct retained GCC inputs for the original glibc cxa_atexit.os probe.

Trusted local reports and original pinned checkout only. Never run a saved
command. The upstream capture validator uses Git to recheck source identity.
GCC producer evidence cannot admit a runtime or override a Clang rejection.
"""
import importlib.util
import os
from pathlib import Path
import shlex
import sys

SPEC = importlib.util.spec_from_file_location("provider", Path(__file__).with_name("probe_cxa_atexit.py").resolve())
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)
imp, gcc, glibc, check = probe.imp, probe.gcc, probe.glibc, probe.check
pin, checked, read, exact, require = probe.pin, probe.checked, probe.read, probe.exact, probe.require
GATES = ("runtime_accepted", "compiler_semantics_qualified", "source_provider_ownership_complete",
         "native_execution_qualified", "dependency_closure_complete")
# Original GCC driver, cc1, GNU as and Clang diagnostic for the selected SDKs.
TOOLS = {
    "x86_64": ("b5f1b773a7c733738352000c92a077dc5852a1a2fc6d836b1e411be1e9ec5f88",
               "30510b346885152c4fce41d2b501751c95d3690b1c34eaa04ebb970e70eae620",
               "cb72133e568e798f7110b2b8b7322c8ede627cb046de08df19c53d127ef5cbd8",
               "43c10d415da1b376cf31360deaee257fcba804c67653129447a7d76bf9b81e35"),
    "aarch64": ("8487ff08df4a785d6f596663a0b1416afe18638c75cf5fa34f036e3d51324515",
                "c8427dd0c47f8e4008e97b9d94010284354440eac6ffc451a8d3537a5bc02d75",
                "68132279f9d768ecfac383270213c2f857601996e0b7ef476a2f3533bae36ccd",
                "7c7a877b65e151b3a265c61672fadbc73cd640a32e2d8ac1e20f3fff9ca20366"),
    "riscv64": ("84a75ae52c136be17eaee5d2e25b46e5765d5f22c4f2eca3150c6198baefd88b",
                "2c81c2740fce02e02ac578588626f4dbf197dd01021b2cd30186207c71074fdf",
                "28c12cf258993445acd3bc79183d9d5a6a24e6876d8157fa822813061eaebf66",
                "f9e61916e7d79e982874b1e224df62fc8a03adb67a79344307c4a6a43e863b23"),
}


def setup(provider_path):
    provider = pin(provider_path)
    directory = Path(provider["path"]).parent
    report = read(provider)
    imports = read(report["imports"])
    base = Path(report["objects"]["path"]).parent
    comparison = probe.comparison
    paths = (comparison.__file__, comparison.PROBE, sys.executable, "/usr/bin/bwrap",
             imp.__file__, probe.__file__, probe.READELF)
    original = (imp.__file__, gcc.__file__, check.__file__, glibc.__file__, "/usr/bin/bwrap", "/usr/bin/python3")
    require(report["schema"] == "ostadix.glibc-cxa-atexit-probe/v1" and report["status"] == "BLOCKED"
            and report["x86_64_provider_atomic_profile"] == probe.ATOMIC_PROFILE
            and report["linked_provider_identity_verified"] is False
            and imports["schema"] == "ostadix.glibc-atexit-import/v1" and imports["status"] == "SELECTED_UNITS_VERIFIED"
            and exact(report["helpers"]) == exact([pin(p) for p in paths])
            and exact(imports["helpers"]) == exact([pin(p) for p in original])
            and all(item["failures"] == [] and item["lanes"].keys() == probe.linux.ROUTES.keys()
                    and all(item[k] is False for k in GATES) for item in (report, imports))
            and all(exact(report[k]) == exact(imports[k]) for k in ("toolchain", "objects")),
            "incomplete or crossed original glibc provider")
    obj, config = read(report["objects"]), read(report["toolchain"])
    imp.inputs(obj, base)
    capture = read(obj["report"])
    tools, targets, checker = gcc.inputs(capture)
    require(exact(obj["toolchain"]) == exact(capture["toolchain"])
            and exact(imp.toolchain(config, tools)) == exact(imports["sysroot"])
            and imports["sysroot"]["sha256"] == obj["sysroot"]["sha256"], "changed original toolchain")
    for item, root in [(report, directory), (imports, Path(report["imports"]["path"]).parent)]:
        comparison.held_commands(item["commands"], root, config,
                                 [("targets", root, [config["tools"]["ocorec"]["path"], "--list-targets"])])
        require(exact(read(item["commands"][0]["stdout"])) == exact(read(capture["isa_coverage"]["catalog"])),
                "crossed target catalog")
    return dict(provider=provider, report=report, directory=directory, base=base, targets=targets,
                checker=checker, config=config, objects=obj, imports=imports)


def producers(arch, sdk, held, argv):
    host = arch == "x86_64"
    prefix = Path("/usr") if host else sdk / "usr"
    system, version = ("gcc", "15") if host else ("gcc-cross", "13")
    triple = arch + "-linux-gnu"
    driver = prefix / "bin" / (triple + ("-gcc" if host else "-gcc-13"))
    frontend = prefix / "libexec" / system / triple / version / "cc1"
    assembler = prefix / "bin" / (triple + "-as")
    pins = [pin(p) for p in (driver, frontend, assembler)]
    require(argv[0] == str(driver) and pins[1]["path"] == str(frontend) and pins[2]["path"] == str(assembler)
            and exact(pins[::2]) == exact([held["tools"][0], held["tools"][2]])
            and tuple(p["sha256"] for p in pins) == TOOLS[arch][:3]
            and all(os.access(p["path"], os.X_OK) for p in pins), "changed GCC, cc1 or assembler")
    return dict(zip(("producer", "frontend", "assembler"), pins))


def builds(saved, mount, mirror):
    require(mount.resolve(strict=True) == mount and mirror.resolve(strict=True) == mirror and mount != mirror
            and exact(glibc.tree_identity(mount)) == exact(saved["build_before"]) == exact(saved["build_after"])
            and exact(glibc.tree_identity(mirror)) == exact(saved["private_build"]), "changed configured build")
    # GNU Make rewrites the previous atexit dependency file in the private
    # copy. Everything else except the two cxa outputs must be unchanged.
    dep = Path("stdlib/atexit.oS.dt")
    converted = dep.with_suffix(".d")
    outputs = {Path("stdlib/" + probe.OBJECT + suffix) for suffix in ("", ".dt")}
    files = {item.relative_to(mount) for item in mount.rglob("*")}
    copies = {item.relative_to(mirror) for item in mirror.rglob("*")}
    require(dep in files and not ({converted} | outputs) & files
            and copies == (files - {dep}) | {converted} | outputs, "changed private build entries")
    for path in files - {dep}:
        before, after = mount / path, mirror / path
        if before.is_symlink():
            require(after.is_symlink() and os.readlink(before) == os.readlink(after), "changed build link")
        else:
            require(not after.is_symlink() and ((before.is_dir() and after.is_dir()) or
                    (before.is_file() and after.is_file() and before.read_bytes() == after.read_bytes())),
                    "changed generated file")
    require(all(p.resolve(strict=True) == p and p.is_file() and p.stat().st_nlink == 1
                for p in [mount / dep, mirror / converted, *(mirror / p for p in outputs)])
            and (mirror / converted).read_bytes() == (mount / dep).read_bytes().replace(
                str(mount).encode() + b"/", b"$(common-objpfx)"), "changed Make dependencies or linked output")


def command(row, name, directory, argv, environment, status):
    expected = dict(argv=list(map(str, argv)), cwd=str(directory), environment=environment, status=status,
                    stdout=pin(directory / (name + ".stdout")), stderr=pin(directory / (name + ".stderr")))
    require(exact(row) == exact(expected), "changed " + name + " command, environment or log")


def make(held, directory, row, roots, mirror):
    source, mount, _, _ = roots
    old = held["commands"][-2]
    args = list(old["argv"])
    target = mount / "stdlib" / probe.OBJECT
    require(args[8:15] == ["--bind", str(mount), str(mount), "--unshare-net", "--chdir", str(mount), "--"]
            and args[-1] == str(target.with_name(gcc.NAME)), "unexpected original Make sandbox")
    args[9], args[-1] = str(mirror), str(target)
    command(row, "make-provider", directory, args, old["environment"], 0)
    lines = checked(row["stdout"]).read_text().splitlines()
    cwd = source / "stdlib"
    require(not row["stderr"]["bytes"] and len(lines) == 3 and lines[0] == f"make: Entering directory '{cwd}'"
            and lines[2] == f"make: Leaving directory '{cwd}'" and "$" not in lines[1], "unexpected Make log")
    argv = shlex.split(lines[1])
    require(argv[:len(old["environment"]["CC"].split())] == old["environment"]["CC"].split()
            and "-pipe" in argv and "-DSHARED" in argv and "-fstack-protector-strong" in argv
            and argv[-8:] == ["-o", str(target), "-MD", "-MP", "-MF", str(target) + ".dt", "-MT", str(target)],
            "unexpected GCC action")
    return argv, args[:15], old["environment"]


class Records:
    """Read previously saved nm/readelf invocations through the original probe parsers."""

    def __init__(self, directory, config, rows):
        self.directory, self.config, self.tools, self.rows = directory, config, config["tools"], iter(rows)

    def command(self, args, cwd, label):
        row = next(self.rows, None)
        probe.comparison.held_commands([row], self.directory, self.config, [(label, cwd, args)])
        return row


def readmission(saved, directory, config, target, source, provider):
    """Check Clang diagnostics using the saved commands, never executing their argv."""
    oc = config["tools"]["ocorec"]["path"]
    lib = config["tools"]["llvm_library"]
    triple = target["target"]
    flags = ["--atomic-profile", probe.ATOMIC_PROFILE] if provider else []
    llvm = source / "original-input.ll"
    d = directory
    claimed, fresh, obj = source / "module.native-ir.json", d / "fresh-original.native-ir.json", d / "diagnostic.o"
    native = ["--input-kind", "native-ir"]
    raw = [oc, llvm, "--input-kind", "llvm-ir", "--emit", "mir", "--target", triple,
           "--llvm-library", lib["path"], "--llvm-sha256", lib["sha256"], "-o"]
    ops = [
        ("import-provider", [*raw, claimed, "--llvm-metadata-diagnostics", d / "import-metadata.json", *flags]),
        ("verify-claimed", [oc, claimed, *native, "--verify-native", "--receipt", d / "claimed-verification.json"]),
        ("canonicalize-claimed", [oc, claimed, *native, "--emit", "mir", "--target", triple,
                                  "-o", d / "claimed-canonical.native-ir.json"]),
        ("metadata-diagnostics-help", [oc, "--help"]),
        ("import-original", [*raw, fresh, *flags, "--llvm-metadata-diagnostics",
                             d / "fresh-original.llvm-metadata-diagnostics.json"]),
        ("verify-fresh", [oc, fresh, *native, "--verify-native", "--receipt", d / "verification.json"]),
        ("emit-fresh", [oc, fresh, *native, "--emit", "obj", "--target", triple, "-o", obj]),
    ]
    probe.comparison.held_commands(saved["commands"][8:] if provider else saved["commands"], d, config,
                                   [(k, d, args) for k, args in (ops if provider else ops[1:])])
    admission = saved["readmission"]
    proof = read(admission["original_ir_readmission"])
    require(admission["status"] == "GREEN" and admission["complete_olangc_artifact"] is False
            and exact(admission["original_inputs"]) == exact(proof["original_inputs"]) == exact([pin(llvm)])
            and exact(admission["module"]) == exact(proof["fresh_module"]) == exact(pin(fresh))
            and exact(admission["claimed_module"]) == exact(pin(claimed))
            and proof["runtime_accepted"] is False and proof["same_typed_module"] is True
            and exact(proof["fresh_import_command"]) == exact(saved["commands"][-3])
            and exact(admission["fresh_owned_diagnostic_object"]) == exact(pin(obj))
            and exact(admission["diagnostic_object_profile"]) == exact(check.check_diagnostic_object(obj, target))
            and read(admission["module"])["provenance"]["input_sha256"] == pin(llvm)["sha256"],
            "changed Clang result")
    if provider:
        metadata = check.validate_metadata_diagnostics(d / "import-metadata.json", read(admission["module"]),
                                                       pin(llvm), lib)
        require(saved["status"] == "UNIT_READMITTED" and "blocked" not in saved
                and exact(saved["claimed_module"]) == exact(pin(claimed))
                and exact(saved["metadata"]) == exact(pin(d / "import-metadata.json"))
                and metadata["sha256"] == admission["metadata_diagnostics"]["sha256"]
                and saved["provider_import_profiles"] == target["import_profiles"], "changed x86-64 Clang result")


def clang(saved, directory, key, spec, config, roots, mirror, arch, argv):
    rows = saved["commands"]
    host = arch == "x86_64"
    require(len(rows) == (15 if host else 7), "changed provider command count")
    cwd, llvm, dep = roots[0] / "stdlib", directory / "original-input.ll", directory / "clang.d"
    frontend = config["tools"][spec["frontend_tools"]["--native-runtime-cc"]]
    require(exact(frontend) == exact(saved["frontend"]), "changed Clang")
    flags = ["--target=" + spec["native_target"]["triple"]]
    if not host:
        target = config["clang_targets"][key]
        flags += ["--gcc-install-dir=" + target["gcc_install_dir"]]
        if arch == "riscv64":
            flags += ["-march=" + target["march"], "-mabi=" + target["mabi"]]
    flags += argv[1:]
    capture = imp.load(checked(config["tools"]["capture_verifier"]))
    sources = capture.clang_inputs(flags, cwd)
    require(sources == [cwd / probe.SOURCE], "changed Clang input")
    replay = capture.clang_replay(flags, sources[0], sources, cwd, llvm, dep)
    args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--ro-bind", mirror, roots[1], "--bind", directory, directory, "--unshare-net", "--chdir", cwd,
            "--", checked(frontend), *replay]
    env = imp.Replay({}, directory, config, None).environment
    command(rows[6], "clang", directory, args, env, int(not host))
    require(not rows[6]["stdout"]["bytes"] and rows[6]["stderr"]["sha256"] == TOOLS[arch][3],
            "unexpected Clang diagnostics")
    fields = dep.read_text().replace("\\\n", " ").split()
    require(fields[:2] == [str(llvm) + ":", probe.SOURCE], "changed Clang dependency target")
    normal = ["$llvm" if arg == str(llvm) else "$dependencies" if arg == str(dep) else arg for arg in replay]
    unit = probe.action(arch, roots, mirror, normal, fields, dep, True)
    if host:
        command(rows[7], "clang-repeat", directory, args, env, 0)
        unit["original_llvm"] = pin(llvm)
        require(not rows[7]["stdout"]["bytes"] and rows[7]["stderr"]["sha256"] == TOOLS[arch][3],
                "changed repeated Clang result")
        readmission(saved, directory, config, probe.provider_target(spec, probe.ATOMIC_PROFILE), directory, True)
    else:
        rejection = {}
        require(probe.rejection(rejection, "clang", rows[6]) and saved["status"] == "BLOCKED"
                and exact(saved["blocked"]) == exact(rejection["blocked"])
                and not {"readmission", "metadata", "claimed_module", "provider_import_profiles"} & saved.keys()
                and not llvm.exists() and not llvm.is_symlink(), "changed Clang rejection")
    require(exact(unit) == exact(saved["clang"]), "crossed Clang inputs")


def lane(context, target):
    report, config, obj = context["report"], context["config"], context["objects"]
    require(target in probe.linux.ROUTES, "unknown target")
    saved, held = report["lanes"][target], obj["lanes"][target]
    spec, checker = context["targets"][target], context["checker"]
    arch = probe.linux.ROUTES[target][1]
    directory = context["directory"] / target
    mirror = directory / "configured"
    _, roots = imp.original(obj, context["base"], target, spec, checker, config)
    source, mount, sdk, _ = roots
    builds(saved, mount, mirror)
    imported = context["imports"]["lanes"][target]
    parent = Path(report["imports"]["path"]).parent / target
    consumer_target = dict(spec, native_target=dict(spec["native_target"], strict_fp_profile="integer_only_v1"))
    readmission(saved["consumer"], directory / "consumer", config, consumer_target, parent, False)
    probe.comparison.held_readmission(imported, saved["consumer"]["readmission"], parent)
    rows = saved["commands"]
    gcc.recheck_logs(rows)
    require(len(rows) >= 7, "missing original commands")
    runner = Records(directory, config, rows[:3] + rows[4:6])
    require(exact(probe.binding(runner, obj, spec, checker)) == exact(saved["binding"]),
            "crossed reference provider binding")
    argv, sandbox, environment = make(held, directory, rows[3], roots, mirror)
    compiler = producers(arch, sdk, held, argv)
    output = mirror / "stdlib" / probe.OBJECT
    dep = output.with_suffix(".os.dt")
    fields = glibc.dependencies(mount / "stdlib" / probe.OBJECT, dep.read_text())
    expected = probe.action(arch, roots, mirror, argv, fields, dep, False)
    expected.update(argv=argv, cwd=str(source / "stdlib"), object=check.check_diagnostic_object(output, spec),
                    symbols=probe.object_symbols(runner, output, checker))
    require(exact(expected) == exact(saved["gcc"]), "crossed GCC compilation or outputs")
    clang(saved, directory, target, spec, config, roots, mirror, arch, argv)
    probe.recheck(saved, mount, mirror)
    checked(context["provider"])
    return dict(argv=argv, cwd=expected["cwd"], source=expected["source"], object=pin(output),
                dependencies=expected["dependencies"], includes=expected["includes"],
                action_sha256=expected["action_sha256"], mirror=str(mirror), mount=str(mount),
                environment=environment, sandbox=sandbox, private_build=saved["private_build"],
                blocked=saved.get("blocked"), **compiler)
