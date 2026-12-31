#!/usr/bin/env python3
"""Probe the original glibc __cxa_atexit provider with retained trusted local imports.

Requires import_atexit.py inputs, GNU readelf and the original build tools.
Copy each configured build before running the shared cxa_atexit.os Make rule.
No source changes, fallback options, target execution or final link. A blocked
frontend, import, native verification or missing atomic profile returns 1.
Broken evidence or tools return 2. The optional coherent RAM contract
applies only to diagnostic emission of the x86-64 provider.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sys


SPEC = importlib.util.spec_from_file_location("compare_atexit", Path(__file__).with_name("compare_atexit.py").resolve())
comparison = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(comparison)
imp, gcc, linux, check = comparison.imp, comparison.gcc, comparison.linux, comparison.check
pin, checked, read, require, exact = imp.pin, imp.checked, imp.read, imp.require, imp.exact
one, glibc = gcc.one, imp.glibc
READELF = Path("/usr/bin/readelf")
SOURCE, OBJECT = "cxa_atexit.c", "cxa_atexit.os"
# Ordered compiler arguments and dependencies after replacing the source,
# configured build, SDK and sysroot paths. GCC and Clang differ.
ACTIONS = {
    "x86_64": ("9843dd8bb9ed245b17a54c02cad5f9f25aec053d75f9af75b308ac41200e489e",
               "fcdfe1bc3bb15e23bf2eedda7e4687707f844bc68f5399ac231ff5757ab48942"),
    "aarch64": ("7d56520b82d083159dc58a8fee6090365687b414a52827608ab0583e0533aea1",
                "8a7989862f80d6c7e66e0f5dd09a78f73bd68a711f52a5ef833b980a55506feb"),
    "riscv64": ("b38551f5c7ce94f1578de4b84b9407755301d877c9b4f6f5fcb7951f73b9e11f",
                "4c58d293a8d8c6039a536c3bd9d2f1fabd9f814408f636472da8ec71ff867916"),
}
# Required glibc version, jump-slot relocation name and ELF type.
VERSIONS = {"x86_64": ("GLIBC_2.2.5", "R_X86_64_JUMP_SLOT", 7),
            "aarch64": ("GLIBC_2.17", "R_AARCH64_JUMP_SLOT", 1026),
            "riscv64": ("GLIBC_2.27", "R_RISCV_JUMP_SLOT", 5)}
# The CLI has no structured native verification error channel. Recognize
# only reviewed diagnostics. Unknown failures require investigation.
NATIVE_REJECTION = """error: ocorec failed
phase: native compilation
cause: {cause}

  --> <native-module>
  This compiler failure has no source span.

O-core pipeline: source -> AST -> typed HIR -> SSA MIR -> target assembly/object.
  O-core native compilation does not construct a hosted O HGraph.

next: check the selected target, assembler, and output path reported in the cause.

"""
CET_REJECTION = NATIVE_REJECTION.format(
    cause="x86-64 CET: expected scalar definitions and external data without nonlocal effects")
ATOMIC_REJECTION = NATIVE_REJECTION.format(
    cause="atomic lowering requires the explicit coherent_ram_v1 execution profile; it does not cover device memory")
ATOMIC_PROFILE = "coherent-ram-v1"
X86 = "x86_64-unknown-none"


def candidates(records):
    return [r for r in records if len(r) >= 8 and r[7].split("@")[0] == "__cxa_atexit"]


def versioned_edge(arch, program, libc):
    """Match the executable's dynsym index, version owner and PLT slot to a default export."""
    version, relocation, kind = VERSIONS[arch]
    records = [line.split() for line in program.splitlines()]
    symbol = "__cxa_atexit"
    imported = one(candidates(records))
    exported = one(candidates(map(str.split, libc.splitlines())))
    require(len(imported) == 9 and int(imported[1], 16) == 0 and re.fullmatch(r"\(\d+\)", imported[8])
            and int(imported[8][1:-1]) > 1 and re.fullmatch(r"[1-9]\d*:", exported[0])
            and imported[2:8] == ["0", "FUNC", "GLOBAL", "DEFAULT", "UND", symbol + "@" + version]
            and len(exported) == 8 and exported[7] == symbol + "@@" + version and int(exported[1], 16) > 0
            and int(exported[2]) > 0 and exported[3:6] == ["FUNC", "GLOBAL", "DEFAULT"]
            and int(exported[6]) > 0, "wrong provider import or export")
    needs, owner = {}, None
    for line in program.splitlines():
        if match := re.search(r"File: (\S+)\s+Cnt:", line):
            owner = match[1]
        if match := re.search(r"Name: (\S+)\s+Flags: (\S+)\s+Version: (\d+)", line):
            require(match[3] not in needs, "ambiguous version requirement")
            needs[match[3]] = (owner, match[1], match[2])
    require(needs.get(imported[8][1:-1]) == ("libc.so.6", version, "none"), "wrong version owner")
    relocs = [r for r in records if len(r) >= 3 and r[2].startswith("R_")]
    row = one(r for r in relocs if len(r) >= 5 and r[4].split("@")[0] == symbol)
    address, info = int(row[0], 16), int(row[1], 16)
    require(row[2] == relocation and int(row[3], 16) == 0 and row[4:] == [imported[7], "+", "0"]
            and info & 0xffffffff == kind and info >> 32 > 0 and imported[0] == f"{info >> 32}:"
            and address > 0 and address % 8 == 0 and sum(abs(int(r[0], 16) - address) < 8 for r in relocs) == 1,
            "changed or crossed registration jump slot")
    return dict(version=version, slot=address, import_index=info >> 32, export_index=int(exported[0][:-1]),
                libc_address=int(exported[1], 16), libc_size=int(exported[2]))


def elf_table(runner, label, path, *flags):
    row = runner.command([READELF, "-W", *flags, path], runner.directory, label)
    require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed readelf " + label)
    return checked(row["stdout"]).read_text()


def binding(runner, obj, spec, checker):
    key = spec["id"]
    arch = linux.ROUTES[key][1]
    report = read(obj["report"])
    target = one(t for t in report["targets"] if t["id"] == key)

    def stage(name):
        return one(s["evidence"] for s in target["stages"] if s["name"] == name and s["status"] == "GREEN")

    reached = checker.reference_dynamic_inputs(read(target["capture"]), spec, stage("observed_reference_output_roles"),
                                              read_pin=check.pinned_isa_buffer)
    require(exact(reached) == exact(stage("observed_reference_dynamic_inputs")), "changed captured DSO graph")
    program = one(reached["programs"])
    reference = obj["lanes"][key]["reference"]
    require(program["name"] == "chibicc" and program["output"] == reference["output"]
            and program["linker"] == reference["linker"], "crossed archive and dynamic link")
    libc = one(row for row in program["reached"] if row["soname"] == "libc.so.6")
    loader = one(row for row in program["reached"] if row["soname"] == Path(program["interpreter"]).name)
    argv = ("-rV", "--dyn-syms")
    exe = elf_table(runner, "reference", checked(program["output"]), *argv)
    lib = elf_table(runner, "libc", checked(libc["snapshot"]), *argv)
    rtld = elf_table(runner, "loader", checked(loader["snapshot"]), *argv)
    require(len(program["reached"]) == 2 and not candidates(map(str.split, rtld.splitlines())),
            "unexpected provider candidates")
    edge = versioned_edge(arch, exe, lib)
    if arch == "aarch64":
        edge["pointer_guard_slot"] = glibc.elf.guard_slot(lib, rtld)
    return dict(linker=reference["linker"], program=program["output"], libc=libc, loader=loader, edge=edge)


def object_symbols(runner, obj, checker):
    nm = runner.command([checked(runner.tools["nm"]), "--extern-only", "--format=posix", obj],
                        runner.directory, "gcc-symbols")
    require(nm["status"] == 0 and not nm["stderr"]["bytes"], "failed GCC symbol inventory")
    defined, undefined = checker.original_symbols(checked(nm["stdout"]).read_bytes())
    rows = [line.split() for line in elf_table(runner, "gcc-elf", obj, "-rs").splitlines()]
    names = ["__cxa_atexit", "__GI___cxa_atexit"]
    public, hidden = [one(r for r in rows if len(r) == 8 and r[7] == name) for name in names]
    require(set(names + ["__new_exitfn", "__internal_atexit", "__exit_funcs", "__exit_funcs_lock",
                         "__new_exitfn_called"]) == defined and int(public[2]) > 0 and int(public[6]) > 0
            and public[1:5] == hidden[1:5] and public[6] == hidden[6] and public[3:6] == ["FUNC", "GLOBAL", "DEFAULT"]
            and hidden[5] == "HIDDEN", "unexpected shared-object definitions")
    used = {r[4] for r in rows if len(r) >= 5 and r[2].startswith("R_") and r[4] in undefined}
    return dict(defined=sorted(defined), undefined=sorted(undefined), with_named_relocation=sorted(used),
                without_named_relocation=sorted(undefined - used), object_function_bytes=int(public[2]))


def action(arch, roots, mirror, argv, fields, depfile, clang):
    source, build, sdk, sysroot = roots
    require(fields[1] == SOURCE, "wrong glibc translation unit")
    pins, logical = [], []
    for name in fields[1:]:
        path = Path(os.path.abspath(source / "stdlib" / name))
        physical = mirror / path.relative_to(build) if path.is_relative_to(build) else path
        item = pin(physical)
        actual = Path(item["path"])
        require(any(actual.is_relative_to(root) for root in (source, mirror, sdk, sysroot)),
                "unexpected compiler dependency")
        pins.append(item)
        original = build / actual.relative_to(mirror) if actual.is_relative_to(mirror) else actual
        logical.append(dict(item, path=str(original)))
    unit = dict(argv=argv, source=logical[0], includes=logical[1:])
    digest = glibc.action_digest({SOURCE: unit}, *roots)
    require(digest == ACTIONS[arch][int(clang)] and pins[0] == pin(source / "stdlib" / SOURCE),
            "changed provider command or ordered dependency list")
    return dict(action_sha256=digest, source=pins[0], includes=pins[1:], dependencies=pin(depfile))


def build(runner, spec, obj, roots, mirror, checker):
    """Only the private copy is writable inside Make's mount namespace."""
    source, original, _, _ = roots
    key = spec["id"]
    arch = linux.ROUTES[key][1]
    target = original / "stdlib" / OBJECT
    output = mirror / "stdlib" / OBJECT
    require(not output.exists() and not output.is_symlink(), "expected a fresh provider compile")
    held = obj["lanes"][key]["commands"][-2]
    args = list(held["argv"])
    bind = args.index("--bind")
    require(args[bind + 1:bind + 3] == [str(original)] * 2 and args[-1] == str(target.with_name(gcc.NAME)),
            "unexpected Make sandbox")
    args[bind + 1], args[-1] = str(mirror), str(target)
    log = linux.command(runner.lane, runner.directory, "make-provider", args, runner.directory, held["environment"])
    require(log["status"] == 0 and output.resolve(strict=True) == output, "shared provider Make failed")
    argv = one(shlex.split(row) for row in checked(log["stdout"]).read_text().splitlines() if f"-o {target} " in row)
    require("-DSHARED" in argv and "-DLIBC_NONSHARED=1" not in argv and "-fstack-protector-strong" in argv,
            "expected the shared, hardened libc build")
    dep = Path(str(output) + ".dt")
    fields = glibc.dependencies(target, dep.read_text())
    record = runner.lane["gcc"] = action(arch, roots, mirror, argv, fields, dep, False)
    record.update(argv=argv, cwd=str(source / "stdlib"), object=check.check_diagnostic_object(output, spec))
    record["symbols"] = object_symbols(runner, output, checker)
    return argv


def rejection(lane, stage, row):
    """Keep the earliest ordinary compiler rejection distinct from a broken setup."""
    if type(row["status"]) is int and row["status"] == 0:
        return False
    require(type(row["status"]) is int and row["status"] == 1, "unexpected failure during " + stage)
    stderr = checked(row["stderr"]).read_bytes()
    lines = stderr.decode().splitlines()
    if stage == "clang":
        errors = [line for line in lines if ": error:" in line or ": fatal error:" in line]
        require(errors and all(re.fullmatch(r".+:[1-9]\d*:[1-9]\d*: error: .+", line) for line in errors),
                "missing source diagnostic or broken Clang driver")
        first = errors[0]
    elif stage in ("verify", "emit"):
        expected = CET_REJECTION if stage == "verify" else ATOMIC_REJECTION
        require(stderr == expected.encode() and not checked(row["stdout"]).read_bytes(),
                "unrecognized native " + stage + " failure")
        first = lines[2]
    else:
        prefix = "cause: LLVM import failed: child exit status: 1; "
        first = one(line for line in lines if line.startswith(prefix))
        error = json.loads(first[len(prefix):])["error"]
        require(error["stage"] == "import" and type(error["message"]) is str and error["message"].strip()
                and exact(error) == exact(read(lane["metadata"])["error"]), "unbound import rejection")
    lane["blocked"] = dict(stage=stage, message=first, status=row["status"], stderr=row["stderr"])
    return True


def clang(runner, spec, config, capture, roots, mirror, argv):
    d, lane = runner.directory, runner.lane
    key = spec["id"]
    arch = linux.ROUTES[key][1]
    cwd, build = roots[0] / "stdlib", roots[1]
    flags = ["--target=" + spec["native_target"]["triple"]]
    if arch != "x86_64":
        profile = config["clang_targets"][key]
        flags += ["--gcc-install-dir=" + profile["gcc_install_dir"]]
        if arch == "riscv64":
            flags += ["-march=" + profile["march"], "-mabi=" + profile["mabi"]]
    # No language or signed-char options from the consuming chibicc build.
    flags += argv[1:]
    sources = capture.clang_inputs(flags, cwd)
    require(sources == [cwd / SOURCE], "ambiguous provider translation unit")
    llvm, dep = d / "original-input.ll", d / "clang.d"
    replay = capture.clang_replay(flags, sources[0], sources, cwd, llvm, dep)
    cc = lane["frontend"] = runner.tools[spec["frontend_tools"]["--native-runtime-cc"]]
    args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--ro-bind", mirror, build, "--bind", d, d, "--unshare-net", "--chdir", cwd, "--", checked(cc), *replay]
    log = linux.command(lane, d, "clang", args, d, runner.environment)
    rejected = rejection(lane, "clang", log)
    fields = dep.read_text().replace("\\\n", " ").split()
    require(fields[:2] == [str(llvm) + ":", SOURCE], "changed Clang input or output")
    normalized = ["$llvm" if arg == str(llvm) else "$dependencies" if arg == str(dep) else arg for arg in replay]
    unit = lane["clang"] = action(arch, roots, mirror, normalized, fields, dep, True)
    require(unit["source"] == lane["gcc"]["source"], "crossed provider source")
    if rejected:
        require(not llvm.exists(), "failed Clang left an unexpected IR artifact")
        return
    unit["original_llvm"] = pin(llvm)
    # Repeat the successful frontend action byte for byte, keeping both logs.
    log = linux.command(lane, d, "clang-repeat", args, d, runner.environment)
    require(log["status"] == 0 and pin(llvm) == unit["original_llvm"] and pin(dep) == unit["dependencies"],
            "unstable Clang capture")


def provider_target(spec, atomic_profile):
    require(spec["import_profiles"] == {} and spec["native_target"].get("atomic_profile") is None,
            "unexpected consumer profile")
    target = dict(spec, native_target=dict(spec["native_target"], strict_fp_profile="integer_only_v1"))
    if atomic_profile is not None:
        require(atomic_profile == ATOMIC_PROFILE and spec["target"] == X86, "unsupported provider atomic profile")
        target["import_profiles"] = {"--atomic-profile": atomic_profile}
        target["native_target"]["atomic_profile"] = "coherent_ram_v1"
    return target


def provider_proof(runner, target):
    """Bind both import stages to one input and one requested execution profile."""
    d, lane = runner.directory, runner.lane
    fresh = pin(d / "fresh-original.native-ir.json")
    proof = pin(d / "readmission.json")
    verification = pin(d / "verification.json")
    admission, module = read(proof), read(fresh)
    llvm, lib = lane["clang"]["original_llvm"], runner.tools["llvm_library"]
    imported = admission["fresh_import_command"]
    flags = [arg for option in target["import_profiles"].items() for arg in option]
    argv = [runner.tools["ocorec"]["path"], llvm["path"], "--input-kind", "llvm-ir", "--emit", "mir",
            "--target", target["target"], "--llvm-library", lib["path"], "--llvm-sha256", lib["sha256"],
            "-o", fresh["path"], *flags, "--llvm-metadata-diagnostics", str(d / "fresh-original.llvm-metadata-diagnostics.json")]
    require(admission["schema"] == "ocore-original-unit-body-readmission-v1"
            and exact(imported) == exact(lane["commands"][-3]) and exact(imported["exit_code"]) == exact(0)
            and imported["argv"][imported["argv"].index("--") + 1:] == argv
            and admission["same_typed_module"] is True and admission["runtime_accepted"] is False
            and admission["original_inputs"] == [llvm] and admission["claimed_module"] == lane["claimed_module"]
            and admission["fresh_module"] == fresh and admission["compiler"] == runner.tools["ocorec"]
            and admission["parser"] == lib and exact(module["target"]) == exact(target["native_target"]),
            "unbound provider verification or profile")
    canonical = admission["claimed_typed_canonical"]
    require(canonical == pin(d / "claimed-canonical.native-ir.json")
            and exact(read(canonical)) == exact(module) == exact(read(lane["claimed_module"])),
            "claimed and reimported provider modules differ")
    for evidence, unit in ((verification, fresh), (admission["claimed_verification"], lane["claimed_module"])):
        receipt = read(evidence)
        require(receipt["format"] == "ocore-native-verification-v1" and receipt["verifier"] == "ocore-native-v1"
                and receipt["scope"] == "structural_ir_verification" and receipt["verified"] is True
                and receipt["module_sha256"] == unit["sha256"] and exact(receipt["target"]) == exact(module["target"]),
                "unbound provider verifier receipt")
    raw = admission["metadata_diagnostics"]
    diagnostics = read(admission["metadata_diagnostic_receipt"])
    require(raw["validated"] is True and exact(diagnostics["diagnostics"]) == exact(raw)
            and pin(d / "fresh-original.llvm-metadata-diagnostics.json") ==
                {k: raw[k] for k in ("path", "bytes", "sha256")}
            and raw["sha256"] == lane["metadata"]["sha256"], "crossed provider metadata")
    # Recheck the independent source inventory after the last writable
    # compiler operation, including when emission failed before returning.
    source, preservation = pin(d / "original.json"), pin(d / "preservation.json")
    original = runner.reader.read(checked(llvm))
    require(exact(original) == exact(read(source))
            and exact(runner.inventory.check_inventory(original, module)) == exact(read(preservation)),
            "changed provider source comparison")
    return dict(original_ir_readmission=proof, module=fresh, verification=verification,
                source_inventory=source, preservation=preservation,
                metadata_diagnostic_receipt=admission["metadata_diagnostic_receipt"],
                claimed_verification=admission["claimed_verification"])


def omitted_atomic_profile(runner, target):
    """Keep the original failed emission. Never retry with different assumptions."""
    d, lane = runner.directory, runner.lane
    obj = d / "diagnostic.o"
    evidence = provider_proof(runner, target)
    row = lane["commands"][-1]
    compiler = runner.tools["ocorec"]
    args = [compiler["path"], evidence["module"]["path"], "--input-kind", "native-ir", "--emit", "obj",
            "--target", X86, "-o", str(obj)]
    require(target["target"] == X86 and not target["import_profiles"]
            and target["native_target"].get("atomic_profile") is None
            and row["argv"][row["argv"].index("--") + 1:] == args
            and row["stderr"] == pin(d / "emit-fresh.stderr")
            and exact(row["exit_code"]) == exact(1) and not obj.exists() and not obj.is_symlink(),
            "unexpected atomic emission failure")
    require(rejection(lane, "emit", row), "missing atomic-profile rejection")
    lane["before_rejected_emission"] = evidence


def admit(runner, spec, atomic_profile=None):
    d, lane = runner.directory, runner.lane
    llvm = checked(lane["clang"]["original_llvm"])
    lib = runner.tools["llvm_library"]
    mir, metadata = d / "module.native-ir.json", d / "import-metadata.json"
    target = provider_target(spec, atomic_profile)
    lane["provider_import_profiles"] = target["import_profiles"]
    args = [checked(runner.tools["ocorec"]), llvm, "--input-kind", "llvm-ir", "--emit", "mir",
            "--target", spec["target"], "--llvm-library", checked(lib), "--llvm-sha256", lib["sha256"],
            "-o", mir, "--llvm-metadata-diagnostics", metadata]
    for option, value in target["import_profiles"].items():
        args += [option, value]
    child = runner.command(args, d, "import-provider")
    lane["metadata"] = pin(metadata)
    receipt = read(lane["metadata"])
    # The worker finishes LLVM import before ocorec verifies the temporary
    # NativeModule. A verifier failure must leave no published MIR.
    complete = receipt["import_complete"]
    require(receipt["schema"] == "ocore.raw-llvm-metadata-diagnostics/v1"
            and receipt["parser"]["sha256"] == lib["sha256"]
            and exact(receipt["parser"]) == exact(lane["consumer"]["readmission"]["metadata_diagnostics"]["parser"])
            and receipt["input_sha256"] == lane["clang"]["original_llvm"]["sha256"]
            and type(receipt["input_bytes"]) is int and receipt["input_bytes"] == lane["clang"]["original_llvm"]["bytes"]
            and type(complete) is bool and complete == ("error" not in receipt)
            and (complete or child["status"] != 0), "crossed provider diagnostics")
    if child["status"] != 0:
        require(not mir.exists() and not mir.is_symlink(), "failed import left an unexpected module")
        require(not complete or spec["target"] == X86, "unexpected native verifier target")
    if rejection(lane, "verify" if complete else "import", child):
        return
    lane["claimed_module"] = pin(mir)
    require(exact(read(lane["claimed_module"])["target"]) == exact(target["native_target"]),
            "claimed provider profile differs")
    try:
        result = check.Runner.readmit_unit(runner, lane["clang"], lane["claimed_module"], target, d)
    except check.Unmet as exc:
        if atomic_profile is not None or str(exc) != "fresh owned diagnostic object emission failed":
            raise
        omitted_atomic_profile(runner, target)
        return
    require(spec["target"] != X86 or atomic_profile == ATOMIC_PROFILE, "unprofiled provider emission")
    require(result["status"] == "GREEN" and result["original_inputs"] == [lane["clang"]["original_llvm"]]
            and result["complete_olangc_artifact"] is False and result["claimed_module"] == lane["claimed_module"]
            and all(result[key] == value for key, value in provider_proof(runner, target).items()),
            "provider unit readmission failed")
    lane["readmission"] = result


def probe(lane, directory, imports, root, obj, base, config, spec, checker, inventory, capture, atomic_profile):
    key = spec["id"]
    _, arch, _ = linux.ROUTES[key]
    consumer = directory / "consumer"
    consumer.mkdir()
    # Validate the retained atexit.oS selection, toolchain, build sandbox and
    # ordered Make invocation before reusing it for cxa_atexit.os.
    replay = imp.Replay(lane["consumer"], consumer, config, inventory)
    comparison.original_inputs(replay, imports["lanes"][key], root, obj, base, spec, checker, capture, config)
    runner = imp.Replay(lane, directory, config, inventory)
    lane["binding"] = binding(runner, obj, spec, checker)
    source = Path(obj["lanes"][key]["compile"]["cwd"]).parent
    original = base / key / "build"
    sdk = Path("/usr/lib/gcc") if arch == "x86_64" else base / "packages" / arch
    sysroot = Path("/usr") if arch == "x86_64" else Path(config["clang_targets"][key]["sysroot"])
    roots = source, original, sdk, sysroot
    mirror = directory / "configured"
    require(original.resolve(strict=True) == original, "unexpected build directory")
    lane["build_before"] = glibc.tree_identity(original)
    shutil.copytree(original, mirror, symlinks=True)
    require(glibc.tree_identity(mirror) == lane["build_before"], "inconsistent private copy")
    try:
        argv = build(runner, spec, obj, roots, mirror, checker)
        lane["private_build"] = glibc.tree_identity(mirror)
        clang(runner, spec, config, capture, roots, mirror, argv)
        if "blocked" not in lane:
            admit(runner, spec, atomic_profile if arch == "x86_64" else None)
        require(glibc.tree_identity(mirror) == lane["private_build"], "configured copy changed during capture")
    finally:
        lane["build_after"] = glibc.tree_identity(original)
        require(lane["build_after"] == lane["build_before"], "original build changed during capture")
    lane["status"] = "BLOCKED" if "blocked" in lane else "UNIT_READMITTED"


def recheck(lane, original, mirror):
    require(glibc.tree_identity(original) == lane["build_before"]
            and glibc.tree_identity(mirror) == lane["private_build"], "changed configured build")
    for key in ("metadata", "claimed_module"):
        if key in lane:
            checked(lane[key])
    if result := lane.get("readmission", lane.get("before_rejected_emission")):
        for key in ("module", "verification", "claimed_verification", "original_ir_readmission",
                    "metadata_diagnostic_receipt", "source_inventory", "preservation"):
            checked(result[key])
        proof = read(result["original_ir_readmission"])
        checked(proof["claimed_typed_canonical"])
        checked({k: proof["metadata_diagnostics"][k] for k in ("path", "bytes", "sha256")})
        if "readmission" in lane:
            checked(result["fresh_owned_diagnostic_object"])
    obj = lane["gcc"]["object"]
    checked({k: obj[k] for k in ("path", "sha256", "bytes")})
    for stage in ("gcc", "clang"):
        unit = lane[stage]
        checked(unit["dependencies"])
        for item in [unit["source"], *unit["includes"]]:
            checked(item)
            path = Path(item["path"])
            if path.is_relative_to(mirror):
                upstream = original / path.relative_to(mirror)
                require(pin(upstream) == dict(item, path=str(upstream)), "changed generated header")
    if "original_llvm" in lane["clang"]:
        checked(lane["clang"]["original_llvm"])


def observe(out, directory):
    imports, obj, config, base, targets, checker, inventory, capture = comparison.trusted_setup(out, directory)
    require(not directory.is_relative_to(base), "place output outside the GCC capture")
    out["helpers"].extend([pin(__file__), pin(READELF)])
    root = Path(out["imports"]["path"]).parent
    for key, spec in targets.items():
        lane = out["lanes"][key] = dict(status="FAILED", commands=[], consumer=dict(commands=[]))
        try:
            d = directory / key
            d.mkdir()
            probe(lane, d, imports, root, obj, base, config, spec, checker, inventory, capture,
                  out["x86_64_provider_atomic_profile"])
        except Exception as exc:
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    imp.inputs(obj, base)
    require(imp.toolchain(config, read(obj["toolchain"])) == imports["sysroot"], "toolchain changed")
    for item in [out["imports"], out["toolchain"], out["objects"], *out["helpers"], *imports["helpers"],
                 *config["tools"].values()]:
        checked(item)
    for lane in [out, *out["lanes"].values(), imports, *imports["lanes"].values()]:
        gcc.recheck_logs(lane["commands"])
    for key, lane in out["lanes"].items():
        gcc.recheck_logs(lane["consumer"]["commands"])
        if lane["status"] != "FAILED":
            recheck(lane, base / key / "build", directory / key / "configured")
        if "binding" in lane:
            edge = lane["binding"]
            for item in [edge["program"], edge["libc"]["snapshot"], edge["loader"]["snapshot"]]:
                checked(item)
    if not out["failures"]:
        require(out["lanes"].keys() == linux.ROUTES.keys(), "incomplete target set")
        out["status"] = ("BLOCKED" if any("blocked" in lane for lane in out["lanes"].values())
                         else "SELECTED_UNITS_READMITTED")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--imports", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--atomic-profile", choices=[ATOMIC_PROFILE],
                        help="select coherent RAM only for x86-64 provider diagnostics, never device memory")
    args = parser.parse_args()
    directory = args.output.resolve()
    if directory.is_relative_to(args.imports.resolve().parent):
        parser.error("place output outside the import directory")
    try:
        directory.mkdir()
    except OSError as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.glibc-cxa-atexit-probe/v1", status="FAILED", failures=[], commands=[], lanes={},
               scope="Static version requirements and exports in the captured program and its reached DSOs. "
                     "Separate original-source shared-provider compilation. No final libc rebuild, loader "
                     "resolution, linkage or execution.",
               x86_64_provider_atomic_profile=args.atomic_profile,
               runtime_accepted=False, native_execution_qualified=False, dependency_closure_complete=False,
               source_provider_ownership_complete=False, compiler_semantics_qualified=False,
               linked_provider_identity_verified=False)
    try:
        linux.linux.directory(directory)
        out["imports"] = pin(args.imports)
        observe(out, directory)
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "provider.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    blocked = {key: lane["blocked"]["message"] for key, lane in out["lanes"].items() if "blocked" in lane}
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"], blocked=blocked)))
    return {"BLOCKED": 1, "FAILED": 2, "SELECTED_UNITS_READMITTED": 0}[out["status"]]


if __name__ == "__main__":
    sys.exit(main())
