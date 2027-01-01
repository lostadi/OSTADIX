"""Bind the trusted original sighold Make action to its compiler receipts and objects."""

from typing import NamedTuple
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import shlex
import sys

spec = importlib.util.spec_from_file_location("cross", Path(__file__).with_name("check_cross_errno_inputs.py"))
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)
jump, trace, p = cross.jump, cross.trace, cross.p
expect, require, checked, read, pin, exact = jump.expect, jump.require, jump.checked, jump.read, jump.pin, jump.exact
HELPER = Path(__file__).with_name("sighold_inventory.py").resolve()
inventory = p.imp.load(HELPER)
MANIFEST = HELPER.with_name("glibc-sighold.lock.json")
PROFILE = "ostadix.glibc-sighold-probe/v1"
NAME = "sighold"


FAILURE = "symbol closure requires verified Linux stack guard and failure providers"
BLOCKED = "STACK_GUARD_BLOCKED"
DIAGNOSTIC = "VERIFIED_EMITTED_DIAGNOSTIC"
IMPORT = "IMPORT_BLOCKED"
PROVIDERS = ("__GI_sigemptyset", "__GI_sigaddset", "__GI___sigprocmask")
LOCAL = "__stack_chk_fail_local"


class Action(NamedTuple):
    name: str
    folder: str
    inventory: object
    helper: Path
    manifest: Path
    profile: str
    blocked: str
    failure: str
    syscall_profile: str = ""
    prior_symbol: str = NAME
    prior_error: str = "sspstrong storage requires stack guard lowering"

    @property
    def label(self):
        return self.name.replace("_", "-")

    @property
    def flags(self):
        return ["--linux-syscall-profile", self.syscall_profile] if self.syscall_profile else []


ACTION = Action(NAME, "signal", inventory, HELPER, MANIFEST, PROFILE, BLOCKED, FAILURE)


def recipe(gcc, roots, base, target, config, package, *, spec=ACTION):
    source, build, _, _ = roots
    key = target["id"]
    prefix = ["--target=" + target["native_target"]["triple"]]
    if key != jump.lock.KEY:
        c = config["clang_targets"][key]
        prefix.append("--gcc-install-dir=" + c["gcc_install_dir"])
        if p.linux.ROUTES[key][1] == "riscv64":
            prefix += ["-march=" + c["march"], "-mabi=" + c["mabi"]]
    # Keep original flags and spelling, redirect outputs and select retained generated inputs.
    args = gcc["argv"][1:]
    opts = [arg.replace(str(build), str(base / "configured") if i < len(args) - 8 else "{build}")
            .replace(str(source), "{source}") for i, arg in enumerate(args)]
    cwd = base / "product/capture/source-origin/source" / spec.folder
    if spec.syscall_profile:
        # Keep the source location of inline assembly independent of the output root.
        header = base / "configured/libc-modules.h"
        index = p.one(i for i, arg in enumerate(opts) if arg == str(header))
        require(index > 0 and opts[index - 1] == "-include", "expected generated modules header")
        opts[index] = os.path.relpath(header, cwd)
    if key != jump.lock.KEY:
        opts.extend(["-include", os.path.relpath(base / "declarations/hidden.h", cwd)])
    return dict(schema="ocore-runtime-recipe-v1", name="glibc-shared-" + spec.label + "-action-" + key, source=package,
                toolchain=dict(llvm_version="22.1.6"), intended_targets=[target["target"]],
                source_inventory_helper=pin(spec.helper), commands=[
                    dict(name="output-directory", argv=["/usr/bin/mkdir", "{build}/" + spec.folder]),
                    dict(name=spec.inventory.RULE["build_step"], cwd="{source}/" + spec.folder, argv=["{cc}", *prefix, *opts]),
                    dict(name="inventory", argv=[sys.executable, "-IB", str(spec.helper), "{recipe_dir}/recipe.json",
                                                 "{source}", "{build}", "{output}"])],
                coverage=dict(require_full_unit_inventory=True, required_units=[dict(spec.inventory.RULE, id=spec.name)],
                              required_outputs=[spec.inventory.OBJECT], audit_roots=["{build}"]))


def make_steps(roots, base, host, *, spec=ACTION):
    source, build = roots[:2]
    args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--bind", base / "configured", build, "--unshare-net", "--chdir", build, "--",
            "/usr/bin/make", "-r", "-C"]
    if host:
        yield "constants", [*args, source / "csu", "objdir=" + str(build), build / "sem_t-align.h"]
    yield "make-" + spec.name, [*args, source / spec.folder, "objdir=" + str(build), build / spec.inventory.OBJECT]


def gcc_action(lane, base, target, roots, environment, selected, *, spec=ACTION):
    """Recover the exact Make command, pin every dependency and reject any extra generated file."""
    source, build, _, _ = roots
    host, mirror = target["id"] == jump.lock.KEY, base / "configured"
    for row, (label, args) in zip(lane["commands"], make_steps(roots, base, host, spec=spec), strict=True):
        jump.inputs.command(row, label, base, args, environment, 0)
    log = checked(pin(base / f"make-{spec.name}.stdout")).read_text().splitlines()
    argv = p.one(shlex.split(line) for line in log if f"-o {build / spec.inventory.OBJECT} " in line)
    expect(lane["gcc_tools"], producer=pin(argv[0]))
    gcc = jump.gcc_unit(roots, mirror, spec.name, argv, folder=spec.folder)
    expect(gcc, **selected["gcc"])
    expect(gcc["object"], sha256=selected["gcc_object_sha256"])
    require(gcc["inputs"][0] == pin(source / spec.inventory.RULE["source"]), "wrong signal source")
    gcc["diagnostic_object"] = p.check.check_diagnostic_object(checked(gcc["object"]), target)
    new = {Path(spec.inventory.OBJECT + suffix) for suffix in ("", ".dt")}
    if host:
        new.update((Path("sem_t-align.h"), Path("sem_t-align.h.d")))
    if spec.syscall_profile:
        new.update(map(Path, ("nptl/multidir.mk", "unwindbuf.h", "unwindbuf.h.d")))
        if host:
            new.update(map(Path, ("descr-const.h", "descr-const.h.d")))
    generated = jump.lock.generated_files(build, mirror, Path(spec.folder), new)
    return dict(gcc={spec.name: gcc}, generated=generated, original_build=jump.lock.tree(build),
                private_build=jump.lock.tree(mirror))


def early(source, base, *, spec=ACTION):
    data, inputs = jump.early_strtod(source, read(pin(jump.EARLY_MANIFEST)))
    path = base / "declarations/hidden.h"
    require(path.read_bytes() == data, "changed early strtod declaration")
    return dict(inputs=inputs, generated=pin(path), actions=[spec.name])


def capture(lane, base, target, roots, package, selected, config, *, spec=ACTION):
    """Reconstruct the single compiler invocation and source-action lineage from retained inputs."""
    product, mirror = base / "product", base / "configured"
    source, build = product / "capture/source-origin/source", product / "build"
    host, tools = target["id"] == jump.lock.KEY, config["tools"]
    claimed = read(pin(base / "recipe.json"))
    expected = recipe(lane["gcc"][spec.name], roots, base, target, config, package, spec=spec)
    # A trace checkout may differ from the original source receipt's checkout.
    helper = claimed["source_inventory_helper"]
    require(checked(helper).read_bytes() == spec.helper.read_bytes(), "changed inventory helper")
    expected["source_inventory_helper"] = helper
    expected["commands"][-1]["argv"][2] = helper["path"]
    require(exact(claimed) == exact(expected), "changed original recipe")
    command = jump.compiler_command(base, target, config, claimed, static_tls=True) + spec.flags
    wrapper = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
               "--bind", base, base, "--unshare-net", "--chdir", base, "--"]
    expect(lane["commands"][-1], argv=list(map(str, [*wrapper, *command])), cwd=str(base),
           environment=p.imp.Replay({}, base, config, None).environment, status=1, exit_code=1,
           stdout=pin(base / "compile.stdout"), stderr=pin(base / "compile.stderr"))
    files = dict(recipe=pin(base / "recipe.json"), driver=pin(product / "source-recipe.json"),
                 capture=pin(product / "capture/report.json"), inventory=pin(build / "unit-inventory.json"),
                 lowering=pin(product / "lowered/coverage.json"))
    expect(read(files["driver"]), recipe=files["recipe"], worker_capture_complete=True, capture_complete=True,
           capture_report=files["capture"], lowering_receipt=files["lowering"], success=False, **jump.GATES)
    cap = read(files["capture"])
    expect(cap, capture_complete=True, unit_inventory_complete=True, issues=[], runtime_complete=False)
    expect(cap["source"], path=str(source), input_root=str(base / "packages"), kind=package["kind"],
           version=package["version"], package=package["package"], source_ownership_qualified=False)
    expect(cap["source"]["tree"], sha256=package["expected_tree_sha256"])
    expect(cap["source"]["extractor"], **package["extractor"])
    for member, held in zip([package["dsc"], *package["archives"]], cap["source"]["inputs"], strict=True):
        expect(held, selected=member)
        expect(held["original"], **pin(base / "packages" / member["file"]))
    expect(cap["runtime_output_membership"], complete=True, issues=[])
    expect(cap["tools"]["clang"], **tools[target["frontend_tools"]["--native-runtime-cc"]])
    action, = cap["invocations"]
    unit, = cap["units"]
    expect(action, units=[unit], capture_worker=cap["capture_worker"]["artifact"], frontend=cap["tools"]["clang"])
    require(exact(spec.inventory.inventory(claimed, source, build, [action])) == exact(read(files["inventory"])),
            "changed source inventory")
    verifier = p.linux.linux.ROOT / "scripts/ocore_runtime_capture.py"
    worker = pin(product / "capture/capture-worker.py")
    expect(cap["capture_worker"], artifact=worker)
    require(checked(tools["capture_verifier"]).read_bytes() == checked(worker).read_bytes() == verifier.read_bytes(),
            "changed capture worker")
    cross.verify_replay(p.imp.load(verifier), action, {})
    deps = unit["dependencies"]
    if spec.syscall_profile:
        files["include"] = jump.check_unwind_include(action, base, jump.CLEANUP, early=not host)
        require(files["include"]["generated_header"] in lane["gcc"][spec.name]["inputs"],
                "changed generated modules header")
    if not host:
        header = early(roots[0], base, spec=spec)
        actual = early(source, base, spec=spec)
        files["early_declaration"] = dict(header, captured_inputs=actual["inputs"])
        require(deps.count(header["generated"]) == 1, "unbound early header")
        deps = [d for d in deps if d != header["generated"]]
    require(jump.digest_headers(deps, (source, mirror, *roots[2:])) == selected["headers_sha256"],
            "changed original Clang input bytes")
    folder = product / "lowered/unit-000000"
    record = dict(id=unit["id"], source=pin(source / spec.inventory.RULE["source"]),
                  original_llvm=pin(product / "capture/units" / action["id"] / "unit-0.ll"),
                  consumed_llvm=pin(folder / "original-input.ll"), reference_object=pin(build / spec.inventory.OBJECT),
                  metadata=pin(folder / "llvm-metadata-diagnostics.json"), lowered=False)
    expect(record["reference_object"], sha256=selected["clang_object_sha256"])
    expect(record["original_llvm"], sha256=selected["llvm_sha256"])
    expect(unit["ir"], **record["original_llvm"])
    expect(unit, source=record["source"])
    require(record["source"]["sha256"] == lane["gcc"][spec.name]["inputs"][0]["sha256"]
            and checked(record["original_llvm"]).read_bytes() == checked(record["consumed_llvm"]).read_bytes(),
            "crossed source or consumed LLVM")
    coverage = read(files["lowering"])
    expect(coverage, name=claimed["name"], compiler=tools["ocorec"]["path"], compiler_sha256=tools["ocorec"]["sha256"],
           requested_target=target["target"], output_kind="obj", source_lowering_preflight_complete=True,
           capture_report=files["capture"]["path"], capture_sha256=files["capture"]["sha256"], capture_complete=True,
           captured_unit_count=1, required_lowering_unit_count=1, lowered_unit_count=0, unit_lowering_complete=False,
           module_set_complete=False, native_module_dependency_closure_complete=False, module_set_artifact=None,
           symbol_closure_complete=False, tls_profile=jump.TLS.replace("-", "_"), tls_platform_execution_qualified=False,
           **jump.GATES)
    if spec.syscall_profile:
        expect(coverage, linux_syscall_profile=spec.syscall_profile.replace("-", "_"))
    row, = coverage["units"]
    expect(row, id=unit["id"], input=unit["ir"], required_for_lowering=True, lowered=False)
    expect(row["source_action_contract"], schema="ocore-source-action-unit-lineage-v1", original_unit=unit,
           compiler=tools["ocorec"], original_action=action, original_llvm=record["original_llvm"],
           consumed_llvm=record["consumed_llvm"], final_byte_identity_stable=True, original_abi_qualified=False,
           original_frontend_defaults_qualified=False, final_link_qualified=False, runtime_qualified=False)
    expect(row["source_action_contract"]["capture"], report=files["capture"], manifest=files["recipe"])
    expect(row["source_action_contract"], preexec_tool_closure_qualified=False, physical_file_identity_qualified=False)
    expect(row["metadata_diagnostics"], **record["metadata"])
    metadata = read(record["metadata"])
    expect(metadata, schema="ocore.raw-llvm-metadata-diagnostics/v1", input_sha256=selected["llvm_sha256"],
           input_bytes=record["consumed_llvm"]["bytes"], parser=dict(version=[22, 1, 6], sha256=tools["llvm_library"]["sha256"]))
    files["remaining_issues"] = coverage["issues"]
    if row["verified"] is False:
        record.update(status=IMPORT, verified=False, diagnostic=pin(folder / "import.log"))
        expect(row, failure=f"O-core compiler failed (exit status: 1); see {folder / 'import.log'}")
        expect(row["source_action_contract"], imported_mir=None, emitted_object=None, verification=None)
        expect(row["metadata_diagnostics"], validated=False)
        expect(metadata, import_complete=False, error=dict(stage="import", symbol=spec.prior_symbol,
                                                          message=spec.prior_error))
        require("object" not in row and not (folder / "module.o").exists(), "object after rejected import")
    else:
        expect(metadata, import_complete=True)
        expect(row["metadata_diagnostics"], validated=True)
        record.update(status=DIAGNOSTIC, verified=True, failure=spec.failure, object=pin(folder / "module.o"),
                      claimed_module=pin(folder / "module.native-ir.json"), verification=pin(folder / "verification.json"),
                      clang=dict(original_llvm=record["consumed_llvm"]))
        expect(row, verified=True, failure=spec.failure, object=record["object"])
    expect(coverage, issues=[f"unit {unit['id']}: {row['failure']}"])
    return files, record, coverage


def manifests(source, *, spec=ACTION):
    for key, local in (("manifest", spec.manifest), ("early_manifest", jump.EARLY_MANIFEST), ("packages", jump.MANIFEST)):
        require(checked(source[key]).read_bytes() == local.read_bytes(), "changed " + key)
    versions = read(source["manifest"])
    expect(versions, schema="ostadix.glibc-" + spec.label + "-actions/v1")
    require(versions["targets"].keys() == p.linux.ROUTES.keys()
            and {a: m for _, a, m in p.linux.ROUTES.values()} == trace.ROUTES,
            "incomplete signal target matrix")
    return versions["targets"], read(source["packages"])["packages"]


def roots(held, directory, config, key):
    host = key == jump.lock.KEY
    sdk = Path("/usr/lib/gcc") if host else directory / "packages" / p.linux.ROUTES[key][1]
    sysroot = Path("/usr") if host else Path(config["clang_targets"][key]["sysroot"])
    return Path(held["cwd"]).parent, Path(held["mount"]), sdk, sysroot


def objects(unit, gcc):
    return {"gcc": gcc["object"], "clang": unit["reference_object"], "owned": unit["object"]}


def assignment_symbols(arch, producer):
    require(arch in trace.ROUTES and producer in ("gcc", "clang", "owned"), "unsupported signal object profile")
    aliases = ["memmove", "memset", "memcpy"]
    if arch == "x86_64":
        aliases += ["__vfprintf_chk", "__vsprintf_chk", "__vsyslog_chk", "__memcpy_chk", "__memmove_chk",
                    "__memset_chk", "__mempcpy_chk", "__stpcpy_chk", "__strcpy_chk", "strcpy", "strncpy",
                    "strcat", "strlen"]
    expected = {"__GI_" + name: ("NOTYPE", "DEFAULT") for name in aliases}
    expected[LOCAL] = ("NOTYPE", "HIDDEN")
    if arch != "x86_64":
        expected["__stack_chk_guard"] = ("OBJECT" if producer == "owned" else "NOTYPE", "DEFAULT")
    elif producer == "clang":
        expected["__stack_chk_fail"] = ("NOTYPE", "DEFAULT")
    return expected


def symbols(table, arch, producer):
    """Report undefined names separately from references requiring actual relocations."""
    expected = assignment_symbols(arch, producer)
    for name in PROVIDERS:
        expected[name] = ("NOTYPE", "DEFAULT" if producer == "gcc" else "HIDDEN")
    undefined, entry = {}, None
    for fields in map(str.split, table.splitlines()):
        if not fields or not fields[0].endswith(":") or not fields[0][:-1].isdigit():
            continue
        if fields[4] == "LOCAL":
            require(len(fields) == 7 or fields[-1] not in {*expected, NAME}, "local sighold symbol substitution")
            continue
        index, value, size, kind, binding, visibility, section, name = fields
        require(binding == "GLOBAL" and int(value, 16) == 0, "changed sighold symbol")
        if name == NAME:
            require(entry is None and (kind, visibility) == ("FUNC", "DEFAULT") and int(section) > 0
                    and int(size) > 0, "changed sighold definition")
            entry = dict(name=name, section=int(section), bytes=int(size))
        else:
            require(name not in undefined and section == "UND" and size == "0"
                    and expected.get(name) == (kind, visibility), "changed external symbol " + name)
            undefined[name] = dict(kind=kind, visibility=visibility)
    require(entry and undefined.keys() == expected.keys(), "incomplete signal symbols")
    return dict(defined=entry, undefined=undefined)


def interface(arch):
    require(arch in trace.ROUTES, "unsupported stack guard target")
    return dict(schema="ocore.linux-stack-guard/v1", architecture=arch, profile="linux_glibc_fixed_v1",
                execution_environment="linux_compatible_user_process_v1", privilege="user_mode_only",
                tls_profile=jump.TLS.replace("-", "_"), function=NAME, allocation=1, bytes=128, alignment=8,
                guard_source="fs:40" if arch == "x86_64" else "__stack_chk_guard",
                failure_symbol=LOCAL, provider_qualified=False)


def contract(module, arch):
    """Check the source ABI, local sigset, direct calls and both paths to return."""
    guard = interface(arch)
    if arch == "x86_64":
        expect(module, x86_branch_protection=dict(cf_protection_return=1, cf_protection_branch=1),
               target=dict(triple="x86_64-unknown-linux-gnu", pointer_bits=64, little_endian=True, abi=None,
                           data_layout="e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128",
                           tls_profile=guard["tls_profile"], atomic_profile=None, strict_fp_profile="integer_only_v1"))
    else:
        jump.cross_profile(module, arch)
        require(module.get("x86_branch_protection") is None, "unexpected CET policy")
    # Raw assignment spelling, spans and hidden __stack_chk_fail_local override.
    alias_hash = ("3a4e4f998bfb96481cda17b76fe385e8943b8a54dd52681a8609f9619874925b" if arch == "x86_64" else
                  "24b4f3a0502cf096ef3a43f9ee105c526aa6475442777100a1b9002aa225cd0b")
    require(hashlib.sha256(exact(module["elf_module_symbols"])).hexdigest() == alias_hash, "changed signal assignments")
    expect(module["provenance"], linux_stack_guard_function=NAME, source_function_count=6,
           source_global_count=0, source_alias_count=0, referenced_comdat_count=0)
    shape = {k: guard[k] for k in ("profile", "allocation", "bytes", "alignment")}
    expect(module, aliases=[], globals=[], comdats=[],
           stack_protection=[dict(function=NAME, kind="sspstrong", buffer_size=8, guard=shape)],
           types=[dict(kind="pointer", address_space=0), dict(kind="int", bits=32),
                  dict(kind="struct", fields=[3], packed=False), dict(kind="array", element=4, len=16),
                  dict(kind="int", bits=64), dict(kind="int", bits=1), dict(kind="void")])
    functions = module["functions"]
    start, end = ("llvm.lifetime." + op + ".p0" for op in ("start", "end"))
    names = [NAME, start, *PROVIDERS, end]
    require([f["name"] for f in functions] == names, "unexpected signal functions")
    signed = ["signext"] if arch == "riscv64" else []
    for fn, params in zip(functions, ([1], [0], [0], [0, 1], [1, 0, 0], [0])):
        name = fn["name"]
        intrinsic = name in (start, end)
        expect(fn, linkage="external", visibility="hidden" if name in PROVIDERS else "default",
               entry=0 if name == NAME else None, comdat=None, intrinsic=name if intrinsic else None,
               signature=dict(abi="c", variadic=False, result=6 if intrinsic else 1, params=params,
                              param_attributes=[signed if ty == 1 else [] for ty in params],
                              result_attributes=[] if intrinsic else signed, return_storage=None),
               params=[dict(id=i, ty=ty) for i, ty in enumerate(params)])
        require("control_effects" not in fn and "call_target_constraints" not in fn, "changed signal control")
        if not intrinsic:
            if arch == "x86_64":
                expect(fn, source_abi=dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"))
            else:
                jump.cross_signal_cpu(fn, arch)
        if name != NAME:
            expect(fn, blocks=[])

    def value(i):
        return dict(kind="value", id=i)

    def instruction(i, operation, ty=1):
        return dict(result=None if i is None else dict(id=i, ty=ty), operation=operation)

    def call(i, result, *args):
        return instruction(result, dict(op="call", callee=dict(kind="symbol", ty=0, name=PROVIDERS[i]),
                                        signature=functions[2 + i]["signature"], args=list(args)))

    zero = dict(kind="int", bits="0", ty=1)
    lifetime = dict(op="lifetime", pointer=value(1))
    head = [instruction(1, dict(op="alloca", size=128, alignment=8), 0),
            instruction(None, dict(lifetime, end=False)), call(0, 2, value(1)), call(1, 3, value(1), value(0)),
            instruction(4, dict(op="i_cmp", predicate="slt", lhs=value(3), rhs=zero), 5)]
    mask = call(2, 5, zero, value(1), dict(kind="null", ty=0))
    phi = dict(op="phi", incoming=[dict(block=1, value=value(5)), dict(block=0, value=dict(zero, bits="4294967295"))])
    expect(functions[0], blocks=[
        dict(id=0, instructions=head, terminator=dict(op="branch", condition=value(4), on_true=2, on_false=1)),
        dict(id=1, instructions=[mask], terminator=dict(op="jump", target=2)),
        dict(id=2, instructions=[instruction(6, phi), instruction(None, dict(lifetime, end=True))],
             terminator=dict(op="return", value=value(6)))])
    return guard


def unresolved(coverage, unit, arch, *, expected=None, failure=FAILURE):
    """A verified diagnostic must still be excluded from the driver's symbol set."""
    expect(unit, lowered=False, verified=True, status=DIAGNOSTIC, failure=failure,
           interface=interface(arch) if expected is None else expected)
    obligations = dict(required_platform_interfaces=[dict(unit=unit["id"], interfaces=[unit["interface"]])],
                       platform_resource_closure_complete=False)
    expect(coverage, **obligations)
    expect(coverage["symbol_inventory"], **obligations, closed=False, source_inventory_complete=False,
           inventory_complete=False, declarations=[], definitions=[], definition_references=[], image_visibility={},
           export_resolutions=[], comdat_resolutions=[])
    require(f"unit {unit['id']}: {failure}" in coverage["issues"], "missing stack guard issue")


def check_obligations(arch, module, emitted, obj, text, guards, reproduction, *, versions=None):
    aliases = module["elf_module_symbols"]
    targets = sorted(s["operation"]["target"] for s in aliases["statements"] if s["operation"]["kind"] == "assign")
    obligations = [dict(name=name, typed_declaration=False, source_visibility=None,
                        effective_visibility=obj["undefined"][name]["visibility"].lower(),
                        untyped_operational_use_admitted=False) for name in targets]
    if arch == "x86_64":
        # The assembly map hashes compact serde JSON in original field order.
        digest = hashlib.sha256(json.dumps(module, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        expect(reproduction["assembly_map"], module_sha256=digest, assembly_sha256=reproduction["assembly_sha256"])
        entries = []
        for name in obj.get("definitions", [NAME]):
            row = dict(function=name, entry="endbr64", section=text, section_offset=0)
            if name != obj["defined"]["name"]:
                row["aliasee"] = obj["defined"]["name"]
            entries.append(row)
        expect(emitted["x86_branch_protection"], module_sha256=digest, assembly_sha256=reproduction["assembly_sha256"],
               functions=entries,
               scope="source_bound_elf_property_and_function_entries")
    if versions is not None:
        expect(emitted["elf_module_symbols"], versioned_definitions=versions, versioned_provider_resolution=False)
    expect(emitted["elf_module_symbols"], profile="versioned_aliases_v1" if versions else "undefined_symbols_v1",
           raw_assembly_sha256=aliases["raw_sha256"],
           cross_unit_alias_exports=[], undefined_obligations=obligations,
           statement_count=len(aliases["statements"]), stack_guard_relocations=guards,
           owned_object_reproduction_required=True, provider_qualification=False)


def diagnostic(unit, coverage, target, capture_file, base, config, gcc, *, spec=ACTION, shape=contract,
               inspect=symbols, versions=None):
    arch = p.linux.ROUTES[target["id"]][1]
    row, = coverage["units"]
    module = read(unit["claimed_module"])
    interfaces = [shape(module, arch)]
    unresolved(coverage, unit, arch, expected=interfaces[0], failure=spec.failure)
    jump.check_diagnostic(row, unit, interfaces, spec.failure)
    jump.check_cleanup_custody(row, unit, module, capture_file, interfaces, arch=arch)
    obj = unit["symbol_evidence"]["owned"]
    emitted = row["object_inventory"]
    owner = interfaces[0]["function"]
    definitions = [dict(name=name, kind=2, binding=1, visibility=2 if versions and name == owner else 0,
                        bytes=obj["defined"]["bytes"], comdat=None) for name in sorted(obj.get("definitions", [NAME]))]
    expect(emitted, definitions=definitions, undefined_symbols=sorted(obj["undefined"]))
    elf = jump.cross_elf()(checked(unit["object"]).read_bytes(), trace.ROUTES[arch], 1)
    text, code = jump.cross_text(elf)
    expect(obj["defined"], section=text, bytes=len(code))
    relocations = [(off, elf.symbols[info >> 32][0], info & 0xffffffff, addend)
                   for off, info, addend in elf.relocations(".rela.text")]
    guards = [r for r in relocations if r[1] in (LOCAL, "__stack_chk_guard")]
    check_obligations(arch, module, emitted, obj, text, guards, row["independent_object_reproduction"], versions=versions)
    assembler = config["tools"][target["frontend_tools"]["--native-runtime-cc"]]
    expect(row["independent_object_reproduction"], format="ocore-independent-object-reproduction-v1",
           assembler_resolved=assembler["path"], assembler_sha256=assembler["sha256"],
           assembler_correctness_qualified=False, assembler_shared_library_closure_qualified=False)
    folder = base / ("readmit-" + spec.name)
    trace.readmission(unit, folder, config["tools"])
    cross.unit_commands(unit, gcc, folder, config, target, extra_flags=spec.flags)
    expect(unit, symbol_evidence={name: inspect(checked(cmd["stdout"]).read_text(), arch, name)
                                  for name, cmd in zip(objects(unit, gcc), unit["commands"][-3:])})


def check_archives(files, package, base):
    checked(package["extractor"])
    for artifact, original, staged in zip([package["dsc"], *package["archives"]], files[::2], files[1::2], strict=True):
        require(checked(original).name == artifact["file"], "wrong source package")
        expect(original, bytes=artifact["bytes"], sha256=artifact["sha256"])
        require(exact(staged) == exact(pin(base / "packages" / artifact["file"]))
                == exact(dict(original, path=staged["path"])), "changed source package copy")


def selected_lane(lane, *, spec=ACTION):
    expect(lane, status=spec.blocked)
    require(set(lane["units"]) == set(lane["gcc"]) == {spec.name}, "missing or extra signal action")
    expect(lane["units"][spec.name], status=DIAGNOSTIC, verified=True, lowered=False, failure=spec.failure)


def target_for(key):
    arch = p.linux.ROUTES[key][1]
    suffix = "" if arch == "riscv64" else "_" + arch
    roles = {"--native-runtime-cc": "cc" + suffix, "--native-runtime-cxx": "cxx" + suffix,
             "--native-runtime-llvm-nm": "nm", "--native-runtime-llvm-dis": "dis"}
    native = dict(pointer_bits=64, little_endian=True, triple=arch + "-unknown-linux-gnu",
                  abi="lp64d" if arch == "riscv64" else None)
    return dict(id=key, target=arch + "-unknown-none", native_target=native, frontend_tools=roles)


def held_lane(lane, base, key, prior, rebuild, config, package, selected, *, spec=ACTION, verify=diagnostic):
    host, arch = key == jump.lock.KEY, p.linux.ROUTES[key][1]
    require(("early_declaration" in lane) == (not host), "changed early declaration scope")
    check_archives(lane["files"], package, base)
    old = prior["compile"]
    original = dict(cwd=old["cwd"], mount=Path(old["object"]["path"]).parents[1])
    paths = roots(original, checked(rebuild).parent, config, key)
    expect(lane, gcc_tools=jump.inputs.producers(arch, paths[2], prior, old["argv"]))
    target = target_for(key)
    make = dict(lane, commands=lane["commands"][:-1])
    expect(lane, **gcc_action(make, base, target, paths, prior["commands"][-2]["environment"], selected, spec=spec))
    files, record, coverage = capture(lane, base, target, paths, package, selected, config, spec=spec)
    expect(lane, **files)
    unit = lane["units"][spec.name]
    expect(unit, **record)
    if record["status"] == DIAGNOSTIC:
        verify(unit, coverage, target, lane["capture"], base, config, lane["gcc"][spec.name])


def helpers(*, spec=ACTION):
    extras = ("probe_glibc_pthread_sigmask.py", "check_pthread_sigmask_inputs.py") if spec.syscall_profile else ()
    return [pin(f) for f in (*(HELPER.with_name(script) for script in extras),
                              HELPER.with_name("probe_glibc_sighold.py"), __file__, spec.helper, cross.__file__,
                              trace.__file__, jump.__file__, jump.lock.__file__, jump.inputs.__file__, p.__file__,
                              p.check.__file__, p.READELF, sys.executable, "/usr/bin/bwrap", "/usr/bin/make")]


def held(source, tools, directory, *, spec=ACTION, verify=diagnostic):
    """Read local trusted receipts. Never execute commands embedded in them."""
    expect(source, schema=spec.profile, status="BLOCKED", toolchain=tools, selected_units_readmitted=False,
           tls_profile=jump.TLS, failures=[], **jump.LIMITS)
    if spec.syscall_profile:
        expect(source, linux_syscall_profile=spec.syscall_profile)
    else:
        require("linux_syscall_profile" not in source, "unexpected syscall profile")
    require(source["lanes"].keys() == p.linux.ROUTES.keys(), "incomplete signal lanes")
    for lane in source["lanes"].values():
        selected_lane(lane, spec=spec)
    selected, packages = manifests(source, spec=spec)
    config = read(tools)
    for tool in config["tools"].values():
        checked(tool)
    for reported, original in zip(source["helpers"], helpers(spec=spec), strict=True):
        require(checked(reported).name == Path(original["path"]).name, "changed source helper")
    p.comparison.held_commands(source["commands"], directory, config, [
        ("targets", directory, [config["tools"]["ocorec"]["path"], "--list-targets"])])
    catalog = read(source["commands"][0]["stdout"])
    p.linux.isa.validate_catalog(catalog)
    current = p.linux.isa.registry_catalog(checked(source["source_registry"]).read_text())
    require(not p.linux.isa.catalog_differences(current, catalog)
            and current == p.linux.isa.registry_catalog(p.linux.REGISTRY.read_text()), "changed ISA inventory")
    rebuild = read(source["provider"])["objects"]
    previous = read(rebuild)["lanes"]
    for key, lane in source["lanes"].items():
        package = packages["host" if key == jump.lock.KEY else "cross"]
        held_lane(lane, directory / key, key, previous[key], rebuild, config, package, selected[key], spec=spec, verify=verify)
    return selected


def paired(lane, root, arch, selected, runner, *, spec=ACTION, shape=contract, inspect=symbols):
    """Recheck all three relocatable inputs before the independent trace link."""
    selected_lane(lane, spec=spec)
    require(p.linux.ROUTES[root.name][1] == arch, "wrong target lane")
    item, gcc = lane["units"][spec.name], lane["gcc"][spec.name]
    base = root / "product"
    pins = objects(item, gcc)
    expect(item, interface=shape(read(item["claimed_module"]), arch),
           reference_object=pin(base / "build" / spec.inventory.OBJECT), object=pin(base / "lowered/unit-000000/module.o"))
    expect(gcc, object=pin(root / "configured" / spec.inventory.OBJECT), **selected["gcc"])
    expect(pins["gcc"], sha256=selected["gcc_object_sha256"])
    expect(pins["clang"], sha256=selected["clang_object_sha256"])
    expect(item["consumed_llvm"], sha256=selected["llvm_sha256"])
    trace.readmission(item, root / ("readmit-" + spec.name), runner.tools)
    require(checked(item["readmission"]["fresh_owned_diagnostic_object"]).read_bytes() ==
            checked(item["object"]).read_bytes(), "changed diagnostic object")
    for key, obj in pins.items():
        table = p.elf_table(runner, spec.label + "-symbols-" + key, checked(obj), "-s")
        expect(item["symbol_evidence"], **{key: inspect(table, arch, key)})
    return pins
