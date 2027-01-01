#!/usr/bin/env python3
"""Compile the original glibc shared sigjmp and longjmp C actions via olangc.

Use trusted local probe_cxa_atexit.py evidence with its matching checkout,
prepare_linux_tools.py pins and original glibc .dsc package directories.
Reuse the configured GCC builds to obtain the actual selected Make rules.
Clang capture is a separate frontend profile. Use --with-cleanup for the
x86-64 thread cleanup callback. Use --with-cross-cleanup for all three
targets with early cross Clang declarations. The cleanup objects are
diagnostic only. Assembly entries, signal operations,
dynamic callback providers and complete runtime linkage remain unresolved.
Use --with-sigprocmask to include its Linux C provider and explicitly
select the static Linux TLS profile. This profile cannot qualify a DSO.
Return 1 while provider closure is unresolved, 2 for invalid evidence.
"""
import argparse
import functools
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import sys

SPEC = importlib.util.spec_from_file_location("lock", Path(__file__).with_name("probe_lowlevellock.py"))
lock = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lock)
inputs, p = lock.inputs, lock.p
pin, checked, read, require, exact = p.pin, p.checked, p.read, p.require, p.exact
HELPER = Path(__file__).with_name("jump_inventory.py").resolve()
MANIFEST = HELPER.with_name("glibc-jump.lock.json")
inventory = p.imp.load(HELPER)
UNITS, SIGNAL, ERRNO = inventory.UNITS, inventory.SIGNAL, inventory.ERRNO
SIGNAL_MANIFEST = HELPER.with_name("glibc-sigprocmask.lock.json")
ERRNO_MANIFEST = HELPER.with_name("glibc-errno.lock.json")
UNWIND = inventory.UNWIND
UNWIND_MANIFEST = HELPER.with_name("glibc-jmp-unwind.lock.json")
EARLY_MANIFEST = HELPER.with_name("glibc-early-strtod.lock.json")
CROSS_UNWIND_MANIFEST = HELPER.with_name("glibc-cross-unwind.lock.json")
CROSS_CLEANUP_MANIFEST = HELPER.with_name("glibc-cross-cleanup.lock.json")
CLEANUP = inventory.CLEANUP
CLEANUP_MANIFEST = HELPER.with_name("glibc-pthread-cleanup.lock.json")
TLS = "linux-elf-static-nonpreemptive-v1"


def action_names(selected):
    names = inventory.GROUP if SIGNAL in selected else UNITS
    if ERRNO in selected:
        names = inventory.WITH_ERRNO
    if UNWIND in selected:
        names = inventory.WITH_UNWIND
    if CLEANUP in selected:
        names = inventory.WITH_CLEANUP
    require(set(selected) == set(names), "missing selected original actions")
    return names


GATES = dict(runtime_complete=False, native_execution_qualified=False, dependency_closure_complete=False,
             lowering_complete=False, link_performed=False, artifact_complete=False)
LIMITS = dict(provider_qualified=False, live_handler_proved=False, runtime_accepted=False,
              all_isa_identity_qualified=False, **GATES)


def expect(row, **fields):
    for field, value in fields.items():
        require(field in row and exact(row[field]) == exact(value), f"unexpected {field}")


def copy_package(package, original, destination):
    destination.mkdir()
    checked(package["extractor"])
    files = []
    for selected in (package["dsc"], *package["archives"]):
        name = selected["file"]
        require(Path(name).name == name, "package filename must be a leaf")
        before = pin(original / name)
        expect(before, bytes=selected["bytes"], sha256=selected["sha256"])
        path = destination / name
        shutil.copyfile(checked(before), path)
        checked(before)
        require(pin(path) == dict(before, path=str(path)), "changed glibc package copy")
        files.extend((before, pin(path)))
    return files


def gcc_unit(roots, mirror, name, argv, *, folder=None):
    """Pin the ordered GCC action, including generated header bytes."""
    source, build, sdk, sysroot = roots
    folder = folder or inventory.folder(name)
    target = build / folder / (name + ".os")
    obj = mirror / target.relative_to(build)
    dep = obj.with_suffix(".os.dt")
    fields = p.glibc.dependencies(target, checked(pin(dep)).read_text())
    require(argv[-8:] == ["-o", str(target), "-MD", "-MP", "-MF", str(target) + ".dt", "-MT", str(target)]
            and argv.count(fields[1]) == 1 and all(s in argv for s in ("-DPIC", "-DSHARED", "-fstack-protector-strong")),
            "wrong shared object configuration")
    physical, logical = [], []
    for item in fields[1:]:
        path = Path(os.path.abspath(source / folder / item))
        dep_path = mirror / path.relative_to(build) if path.is_relative_to(build) else path
        info = pin(dep_path)
        real = Path(info["path"])
        require(any(real.is_relative_to(root) for root in (source, mirror, sdk, sysroot)),
                "compiler input outside original roots")
        original = build / real.relative_to(mirror) if real.is_relative_to(mirror) else real
        logical.append(dict(info, path=str(original)))
        physical.append(info)
    unit = dict(source=logical[0], includes=logical[1:], argv=argv)
    return dict(argv=argv, object=pin(obj), dependencies=pin(dep), inputs=physical,
                source=str(Path(physical[0]["path"]).relative_to(source)),
                action_sha256=p.glibc.action_digest({name: unit}, *roots),
                content_sha256=hashlib.sha256("".join(i["sha256"] for i in physical).encode()).hexdigest())


def original_make(lane, directory, roots, held, spec, selected):
    source, build, _, _ = roots
    mirror = directory / "configured"
    tree = p.glibc.tree_identity
    lane["original_build"] = tree(build)
    shutil.copytree(build, mirror, symlinks=True)
    require(tree(mirror) == lane["original_build"] and not (mirror / "setjmp").exists(),
            "changed or reused configured build")
    lane["gcc_tools"] = {key: held[key] for key in ("producer", "frontend", "assembler")}

    def make(folder, label, *targets):
        args = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                "--bind", mirror, build, "--unshare-net", "--chdir", build, "--", "/usr/bin/make",
                "-r", "-C", source / folder, "objdir=" + str(build), *targets]
        row = p.linux.command(lane, directory, label, args, directory, held["environment"])
        require(row["status"] == 0, f"{label} failed")
        return checked(row["stdout"]).read_text().splitlines()

    names = action_names(selected)
    lane["gcc"] = {}
    additional, lines = [], []
    targets = {name: build / inventory.folder(name) / (name + ".os") for name in names}
    if ERRNO in names:
        # The original csu rule also generates the host sem_t-align.h.
        lines += make("csu", "make-errno", targets[ERRNO])
        additional.append(Path("csu"))
    elif spec["id"] == lock.KEY:
        make("csu", "constants", build / "sem_t-align.h")
    # A second Make run in setjmp would consume and rewrite the first .os.dt.
    lines += make("setjmp", "make-jumps", *(targets[name] for name in names if inventory.folder(name) == "setjmp"))
    if SIGNAL in names:
        additional.append(Path("signal"))
        lines += make("signal", "make-signal", targets[SIGNAL])
    if CLEANUP in names:
        additional.append(Path("nptl"))
        lines += make("nptl", "make-cleanup", targets[CLEANUP])
    for name, target in targets.items():
        argv = p.one(shlex.split(line) for line in lines if f"-o {target} " in line)
        require(pin(argv[0]) == held["producer"], "changed GCC driver")
        record = lane["gcc"][name] = gcc_unit(roots, mirror, name, argv)
        expect(record, **selected[name]["gcc"])
        record["diagnostic_object"] = p.check.check_diagnostic_object(checked(record["object"]), spec)
    headers = ["jmp_buf-macros"]
    if spec["id"] == lock.KEY:
        headers += ["jmp_buf-ssp", "sem_t-align"]
    if ERRNO in names:
        headers.extend(selected[ERRNO]["generated_headers"])
    if CLEANUP in names:
        headers.extend(selected[CLEANUP]["generated_headers"])
    new = {Path(name + suffix) for name in headers for suffix in (".h", ".h.d")}
    if ERRNO in names:
        new.add(Path("csu/abi-tag.h"))
    if CLEANUP in names:
        new.add(Path("nptl/multidir.mk"))
    new.update(Path(inventory.folder(name), name + suffix) for name in names for suffix in (".os", ".os.dt"))
    lane["generated"] = lock.generated_files(build, mirror, Path("setjmp"), new, *additional)
    lane["private_build"] = tree(mirror)


def unwind_include(options, directory, name=UNWIND):
    # Clang's inline-asm !srcloc depends on the byte length of the forced
    # include path. Use the same generated file relative to the staged cwd.
    header = directory / "configured/libc-modules.h"
    cwd = directory / "product/capture/source-origin/source" / inventory.folder(name)
    pos = p.one(i for i, x in enumerate(options) if x == str(header))
    require(pos > 0 and options[pos - 1] == "-include", "changed forced include")
    return [*options[:pos], os.path.relpath(header, cwd), *options[pos + 1:]]


def check_unwind_include(event, directory, name=UNWIND, *, early=False):
    source = directory / "product/capture/source-origin/source" / inventory.folder(name)
    header = directory / "configured/libc-modules.h"
    expected = pin(header)
    require(event["cwd"] == str(source) and Path(expected["path"]) == header, "changed unwind include roots")
    spelling = os.path.relpath(header, source)
    require((source / spelling).resolve(strict=True) == header, "changed generated header destination")
    headers = [spelling, "../include/libc-symbols.h"]
    if early:
        require(name in (UNWIND, CLEANUP), "unexpected early declaration action")
        headers.append(os.path.relpath(directory / "declarations/hidden.h", source))
    for args in (event["argv"], *(unit["replay_argv"] for unit in event["units"])):
        forced = [args[i + 1] for i, a in enumerate(args) if a == "-include" and i + 1 < len(args)]
        require(forced == headers and args.count("-include") == len(forced),
                "changed unwind header argument")
    for unit in event["units"]:
        require(expected in unit["dependencies"], "missing generated unwind header")
    return dict(relative_path=spelling, generated_header=expected)


def early_strtod(source, manifest):
    """Forward glibc's own declarations before the inline atof first uses strtod."""
    expect(manifest, schema="ostadix.glibc-early-strtod/v1")
    headers = {}
    for name in ("stdlib/stdlib.h", "include/stdlib.h", "stdlib/bits/stdlib-float.h", "include/features.h"):
        record = headers[name] = pin(source / name)
        expect(record, sha256=manifest["headers"][name])
    public = checked(headers["stdlib/stdlib.h"]).read_bytes().splitlines(keepends=True)
    internal = checked(headers["include/stdlib.h"]).read_bytes().splitlines(keepends=True)
    # Exact original prototype (including its attributes) and visibility macro.
    # No new definition, macro override or change to inlining/optimization.
    header = b"#include <features.h>\n" + b"".join(public[117:120]) + internal[271]
    require(hashlib.sha256(header).hexdigest() == manifest["include_sha256"], "changed early strtod include")
    return header, headers


def early_actions(lane):
    if "cross_cleanup_manifest" in lane:
        require("cross_unwind_manifest" in lane, "missing cross unwind inputs")
        return list(inventory.WITH_CLEANUP[2:])
    return [UNWIND, ERRNO, SIGNAL] if "cross_unwind_manifest" in lane else [ERRNO, SIGNAL]


def prepare_early_strtod(lane, source, directory):
    header, headers = early_strtod(source, read(lane["early_manifest"]))
    path = directory / "declarations/hidden.h"
    path.parent.mkdir()
    with path.open("xb") as stream:
        stream.write(header)
    lane["early_declaration"] = dict(inputs=headers, generated=pin(path), actions=early_actions(lane))


def original_dependencies(lane, directory, action, unit, name):
    """Check the additional Clang input separately from the upstream dependency set."""
    deps = unit["dependencies"]
    if "early_manifest" not in lane:
        return deps
    extra = lane["early_declaration"]
    path = directory / "declarations/hidden.h"
    expect(extra, generated=pin(path), actions=early_actions(lane))
    cwd = directory / "product/capture/source-origin/source" / inventory.folder(name)
    spelling = os.path.relpath(path, cwd)
    selected = name in early_actions(lane)
    require(action["cwd"] == str(cwd) and path == Path(extra["generated"]["path"])
            and (cwd / spelling).resolve(strict=True) == path, "changed early declaration roots")
    modules = directory / "configured/libc-modules.h"
    forced = [os.path.relpath(modules, cwd) if name in (UNWIND, CLEANUP) else str(modules), "../include/libc-symbols.h"]
    if selected:
        forced.append(spelling)
    for argv in (action["argv"], unit["replay_argv"]):
        includes = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-include" and i + 1 < len(argv)]
        require(includes == forced and argv.count("-include") == len(forced)
                and argv.count(spelling) == int(selected), "changed early declaration arguments")
    require(deps.count(extra["generated"]) == int(selected), "missing or crossed early declaration")
    if not selected:
        return deps
    require(action["argv"][-2:] == ["-include", spelling], "changed early declaration position")
    return [row for row in deps if row != extra["generated"]]


def recipe(lane, roots, directory, spec, config, package):
    source, build, _, _ = roots
    key = spec["id"]
    mirror = directory / "configured"
    prefix = ["--target=" + spec["native_target"]["triple"]]
    if key != lock.KEY:
        c = config["clang_targets"][key]
        prefix += ["--gcc-install-dir=" + c["gcc_install_dir"]]
        if p.linux.ROUTES[key][1] == "riscv64":
            prefix += ["-march=" + c["march"], "-mabi=" + c["mabi"]]
    steps = [dict(name="output-directory", argv=["/usr/bin/mkdir", "{build}/setjmp"])]
    outputs, units = [], []
    names = action_names(lane["gcc"])
    if SIGNAL in names:
        steps[0]["argv"].append("{build}/signal")
    if ERRNO in names:
        steps[0]["argv"].append("{build}/csu")
    if CLEANUP in names:
        steps[0]["argv"].append("{build}/nptl")
    for name in names:
        record = lane["gcc"][name]
        # Preserve the original source spelling, flag order and dependencies.
        # Clang writes new objects and uses the private generated headers.
        argv = record["argv"][1:]
        options = [arg.replace(str(build), str(mirror) if i < len(argv) - 8 else "{build}")
                   .replace(str(source), "{source}") for i, arg in enumerate(argv)]
        if name in (UNWIND, CLEANUP):
            options = unwind_include(options, directory, name)
        if "early_manifest" in lane and name in early_actions(lane):
            cwd = directory / "product/capture/source-origin/source" / inventory.folder(name)
            options.extend(["-include", os.path.relpath(checked(lane["early_declaration"]["generated"]), cwd)])
        steps.append(dict(name="build-" + name, cwd="{source}/" + inventory.folder(name), argv=["{cc}", *prefix, *options]))
        outputs.append(inventory.folder(name) + "/" + name + ".os")
        units.append(dict(id=name, kind="clang", source=record["source"], role="runtime", build_step="build-" + name))
    steps.append(dict(name="inventory", argv=[sys.executable, "-IB", str(HELPER), "{recipe_dir}/recipe.json",
                                               "{source}", "{build}", "{output}"]))
    prefix = inventory.GROUP_NAME if SIGNAL in names else "glibc-shared-jump-actions-"
    if ERRNO in names:
        prefix = inventory.ERRNO_GROUP
    if UNWIND in names:
        prefix = inventory.UNWIND_GROUP
    if CLEANUP in names:
        prefix = inventory.CLEANUP_GROUP
    return dict(schema="ocore-runtime-recipe-v1", name=prefix + key,
                source=package, toolchain=dict(llvm_version="22.1.6"), intended_targets=[spec["target"]],
                source_inventory_helper=pin(HELPER), commands=steps,
                coverage=dict(require_full_unit_inventory=True, required_units=units,
                              required_outputs=outputs, audit_roots=["{build}"]))


def digest_headers(items, roots):
    def logical(item):
        path = checked(item)
        for label, base in zip(("source", "build", "sdk", "sysroot"), roots):
            if path.is_relative_to(base):
                return [label + "/" + str(path.relative_to(base)), item["sha256"]]
        raise ValueError("Clang dependency outside declared roots")

    return hashlib.sha256(json.dumps(sorted(map(logical, items)), separators=(",", ":")).encode()).hexdigest()


def compile_command(directory, args):
    # The pinned Debian tree includes the extracted file modes. MCP and
    # interactive shells can start with different masks. Set the build mask
    # only in the bubblewrap child, inside the private writable directory.
    require(directory.stat().st_mode & 0o777 == 0o700, "expected private build directory")
    launch = "import os,sys; os.umask(0o002); os.execv(sys.argv[1], sys.argv[1:])"
    return [sys.executable, "-IB", "-c", launch, *args]


def compiler_command(directory, spec, config, original, *, static_tls=False):
    tools = config["tools"]
    file = directory / "recipe.json"
    options = [option for option in spec["frontend_tools"] if option.startswith("--native-runtime-")]
    require(set(options) == {"--native-runtime-cc", "--native-runtime-cxx", "--native-runtime-llvm-nm",
                             "--native-runtime-llvm-dis"}, "unexpected original frontend tool set")
    args = [checked(tools["olangc"]), file, "--native-runtime", "--native-runtime-source", directory / "packages"]
    for option in options:
        args.extend((option, checked(tools[spec["frontend_tools"][option]])))
    if static_tls or SIGNAL in inventory.actions(original):
        args.extend(("--tls-profile", TLS))
    lib = tools["llvm_library"]
    args.extend(("--llvm-library", checked(lib), "--llvm-sha256", lib["sha256"], "--native-runtime-jobs", "1",
                 "--native-isa", spec["target"], "--native-runtime-output", "obj", "-o", directory / "product"))
    return compile_command(directory, args)


def compile_recipe(lane, directory, spec, config, original):
    file = directory / "recipe.json"
    file.write_text(json.dumps(original, indent=2) + "\n")
    lane["recipe"] = pin(file)
    runner = p.imp.Replay(lane, directory, config, None)
    row = runner.command(compiler_command(directory, spec, config, original), directory, "compile")
    require(row["status"] == 1, "expected a diagnostic with unresolved providers")
    checked(lane["recipe"])


def source_type(module, index):
    require(type(index) is int and 0 <= index < len(module["types"]), "invalid type reference")
    return module["types"][index]


def direct_calls(module, symbol, signature):
    sites = []
    for caller in module["functions"]:
        for block in caller["blocks"]:
            for ins in block["instructions"]:
                op = ins["operation"]
                if op["op"] == "call" and op["callee"].get("name") == symbol:
                    expect(op, signature=signature)
                    expect(op["callee"], kind="symbol")
                    expect(source_type(module, op["callee"]["ty"]), kind="pointer", address_space=0)
                    require(isinstance(op["args"], list) and len(op["args"]) == 3, "wrong signal call arity")
                    sites.append(caller["name"])
    return sorted(sites)


def unwind_signature(arg, arch):
    attr = ["signext"] if arch == "riscv64" and arg == 2 else []
    return dict(params=[0, arg], result=1, abi="c", variadic=False, param_attributes=[[], attr],
                result_attributes=[], return_storage=None)


def cross_unwind_caller(module, arch):
    """Match the saved environment and status forwarded by the original longjmp."""
    cross_profile(module, arch)
    expect(dict(types=module["types"][:3]), types=[dict(kind="pointer", address_space=0),
                                                  dict(kind="void"), dict(kind="int", bits=32)])
    name = "_longjmp_unwind"
    sig = unwind_signature(2, arch)
    decl, = [f for f in module["functions"] if f["name"] == name]
    caller, = [f for f in module["functions"] if f["name"] == "__libc_siglongjmp"]
    cross_signal_cpu(decl, arch)
    params = [dict(id=0, ty=0), dict(id=1, ty=2)]
    expect(decl, linkage="external", visibility="default", params=params, signature=sig, entry=None, blocks=[])
    expect(caller, entry=0, params=params, signature=sig, source_abi=decl["source_abi"])
    first, = [block for block in caller["blocks"] if block["id"] == 0]
    calls = [i for f in module["functions"] for block in f["blocks"] for i in block["instructions"]
             if i["operation"].get("callee", {}).get("name") == name]
    call = dict(result=None, operation=dict(op="call", callee=dict(kind="symbol", ty=0, name=name),
                signature=sig, args=[dict(kind="value", id=0), dict(kind="value", id=1)]))
    require(exact(calls) == exact([call]) == exact(first["instructions"][:1]), "changed unwind call")


def check_unwind(module, *, arch="x86_64"):
    """Match the typed wrapper, keeping the original stack and frame operands distinct."""
    name, cleanup, intrinsic = "_longjmp_unwind", "__GI___pthread_cleanup_upto", "llvm.frameaddress.p0"
    expect(module, aliases=[], globals=[],
           types=[dict(kind="pointer", address_space=0), dict(kind="void"), dict(kind="int", bits=32)],
           stack_protection=[dict(function=name, kind="sspstrong", buffer_size=8)])
    host = arch == "x86_64"
    names = [name, cleanup] if host else [name, cleanup, intrinsic]
    require(sorted(f["name"] for f in module["functions"]) == sorted(names), "changed unwind functions")
    functions = {f["name"]: f for f in module["functions"]}
    if host:
        expect(module, x86_branch_protection=dict(cf_protection_return=1, cf_protection_branch=1))
        expect(module["target"], triple="x86_64-unknown-linux-gnu", tls_profile=TLS.replace("-", "_"),
               strict_fp_profile="integer_only_v1")
        location = read(pin(UNWIND_MANIFEST))["targets"][lock.KEY]["stack_srcloc"]
        stack = dict(op="x86_frame_stack_pointer", srcloc=location)
    else:
        cross_profile(module, arch)
        require("x86_branch_protection" not in module, "unexpected x86 protection")
        decl = dict(name=intrinsic, linkage="external", visibility="default", comdat=None, alignment=0,
                    signature=dict(params=[2], result=0, abi="c", variadic=False, param_attributes=[[]],
                                   result_attributes=[], return_storage=None),
                    params=[dict(id=0, ty=2)], entry=None, blocks=[], intrinsic=intrinsic,
                    managed_method=None, exception_handling=None)
        require(exact(functions[intrinsic]) == exact(decl), "changed frameaddress declaration")
        stack = dict(op="frame_address", depth=0)
    for symbol, arg, visibility in ((name, 2, "default"), (cleanup, 0, "hidden")):
        expect(functions[symbol], linkage="external", visibility=visibility, signature=unwind_signature(arg, arch),
               comdat=None, alignment=0, intrinsic=None, managed_method=None, exception_handling=None,
               params=[dict(id=0, ty=0), dict(id=1, ty=arg)])
        if host:
            expect(functions[symbol], source_abi=dict(target_cpu="x86-64",
                                                      target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"))
        else:
            cross_signal_cpu(functions[symbol], arch)
    expect(functions[cleanup], entry=None, blocks=[])
    sample = dict(result=dict(id=2, ty=0), operation=stack)
    call = dict(result=None, operation=dict(op="call", callee=dict(kind="symbol", ty=0, name=cleanup),
                signature=functions[cleanup]["signature"], args=[dict(kind="value", id=0), dict(kind="value", id=2)]))
    block = dict(id=0, instructions=[sample, call], terminator=dict(op="return", value=None))
    expect(functions[name], entry=0, blocks=[block])
    return dict(definitions=[name], entry_aliases={})


def check_cleanup(module):
    """Check the pinned glibc ABI and the callback and thread-context obligations."""
    owner, alias = "__GI___pthread_cleanup_upto", "__pthread_cleanup_upto"
    signature = dict(params=[0, 0], result=1, abi="c", variadic=False, param_attributes=[[], []],
                     result_attributes=[], return_storage=None)
    expect(module, aliases=[dict(name=alias, ty=5, aliasee=owner, linkage="external", visibility="default")],
           globals=[], types=[dict(kind="pointer", address_space=0), dict(kind="void"),
                              *(dict(kind="int", bits=n) for n in (64, 1, 8)), dict(kind="function", signature=signature)],
           x86_branch_protection=dict(cf_protection_branch=1, cf_protection_return=1),
           stack_protection=[dict(function=owner, kind="sspstrong", buffer_size=8)])
    expect(module["target"], triple="x86_64-unknown-linux-gnu", pointer_bits=64, little_endian=True,
           tls_profile=TLS.replace("-", "_"), strict_fp_profile="integer_only_v1")
    fn, = module["functions"]
    expect(fn, name=owner, linkage="external", visibility="hidden", signature=signature, entry=0, alignment=0,
           comdat=None, intrinsic=None, managed_method=None, exception_handling=None,
           params=[dict(id=0, ty=0), dict(id=1, ty=0)],
           source_abi=dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"))
    require("control_effects" not in fn and not fn.get("call_target_constraints"), "changed callback control effects")

    def site(block, ordinal):
        return dict(function=owner, block=block, source_instruction=ordinal)

    reads = [dict(profile="x86_64_linux_fs_load_ptr_v1", site=site(0, 0), instruction=0, result=2, offset=16, alignment=16),
             dict(profile="x86_64_linux_fs_load_ptr_v1", site=site(0, 9), instruction=9, result=11, offset=760, alignment=8),
             dict(profile="x86_64_linux_fs_load64_v1", site=site(2, 5), instruction=8, result=19, offset=48, alignment=16)]
    stores = [dict(profile="x86_64_linux_fs_store_ptr_v1", site=site(5, 1), instruction=1, value=30, offset=760, alignment=8)]
    source = read(pin(CLEANUP_MANIFEST))["targets"][lock.KEY]
    rotate = dict(profile="x86_64_linux_ror17_i64_v1", site=site(2, 4), instruction=4, input=17, result=18,
                  srcloc=source["rotate_srcloc"])
    callback = dict(profile="x86_64_linux_record_callback_v1", site=site(4, 3), instruction=3, record=14, callee=24,
                    argument_address=25, argument=26, next_address=27, next=28)
    expect(module["provenance"], input_sha256=source["llvm_sha256"], x86_fs_reads=reads, x86_fs_stores=stores,
           x86_pointer_rotates=[rotate], x86_record_callbacks=[callback])
    check_cleanup_loop(fn["blocks"], dict(signature, params=[0], param_attributes=[[]]))
    common = dict(architecture="x86_64", execution_environment="linux_compatible_user_process_v1",
                  privilege="user_mode_only", provider_qualified=False)
    thread = dict(schema="ocore.x86-fs-thread-context/v2", address_space=257, fs_base_alignment=16,
                  bytes_per_access=8, tls_profile=TLS.replace("-", "_"), reads=reads, stores=stores, **common)
    interface = dict(schema="ocore.x86-record-callback/v1", sites=[callback], target_abi="sysv_amd64_c_void_ptr",
                     target_endbr64_required=True, dynamic_targets_resolved=False, thread_context=thread, **common)
    return dict(definitions=[owner], entry_aliases={alias: (owner, "external")}, cleanup_interface=interface)



def check_cleanup_loop(blocks, signature, *, record=14, first=11, callee=24, integer=2):
    # Check the actual field accesses in the emitted module as well as the
    # provenance IDs. In particular, the next pointer is loaded after the call.
    def value(index):
        return dict(kind="value", id=index)

    def instruction(index, op, **fields):
        return dict(result=None if index is None else dict(id=index, ty=3 if index == callee + 5 else 0),
                    operation=dict(op=op, **fields))

    def load(index, pointer):
        return instruction(index, "load", pointer=value(pointer), alignment=8, volatile=False)

    def field(index, offset):
        return instruction(index, "gep", base=value(record), offset=dict(kind="int", ty=integer, bits=offset), inbounds=True)

    header, = [b for b in blocks if b["id"] == 2]
    incoming = [dict(block=1, value=value(first)), dict(block=4, value=value(callee + 4))]
    require(exact(header["instructions"][0]) == exact(instruction(record, "phi", incoming=incoming)),
            "changed cleanup loop header")
    body, = [b for b in blocks if b["id"] == 4]
    address, argument, link, following, done = range(callee + 1, callee + 6)
    call = instruction(None, "call", callee=value(callee), args=[value(argument)], signature=signature)
    end = instruction(done, "i_cmp", predicate="eq", lhs=value(following), rhs=dict(kind="null", ty=0))
    expect(body, id=4, instructions=[load(callee, record), field(address, "8"), load(argument, address), call,
                                    field(link, "24"), load(following, link), end],
           terminator=dict(op="branch", condition=value(done), on_true=5, on_false=2))
    require(sum(row["operation"]["op"] == "call" for b in blocks for row in b["instructions"]) == 1,
            "changed cleanup call count")


def cross_profile(module, arch):
    """Require the actual LP64 frontends used by these source actions."""
    require(arch in ("aarch64", "riscv64"), "missing cross signal target")
    rv = arch == "riscv64"
    layout = ("e-m:e-p:64:64-i64:64-i128:128-n32:64-S128" if rv else
              "e-m:e-p270:32:32-p271:32:32-p272:64:64-i8:8:32-i16:16:32-i64:64-i128:128-n32:64-S128-Fn32")
    target = dict(triple=arch + "-unknown-linux-gnu", data_layout=layout, pointer_bits=64,
                  little_endian=True, abi="lp64d" if rv else None, strict_fp_profile="integer_only_v1",
                  tls_profile=TLS.replace("-", "_"), atomic_profile=None)
    require(exact(module["target"]) == exact(target), "wrong signal target profile")


def cross_signal_cpu(fn, arch):
    # Pin the full CPU and target feature set from the original two-action Clang captures.
    profile = {"aarch64": "62303b6b7275836cd6c355ceadb453e9c15e0984cb9bba70e7e3e58af81ea6ec",
               "riscv64": "16c09874443c8cf1708d34c31363a6e1c12164ac32cf065f09fc473d5070fc6c"}
    expect(fn, comdat=None, managed_method=None, intrinsic=None, exception_handling=None)
    require("control_effects" not in fn, "unexpected signal control effects")
    require(hashlib.sha256(exact(fn["source_abi"])).hexdigest() == profile[arch], "changed signal CPU profile")


def check_cross_cleanup(module, arch):
    """Bind the entry thread register, callback record and guard to the selected glibc profiles."""
    cross_profile(module, arch)
    rv = arch == "riscv64"
    key = "riscv64-lp64d" if rv else "aarch64-aapcs64"
    owner, alias = "__GI___pthread_cleanup_upto", "__pthread_cleanup_upto"
    intrinsic = "llvm.read_register.i64" if rv else "llvm.thread.pointer.p0"
    source = "riscv64_llvm_read_register_tp" if rv else "aarch64_llvm_thread_pointer"
    integer, void = (2, 1) if rv else (1, 2)
    signature = dict(params=[0, 0], result=void, abi="c", variadic=False, param_attributes=[[], []],
                     result_attributes=[], return_storage=None)
    types = [dict(kind="pointer", address_space=0), dict(kind="void"), dict(kind="int", bits=64), dict(kind="int", bits=1)]
    if rv:
        types.append(dict(kind="metadata"))
    else:
        types[1], types[2] = types[2], types[1]
    types.extend([dict(kind="int", bits=8), dict(kind="function", signature=signature)])
    guard = dict(name="__pointer_chk_guard", ty=integer, linkage="external", visibility="default", comdat=None,
                 alignment=8, thread_local=False, tls_model=None, initializer=None, constant=False,
                 declaration_section=".data.rel.ro")
    expect(module, types=types, globals=[] if rv else [guard], comdats=[],
           aliases=[dict(name=alias, ty=len(types) - 1, aliasee=owner, linkage="external", visibility="default")],
           stack_protection=[dict(function=owner, kind="sspstrong", buffer_size=8)])
    fn, declaration = module["functions"]
    cross_signal_cpu(fn, arch)
    expect(fn, name=owner, linkage="external", visibility="hidden", signature=signature, entry=0, alignment=0,
           params=[dict(id=0, ty=0), dict(id=1, ty=0)])
    require("call_target_constraints" not in fn and "x86_branch_protection" not in module
            and "x86_record_callbacks" not in module["provenance"], "unexpected callback constraints or profile")
    expect(module["provenance"], source_function_count=2, source_global_count=int(not rv),
           source_alias_count=1, referenced_comdat_count=0)
    decl = dict(signature, params=[4] if rv else [], param_attributes=[[]] if rv else [], result=integer if rv else 0)
    expected = dict(name=intrinsic, intrinsic=intrinsic, entry=None, blocks=[], alignment=0,
                    linkage="external", visibility="default", comdat=None, managed_method=None, exception_handling=None,
                    signature=decl, params=[dict(id=0, ty=4)] if rv else [])
    require(exact(declaration) == exact(expected), "changed thread pointer declaration")
    record, first, callee = (16, 13, 23) if rv else (15, 12, 24)
    site = dict(function=owner, block=4, source_instruction=3)
    callback = dict(profile=arch + "_linux_record_callback_v1", site=site, instruction=3, record=record, callee=callee,
                    argument_address=callee + 1, argument=callee + 2, next_address=callee + 3, next=callee + 4)
    frozen = read(pin(CROSS_CLEANUP_MANIFEST))["targets"][key]
    expect(module["provenance"], input_sha256=frozen["llvm_sha256"], linux_record_callbacks=[callback])
    blocks = fn["blocks"]
    # Include the unsigned stack comparisons, guard use and exit PHI in the frozen action.
    body = ("49e39c202666a353db46fc1f7000fdd2ab5a7c4628200907c28170a6a0088372" if rv else
            "087778b089b00d499abffb11770b517d9549b883ee3e5624a44a5fdead844a48")
    require(hashlib.sha256(exact(blocks)).hexdigest() == body, "changed cleanup blocks")
    entry = blocks[0]["instructions"]
    expect(entry[0], result=dict(id=2, ty=integer if rv else 0), operation=dict(op="thread_pointer", source=source))
    if rv:
        expect(entry[1], result=dict(id=3, ty=0),
               operation=dict(op="cast", kind="int_to_ptr", value=dict(kind="value", id=2)))
    # The cleanup list head is both read at entry and updated on exit.
    head = dict(kind="value", id=first - 1)
    expect(entry[-3], result=dict(id=head["id"], ty=0), operation=dict(
        op="gep", base=dict(kind="value", id=3 if rv else 2), inbounds=True,
        offset=dict(kind="int", ty=integer, bits=str((1 << 64) - (1640 if rv else 1608)))))
    expect(entry[-2], result=dict(id=first, ty=0), operation=dict(op="load", pointer=head, alignment=8, volatile=False))
    expect(blocks[5]["instructions"][-1], result=None, operation=dict(
        op="store", pointer=head, value=dict(kind="value", id=callee + 6), alignment=8, volatile=False))
    if not rv:
        expect(blocks[2]["instructions"][4], result=dict(id=19, ty=integer), operation=dict(
            op="load", pointer=dict(kind="symbol", ty=0, name=guard["name"]), alignment=8, volatile=False))
    check_cleanup_loop(blocks, dict(signature, params=[0], param_attributes=[[]]),
                       record=record, first=first, callee=callee, integer=integer)
    common = dict(architecture=arch, execution_environment="linux_compatible_user_process_v1",
                  privilege="user_mode_only", provider_qualified=False)
    thread = dict(schema="ocore.linux-thread-pointer/v1", tls_profile=TLS.replace("-", "_"), function=owner,
                  block=0, instruction=0, result=2, source=source, intrinsic=intrinsic,
                  register="tp" if rv else "tpidr_el0", **common)
    interface = dict(schema="ocore.linux-record-callback/v1", sites=[callback], thread_context=thread,
                     target_abi="lp64d_c_void_ptr" if rv else "aapcs64_c_void_ptr", dynamic_targets_resolved=False, **common)
    return dict(definitions=[owner], entry_aliases={alias: (owner, "external")}, cleanup_interface=interface)


def signal_signature(module, fn, arch):
    """Function type IDs are module-local. The bare alias type has no ABI attributes."""
    cross_profile(module, arch)
    sig = fn["signature"]
    integer, pointer = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
    attr = ["signext"] if arch == "riscv64" else []
    expect(sig, abi="c", variadic=False, param_attributes=[attr, [], []], result_attributes=attr, return_storage=None)
    require(exact([source_type(module, i) for i in sig["params"]]) == exact([integer, pointer, pointer])
            and exact(source_type(module, sig["result"])) == exact(integer), "wrong signal ABI")


def check_module(module, name, host, *, arch=None):
    if arch is not None:
        require(arch in ("x86_64", "aarch64", "riscv64") and host == (arch == "x86_64"), "wrong target")
    if name in (ERRNO, SIGNAL) and not host:
        cross_profile(module, arch)
    if name == CLEANUP:
        return check_cleanup(module) if host else check_cross_cleanup(module, arch)
    if name == UNWIND:
        return check_unwind(module, arch="x86_64" if host else arch)
    if name == ERRNO:
        expect(module, functions=[], initial_exec_tls_aliases=["__libc_errno"])
        expect(module["target"], tls_profile=TLS.replace("-", "_"), strict_fp_profile="integer_only_v1")
        alias, = module["aliases"]
        storage, = module["globals"]
        ty = storage["ty"]
        require(exact(source_type(module, ty)) == exact(dict(kind="int", bits=32)), "wrong errno type")
        template = dict(name="errno", ty=ty, linkage="external", visibility="default", thread_local=True,
                        initializer={"bytes": [0, 0, 0, 0], "relocations": []}, constant=False,
                        tls_model="initial_exec", alignment=4, comdat=None)
        expected = dict(name="__libc_errno", aliasee="errno", linkage="external", visibility="hidden", ty=ty)
        require(exact(storage) == exact(template) and exact(alias) == exact(expected), "changed errno template")
        return dict(definitions=["errno"], entry_aliases={"__libc_errno": ("errno", "external")})
    defs = {f["name"] for f in module["functions"] if f["entry"] is not None}
    expected = {"__sigjmp_save"} if name == "sigjmp" else {"__libc_siglongjmp"}
    aliases = {}
    if name == "longjmp":
        aliases = {key: ("__libc_siglongjmp", "weak") for key in ("_longjmp", "longjmp", "siglongjmp")}
        if host:
            expected.add("__libc_longjmp")
        else:
            aliases["__libc_longjmp"] = ("__libc_siglongjmp", "external")
    if name == SIGNAL:
        expected = {"__GI___sigprocmask"}
        aliases = {"__sigprocmask": ("__GI___sigprocmask", "external"),
                   "sigprocmask": ("__GI___sigprocmask", "weak")}
        owner, = [f for f in module["functions"] if f["name"] == "__GI___sigprocmask"]
        expect(owner, linkage="external", visibility="hidden")
        expect(module["target"], tls_profile=TLS.replace("-", "_"))
        errno, = module["globals"]
        expect(errno, name="__libc_errno", linkage="external", visibility="default", thread_local=True,
               initializer=None, constant=False, tls_model="initial_exec", alignment=4)
        expect(source_type(module, errno["ty"]), kind="int", bits=32)
        bare = owner["signature"]
        if not host:
            expect(errno, comdat=None)
            cross_signal_cpu(owner, arch)
            signal_signature(module, owner, arch)
            bare = dict(bare, param_attributes=[[], [], []], result_attributes=[])
        for alias in module["aliases"]:
            expect(source_type(module, alias["ty"]), kind="function", signature=bare)
        pthread, = [f for f in module["functions"] if f["name"] == "__GI___pthread_sigmask"]
        expect(pthread, entry=None, linkage="external", visibility="hidden",
               signature=owner["signature"], source_abi=owner["source_abi"])
        if not host:
            cross_signal_cpu(pthread, arch)
        require(direct_calls(module, pthread["name"], owner["signature"]) == [owner["name"]],
                "changed pthread signal call")
        addresses = [i["operation"] for b in owner["blocks"] for i in b["instructions"]
                     if i["operation"]["op"] == "thread_local_address"]
        require(addresses == [{"op": "thread_local_address", "global": "__libc_errno"}],
                "changed errno address")
    require(defs == expected and len(module.get("aliases", [])) == len(aliases)
            and {a["name"]: (a["aliasee"], a["linkage"]) for a in module.get("aliases", [])} == aliases,
            "missing original definition or alias")
    for alias in module.get("aliases", []):
        expect(alias, visibility="hidden" if alias["name"] == "__libc_longjmp" else "default")
    if name == "longjmp":
        owner, = [f for f in module["functions"] if f["name"] == "__libc_siglongjmp"]
        expect(owner, visibility="hidden", control_effects={"noreturn": True, "returns_twice": False})
    require({row["function"] for row in module["stack_protection"] if row["kind"] == "sspstrong"} == defs,
            "missing stack protection")
    return dict(definitions=sorted(defs), entry_aliases=aliases)


@functools.cache
def cross_elf():
    return p.imp.load(Path(__file__).with_name("check_atexit_handle.py")).Elf


def cross_errno_rows(elf, table, arch, gcc):
    """Allow mapping symbols and non-allocating debug labels, never additional TLS storage."""
    rv = arch == "riscv64"
    entries = elf.symbols
    names = list(elf.index)
    idx = elf.index[".symtab"]
    first = elf.sections[idx][7]
    tbss = elf.index[".tbss"]
    tls = elf.sections[tbss]
    require(tls[1:4] == (8, 0x403, 0) and tls[5:] == (4, 0, 0, 4, 0), "changed .tbss extent or flags")
    require(0 < first < len(entries) and entries[0] == ("", 0, 0, 0, 0, 0), "invalid symbol partition")
    refs = set()
    for i, section in enumerate(elf.sections):
        kind, flags = section[1:3]
        require(not (flags & 0x400 or flags & 2 and section[5]) or i == tbss, "unexpected allocated data")
        if section[6] == idx:
            if names[i] == ".llvm_addrsig" and kind == 0x6fff4c03 and flags == 0x80000000 and not section[5]:
                continue
            require(kind == 4 and names[i].startswith(".rela.debug") and flags == 64, "unexpected relocation")
            refs.update(info >> 32 for _, info, _ in elf.relocations(names[i]))
        else:
            require(kind not in (2, 4, 9, 11) or i == idx, "unexpected symbol or relocation section")
    lines = [row for row in map(str.split, table.splitlines())
             if row and row[0][:-1].isdigit() and row[0].endswith(":")]
    require(len(lines) == len(entries) and all(0 < n < len(entries) for n in refs), "changed symbol count or reference")
    require(elf.symbol("errno")[1:] == (22, 0, tbss, 0, 4)
            and elf.symbol("__libc_errno")[1:] == (22, 2, tbss, 0, 4), "changed errno TLS names or extent")
    markers = set()
    keep = []
    for i, (name, info, other, sec, value, size) in enumerate(entries):
        local = i < first
        require(info >> 4 == (0 if local else 1) and other in (0, 2), "invalid errno symbol partition")
        kind = {0: "NOTYPE", 3: "SECTION", 4: "FILE", 6: "TLS"}.get(info & 15)
        ndx = {0: "UND", 0xfff1: "ABS"}.get(sec, str(sec))
        require(sec in (0, 0xfff1) or sec < len(names), "bad section index")
        label = names[sec] if kind == "SECTION" and sec < len(names) else name
        require(lines[i] == [str(i) + ":", f"{value:016x}", str(size), kind, "LOCAL" if local else "GLOBAL",
                             "HIDDEN" if other else "DEFAULT", ndx, *label.split()], "ELF symbol table mismatch")
        if i == 0:
            continue
        if not local:
            if kind == "NOTYPE":
                require(not (sec or size or value) and name in
                        ("__GI_memmove", "__GI_memset", "__GI_memcpy", "__stack_chk_fail_local")
                        and other == (2 if name == "__stack_chk_fail_local" else 0), "unexpected errno import")
            else:
                require(kind == "TLS" and sec == tbss, "wrong TLS section")
            keep.append(lines[i])
            continue
        require(size == other == 0, "invalid local symbol")
        if info == 4:
            require(name == "errno.c" and value == 0 and sec == 0xfff1, "invalid file symbol")
            continue
        require(0 < sec < len(names), "bad local section")
        if info == 3:
            require(not name and value == 0, "invalid section symbol")
            continue
        meta = not elf.sections[sec][2] & 7 and names[sec].startswith(".debug")
        if name == "$d":
            require(sec not in markers and i not in refs and value == 0
                    and info == (6 if sec == tbss and not rv else 0)
                    and not (sec != tbss and elf.sections[sec][2] & 7)
                    and (sec == tbss or meta or names[sec] == ".comment" or rv and names[sec] == ".riscv.attributes"),
                    "invalid data mapping symbol")
            markers.add(sec)
        else:
            require(rv and info == 0 and meta and value < elf.sections[sec][5] and name.startswith(".L")
                    and (name == ".L0 " or name[1:].isascii() and name[1:].isidentifier()),
                    "unexpected debug label")
    require((tbss in markers) == (not rv or not gcc), "changed .tbss marker")
    return keep


def cross_text(elf):
    text = elf.index[".text"]
    table = elf.index[".symtab"]
    first = elf.sections[table][7]
    require(0 < first < len(elf.symbols) and elf.symbols[0] == ("", 0, 0, 0, 0, 0)
            and all((s[1] >> 4 == 0) == (i < first) for i, s in enumerate(elf.symbols)),
            "wrong signal symbol partition")
    for name, idx in elf.index.items():
        section = elf.sections[idx]
        if section[1] == 4:
            require(section[2] == 0x40 and section[6:8] == (table, elf.index.get(name[5:]))
                    and (name in (".rela.text", ".rela.eh_frame") or name.startswith(".rela.debug")),
                    "changed signal relocation section")
        else:
            require(section[1] not in (2, 9, 11) or idx == table, "extra signal symbol or relocation table")
    code = elf.data(text, 1)
    require(elf.sections[text][2] == 6 and code, "invalid signal text section")
    return text, code


def cross_unwind_relocations(elf, arch, gcc, owned):
    """Bind the unresolved tail transfer and RV64 relaxation to each pinned .text."""
    text, code = cross_text(elf)
    rv = arch == "riscv64"
    offset = 12 if rv and gcc else 16
    # Both upstream RV64 objects carry RELAX. Only GCC omits the saved RA.
    digest = ("deb9cc58d87ded6a44694e5323daecb1a684aea79a0cf349a7da5683bdf07354" if not rv else
              "2c7967279401ecaf1e89f2a4dc1e1f34a619da9af2906d47dac85c2a1cffe2a4" if gcc else
              "5d6be8e476f01272c7eb580b303c85add554a25175568bb1c4bcb72de1ba9f5b")
    require(hashlib.sha256(code).hexdigest() == digest, "changed unwind wrapper")
    require(elf.symbol("_longjmp_unwind")[1:] == (18, 0, text, 0, len(code)), "wrong unwind extent")
    dest = elf.symbol("__GI___pthread_cleanup_upto")
    require(dest[1:] == (16, 0 if gcc else 2, 0, 0, 0), "wrong cleanup reference")
    entries = [(offset, (dest[0] << 32) | (19 if rv else 282), 0)]
    if rv and not owned:
        entries.append((offset, 51, 0))
    require(elf.relocations(".rela.text") == entries, "changed cleanup tail relocation")


def cross_cleanup_relocations(elf, arch, gcc, owned):
    """Check all .text references and keep the actual producer's undefined guard type."""
    text, code = cross_text(elf)
    reference = cross_cleanup_layout(elf, arch, gcc, owned, text, len(code))
    digests = {
        "aarch64": ("9c72f2030c86c5a1429f2f0150fddfbfb34639eb3495d60832b42f0d9ac96ff4",
                    "390c345bcc894cf10c6a431c99d4c8aa2221d74991e352bcefe8dc5974b5a1f2",
                    "a2c6e0af672ceff9da2985833f549597fb01de771aa2c383d13e40b2ff2e64cc"),
        "riscv64": ("bd6924b0591ac4df07e3cb31e0f7ebdf911a2fc657b467bef82419e06e4fca31",
                    "a84bcf21b707ffcee1a72ae2b5e54dc6b99d73253e94db1a3c20884edfea3c8e",
                    "87635fdde25e3107652d1bed8f1449a527fc842f9620058e285229275913a916"),
    }
    require(hashlib.sha256(code).hexdigest() == digests[arch][2 if owned else 0 if gcc else 1],
            "changed cleanup instructions")
    return reference


def cross_cleanup_layout(elf, arch, gcc, owned, text, size):
    rv = arch == "riscv64"
    alignment = 4 if owned else (2 if rv else 16 if gcc else 4)
    require(size > 0 and elf.sections[text][8] == alignment, "wrong cleanup extent or alignment")
    for name, visibility in (("__GI___pthread_cleanup_upto", 2), ("__pthread_cleanup_upto", 0)):
        require(elf.symbol(name)[1:] == (18, visibility, text, 0, size), "wrong cleanup alias")
    # glibc's header-only symbol references have no text relocations.
    names = {"__GI_memmove", "__GI_memset", "__GI_memcpy", "__stack_chk_fail_local"}
    for symbol in names:
        require(elf.symbol(symbol)[1:] == (16, 2 if symbol == "__stack_chk_fail_local" else 0, 0, 0, 0),
                "wrong cleanup header symbol")
    if not rv:
        names.add("__pointer_chk_guard")
    require(sorted(s[0] for s in elf.symbols if s[1] >> 4 and not s[3]) == sorted(names),
            "changed cleanup declarations")
    if not rv:
        index, *guard = elf.symbol("__pointer_chk_guard")
        require(guard == [17 if owned else 16, 0, 0, 0, 0], "wrong pointer guard type or visibility")
        high, low = (376, 380) if owned else (56, 60) if gcc else (44, 56)
        require(elf.relocations(".rela.text") == [(high, index << 32 | 311, 0), (low, index << 32 | 312, 0)],
                "changed pointer guard GOT relocations")
        return dict(symbol="__pointer_chk_guard", kind="OBJECT" if owned else "NOTYPE", got_offsets=[high, low])
    if owned:
        require(".rela.text" not in elf.index, "unexpected owned RV64 cleanup relocation")
        return None
    # Both producers relocate only local control flow on RV64.
    layout = ([(36, 44, 80), (42, 45, 58), (44, 16, 78), (56, 44, 78), (70, 16, 44), (76, 45, 82)] if gcc else
              [(20, 44, 72), (50, 16, 72), (54, 16, 70), (66, 44, 38), (68, 45, 72)])
    relocations = elf.relocations(".rela.text")
    require(len(relocations) == len(layout), "missing RV64 cleanup relocation")
    for (offset, info, addend), (site, kind, target) in zip(relocations, layout):
        require((offset, info & 0xffffffff, addend) == (site, kind, 0) and info >> 32 < len(elf.symbols)
                and elf.symbols[info >> 32][1:] == (0, 0, text, target, 0), "wrong RV64 cleanup branch")


def cross_signal_relocations(elf, arch, gcc, owned):
    """Check the three pinned .text relocation streams, including RV64 relaxation pairs."""
    rv = arch == "riscv64"
    pthread, cell = "__GI___pthread_sigmask", "__libc_errno"
    text, code = cross_text(elf)
    for symbol, info, other in (("__GI___sigprocmask", 18, 2), ("__sigprocmask", 18, 0), ("sigprocmask", 34, 0)):
        require(elf.symbol(symbol)[1:] == (info, other, text, 0, len(code)), "wrong signal extent or alias")
    require(elf.symbol(pthread)[1:] == (16, 0 if gcc else 2, 0, 0, 0)
            and elf.symbol(cell)[1:] == (22, 0, 0, 0, 0), "wrong signal imports")
    relocs = elf.relocations(".rela.text")
    # Exact instruction offsets for the pinned GCC, Clang and owned forms.
    if not rv:
        tls = 24 if gcc else 16
        layout = [(112, 283), (196, 549), (200, 551)] if owned else [(8, 283), (tls, 541), (tls+4, 542)]
    elif owned:
        layout = [(108, 19), (210, 29), (214, 32), (218, 30)]
    else:
        tls = 26 if gcc else 18
        layout = [(8, 19), (8, 51), (16, 44), (tls, 21), (tls+4, 24), (tls+4, 51)]
        if gcc:
            layout.append((40, 45))
    require([(offset, info & 0xffffffff) for offset, info, _ in relocs] == layout, "changed signal relocation sites")
    last = -1
    for offset, info, addend in relocs:
        kind, index = info & 0xffffffff, info >> 32
        require(addend == 0 and offset % (2 if rv else 4) == 0 and index < len(elf.symbols)
                and offset + (2 if kind in (44, 45) else 8 if kind == 19 else 4) <= len(code),
                "invalid signal relocation")
        if kind == 51:  # R_RISCV_RELAX modifies the preceding call or LO12 relocation.
            require(index == 0 and offset == last, "unpaired RV64 relaxation")
            continue
        require(offset > last, "out of order signal relocation")
        if kind in (44, 45, 24):
            _, binding, visibility, section, dest, size = elf.symbols[index]
            require((binding, visibility, section, size) == (0, 0, text, 0)
                    and dest < len(code) and dest == {44: 26 if gcc else 32, 45: 18, 24: offset - 4}[kind],
                    "wrong RV64 local target")
        else:
            require(index == elf.symbol(pthread if kind in (283, 19) else cell)[0],
                    "wrong signal relocation symbol")
        last = offset


def symbols(table, name, host, gcc, *, arch=None, object_path=None, owned=False):
    """Check entry binding and alias addresses in each relocatable object."""
    rows = [line.split() for line in table.splitlines() if len(line.split()) == 8]
    if arch is not None:
        require(arch in ("x86_64", "aarch64", "riscv64") and host == (arch == "x86_64"), "wrong target")
    if not host and name in (ERRNO, SIGNAL, UNWIND, CLEANUP):
        require(arch and object_path and not (owned and gcc), "missing cross target or object")
        elf = cross_elf()(Path(object_path).read_bytes(), 243 if arch == "riscv64" else 183, 1)
        if name == ERRNO:
            rows = cross_errno_rows(elf, table, arch, gcc)
        else:
            if name == UNWIND:
                cross_unwind_relocations(elf, arch, gcc, owned)
                defined = ("_longjmp_unwind",)
                undefined = p.one(r for r in rows if r[7] == "__GI___pthread_cleanup_upto")
                require(undefined[0] == str(elf.symbol(undefined[7])[0]) + ":", "crossed cleanup symbol")
            elif name == CLEANUP:
                reference = cross_cleanup_relocations(elf, arch, gcc, owned)
                defined = ("__GI___pthread_cleanup_upto", "__pthread_cleanup_upto")
                if arch == "aarch64":
                    guard = p.one(r for r in rows if r[7] == "__pointer_chk_guard")
                    require(guard[0] == str(elf.symbol(guard[7])[0]) + ":", "crossed guard symbol")
            else:
                cross_signal_relocations(elf, arch, gcc, owned)
                defined = ("__GI___sigprocmask", "__sigprocmask", "sigprocmask")
            for symbol in defined:
                row = p.one(r for r in rows if r[7] == symbol)
                idx, _, _, section, addr, size = elf.symbol(symbol)
                require((row[0], int(row[6]), int(row[1], 16), int(row[2])) == (f"{idx}:", section, addr, size),
                        "crossed signal symbols")
    if name == ERRNO:
        # Include the unnamed null symbol. The glibc headers also emit
        # undefined NOTYPE references, but no executable or data providers.
        for record in (map(str.split, table.splitlines()) if host else rows):
            if not record or not record[0].endswith(":") or not record[0][:-1].isdigit():
                continue
            require(len(record) in (7, 8) and (record[3] in ("FILE", "SECTION")
                    or (record[3] == "NOTYPE" and record[6] == "UND")
                    or (record[3] == "TLS" and len(record) == 8)), "unexpected errno symbol")
        require(sorted(r[7] for r in rows if r[3] == "TLS") == ["__libc_errno", "errno"],
                "unexpected TLS entries")
        entries = {}
        for symbol, visibility in (("errno", "DEFAULT"), ("__libc_errno", "HIDDEN")):
            row = p.one(r for r in rows if r[7] == symbol)
            require(row[3:6] == ["TLS", "GLOBAL", visibility] and int(row[6]) > 0
                    and int(row[2]) == 4 and int(row[1], 16) == 0, "wrong errno storage")
            entries[symbol] = (int(row[6]), 0, 4)
        require(entries["errno"] == entries["__libc_errno"], "errno alias occupies distinct storage")
        return dict(entries=entries, bindings={"errno": ("GLOBAL", "DEFAULT"),
                                              "__libc_errno": ("GLOBAL", "HIDDEN")}, required_references={})
    functions = {"__sigjmp_save": ("GLOBAL", "DEFAULT")}
    # GCC and Clang differ on this unresolved reference. Preserve both.
    undefined = {"__GI___sigprocmask": "DEFAULT" if gcc else "HIDDEN"}
    aliases = []
    if name == "longjmp":
        functions = {"__libc_siglongjmp": ("GLOBAL", "HIDDEN"),
                     "__libc_longjmp": ("GLOBAL", "DEFAULT" if host else "HIDDEN")}
        aliases = ["_longjmp", "longjmp", "siglongjmp"]
        functions.update({alias: ("WEAK", "DEFAULT") for alias in aliases})
        undefined.update(_longjmp_unwind="DEFAULT", __longjmp="HIDDEN")
        if host:
            undefined["__longjmp_cancel"] = "HIDDEN"
        else:
            aliases.append("__libc_longjmp")
    owner = "__libc_siglongjmp"
    if name == SIGNAL:
        owner = "__GI___sigprocmask"
        functions = {owner: ("GLOBAL", "HIDDEN"), "__sigprocmask": ("GLOBAL", "DEFAULT"),
                     "sigprocmask": ("WEAK", "DEFAULT")}
        aliases = ["__sigprocmask", "sigprocmask"]
        undefined = {"__GI___pthread_sigmask": "DEFAULT" if gcc else "HIDDEN", "__libc_errno": "DEFAULT"}
    if name == UNWIND:
        functions = {"_longjmp_unwind": ("GLOBAL", "DEFAULT")}
        undefined = {"__GI___pthread_cleanup_upto": "DEFAULT" if gcc else "HIDDEN"}
    if name == CLEANUP:
        owner, aliases = "__GI___pthread_cleanup_upto", ["__pthread_cleanup_upto"]
        functions = {owner: ("GLOBAL", "HIDDEN"), aliases[0]: ("GLOBAL", "DEFAULT")}
        undefined = {"__pointer_chk_guard": "DEFAULT"} if arch == "aarch64" else {}
    entries = {}
    require(sorted(r[7] for r in rows if r[3] == "FUNC" and r[6] != "UND") == sorted(functions),
            "missing or extra ELF entry")
    for symbol, attributes in functions.items():
        row = p.one(r for r in rows if r[7] == symbol)
        require(tuple(row[4:6]) == attributes and int(row[2]) > 0 and int(row[6]) > 0,
                "wrong entry binding or visibility")
        entries[symbol] = (int(row[6]), int(row[1], 16), int(row[2]))
    for alias in aliases:
        require(entries[alias] == entries[owner], "alias differs from the original entry")
    if host and name == "longjmp":
        section, start, size = entries["__libc_siglongjmp"]
        other, offset, count = entries["__libc_longjmp"]
        require(section != other or start + size <= offset or offset + count <= start,
                "overlapping cancellation entry")
    for symbol, visibility in undefined.items():
        row = p.one(r for r in rows if r[7] == symbol)
        kind = "TLS" if symbol == "__libc_errno" else "NOTYPE"
        if symbol == "__pointer_chk_guard":
            kind = reference["kind"]
        require(row[3:7] == [kind, "GLOBAL", visibility, "UND"] and int(row[1], 16) == int(row[2]) == 0,
                "changed original unresolved reference")
    # Selected undefined symbol rows, not an inventory of all provider relocations.
    result = dict(entries=entries, bindings=functions, required_references=undefined)
    if not host and name == CLEANUP:
        result["pointer_guard_reference"] = reference
    return result


def readmit(record, row, directory, target, config, reader, name, gcc, clang):
    directory.mkdir()
    consumed = row["source_action_contract"]["consumed_llvm"]
    expect(row["metadata_diagnostics"], validated=True, **record["metadata"])
    record.update(clang=dict(original_llvm=consumed), claimed_module=pin(Path(row["module"]["path"])), commands=[])
    expect(record["claimed_module"], sha256=row["module"]["sha256"])
    runner = p.imp.Replay(record, directory, config, reader)
    result = record["readmission"] = p.check.Runner.readmit_unit(
        runner, record["clang"], record["claimed_module"], target, directory)
    expect(result, status="GREEN", complete_olangc_artifact=False, original_inputs=[consumed],
           claimed_module=record["claimed_module"], **p.provider_proof(runner, target))
    fresh = result["fresh_owned_diagnostic_object"]
    require(checked(row["object"]).read_bytes() == Path(fresh["path"]).read_bytes(),
            "readmitted diagnostic object differs")
    arch = p.linux.ROUTES[target["id"]][1]
    record.update(check_module(read(record["claimed_module"]), name, target["id"] == lock.KEY, arch=arch))
    record["symbol_evidence"] = {}
    for label, item in (("gcc", gcc), ("clang", clang), ("owned", row["object"])):
        text = p.elf_table(runner, "symbols-" + label, checked(item), "-s")
        record["symbol_evidence"][label] = symbols(text, name, target["id"] == lock.KEY, label == "gcc",
                                                    arch=arch, object_path=checked(item), owned=label == "owned")
    if name == CLEANUP:
        # This re-import compares the original body and object only. The driver
        # explicitly withheld the unit from group admission after emission.
        record.update(status="VERIFIED_EMITTED_DIAGNOSTIC", lowered=False, failure=callback_failure(arch))
    else:
        record["status"] = "UNIT_READMITTED"


CALLBACK_FAILURE = "symbol closure requires resolved and verified dynamic x86 record callback targets"


def callback_failure(arch):
    require(arch in ("x86_64", "aarch64", "riscv64"), "unsupported callback architecture")
    if arch == "x86_64":
        return CALLBACK_FAILURE
    return "symbol closure requires resolved and verified dynamic Linux record callback targets"


def check_cleanup_diagnostic(row, record, interface, *, arch="x86_64"):
    check_diagnostic(row, record, interface, callback_failure(arch))


def check_diagnostic(row, record, interface, failure):
    """Require three bound verification receipts and exact object reproduction."""
    held = record["readmission"]
    expect(held, claimed_module=record["claimed_module"], complete_olangc_artifact=False,
           original_inputs=[record["consumed_llvm"]], status="GREEN")
    expect(row, failure=failure, required_platform_interfaces=interface,
           platform_resource_closure_complete=False, verification_receipt=record["verification"]["path"],
           verification_sha256=record["verification"]["sha256"])
    expect(row["source_action_contract"], consumed_llvm=record["consumed_llvm"],
           emitted_object=record["object"], imported_mir=record["claimed_module"],
           original_llvm=record["original_llvm"], verification=record["verification"])
    expect(row["independent_object_reproduction"], exact_byte_identity=True, input_files_match_verified_bytes=True,
           module_sha256=record["claimed_module"]["sha256"], supplied_object_sha256=record["object"]["sha256"],
           reproduced_object_sha256=record["object"]["sha256"], status=0, native_execution_qualified=False)
    require(checked(record["object"]).read_bytes() == checked(held["fresh_owned_diagnostic_object"]).read_bytes()
            and checked(record["claimed_module"]).read_bytes() == checked(held["module"]).read_bytes()
            and checked(record["original_llvm"]).read_bytes() == checked(record["consumed_llvm"]).read_bytes(),
            "changed original input, verified module or emitted bytes")
    for receipt, module in ((record["verification"], record["claimed_module"]),
                            (held["claimed_verification"], record["claimed_module"]),
                            (held["verification"], held["module"])):
        expect(read(receipt), verified=True, module_sha256=module["sha256"], scope="structural_ir_verification",
               platform_resource_closure_complete=False, required_platform_interfaces=interface)


def check_cleanup_custody(row, record, module, capture, interface, *, arch="x86_64"):
    """Check the driver's nested object and import facts against the held bytes."""
    claimed, original = record["claimed_module"], record["original_llvm"]
    expect(row, module=dict(path=claimed["path"], sha256=claimed["sha256"],
                            target=module["target"], provenance=module["provenance"]))
    expect(row["input"], format="llvm-text", target_triple=module["target"]["triple"],
           data_layout=module["target"]["data_layout"], **original)
    expect(module["provenance"], input_sha256=original["sha256"])
    source = row["source_action_contract"]
    expect(source, imported_target=module["target"], object_inventory=row["object_inventory"],
           emission_argv=row["emit_argv"], final_byte_identity_stable=True, final_link_qualified=False,
           original_abi_qualified=False, original_frontend_defaults_qualified=False, runtime_qualified=False)
    expect(source["capture"], report=capture)
    expect(source["original_unit"], ir=row["input"], id=row["id"], source=record["source"])
    expect(row["object_inventory"], required_platform_interfaces=interface, platform_resource_closure_complete=False)
    if arch == "x86_64":
        expect(row["object_inventory"]["x86_branch_protection"], feature_and_bits=3, object_reproduction_required=True,
               provider_closure_complete=False, shadow_stack_execution_qualified=False, hardware_execution_qualified=False)
    expect(row["independent_object_reproduction"], assembler_stable=True, target=arch + "-unknown-none",
           frontend_target_and_profiles=module["target"])


def check_cleanup_failure(coverage, lane, *, key=lock.KEY):
    """The verified object is withheld from the group's symbol inventory."""
    arch = p.linux.ROUTES[key][1]
    failure = callback_failure(arch)
    units = lane["units"]
    require(set(units) == set(inventory.WITH_CLEANUP), "changed six-action group")
    expect(lane, status="DYNAMIC_CALLBACK_BLOCKED", remaining_issues=coverage["issues"])
    require("signal_resolution" not in lane, "unexpected complete signal resolution")
    for name in inventory.WITH_UNWIND:
        expect(units[name], status="UNIT_READMITTED")
    record = units[CLEANUP]
    expect(record, status="VERIFIED_EMITTED_DIAGNOSTIC", lowered=False, failure=failure)
    module = read(record["claimed_module"])
    expected = check_module(module, CLEANUP, key == lock.KEY, arch=arch)
    expect(record, **expected)
    interface = [expected["cleanup_interface"]]
    obligations = dict(required_platform_interfaces=[dict(unit=record["id"], interfaces=interface)],
                       platform_resource_closure_complete=False)
    expect(coverage, name=inventory.CLEANUP_GROUP + key, captured_unit_count=6, required_lowering_unit_count=6,
           lowered_unit_count=5, unit_lowering_complete=False, module_set_complete=False,
           capture_complete=True, capture_report=lane["capture"]["path"], capture_sha256=lane["capture"]["sha256"],
           tls_profile=TLS.replace("-", "_"), tls_platform_execution_qualified=False, requested_target=arch + "-unknown-none",
           module_set_artifact=None, native_module_dependency_closure_complete=False,
           symbol_closure_complete=False, **GATES, **obligations)
    require(len(coverage["units"]) == len({u["id"] for u in units.values()}) == 6, "changed coverage unit set")
    for name, unit in units.items():
        row, = [r for r in coverage["units"] if r["id"] == unit["id"]]
        expect(row, verified=True, required_for_lowering=True, lowered=name != CLEANUP, object=unit["object"])
        if name == CLEANUP:
            check_cleanup_diagnostic(row, record, interface, arch=arch)
            check_cleanup_custody(row, record, module, lane["capture"], interface, arch=arch)
    table = coverage["symbol_inventory"]
    expect(table, closed=False, source_inventory_complete=False, inventory_complete=False, **obligations)
    require(f"unit {record['id']}: {failure}" in coverage["issues"], "missing dynamic callback issue")
    outstanding = sorted(r["symbol"] for r in table["declarations"] if r["compatible"] is False)
    symbol = "__GI___pthread_cleanup_upto"
    unresolved = [symbol, "__GI___pthread_sigmask", "__longjmp"]
    if key == lock.KEY:
        unresolved.append("__longjmp_cancel")
    require(outstanding == unresolved,
            "changed outstanding declarations")
    caller = json.dumps([coverage["name"], units[UNWIND]["id"]], separators=(",", ":"))
    require(table["image_visibility"][symbol] == "hidden"
            and not any(r["symbol"] in (symbol, "__pthread_cleanup_upto")
                        for k in ("definitions", "export_resolutions") for r in table[k]),
            "unexpected cleanup symbol or visibility")
    declaration, = [r for r in table["declarations"] if r["symbol"] == symbol]
    contract = dict(kind="function", params=[dict(kind="pointer", address_space=0)] * 2, result=dict(kind="void"),
                    abi="c", variadic=False, param_attributes=[[], []], result_attributes=[], return_storage=None)
    expect(declaration, compatible=False, resolved_unit=None, unit=caller,
           contract=contract, abi_adaptation=None, storage_refinement=None)
    edge, = [r for r in table["definition_references"] if r["symbol"] == symbol]
    expect(edge, resolved=False, builtin=False, resolved_unit=None, unit=caller, definition="_longjmp_unwind")
    expect(lane, cleanup_obligation=dict(failure=failure, outstanding=outstanding, **obligations))


def signal_edges(modules, *, arch="x86_64"):
    """Compare hidden function types after resolving per-module type indices."""
    symbol = "__GI___sigprocmask"
    integer, pointer = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
    expected = {"sigjmp": ["__sigjmp_save"], "longjmp": ["__libc_longjmp", "__libc_siglongjmp"], SIGNAL: []}
    if arch != "x86_64":
        expected["longjmp"] = ["__libc_siglongjmp"]
    require(set(modules) == set(expected), "missing original jump or signal module")
    if arch != "x86_64":
        check_module(modules[SIGNAL], SIGNAL, False, arch=arch)
    source_abi = dict(target_cpu="x86-64", target_features="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87")
    attr = ["signext"] if arch == "riscv64" else []
    for name, callers in expected.items():
        module = modules[name]
        expect(module["target"], triple=arch + "-unknown-linux-gnu", tls_profile=TLS.replace("-", "_"))
        fn, = [f for f in module["functions"] if f["name"] == symbol]
        if arch != "x86_64":
            signal_signature(module, fn, arch)
            cross_signal_cpu(fn, arch)
            source_abi = fn["source_abi"]
        expect(fn, linkage="external", visibility="hidden")
        signature = fn["signature"]
        expect(signature, abi="c", variadic=False, return_storage=None,
               param_attributes=[attr, [], []], result_attributes=attr)
        expect(fn, source_abi=source_abi)
        require((fn["entry"] is not None) == (name == SIGNAL)
                and exact([source_type(module, i) for i in signature["params"]]) == exact([integer, pointer, pointer])
                and exact(source_type(module, signature["result"])) == exact(integer),
                "changed hidden signal provider ABI")
        require(direct_calls(module, symbol, signature) == callers, "changed direct signal call sites")
    return dict(symbol=symbol, source_abi=source_abi, callers=expected["sigjmp"] + expected["longjmp"],
                provider_qualified=False)


def errno_resolution(table, ids, consumer):
    """One initial-exec TLS declaration, three direct or alias references, one template."""
    owner, caller = ids[ERRNO], ids[SIGNAL]
    symbol = "__libc_errno"
    contract = dict(kind="global", type=dict(kind="int", bits=32), constant=False, thread_local=True)
    entry = dict(unit=owner, linkage="external", alignment=4, contract=contract, retained_group=True, comdat=None)
    selections = []
    for name in (ERRNO, symbol):
        require(table["image_visibility"][name] == ("hidden" if name == symbol else "default"),
                "changed errno visibility")
        expected = dict(entry, alias_of=ERRNO if name == symbol else None)
        definition, = [r for r in table["definitions"] if r["symbol"] == name]
        expect(definition, storage_layout={"size": 4, "abi_alignment": 4}, **expected)
        selected, = [r for r in table["export_resolutions"] if r["symbol"] == name]
        expect(selected, selected_unit=owner, selected_linkage="external", compatible=True,
               candidates=[dict(ordinal=0, **expected)], rule="strong definition overrides weak definitions")
        selections.append(selected)
    declaration, = [r for r in table["declarations"] if r["symbol"] == symbol]
    realization = dict(kind="static_nonpreemptive_tls_realization", profile=TLS.replace("-", "_"),
                       source_access_model="initial_exec", native_access_model="local_exec",
                       static_image_binding_required=True, tls_platform_execution_qualified=False)
    expect(declaration, unit=caller, contract=contract, resolved_unit=owner, compatible=True,
           abi_adaptation=realization, storage_refinement=None)
    refs = [r for r in table["definition_references"] if r["symbol"] == symbol]
    require(sorted(r["definition"] for r in refs) == sorted([*consumer["definitions"], *consumer["entry_aliases"]]),
            "changed signal references to errno")
    for row in refs:
        expect(row, unit=caller, resolved=True, builtin=False, resolved_unit=owner)
    return dict(resolved_unit=owner, declaration=declaration, references=refs, selections=selections,
                tls_platform_execution_qualified=False)


def function_resolution(table, ids, units, owner, symbol, callers, contract):
    def rows(kind):
        return [r for r in table[kind] if r["symbol"] == symbol]

    entry = dict(unit=owner, linkage="external", alias_of=None, comdat=None, retained_group=True,
                 alignment=0, contract=contract)
    definition, = rows("definitions")
    expect(definition, storage_layout=None, **entry)
    selection, = rows("export_resolutions")
    expect(selection, selected_unit=owner, selected_linkage="external", compatible=True,
           candidates=[dict(ordinal=0, **entry)], rule="strong definition overrides weak definitions")
    declarations = rows("declarations")
    require(sorted(r["unit"] for r in declarations) == sorted(ids[k] for k in callers),
            "changed declarations for " + symbol)
    for row in declarations:
        expect(row, compatible=True, resolved_unit=owner, abi_adaptation=None, storage_refinement=None,
               contract=definition["contract"])
    expected = sorted((ids[k], name) for k in callers for name in (*units[k]["definitions"], *units[k]["entry_aliases"]))
    references = rows("definition_references")
    require(sorted((r["unit"], r["definition"]) for r in references) == expected, "changed references to " + symbol)
    for row in references:
        expect(row, resolved=True, builtin=False, resolved_unit=owner)
    return dict(resolved_unit=owner, selection=selection, declarations=declarations, references=references)


def signal_resolution(coverage, units, *, arch="x86_64"):
    """Require actual same-group symbol resolution, including the three restore aliases."""
    symbol = "__GI___sigprocmask"
    group = coverage["name"]
    ids = {k: json.dumps([group, u["id"]], separators=(",", ":")) for k, u in units.items()}
    table = coverage["symbol_inventory"]
    expect(table, closed=False, source_inventory_complete=True, inventory_complete=True)
    require(table["image_visibility"][symbol] == "hidden", "lost hidden signal visibility")

    integer, pointer, void = dict(kind="int", bits=32), dict(kind="pointer", address_space=0), dict(kind="void")

    def signature(params, result):
        return dict(kind="function", params=params, result=result, abi="c", variadic=False,
                    param_attributes=[[] for _ in params], result_attributes=[], return_storage=None)

    contract = signature([integer, pointer, pointer], integer)
    expected = ["__GI___pthread_sigmask", "__longjmp"]
    if arch == "x86_64":
        expected.append("__longjmp_cancel")
    else:
        require(arch in ("aarch64", "riscv64") and set(units) in (set(inventory.WITH_ERRNO), set(inventory.WITH_UNWIND)),
                "unsupported signal group")
        expect(coverage, requested_target=arch + "-unknown-none")
        if arch == "riscv64":
            contract.update(param_attributes=[["signext"], [], []], result_attributes=["signext"])
    result = function_resolution(table, ids, units, ids[SIGNAL], symbol, UNITS, contract)
    if ERRNO in units:
        result[ERRNO] = errno_resolution(table, ids, units[SIGNAL])
    else:
        expected.append("__libc_errno")
    if UNWIND in units:
        owner = ids[UNWIND]
        symbol, cleanup = "_longjmp_unwind", "__GI___pthread_cleanup_upto"
        require(table["image_visibility"][symbol] == "default", "changed unwind visibility")
        wrapper = signature([pointer, integer], void)
        if arch == "riscv64":
            wrapper["param_attributes"][1] = ["signext"]
        result["unwind"] = function_resolution(table, ids, units, owner, symbol, ["longjmp"], wrapper)
        require(table["image_visibility"][cleanup] == "hidden" and not any(
            row["symbol"] == cleanup for key in ("definitions", "export_resolutions") for row in table[key]),
            "unexpected cleanup definition or visibility")
        declaration, = [r for r in table["declarations"] if r["symbol"] == cleanup]
        expect(declaration, compatible=False, resolved_unit=None, unit=owner,
               contract=signature([pointer, pointer], void), abi_adaptation=None, storage_refinement=None)
        edge, = [r for r in table["definition_references"] if r["symbol"] == cleanup]
        expect(edge, resolved=False, builtin=False, resolved_unit=None, unit=owner, definition=symbol)
        result["unwind"].update(unresolved_declaration=declaration, unresolved_reference=edge)
        expected.append(cleanup)
    else:
        expected.append("_longjmp_unwind")
    missing = sorted(r["symbol"] for r in table["declarations"] if r["compatible"] is False)
    require(missing == sorted(expected), "changed outstanding declarations")
    return dict(result, outstanding=missing)


def cross_signal_failure(lane, product, selected, roots, config, spec):
    """Keep the exact original Clang failure. A failed build supplies no inventory."""
    capture = product / "capture"
    source, build = capture / "source-origin/source", product / "build"
    mirror = product.parent / "configured"
    lane.update(driver=pin(product / "source-recipe.json"), capture=pin(capture / "report.json"))
    driver, cap = read(lane["driver"]), read(lane["capture"])
    expect(driver, recipe=lane["recipe"], stage="capture", requested_target=spec["target"],
           worker_capture_complete=False, capture_complete=False, capture_report=lane["capture"],
           lowering_receipt=None, success=False, **GATES)
    expect(cap, capture_complete=False, dependency_closure_complete=False, unit_inventory_complete=False,
           native_execution_qualified=False, runtime_complete=False, ocore_lowering_complete=False)
    require(not any(path.exists() or path.is_symlink() for path in
                    (product / "lowered/coverage.json", build / "unit-inventory.json",
                     build / "signal/sigprocmask.os")), "unexpected output from failed signal build")
    recipe_doc = read(lane["recipe"])
    names = action_names(selected)
    failed = names[len(UNITS)]
    require(inventory.actions(recipe_doc) == action_names(selected) and len(cap["build_steps"]) == 4
            and len(cap["units"]) == len(UNITS), "changed failed build actions")
    compiler = config["tools"][spec["frontend_tools"]["--native-runtime-cc"]]
    expect(cap["tools"]["clang"], **compiler)
    verifier = p.imp.load(checked(config["tools"]["capture_verifier"]))
    issues = cap["issues"]
    require(isinstance(issues, list) and "required build did not complete successfully" in issues
            and "required build output missing: signal/sigprocmask.os" in issues,
            "missing signal build failure")
    if failed != SIGNAL:
        # No event exists for the later actions. Compare its command
        # and the complete coverage manifest with the original Make inputs.
        original = recipe(lane, roots, product.parent, spec, config, recipe_doc["source"])
        expect(recipe_doc, coverage=original["coverage"])
        require(exact(recipe_doc["commands"][:-1]) == exact(original["commands"][:-1]),
                "changed original actions after failed capture")
        for name in names[len(UNITS):]:
            relative = inventory.folder(name) + "/" + name + ".os"
            output = build / relative
            require("required build output missing: " + relative in issues
                    and not output.exists() and not output.is_symlink(), "unexpected " + name + " output")
    expect(cap["build_steps"][0], cwd=str(build),
           argv=[arg.format(build=build) for arg in recipe_doc["commands"][0]["argv"]])
    files, units, required = [], {}, []
    for i, step in enumerate(cap["build_steps"]):
        log = pin(capture / f"build-{i}.log")
        expect(step, name=recipe_doc["commands"][i]["name"], log=log["path"], log_artifact=log,
               exit_code=int(i == 3))
        files.append(log)
    journal = inventory.journal(recipe_doc, source, build, cap["invocations"], stopped_at=failed if failed != SIGNAL else None)
    for name, rule, event, src in journal:
        expect(event, frontend=cap["tools"]["clang"], capture_worker=cap["capture_worker"]["artifact"])
        step = cap["build_steps"][event["build_step"]["index"]]
        expect(step, argv=[str(capture / "wrappers/cc"), *event["argv"]], cwd=event["cwd"])
        saved = pin(capture / "events" / (event["id"] + ".json"))
        require(exact(read(saved)) == exact(event), "changed compiler journal")
        files.extend((src, saved))
        expected = selected[name]
        expect(src, path=str(source / expected["gcc"]["source"]))
        if name in UNITS:
            obj = inventory.completed(name, event, src, build)
            unit, = event["units"]
            expect(verifier.native_source_output(event, event["outputs"][0]), native_source_owned=True,
                   llvm_replay_owned=True, llvm_replay_unit_ids=[unit["id"]])
            required.append(dict(rule, complete=True, captured_unit_ids=[unit["id"]], failed_invocation_ids=[]))
            llvm = pin(capture / "units" / event["id"] / "unit-0.ll")
            expect(unit["ir"], **llvm)
            require(any(exact(u) == exact(unit) for u in cap["units"])
                    and llvm["sha256"] == expected["llvm_sha256"]
                    and digest_headers(unit["dependencies"], (source, mirror, *roots[2:])) == expected["headers_sha256"],
                    "changed preceding jump action")
            files.extend((obj, llvm))
            units[name] = dict(status="CAPTURED_ONLY", source=src, reference_object=obj, original_llvm=llvm)
            continue
        if name == UNWIND:
            lane["unwind_include"] = check_unwind_include(event, product.parent)
            require(lane["unwind_include"]["generated_header"] in lane["gcc"][name]["inputs"],
                    "changed generated GCC header")
        expect(event, exit_code=1, units=[], outputs=[])
        required.append(dict(rule, captured_unit_ids=[], complete=False, failed_invocation_ids=[event["id"]]))
        header = pin(source / "include/stdlib.h")
        expect(header, sha256=expected["header_sha256"])
        expect(src, sha256=expected["source_sha256"])
        files.append(header)
        log = cap["build_steps"][-1]["log_artifact"]
        diagnostic = "cannot apply asm label to function after its first use"
        require_signal_diagnostic(checked(log).read_text(), diagnostic)
        units[name] = dict(status="FRONTEND_REJECTED", source=src, header=header, log=log, diagnostic=diagnostic)
    # Mark every later required action unattempted, retaining its source.
    for name in names[names.index(failed) + 1:]:
        source_file = selected[name]["gcc"]["source"]
        src = pin(source / source_file)
        expect(src, sha256=selected[name]["source_sha256"])
        files.append(src)
        required.append(dict(id=name, source=source_file, kind="clang", role="runtime",
                             build_step="build-" + name, captured_unit_ids=[], complete=False, failed_invocation_ids=[]))
        units[name] = dict(status="NOT_ATTEMPTED", source=src)
    expect(cap, required_units=required, failed_required_units=required[len(UNITS):])
    lane.update(status="FRONTEND_BLOCKED", units=units, capture_inputs=files, remaining_issues=cap["issues"])


def require_signal_diagnostic(text, diagnostic):
    lines = text.splitlines()
    errors = [i for i, line in enumerate(lines) if "error:" in line]
    require(len(errors) == 1 and lines[errors[0]:errors[0] + 2] == [
        "../include/stdlib.h:272:20: error: " + diagnostic,
        "  272 | libc_hidden_proto (strtod)"], "unexpected cross signal diagnostic")


def validate_outputs(lane, directory, spec, config, reader, selected, roots):
    names = action_names(selected)
    product = directory / "product"
    source = product / "capture/source-origin/source"
    build, mirror = product / "build", directory / "configured"
    if "early_manifest" in lane:
        expected_names = (inventory.WITH_CLEANUP if "cross_cleanup_manifest" in lane else
                          inventory.WITH_UNWIND if "cross_unwind_manifest" in lane else inventory.WITH_ERRNO)
        require(names == expected_names and spec["id"] != lock.KEY, "unexpected early declaration profile")
        expected_header, captured = early_strtod(source, read(lane["early_manifest"]))
        extra = lane["early_declaration"]
        require(checked(extra["generated"]).read_bytes() == expected_header, "changed captured declaration")
        extra["captured_inputs"] = captured
    elif SIGNAL in names and spec["id"] != lock.KEY:
        return cross_signal_failure(lane, product, selected, roots, config, spec)
    for field, path in (("driver", "source-recipe.json"), ("capture", "capture/report.json"),
                        ("inventory", "build/unit-inventory.json"), ("lowering", "lowered/coverage.json")):
        lane[field] = pin(product / path)
    driver, cap, coverage = (read(lane[k]) for k in ("driver", "capture", "lowering"))
    expect(driver, recipe=lane["recipe"], worker_capture_complete=True, capture_complete=True,
           capture_report=lane["capture"], lowering_receipt=lane["lowering"], success=False, **GATES)
    expect(cap, capture_complete=True, issues=[], runtime_complete=False)
    expect(cap["runtime_output_membership"], complete=True, issues=[])
    expect(coverage, requested_target=spec["target"], output_kind="obj", capture_complete=True,
           source_lowering_preflight_complete=True, captured_unit_count=len(names),
           module_set_complete=False, symbol_closure_complete=False, **GATES)
    require(exact(inventory.inventory(read(lane["recipe"]), source, build, cap["invocations"]))
            == exact(read(lane["inventory"])), "changed build-generated inventory")
    require(len(cap["units"]) == len(coverage["units"]) == len(names)
            and {u["id"] for u in cap["units"]} == {u["id"] for u in coverage["units"]},
            "missing or crossed selected units")
    lane["units"] = {}
    target = p.provider_target(spec, None)
    if SIGNAL in names:
        target["import_profiles"] = {"--tls-profile": TLS}
        target["native_target"]["tls_profile"] = TLS.replace("-", "_")
        expect(coverage, tls_profile=target["native_target"]["tls_profile"])
    capture = p.imp.load(checked(config["tools"]["capture_verifier"]))
    compiler = config["tools"][spec["frontend_tools"]["--native-runtime-cc"]]
    expect(cap["tools"]["clang"], **compiler)
    for name in names:
        expected = selected[name]
        src = pin(source / expected["gcc"]["source"])
        unit, = [u for u in cap["units"] if u["source"] == src]
        action, = [a for a in cap["invocations"] if a["units"] == [unit]]
        if name in (UNWIND, CLEANUP):
            key = "cleanup_include" if name == CLEANUP else "unwind_include"
            lane[key] = check_unwind_include(action, directory, name, early="early_manifest" in lane)
            require(lane[key]["generated_header"] in lane["gcc"][name]["inputs"],
                    "changed generated GCC header")
        expect(action, frontend=cap["tools"]["clang"], capture_worker=cap["capture_worker"]["artifact"])
        expect(capture.native_source_output(action, action["outputs"][0]), native_source_owned=True,
               llvm_replay_owned=True, llvm_replay_unit_ids=[unit["id"]])
        index, = [i for i, u in enumerate(coverage["units"]) if u["id"] == unit["id"]]
        row = coverage["units"][index]
        folder = product / "lowered" / f"unit-{index:06}"
        llvm = pin(product / "capture/units" / action["id"] / "unit-0.ll")
        expect(unit["ir"], **llvm)
        consumed = pin(folder / "original-input.ll")
        require(llvm["sha256"] == expected["llvm_sha256"] and dict(llvm, path=consumed["path"]) == consumed
                and digest_headers(original_dependencies(lane, directory, action, unit, name),
                                   (source, mirror, *roots[2:])) == expected["headers_sha256"],
                "changed LLVM or original source dependencies")
        expect(row, input=unit["ir"], required_for_lowering=True)
        expect(row["source_action_contract"], schema="ocore-source-action-unit-lineage-v1", original_unit=unit,
               original_action=action, original_llvm=llvm, consumed_llvm=consumed, final_byte_identity_stable=True,
               original_abi_qualified=False, original_frontend_defaults_qualified=False, final_link_qualified=False,
               runtime_qualified=False)
        diagnostics = pin(folder / "llvm-metadata-diagnostics.json")
        expect(row["metadata_diagnostics"], **diagnostics)
        expect(read(diagnostics), schema="ocore.raw-llvm-metadata-diagnostics/v1",
               input_sha256=consumed["sha256"], input_bytes=consumed["bytes"],
               parser=dict(version=[22, 1, 6], sha256=config["tools"]["llvm_library"]["sha256"]))
        rec = lane["units"][name] = dict(id=unit["id"], source=src, original_llvm=llvm,
                                         consumed_llvm=consumed, metadata=diagnostics, status="FAILED")
        if name == CLEANUP:
            expect(row, lowered=False, verified=True, failure=callback_failure(p.linux.ROUTES[spec["id"]][1]))
        elif row["lowered"] is False:
            expect(row, verified=False, failure=f"O-core compiler failed (exit status: 1); see {folder / 'import.log'}")
            expect(row["source_action_contract"], imported_mir=None, emitted_object=None, verification=None)
            require(name == "longjmp" and "object" not in row and not (folder / "module.o").exists(),
                    "unexpected failed unit or surviving object")
            rec["diagnostic"] = pin(folder / "import.log")
            text = checked(rec["diagnostic"]).read_text()
            require("sspstrong requires ordinary fixed direct calls" in text or
                    (spec["id"] == lock.KEY and "x86-64 CET: expected fixed definitions" in text),
                    "unrecognized jump blocker")
            rec["status"] = "BLOCKED"
            continue
        rec["object"] = pin(folder / "module.o")
        rec["verification"] = pin(folder / "verification.json")
        module = pin(folder / "module.native-ir.json")
        expect(row, lowered=name != CLEANUP, verified=True, object=rec["object"],
               verification_receipt=rec["verification"]["path"],
               verification_sha256=rec["verification"]["sha256"])
        expect(row["module"], path=module["path"], sha256=module["sha256"], target=target["native_target"])
        expect(row["source_action_contract"], emitted_object=row["object"], imported_mir=module,
               verification=rec["verification"])
        expect(row["independent_object_reproduction"], exact_byte_identity=True, input_files_match_verified_bytes=True)
        rec["reference_object"] = pin(build / inventory.folder(name) / (name + ".os"))
        readmit(rec, row, directory / ("readmit-" + name), target, config, reader, name,
                lane["gcc"][name]["object"], rec["reference_object"])
    complete = all(record["status"] == "UNIT_READMITTED" for record in lane["units"].values())
    expect(coverage, unit_lowering_complete=complete)
    if SIGNAL in names:
        arch = p.linux.ROUTES[spec["id"]][1]
        if "cross_unwind_manifest" in lane:
            cross_unwind_caller(read(lane["units"]["longjmp"]["claimed_module"]), arch)
        if CLEANUP not in names:
            require(complete, "missing member of the signal group")
            lane["signal_resolution"] = signal_resolution(coverage, lane["units"], arch=arch)
        lane["signal_calls"] = signal_edges({k: read(lane["units"][k]["claimed_module"]) for k in inventory.GROUP},
                                           arch=p.linux.ROUTES[spec["id"]][1])
    else:
        require(any("__GI___sigprocmask" in issue for issue in coverage["issues"]), "signal dependency disappeared")
    lane["remaining_issues"] = coverage["issues"]
    lane["status"] = "SELECTED_UNITS_READMITTED" if complete else "BLOCKED"
    if CLEANUP in names:
        outstanding = sorted(r["symbol"] for r in coverage["symbol_inventory"]["declarations"] if not r["compatible"])
        lane.update(status="DYNAMIC_CALLBACK_BLOCKED",
                    cleanup_obligation=dict(failure=callback_failure(arch), outstanding=outstanding,
                                            required_platform_interfaces=coverage["required_platform_interfaces"],
                                            platform_resource_closure_complete=False))
        check_cleanup_failure(coverage, lane, key=spec["id"])


def run_lane(lane, directory, context, config, held, spec, selected, packages, original):
    key = spec["id"]
    arch = p.linux.ROUTES[key][1]
    host = key == lock.KEY
    sdk = Path("/usr/lib/gcc") if host else context["base"] / "packages" / arch
    sysroot = Path("/usr") if host else Path(config["clang_targets"][key]["sysroot"])
    roots = Path(held["cwd"]).parent, Path(held["mount"]), sdk, sysroot
    action_names(selected)
    lane["files"] = copy_package(packages, original, directory / "packages")
    original_make(lane, directory, roots, held, spec, selected)
    if "early_manifest" in lane:
        prepare_early_strtod(lane, roots[0], directory)
    rules = recipe(lane, roots, directory, spec, config, packages)
    compile_recipe(lane, directory, spec, config, rules)
    reader = p.imp.load(checked(config["tools"]["inventory_helper"]))
    validate_outputs(lane, directory, spec, config, reader, selected, roots)


def recheck(lane, directory, held):
    tree = p.glibc.tree_identity
    require(tree(Path(held["mount"])) == lane["original_build"] and
            tree(directory / "configured") == lane["private_build"], "changed configured build")
    for item in [*lane["files"], *(lane[k] for k in ("recipe", "driver", "capture"))]:
        checked(item)
    for gcc in lane["gcc"].values():
        for item in (*gcc["inputs"], gcc["object"], gcc["dependencies"]):
            checked(item)
    if "early_manifest" in lane:
        checked(lane["early_manifest"])
        extra = lane["early_declaration"]
        for item in (extra["generated"], *extra["inputs"].values(), *extra["captured_inputs"].values()):
            checked(item)
    if lane["status"] == "FRONTEND_BLOCKED":
        for item in lane["capture_inputs"]:
            checked(item)
        return
    for item in (lane["inventory"], lane["lowering"]):
        checked(item)
    for name, unit in lane["units"].items():
        for item in (unit["source"], unit["original_llvm"],
                     unit["consumed_llvm"], unit["metadata"]):
            checked(item)
        if "diagnostic" in unit:
            checked(unit["diagnostic"])
        else:
            p.gcc.recheck_logs(unit["commands"])
            checked(unit["claimed_module"])
            checked(unit["verification"])
            checked(unit["object"])
            checked(unit["reference_object"])
            checked(unit["readmission"]["fresh_owned_diagnostic_object"])
            for key in ("module", "verification", "claimed_verification", "original_ir_readmission",
                        "metadata_diagnostic_receipt", "source_inventory", "preservation"):
                checked(unit["readmission"][key])


def observe(out, directory, archives):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires Linux x86-64")
    context = inputs.setup(checked(out["provider"]))
    config = read(out["toolchain"])
    lock.toolchain(config, context["config"])
    lock.catalog(out, directory, context, config)
    for key in ("olangc", "ocorec", "inventory_helper", "capture_verifier"):
        checked(config["tools"][key])
    for spec in context["targets"].values():
        for role in spec["frontend_tools"].values():
            expect(config["tools"], **{role: context["config"]["tools"][role]})
            checked(config["tools"][role])
    frozen = read(out["manifest"])
    expect(frozen, schema="ostadix.glibc-jump-actions/v1")
    require(frozen["targets"].keys() == context["targets"].keys(), "uncovered compiler target")
    out["helpers"] = [pin(f) for f in (__file__, HELPER, lock.__file__, inputs.__file__, p.__file__,
                                       p.check.__file__, p.READELF, sys.executable, "/usr/bin/bwrap", "/usr/bin/make")]
    if "signal_manifest" in out:
        signal = read(out["signal_manifest"])
        expect(signal, schema="ostadix.glibc-sigprocmask-actions/v1")
        require(signal["targets"].keys() == context["targets"].keys(), "uncovered signal target")
        for key, selected in frozen["targets"].items():
            require(set(selected) == set(UNITS), "changed original jump action set")
            selected[SIGNAL] = signal["targets"][key]
    if "errno_manifest" in out:
        storage = read(out["errno_manifest"])
        expect(storage, schema="ostadix.glibc-errno-actions/v1")
        require(storage["targets"].keys() == context["targets"].keys(), "uncovered errno target")
        for key, selected in frozen["targets"].items():
            selected[ERRNO] = storage["targets"][key]
    if "unwind_manifest" in out:
        unwind = read(out["unwind_manifest"])
        expect(unwind, schema="ostadix.glibc-jmp-unwind-actions/v1")
        require(unwind["targets"].keys() == context["targets"].keys(), "uncovered unwind target")
        for key, selected in frozen["targets"].items():
            selected[UNWIND] = unwind["targets"][key]
    if "cleanup_manifest" in out:
        cleanup = read(out["cleanup_manifest"])
        expect(cleanup, schema="ostadix.glibc-pthread-cleanup-actions/v1")
        require(cleanup["targets"].keys() == context["targets"].keys(), "uncovered cleanup target")
        for key, selected in frozen["targets"].items():
            selected[CLEANUP] = cleanup["targets"][key]
    if "early_manifest" in out:
        early = read(out["early_manifest"])
        expect(early, schema="ostadix.glibc-early-strtod/v1")
        require(set(early["targets"]) == set(context["targets"]) - {lock.KEY}, "incomplete cross declaration pins")
        out["helpers"].extend(pin(HELPER.with_name(name)) for name in
                              ("check_atexit_handle.py", "object_bindings.py", "compare_atexit.py"))
        for key, units in early["targets"].items():
            require(set(units) == {SIGNAL, ERRNO}, "unexpected early declaration actions")
            for name, hashes in units.items():
                require(set(hashes) == {"llvm_sha256", "headers_sha256"}, "unexpected cross frontend fields")
                frozen["targets"][key][name].update(hashes)
    for action, kind in ((UNWIND, "unwind"), (CLEANUP, "cleanup")):
        field = f"cross_{kind}_manifest"
        if field in out:
            extended = read(out[field])
            expect(extended, schema=f"ostadix.glibc-cross-{kind}/v1")
            require(set(extended["targets"]) == set(early["targets"]), "incomplete cross " + kind + " pins")
            for key, hashes in extended["targets"].items():
                require(set(hashes) == {"llvm_sha256", "headers_sha256"}, "unexpected cross " + kind + " fields")
                frozen["targets"][key][action].update(hashes)
    previous = {}
    for key, spec in context["targets"].items():
        lane = out["lanes"][key] = dict(status="FAILED", commands=[])
        try:
            if "early_manifest" in out and key != lock.KEY:
                lane["early_manifest"] = out["early_manifest"]
                if "cross_unwind_manifest" in out:
                    lane["cross_unwind_manifest"] = out["cross_unwind_manifest"]
                if "cross_cleanup_manifest" in out:
                    lane["cross_cleanup_manifest"] = out["cross_cleanup_manifest"]
            directory_key = directory / key
            directory_key.mkdir(mode=0o700)
            held = previous[key] = inputs.lane(context, key)
            package = "host" if key == lock.KEY else "cross"
            run_lane(lane, directory_key, context, config, held, spec, frozen["targets"][key],
                     frozen["packages"][package], archives[package])
        except Exception as error:
            lane["status"] = "FAILED"
            out["failures"].append(f"{key}: {type(error).__name__}: {error}")
    fresh = inputs.setup(checked(out["provider"]))
    for key, lane in out["lanes"].items():
        try:
            p.gcc.recheck_logs(lane["commands"])
            if key in previous:
                require(exact(inputs.lane(fresh, key)) == exact(previous[key]), "changed original build inputs")
                if lane["status"] != "FAILED":
                    recheck(lane, directory / key, previous[key])
        except Exception as error:
            lane["status"] = "FAILED"
            out["failures"].append(f"{key}: {type(error).__name__}: {error}")
    for item in (out["manifest"], out["source_registry"], out["toolchain"], *out["helpers"],
                 *config["tools"].values()):
        checked(item)
    if "signal_manifest" in out:
        checked(out["signal_manifest"])
    if "errno_manifest" in out:
        checked(out["errno_manifest"])
    if "unwind_manifest" in out:
        checked(out["unwind_manifest"])
    if "cleanup_manifest" in out:
        checked(out["cleanup_manifest"])
    p.gcc.recheck_logs(out["commands"])
    if "early_manifest" in out:
        checked(out["early_manifest"])
    if "cross_unwind_manifest" in out:
        checked(out["cross_unwind_manifest"])
    if "cross_cleanup_manifest" in out:
        checked(out["cross_cleanup_manifest"])
    if not out["failures"]:
        out["status"] = "BLOCKED"
        out["selected_units_readmitted"] = all(
            lane["status"] == "SELECTED_UNITS_READMITTED" for lane in out["lanes"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("provider", "tools", "host-archives", "cross-archives", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--with-sigprocmask", action="store_true",
                        help="include original sigprocmask.c under the static Linux TLS profile")
    parser.add_argument("--with-errno", action="store_true",
                        help="include sigprocmask.c and its original csu/errno.c TLS storage provider")
    parser.add_argument("--with-cleanup", action="store_true",
                        help="add nptl/pthread_cleanup_upto.os to the five unwind actions")
    parser.add_argument("--with-unwind", action="store_true",
                        help="include the signal mask, errno and original setjmp/jmp-unwind.os action")
    parser.add_argument("--with-cross-errno", action="store_true",
                        help="build four actions per target with the original glibc 2.39 strtod declarations included early for cross Clang")
    parser.add_argument("--with-cross-unwind", action="store_true",
                        help="build five actions per target with early cross Clang declarations and depth-zero frame addresses")
    parser.add_argument("--with-cross-cleanup", action="store_true",
                        help="build six actions per target with early cross Clang declarations and unresolved callbacks")
    args = parser.parse_args()
    if args.with_cross_cleanup:
        if (args.with_unwind or args.with_cleanup or args.with_sigprocmask or args.with_errno
                or args.with_cross_errno or args.with_cross_unwind):
            parser.error("--with-cross-cleanup selects a separate six-action build")
        args.with_cleanup = True
    if args.with_cross_unwind:
        if args.with_unwind or args.with_cleanup or args.with_sigprocmask or args.with_errno or args.with_cross_errno:
            parser.error("--with-cross-unwind selects a separate five-action build")
        args.with_unwind = True
    if args.with_cross_errno:
        if args.with_unwind or args.with_cleanup or args.with_sigprocmask or args.with_errno:
            parser.error("--with-cross-errno selects a separate four-action build")
        args.with_errno = True
    directory = args.output.resolve()
    directory.mkdir()
    out = dict(schema="ostadix.glibc-jump-probe/v1", status="FAILED", commands=[], lanes={}, failures=[],
               selected_units_readmitted=False, **LIMITS)
    try:
        out.update(provider=pin(args.provider), toolchain=pin(args.tools), manifest=pin(MANIFEST))
        if args.with_sigprocmask or args.with_errno or args.with_unwind or args.with_cleanup:
            out.update(schema="ostadix.glibc-jump-signal-probe/v1", signal_manifest=pin(SIGNAL_MANIFEST),
                       tls_profile=TLS)
        if args.with_errno or args.with_unwind or args.with_cleanup:
            out.update(schema="ostadix.glibc-jump-errno-probe/v1", errno_manifest=pin(ERRNO_MANIFEST))
        if args.with_unwind or args.with_cleanup:
            out.update(schema="ostadix.glibc-jump-unwind-probe/v1", unwind_manifest=pin(UNWIND_MANIFEST))
        if args.with_cleanup:
            out.update(schema="ostadix.glibc-jump-cleanup-probe/v1", cleanup_manifest=pin(CLEANUP_MANIFEST))
        if args.with_cross_errno:
            out.update(schema="ostadix.glibc-jump-cross-errno-probe/v1", early_manifest=pin(EARLY_MANIFEST))
        if args.with_cross_unwind:
            out.update(schema="ostadix.glibc-jump-cross-unwind-probe/v1", early_manifest=pin(EARLY_MANIFEST),
                       cross_unwind_manifest=pin(CROSS_UNWIND_MANIFEST))
        if args.with_cross_cleanup:
            out.update(schema="ostadix.glibc-jump-cross-cleanup-probe/v1", early_manifest=pin(EARLY_MANIFEST),
                       cross_unwind_manifest=pin(CROSS_UNWIND_MANIFEST),
                       cross_cleanup_manifest=pin(CROSS_CLEANUP_MANIFEST))
        observe(out, directory, dict(host=args.host_archives, cross=args.cross_archives))
    except Exception as error:
        out["failures"].append(f"{type(error).__name__}: {error}")
    report = directory / "jumps.json"
    report.write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(report), status=out["status"], failures=out["failures"],
                          selected_units_readmitted=out["selected_units_readmitted"])))
    return 2 if out["failures"] else 1


if __name__ == "__main__":
    sys.exit(main())
