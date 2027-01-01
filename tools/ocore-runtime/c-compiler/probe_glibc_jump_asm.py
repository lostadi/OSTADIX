#!/usr/bin/env python3
"""Capture the configured GNU assembly actions for the original glibc jump entries.

Use trusted provider.json from probe_cxa_atexit.py with the same configured
builds, matching prepare_linux_tools.py JSON and original glibc package
directories. Requires x86-64 Linux, bubblewrap, Make and GNU readelf.
Keep the entire output. Each lane's assembly/ directory contains the complete
preprocessed .s files, including line markers, and macro and ELF reports.
The original .S files and headers keep their upstream paths and byte pins.
Exit 1 with BLOCKED means capture and exact reassembly succeeded, with O-core
import, provider resolution, linking and execution still open. Exit 2 means
invalid inputs or incomplete evidence.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys

SPEC = importlib.util.spec_from_file_location("jump", Path(__file__).with_name("probe_glibc_jumps.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)
lock, p = jump.lock, jump.p
pin, checked, read, require, expect, exact = jump.pin, jump.checked, jump.read, jump.require, jump.expect, jump.exact

MANIFEST = Path(__file__).with_name("glibc-jump-asm.lock.json")
SCHEMA = "ostadix.glibc-jump-asm-capture/v1"
SCOPE = ("Configured GNU assembly actions and exact fresh reassembly of the selected original entries. "
         "No O-core import, provider admission, linkage or execution.")
LOCK = "ostadix.glibc-jump-asm-actions/v1"
GATES = dict(assembly_imported=False, ocore_verified=False, selected_units_readmitted=False,
             jump_compatibility_qualified=False, **jump.LIMITS)
ENTRIES = {
    "x86_64": ("setjmp", "__longjmp", "bsd-_setjmp", "bsd-setjmp"),
    "aarch64": ("setjmp", "__longjmp", "__arm_za_disable"),
    "riscv64": ("setjmp", "__longjmp"),
}
CONSTANTS = {"x86_64": "tcb-offsets", "aarch64": "rtld-global-offsets"}
ZA = "__arm_za_disable"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def location(arch, name):
    require(name in ENTRIES[arch], "unknown assembly action")
    folder = "misc" if name == ZA else "setjmp"
    cpu = "riscv" if arch == "riscv64" else arch
    return Path(folder, name + ".os"), Path("sysdeps", cpu, name + ".S")


def generated(build, mirror, arch):
    """Require the exact new generated file set and all old entries unchanged."""
    names = ["jmp_buf-macros"]
    if arch in CONSTANTS:
        names.append(CONSTANTS[arch])
    if arch == "x86_64":
        names.append("jmp_buf-ssp")
    files = {Path(name + suffix) for name in names for suffix in (".h", ".h.d")}
    directories = []
    if ZA in ENTRIES[arch]:
        directories = [Path("misc"), Path("misc/bits")]
        files.add(Path("misc/bits/syscall.h"))
    for name in ENTRIES[arch]:
        obj, _ = location(arch, name)
        files.update((obj, obj.with_suffix(".os.dt")))
    return lock.generated_files(build, mirror, Path("setjmp"), files, *directories)


def pipeline(text, tools, obj):
    """Parse GCC -### data. No shell evaluation or execution of saved receipts."""
    steps = [shlex.split(row) for row in text.splitlines() if row.startswith(" ") and row.strip()]
    require(len(steps) == 2, "unexpected GNU assembly producer pipeline")
    cpp, assembler = steps
    require(cpp[-3:] == ["-o", "-", "|"] and cpp[1:3] == ["-E", "-lang-asm"] and cpp.count("-o") == 1
            and assembler[-2:] == ["-o", str(obj)] and "--noexecstack" in assembler
            and pin(cpp[0]) == tools["frontend"] and pin(assembler[0]) == tools["assembler"],
            "wrong GNU assembly stages")
    return cpp[:-1], assembler


def driver_action(arch, name, roots, mirror, argv, tools):
    source, build, sdk, sysroot = roots
    rel, src = location(arch, name)
    target = build / rel
    dep = mirror / rel.with_suffix(".os.dt")
    fields = p.glibc.dependencies(target, checked(pin(dep)).read_text())
    require(argv[-8:] == ["-o", str(target), "-MD", "-MP", "-MF", str(target) + ".dt", "-MT", str(target)]
            and fields[1] == "../" + str(src) and argv.count(fields[1]) == 1
            and all(argv.count(arg) == 1 for arg in ("-c", "-DPIC", "-DSHARED", "-DASSEMBLER", "-pipe"))
            and pin(argv[0]) == tools["producer"], "wrong original GNU assembly action")
    physical, logical = [], []
    for field in fields[1:]:
        path = Path(os.path.abspath(source / rel.parent / field))
        item = pin(mirror / path.relative_to(build) if path.is_relative_to(build) else path)
        real = Path(item["path"])
        require(any(real.is_relative_to(root) for root in (source, mirror, sdk, sysroot)),
                "assembly input outside configured roots")
        original = build / real.relative_to(mirror) if real.is_relative_to(mirror) else real
        physical.append(item)
        logical.append(dict(item, path=str(original)))
    require(physical[0] == pin(source / src), "changed upstream assembly")
    if arch == "x86_64" and name in ("setjmp", "__longjmp"):
        require(pin(mirror / "tcb-offsets.h") in physical, "missing generated thread offsets")
    if name == ZA:
        require(pin(mirror / "rtld-global-offsets.h") in physical, "missing generated loader offsets")
    unit = dict(argv=argv, source=logical[0], includes=logical[1:])
    return dict(source=str(src), original_source=physical[0], inputs=physical, dependencies=pin(dep),
                argv=argv, cwd=str(source / rel.parent), object=pin(mirror / rel),
                action_sha256=p.glibc.action_digest({name: unit}, *roots),
                inputs_sha256=sha("".join(v["sha256"] for v in physical).encode()))


def vector_digest(cpp, assembler, roots):
    # Only the portable action identity substitutes roots. Raw command vectors,
    # line markers, preprocessor output and original file digests stay intact.
    return p.glibc.action_digest({role: dict(argv=args, source={"path": args[0]}, includes=[])
                                  for role, args in (("cc1", cpp), ("as", assembler))}, *roots)


def marker_digest(data, roots):
    """Only root prefixes of absolute GCC line markers vary across checkouts.

    Preserve every other byte, including marker flags, line numbers, comments
    and whitespace. The report separately retains both complete raw hashes.
    """
    require(b"\0" not in data, "unexpected NUL in assembly")
    labels = zip(roots, (b"$source", b"$build", b"$sdk", b"$sysroot"))
    pairs = sorted(((os.fsencode(root) + b"/", label + b"/") for root, label in labels), reverse=True)

    def substitute(marker):
        name = marker[2]
        for prefix, label in pairs:
            if name.startswith(prefix):
                return marker[1] + b"\0" + label + b"\0" + name[len(prefix):]
        raise ValueError("absolute preprocessor line marker outside original roots")

    return sha(re.sub(rb'^(# [0-9]+ ")(/[^"\n]*)(?="(?: [1-4])*$)', substitute, data, flags=re.MULTILINE))


def inspect_elf(raw, machine, report):
    """Match all external entries to .text, relocation targets and actual FDE extents."""
    elf = jump.cross_elf()(raw, machine, 1)
    text, code = jump.cross_text(elf)
    require(elf.sections[elf.index[".note.GNU-stack"]][1:3] == (1, 0), "wrong stack note")
    defined, undefined = {}, []
    for name, info, visibility, section, value, size in elf.symbols:
        if info >> 4 == 0:
            continue
        require(name and name not in defined and name not in undefined and visibility == 0,
                "ambiguous external assembly symbol")
        if section:
            require(section == text and info in (18, 34) and size > 0 and value + size <= len(code),
                    "unexpected assembly definition")
            defined[name] = dict(binding="GLOBAL" if info == 18 else "WEAK", offset=value, bytes=size)
        else:
            require(info == 16 and value == size == 0, "unexpected assembly reference")
            undefined.append(name)
    extents = {(r["offset"], r["offset"] + r["bytes"]) for r in defined.values()}
    frames = [(int(a, 16), int(b, 16)) for a, b in re.findall(r" FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", report)]
    require(extents and len(extents) == len(frames) and set(frames) == extents, "wrong assembly FDE ranges")
    ranges = sorted(extents)
    require(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), "overlapping assembly extents")
    if machine == 62:
        require("x86 feature: IBT, SHSTK" in report and all(code[a:a+4] == b"\xf3\x0f\x1e\xfa" for a, _ in ranges),
                "missing CET entry or property")
    relocs = {}
    for section in (".text", ".eh_frame"):
        rows = []
        data = elf.data(elf.index[section], 1)
        table = ".rela" + section
        if table in elf.index:
            for off, info, addend in elf.relocations(table):
                index = info >> 32
                require(index < len(elf.symbols) and off < len(data), "out-of-bounds relocation")
                rows.append(dict(offset=off, kind=info & 0xffffffff, index=index,
                                 symbol=elf.symbols[index][0], addend=addend))
        relocs[section] = rows
    require(relocs[".eh_frame"] and set(undefined) <= {r["symbol"] for r in relocs[".text"]},
            "missing jump or frame relocation")
    return dict(definitions=defined, undefined=undefined, text_sha256=sha(code),
                fde_ranges=[list(f) for f in frames], relocations=relocs)


def execute(lane, base, label, argv, environment, *, output=None, stdin=None):
    """Every replay writes fresh files and uses only the supplied child environment."""
    stdout = output or base / (label + ".stdout")
    stderr = base / (label + ".stderr")
    args = list(map(str, argv))
    row = dict(name=label, argv=args, environment=environment, cwd=str(base), umask="002")
    lane["commands"].append(row)
    payload = checked(stdin).read_bytes() if stdin else b""
    if stdin:
        row["stdin"] = stdin
    with stdout.open("xb") as out, stderr.open("xb") as err:
        child = subprocess.run(args, env=environment, cwd=base, input=payload, stdout=out, stderr=err, umask=0o002)
    row.update(status=child.returncode, stdout=pin(stdout), stderr=pin(stderr))
    require(row["status"] == 0, f"{label} failed, see {stderr}")
    return row


def bubblewrap(mirror, build, cwd):
    return ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
            "--bind", mirror, build, "--unshare-net", "--chdir", cwd, "--"]


def make_steps(roots, arch, mirror):
    source, build, _, _ = roots

    def command(folder, *targets):
        return bubblewrap(mirror, build, build) + [
            "/usr/bin/make", "-r", "-C", source / folder, "objdir=" + str(build), *targets]

    if arch in CONSTANTS:
        yield "constants", command("csu", build / (CONSTANTS[arch] + ".h"))
    if ZA in ENTRIES[arch]:
        yield "za", command("misc", build / location(arch, ZA)[0])
    yield "jumps", command("setjmp", *(build / location(arch, name)[0] for name in ENTRIES[arch] if name != ZA))


def make(lane, base, arch, roots, environment):
    _, build, _, _ = roots
    mirror = base / "configured"
    lane["original_build"] = lock.tree(build)
    shutil.copytree(build, mirror, symlinks=True)
    require(lock.tree(mirror) == lane["original_build"] and not (mirror / "setjmp").exists(),
            "reused or changed configured build")
    actions = {}
    for label, args in make_steps(roots, arch, mirror):
        row = execute(lane, base, "make-" + label, args, environment)
        for line in checked(row["stdout"]).read_text().splitlines():
            if " -o " not in line or ".os.dt " not in line:
                continue
            argv = shlex.split(line)
            output = Path(argv[argv.index("-o") + 1])
            name = output.stem
            expected = build / location(arch, name)[0]
            require(output == expected and name not in actions
                    and label == ("za" if name == ZA else "jumps"), "extra or crossed Make action")
            actions[name] = argv
    lane["generated"] = generated(build, mirror, arch)
    lane["private_build"] = lock.tree(mirror)
    require(actions.keys() == set(ENTRIES[arch]), "incomplete Make action list")
    return actions


def projection(row, roots):
    return dict(source=row["source"], inputs_sha256=row["inputs_sha256"], action_sha256=row["action_sha256"],
                pipeline_sha256=row["pipeline_sha256"], macros_sha256=row["macros"]["sha256"],
                object_sha256=row["object"]["sha256"],
                assembly_markers_sha256=marker_digest(checked(row["preprocessed"]).read_bytes(), roots))


def check_unit(row, selected, machine, roots, base, arch, name, tools):
    """Recheck all held bytes against the original source, command vectors and object."""
    rel, _ = location(arch, name)
    original = driver_action(arch, name, roots, base / "configured", row["argv"], tools)
    expect(row, **original)
    target = roots[1] / rel
    files = base / "assembly"
    driver = pin(base / (name + "-pipeline.stderr"))
    cpp, assembler = pipeline(checked(driver).read_text(), tools, target)
    expect(row, driver=driver, cc1_argv=cpp, assembler_argv=assembler,
           pipeline_sha256=vector_digest(cpp, assembler, roots),
           preprocessed=pin(files / (name + ".s")), macros=pin(files / (name + ".macros")),
           driver_preprocessed=pin(base / (name + "-driver.stdout")),
           reproduced_object=pin(base / "replay" / rel), elf_report=pin(files / (name + ".elf")))
    require(exact(projection(row, roots)) == exact(selected), "assembly profile changed")
    obj = checked(row["object"]).read_bytes()
    require(obj == checked(row["reproduced_object"]).read_bytes(), "reassembly differs from original GCC object")
    data = checked(row["preprocessed"]).read_bytes()
    require(data and data == checked(row["driver_preprocessed"]).read_bytes(), "preprocessed bytes differ")
    require(checked(row["dependencies"]).read_bytes() == (base / "replay" / rel.with_suffix(".os.dt")).read_bytes(),
            "changed dependency output")
    expect(row, elf=inspect_elf(obj, machine, checked(row["elf_report"]).read_text()))


def capture_unit(lane, base, arch, roots, name, selected, argv, machine, environment):
    """Observe the original pipe twice, through pinned cc1 and through the driver."""
    rel, _ = location(arch, name)
    build = roots[1]
    tools = lane["gcc_tools"]
    row = driver_action(arch, name, roots, base / "configured", argv, tools)
    lane["units"][name] = row
    expect(selected, source=row["source"], inputs_sha256=row["inputs_sha256"], action_sha256=row["action_sha256"],
           object_sha256=row["object"]["sha256"])
    folder = base / "assembly"
    wrapper = bubblewrap(base / "replay", build, row["cwd"])

    def run(label, args, **options):
        return execute(lane, base, name + "-" + label, [*wrapper, *args], environment, **options)

    plan = run("pipeline", [*argv, "-###"])
    cpp, assembler = pipeline(checked(plan["stderr"]).read_text(), tools, build / rel)
    row.update(driver=plan["stderr"], cc1_argv=cpp, assembler_argv=assembler,
               pipeline_sha256=vector_digest(cpp, assembler, roots))
    expect(selected, pipeline_sha256=row["pipeline_sha256"])
    # Both producer programs were matched to the original pins and the
    # ordered action lock before executing the argv reported by GCC.
    direct = run("cc1", cpp, output=folder / (name + ".s"))
    row["preprocessed"] = direct["stdout"]
    run("as", assembler, stdin=row["preprocessed"])
    row["reproduced_object"] = pin(base / "replay" / rel)
    require(checked(row["dependencies"]).read_bytes() == (base / "replay" / rel.with_suffix(".os.dt")).read_bytes(),
            "cc1 dependency output differs from Make")
    preprocess = argv.copy()
    preprocess[preprocess.index("-c")] = "-E"
    preprocess[preprocess.index("-o") + 1] = "-"
    row["driver_preprocessed"] = run("driver", preprocess)["stdout"]
    row["macros"] = run("macros", [*preprocess, "-dM"], output=folder / (name + ".macros"))["stdout"]
    elf = execute(lane, base, name + "-readelf",
                  [p.READELF, "-W", "-hSrsn", "--debug-dump=frames", checked(row["object"])],
                  {"LC_ALL": "C"}, output=folder / (name + ".elf"))
    require(not elf["stderr"]["bytes"], "unexpected ELF diagnostics")
    row.update(elf_report=elf["stdout"], elf=inspect_elf(checked(row["object"]).read_bytes(), machine,
                                                       checked(elf["stdout"]).read_text()))
    check_unit(row, selected, machine, roots, base, arch, name, tools)


def run_lane(lane, base, roots, held, arch, machine, selected):
    require(set(selected) == set(ENTRIES[arch]), "changed assembly entry inventory")
    lane.update(arch=arch, machine=machine, units={}, gcc_tools={k: held[k] for k in ("producer", "frontend", "assembler")})
    actions = make(lane, base, arch, roots, held["environment"])
    (base / "assembly").mkdir()
    # Keep the original Make outputs untouched. No object or dependency file
    # is inherited by the independent assembler or preprocessor.
    replay = base / "replay"
    shutil.copytree(base / "configured", replay, symlinks=True)
    for name in ENTRIES[arch]:
        obj = replay / location(arch, name)[0]
        obj.unlink()
        obj.with_suffix(".os.dt").unlink()
    for name in ENTRIES[arch]:
        try:
            capture_unit(lane, base, arch, roots, name, selected[name], actions[name], machine, held["environment"])
            lane["units"][name]["status"] = "REPRODUCED"
        except Exception as error:
            unit = lane["units"].setdefault(name, {})
            unit.update(status="FAILED", failure=f"{type(error).__name__}: {error}")
    require(all(unit["status"] == "REPRODUCED" for unit in lane["units"].values()),
            "one or more assembly actions failed")
    require(lock.tree(replay) == lane["private_build"], "configured and replayed file trees differ")
    lane["status"] = "ASSEMBLY_CAPTURED"


def journal(lane, roots, arch, base, environment):
    """Reconstruct every command as data, including which raw bytes fed GNU as."""
    mirror = base / "configured"
    rows = iter(lane["commands"])

    def step(label, argv, *, output=None, stdin=None, env=environment):
        row = next(rows, None)
        require(row is not None, "missing command " + label)
        stdout = output or base / (label + ".stdout")
        expected = dict(name=label, argv=list(map(str, argv)), cwd=str(base), umask="002",
                        status=0, environment=env, stdout=pin(stdout), stderr=pin(base / (label + ".stderr")))
        if stdin:
            expected["stdin"] = stdin
        require(exact(row) == exact(expected), "changed assembly command " + label)
        return checked(row["stdout"])

    actions = {}
    for label, argv in make_steps(roots, arch, mirror):
        actions[label] = step("make-" + label, argv).read_text().splitlines()
    for name in ENTRIES[arch]:
        unit = lane["units"][name]
        target = roots[1] / location(arch, name)[0]
        lines = actions["za" if name == ZA else "jumps"]
        argv = p.one(shlex.split(line) for line in lines if f"-o {target} " in line)
        expect(unit, argv=argv, status="REPRODUCED")
        wrap = bubblewrap(base / "replay", roots[1], unit["cwd"])
        folder = base / "assembly"
        step(name + "-pipeline", [*wrap, *argv, "-###"])
        step(name + "-cc1", [*wrap, *unit["cc1_argv"]], output=folder / (name + ".s"))
        step(name + "-as", [*wrap, *unit["assembler_argv"]], stdin=unit["preprocessed"])
        preprocess = ["-E" if a == "-c" else a for a in argv]
        preprocess[-7] = "-"
        step(name + "-driver", [*wrap, *preprocess])
        step(name + "-macros", [*wrap, *preprocess, "-dM"], output=folder / (name + ".macros"))
        step(name + "-readelf", [p.READELF, "-W", "-hSrsn", "--debug-dump=frames", checked(unit["object"])],
             output=folder / (name + ".elf"), env={"LC_ALL": "C"})
    require(next(rows, None) is None, "extra assembly command")


def roots_for(held, context, config, key):
    host = key == lock.KEY
    sdk = Path("/usr/lib/gcc") if host else context["base"] / "packages" / p.linux.ROUTES[key][1]
    sysroot = Path("/usr") if host else Path(config["clang_targets"][key]["sysroot"])
    return Path(held["cwd"]).parent, Path(held["mount"]), sdk, sysroot


def check_lane(lane, base, roots, held, key, selected):
    """Validate the held source, all products and the replay without running a saved command."""
    _, arch, machine = p.linux.ROUTES[key]
    tools = {k: held[k] for k in ("producer", "frontend", "assembler")}
    require(lane["units"].keys() == selected.keys() == set(ENTRIES[arch]), "wrong assembly inventory")
    mirror = base / "configured"
    expect(lane, status="ASSEMBLY_CAPTURED", arch=arch, machine=machine, gcc_tools=tools,
           generated=generated(roots[1], mirror, arch), original_build=lock.tree(roots[1]),
           private_build=lock.tree(mirror))
    require(lock.tree(base / "replay") == lane["private_build"], "changed assembler replay tree")
    for tool in tools.values():
        checked(tool)
    for name, unit in lane["units"].items():
        check_unit(unit, selected[name], machine, roots, base, arch, name, tools)
    journal(lane, roots, arch, base, held["environment"])


def selections(out):
    manifest = read(out["manifest"])
    expect(manifest, schema=LOCK)
    require(checked(out["manifest"]).read_bytes() == MANIFEST.read_bytes()
            and checked(out["packages"]).read_bytes() == jump.MANIFEST.read_bytes()
            and manifest["targets"].keys() == p.linux.ROUTES.keys()
            and {r[1] for r in p.linux.ROUTES.values()} == set(ENTRIES), "incomplete assembly target profile")
    return manifest["targets"], read(out["packages"])["packages"]


def helpers():
    elf = Path(__file__).with_name("check_atexit_handle.py")
    return [pin(f) for f in (__file__, jump.__file__, lock.__file__, jump.inputs.__file__,
                             p.__file__, p.glibc.__file__, p.linux.__file__, p.check.__file__,
                             elf, p.imp.load(elf).tables.__file__, p.READELF, "/usr/bin/bwrap", "/usr/bin/make",
                             sys.executable)]


def check_packages(files, package, directory):
    """Require both the original archives and the private, byte-identical copies."""
    checked(package["extractor"])
    selected = [package["dsc"], *package["archives"]]
    require(len(files) == 2 * len(selected), "wrong source package count")
    original = checked(files[0]).parent
    for entry, before, after in zip(selected, files[::2], files[1::2]):
        name = entry["file"]
        require(Path(name).name == name and checked(before) == original / name
                and checked(after) == directory / name and not (original / name).samefile(directory / name),
                "wrong or shared source package path")
        expect(before, bytes=entry["bytes"], sha256=entry["sha256"])
        expect(after, bytes=entry["bytes"], sha256=entry["sha256"])


def held_inputs(out, directory):
    """Check the original provider and the recorded target catalog without relaunching it."""
    expect(out, helpers=helpers(), manifest=pin(MANIFEST), packages=pin(jump.MANIFEST))
    config = read(out["toolchain"])
    context = jump.inputs.setup(checked(out["provider"]))
    lock.toolchain(config, context["config"])
    tools = config["tools"]
    for item in tools.values():
        checked(item)
    registry = checked(tools["capture_verifier"]).parents[1] / "crates/ostadix-api/src/ocore/common.rs"
    expect(out, source_registry=pin(registry))
    source = p.linux.isa.registry_catalog(registry.read_text())
    p.comparison.held_commands(out["commands"], directory, config,
                               [("targets", directory, [tools["ocorec"]["path"], "--list-targets"])])
    current = read(out["commands"][0]["stdout"])
    p.linux.isa.validate_catalog(current)
    require(exact(current) == exact(read(context["report"]["commands"][0]["stdout"]))
            and not p.linux.isa.catalog_differences(source, current), "changed compiler target catalog")
    targets, packages = selections(out)
    require(out["lanes"].keys() == targets.keys() == context["targets"].keys(), "changed assembly target set")
    return context, config, targets, packages


def held_lane(lane, base, context, config, key, selected, packages, earlier=None):
    held = jump.inputs.lane(context, key)
    if earlier is not None:
        require(exact(earlier) == exact(held), "original build or GNU tools changed")
    kind = "host" if key == lock.KEY else "cross"
    check_packages(lane["files"], packages[kind], base / "packages")
    check_lane(lane, base, roots_for(held, context, config, key), held, key, selected)


def recheck(report_path):
    """Read a complete trusted capture in place. No saved command is executed."""
    report = pin(report_path)
    out = read(report)
    directory = checked(report).parent
    require(checked(report).name == "jump-asm.json", "wrong assembly receipt")
    expect(out, schema=SCHEMA, status="BLOCKED", failures=[], scope=SCOPE, **GATES)
    context, config, targets, packages = held_inputs(out, directory)
    for key, lane in out["lanes"].items():
        held_lane(lane, directory / key, context, config, key, targets[key], packages)
    checked(report)
    return out


def observe(out, directory, archives):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    out["helpers"] = helpers()
    config = read(out["toolchain"])
    context = jump.inputs.setup(checked(out["provider"]))
    lock.toolchain(config, context["config"])
    lock.catalog(out, directory, context, config)
    targets, packages = selections(out)
    earlier = {}
    for key in context["targets"]:
        base = directory / key
        lane = out["lanes"][key] = dict(status="FAILED", commands=[])
        try:
            base.mkdir(mode=0o700)
            _, arch, machine = p.linux.ROUTES[key]
            held = earlier[key] = jump.inputs.lane(context, key)
            kind = "host" if key == lock.KEY else "cross"
            lane["files"] = jump.copy_package(packages[kind], archives[kind], base / "packages")
            roots = roots_for(held, context, config, key)
            run_lane(lane, base, roots, held, arch, machine, targets[key])
        except Exception as error:
            out["failures"].append(f"{key}: {type(error).__name__}: {error}")
    fresh, config, targets, packages = held_inputs(out, directory)
    for key, lane in out["lanes"].items():
        try:
            p.gcc.recheck_logs(lane["commands"])
            if lane["status"] == "ASSEMBLY_CAPTURED":
                held_lane(lane, directory / key, fresh, config, key, targets[key], packages, earlier[key])
        except Exception as error:
            lane["status"] = "FAILED"
            out["failures"].append(f"{key}: {type(error).__name__}: {error}")
    if not out["failures"]:
        require(all(lane["status"] == "ASSEMBLY_CAPTURED" for lane in out["lanes"].values()),
                "missing complete assembly evidence")
        out["status"] = "BLOCKED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag, detail in (
        ("provider", "trusted provider.json from probe_cxa_atexit.py"),
        ("tools", "matching toolchain JSON from prepare_linux_tools.py"),
        ("host-archives", "directory of pinned host glibc source packages"),
        ("cross-archives", "directory of pinned cross glibc source packages"),
        ("output", "unused directory for jump-asm.json and all original actions"),
    ):
        parser.add_argument("--" + flag, required=True, type=Path, help=detail)
    args = parser.parse_args()
    try:
        args.output.mkdir(mode=0o700, parents=True)
        base = args.output.resolve(strict=True)
    except OSError as exc:
        parser.error(f"cannot create {str(args.output)!r} ({exc.strerror}). Choose an unused writable --output path.")
    out = dict(schema=SCHEMA, status="FAILED", commands=[], lanes={}, failures=[],
               scope=SCOPE, **GATES)
    try:
        out.update(provider=pin(args.provider), toolchain=pin(args.tools),
                   manifest=pin(MANIFEST), packages=pin(jump.MANIFEST))
        observe(out, base, dict(host=args.host_archives, cross=args.cross_archives))
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    report = base / "jump-asm.json"
    report.write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(report), status=out["status"], failures=out["failures"],
                          lanes={k: v["status"] for k, v in out["lanes"].items()})))
    return 2 if out["failures"] else 1


if __name__ == "__main__":
    sys.exit(main())
