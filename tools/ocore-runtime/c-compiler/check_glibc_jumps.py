#!/usr/bin/env python3
"""Compare original GCC, Clang and O-core glibc C jump actions with inert providers.

Use a trusted local two-action jumps.json from o glibc-jumps, the original
build files and matching prepare_linux_tools.py manifest. Runs new static
images on native x86-64 Linux and under QEMU user mode for AArch64 and
RV64GC. Requires bubblewrap, GNU readelf and ld.bfd. The separate
--with-sigprocmask profile is incompatible. MATCHED covers calls into
recorders only. No signal change, stack unwind or nonlocal transfer occurs.

For extended builds, select the same profile used by o glibc-jumps. The
errno and unwind traces require all selected x86-64 units readmitted.
Cleanup also needs a verified sixth object with unresolved dynamic
callbacks. These three traces run on native x86-64 Linux.
Cross-target failures remain in the original report. The
errno trace also requires static glibc with pthread support. The unwind
and cleanup traces need GNU as and the pinned LLD. The cleanup trace
invokes the callback loop with isolated thread data.

Use --with-cross-errno only with the four-action build of that name.
It requires successful readmission on all three targets and runs errno
checks for AArch64 and RV64GC under QEMU user mode.
Use --with-cross-unwind with the matching five-action build for the
frame-address handoff on all three targets.
Use --with-cross-cleanup with the six-action cross build to observe
the callback loop on native x86-64 and both QEMU targets.
"""
import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys

spec = importlib.util.spec_from_file_location("jump", Path(__file__).with_name("probe_glibc_jumps.py").resolve())
jump = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jump)
p, expect, require, checked, read, pin = jump.p, jump.expect, jump.require, jump.checked, jump.read, jump.pin
RECORDER = Path(__file__).with_name("glibc_jump_trace.c").resolve()
ENTRIES = ("__libc_siglongjmp", "__libc_longjmp", "_longjmp", "longjmp", "siglongjmp")
VALUES = (-(1 << 31), -13, -1, 0, 1, 2, (1 << 31) - 1)
CASES = tuple(itertools.product(range(len(ENTRIES)), range(len(VALUES)), range(3)))
FIELDS = ("save", "save_return", "flag", "unwind", "argument", "restore", "destination", "same_frame",
          "terminal_argument", "events")
ROUTES = {"x86_64": 62, "aarch64": 183, "riscv64": 243}
MASKS = (0, 1, 2, 4, 7)


def expected(host, mask, entry, number, mode):
    """Specify observations independently of the recorded instruction stream."""
    value = VALUES[number] & 0xffffffff
    override = entry >= 2 and mask & (1 << (entry - 2))
    # Event digits: save query, unwind, mask restore, terminal call.
    # A failed query leaves the flag clear. The mock restore always fails.
    if override:
        tail = [0, 0, 0, entry + 1, 1, value, 14 if mode else 4]
    else:
        destination = 2 if host and entry == 1 else 1
        tail = [1, value, int(mode == 1), destination, 1, value or 1, (24, 1234, 124)[mode]]
    return struct.pack("<10I", int(mode != 0), 0, int(mode == 1), *tail)


def verify_matrix(baseline):
    """Require exact common observations and the sole declared entry difference."""
    require(set(baseline) == set(itertools.product((True, False), MASKS)), "missing comparison controls")
    for mask in MASKS:
        other, x86 = baseline[False, mask], baseline[True, mask]
        for host, data in ((False, other), (True, x86)):
            require(data == b"".join(expected(host, mask, *case) for case in CASES), "changed trace")
        # Only word 6 of entry 1 differs, by the declared cancellation route.
        for index, (entry, _, _) in enumerate(CASES):
            offset = 40 * index
            a, b = other[offset:offset+40], x86[offset:offset+40]
            require((a == b) if entry != 1 else
                    (a[:24] == b[:24] and a[28:] == b[28:] and a[24] == 1 and b[24] == 2),
                    "unexpected ISA difference")


def mismatch_controls(baseline):
    rejected = []
    for host in (False, True):
        bad = bytearray(baseline[host, 0])
        # Alter the terminal argument for an initially negative input.
        struct.pack_into("<I", bad, 32, 1)
        for label, data in (("signed value", bytes(bad)), ("unexpected override", baseline[host, 1])):
            try:
                verify_matrix({**baseline, (host, 0): data})
            except ValueError:
                rejected.append(dict(profile="x86" if host else "other", reason=label))
            else:
                raise ValueError("missed control: " + label)
    return rejected


def check_abi(module, arch):
    # Parameter attributes belong to definitions and declarations. The
    # alias's bare LLVM function type omits the RV64 sign extension.
    integer, pointer = dict(kind="int", bits=32), dict(kind="pointer", address_space=0)
    expect(module["target"], triple=arch + "-unknown-linux-gnu", pointer_bits=64, little_endian=True)
    extension = ["signext"] if arch == "riscv64" else []
    functions = [f for f in module["functions"] if not f.get("intrinsic")]
    names = {f["name"] for f in functions}
    required = {"__GI___sigprocmask"}
    if "__sigjmp_save" in names:
        required.add("__sigjmp_save")
    else:
        required.update(("__libc_siglongjmp", "_longjmp_unwind", "__longjmp"))
        if arch == "x86_64":
            required.update(("__libc_longjmp", "__longjmp_cancel"))
    require(names == required and len(names) == len(functions), "missing or duplicate jump interface")

    def resolve(index):
        require(type(index) is int and 0 <= index < len(module["types"]), "invalid jump type ID")
        return module["types"][index]

    for alias in module["aliases"]:
        owner = p.one(f for f in functions if f["name"] == alias["aliasee"])
        expect(resolve(alias["ty"]), kind="function", signature=dict(owner["signature"], param_attributes=[[], []]))
    for fn in functions:
        sig = fn["signature"]
        signal = fn["name"] == "__GI___sigprocmask"
        returns = signal or fn["name"] == "__sigjmp_save"
        expect(sig, abi="c", variadic=False, return_storage=None, result_attributes=extension if returns else [],
               param_attributes=[extension, [], []] if signal else [[], extension])
        params = [integer, pointer, pointer] if signal else [pointer, integer]
        result = integer if returns else dict(kind="void")
        require(jump.exact([resolve(i) for i in sig["params"]]) == jump.exact(params)
                and jump.exact(resolve(sig["result"])) == jump.exact(result), "changed jump provider ABI")


def require_profile(report, expected):
    """Explain a mismatched input before opening any recorded build paths."""
    modes = {
        "ostadix.glibc-jump-probe/v1": "without a profile flag",
        "ostadix.glibc-jump-errno-probe/v1": "with --with-errno",
        "ostadix.glibc-jump-unwind-probe/v1": "with --with-unwind",
        "ostadix.glibc-jump-cross-errno-probe/v1": "with --with-cross-errno",
        "ostadix.glibc-jump-cross-unwind-probe/v1": "with --with-cross-unwind",
        "ostadix.glibc-jump-cross-cleanup-probe/v1": "with --with-cross-cleanup",
        "ostadix.glibc-jump-cleanup-probe/v1": "with --with-cleanup",
    }
    actual = report.get("schema")
    if actual == expected:
        return
    if actual == "ostadix.glibc-jump-signal-probe/v1":
        raise ValueError("no trace for the three-action build. Run o glibc-jumps without --with-sigprocmask "
                         "and select the same profile on both commands")
    message = f"expected jumps.json from o glibc-jumps {modes[expected]}"
    if isinstance(actual, str) and actual in modes:
        message += f". For this schema use o glibc-jump-trace {modes[actual]}"
    raise ValueError(message)


def held(report, tools):
    require_profile(report, "ostadix.glibc-jump-probe/v1")
    if "signal_manifest" in report:
        raise ValueError("expected a two-action jumps.json from o glibc-jumps without --with-sigprocmask")
    expect(report, status="BLOCKED", selected_units_readmitted=True,
           failures=[], toolchain=tools, **jump.LIMITS)
    require(set(report["lanes"]) == set(p.linux.ROUTES) and
            {a: m for _, a, m in p.linux.ROUTES.values()} == ROUTES, "incomplete or unexpected target matrix")
    require(checked(report["manifest"]).read_bytes() == jump.MANIFEST.read_bytes(), "changed original actions")
    current = p.linux.isa.registry_catalog(checked(report["source_registry"]).read_text())
    catalog = read(report["commands"][0]["stdout"])
    p.linux.isa.validate_catalog(catalog)
    require(not p.linux.isa.catalog_differences(current, catalog)
            and current == p.linux.isa.registry_catalog(p.linux.REGISTRY.read_text()), "target inventory differs")
    for lane in report["lanes"].values():
        expect(lane, status="SELECTED_UNITS_READMITTED")
        require(set(lane["units"]) == set(lane["gcc"]) == set(jump.UNITS), "incomplete original pair")


def readmission(item, folder, tools):
    held = item["readmission"]
    paths = dict(module="fresh-original.native-ir.json", verification="verification.json",
                 claimed_verification="claimed-verification.json", original_ir_readmission="readmission.json",
                 source_inventory="original.json", preservation="preservation.json",
                 metadata_diagnostic_receipt="llvm-metadata-diagnostics.receipt.json",
                 fresh_owned_diagnostic_object="diagnostic.o")
    expect(held, status="GREEN", original_inputs=[item["consumed_llvm"]], claimed_module=item["claimed_module"],
           complete_olangc_artifact=False, **{key: pin(folder / path) for key, path in paths.items()})
    expect(held["metadata_diagnostics"], validated=True, input_sha256=item["consumed_llvm"]["sha256"],
           **pin(folder / "fresh-original.llvm-metadata-diagnostics.json"))
    expect(held["metadata_diagnostics"], sha256=item["metadata"]["sha256"], input_bytes=item["consumed_llvm"]["bytes"])
    expect(read(held["metadata_diagnostic_receipt"]), diagnostics=held["metadata_diagnostics"])
    commands = item["commands"]
    require(len(commands) == 9, "missing readmission commands")
    for row in commands:
        expect(row, status=0, exit_code=0, cwd=str(folder))
    p.gcc.recheck_logs(commands)
    expect(read(held["original_ir_readmission"]), schema="ocore-original-unit-body-readmission-v1",
           same_typed_module=True, runtime_accepted=False, parser=tools["llvm_library"], compiler=tools["ocorec"],
           fresh_module=held["module"], fresh_import_command=commands[3],
           **{k: held[k] for k in ("original_inputs", "claimed_module", "claimed_verification",
                                    "metadata_diagnostics", "metadata_diagnostic_receipt")})
    expect(read(held["preservation"]), source=item["consumed_llvm"], executable_semantics_qualified=False,
           provider_resolution_complete=False)
    for verification, module in [(item["verification"], item["claimed_module"]),
                                 (held["claimed_verification"], item["claimed_module"]),
                                 (held["verification"], held["module"])]:
        expect(read(verification), verified=True, module_sha256=module["sha256"])
    require(checked(held["module"]).read_bytes() == checked(item["claimed_module"]).read_bytes(),
            "readmitted module changed")


def paired(lane, root, arch, selected, runner, *, with_errno=False, with_unwind=False,
           with_cleanup=False, with_cross_errno=False, with_cross_unwind=False, with_cross_cleanup=False):
    """Join fixed action paths back to original source, object and readmission pins."""
    require(sum((with_errno, with_unwind, with_cleanup, with_cross_errno, with_cross_unwind, with_cross_cleanup)) <= 1,
            "conflicting jump profiles")
    cleanup = with_cleanup or with_cross_cleanup
    names = (jump.inventory.WITH_CLEANUP if cleanup else
             jump.inventory.WITH_UNWIND if with_unwind or with_cross_unwind else
             jump.inventory.WITH_ERRNO if with_errno or with_cross_errno else jump.UNITS)
    require(set(selected) == set(names) == set(lane["units"]) == set(lane["gcc"]),
            "changed action inventory")
    pairs = {k: [] for k in ("gcc", "clang", "owned")}
    product = root / "product"
    expect(lane, lowering=pin(product / "lowered/coverage.json"))
    coverage = read(lane["lowering"])
    expect(coverage, unit_lowering_complete=not cleanup, captured_unit_count=len(names), **jump.GATES)
    require(len(coverage["units"]) == len(names), "wrong lowered unit count")
    for name in names:
        item, gcc = lane["units"][name], lane["gcc"][name]
        source = product / "capture/source-origin/source" / selected[name]["gcc"]["source"]
        pos, row = p.one((i, u) for i, u in enumerate(coverage["units"]) if u["id"] == item["id"])
        folder = product / "lowered" / f"unit-{pos:06}"
        subdir = jump.inventory.folder(name)
        expect(gcc, object=pin(root / "configured" / subdir / (name + ".os")), **selected[name]["gcc"])
        diagnostic = cleanup and name == jump.CLEANUP
        status = "VERIFIED_EMITTED_DIAGNOSTIC" if diagnostic else "UNIT_READMITTED"
        expect(item, status=status, source=pin(source), consumed_llvm=pin(folder / "original-input.ll"),
               reference_object=pin(product / "build" / subdir / (name + ".os")), object=pin(folder / "module.o"),
               claimed_module=pin(folder / "module.native-ir.json"), verification=pin(folder / "verification.json"))
        expect(item, metadata=pin(folder / "llvm-metadata-diagnostics.json"))
        expect(item["clang"], original_llvm=item["consumed_llvm"])
        original = row["source_action_contract"]
        expect(row, lowered=not diagnostic, verified=True, required_for_lowering=True, object=item["object"])
        expect(original, consumed_llvm=item["consumed_llvm"], emitted_object=item["object"],
               imported_mir=item["claimed_module"], original_llvm=item["original_llvm"], verification=item["verification"])
        expect(original["original_unit"], id=item["id"], source=item["source"])
        output, = original["original_action"]["outputs"]
        expect(output, **item["reference_object"])
        expect(item["consumed_llvm"], sha256=selected[name]["llvm_sha256"])
        readmission(item, root / ("readmit-" + name), runner.tools)
        require(checked(item["original_llvm"]).read_bytes() == checked(item["consumed_llvm"]).read_bytes()
                and checked(item["object"]).read_bytes() ==
                checked(item["readmission"]["fresh_owned_diagnostic_object"]).read_bytes(), "changed unit bytes")
        module = read(item["claimed_module"])
        expect(item, **jump.check_module(module, name, arch == "x86_64", arch=arch))
        if diagnostic:
            expect(item, lowered=False, failure=row["failure"])
            expect(row["independent_object_reproduction"], status=0, exact_byte_identity=True,
                   module_sha256=item["claimed_module"]["sha256"], input_files_match_verified_bytes=True,
                   supplied_object_sha256=item["object"]["sha256"], reproduced_object_sha256=item["object"]["sha256"],
                   native_execution_qualified=False)
            for receipt in (item["verification"], item["readmission"]["verification"],
                            item["readmission"]["claimed_verification"]):
                expect(read(receipt), platform_resource_closure_complete=False,
                       required_platform_interfaces=[item["cleanup_interface"]])
        if name in jump.UNITS:
            check_abi(module, arch)
        for key, obj in (("gcc", gcc["object"]), ("clang", item["reference_object"]), ("owned", item["object"])):
            label = (arch + "-" if with_cross_errno or with_cross_unwind or with_cross_cleanup else "") + key + "-" + name
            path = checked(obj)
            text = p.elf_table(runner, label, path, "-s")
            symbols = jump.symbols(text, name, arch == "x86_64", key == "gcc", arch=arch,
                                   object_path=path, owned=key == "owned")
            expect(item["symbol_evidence"], **{key: symbols})
            pairs[key].append(obj)
    return pairs


def static_segments(image, host):
    raw = image.read_bytes()
    offset, = struct.unpack_from("<Q", raw, 32)
    width, count = struct.unpack_from("<HH", raw, 54)
    require(width == 56 and struct.unpack_from("<H", raw, 16)[0] == 2, "expected ET_EXEC")
    segments = [struct.unpack_from("<II6Q", raw, offset + width * i) for i in range(count)]
    require(not any(s[0] in (2, 3) for s in segments)
            and any(s[:2] == (0x6474e551, 6) for s in segments), "expected static image and non-executable stack")
    if host:
        note = struct.pack("<III4sIIII", 4, 16, 5, b"GNU\0", 0xc0000002, 4, 3, 0)
        require(any(note in raw[s[2]:s[2]+s[5]] for s in segments if s[0] == 4), "lost CET property")
    return raw, segments


def entries(table, image, host, mask):
    """Only the weak names can be replaced. Check the linked entries before execution."""
    raw, segments = static_segments(image, host)
    rows = [line.split() for line in table.splitlines() if len(line.split()) == 8]
    result = {}
    for i, name in enumerate((*ENTRIES, "__sigjmp_save")):
        row = p.one(r for r in rows if r[7] == name)
        addr, size = int(row[1], 16), int(row[2])
        hidden = i == 0 or (i == 1 and not host)
        weak = i in (2, 3, 4) and not mask & (1 << (i - 2))
        bindings = ("GLOBAL", "LOCAL") if hidden else (("WEAK",) if weak else ("GLOBAL",))
        require(row[3] == "FUNC" and row[4] in bindings and row[5] == ("HIDDEN" if hidden else "DEFAULT")
                and int(row[6]) > 0 and size > 0, "wrong linked entry " + name)
        start = p.one(s[2] + addr - s[3] for s in segments if s[:2] == (1, 5)
                      and s[3] <= addr and addr + size <= s[3] + s[5])
        require(not host or (size >= 4 and raw[start:start+4] == bytes.fromhex("f30f1efa")), "missing ENDBR64")
        if weak or (hidden and i == 1):
            require((addr, size) == result[ENTRIES[0]], "weak or hidden alias moved")
        else:
            require(all(a + n <= addr or addr + size <= a for a, n in result.values()), "overlapping entries")
        result[name] = addr, size
    return result


def compare(row, image, prefix, environment, host, mask, baseline):
    output = image.with_suffix(".bin")
    cmd = [*map(str, prefix), str(image)]
    row.update(command_prefix=cmd, cases=0)
    with output.open("xb") as stream:
        for case in CASES:
            suffix = "".join(map(str, case))
            result = subprocess.run([*cmd, suffix], env=environment, cwd=image.parent, capture_output=True, timeout=10)
            stream.write(result.stdout)
            if result.returncode or result.stderr or result.stdout != expected(host, mask, *case):
                row.update(case=suffix, status=result.returncode, stderr_hex=result.stderr.hex(),
                           observed=result.stdout.hex(), expected=expected(host, mask, *case).hex())
                raise ValueError(f"{image.name} differs at {suffix}")
            row["cases"] += 1
    row["output"] = pin(output)
    observed = output.read_bytes()
    require(observed == baseline.setdefault((host, mask), observed), "cross-producer or link-order mismatch")
    if mask:
        require(observed != baseline[host, 0], "strong replacement had no effect")


def run_lane(report, key, source, root, directory, config, tools, baseline):
    _, arch, machine = p.linux.ROUTES[key]
    host = arch == "x86_64"
    prefix = [] if host else [tools["qemu_" + arch], "-cpu", "rv64" if arch == "riscv64" else "max"]
    lane = report["lanes"][key] = dict(runner="native" if host else "QEMU user",
                                        commands=[], fixtures={}, images={})
    directory.mkdir()
    runner = p.imp.Replay(lane, directory, config, None)
    selected = read(pin(jump.MANIFEST))["targets"][key]
    pairs = lane["inputs"] = paired(source, root, arch, selected, runner)

    lane["unresolved_providers"] = sorted({key for unit in source["units"].values()
                                           for key in unit["symbol_evidence"]["owned"]["required_references"]})

    def build(label, argv):
        row = runner.command(argv, directory, label)
        require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed build " + label)

    flags = {"x86_64": ["-fcf-protection=full"], "aarch64": [], "riscv64": ["-march=rv64gc", "-mabi=lp64d"]}
    for mask in MASKS:
        label = f"trace-{mask}"
        obj = directory / (label + ".o")
        build(label, [tools["cc"], "--target=" + arch + "-unknown-linux-gnu", "-ffreestanding", "-fno-builtin",
                      "-O2", *flags[arch], *([f"-DREPLACE={mask}"] if mask else []), "-c", RECORDER, "-o", obj])
        lane["fixtures"][mask] = pin(obj)
    linkers = {"lld": [tools["lld"], "-flavor", "gnu"]}
    if host:
        linkers["bfd"] = [tools["bfd"]]
    for kind, linker in linkers.items():
        for origin, pair in pairs.items():
            for mask in MASKS:
                replacement = [checked(lane["fixtures"][mask])] if mask else []
                first = list(map(checked, pair))
                orders = ({"before": replacement + first, "after": first + replacement} if mask else {"base": first})
                for order, objects in orders.items():
                    label = f"{kind}-{origin}-{mask}-{order}"
                    image = directory / label
                    build(label, [*linker, "-static", "-e", "_start", "--no-undefined", "--no-relax",
                                  "-z", "noexecstack", *(["-z", "cet-report=error"] if host else []),
                                  "-o", image, checked(lane["fixtures"][0]), *objects])
                    row = lane["images"][label] = dict(image=p.linux.hosted.executable(image, machine))
                    table = p.elf_table(runner, label + "-symbols", image, "-s")
                    row["entries"] = entries(table, checked(row["image"]), host, mask)
                    compare(row, image, prefix, config["environment"], host, mask, baseline)
                    checked(row["image"])
    require(len(lane["images"]) == 27 * len(linkers), "missing comparison images")
    lane["status"] = "MATCHED"


def observe(report, directory):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires x86-64 Linux")
    source, config = read(report["jumps"]), read(report["tools"])
    held(source, report["tools"])
    root = checked(report["jumps"]).parent
    helpers = [__file__, RECORDER, jump.__file__, p.__file__, p.linux.__file__, p.imp.__file__,
               p.linux.hosted.__file__, p.READELF, "/usr/bin/bwrap", sys.executable]
    report["helpers"] = list(map(pin, helpers))
    report["environment"] = config["environment"]
    report["platform"] = platform.platform()
    report["cpu"] = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                          if s.startswith("model name")), platform.processor())
    tools = report["tool_pins"] = {name: config["tools"][name]
                                   for name in ("cc", "lld", "qemu_aarch64", "qemu_riscv64", "ocorec", "olangc", "llvm_library")}
    tools["bfd"] = pin("/usr/bin/ld.bfd")
    paths = {name: checked(item) for name, item in tools.items()}
    baseline = {}
    for key, lane in source["lanes"].items():
        try:
            run_lane(report, key, lane, root / key, directory / key, config, paths, baseline)
        except Exception as e:
            report["failures"].append(f"{key}: {type(e).__name__}: {e}")
            report["lanes"][key]["status"] = "FAILED"
    for lane in report["lanes"].values():
        p.gcc.recheck_logs(lane["commands"])
        for item in [*lane["fixtures"].values(), *(obj for pair in lane.get("inputs", {}).values() for obj in pair)]:
            checked(item)
        for image in lane["images"].values():
            checked(image["image"])
            if "output" in image:
                checked(image["output"])
    for item in (report["jumps"], report["tools"], *report["helpers"], *tools.values()):
        checked(item)
    if not report["failures"]:
        verify_matrix(baseline)
        report["rejected_controls"] = mismatch_controls(baseline)
        report["diagnostic_links"] = sum(len(lane["images"]) for lane in report["lanes"].values())
        report["observations"] = sum(r["cases"] for lane in report["lanes"].values() for r in lane["images"].values())
        report["status"] = "MATCHED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--with-errno", action="store_true", help="trace sigprocmask and errno from a four-action build")
    profile.add_argument("--with-unwind", action="store_true", help="trace the cleanup handoff from a five-action build")
    profile.add_argument("--with-cleanup", action="store_true", help="trace the callback loop from a six-action build")
    profile.add_argument("--with-cross-errno", action="store_true", help="trace errno on AArch64 and RV64GC under QEMU")
    profile.add_argument("--with-cross-unwind", action="store_true",
                         help="check the five-action frame handoff on all three targets with inert cleanup")
    profile.add_argument("--with-cross-cleanup", action="store_true",
                         help="check the six-action callback loop on all three targets with inert callbacks")
    parser.add_argument("--jumps", required=True, type=Path,
                        help="matching jumps.json (default requires both actions on all three targets)")
    parser.add_argument("--tools", required=True, type=Path, help="exact tools manifest used by the source probe")
    parser.add_argument("--output", required=True, type=Path, help="new directory for traces.json and test images")
    args = parser.parse_args()
    if any((args.with_errno, args.with_unwind, args.with_cleanup, args.with_cross_errno,
            args.with_cross_unwind, args.with_cross_cleanup)):
        # Only load a known sibling chosen explicitly by the caller. The receipt
        # cannot select code, and each observer validates its own input schema.
        sibling = ("check_glibc_cross_cleanup.py" if args.with_cross_cleanup else
                   "check_glibc_cross_unwind.py" if args.with_cross_unwind else
                   "check_glibc_cross_errno.py" if args.with_cross_errno else
                   "check_glibc_cleanup.py" if args.with_cleanup else
                   "check_glibc_errno.py" if args.with_errno else "check_glibc_unwind.py")
        spec = importlib.util.spec_from_file_location("observer", Path(__file__).resolve().with_name(sibling))
        observer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(observer)
        return observer.run(args)
    directory = args.output.resolve()
    directory.mkdir()
    report = dict(schema="ostadix.glibc-jump-traces/v1", status="FAILED", failures=[], lanes={},
                  entries=ENTRIES, values=VALUES, masks=MASKS, fields=FIELDS,
                  arguments=["".join(map(str, case)) for case in CASES],
                  modes=["skip save", "successful save", "failed save"],
                  scope="Manual diagnostic links. Recorders stand in for __GI___sigprocmask, _longjmp_unwind, "
                        "__longjmp and __longjmp_cancel. The x86 __libc_longjmp selects cancellation. Other targets "
                        "alias that entry. No signal, unwind, transfer, CET enforcement or provider closure is tested.",
                  runtime_link_performed=False, **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
    try:
        report.update(jumps=pin(args.jumps), tools=pin(args.tools))
        observe(report, directory)
    except Exception as e:
        report["failures"].append(f"{type(e).__name__}: {e}")
    path = directory / "traces.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"],
                          observations=report.get("observations"))))
    return 0 if report["status"] == "MATCHED" else 1


if __name__ == "__main__":
    sys.exit(main())
