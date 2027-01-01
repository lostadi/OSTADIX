#!/usr/bin/env python3
"""Compare freestanding Clang and O-core callers of original musl jump providers.

Run on x86-64 Linux with a trusted local Linux toolchain JSON. The providers
are assembled from pinned upstream sources by Clang. This caller and ABI probe
does not establish assembly lowering, provider closure or runtime admission.
"""
import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

ROOT = next(p / "tools/ocore-runtime" for p in Path(__file__).resolve().parents
            if (p / "tools/ocore-runtime/libc/build_inventory.py").is_file())
SPEC = importlib.util.spec_from_file_location("linux", ROOT / "c-compiler/compare_linux.py")
linux = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(linux)
musl = linux.helper("build_inventory", ROOT / "libc")
origins = linux.helper("jump_origins", Path(__file__).resolve().parent)
pin, check, require, read_json = linux.pin, linux.check, linux.require, linux.hosted.read_json
CALLER = Path(__file__).with_name("jump_caller.c")
ENV = dict(linux.hosted.ENV, GIT_OPTIONAL_LOCKS="0")
CASES = {"original": 0, "wrong-register": 78, "wrong-stack": 79, "wrong-value": 24}


def driver(arch, wrong_value):
    """Sentinels include high bits of each preserved register, including FP bits.

    The register probe runs before C. A changed restore cannot damage C state
    and appear to pass by returning an arbitrary C exit code. A separate
    control changes the value passed to longjmp inside the C exercise.
    """
    set_regs, disturb, verify = [], [], []
    if arch == "x86_64":
        for i, r in enumerate(["rbx", "rbp", "r12", "r13", "r14", "r15"]):
            set_regs.append(f"movabs $0x7ff8000000001{i:03x}, %{r}")
            disturb.append(f"mov ${i + 1}, %{r}")
            verify += [f"movabs $0x7ff8000000001{i:03x}, %r11", f"cmp %r11, %{r}", "jne bad"]
        prepare = ["sub $384, %rsp", "mov %rsp, saved_sp(%rip)", "mov %rsp, %rdi"]
        stack = ["cmp saved_sp(%rip), %rsp", "jne badstack"]
        stack_error = ["badstack:", "mov $79, %eax", "jmp done"]
        save = ["call _setjmp", "test %eax, %eax", "jne resumed", "mov %rsp, %rdi",
                "mov $-9, %esi", "sub $32, %rsp", "call clobber", "resumed:", "cmp $-9, %eax", "jne bad"]
        finish = ["add $384, %rsp", "call test", "jmp done", "bad:", "mov $78, %eax", "done:",
                  "mov %eax, %edi", "mov $60, %eax", "syscall"]
        inject = ["test %esi, %esi", "jne transfer", "mov $2, %esi"]
        transfer = "jmp _longjmp"
    elif arch == "aarch64":
        for i, r in enumerate([f"x{n}" for n in range(19, 30)] + [f"d{n}" for n in range(8, 16)]):
            raw = [f"mov x12, #{i + 1}", "movk x12, #0x7ff8, lsl #48"]
            move = "fmov" if r.startswith("d") else "mov"
            set_regs += raw + [f"{move} {r}, x12"]
            disturb += [f"{move} {r}, xzr"]
            verify += raw + [f"{move} x13, {r}", "cmp x13, x12", "b.ne bad"]
        prepare = ["sub sp, sp, #384", "mov x0, sp", "adr x11, saved_sp", "str x0, [x11]"]
        stack = ["adr x11, saved_sp", "ldr x10, [x11]", "cmp sp, x10", "b.ne badstack"]
        stack_error = ["badstack:", "mov w0, #79", "b done"]
        save = ["bl _setjmp", "cbnz w0, resumed", "mov x0, sp", "mov w1, #-9",
                "sub sp, sp, #32", "bl clobber", "resumed:", "cmn w0, #9", "b.ne bad"]
        finish = ["add sp, sp, #384", "bl test", "b done", "bad:", "mov w0, #78",
                  "done:", "mov x8, #93", "svc #0"]
        inject = ["cbnz w1, transfer", "mov w1, #2"]
        transfer = "b _longjmp"
    elif arch == "riscv64":
        for i, r in enumerate([f"s{n}" for n in range(12)] + [f"fs{n}" for n in range(12)]):
            raw = f"li t0, 0x7ff8000000001{i:03x}"
            move = "fmv.d.x" if r.startswith("f") else "mv"
            back = "fmv.x.d" if r.startswith("f") else "mv"
            set_regs += [raw, f"{move} {r}, t0"]
            disturb += [f"{move} {r}, zero"]
            verify += [raw, f"{back} t1, {r}", "bne t0, t1, bad"]
        prepare = ["addi sp, sp, -384", "mv a0, sp", "lla t0, saved_sp", "sd sp, 0(t0)"]
        stack = ["lla t0, saved_sp", "ld t1, 0(t0)", "bne sp, t1, badstack"]
        stack_error = ["badstack:", "li a0, 79", "j done"]
        save = ["call _setjmp", "bnez a0, resumed", "mv a0, sp", "li a1, -9",
                "addi sp, sp, -32", "call clobber", "resumed:", "li t0, -9", "bne a0, t0, bad"]
        finish = ["addi sp, sp, 384", "call test", "j done", "bad:", "li a0, 78",
                  "done:", "li a7, 93", "ecall"]
        inject = ["bnez a1, transfer", "li a1, 2"]
        transfer = "tail _longjmp"
    else:
        raise check.Unmet("no selected register oracle")
    return "\n".join([".text", ".global _start", "_start:", *prepare, *set_regs, *save,
                      *stack, *verify, *finish, *stack_error,
                      ".global clobber", "clobber:", *disturb, *(inject if wrong_value else []),
                      "transfer:", transfer, ".bss", ".balign 8", "saved_sp:", ".zero 8", ""])


def command(result, folder, tag, argv, env, expected=0):
    row = dict(argv=list(map(str, argv)), cwd=str(folder), environment=env, expected=expected, status=None)
    result["commands"].append(row)
    stdout, stderr = (folder / (tag + suffix) for suffix in (".stdout", ".stderr"))
    try:
        with stdout.open("xb") as out, stderr.open("xb") as err:
            row["status"] = subprocess.run(argv, env=env, cwd=folder, stdin=subprocess.DEVNULL,
                                           stdout=out, stderr=err, timeout=60).returncode
    finally:
        row.update(stdout=pin(stdout), stderr=pin(stderr))
    require(row["status"] == expected, f"{tag} exited {row['status']}, expected {expected}")
    return row


def data(item):
    return check.pinned_isa_buffer(item)[1]


def check_static(binary, machine):
    record = linux.hosted.executable(binary, machine)
    raw = data(record)
    offset, = struct.unpack_from("<Q", raw, 32)
    size, count = struct.unpack_from("<HH", raw, 54)
    require(raw[16:18] == b"\x02\x00" and size == 56 and count and offset + size * count <= len(raw)
            and all(struct.unpack_from("<I", raw, offset + size * i)[0] not in (2, 3) for i in range(count)),
            "expected a freestanding ELF without PT_INTERP or PT_DYNAMIC")
    return record


def check_frame(files, profile):
    module = read_json(files["module.json"])
    receipt = read_json(files["verification.json"])
    require(receipt["format"] == "ocore-native-verification-v1" and receipt["verified"] is True
            and receipt["module_sha256"] == files["module.json"]["sha256"]
            and receipt["scope"] == "structural_ir_verification", "wrong verification receipt")
    target = module["target"]
    require(target["triple"] == profile["triple"] and target["pointer_bits"] == 64
            and target["abi"] == ("lp64d" if profile["flags"] else None)
            and module["provenance"]["input_sha256"] == files["caller.ll"]["sha256"], "wrong caller import")
    witness = read_json(files["mapped.json"])
    control = witness["nonlocal_control"]
    require(witness["artifact_sha256"] == files["owned.o"]["sha256"]
            and witness["native_module_json"].encode() == data(files["module.json"])
            and control["source_target"] == target and control["provider_qualified"] is False
            and control["library_exposure_admitted"] is False and control["has_nonlocal_effects"] is True,
            "wrong module, object or control status")
    frames = control["functions"]
    require(sorted(f["function"] for f in frames) == ["nested", "test"], "missing jump caller")
    for frame in frames:
        site, = frame["call_sites"]
        require(site["callee"] == "_setjmp" and site["result_capture_after_resume"] is True
                and site["continuation_sp_from_fp"] == frame["steady_sp_from_fp"], "wrong save point")
    nested, = [f for f in frames if f["function"] == "nested"]
    local, = [r for r in nested["regions"] if r["role"] == "fixed_original_alloca" and r["bytes"] == 4]
    spills = [r for r in nested["regions"] if r["role"] == "phi_parallel_copy"]
    require(local["offset_from_fp"] % 8 == 4 and spills and all(
        r["bytes"] == r["alignment"] == 8 and r["offset_from_fp"] % 8 == 0
        and r["offset_from_fp"] + 8 <= local["offset_from_fp"] for r in spills), "unaligned or absent PHI spill")
    return dict(local=local, spills=spills, callers=[f["function"] for f in frames])


def run_lane(result, out, source, config, name, target):
    _, arch, machine = linux.ROUTES[name]
    profile, tools = musl.PROFILES[arch], config["tools"]
    env = dict(ENV, **config["environment"])
    directory = out / name
    directory.mkdir()
    lane = result["lanes"][name] = dict(profile=profile, files={}, original_sources={}, runs={})
    files = lane["files"]

    def run(tag, argv):
        return command(result, directory, tag, argv, env)

    def retain(*names):
        for filename in names:
            files[filename] = pin(directory / filename)

    cc = [tools["cc"]["path"], "--target=" + profile["triple"], *profile["flags"]]
    oc, llvm = tools["ocorec"]["path"], tools["llvm_library"]
    for stem in ("setjmp", "longjmp"):
        filename = stem + (".S" if arch == "riscv64" else ".s")
        rel = f"src/setjmp/{arch}/{filename}"
        original = lane["original_sources"][stem] = pin(source / rel)
        blob = command(result, directory, "source-" + stem,
                       [result["git"]["path"], "-C", source, "cat-file", "blob", musl.MUSL_COMMIT + ":" + rel], ENV)
        raw = data(blob["stdout"])
        require(raw == data(original), "configured source differs from pinned upstream blob")
        (directory / filename).write_bytes(raw)
        retain(filename)
        if arch == "riscv64":
            events = {"preprocess": run("preprocess-" + stem, [*cc, "-E", "-P", filename, "-o", stem + ".s"])}
            retain(stem + ".s")
            # Capture companion Clang actions with the same source, compiler,
            # ABI and environment. Keep both primary callers running on a
            # mapping failure and retain the diagnostic in the comparison.
            try:
                events["macros"] = run("macros-" + stem, [*cc, "-E", "-dM", filename])
                events["tokens"] = run("tokens-" + stem, [*cc, "-E", "-P", "-Xclang", "-dump-tokens", filename])
                mapped = origins.origin_map(stem, raw, data(files[stem + ".s"]), data(events["tokens"]["stderr"]),
                                            data(events["macros"]["stdout"]), tools["cc"], events)
                sidecar = stem + ".origins.json"
                (directory / sidecar).write_bytes(origins.encode(mapped) + b"\n")
                retain(sidecar)
            except Exception as error:
                result["failures"].append(f"{name}/{stem} CPP: {type(error).__name__}: {error}")

    # Keep original inputs intact. Alter one actual register load in an
    # isolated copy. The register sentinels are distinct from one another.
    pattern, replacement = {
        "x86_64": (r"mov\s+\(%rdi\),%rbx", "mov 16(%rdi),%rbx"),
        "aarch64": (r"ldp\s+x19, x20, \[x0,#0\]", "ldp x19, x20, [x0,#16]"),
        "riscv64": (r"ld\s+s1,\s*8\(a0\)", "ld s1, 16(a0)"),
    }[arch]
    changed, count = re.subn(pattern, replacement, data(files["longjmp.s"]).decode())
    require(count == 1, "expected exactly one restore mutation")
    (directory / "changed.s").write_text(changed)
    # Keep the deliberately displaced SP instead of restoring it. Probe
    # against the separately saved SP before calling C or touching the stack.
    sp_restore = {"x86_64": r"mov\s+48\(%rdi\),%rsp", "aarch64": r"mov\s+sp, x2",
                  "riscv64": r"ld\s+sp,\s*96\(a0\)"}[arch]
    skipped, count = re.subn(sp_restore, "nop", data(files["longjmp.s"]).decode())
    require(count == 1, "expected exactly one SP restore mutation")
    (directory / "skipped.s").write_text(skipped)
    (directory / "driver.s").write_text(driver(arch, False))
    (directory / "inject.s").write_text(driver(arch, True))
    retain("changed.s", "skipped.s", "driver.s", "inject.s")
    for stem in ("driver", "inject", "setjmp", "longjmp", "changed", "skipped"):
        run("assemble-" + stem, [*cc, "-c", stem + ".s", "-o", stem + ".o"])
        retain(stem + ".o")

    flags = ["-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-O1"]
    (directory / CALLER.name).write_bytes(data(result["caller"]))
    retain(CALLER.name)
    run("frontend", [*cc, *flags, "-S", "-emit-llvm", CALLER.name, "-o", "caller.ll"])
    retain("caller.ll")
    run("reference", [*cc, "-c", "caller.ll", "-o", "reference.o"])
    run("import", [oc, "caller.ll", "--input-kind", "llvm-ir", "--target", target, "--emit", "mir",
                   "--llvm-library", llvm["path"], "--llvm-sha256", llvm["sha256"], "-o", "module.json"])
    retain("reference.o", "module.json")
    native = [oc, "module.json", "--input-kind", "native-ir", "--target", target]
    run("verify", [*native, "--verify-native", "--receipt", "verification.json"])
    retain("verification.json")
    run("emit", [*native, "--emit", "obj", "-o", "owned.o", "--keep-asm", "--native-map", "mapped.json"])
    retain("owned.o", "owned.s", "mapped.json")
    run("verify-map", [*native, "--verify-native-map", "mapped.json", "--map-assembly", "owned.s",
                       "--map-artifact", "owned.o"])
    lane["frame"] = check_frame(files, profile)
    prefix = [] if machine == 62 else [tools["qemu_" + arch]["path"]]
    if arch == "riscv64":
        prefix += ["-cpu", "rv64"]
    lane["execution"] = "qemu-user" if prefix else "native"
    for case, status in CASES.items():
        harness = "inject.o" if case == "wrong-value" else "driver.o"
        restore = {"wrong-register": "changed.o", "wrong-stack": "skipped.o"}.get(case, "longjmp.o")
        for kind in ("reference", "owned"):
            filename = kind + "-" + case
            run("link-" + filename, [*cc, "-fuse-ld=lld", "-nostdlib", "-static", harness, kind + ".o",
                                     "setjmp.o", restore, "-o", filename])
            binary = files[filename] = check_static(directory / filename, machine)
            row = command(result, directory, "run-" + filename, [*prefix, binary["path"]], ENV, status)
            require(data(row["stdout"]) == data(row["stderr"]) == b"", f"{filename} unexpected output")
            lane["runs"][filename] = dict(status=row["status"], stdout=row["stdout"]["sha256"],
                                           stderr=row["stderr"]["sha256"])
        require(lane["runs"]["reference-" + case] == lane["runs"]["owned-" + case], "caller results differ")
    for item in [*lane["original_sources"].values(), *files.values()]:
        check.checked(item)


def compare(result, out, source):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63 - 1),
            "requires x86-64 Linux with QEMU user mode")
    result["host"] = dict(isa=platform.machine(), kernel=platform.release(), cpu=next(
        line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
        if line.startswith("model name")))
    config = read_json(result["toolchain"])
    tools, env = config["tools"], dict(ENV, **config["environment"])
    require(config["schema"] == "ocore-original-runtime-toolchain-v1"
            and set(config["environment"]) <= {"PATH", "LD_LIBRARY_PATH"}, "wrong toolchain or environment")
    for role, name in [("cc", "clang"), ("lld", "ld.lld")]:
        require(pin(shutil.which(name, path=env["PATH"])) == tools[role], f"wrong {name} on PATH")
    result["git"] = pin(shutil.which("git", path=ENV["PATH"]))
    result["caller"] = pin(CALLER)
    result["helpers"] = [pin(p) for p in (__file__, musl.__file__, origins.__file__, linux.__file__, linux.linux.__file__,
                                          linux.hosted.__file__, check.__file__, linux.isa.__file__, linux.REGISTRY)]
    inputs = [result["toolchain"], result["caller"], *result["helpers"], result["git"], *tools.values()]
    for item in inputs:
        check.checked(item)
    result["sysroot"] = linux.linux.verify_sysroot(config)
    result["source"] = dict(path=str(source), revision=musl.MUSL_COMMIT)

    def check_source(suffix):
        def git(tag, *args):
            row = command(result, out, tag + suffix, [result["git"]["path"], "-C", source, *args], ENV)
            return data(row["stdout"])
        require(git("head", "rev-parse", "HEAD").decode().strip() == musl.MUSL_COMMIT
                and git("status", "status", "--porcelain", "--untracked-files=normal") == b"",
                "expected a clean musl checkout at the pinned commit")

    check_source("-before")
    catalog = command(result, out, "targets", [tools["ocorec"]["path"], "--list-targets"], env)
    actual = read_json(catalog["stdout"])
    registry = linux.isa.registry_catalog(data(pin(linux.REGISTRY)).decode())
    ids = linux.isa.validate_catalog(actual)
    targets = {r["id"]: r for r in actual["targets"]}
    # The two 32-bit source profiles have original-only probes, no O-core caller.
    # A registered target still requires its own route and caller oracle.
    diagnostic_only = {"i686", "armv7"}
    require(not linux.isa.catalog_differences(registry, actual)
            and ids == {r[0] for r in linux.ROUTES.values()}
            and diagnostic_only <= set(musl.PROFILES)
            and set(musl.PROFILES) - diagnostic_only == {r[1] for r in linux.ROUTES.values()},
            "missing target or caller oracle")
    for name, (key, arch, _) in linux.ROUTES.items():
        try:
            require(targets[key]["architecture"] == arch, "crossed caller target")
            run_lane(result, out, source, config, name, targets[key]["target"])
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    expected = {kind + "-" + case for kind in ("reference", "owned") for case in CASES}
    for left, right in itertools.combinations(linux.ROUTES, 2):
        a, b = (result["lanes"].get(k, {}).get("runs", {}) for k in (left, right))
        match = a == b and a.keys() == expected
        result["pairs"].append(dict(left=left, right=right, match=match))
        if not match:
            result["failures"].append(f"missing or differing results for {left} and {right}")
    if not result["failures"]:
        try:
            origins.reconcile(result, out)
        except Exception as error:
            result["failures"].append(f"CPP origins: {type(error).__name__}: {error}")
    check_source("-after")
    for item in inputs:
        check.checked(item)
    linux.linux.verify_sysroot(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, required=True)
    parser.add_argument("--source-checkout", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source_checkout.resolve(strict=True)
    out = args.output.resolve()
    require(not out.is_relative_to(source), "output must be outside the original source tree")
    out.mkdir(parents=True)
    result = dict(schema="ostadix.musl-jump-callers/v1", status="FAILED", toolchain=pin(args.tools),
                  commands=[], lanes={}, pairs=[], failures=[], provider_qualified=False,
                  provider_assembly_lowered=False, runtime_accepted=False, unwind_qualified=False,
                  native_execution_qualified=False, all_isa_identity_qualified=False)
    try:
        compare(result, out, source)
        if not result["failures"]:
            result["status"] = "CALLER_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "CALLER_MATCH")


if __name__ == "__main__":
    sys.exit(main())
