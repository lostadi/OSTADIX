#!/usr/bin/env python3
"""Boot ordinary Linux guests to compare the exact held pthread_sigmask images.

Trusted local inputs only. Keep the glibc-pthread-sigmask-trace output
and source reports intact. Use kernels.json from build_sigmask_kernels.py.
Supply qemu-system-aarch64, qemu-system-riscv64 and a RISC-V generic
OpenSBI fw_dynamic.bin. Requires Clang/LLD on PATH. No guest networking,
shared folders or host disks. Each guest writes to a new private raw file.
Exit 0 compares this bounded guest profile only. The earlier user-mode
profile, provider requirements and runtime acceptance remain separate.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


build = load("build_sigmask_kernels")
mask = load("check_glibc_pthread_sigmask")
inputs = mask.hold.load("check_pthread_sigmask_inputs")
pin, checked, read = mask.pin, mask.checked, mask.read
require, expect = mask.require, mask.jump.expect
INIT = Path(__file__).with_name("glibc_sigmask_init.c")
SLOT, SIZE = 393216, 16 << 20
MAGIC = 0x4F53544755455354
NATIVE = "x86_64-sysv"


def digest(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def archive(init, programs):
    """Deterministic uncompressed newc with only /init, its inputs and console."""
    payload = bytearray()

    def add(number, path, mode, data=b"", major=0, minor=0):
        name = path.encode("ascii") + b"\0"
        header = (number, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name), 0)
        payload.extend(("070701" + "".join(f"{x:08x}" for x in header)).encode() + name)
        payload.extend(bytes(-len(payload) % 4))
        payload.extend(data)
        payload.extend(bytes(-len(payload) % 4))

    add(1, "dev", 0o040755)
    add(2, "dev/console", 0o020600, major=5, minor=1)
    add(3, "init", 0o100755, init)
    for i, program in enumerate(programs):
        add(i + 4, f"p{i:02}", 0o100555, program)
    add(0, "TRAILER!!!", 0)
    return bytes(payload) + bytes(-len(payload) % 512)


def raw_results(data, count):
    """Reject stale, missing, reordered, truncated and failed child runs."""
    end = count * 2 * SLOT
    require(count in (6, 12) and len(data) == SIZE and data.count(0, end) == SIZE - end,
            "bad result disk extent")
    rows = []
    for i in range(count * 2):
        slot = memoryview(data)[i * SLOT:(i + 1) * SLOT]
        length = 8 * len(mask.PROBES) if i % 2 == 0 else mask.BASELINES * mask.ROW
        require(struct.unpack_from("<6Q", slot) == (MAGIC, i // 2, 1 - i % 2, 0, length, 0),
                f"unexpected child {i} header, status or extent")
        require(not any(slot[48 + length:]), f"unexpected child {i} padding")
        rows.append(bytes(slot[48:48 + length]))
    return list(zip(rows[::2], rows[1::2], strict=True))


def compare_guest(key, labels, disk, native, directory, lane):
    arch = mask.p.linux.ROUTES[key][1]
    require(labels == list(mask.hold.matrix(arch)), "missing, reordered or crossed guest images")
    rows = raw_results(disk, len(labels))
    lane["observations"] = {}
    for label, streams in zip(labels, rows, strict=True):
        records = []
        for mode, data in zip((1, 0), streams, strict=True):
            path = directory / f"{label}-{mode}.bin"
            path.write_bytes(data)
            records.append(dict(mode=mode, output=pin(path)))
        comparison = mask.compare(*streams, arch)
        lane["observations"][label] = dict(records=records, comparison=comparison, matches_native=streams == native)
    if not all(row["matches_native"] and not any(row["comparison"].values())
               for row in lane["observations"].values()):
        lane["status"] = "PROFILE_CONFLICT"
        raise ValueError("guest differs from Linux or original native outputs")
    return rows[0]


def journal(report, key, folder, original):
    """Validate saved argv as data. Never dispatch a command from the trace."""
    lane = report["lanes"][key]
    arch = lane["arch"]
    config = read(report["tools"])
    roles = ("cc", "lld", "llvm_library", "ocorec", "olangc", "qemu_aarch64", "qemu_riscv64")
    expect(report, commands=[], tool_pins={role: config["tools"][role] for role in roles})
    tools = {role: config["tools"][role] for role in roles[:2]}
    if key != NATIVE:
        tools["qemu"] = config["tools"]["qemu_" + arch]
    assembler = checked(original["gcc_tools"]["assembler"])
    tools["bfd"] = pin(assembler.with_name(arch + "-linux-gnu-ld.bfd"))
    environment = mask.p.imp.Replay({}, folder, config, None).environment
    expect(lane, runner="native" if key == NATIVE else "QEMU user", tool_pins=tools,
           environment=environment, cases=pin(folder / "grid.bin"))
    wrapper = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
               "--bind", folder, folder, "--unshare-net", "--chdir", folder, "--"]
    commands = iter(lane["commands"])

    def step(name, argv, gnu=False):
        env = environment
        if gnu and key != NATIVE:
            sdk = assembler.parent.parent / "lib/x86_64-linux-gnu"
            env = dict(env, LD_LIBRARY_PATH=str(sdk))
        stdout, stderr = (pin(folder / (name + ext)) for ext in (".stdout", ".stderr"))
        row = next(commands, None)
        require(row is not None and stderr["bytes"] == 0, "missing or failed " + name)
        expect(row, status=0, exit_code=0, cwd=str(folder), environment=env, stdout=stdout, stderr=stderr,
               argv=list(map(str, [*wrapper, *argv])))
        return checked(stdout)

    for name in mask.PRODUCERS:
        step("pthread-sigmask-symbols-" + name, [mask.p.READELF, "-W", "-s", checked(lane["objects"][name])])
    versions = {}
    for name, artifact in tools.items():
        flags = ["-flavor", "gnu"] if name == "lld" else []
        output = step(name + "-version", [checked(artifact), *flags, "--version"], name == "bfd")
        versions[name] = output.read_text().splitlines()[0]
    expect(lane, versions=versions)
    flags = {"x86_64": ["-fcf-protection=full"], "aarch64": [], "riscv64": ["-march=rv64gc", "-mabi=lp64d"]}
    observers = []
    for fixture in ("glibc_pthread_sigmask_observe.S", "glibc_pthread_sigmask_trace.c"):
        source, = [checked(v) for v in report["helpers"] if Path(v["path"]).name == fixture]
        obj = folder / (fixture + ".o")
        step("compile-" + fixture, [checked(tools["cc"]), "--target=" + arch + "-unknown-linux-gnu", *flags[arch],
                                   "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic", "-nostdlib",
                                   "-O2", "-fno-vectorize", "-fno-slp-vectorize", "-g0", "-Wall", "-Wextra", "-Werror",
                                   "-DBASELINES=" + str(mask.BASELINES), "-c", source, "-o", obj])
        observers.append(pin(obj))
    expect(lane, observers=observers)
    for label, (producer, linker, mode) in mask.hold.matrix(arch).items():
        step("link-" + label, [checked(tools[linker]), *(["-flavor", "gnu"] if linker == "lld" else []),
                               "--no-undefined", "-static", "-z", "noexecstack", *([] if key == NATIVE else ["--" + mode]),
                               "-e", "_start", *map(checked, observers), checked(lane["objects"][producer]), "-o",
                               folder / label], linker == "bfd")
        step("elf-" + label, [mask.p.READELF, "-W", "-s", folder / label])
    require(next(commands, None) is None, "extra image command")


def previous(report, directory):
    """Reconcile the unchanged user-mode evidence and original input receipts."""
    expect(report, schema="ostadix.glibc-pthread-sigmask-traces/v1", failures=[], diagnostic_links=24,
           child_runs=48, records=24 * mask.BASELINES, raw_syscall_records=24 * len(mask.PROBES),
           same_target_bytes_match=True, selected_units_readmitted=False, stack_guard_provider_qualified=False,
           failure_handler_qualified=False, runtime_link_performed=False,
           **{k: v for k, v in mask.jump.LIMITS.items() if k != "link_performed"})
    mask.hold.recheck(report, inputs, "pthread_sigmask")
    # compare_all recomputes per-lane results in place. Preserve any disagreement.
    original_lanes = mask.jump.exact(report["lanes"])
    pairs = mask.compare_all(report["lanes"])
    require(mask.jump.exact(report["lanes"]) == original_lanes, "changed user-mode comparison")
    conflict = any(lane["status"] == "PROFILE_CONFLICT" for lane in report["lanes"].values())
    blockers = ["Both raw and glibc observations differ across targets on signals 61 through 64."] if conflict else []
    expect(report, pairs=pairs, blockers=blockers, cross_target_bytes_match=not conflict,
           status="BLOCKED" if conflict else "MATCHED")
    saved = [Path(v["path"]).name for v in report["helpers"]]
    require(len(saved) == len(set(saved)) and {"glibc_pthread_sigmask_trace.c", "glibc_pthread_sigmask_observe.S",
            "glibc_sighold_observe.S", "check_glibc_pthread_sigmask.py", "check_glibc_sighold.py",
            "check_pthread_sigmask_inputs.py"} <= set(saved), "missing or duplicate observer helper")
    source = read(report["pthread_sigmask"])
    programs = {}
    for key, (_, arch, machine) in mask.p.linux.ROUTES.items():
        lane, original = report["lanes"][key], source["lanes"][key]
        journal(report, key, directory / key, original)
        unit = original["units"][inputs.NAME]
        expect(lane, arch=arch, machine=machine, objects=inputs.shared.objects(unit, original["gcc"][inputs.NAME]))
        require(checked(lane["cases"]).read_bytes() == mask.grid(), "changed original workload")
        programs[key] = {}
        for label, (producer, linker, relaxation) in mask.hold.matrix(arch).items():
            image = lane["images"][label]
            file = directory / key / label
            expect(image, image=mask.p.linux.hosted.executable(file, machine))
            command = [mask.p.READELF, "-W", "-s", file]
            table = subprocess.run(command, check=True, capture_output=True, text=True, env={"LC_ALL": "C"})
            require(not table.stderr, "unexpected symbol diagnostics")
            proof = mask.linked(arch, file, table.stdout, checked(lane["objects"][producer]).read_bytes(),
                                producer, relaxation == "relax", linker=linker)
            expect(image, entries=proof)
            for mode, run in zip((1, 0), image["runs"], strict=True):
                expect(run, output=pin(file.with_name(f"{label}-{mode}.bin")), cwd=str(directory / key),
                       argv=[*mask.hold.dispatch(lane, label, program="pthread_sigmask"), str(mode)])
            programs[key][label] = checked(image["image"]).read_bytes()
    original = report["lanes"][NATIVE]["images"]["gcc-bfd-no-relax"]["runs"]
    native = tuple(checked(run["output"]).read_bytes() for run in original)
    require(not any(mask.compare(*native, "x86_64").values()), "native reference differs from Linux")
    return programs, native


def kernel_commands(root, archive):
    yield "llvm", ["clang", "--version"]
    yield "extract", ["tar", "--no-same-owner", "-xzf", archive]
    source = root / "linux-7.0"
    for arch, (_, features) in build.LANES.items():
        obj = root / arch
        make = ["make", "-C", source, f"O={obj}", f"ARCH={arch}", "LLVM=1", "LLVM_IAS=1", "-j2"]
        yield arch + "-tiny", [*make, "tinyconfig"]
        options = [s for name in build.BASE + features.split() for s in ("--enable", name)]
        yield arch + "-config", [source / "scripts/config", "--file", obj / ".config", *options,
                                 "--disable", "NET", "--disable", "MODULES",
                                 "--set-str", "LOCALVERSION", "-ostadix-sigmask"]
        yield arch + "-resolve", [*make, "olddefconfig"]
        yield arch + "-build", [*make, "Image"]


def kernel_files(manifest, root, arch, archive):
    expect(manifest, schema="ostadix.glibc-sigmask-kernels/v1", status="BUILT", failures=[],
           builder=build.pin(Path(build.__file__)))
    expect(manifest["source"], bytes=254937830, sha256=build.ARCHIVE_SHA256)
    expect(manifest, source=build.pin(archive))
    tools = {}
    for name in build.TOOLS:
        path = shutil.which(name)
        require(path is not None, "missing " + name)
        tools[name] = build.pin(Path(path))
    expect(manifest, tools=tools)
    for (name, argv), row in zip(kernel_commands(root, archive), manifest["commands"], strict=True):
        expect(row, status=0, name=name, argv=list(map(str, argv)), log=name + ".log",
               output=build.pin(root / (name + ".log")))
    require(manifest["kernels"].keys() == {v[0] for v in build.LANES.values()}, "incomplete guest kernels")
    key = build.LANES[arch][0]
    path = root / arch
    kernel, config = path / "arch" / arch / "boot/Image", path / ".config"
    expect(manifest["kernels"][key], image=build.pin(kernel), config=build.pin(config))
    build.configuration(config, arch)
    return kernel


def command(lane, directory, args, label):
    cmd = list(map(str, args))
    info = dict(argv=cmd, cwd=str(directory), name=label)
    lane["commands"].append(info)
    env = dict(PATH=os.environ["PATH"], HOME=str(directory), TMPDIR=str(directory), LC_ALL="C", TZ="UTC")
    out, err = (directory / (label + ext) for ext in (".stdout", ".stderr"))
    with out.open("xb") as stdout, err.open("xb") as stderr:
        try:
            child = subprocess.run(cmd, cwd=directory, env=env, stdin=subprocess.DEVNULL,
                                   stdout=stdout, stderr=stderr, timeout=120)
            info.update(status=child.returncode)
        finally:
            info.update(stdout=pin(out), stderr=pin(err))
    require(child.returncode == 0, f"failed {label}, see {directory}")
    return out.read_bytes()


def init_abi(arch, image, attrs):
    # Only the generated guest /init uses this toolchain. The original test
    # executables retain their own production ABI and exact bytes.
    machine, flags = {"arm64": (183, 0), "riscv": (243, 5)}[arch]
    require(len(image) >= 64 and image[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HH", image, 16) == (2, machine)
            and struct.unpack_from("<I", image, 48)[0] == flags, "wrong /init ELF ABI")
    if arch == "riscv":
        # Reject distro defaults such as V even with matching LP64D ELF flags.
        tags = [line.split("Value: ", 1)[1] for line in attrs.splitlines() if "Value: rv" in line]
        require(len(tags) == 1, "missing or ambiguous /init architecture")
        ext = [re.sub(r"[0-9]+p[0-9]+$", "", part) for part in tags[0].split("_")]
        require(ext[:6] == ["rv64i", "m", "a", "f", "d", "c"] and set(ext[6:]) <= {
            "zicsr", "zifencei", "zmmul", "zaamo", "zalrsc", "zca", "zcd"
        }, "unexpected /init ISA extension")


def boot(arch, manifest, program, native, tools, folder, lane):
    key = build.LANES[arch][0]
    isa, cpu, console = ("aarch64", "max", "ttyAMA0") if arch == "arm64" else ("riscv64", "rv64", "ttyS0")
    kernels = read(manifest)
    kernel = kernel_files(kernels, checked(manifest).parent, arch, checked(tools["linux"]))
    qemu = checked(tools[isa])
    version = command(lane, folder, [qemu, "--version"], "version").decode().splitlines()[0]
    lane.update(kernel=pin(kernel), qemu=version, cpu=cpu, machine="virt", input_order=list(program),
                images={label: digest(data) for label, data in program.items()})
    flags = ["-march=rv64gc", "-mabi=lp64d"] if arch == "riscv" else ["-march=armv8-a"]
    command(lane, folder, [checked(tools["clang"]), "--target=" + isa + "-linux-gnu",
                           *flags, "-O2", "-ffreestanding", "-nostdlib", "-c",
                           "-Wall", "-Wextra", "-Werror", "-DIMAGES=" + str(len(program)), INIT, "-o", "init.o"], "init-compile")
    command(lane, folder, [checked(tools["lld"]), "-flavor", "gnu", "--no-relax", "-static",
                           "-o", "init", "init.o"], "init-link")
    lane["init"] = pin(folder / "init")
    attrs = command(lane, folder, [checked(tools["readelf"]), "-A", "init"], "init-attributes")
    init = checked(lane["init"]).read_bytes()
    init_abi(arch, init, attrs.decode("ascii"))
    initrd = folder / "init.cpio"
    initrd.write_bytes(archive(init, program.values()))
    lane["initramfs"] = pin(initrd)
    disk = folder / "result.raw"
    with disk.open("xb") as raw:
        raw.truncate(SIZE)
    firmware = ["-bios", checked(tools["opensbi"])] if arch == "riscv" else []
    log = command(lane, folder, [
        qemu, "-no-user-config", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio",
        "-no-reboot", "-nic", "none", "-M", "virt", "-accel", "tcg,thread=single", "-cpu", cpu,
        "-smp", "1", "-m", "384M", *firmware, "-kernel", kernel, "-initrd", "init.cpio",
        "-append", f"console={console} rdinit=/init panic=1",
        "-drive", "if=none,id=output,format=raw,file=result.raw", "-device", "virtio-blk-device,drive=output"
    ], "boot")
    lane["disk"] = pin(disk)
    require(log.count(b"OSTADIX guest start") == log.count(b"OSTADIX guest complete") == 1
            and log.index(b"OSTADIX guest start") < log.index(b"OSTADIX guest complete")
            and b"OSTADIX guest error" not in log and b"Kernel panic" not in log, "incomplete Linux guest")
    result = compare_guest(key, list(program), checked(lane["disk"]).read_bytes(), native, folder, lane)
    for name in ("kernel", "init", "initramfs", "disk"):
        checked(lane[name])
    for row in lane["commands"]:
        checked(row["stdout"])
        checked(row["stderr"])
    for item in lane["observations"].values():
        for record in item["records"]:
            checked(record["output"])
    lane["status"] = "MATCHED"
    return result


def run(args, root, report):
    require(sys.platform == "linux", "requires Linux")
    keys = {"aarch64": args.qemu_aarch64, "riscv64": args.qemu_riscv64, "opensbi": args.opensbi, "linux": args.linux_archive}
    for role, binary in (("clang", "clang"), ("lld", "ld.lld"), ("readelf", "llvm-readelf")):
        found = shutil.which(binary)
        require(found, f"missing {binary}")
        keys[role] = Path(found)
    tools = report["tools"] = {key: pin(value) for key, value in keys.items()}
    expect(tools["opensbi"], sha256="b296d711ecb879489689109c0fd7e0698b5b9550725b4e50fac456bbd3ecbcdf")
    report.update(kernels=pin(args.kernels), traces=pin(args.traces),
                  helpers=[pin(f) for f in (__file__, INIT, build.__file__, mask.__file__, mask.p.READELF)])
    original = read(report["traces"])
    directory = checked(report["traces"]).parent
    programs, native = previous(original, directory)
    report.update(user_mode_status=original["status"], user_mode_pairs=original["pairs"],
                  native_reference=[digest(raw) for raw in native])
    streams = {NATIVE: native}
    for arch, (key, _) in build.LANES.items():
        lane = report["lanes"][key] = dict(status="FAILED", commands=[])
        try:
            folder = root / key
            folder.mkdir()
            streams[key] = boot(arch, report["kernels"], programs[key], native, tools, folder, lane)
        except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError) as error:
            report["failures"].append(f"{key}: {error}")
    for item in (*tools.values(), *report["helpers"], report["kernels"], report["traces"]):
        checked(item)
    for arch in build.LANES:
        kernel_files(read(report["kernels"]), checked(report["kernels"]).parent, arch, checked(tools["linux"]))
    require(previous(read(report["traces"]), directory) == (programs, native), "changed original observations")
    if not report["failures"]:
        require(streams.keys() == mask.p.linux.ROUTES.keys(), "incomplete system profile")
        pairs = [dict(first=a, second=b, raw_equal=streams[a][0] == streams[b][0],
                      pthread_sigmask_equal=streams[a][1] == streams[b][1])
                 for i, a in enumerate(streams) for b in list(streams)[i+1:]]
        require(len(pairs) == 3 and all(p["raw_equal"] and p["pthread_sigmask_equal"] for p in pairs),
                "system-mode comparison failed")
        count = sum(len(lane["observations"]) for lane in report["lanes"].values())
        require(count == 18, "incomplete guest observation count")
        report.update(status="MATCHED", pairs=pairs, guest_images=count, guest_children=2 * count,
                      guest_raw_records=count * len(mask.PROBES), guest_wrapper_records=count * mask.BASELINES)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("traces", "kernels", "linux-archive", "opensbi", "qemu-aarch64", "qemu-riscv64", "output"):
        parser.add_argument("--" + flag, required=True, type=Path)
    args = parser.parse_args()
    try:
        args.output.mkdir(parents=True, mode=0o700)
    except OSError as error:
        parser.error(f"choose an unused output directory ({error})")
    report = dict(schema="ostadix.glibc-pthread-sigmask-system/v1", status="FAILED", failures=[], lanes={},
                  scope="Linux system guests compared to the retained native x86-64 result. "
                        "No signal delivery, production guard, runtime or QEMU user-mode qualification.",
                  selected_units_readmitted=False, provider_qualified=False, runtime_accepted=False,
                  all_isa_identity_qualified=False, native_execution_qualified=False)
    try:
        run(args, args.output.resolve(strict=True), report)
    except Exception as error:
        report["failures"].append(f"{type(error).__name__}: {error}")
    path = args.output / "system.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"])))
    return 0 if report["status"] == "MATCHED" else 1


if __name__ == "__main__":
    sys.exit(main())
