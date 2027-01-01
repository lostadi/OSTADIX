"""Compare original four-action errno builds with an inert pthread_sigmask.

Trusted local --jumps and matching --tools only. The recorder observes a
private Linux diagnostic, with QEMU user mode for both guest targets.
"""
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys

spec = importlib.util.spec_from_file_location("inputs", Path(__file__).with_name("check_cross_errno_inputs.py"))
inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inputs)
errno = inputs.errno
jump, p, trace = errno.jump, errno.p, errno.trace
checked, read, pin, require = jump.checked, jump.read, jump.pin, jump.require
PROBE = "ostadix.glibc-jump-cross-errno-probe/v1"


def dispatch(arch, image, tools):
    """Check the machine again at dispatch. No native fallback for guests."""
    require(arch in trace.ROUTES, "unknown execution target")
    path = checked(image)
    require(p.linux.hosted.executable(path, trace.ROUTES[arch]) == image, "changed executable")
    if arch == "x86_64":
        require(platform.machine() == arch, "wrong native host")
        return [str(path)]
    cpu = {"aarch64": "max", "riscv64": "rv64"}[arch]
    return [str(checked(tools["qemu_" + arch])), "-cpu", cpu, str(path)]


def layout(image, symbols, host):
    # Hosted GNU ld adds an ISA-needed entry after the CET feature.
    # The freestanding trace instead expects a one-entry note.
    raw, segments = trace.static_segments(checked(image), host=False)
    if host:
        property_bits = struct.pack("<4sIIII", b"GNU\0", 0xc0000002, 4, 3, 0)
        require(any(s[0] == 4 and property_bits in raw[s[2]:s[2]+s[5]] for s in segments),
                "missing host CET features")
    loads = [s for s in segments if s[0] == 1]
    require(all(s[1] in (4, 5, 6) and s[5] <= s[6] and s[2]+s[5] <= len(raw) for s in loads),
            "invalid load segment")
    tls = p.one(s for s in segments if s[0] == 7)
    require(tls[1] == 4 and tls[5] <= tls[6] and tls[2]+tls[5] <= len(raw), "invalid TLS segment")
    for name in (errno.NAMES[0], "__GI___pthread_sigmask"):
        entry = symbols[name]
        addr, size = int(entry[1], 16), int(entry[2])
        p.one(s for s in loads if s[1] == 5 and s[3] <= addr and addr + size <= s[3]+s[5])
    return tls[3]


def link_map(body, recorder, caller, provider, symbols, tls, sysroot):
    """Check LLD input contributions, allowing RV64 call relaxation."""
    require("libc.a(errno.o)" not in body and "libc.a(sigprocmask.o)" not in body, "substitute provider")
    files, support = {}, set()
    for line in body.splitlines():
        fields = line.split(None, 4)
        if len(fields) != 5 or ":(" not in fields[4]:
            continue
        name, section = fields[4].rsplit(":(", 1)
        if name == "<internal>":
            continue
        if name in (recorder, caller, provider):
            files.setdefault((name, section), []).append((int(fields[0], 16), int(fields[2], 16)))
        else:
            path = Path(name.split("(", 1)[0]).resolve(strict=True)
            require(path.is_relative_to(sysroot), "unexpected non-sysroot input")
            support.add(path)
    function = symbols[errno.NAMES[0]]
    require(support and files.get((caller, ".text)")) == [(int(function[1], 16), int(function[2]))]
            and files.get((provider, ".tbss)")) == [(tls + int(symbols["errno"][1], 16), 4)],
            "wrong signal or TLS contribution")
    base, size = p.one(files[(recorder, ".text)")])
    stub = symbols["__GI___pthread_sigmask"]
    addr = int(stub[1], 16)
    require(base <= addr and addr + int(stub[2]) <= base+size, "wrong inert provider")
    return [pin(path) for path in sorted(support)]


def guest(lane, key, arch, runner, config, tools):
    directory = runner.directory

    def command(label, argv):
        row = runner.command(argv, directory, label)
        require(row["status"] == 0 and row["stderr"]["bytes"] == 0, "failed " + label)
        return row["stdout"]

    emulator = "qemu_" + arch
    version = command("version", [tools[emulator], "--version"])
    lane["version"] = checked(version).read_text().splitlines()[0]
    require(lane["version"].startswith("qemu-" + arch + " version "), "wrong QEMU target")
    sdk = config["clang_targets"][key]
    cc = tools["cc_aarch64" if arch == "aarch64" else "cc"]
    common = [cc, "--target=" + arch + "-unknown-linux-gnu", "--sysroot=" + sdk["sysroot"],
              "--gcc-install-dir=" + sdk["gcc_install_dir"], "-pthread"]
    if arch == "riscv64":
        common.extend(["-march=rv64gc", "-mabi=lp64d"])
    obj = directory / "recorder.o"
    command("cc", [*common, "-O2", "-fno-builtin", "-std=c17", "-Wall", "-Wextra", "-Werror",
                   "-DTRACE_CROSS", "-c", errno.RECORDER, "-o", obj])
    lane["recorder_object"] = pin(obj)
    linker = tools["lld"].with_name("ld.lld")
    require(linker.resolve(strict=True) == tools["lld"], "wrong LLD")
    for provider, caller, redirect in itertools.product(errno.PRODUCERS, errno.PRODUCERS, (False, True)):
        label = f"{provider}-{caller}-" + ("redirect" if redirect else "direct")
        path, linkmap = directory / label, directory / (label + ".map")
        cells = [lane["recorder_object"], lane["objects"][caller][jump.SIGNAL], lane["objects"][provider][jump.ERRNO]]
        objects = [str(checked(cell)) for cell in cells]
        command("link-" + label, [*common, "-static", "-Wl,-z,noexecstack", "-Wl,-Map," + str(linkmap),
                "--ld-path=" + str(linker), "-o", path, *objects, *(["-Wl,--wrap=__libc_errno"] if redirect else [])])
        row = lane["images"][label] = dict(image=p.linux.hosted.executable(path, trace.ROUTES[arch]),
                                             link_map=pin(linkmap), provider=provider, caller=caller, redirected=redirect)
        table = p.elf_table(runner, "elf-" + label, path, "-lsn")
        symbols = row["symbols"] = errno.linked(table, "DEFAULT" if caller == "gcc" else "HIDDEN", redirect,
                                                lld_guest=True)
        tls = layout(row["image"], symbols, False)
        support = link_map(linkmap.read_text(), *objects, symbols, tls, Path(sdk["sysroot"]))
        require(lane.setdefault("host_support", support) == support, "changed guest link files")


def recheck(report):
    helpers = [report["tools"], report["jumps"], *report["helpers"], *report["tool_pins"].values()]
    for item in helpers:
        checked(item)
    p.linux.linux.verify_sysroot(read(report["tools"]))
    inputs.held(read(report["jumps"]), report["tools"], checked(report["jumps"]).parent)
    for lane in report["lanes"].values():
        p.gcc.recheck_logs(lane["commands"])
        for item in (lane["recorder_object"], *lane["host_support"]):
            checked(item)
        for group in lane["objects"].values():
            for item in group.values():
                checked(item)
        for row in lane["images"].values():
            for field in ("image", "link_map", "output"):
                if field in row:
                    checked(row[field])


def observe(report, directory):
    source = read(report["jumps"])
    trace.require_profile(source, PROBE)
    require((platform.system(), platform.machine(), struct.calcsize("P")) == ("Linux", "x86_64", 8)
            and sys.byteorder == "little", "requires native x86-64 Linux")
    root = checked(report["jumps"]).parent
    selected = inputs.held(source, report["tools"], root)
    config = read(report["tools"])
    p.linux.linux.verify_sysroot(config)
    report["platform"] = platform.platform()
    report["cpu"] = next(s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                         if s.startswith("model name"))
    report["helpers"] = list(map(pin, [__file__, inputs.__file__, errno.__file__, errno.RECORDER,
                                        trace.__file__, jump.__file__, jump.HELPER, p.__file__, p.gcc.__file__,
                                        jump.inputs.__file__, p.comparison.__file__,
                                        p.linux.linux.ROOT / "scripts/ocore_runtime_capture.py",
                                        jump.HELPER.with_name("check_atexit_handle.py"),
                                        jump.HELPER.with_name("object_bindings.py"),
                                        p.linux.__file__, p.linux.linux.__file__, p.linux.hosted.__file__,
                                        p.imp.__file__, p.READELF, "/usr/bin/bwrap", sys.executable]))
    tools = report["tool_pins"] = {k: config["tools"][k] for k in
            ("cc", "cc_aarch64", "lld", "qemu_aarch64", "qemu_riscv64", "ocorec", "olangc", "llvm_library")}
    tools["bfd"] = pin("/usr/bin/ld.bfd")
    paths = {name: checked(item) for name, item in tools.items()}
    for key, (_, arch, machine) in p.linux.ROUTES.items():
        target = directory / key
        target.mkdir()
        host = arch == "x86_64"
        lane = report["lanes"][key] = dict(arch=arch, machine=machine, runner="native" if host else "QEMU user",
                                          commands=[], images={}, status="FAILED")
        runner = p.imp.Replay(lane, target, config, None)
        lane["environment"] = runner.environment
        try:
            pairs = inputs.paired(source["lanes"][key], root / key, arch, selected[key], runner)
            lane["objects"] = {s: dict(zip(jump.inventory.WITH_ERRNO, pair, strict=True)) for s, pair in pairs.items()}
            if host:
                lane["linker"] = tools["bfd"]
                errno.build(lane, target, runner, lane["objects"])
                for row in lane["images"].values():
                    layout(row["image"], row["symbols"], True)
            else:
                lane["linker"] = tools["lld"]
                guest(lane, key, arch, runner, config, paths)
            require(len(lane["images"]) == 18, "incomplete links")
            lane["status"] = "LINKED"
        except Exception as exc:
            report["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    if report["failures"]:
        return
    recheck(report)
    baseline = {}
    for key, lane in report["lanes"].items():
        target = directory / key
        for label, row in lane["images"].items():
            try:
                row.update(argv=dispatch(lane["arch"], row["image"], tools), cwd=str(target))
                result = subprocess.run(row["argv"], cwd=target, env=lane["environment"],
                                        capture_output=True, timeout=20)
                output = target / (label + ".bin")
                output.write_bytes(result.stdout)
                row.update(output=pin(output), status=result.returncode, stderr_hex=result.stderr.hex())
                require(not result.returncode and not result.stderr, "failed observer")
                row.update(errno.verify_trace(result.stdout, row["redirected"]))
                require(result.stdout == baseline.setdefault(row["redirected"], result.stdout),
                        "mismatched producer or target")
            except Exception as exc:
                lane["status"] = "FAILED"
                report["failures"].append(f"{key}/{label}: {type(exc).__name__}: {exc}")
        if lane["status"] == "LINKED":
            lane["status"] = "MATCHED"
    recheck(report)
    if not report["failures"]:
        rows = [row for lane in report["lanes"].values() for row in lane["images"].values()]
        report.update(status="MATCHED", diagnostic_links=len(rows), observations=sum(r["records"] for r in rows),
                      changed_records=sum(r["differences_from_ordinary"] for r in rows))


def run(args):
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    report = dict(schema="ostadix.glibc-cross-errno-traces/v1", status="FAILED", commands=[], failures=[], lanes={},
                  scope="Manual static links on x86-64 Linux and QEMU user guests with an inert pthread_sigmask. "
                        "No signal handling, TLS lifecycle, provider, runtime or all-ISA qualification.",
                  runtime_link_performed=False, **{k: v for k, v in jump.LIMITS.items() if k != "link_performed"})
    try:
        report.update(jumps=pin(args.jumps), tools=pin(args.tools))
        observe(report, directory)
    except Exception as exc:
        report["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "traces.json"
    path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(result=pin(path), status=report["status"], failures=report["failures"])))
    return 0 if report["status"] == "MATCHED" else 1
