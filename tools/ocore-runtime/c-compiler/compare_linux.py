#!/usr/bin/env python3
"""Compare trusted local chibicc builds on x86-64 Linux and QEMU user mode.

Runs each original compiler and its diagnostic counterpart in cc1 mode over
every original implementation and test translation unit. The generated x86-64
assembly is compared as data. No generated program is executed here.
"""
import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys


def helper(name, folder=Path(__file__).parent):
    spec = importlib.util.spec_from_file_location(name, folder / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hosted = helper("compare_hosted")
linux = helper("prepare_linux_tools")
isa = helper("isa_coverage", hosted.ACCEPTANCE)
REGISTRY = linux.ROOT / "crates/ostadix-api/src/ocore/common.rs"
check = hosted.check
pin = check.artifact
require = check.require
ROUTES = {
    "x86_64-sysv": ("x86_64", "x86_64", 62),
    "aarch64-aapcs64": ("aarch64", "aarch64", 183),
    "riscv64-lp64d": ("rv64gc", "riscv64", 243),
}

# ELF e_machine -> R_X86_64_COPY, R_AARCH64_COPY, R_RISCV_COPY.
COPY_TYPES = {62: 5, 183: 1024, 243: 4}
DYNAMIC_TAGS = {2: "PLTRELSZ", 5: "STRTAB", 6: "SYMTAB", 7: "RELA", 8: "RELASZ",
                9: "RELAENT", 10: "STRSZ", 11: "SYMENT", 20: "PLTREL", 23: "JMPREL",
                0x6ffffff0: "VERSYM", 0x6ffffffb: "FLAGS_1"}


def copy_relocations(binary, machine):
    """Read the loader's RELA tables from the exact pinned ELF64 Linux PIE."""
    identity, data = check.pinned_isa_buffer(binary)
    require(identity == binary and machine in COPY_TYPES and len(data) >= 64
            and data[:7] == b"\x7fELF\x02\x01\x01"
            and struct.unpack_from("<HHI", data, 16) == (3, machine, 1),
            "expected a pinned ELF64 PIE for the selected machine")
    phoff, = struct.unpack_from("<Q", data, 32)
    ehsize, stride, count = struct.unpack_from("<HHH", data, 52)
    require(ehsize == 64 and stride == 56 and 0 < count < 65535
            and phoff >= ehsize and phoff + stride * count <= len(data),
            "invalid ELF program header table")
    loads, dynamic = [], []
    for index in range(count):
        kind, flags, offset, address, _, size, memory, _ = struct.unpack_from(
            "<II6Q", data, phoff + index * stride)
        if kind in (1, 2):  # PT_LOAD and PT_DYNAMIC
            require(size <= memory and offset + size <= len(data), "truncated ELF segment")
            if kind == 1:
                loads.append((address, offset, size, memory, flags))
            else:
                dynamic.append((address, offset, size))

    def mapped(address, size):
        # Dynamic pointers are virtual addresses. Do not accept a section name
        # or a zero-filled tail as evidence for file-backed loader metadata.
        offsets = [offset + address - base for base, offset, length, _, _ in loads
                   if base <= address and address + size <= base + length]
        require(size > 0 and len(offsets) == 1, "unmapped or ambiguous ELF dynamic data")
        return offsets[0]

    require(len(dynamic) == 1, "expected exactly one ELF dynamic segment")
    address, offset, size = dynamic[0]
    require(size % 16 == 0 and mapped(address, size) == offset, "invalid ELF dynamic segment")
    tags = {}
    # Only the standard RELA layout is admitted for this hosted profile.
    for cursor in range(offset, offset + size, 16):
        tag, value = struct.unpack_from("<QQ", data, cursor)
        if tag == 0:  # DT_NULL
            break
        # REL, RELR and packed Android tables require separate profiles.
        require(tag not in (17, 18, 19, 35, 36, 37, 0x6000000f, 0x60000011),
                "unsupported ELF dynamic relocation layout")
        if tag in DYNAMIC_TAGS:
            key = DYNAMIC_TAGS[tag]
            require(key not in tags, "duplicate ELF dynamic tag")
            tags[key] = value
    else:
        raise check.Unmet("unterminated ELF dynamic segment")
    # DF_1_PIE, DT_RELAENT, DT_SYMENT, DT_PLTREL == DT_RELA.
    require(tags.get("FLAGS_1", 0) & 0x08000000 and tags.get("RELAENT") == tags.get("SYMENT") == 24
            and tags.get("PLTREL") == 7 and set(DYNAMIC_TAGS.values()) - {"VERSYM"} <= tags.keys(),
            "missing or unsupported PIE relocation metadata")
    strings = mapped(tags["STRTAB"], tags["STRSZ"])
    symbols = tags["SYMTAB"]
    mapped(symbols, 24)
    records = []
    for pointer, length in (("RELA", "RELASZ"), ("JMPREL", "PLTRELSZ")):
        start = mapped(tags[pointer], tags[length])
        require(tags[length] % 24 == 0, "partial ELF64 RELA record")
        for ordinal in range(tags[length] // 24):
            target, info, addend = struct.unpack_from("<QQq", data, start + ordinal * 24)
            if info & 0xffffffff != COPY_TYPES[machine]:
                continue
            index = info >> 32
            symbol = mapped(symbols + index * 24, 24)
            name, st_info, st_other, section, value, size = struct.unpack_from("<IBBHQQ", data, symbol)
            end = data.find(b"\0", strings + name, strings + tags["STRSZ"])
            require(index and name and end > strings + name and section and value == target and size
                    and any(flags & 2 and base <= target and target + size <= base + memory
                            for base, _, _, memory, flags in loads), "invalid dynamic COPY symbol")
            version = None
            if "VERSYM" in tags:  # Raw DT_VERSYM index, local to this ELF.
                version, = struct.unpack_from("<H", data, mapped(tags["VERSYM"] + 2 * index, 2))
            records.append({"table": "DT_" + pointer, "ordinal": ordinal,
                            "offset": target, "info": info, "type": info & 0xffffffff,
                            "addend": addend, "symbol_index": index, "symbol": data[strings + name:end].decode(),
                            "size": size, "st_info": st_info, "st_other": st_other, "versym": version})
    return records


def record_copy_relocations(result, name):
    lane = result["lanes"][name]
    machine = ROUTES[name][2]
    reference = copy_relocations(lane["inputs"]["reference"], machine)
    diagnostic = copy_relocations(lane["binary"], machine)
    # File-local addresses and symbol indices cannot establish semantic identity.
    # Preserve both ordered tables. These upstream links should have no COPY.
    status = "NO_COPY"
    if reference or diagnostic:
        status = "REVIEW_REQUIRED" if reference and diagnostic else "MISMATCH"
        result["failures"].append(f"{name}: dynamic COPY relocations {status}")
    lane["copy_relocations"] = {"reference": reference, "diagnostic": diagnostic, "status": status}


def check_catalog(report, profile):
    coverage = report["isa_coverage"]
    compiler = report["tools_before"]["ocorec"]
    command = coverage["catalog_command"]
    argv = [compiler["path"], "--list-targets"]
    producers = [row for row in report["commands"] if row["argv"] == argv]
    require(coverage["compiler"] == compiler and check.exact_json(producers) == check.exact_json([command])
            and command["argv"] == argv and type(command["exit_code"]) is int
            and command["exit_code"] == 0 and not command.get("timed_out")
            and coverage["catalog"] == command["stdout"], "invalid compiler catalog invocation")
    retained = report["isa_inputs_before"]
    for item in (pin(isa.__file__), coverage["source_registry"], command["stdout"], command["stderr"]):
        require(retained.get(item["path"]) == item, "catalog input is not bound to the original report")
    registry, data = check.pinned_isa_buffer(coverage["source_registry"])
    require(registry["path"] == str(REGISTRY), "unexpected canonical source registry")
    source = isa.registry_catalog(data.decode("utf-8"))
    catalog = hosted.read_json(coverage["catalog"])
    ids = sorted(isa.validate_catalog(catalog))
    require(coverage["source_catalog_observed"] is True and coverage["catalog_observed"] is True
            and coverage["source_catalog"] == source and not isa.catalog_differences(source, catalog)
            and coverage["catalog_differences"] == {} and coverage["catalogs_match"] is True
            and coverage["source_isa_ids"] == coverage["implemented_isa_ids"] == ids,
            "compiler and canonical source registry differ")
    expected = {(isa, arch, arch + "-unknown-none") for isa, arch, _ in ROUTES.values()}
    observed = {(row["id"], row["architecture"], row["target"]) for row in catalog["targets"]}
    require(observed == expected,
            "compiler or source registry has an uncovered backend")
    targets = {row["id"]: row for row in profile["targets"]}
    require(len(targets) == len(profile["targets"]) and targets.keys() == ROUTES.keys()
            and all(targets[name]["target"] == arch + "-unknown-none"
                    and hosted.MACHINES[name] == machine
                    for name, (_, arch, machine) in ROUTES.items()),
            "missing or unexpected compiler target profile")
    return targets


def command(result, directory, name, argv, cwd, env):
    log = {"argv": list(map(str, argv)), "cwd": str(cwd), "environment": env}
    result["commands"].append(log)
    stdout, stderr = [directory / (name + suffix) for suffix in (".stdout", ".stderr")]
    with stdout.open("xb") as out, stderr.open("xb") as err:
        log["status"] = subprocess.run(argv, env=env, cwd=cwd, stdout=out, stderr=err).returncode
    log.update(stdout=pin(stdout), stderr=pin(stderr))
    return log


def qemu_prefix(arch, emulator, loader, clock, riscv_cpu):
    # The QEMU default may include V and Zcb, even for a -march=rv64gc build.
    # Select a model explicitly and never retry a failed run on a wider CPU.
    require(arch in {"aarch64", "riscv64"}, "no guarded emulator route")
    require(riscv_cpu in {"rv64", "max"}, "unknown RISC-V CPU")
    cpu = ["-cpu", riscv_cpu] if arch == "riscv64" else []
    return [emulator, *cpu, "-L", loader, "-E", "LD_PRELOAD=" + str(clock)]


def run_lane(result, out, inputs, toolchain, spec, sources):
    name = spec["id"]
    _, arch, machine = ROUTES[name]
    directory = out / name
    directory.mkdir()
    tools = toolchain["tools"]
    lane = result["lanes"][name] = {"inputs": inputs, "execution": "native" if machine == 62 else "qemu-user",
                                    "reference": {}, "diagnostic": {}}
    build_env = dict(hosted.ENV, **toolchain["environment"])
    compiler = tools[spec["frontend_tools"]["--native-runtime-cc"]]["path"]
    flags = []
    if machine != 62:
        flags = check.clang_target_flags(spec, toolchain["clang_targets"][name])
    probe_flags = flags[:-1] if flags else []
    macros = command(result, directory, "predefines",
                     [compiler, *probe_flags, "-std=c11", "-dM", "-E", "-x", "c", "/dev/null"],
                     directory, build_env)
    raw = check.pinned_isa_buffer(macros["stdout"])[1].splitlines()
    require(macros["status"] == 0 and b"#define __CHAR_BIT__ 8" in raw,
            f"plain char probe failed on {name}")
    unsigned = [line for line in raw if line.startswith(b"#define __CHAR_UNSIGNED__")]
    require(unsigned in ([], [b"#define __CHAR_UNSIGNED__ 1"]), "unexpected plain char definition")
    lane["plain_char"] = "unsigned" if unsigned else "signed"
    if result["plain_char_profile"] == "signed":
        require(lane["plain_char"] == "signed", f"plain char differs from profile on {name}")
    clock = directory / "clock.so"
    diagnostic = directory / "diagnostic-chibicc"
    for label, args in [("clock", ["-shared", "-fPIC", out / "clock.c", "-o", clock]),
                        ("link", ["-pie", "-Wl,-z,text", *(o["path"] for o in inputs["objects"]), "-o", diagnostic])]:
        row = command(result, directory, label, [compiler, *flags, *args], directory, build_env)
        require(row["status"] == 0, f"{label} failed for {name}")
    lane["clock"] = pin(clock)
    lane["binary"] = hosted.executable(diagnostic, machine, require_dyn=True)
    record_copy_relocations(result, name)
    # QEMU receives target LD_PRELOAD only through -E, never in its own environment.
    run_env = dict(hosted.ENV)
    prefix = []
    if machine == 62:
        run_env["LD_PRELOAD"] = str(clock)
    else:
        loader = Path(toolchain["clang_targets"][name]["sysroot"]) / "usr" / (arch + "-linux-gnu")
        emulator = check.checked(tools["qemu_" + arch])["path"]
        lane["qemu_cpu"] = result["riscv_cpu"] if arch == "riscv64" else "default"
        prefix = qemu_prefix(arch, emulator, loader, clock, result["riscv_cpu"])
    for kind, binary in [("reference", inputs["reference"]), ("diagnostic", lane["binary"])]:
        require(hosted.executable(Path(binary["path"]), machine) == binary, "compiler changed before run")
        logs = directory / kind
        logs.mkdir()
        probe = command(result, logs, "time", [*prefix, binary["path"], "-cc1", "-E",
                        "-cc1-input", out / "probe.c", out / "probe.c"], out / "source", run_env)
        require(probe["status"] == 0 and check.pinned_isa_buffer(probe["stdout"])[1]
                == b'"Jan  1 2021" , "00:00:00"\n' and probe["stderr"]["bytes"] == 0,
                f"uncontrolled clock in {name} {kind}")
        for source in sources:
            key = source.replace("/", "-")
            output = logs / (key + ".s")
            argv = [*prefix, binary["path"], "-cc1", "-Iinclude", "-Itest", "-cc1-input",
                    source, "-cc1-output", output, source]
            row = command(result, logs, key, argv, out / "source", run_env)
            lane[kind][source] = row
            if row["status"] != 0 or not output.is_file() or not output.stat().st_size:
                result["failures"].append(f"{name} {kind} failed to compile {source}")
            else:
                row["assembly"] = pin(output)
        check.checked(binary)
    check.checked(lane["clock"])


def compare_outputs(lanes, sources):
    """Every comparison is ordered by the same source inventory, even on failure."""
    require(lanes.keys() == ROUTES.keys() and sources and len(set(sources)) == len(sources),
            "incomplete lane or case inventory")
    pairs = [((name, "reference"), (name, "diagnostic")) for name in ROUTES]
    for kind in ("diagnostic", "reference"):
        pairs.extend(itertools.combinations(((name, kind) for name in ROUTES), 2))
    for left, right in pairs:
        a, b = [lanes[name][kind] for name, kind in (left, right)]
        require(set(a) == set(b) == set(sources), "compiler output inventory differs")
        differences = {}
        for source in sources:
            mismatch = []
            for row in [a[source], b[source]]:
                if type(row.get("status")) is not int or row["status"] != 0:
                    mismatch.append("exit")
                    break
            for key in ("stdout", "stderr", "assembly"):
                records = [row.get(key) for row in (a[source], b[source])]
                if any(record is None for record in records):
                    mismatch.append(key)
                    continue
                first, second = [check.pinned_isa_buffer(record)[1] for record in records]
                if first != second or (key == "assembly" and not first):
                    mismatch.append(key)
            if mismatch:
                differences[source] = mismatch
        yield {"left": list(left), "right": list(right), "cases": len(sources), "differences": differences}


def compare(report_pin, out, result):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63 - 1),
            "requires native x86-64 Linux with QEMU user mode")
    require(not any(c.isspace() or c in ":$" for c in str(out)), "unsafe dynamic loader path")
    result["host"] = {"isa": platform.machine(), "kernel": platform.release(),
                      "cpu": next(line.partition(":")[2].strip() for line in
                                  Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name"))}
    report = hosted.read_json(report_pin)
    targets = check_catalog(report, hosted.read_json(report["profile"]))
    config = hosted.read_json(report["toolchain"])
    require(config["tools"] == report["tools_before"], "selected tools differ from capture")
    require(set(config["environment"]) <= {"PATH", "LD_LIBRARY_PATH"},
            "unexpected build environment")
    result["host_tools"] = {tool: pin(Path(shutil.which(tool, path=hosted.ENV["PATH"])).resolve())
                            for tool in ("git", "tar", "ld")}
    result["sysroot"] = linux.verify_sysroot(config)
    # The signed experiment leaves x86-64 unchanged and explicitly requests
    # signed plain char on both cross targets. Keep default results separate.
    result["plain_char_profile"] = config["clang_targets"]["riscv64-lp64d"].get("plain_char", "target-default")
    result["tools"] = config["tools"]
    result["helpers"] = [pin(path) for path in (__file__, hosted.__file__, linux.__file__, check.__file__, check.OBJECT_ROUTING, isa.__file__, REGISTRY)]
    source = Path(report["selected_source_checkout"])
    require(out != source and source not in out.parents, "write results outside the source checkout")
    work = out / "source"
    work.mkdir()
    archive = command(result, out, "archive", ["git", "archive", "--format=tar", hosted.REVISION], source, hosted.ENV)
    require(archive["status"] == 0, "source archive failed")
    extract = command(result, out, "extract", ["tar", "-xf", archive["stdout"]["path"]], work, hosted.ENV)
    require(extract["status"] == 0, "source extraction failed")
    sources = sorted(p.relative_to(work).as_posix() for p in work.rglob("*.c"))
    require(len(sources) == 50 and sum(n.startswith("test/") for n in sources) == 41,
            "unexpected pinned upstream C files")
    result["sources"] = {p.relative_to(work).as_posix(): pin(p) for p in sorted(work.rglob("*"))
                         if p.is_file()}
    (out / "probe.c").write_text("__DATE__ , __TIME__\n")
    result["probe"] = pin(out / "probe.c")
    (out / "clock.c").write_text(hosted.CLOCK)
    result["clock_source"] = pin(out / "clock.c")
    for name, spec in targets.items():
        try:
            inputs = hosted.inputs(report_pin, name)
            run_lane(result, out, inputs, config, spec, sources)
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    result["comparisons"] = list(compare_outputs(result["lanes"], sources))
    if any(row["differences"] for row in result["comparisons"]):
        result["failures"].append("raw output differences retained in comparisons")
    for item in [report_pin, result["probe"], *result["host_tools"].values(), *result["helpers"], *result["sources"].values(),
                 *result["tools"].values(), result["clock_source"]]:
        check.checked(item)
    for lane in result["lanes"].values():
        for item in [*lane["inputs"]["objects"], lane["inputs"]["reference"], lane["binary"], lane["clock"]]:
            check.checked(item)
    linux.verify_sysroot(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--riscv-cpu", choices=("rv64", "max"), default="rv64",
                        help="QEMU CPU for both RISC-V compilers. The wider max model is a separate hosted profile.")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = {"schema": "ostadix.chibicc-linux-cc1/v1", "status": "FAILED", "clock_epoch": 1609459200,
              "profile": "Hosted PIE links of routed olangc objects, original x86-64 assembly output, fixed time(3) and UTC. Require no dynamic COPY relocations on either compiler. Compare successful exits, stdout, stderr and assembly bytes exactly.",
              "riscv_cpu": args.riscv_cpu, "commands": [], "lanes": {}, "failures": [], "runtime_accepted": False,
              "native_execution_qualified": False, "compiler_output_routed_through_ocore": False,
              "all_isa_identity_qualified": False}
    try:
        result["report"] = pin(args.report)
        compare(result["report"], out, result)
        if not result["failures"]:
            result["status"] = "HOSTED_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"output": str(out), "status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "HOSTED_MATCH")


if __name__ == "__main__":
    sys.exit(main())
