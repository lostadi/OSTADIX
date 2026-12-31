#!/usr/bin/env python3
"""Map the hosted x86-64 Lua jump observations to pinned Ubuntu source candidates.

Requires trusted local inventory.json, the four original package files, the
matching libc6-dbg package, GNU readelf, dpkg-source and LLVM debug tools.
No original provider body or transitive dependency is admitted by this map.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import posixpath
import re
import shutil
import sys


SPEC = importlib.util.spec_from_file_location("jump_providers", Path(__file__).with_name("jump_providers.py"))
jump = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(jump)
SOURCES = importlib.util.spec_from_file_location("jump_sources", Path(__file__).with_name("jump_sources.py"))
sources = importlib.util.module_from_spec(SOURCES)
SOURCES.loader.exec_module(sources)
pin, require, check = jump.pin, jump.require, jump.check

# Ubuntu resolute-updates main/source, signed InRelease dated 2026-12-31.
# The index changes in place. Pin all four package files independently.
PACKAGE = "2.43-2ubuntu2.9"
DSC = f"glibc_{PACKAGE}.dsc"
ARCHIVES = {
    DSC: "8aba6e16af8ccfdf52bbbbe6304f1a31020e9d3587933a4935ffe88c884723f5",
    "glibc_2.43.orig.tar.xz": "d9c86c6b5dbddb43a3e08270c5844fc5177d19442cf5b8df4be7c07cd5fa3831",
    "glibc_2.43.orig.tar.xz.asc": "0a725eb20ceb526abf52d3129f03e0399afa0d97ffa1dd779bed42958ab23326",
    f"glibc_{PACKAGE}.debian.tar.xz": "527606cbb3554357616563798dd2c5ee90c63a88c443b2a8e159bd88befe0963",
}
LIBC = "74e5624e4c170ab0583b76f7dd2ccbb84a97abdfbb3aeccd8b20780d2fcbfbfa"
DEBUG = "2af04625aa026b9d03b537874483ae5c5dd7a47816449d6bea72de684c90c3a2"
# Clang/GCC include sites can differ from the top-level compilation unit.
# GNU AS reports the common assembly source for two distinct address ranges.
LONGJMP = "sysdeps/unix/sysv/linux/x86/longjmp.c"
UNITS = {
    "_setjmp": "sysdeps/x86_64/bsd-_setjmp.S",
    "__sigsetjmp": "sysdeps/x86_64/setjmp.S",
    "__sigjmp_save": "setjmp/sigjmp.c",
    "_longjmp": LONGJMP,
    "__libc_siglongjmp": LONGJMP,
    "__libc_longjmp": LONGJMP,
    "__longjmp": "sysdeps/x86_64/__longjmp.S",
    "__longjmp_cancel": "sysdeps/x86_64/__longjmp.S",
    "_longjmp_unwind": "sysdeps/nptl/jmp-unwind.c",
    "__pthread_cleanup_upto": "nptl/pthread_cleanup_upto.c",
    "__sigprocmask": "sysdeps/unix/sysv/linux/sigprocmask.c",
    "__pthread_sigmask": "nptl/pthread_sigmask.c",
}
LINES = dict(UNITS, _longjmp="setjmp/longjmp.c", __libc_siglongjmp="setjmp/longjmp.c",
             __libc_longjmp="sysdeps/x86/longjmp.c")


def source_files(directory):
    result = {}
    for name, expected in ARCHIVES.items():
        item = directory / name
        require(item.is_file() and not item.is_symlink(), "missing regular source file " + name)
        entry = result[name] = pin(item)
        require(entry["sha256"] == expected, "changed source file " + name)
    return result


def symbol_ranges(table, exports):
    result = {}
    for row in table.splitlines():
        parts = row.split()
        if len(parts) != 8 or parts[-1] not in UNITS:
            continue
        _, start, size, kind, binding, visibility, section, name = parts
        require(name not in result and kind == "FUNC" and section.isdigit() and int(section) > 0
                and int(size) > 0, "invalid debug symbol " + name)
        result[name] = (int(start, 16), int(size))
    require(result.keys() == UNITS.keys(), "missing required debug symbol")
    for name in jump.EXPORTS:
        entry = exports[name].split()
        require(result[name] == (int(entry[1], 16), int(entry[2])), "dynamic export differs from debug range")
    require(result["_longjmp"] == result["__libc_siglongjmp"], "missing public alias")
    for name, (start, size) in result.items():
        for other, (address, length) in result.items():
            if name == other or {name, other} == {"_longjmp", "__libc_siglongjmp"}:
                continue
            require(start + size <= address or address + length <= start, "overlapping debug symbols")
    return result


def compilation_units(text):
    result = []
    for record in text.split("Compile Unit:")[1:]:
        attrs = dict(re.findall(r'DW_AT_(\w+)\s+\("?(.*?)"?\)\s*$', record, re.M))
        if not all(key in attrs for key in ("low_pc", "high_pc", "comp_dir", "name", "producer")):
            continue
        source = posixpath.normpath(posixpath.join(attrs["comp_dir"], attrs["name"]))
        result.append((int(attrs["low_pc"], 16), int(attrs["high_pc"], 16), source, attrs["producer"]))
    return result


def map_lines(ranges, units, entries, tree):
    require(len(entries) == len(ranges), "missing symbolized result")
    mapping = {}
    for (name, (pc, size)), entry in zip(ranges.items(), entries, strict=True):
        matches = [u for u in units if u[0] <= pc and pc + size <= u[1]]
        require(len(matches) == 1 and matches[0][2] == UNITS[name], "wrong or ambiguous CU for " + name)
        start, end, unit, producer = matches[0]
        require(int(entry["Address"], 16) == pc and len(entry["Symbol"]) == 1, "wrong symbolized address")
        info = entry["Symbol"][0]
        require(int(info["StartAddress"], 16) == pc, "wrong symbol start for " + name)
        line = info["Line"]
        require(posixpath.normpath(info["FileName"]) == LINES[name], "unexpected line file for " + name)
        path = tree / LINES[name]
        require(type(line) is int and 0 < line <= len(path.read_bytes().splitlines()), "invalid line number")
        mapping[name] = {"address": pc, "size": size, "unit": unit, "range": [start, end],
                         "producer": producer, "line_file": LINES[name], "line": line}
    return mapping


def caller(inventory):
    report, comparison = sources.select_input(inventory)
    key = "x86_64-sysv"
    row = jump.one(t for t in report["targets"] if t["id"] == key)
    lane, compared = inventory["lanes"][key], comparison["lanes"][key]
    require(lane["capture"] == row["capture"] and lane["lowering"] == row["lowering"]
            and lane["ldo"] == jump.source_requirements(row, 62), "unexpected hosted caller")
    module = jump.one(item for item in jump.read_json(row["lowering"])["units"]
                      if item["id"] == lane["ldo"]["unit_id"])
    obj = jump.one(item["object"] for item in compared["objects"] if item["source"] == "ldo.c")
    require(check.checked(obj) == module["object"]
            and Path(obj["path"]) == Path(lane["ldo"]["module"]["path"]).with_name("module.o"),
            "unexpected ldo.c object")
    for name in ("reference", "diagnostic"):
        require(check.checked(lane[name]["binary"]) == compared[name], "unexpected executable")
    return lane, obj


def jump_calls(text):
    calls = [s.strip() for s in text.splitlines() if re.search(r"\s_(?:set|long)jmp\s", s)]
    require(sorted(line.split()[2:] for line in calls) ==
            [["R_X86_64_PLT32", "0000000000000000", name, "-", "4"] for name in ("_longjmp", "_setjmp")],
            "unexpected x86-64 jump relocation")
    return calls


def inspect(result, directory, archives):
    lane, obj = caller(jump.read_json(result["inventory"]))
    libc = lane["libc"]
    binary = check.checked(libc["binary"])
    capture = jump.captured_library(lane["capture"], "libc.so.6")
    require(lane["execution"] == "native" and lane["version"] == "GLIBC_2.2.5"
            and binary["sha256"] == LIBC and capture == libc["inputs"]
            and binary == capture[0]["original"], "unexpected hosted x86-64 provider")
    result.update(archives=source_files(archives), libc=binary,
                  helpers=[pin(__file__), pin(jump.__file__), pin(sources.__file__),
                           pin(jump.lua.__file__), pin(jump.linux.__file__), pin(check.__file__)])
    tools = result["tools"] = {name: pin(shutil.which(name, path=jump.ENV["PATH"]))
                              for name in ("readelf", "dpkg-source", "llvm-dwarfdump", "llvm-symbolizer")}

    def run(label, name, *args):
        record = jump.linux.command(result, directory, label, [tools[name]["path"], *args], directory, jump.ENV)
        require(record["status"] == 0, label + " failed")
        return check.pinned_isa_buffer(record["stdout"])[1].decode()

    result.update(object=obj, calls=jump_calls(run("caller", "readelf", "-Wr", obj["path"])))
    elf = run("libc", "readelf", "-W", "-d", "-n", "-V", "--dyn-syms", binary["path"])
    exports = jump.symbols(elf, lane["version"], exports=True)
    require(exports == libc["exports"], "wrong hosted exports")
    build = result["build_id"] = jump.one(re.findall(r"Build ID: ([0-9a-f]{40})\b", elf))
    require(build == libc["build_id"], "unexpected libc build ID")
    debug = result["debug"] = pin(Path("/usr/lib/debug/.build-id") / build[:2] / (build[2:] + ".debug"))
    require(debug["sha256"] == DEBUG, "unexpected debug file")
    table = run("debug", "readelf", "-W", "-n", "-s", debug["path"])
    require(re.findall(r"Build ID: ([0-9a-f]+)", table) == [build], "wrong debug build ID")
    ranges = symbol_ranges(table, exports)
    units = compilation_units(run("units", "llvm-dwarfdump", "--debug-info", "--show-children",
                                  "--recurse-depth=0", debug["path"]))
    lines = run("lines", "llvm-symbolizer", "--obj=" + debug["path"], "--output-style=JSON",
                "--no-inlines", *(hex(pc) for pc, size in ranges.values()))
    # dpkg-source checks the .dsc member digests. The independently fixed
    # SHA-256 pins above cover the .dsc itself and every member.
    tree = directory / "source"
    run("unpack", "dpkg-source", "--require-strong-checksums", "-x", result["archives"][DSC]["path"], tree)
    result["symbols"] = map_lines(ranges, units, json.loads(lines), tree)
    names = set(UNITS.values()) | set(LINES.values()) | {"sysdeps/x86/__longjmp_cancel.S", "debian/patches/series"}
    result["sources"] = {name: pin(tree / name) for name in sorted(names)}
    for record in [binary, debug, obj, result["inventory"], *result["helpers"], *tools.values(),
                   *result["archives"].values(), *result["sources"].values()]:
        check.checked(record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory = args.output.resolve()
    directory.mkdir(parents=True)
    result = dict(schema="ostadix.lua-host-jump-sources/v1", status="FAILED", package=PACKAGE,
                  commands=[], failures=[], source_provider_ownership_complete=False,
                  uploader_signatures_verified=False, configured_build_complete=False,
                  provider_closure=False, runtime_accepted=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False)
    try:
        result["inventory"] = pin(args.inventory)
        inspect(result, directory, args.archives)
        result["status"] = "HOST_SOURCE_CANDIDATES"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (directory / "host.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"]}))
    return int(bool(result["failures"]))


if __name__ == "__main__":
    sys.exit(main())
