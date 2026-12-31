#!/usr/bin/env python3
"""Replay the original GCC AArch64 LSE fragment selected by the hosted Lua graph.

Run on a trusted Linux x86-64 development host with the matching jump records
and their pinned Noble sysroot. This runs the original libgcc configure script,
make fragment and hosted cross tools. It never dispatches a target program.
"""
import argparse
import hashlib
import importlib.util
import json
import platform
from pathlib import Path
import re
import shutil
import sys
import tarfile

SPEC = importlib.util.spec_from_file_location("jump_dependencies", Path(__file__).with_name("jump_dependencies.py"))
dep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(dep)
ELF = importlib.util.spec_from_file_location("jump_lse_elf", Path(__file__).with_name("jump_lse_elf.py"))
elf = importlib.util.module_from_spec(ELF)
ELF.loader.exec_module(elf)
edge, jump, src = dep.edge, dep.jump, dep.edge.src
require, pin, checked, read = dep.require, dep.pin, dep.checked, dep.read
KEY = "aarch64-aapcs64"
TRIPLE = "aarch64-linux-gnu"
BASE = "13.2.0-23ubuntu4"
BINUTILS = "2.42-4ubuntu2"
PACKAGES = ["gcc-13-aarch64-linux-gnu", "cpp-13-aarch64-linux-gnu", "libgcc-13-dev-arm64-cross"]
LIBGCC = "usr/lib/gcc-cross/aarch64-linux-gnu/13"


def graph(out, directory, objdump):
    """Reproduce selected dependency positions from the observed ELF and sources."""
    graph = read(out["dependencies"])
    report = read(graph["edges"])
    require(graph["schema"] == "ostadix.lua-jump-dependencies/v1" and graph["status"] == "STATIC_GRAPH_OBSERVED"
            and report["status"] == "STATIC_OBSERVATIONS" and report["schema"] == "ostadix.lua-hosted-jump-edges/v1"
            and graph["failures"] == report["failures"] == [] and graph["direct_closure_complete"] is False
            and graph["lanes"].keys() == report["lanes"].keys() == edge.ISA.keys()
            and all(graph[k] is report[k] is False for k in edge.GATES), "wrong dependency record")
    sdk = objdump.resolve(strict=True).parent
    tools = dict(objdump=pin(objdump), readelf=pin(shutil.which("readelf", path=jump.ENV["PATH"])),
                 symbolizer=pin(sdk / "llvm-symbolizer"), dwarfdump=pin(sdk / "llvm-dwarfdump"))
    require(graph["tools"] == tools and graph["helpers"] == [pin(dep.__file__), pin(edge.__file__)]
            and all(tools[k] == report[k] for k in ("objdump", "readelf")), "crossed graph inputs")
    expected = [pin(module.__file__) for module in
                (edge, edge.src, edge.host, edge.replay, jump, jump.lua, jump.linux, jump.check)]
    require(report["helpers"] == expected, "changed edge helper")
    replay = out["graph_replay"] = dict(edges=graph["edges"], lanes={}, tools=tools, commands=[],
                                         replay=dict(lanes={}, commands=[], **tools))
    selected = edge.inputs(report)
    dep.collect(replay, directory / "graph", KEY, report, selected)
    lane = replay["lanes"][KEY]
    original = Path(out["dependencies"]["path"]).parent / KEY
    for before, after, cwd in ((graph, replay, original), (graph["replay"], replay["replay"], original / "roots")):
        require(jump.check.exact_json(before["lanes"][KEY]) == jump.check.exact_json(after["lanes"][KEY]),
                "changed AArch64 graph")
        logs = [row for row in before["commands"] if row["cwd"] == str(cwd)]
        for old, new in zip(logs, after["commands"], strict=True):
            dep.check_log(old, new, cwd)
    out["cross"] = report["cross"]
    out["toolchain"] = selected[0]["toolchain"]
    config = read(out["toolchain"])
    out["sysroot"] = jump.linux.linux.verify_sysroot(config)
    return lane, replay["replay"]["lanes"][KEY], config


def obtain(out, directory, cache):
    # Re-authenticate the cached Noble release. Do not consult a floating
    # index for the compiler or assembler used by the earlier glibc package.
    cross = read(out["cross"])
    key = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
    require(cross["keyring"] == pin(key), "unexpected Ubuntu keyring")
    (directory / "indices").mkdir()
    (directory / "packages").mkdir()
    release = src.Selection(directory / "indices", checked(cross["inputs"]["InRelease"]["file"]).parent, out)
    indices = release.indices(key)
    fetch = src.Selection(directory / "packages", cache, out)
    archives = {}
    for name, version in [("gcc-13", BASE), ("gcc-13-cross", "14ubuntu4")]:
        entry = src.package(indices["Sources"], name, version)
        names = src.hashes(entry["Checksums-Sha256"])
        for file, identity in names.items():
            require(file.startswith(name + "_") and Path(file).name == file, "unexpected package member")
            archives[file] = fetch.get(file, entry["Directory"] + "/" + file, *identity)
        dsc = f"{name}_{version}.dsc"
        record = src.deb822(archives[dsc].read_bytes())
        require(record["Source"] == name and record["Version"] == version
                and src.hashes(record["Checksums-Sha256"]) == {n: v for n, v in names.items() if n != dsc},
                "source descriptor differs from signed index")
    for name in PACKAGES + ["binutils-aarch64-linux-gnu", "libsframe1"]:
        gcc = name in PACKAGES
        entry = src.package(indices["Packages"], name, BASE + "cross1" if gcc else BINUTILS)
        require(entry["Architecture"] in ("amd64", "all") and
                ((entry["Source"] == "gcc-13-cross (14ubuntu4)" and entry["Built-Using"] == f"gcc-13 (= {BASE})")
                 if gcc else entry["Source"] == "binutils"), "wrong build origin " + name)
        filename = entry["Filename"]
        deb = fetch.get(Path(filename).name, filename, entry["SHA256"], int(entry["Size"]))
        fetch.run("unpack-" + name, ["dpkg-deb", "-x", deb, directory / "sdk"])
    return archives["gcc-13_13.2.0.orig.tar.gz"]


def extract(archive, tree):
    """Select the original libgcc tree and configure inputs, preserving source bytes."""
    aux = {"config-ml.in", "config.guess", "config.sub", "install-sh", "mkinstalldirs",
           "move-if-change", "gcc/BASE-VER", "gcc/DEV-PHASE"}
    with tarfile.open(archive, "r:gz") as package:
        nested = jump.one(m for m in package if m.name == "gcc-13-13.2.0/gcc-13.2.0.tar.xz" and m.isfile())
        with tarfile.open(fileobj=package.extractfile(nested), mode="r|xz") as gcc:
            for item in gcc:
                prefix, _, rel = item.name.partition("/")
                if item.isdir() or not (rel in aux or rel.startswith(("libgcc/", "config/"))):
                    continue
                require(prefix == "gcc-13.2.0" and ".." not in Path(rel).parts and item.isfile(),
                        "unsupported GCC source member")
                path = tree / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as dst:
                    shutil.copyfileobj(gcc.extractfile(item), dst)
                path.chmod(0o755 if item.mode & 0o111 else 0o644)


def source_manifest(tree):
    return {str(p.relative_to(tree)): pin(p) for p in sorted(tree.rglob("*")) if p.is_file()}


def objects(names):
    """Compare the original make expansion to every packaged LSE object."""
    result = [n for n in names if re.fullmatch(r"(?:cas|swp|ldadd|ldclr|ldeor|ldset)_\d+_\d+\.o|lse-init\.o", n)]
    require(len(result) == len(set(result)) == 126 and "lse-init.o" in result, "unexpected LSE inventory")
    return sorted(result)


def build(out, directory, config):
    root = Path(config["clang_targets"][KEY]["sysroot"])
    # GCC configure and the original Make variables expand paths as shell words.
    require(all(re.fullmatch(r"/[-+./_a-zA-Z0-9]+", str(p)) for p in (directory, root)),
            "use simple absolute build and sysroot paths")
    sdk, source = directory / "sdk", directory / "source"
    build, normalized, reference = [directory / k for k in ("build", "stripped", "reference")]
    for folder in (build, normalized, reference):
        folder.mkdir()
    tool = sdk / "usr/bin"
    commands = {"cc": tool / f"{TRIPLE}-gcc-13", **{k: tool / f"{TRIPLE}-{k}" for k in ("ar", "nm", "ranlib", "strip")},
                "make": Path("/usr/bin/make"), "shell": Path("/bin/sh")}
    out["tools"] = {name: pin(path) for name, path in commands.items()}
    cc = (f"{commands['cc']} --sysroot={root} -isystem {root / LIBGCC}/include "
          f"-isystem {root}/usr/{TRIPLE}/include")
    env = dict(PATH=f"{tool}:/usr/bin:/bin", LC_ALL="C", LD_LIBRARY_PATH=str(sdk / "usr/lib/x86_64-linux-gnu"),
               TZ="UTC", TMPDIR=str(directory), HOME=str(directory), CC=cc, AR=str(commands["ar"]),
               NM=str(commands["nm"]), RANLIB=str(commands["ranlib"]))

    def run(label, key, *args, cwd=build, required=True):
        log = jump.linux.command(out, directory, label, [commands[key], *args], cwd, env)
        if required:
            require(log["status"] == 0, label + " failed")
        return log

    for name in ("cc1", "as"):
        path = Path(checked(run("find-" + name, "cc", "-print-prog-name=" + name)["stdout"]).read_text().strip())
        require(path.resolve(strict=True).is_relative_to(sdk), "compiler selected a foreign producer")
        out["tools"][name] = pin(path)
    run("compiler", "cc", "-v")
    fragment = source / "libgcc/config/aarch64/t-lse"
    run("configure", "shell", source / "libgcc/configure", "--build=x86_64-linux-gnu",
        "--host=" + TRIPLE, "--target=" + TRIPLE)
    out["configured"] = [pin(build / name) for name in ("Makefile", "auto-target.h", "config.log", "config.status")]
    require("#define HAVE_AS_LSE 1" in (build / "auto-target.h").read_text().splitlines()
            and "$(srcdir)/config/aarch64/t-lse" in (build / "Makefile").read_text(), "missing configured LSE")
    original = root / LIBGCC / "libgcc.a"
    out["archive"] = pin(original)
    require(original.read_bytes() == (sdk / LIBGCC / "libgcc.a").read_bytes(), "foreign GCC archive")
    listing = run("members", "ar", "t", original)
    names = objects(checked(listing["stdout"]).read_text().splitlines())
    make = ["-f", fragment, "objext=.o", f"srcdir={source}/libgcc", f"gcc_compile={cc} -O2 -I. -o $@"]
    database = run("database", "make", "-np", *make)
    expansion = jump.one(line for line in checked(database["stdout"]).read_text().splitlines()
                         if line.startswith("LSE_OBJS := "))
    require(sorted([*expansion.split()[2:], "lse-init.o"]) == names, "make and archive inventories differ")
    run("reference", "ar", "x", original, *names, cwd=reference)
    run("compile", "make", "-k", "-j2", *make, *names, required=False)
    failed = out["commands"][-1]["status"] != 0
    for name in names:
        record = out["members"][name] = {}
        try:
            record["reference"] = pin(reference / name)
            record["raw"] = pin(build / name)
            record["match_before_strip"] = (build / name).read_bytes() == (reference / name).read_bytes()
            run(name, "strip", "--strip-debug", "--remove-section=.comment", "-o", normalized / name, build / name)
            record["stripped"] = pin(normalized / name)
            require((normalized / name).read_bytes() == (reference / name).read_bytes(), "different member bytes")
            record["match_after_strip"] = True
        except Exception as exc:
            out["failures"].append(f"{name}: {type(exc).__name__}: {exc}")
    require(not failed and not out["failures"] and len(out["members"]) == 126, "incomplete LSE object replay")
    out["raw_match_count"] = sum(item["match_before_strip"] for item in out["members"].values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependencies", required=True, type=Path)
    parser.add_argument("--objdump", required=True, type=Path, help="trusted SDK llvm-objdump")
    parser.add_argument("--cache", type=Path, help="offline directory of pinned GCC and binutils archives")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    out = dict(schema="ostadix.lua-aarch64-lse-reproduction/v1", status="FAILED", inputs={}, commands=[],
               members={}, bindings={}, failures=[], host=platform.uname()._asdict(), **edge.GATES,
               scope="Original GCC 13 LSE fragment rebuilt with selected flags. No full package or provider build.",
               full_gcc_build=False, downstream_patches_applied=False, target_executed=False,
               hosted_tool_dependency_closure_complete=False, ocore_lowering_qualified=False,
               loader_binding_qualified=False, independent_isa_semantics_qualified=False)
    out["host"].pop("node")
    try:
        require(sys.platform.startswith("linux") and platform.machine() == "x86_64", "requires Linux x86-64 host")
        out["helpers"] = [pin(__file__), pin(elf.__file__), pin(dep.__file__)]
        out["dependencies"] = pin(args.dependencies)
        lane, root, config = graph(out, directory, args.objdump)
        archive = obtain(out, directory, args.cache.resolve(strict=True) if args.cache else None)
        tree = directory / "source"
        extract(archive, tree)
        out["sources"] = source_manifest(tree)
        build(out, directory, config)
        elf.match(out, directory, lane, root, dep)
        require(source_manifest(tree) == out["sources"], "source tree changed")
        require(jump.linux.linux.verify_sysroot(config) == out["sysroot"], "sysroot changed")
        for record in [*out["helpers"], *out["tools"].values(), out["dependencies"], out["toolchain"],
                       out["cross"], out["archive"], *out["configured"], *(i["file"] for i in out["inputs"].values())]:
            checked(record)
        for member in out["members"].values():
            for key in ("raw", "reference", "stripped"):
                checked(member[key])
        for command in out["commands"]:
            checked(command["stdout"])
            checked(command["stderr"])
        if not out["failures"] and len(out["bindings"]) == 5:
            out["status"] = "LSE_MEMBERS_AND_LINKED_TEXT_MATCH"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    (directory / "lse.json").write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(status=out["status"], members=len(out["members"]), failures=out["failures"])))
    return int(out["status"] != "LSE_MEMBERS_AND_LINKED_TEXT_MATCH")


if __name__ == "__main__":
    sys.exit(main())
