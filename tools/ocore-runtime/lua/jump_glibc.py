#!/usr/bin/env python3
"""Build the original Noble AArch64 glibc setjmp subdirectory and compare shared text.

Requires the AArch64 GCC tools extracted by jump_lse.py, the existing signed
source selection, the matching graph and an x86-64 Linux build host with
bubblewrap. Only the fresh build directory is writable inside the sandbox.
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
import sys

SPEC = importlib.util.spec_from_file_location("jump_lse", Path(__file__).with_name("jump_lse.py"))
lse = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lse)
ELF = importlib.util.spec_from_file_location("jump_glibc_elf", Path(__file__).with_name("jump_glibc_elf.py"))
elf = importlib.util.module_from_spec(ELF)
ELF.loader.exec_module(elf)
require, read, pin, checked, jump = lse.require, lse.read, lse.pin, lse.checked, lse.jump

# Complete content and executable-bit identities of the original stage2 tree
# after jump_sources.py's recorded patch sequence and the extracted LSE SDK.
SOURCE = "73fab27be883366a5889b25586cdb48646eee9e7a7076083768546425ea38117"
SDK = "a6c48112b7899c1f1175d1abae70489a7722129aadc9ca686c8414c074a91c2d"
# Ordered compiler argv and input paths, keyed by object and relative to their four roots.
ACTIONS = "d5fcadb08d97398eb9a53e0255479169d562b5104fdb464f2dd001b88366a8d1"
# Ubuntu Noble main/binary-amd64 index selected by jump_sources.py.
AWK = {
    "pool/main/g/gawk/gawk_5.2.1-2build3_amd64.deb":
        ("4b662062e90f62ece26ca7adfcd3a33207c7862f3dc77b8df515b5680ee00ca9", 462772),
    "pool/main/libs/libsigsegv/libsigsegv2_2.14-1ubuntu2_amd64.deb":
        ("889f338bea4ebfd999939d946da4ac0a45668264a5aae78e023feeb0529505b8", 15042),
}
UNITS = {
    "setjmp": "sysdeps/aarch64/setjmp.S", "sigjmp": "setjmp/sigjmp.c",
    "bsd-setjmp": "sysdeps/aarch64/bsd-setjmp.c", "bsd-_setjmp": "sysdeps/aarch64/bsd-_setjmp.c",
    "longjmp": "setjmp/longjmp.c", "__longjmp": "sysdeps/aarch64/__longjmp.S",
    "jmp-unwind": "sysdeps/nptl/jmp-unwind.c",
}


def tree_identity(root):
    """Recompute a location-independent tree identity without following directory symlinks."""
    h = hashlib.sha256()
    count = 0
    for item in sorted(root.rglob("*")):
        name = item.relative_to(root).as_posix()
        if item.is_symlink():
            kind, value = "link", os.readlink(item)
        elif item.is_dir():
            kind, value = "directory", ""
        else:
            require(item.is_file(), "nonregular build input")
            kind = "executable" if item.stat().st_mode & 0o111 else "data"
            with item.open("rb") as src:
                value = hashlib.file_digest(src, "sha256").hexdigest()
        h.update(json.dumps([name, kind, value], ensure_ascii=True, separators=(",", ":")).encode() + b"\n")
        count += 1
    return dict(entries=count, sha256=h.hexdigest())


def inventory(source, build, suffix):
    subdir = build / "setjmp"
    names = [name + suffix for name in UNITS]
    declared = (source / "setjmp/Makefile").read_text().replace("\\\n", "")
    routines = jump.one(re.findall(r"^routines\s*:=\s*(.+)$", declared, flags=re.M))
    require(routines.split() == list(UNITS) and (subdir / ("stamp" + suffix)).read_text().split()
            == ["setjmp/" + name for name in names]
            and {p.name for p in subdir.glob("*" + suffix)} == set(names) | {"stamp" + suffix},
            "changed setjmp inventory " + suffix)


def action_digest(units, source, build, sdk, sysroot):
    roots = sorted(((str(p), "$" + name) for p, name in
                    ((sdk, "sdk"), (source, "source"), (build, "build"), (sysroot, "sysroot"))),
                   key=lambda row: -len(row[0]))

    def relative(value):
        for path, label in roots:
            value = value.replace(path, label)
        return value

    data = {name: dict(argv=[relative(s) for s in record["argv"]],
                       inputs=[relative(item["path"]) for item in [record["source"], *record["includes"]]])
            for name, record in units.items()}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def dependencies(obj, text):
    rows = text.replace("\\\n", " ").splitlines()
    fields = rows[0].split() if rows else []
    require(len(fields) > 2 and fields[0] == str(obj) + ":" and rows[1:] == [p + ":" for p in fields[2:]],
            "incomplete GCC dependencies")
    return fields


def action(source, build, sdk, sysroot, log, name, suffix):
    obj = build / "setjmp" / (name + suffix)
    depfile = Path(str(obj) + ".dt")
    inputs = dependencies(obj, depfile.read_text())
    files = []
    for path in inputs[1:]:
        resolved = (source / "setjmp" / path).resolve(strict=True)
        require(any(resolved.is_relative_to(d) for d in (source, build, sdk, sysroot)),
                "dependency outside recorded roots: " + path)
        files.append(pin(resolved))
    require(files[0] == pin(source / UNITS[name]), "wrong configured source")
    args = jump.one(shlex.split(row) for row in log.splitlines()
                    if f"-o {obj} " in row and row.startswith(str(sdk / "usr/bin/")))
    shared = suffix == ".os"
    require(args[:4] == [str(sdk / "usr/bin/aarch64-linux-gnu-gcc-13"), "--sysroot=" + str(sysroot),
                         inputs[1], "-c"]
            and args[-8:] == ["-o", str(obj), "-MD", "-MP", "-MF", str(depfile), "-MT", str(obj)]
            and "-DPIC" in args and ("-DSHARED" in args) == ("-save-temps=obj" in args) == shared,
            "wrong compile action for " + obj.name)
    record = dict(source=files[0], includes=files[1:], dependencies=pin(depfile), cwd=str(source / "setjmp"),
                  argv=args, object=pin(obj))
    if shared:
        record["assembly"] = pin(obj.with_suffix(".s"))
        if UNITS[name].endswith(".c"):
            record["preprocessed"] = pin(obj.with_suffix(".i"))
    return record


def configure(out, directory, source, sdk, sysroot, cache):
    packages = directory / "packages"
    packages.mkdir()
    fetch = lse.src.Selection(packages, cache, out)
    awk = directory / "awk"
    for remote, identity in AWK.items():
        file = fetch.get(Path(remote).name, remote, *identity)
        fetch.run("unpack-" + file.name, ["dpkg-deb", "-x", file, awk])
    build = directory / "build"
    build.mkdir()
    gcc = sdk / "usr/bin/aarch64-linux-gnu-gcc-13"
    gawk = awk / "usr/bin/gawk"
    flags = f"-pipe -O2 -g -fdebug-prefix-map={source}=. -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer"
    env = dict(PATH=f"{gcc.parent}:{gawk.parent}:/usr/bin:/bin", LD_LIBRARY_PATH=":".join(
        str(d / "usr/lib/x86_64-linux-gnu") for d in (sdk, awk)), LANG="C", LC_ALL="C", TZ="UTC",
        HOME=str(build), TMPDIR=str(build), CC=f"{gcc} --sysroot={sysroot}", BUILD_CC="/usr/bin/gcc",
        CXX=":", MAKEINFO=":", AUTOCONF="false", CFLAGS=flags)
    out["tools"] = [pin(p) for p in (gcc, gawk, "/usr/bin/bwrap", "/usr/bin/make", "/usr/bin/gcc",
                                    "/usr/bin/bison", "/usr/bin/python3", "/bin/bash", "/bin/sh")]
    # Bind the original source, SDK and sysroot read-only throughout configure and make.
    def run(label, *args):
        argv = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                "--bind", build, build, "--unshare-net", "--chdir", build, "--", *args]
        return jump.linux.command(out, directory, label, argv, directory, env)

    # Host and stage2 options from debian/rules, rules.d/build.mk and
    # sysdeps/{linux,arm64}.mk. This is an isolated subdirectory build.
    config = run("configure", source / "configure", "--host=aarch64-linux-gnu", "--build=x86_64-linux-gnu",
                 "--prefix=/usr", "--enable-add-ons=libidn,", "--without-selinux", "--disable-crypt",
                 "--enable-bind-now", "--enable-fortify-source", "--enable-stackguard-randomization",
                 "--enable-stack-protector=strong", "--disable-werror", "--with-pkgversion=Ubuntu GLIBC 2.39-0ubuntu8",
                 "--with-default-link=no", "--with-bugurl=https://bugs.launchpad.net/ubuntu/+source/glibc/+bugs",
                 "--with-timeoutfactor=25", f"--with-headers={sysroot}/usr/aarch64-linux-gnu/include",
                 "--enable-kernel=3.2", "--enable-multi-arch", "--enable-memory-tagging")
    require(config["status"] == 0, "configure failed")
    # Retain every shared assembly input. Restrict save-temps to .os so
    # concurrent static and shared targets never overwrite the same files.
    contents = ["BUILD_CC = /usr/bin/gcc", f"CFLAGS = {flags}",
                f"ASFLAGS = {flags} $(if $(filter %.os,$@),-save-temps=obj)",
                f"BUILD_CFLAGS = -O2 -g -fdebug-prefix-map={source}=.", "LDFLAGS =",
                "BASH := /bin/bash", "SHELL := /bin/bash", "LIBGD = no"]
    contents.extend(f"CFLAGS-{name}.os += -save-temps=obj" for name in UNITS if UNITS[name].endswith(".c"))
    (build / "configparms").write_text("\n".join(contents) + "\n")
    out["configuration"] = [pin(build / p) for p in ("configparms", "config.make", "config.h", "config.log",
                                                     "config.status", "Makefile")]
    log = run("make", "/usr/bin/make", "-j2", "-k", "setjmp/subdir_lib")
    if log["status"] != 0:
        out["failures"].append("setjmp/subdir_lib failed")
    return build, checked(log["stdout"]).read_text()


def observe(out, directory, args):
    out["dependencies"] = pin(args.dependencies)
    _, root, config = lse.graph(out, directory, args.objdump)
    cross = read(out["cross"])
    observed = cross["targets"][lse.KEY]
    source = checked(observed["sites"]["__sigsetjmp"]["stage2_source"]).parents[2]
    sysroot = Path(config["clang_targets"][lse.KEY]["sysroot"])
    sdk = args.sdk.resolve(strict=True)
    require(all(re.fullmatch(r"/[-+./_a-zA-Z0-9]+", str(p)) for p in (directory, source, sdk, sysroot)),
            "use simple absolute build paths")
    out["source"] = tree_identity(source)
    out["sdk"] = tree_identity(sdk)
    require(out["source"]["sha256"] == SOURCE and out["sdk"]["sha256"] == SDK, "changed source or SDK")
    out["build_inputs"] = [pin(source / path) for path in
                           ("configure", "Makeconfig", "Makerules", "setjmp/Makefile", "debian/rules",
                            "debian/rules.d/build.mk", "debian/sysdeps/linux.mk", "debian/sysdeps/arm64.mk")]
    build, log = configure(out, directory, source, sdk, sysroot, args.cache.resolve(strict=True) if args.cache else None)
    for suffix in (".o", ".os"):
        try:
            inventory(source, build, suffix)
        except Exception as exc:
            out["failures"].append(f"{suffix}: {type(exc).__name__}: {exc}")
        for name in UNITS:
            try:
                out["units"][name + suffix] = action(source, build, sdk, sysroot, log, name, suffix)
            except Exception as exc:
                out["failures"].append(f"{name}{suffix}: {type(exc).__name__}: {exc}")
    out["libc"] = root["libc"]
    out["actions_sha256"] = action_digest(out["units"], source, build, sdk, sysroot)
    if out["actions_sha256"] != ACTIONS:
        out["failures"].append("incomplete or changed compile actions or dependency paths")
    loader = observed["observed"]["loader"]
    out["inventory"] = cross["inventory"]
    original = read(out["inventory"])["lanes"][lse.KEY]["loader"]
    out["loader"], out["loader_package"] = loader["observed"], loader["package"]
    out["loader_build_id"] = loader["build_id"]
    relative = "usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1"
    require(out["loader"] == original["binary"] == pin(sysroot / relative)
            and out["loader_build_id"] == original["build_id"]
            and checked(out["loader_package"]) == checked(out["cross"]).parent / "trees/libc6-arm64-cross" / relative
            and checked(out["loader_package"]).read_bytes() == checked(out["loader"]).read_bytes(),
            "changed loader or package")
    elf.compare(out, directory, lse)
    require(tree_identity(source) == out["source"] and tree_identity(sdk) == out["sdk"]
            and jump.linux.linux.verify_sysroot(config) == out["sysroot"], "changed source, SDK or sysroot")
    for row in out["units"].values():
        for item in [*row["includes"], *(v for v in row.values() if isinstance(v, dict))]:
            checked(item)
    for cmd in out["commands"]:
        checked(cmd["stdout"])
        checked(cmd["stderr"])
        if "tool" in cmd:
            checked(cmd["tool"])
    for entry in out["inputs"].values():
        checked(entry["file"])
    for item in [out["inventory"], out["loader_package"], *out["build_inputs"], *out["tools"], *out["configuration"], out["libc"], out["loader"],
                 *out["helpers"], out["dependencies"], out["toolchain"], out["cross"]]:
        checked(item)
    require(len(out["units"]) == 2 * len(UNITS) and out["shared_text"].keys() == UNITS.keys(),
            "incomplete original source build")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependencies", required=True, type=Path)
    parser.add_argument("--objdump", required=True, type=Path, help="trusted SDK llvm-objdump")
    parser.add_argument("--sdk", required=True, type=Path, help="original jump_lse.py output's sdk subdirectory")
    parser.add_argument("--cache", type=Path, help="offline directory containing pinned gawk and libsigsegv2 .deb files")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    directory = args.output.resolve()
    directory.mkdir(mode=0o700)
    out = dict(schema="ostadix.lua-aarch64-glibc-setjmp/v1", status="FAILED", commands=[], inputs={}, failures=[],
               host=platform.uname()._asdict(), units={}, shared_text={}, **lse.edge.GATES,
               scope="Native glibc make fragment and shared .text bytes only. No full package or runtime build.",
               target_executed=False, ocore_lowering_qualified=False, full_glibc_build=False,
               pointer_guard_qualified=False, loader_binding_qualified=False, static_archive_qualified=False)
    out["host"].pop("node")
    try:
        require(sys.platform.startswith("linux") and platform.machine() == "x86_64", "requires Linux x86-64")
        out["helpers"] = [pin(mod) for mod in (__file__, elf.__file__, lse.__file__, lse.elf.__file__)]
        observe(out, directory, args)
        if not out["failures"]:
            out["status"] = "SETJMP_SHARED_TEXT_MATCH"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    (directory / "setjmp.json").write_text(json.dumps(out, indent=2, allow_nan=False) + "\n")
    print(json.dumps(dict(status=out["status"], units=len(out["units"]), failures=out["failures"])))
    return int(out["status"] != "SETJMP_SHARED_TEXT_MATCH")


if __name__ == "__main__":
    sys.exit(main())
