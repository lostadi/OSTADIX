#!/usr/bin/env python3
"""Rebuild the original glibc atexit.oS selected by a trusted local chibicc capture.

Requires the trusted original checkout and files, jump_host.py's source/ and
jump_sources.py's trees/glibc-2.39/, a matching Ubuntu amd64 host, bubblewrap
and the build prerequisites of jump_glibc.py. An optional offline cache has
the same layout as packages/inputs/ from a previous invocation. The build
can read host files. Only use trusted local captures, sources and tools.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import shlex
import sys


SPEC = importlib.util.spec_from_file_location("jump_glibc", Path(__file__).resolve().parents[1] / "lua/jump_glibc.py")
glibc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(glibc)
lse, linux, one = glibc.lse, glibc.jump.linux, glibc.jump.one
src, check, require, pin = lse.src, linux.check, glibc.require, glibc.pin
exact = check.exact_json
NAME = "atexit.oS"
# Full configured source and SDK identities, including symlinks and execute bits.
HOST = "e5b61cd04214d5daab3f0facf4820851afebbe13910607654eca7a7e1ebd5365"
SDKS = {"aarch64": glibc.SDK, "riscv64": "8cc1cbe4ea039e51711280dc614527a4c6826992eb7fe377268ad88def2ea180"}
# Archive and individual object identities for this glibc profile.
PINS = {
    "x86_64": ("8fc3f78f6a5cac0cbe80a4fd96a00dcf5269425941fa33a0f2b7d25b96941662",
               "b9c2d744fc508b6ddc9a60365c9e71722ed9a202d35b4e96e8669d30df41da19"),
    "aarch64": ("7a0595e07a7542493525a2fe4947272ab1840509d86d480ed6d239447c06d1ac",
                "2b64483b6e1890a47a5fd84f7307cc3d654ac195bba59d301e4202d3e35d174f"),
    "riscv64": ("a66db7e728e98a15eb1d1c7940878a35c91ecef85f44deeea1ffc530e96913b8",
                "193b8808174a0be6dc6a0238aad70782f39918d62399d4d8d0957cb40c8f619f"),
}
# Ordered, root-relative argv and GCC dependency paths of this one object.
ACTIONS = {
    "x86_64": "f4abe5037c4f871c201ea70b8a1d79829f34c8c431af097b6244edc5d35ad5a0",
    "aarch64": "169ced2f2cc7586d00dfbd8795253f543552c785eb8b34d0dfb4cf507b093141",
    "riscv64": "c37cc5f8cf6ca6e660f500639fd24d2e70070eca34db2180fea52dd162cdeb14",
}
AWK = "2cbb5373e39b2606edb07507d88850b8e6196f9d8b3b40eec9dd3f979ead7fc0"
STRIP = ["--strip-debug", "--remove-section=.comment", "--remove-section=.note"]


def inputs(report):
    require(report["schema"] == "ocore-original-runtime-acceptance-result-v1"
            and report["name"] == "complete-original-chibicc" and report["stage"] == "complete"
            and report["tools_stable"] is True and report["isa_inputs_stable"] is True
            and exact(report["isa_inputs_before"]) == exact(report["isa_inputs_after"])
            and report["profile"] == pin(check.OBJECT_ROUTING.with_name("chibicc.profile.json")),
            "expected a completed chibicc capture from this checkout")
    config = src.read(report["toolchain"])
    require(exact(config["tools"]) == exact(report["tools_before"]) == exact(report["tools_after"]),
            "toolchain changed")
    targets = linux.check_catalog(report, src.read(report["profile"]))
    lanes = {row["id"]: row for row in report["targets"]}
    require(len(lanes) == len(report["targets"]) and targets.keys() == lanes.keys()
            and {v[1] for v in linux.ROUTES.values()} == PINS.keys()
            and all(lanes[key]["requested_target"] == targets[key]["target"] for key in targets),
            "missing, repeated or unsupported target")
    checker = check.routing_checker(report["isa_inputs_before"][str(check.OBJECT_ROUTING)])
    return config, targets, checker


def selected(arch, program):
    row = one(r for r in program["selections"] if r["symbol"] == "atexit")
    archive = one(a for a in program["archives"] if row["provider_index"] in a["provider_indices"])
    member, symbols = row["member"], program["inspected"][row["extracted"]]
    require(program["name"] == "chibicc" and row["reference"] == "main.o"
            and row["extracted"] == row["archive"] + "(" + NAME + ")"
            and Path(row["archive"]).name == "libc_nonshared.a" and member["member"] == NAME
            and (archive["original"]["sha256"], member["sha256"]) == PINS[arch]
            and symbols["object"]["sha256"] == member["sha256"]
            and symbols["defined"] == ["atexit"] and symbols["undefined"] == ["__cxa_atexit", "__dso_handle"],
            "wrong atexit selection, identities or symbol boundary")
    return dict(output=program["output"], linker=program["linker"], archive_trace=program["archive_trace"],
                archive=archive, selection=row, symbols=symbols)


def original(report_pin, key, checker):
    """Reconstruct linker events and cross-check each retained nm observation."""
    hosted = linux.hosted
    report, target, lane, product, capture, _, stage = hosted.validated_capture(
        report_pin, hosted.ACCEPTANCE / "chibicc.profile.json", hosted.REVISION, key)
    require(capture["units"] and exact(stage("complete_original_unit_selection")) == exact(
        dict(required_units=len(capture["units"]), capture=lane["capture"])), "incomplete original unit selection")
    retained = stage("observed_reference_archive_inputs")
    program = one(retained["programs"])
    tool = pin(report["tools_before"][target["frontend_tools"]["--native-runtime-llvm-nm"]]["path"])
    require(tool == report["tools_before"]["nm"], "symbol tool changed")
    root = product.parent / "independent/archive-inputs"

    def inspect(linker, label, payload):
        folder = root / hashlib.sha256(exact([linker, label])).hexdigest()
        path = folder / "original.o"
        require(path.read_bytes() == payload, "wrong retained archive input")
        header = check.check_diagnostic_object(path, target)
        argv = [tool["path"], "--extern-only", "--no-demangle", "--format=posix", str(path)]
        command = one(c for c in report["commands"] if c["argv"] == argv)
        require(command["cwd"] == str(folder) and type(command["exit_code"]) is int
                and command["exit_code"] == 0 and not command.get("timed_out")
                and command["stdout"] == pin(folder / "symbols.stdout")
                and command["stderr"] == pin(folder / "symbols.stderr") and command["stderr"]["bytes"] == 0,
                "incomplete original symbol command")
        defined, undefined = checker.original_symbols(check.pinned_isa_buffer(command["stdout"])[1])
        return dict(object=header, llvm_nm=tool, stdout=command["stdout"], stderr=command["stderr"],
                    defined=sorted(defined), undefined=sorted(undefined))

    rebuilt = checker.reference_archive_inputs(
        capture, target, stage("observed_reference_link_inputs"), stage("observed_reference_output_roles"),
        report["tools_before"], read_pin=check.pinned_isa_buffer, inspect=inspect)
    require(exact(rebuilt) == exact(retained), "changed original archive evidence")
    return dict(capture=lane["capture"], source_receipt=lane["source_receipt"],
                **selected(linux.ROUTES[key][1], program))


def packages(out, root, cache):
    """Verify the fixed Noble archive and extract both cross compilers in isolation."""
    root.mkdir()
    fetch = src.Selection(root, cache, out)
    key = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
    out["keyring"] = pin(key)
    index = fetch.indices(key)["Packages"]
    for remote, identity in glibc.AWK.items():
        name, version, _ = Path(remote).name.split("_")
        row = src.package(index, name, ("1:" if name == "gawk" else "") + version)
        require((row["Filename"], row["SHA256"], int(row["Size"])) == (remote, *identity), "changed awk package")
        deb = fetch.get(Path(remote).name, remote, *identity)
        fetch.run("unpack-" + deb.name, ["dpkg-deb", "-x", deb, root / "awk"])
    out["sdks"]["awk"] = glibc.tree_identity(root / "awk")
    require(out["sdks"]["awk"]["sha256"] == AWK, "changed awk tools")
    for arch, expected in SDKS.items():
        triple = arch + "-linux-gnu"
        distro = "arm64" if arch == "aarch64" else arch
        gcc = ["gcc-13-" + triple, "cpp-13-" + triple, "libgcc-13-dev-" + distro + "-cross"]
        sdk = root / arch
        for name in gcc + ["binutils-" + triple, "libsframe1"]:
            row = src.package(index, name, lse.BASE + "cross1" if name in gcc else lse.BINUTILS)
            require(row["Architecture"] in ("amd64", "all") and
                    ((row["Source"] == "gcc-13-cross (14ubuntu4)" and row["Built-Using"] == f"gcc-13 (= {lse.BASE})")
                     if name in gcc else row["Source"] == "binutils"), "unexpected tool origin")
            remote = row["Filename"]
            file = Path(remote).name
            deb = (src.checked(out["inputs"][file]["file"]) if file in out["inputs"]
                   else fetch.get(file, remote, row["SHA256"], int(row["Size"])))
            fetch.run("unpack-" + arch + "-" + name, ["dpkg-deb", "-x", deb, sdk])
        out["sdks"][arch] = glibc.tree_identity(sdk)
        require(out["sdks"][arch]["sha256"] == expected, "changed cross SDK")


def action(source, build, sdk, sysroot, log, cc):
    obj = build / "stdlib" / NAME
    depfile = Path(str(obj) + ".dt")
    fields = glibc.dependencies(obj, depfile.read_text())
    files = []
    for path in fields[1:]:
        item = (source / "stdlib" / path).resolve(strict=True)
        require(any(item.is_relative_to(root) for root in (source, build, sdk, sysroot)),
                "unexpected compiler input " + path)
        files.append(pin(item))
    argv = one(shlex.split(row) for row in log.splitlines() if f"-o {obj} " in row)
    require(fields[1] == "atexit.c" and files[0] == pin(source / "stdlib/atexit.c")
            and argv[:len(cc) + 2] == cc + ["atexit.c", "-c"]
            and argv[-8:] == ["-o", str(obj), "-MD", "-MP", "-MF", str(depfile), "-MT", str(obj)]
            and {"-DPIC", "-fPIC", "-DLIBC_NONSHARED=1", "-DMODULE_NAME=libc"} <= set(argv)
            and "-DSHARED" not in argv, "unexpected glibc compile action")
    return dict(argv=argv, cwd=str(source / "stdlib"), source=files[0], includes=files[1:],
                dependencies=pin(depfile), object=pin(obj))


def build_member(lane, directory, source, root, arch, spec):
    """Build just stdlib/atexit.oS using glibc's own configure and Make rules."""
    host = arch == "x86_64"
    triple = arch + "-linux-gnu"
    tools = directory.parent / "packages"
    sdk, sysroot = (Path("/usr/lib/gcc"), Path("/usr")) if host else (tools / arch, root)
    bindir = Path("/usr/bin") if host else sdk / "usr/bin"
    distro = {"x86_64": "amd64", "aarch64": "arm64", "riscv64": "riscv64"}[arch]
    lane["build_inputs"] = [pin(source / p) for p in (
        "configure", "Makeconfig", "Makerules", "stdlib/Makefile", "debian/rules",
        "debian/rules.d/build.mk", "debian/sysdeps/linux.mk", "debian/sysdeps/" + distro + ".mk")]
    gcc = bindir / (triple + ("-gcc" if host else "-gcc-13"))
    strip = bindir / (triple + "-strip")
    awk = tools / "awk"
    lane["tools"] = [pin(p) for p in (gcc, strip, bindir / (triple + "-as"), awk / "usr/bin/gawk",
                                      "/usr/bin/bwrap", "/usr/bin/make", "/usr/bin/gcc",
                                      "/usr/bin/bison", "/usr/bin/python3", "/bin/bash", "/bin/sh")]
    build = directory / "build"
    build.mkdir()
    cc = [str(gcc)] + (["-Wl,--hash-style=both", "-U_FILE_OFFSET_BITS", "-U_TIME_BITS"] if host
                       else ["--sysroot=" + str(root)])
    flags = f"-pipe -O2 -g -fdebug-prefix-map={source}=." + (" -O3" if host else "") + " -fno-omit-frame-pointer"
    extras = []
    if arch != "riscv64":
        flags += " -mno-omit-leaf-frame-pointer"
        extras = ["--enable-multi-arch", "--enable-cet" if host else "--enable-memory-tagging"]
    version = "2.43-2ubuntu2.9" if host else src.GLIBC
    env = dict(PATH=f"{bindir}:{awk}/usr/bin:/usr/bin:/bin", LD_LIBRARY_PATH=":".join(
        str(d / "usr/lib/x86_64-linux-gnu") for d in ([awk] if host else [sdk, awk])),
        LANG="C", LC_ALL="C", TZ="UTC", HOME=str(build), TMPDIR=str(build), CC=" ".join(cc),
        BUILD_CC="/usr/bin/gcc", CXX=":", MAKEINFO=":", AUTOCONF="false", CFLAGS=flags)

    def run(label, *args):
        argv = ["/usr/bin/bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                "--bind", build, build, "--unshare-net", "--chdir", build, "--", *args]
        result = linux.command(lane, directory, label, argv, directory, dict(env))
        require(result["status"] == 0, label + " failed")
        return result

    headers = root / "usr" / triple / "include"
    if host:
        # Debian merges the Linux and multiarch asm/ headers before configuring.
        (build / "debian").mkdir()
        run("headers", "/usr/bin/make", "-f", source / "debian/sysdeps/linux.mk",
            "DEB_BUILD_PROFILES=pkg.glibc.nosystemtap", "LINUX_HEADERS=/usr/include",
            "DEB_HOST_GNU_TYPE=" + triple, "DEB_HOST_MULTIARCH=" + triple, "mkincludedir")
        headers = build / "debian/include"
        env["CPPFLAGS"] = "-isystem " + str(headers)
    run("configure", source / "configure", "--host=" + triple, "--build=x86_64-linux-gnu",
        "--prefix=/usr", "--enable-add-ons=libidn,", "--without-selinux", "--disable-crypt",
        "--enable-bind-now", "--enable-fortify-source", "--enable-stackguard-randomization",
        "--enable-stack-protector=strong", "--disable-werror", "--with-pkgversion=Ubuntu GLIBC " + version,
        "--with-default-link=no", "--with-bugurl=https://bugs.launchpad.net/ubuntu/+source/glibc/+bugs",
        "--with-timeoutfactor=" + ("100" if arch == "riscv64" else "25"), "--with-headers=" + str(headers),
        "--enable-kernel=3.2", *extras)
    params = ["BUILD_CC = /usr/bin/gcc", f"CFLAGS = {flags}", f"ASFLAGS = {flags}",
              f"BUILD_CFLAGS = -O2 -g -fdebug-prefix-map={source}=.", "LDFLAGS =",
              "BASH := /bin/bash", "SHELL := /bin/bash", "LIBGD = no"]
    (build / "configparms").write_text("\n".join(params) + "\n")
    lane["configuration"] = [pin(build / p) for p in ("configparms", "config.make", "config.h", "config.log",
                                                     "config.status", "Makefile")]
    obj = build / "stdlib" / NAME
    log = run("make", "/usr/bin/make", "-r", "-C", source / "stdlib", f"objdir={build}", obj)
    command = lane["compile"] = action(source, build, sdk, sysroot, src.checked(log["stdout"]).read_text(), cc)
    lane["action_sha256"] = glibc.action_digest({NAME: command}, source, build, sdk, sysroot)
    require(lane["action_sha256"] == ACTIONS[arch], "changed compiler arguments or dependency paths")
    stripped = build / "stripped.oS"
    run("strip", strip, *STRIP, "-o", stripped, obj)
    lane["stripped"] = check.check_diagnostic_object(stripped, spec)
    src.checked(command["object"])


def compare(lane, directory, spec):
    lane["identical"] = False
    original_file = directory / NAME
    stripped = directory / "build/stripped.oS"
    require(original_file.resolve(strict=True) == original_file and stripped.resolve(strict=True) == stripped
            and not original_file.samefile(stripped), "expected distinct original and stripped objects")
    for path, field in ((original_file, "original"), (stripped, "stripped")):
        require(exact(check.check_diagnostic_object(path, spec)) == exact(lane[field]), "changed " + field)
    lane["identical"] = original_file.read_bytes() == stripped.read_bytes()
    require(lane["identical"], "stripped object differs from original archive member")


def recheck_logs(commands):
    for command in commands:
        for name in ("stdout", "stderr", "tool"):
            if name in command:
                src.checked(command[name])


def observe(out, directory, args):
    require((platform.system(), platform.machine()) == ("Linux", "x86_64"), "requires an x86-64 Linux host")
    out["report"] = pin(args.report)
    report = src.read(out["report"])
    config, targets, checker = inputs(report)
    out["host"] = dict(isa=platform.machine(), kernel=platform.release(), cpu=next(
        row.partition(":")[2].strip() for row in Path("/proc/cpuinfo").read_text().splitlines()
        if row.startswith("model name")))
    out["helpers"] = [pin(p) for p in (__file__, glibc.__file__, lse.__file__, src.__file__,
                                      linux.__file__, linux.linux.__file__, linux.isa.__file__, linux.hosted.__file__,
                                      check.__file__, check.OBJECT_ROUTING)]
    out["toolchain"] = report["toolchain"]
    out["sysroot"] = linux.linux.verify_sysroot(config)
    root = Path(config["clang_targets"][lse.KEY]["sysroot"])
    host, cross = args.host_source.resolve(strict=True), args.cross_source.resolve(strict=True)
    require(all(re.fullmatch(r"/[-+./_a-zA-Z0-9]+", str(p)) for p in (directory, host, cross, root)),
            "use simple absolute build paths")
    out["sources"] = {str(p): glibc.tree_identity(p) for p in (host, cross)}
    require(out["sources"][str(host)]["sha256"] == HOST and out["sources"][str(cross)]["sha256"] == glibc.SOURCE,
            "unexpected glibc source tree")
    packages(out, directory / "packages", args.cache.resolve(strict=True) if args.cache else None)
    for key, spec in targets.items():
        arch = linux.ROUTES[key][1]
        dest = directory / key
        dest.mkdir()
        lane = out["lanes"][key] = dict(commands=[], identical=False)
        try:
            evidence = lane["reference"] = original(out["report"], key, checker)
            member = evidence["symbols"]["object"]
            path = dest / NAME
            path.write_bytes(Path(member["path"]).read_bytes())
            lane["original"] = check.check_diagnostic_object(path, spec)
            require(lane["original"]["sha256"] == member["sha256"], "changed original member")
            build_member(lane, dest, host if arch == "x86_64" else cross, root, arch, spec)
            compare(lane, dest, spec)
            require(exact(original(out["report"], key, checker)) == exact(evidence),
                    "changed original extraction")
            action_record = lane["compile"]
            for item in [*lane["tools"], *lane["configuration"], *lane["build_inputs"], *action_record["includes"],
                         action_record["source"], action_record["dependencies"], action_record["object"]]:
                src.checked(item)
        except Exception as exc:
            out["failures"].append(f"{key}: {type(exc).__name__}: {exc}")
    require(out["lanes"].keys() == targets.keys() and linux.linux.verify_sysroot(config) == out["sysroot"],
            "missing target or changed sysroot")
    require(all(glibc.tree_identity(Path(p)) == saved for p, saved in out["sources"].items())
            and all(glibc.tree_identity(directory / "packages" / k) == v for k, v in out["sdks"].items()),
            "glibc source or SDK changed")
    recheck_logs(out["commands"])
    for key, lane in out["lanes"].items():
        recheck_logs(lane["commands"])
        if lane["identical"]:
            compare(lane, directory / key, targets[key])
    for item in [out["report"], out["toolchain"], out["keyring"], *out["helpers"],
                 *(r["file"] for r in out["inputs"].values())]:
        src.checked(item)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("report", "host-source", "cross-source", "output"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--cache", type=Path, help="offline Noble indexes and packages")
    args = parser.parse_args()
    directory = args.output.absolute()
    if any(directory.resolve().is_relative_to(root.resolve()) for root in
           (args.host_source, args.cross_source, args.cache) if root):
        parser.error("place the output outside the source and cache trees")
    try:
        directory.mkdir()
        directory = directory.resolve(strict=True)
    except OSError as exc:
        parser.error(str(exc))
    out = dict(schema="ostadix.chibicc-glibc-atexit/v1", status="FAILED", commands=[], inputs={}, sdks={},
               failures=[], lanes={}, runtime_accepted=False, compiler_semantics_qualified=False,
               source_provider_ownership_complete=False, native_execution_qualified=False,
               dependency_closure_complete=False,
               scope="Isolated glibc configure and Make rebuild using GCC and target strip. "
                     "Exact selected member bytes only. No O-core import, final link or execution.")
    try:
        observe(out, directory, args)
        if not out["failures"]:
            out["status"] = "SELECTED_OBJECTS_MATCHED"
    except Exception as exc:
        out["failures"].append(f"{type(exc).__name__}: {exc}")
    path = directory / "objects.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(dict(result=pin(path), status=out["status"], failures=out["failures"])))
    return int(bool(out["failures"]))


if __name__ == "__main__":
    sys.exit(main())
