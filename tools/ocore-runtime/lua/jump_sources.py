#!/usr/bin/env python3
"""Bind Lua's observed AArch64 and RV64 providers to Ubuntu Noble source candidates.

Use a trusted jump_providers.py inventory. Requires Python 3.11+, python3-debian, ubuntu-keyring,
gpgv, gpg, dpkg-dev, GNU patch/tar, the original GNU readelf and the LLVM SDK
containing llvm-nm, llvm-readelf and llvm-symbolizer. Without --input-cache,
curl downloads the pinned release inputs from archive.ubuntu.com. With it,
all acquisition is offline. Run in a new output directory.
"""
import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

BASE = "https://archive.ubuntu.com/ubuntu/"
RELEASE = "cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0"
UBUNTU = "F6ECB3762474EDA9D21B7022871920D1991BC93C"
UPSTREAM = "7273542B39962DF7B299931416792B4EA25340F8"
GLIBC = "2.39-0ubuntu8"
CROSS = "68ubuntu5"
BUILT_USING = ("binutils (= 2.42-4ubuntu2), linux (= 6.8.0-25.25), "
               "gcc-13 (= 13.2.0-23ubuntu4), glibc (= 2.39-0ubuntu8)")
TARGETS = {
    "aarch64-aapcs64": ("arm64", "aarch64", "GLIBC_2.17", "ld-linux-aarch64.so.1", "R_AARCH64_CALL26"),
    "riscv64-lp64d": ("riscv64", "riscv64", "GLIBC_2.27", "ld-linux-riscv64-lp64d.so.1", "R_RISCV_CALL_PLT"),
}
PATCHES = ["dpkg-shlibs.patch", "local-kill-locales.patch", "glibc-build-tools.diff", "disable-werror.patch"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def one(items):
    item, = items
    return item


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def pin(path):
    path = Path(path).resolve(strict=True)
    with path.open("rb") as stream:
        return {"path": str(path), "bytes": path.stat().st_size,
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest()}


def checked(record):
    require(type(record.get("bytes")) is int and pin(record["path"]) == record,
            "file identity changed: " + record["path"])
    return Path(record["path"])


def read(record):
    data = checked(record).read_bytes()
    require(hashlib.sha256(data).hexdigest() == record["sha256"], "JSON changed while reading")
    return json.loads(data, object_pairs_hook=unique)


def hashes(value):
    table = {}
    for line in value.splitlines():
        if line.strip():
            sha, size, name = line.split()
            require(name not in table and re.fullmatch("[0-9a-f]{64}", sha), "ambiguous checksum table")
            table[name] = (sha, int(size))
    return table


def deb822(data):
    from debian.deb822 import Deb822
    return Deb822(data)


def package_record(index, name, version):
    prefix = ("Package: " + name + "\n").encode()
    entry = one(p for p in index.split(b"\n\n") if p.startswith(prefix))
    require(one(line for line in entry.splitlines() if line.startswith(b"Version: ")) ==
            ("Version: " + version).encode(), "wrong package version")
    return entry


def package(index, name, version):
    entry = deb822(package_record(index, name, version))
    require(entry["Package"] == name and entry["Version"] == version, "wrong package identity")
    return entry


def verified_signer(status, expected):
    signatures = re.findall(r"^\[GNUPG:\] VALIDSIG ([0-9A-F]{40}) ", status, re.M)
    require(signatures == [expected], "missing or unexpected signing key")


class Selection:
    def __init__(self, out, cache, result):
        self.out, self.cache, self.result = out, cache, result
        for name in ("logs", "gnupg", "inputs", "inputs/sources", "inputs/binary", "trees"):
            (out / name).mkdir()

    def run(self, label, argv, cwd=None):
        cwd = cwd or self.out
        argv = list(map(str, argv))
        env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "TMPDIR": str(self.out),
               "GNUPGHOME": str(self.out / "gnupg"), "HOME": str(self.out)}
        argv[0] = shutil.which(argv[0], path=env["PATH"]) or argv[0]
        tool = pin(argv[0])
        log = {"argv": argv, "cwd": str(cwd), "tool": tool}
        self.result["commands"].append(log)
        files = [self.out / "logs" / (label + ext) for ext in (".stdout", ".stderr")]
        with files[0].open("xb") as stdout, files[1].open("xb") as stderr:
            log["exit_code"] = subprocess.run(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr,
                                              timeout=180).returncode
        log.update(stdout=pin(files[0]), stderr=pin(files[1]))
        checked(tool)
        require(log["exit_code"] == 0, "command failed: " + label)
        return files[0].read_text(errors="replace")

    def get(self, logical, remote, sha, size):
        require(all(re.fullmatch(r"[a-zA-Z0-9+._/-]+", p) and not p.startswith("/")
                    and ".." not in p.split("/") for p in (logical, remote)), "invalid archive path")
        dest = self.out / "inputs" / logical
        if self.cache:
            source = (self.cache / logical).resolve(strict=True)
            require(source.is_relative_to(self.cache) and source.is_file(), "archive escapes cache")
            shutil.copyfile(source, dest)
        else:
            self.run("fetch-" + dest.name, ["curl", "-q", "--fail", "--silent", "--show-error",
                     "--location", "--proto", "=https", "--max-filesize", size, "--retry", "2",
                     "--output", dest, BASE + remote])
        p = pin(dest)
        require((p["sha256"], p["bytes"]) == (sha, size), "archive identity mismatch: " + logical)
        self.result["inputs"][logical] = {"url": BASE + remote, "file": p}
        return dest

    def indices(self, key):
        signed = self.get("InRelease", "dists/noble/InRelease", RELEASE, 255850)
        release = self.out / "Release"
        status = self.run("release", ["gpgv", "--keyring", key, "--status-fd", "1",
                                      "--output", release, signed])
        verified_signer(status, UBUNTU)
        fields = deb822(release.read_bytes())
        require([fields[k] for k in ("Origin", "Suite", "Codename", "Version")] ==
                ["Ubuntu", "noble", "noble", "24.04"], "unexpected distribution")
        self.result.update(signer=UBUNTU, release=pin(release), release_date=fields["Date"])
        table = hashes(fields["SHA256"])
        indices = {}
        for local, remote in [("Sources", "main/source/Sources"), ("Packages", "main/binary-amd64/Packages"),
                              ("Universe", "universe/binary-amd64/Packages")]:
            path = self.get(local + ".xz", "dists/noble/" + remote + ".xz", *table[remote + ".xz"])
            raw = lzma.decompress(path.read_bytes())
            require((hashlib.sha256(raw).hexdigest(), len(raw)) == table[remote], "wrong uncompressed index")
            indices[local] = raw
        return indices

    def source(self, index, name, version):
        entry = package(index, name, version)
        archives = hashes(entry["Checksums-Sha256"])
        records = {}
        for filename, identity in archives.items():
            require(filename.startswith(name + "_") and Path(filename).name == filename,
                    "wrong source filename")
            records[filename] = self.get("sources/" + filename, entry["Directory"] + "/" + filename, *identity)
        dsc = name + "_" + version + ".dsc"
        descriptor = deb822(records[dsc].read_bytes())
        require(descriptor["Source"] == name and descriptor["Version"] == version
                and hashes(descriptor["Checksums-Sha256"]) == {f: v for f, v in archives.items() if f != dsc},
                "source descriptor differs from signed archive index")
        self.result["sources"][name] = {"version": version, "archives": list(archives)}
        tree = self.out / "trees" / name
        # Uploader verification is separate. All files must already match the
        # authenticated Ubuntu source index including the .dsc itself.
        self.run("extract-" + name, ["dpkg-source", "--extract", records[dsc], tree])
        return tree

    def binary(self, index, name):
        is_source = name == "glibc-source"
        version = GLIBC if is_source else GLIBC + "cross1"
        entry = package(index, name, version)
        archive = self.get("binary/" + Path(entry["Filename"]).name, entry["Filename"],
                           entry["SHA256"], int(entry["Size"]))
        control = deb822(self.run("control-" + name, ["dpkg-deb", "--field", archive]))
        source = "glibc" if is_source else f"cross-toolchain-base ({CROSS})"
        require(control["Package"] == name and control["Version"] == version and control["Source"] == source
                and control["Architecture"] == "all" and (is_source or control["Built-Using"] == BUILT_USING),
                "binary package lineage differs")
        self.result["packages"][name] = {"version": version, "source": source, "archive": archive.name,
                                         "built_using": control.get("Built-Using")}
        tree = self.out / "trees" / name
        self.run("extract-" + name, ["dpkg-deb", "--extract", archive, tree])
        return tree

    def prepare(self, indices):
        original = self.source(indices["Sources"], "glibc", GLIBC)
        cross = self.source(indices["Sources"], "cross-toolchain-base", CROSS)
        key = original / "debian/upstream/signing-key.asc"
        keyring = self.out / "upstream.gpg"
        self.run("dearmor", ["gpg", "--batch", "--dearmor", "--output", keyring, key])
        archive = self.out / "inputs/sources/glibc_2.39.orig.tar.xz"
        verified_signer(self.run("upstream", ["gpgv", "--keyring", keyring, "--status-fd", "1",
                                               str(archive) + ".asc", archive]), UPSTREAM)
        self.result.update(upstream_signer=UPSTREAM, upstream_key=pin(key))
        # Replay only init-glibc's source selection and patch order. Never
        # invoke package build scripts or claim configure/build completion.
        src = self.binary(indices["Universe"], "glibc-source") / "usr/src/glibc"
        tree = self.out / "trees/glibc-2.39"
        tar = src / "glibc-2.39.tar.xz"
        self.run("unpack-stage2", ["tar", "-xf", tar, "-C", tree.parent])
        shutil.copytree(src / "debian", tree / "debian", symlinks=True)
        patches = cross / "debian/patches"
        series = patches / "glibc/ubuntu/series"
        require(series.read_text().splitlines() == PATCHES, "unexpected Ubuntu cross patch list")
        ordered = [series.parent / name for name in PATCHES] + [patches / "glibc-updates.diff"]
        for path in ordered:
            self.run("apply-" + path.name, ["patch", "--batch", "--forward", "-p1", "-i", path], tree)
        self.result.update(stage2_archive=pin(tar), cross_rules=pin(cross / "debian/rules"),
                           series=pin(series), patches=list(map(pin, ordered)),
                           stage2_rules=[pin(tree / "debian" / f) for f in
                                         ["rules", "rules.d/build.mk", "sysdeps/linux.mk",
                                          "sysdeps/arm64.mk", "sysdeps/riscv64.mk"]])
        return original, tree


def addresses(symbols, raw_nm_text):
    result = {}
    for line in raw_nm_text.splitlines():
        fields = line.split()
        if fields and fields[0] in symbols:
            name, kind, address, size = fields
            require(kind in ("W", "t", "T") and name not in result and int(size, 16) > 0,
                    "invalid or ambiguous debug symbol")
            result[name] = (int(address, 16), int(size, 16))
    require(result.keys() == symbols.keys(), "missing debug symbol")
    return result


def debug_map(symbols, raw_nm_text, llvm_symbolizer_json, original_tree, staged_tree):
    """Map each entry PC to an exact pair of source candidates, not a call graph."""
    slots = addresses(symbols, raw_nm_text)
    rows = json.loads(llvm_symbolizer_json, object_pairs_hook=unique)
    require(len(rows) == len(slots), "incomplete DWARF output")
    mapped = {}
    for name, (address, size) in slots.items():
        unit = one(r for r in rows if int(r["Address"], 16) == address)
        site = one(unit["Symbol"])
        relative = os.path.normpath(site["FileName"])
        require(int(site["StartAddress"], 16) == address and relative == symbols[name]
                and not os.path.isabs(relative) and ".." not in Path(relative).parts, "wrong DWARF site")
        paths = [tree / relative for tree in (original_tree, staged_tree)]
        require(all(p.resolve(strict=True) == p for p in paths)
                and paths[0].read_bytes() == paths[1].read_bytes(), "source candidates differ")
        line = site["Line"]
        require(type(line) is int and 1 <= line <= len(paths[0].read_bytes().splitlines()),
                "source line out of bounds")
        mapped[name] = {"address": address, "size": size, "dwarf": site, "relative": relative,
                        "package_source": pin(paths[0]), "stage2_source": pin(paths[1])}
    return mapped


def expected_sources(arch):
    arch_dir = {"aarch64": "aarch64", "riscv64": "riscv"}[arch]
    symbols = {"_setjmp": f"sysdeps/{arch_dir}/setjmp.S", "__sigsetjmp": f"sysdeps/{arch_dir}/setjmp.S",
               "__longjmp": f"sysdeps/{arch_dir}/__longjmp.S", "__sigjmp_save": "setjmp/sigjmp.c",
               "_longjmp": "setjmp/longjmp.c", "_longjmp_unwind": "sysdeps/nptl/jmp-unwind.c",
               "__sigprocmask": "sysdeps/unix/sysv/linux/sigprocmask.c",
               "__pthread_cleanup_upto": "nptl/pthread_cleanup_upto.c", "__pthread_sigmask": "nptl/pthread_sigmask.c",
               "__stack_chk_fail": "debug/stack_chk_fail.c", "__libc_fatal": "sysdeps/posix/libc_fatal.c"}
    if arch == "aarch64":
        symbols["__libc_arm_za_disable"] = "sysdeps/aarch64/__arm_za_disable.S"
    return symbols


def same_bytes(record, candidate):
    source = checked(record)
    require(source.read_bytes() == candidate.read_bytes(), "package file differs from observed " + source.name)
    return pin(candidate)


def check_declarations(ldo):
    module = read(ldo["module"])
    declarations = {}
    for name in ("_setjmp", "_longjmp"):
        function = one(f for f in module["functions"] if f["name"] == name)
        signature = function["signature"]
        declarations[name] = {"params": [module["types"][i] for i in signature["params"]],
                              "result": module["types"][signature["result"]], "signature": signature,
                              "raw_control_effects": function.get("control_effects")}
    require(declarations == ldo["declarations"]
            and declarations["_setjmp"]["raw_control_effects"]["returns_twice"] is True,
            "crossed original declarations")


def select_input(inventory):
    require(inventory["schema"] == "ostadix.lua-hosted-jump-providers/v1"
            and inventory["status"] == "HOSTED_OBSERVED" and inventory["failures"] == []
            and set(inventory["lanes"]) == set(TARGETS) | {"x86_64-sysv"}
            and all(inventory[k] is False for k in ("source_provider_ownership_complete", "provider_qualified",
                "provider_closure", "dependency_closure_complete", "artifact_complete", "runtime_complete",
                "runtime_accepted", "native_execution_qualified", "all_isa_identity_qualified")),
            "expected unqualified hosted Lua jump inventory")
    comparison, report = read(inventory["comparison"]), read(inventory["report"])
    require(comparison["status"] == "HOSTED_MATCH" and comparison["report"] == inventory["report"]
            and report["toolchain"] == inventory["toolchain"]
            and read(inventory["toolchain"])["tools"] == report["tools_before"] == inventory["tools"],
            "crossed Lua report or toolchain")
    return report, comparison


def map_target(selection, indices, inventory, target, trees):
    arch_deb, arch, version, loader, reloc = TARGETS[target]
    report, comparison = select_input(inventory)
    row = one(r for r in report["targets"] if r["id"] == target)
    lane, compared = inventory["lanes"][target], comparison["lanes"][target]
    require(lane["execution"] == "qemu-user" and lane["version"] == version
            and lane["interpreter"] == "/lib/" + loader and lane["capture"] == row["capture"]
            and lane["lowering"] == row["lowering"], "crossed jump inventory lane")
    run = selection.run
    readelf = checked(inventory["readelf"])
    nm = checked(inventory["tools"]["nm"])
    prefix = Path("usr") / (arch + "-linux-gnu")
    libs = selection.binary(indices["Packages"], f"libc6-{arch_deb}-cross") / prefix / "lib"
    headers = selection.binary(indices["Packages"], f"libc6-dev-{arch_deb}-cross") / prefix / "include"
    debug = selection.binary(indices["Universe"], f"libc6-dbg-{arch_deb}-cross") / prefix / "lib/debug/.build-id"
    capture = read(row["capture"])
    trace = one(t for t in capture["native_linkage"]["actual_tool_traces"] if t["kind"] == "linker")
    observed, symbol_tables = {}, {}
    for role, filename in [("loader", loader), ("libc", "libc.so.6")]:
        record = lane[role]["binary"]
        original = checked(record)
        occurrences = [{"index": i, "original": p["original"], "snapshot": p["snapshot"]}
                       for i, p in enumerate(trace["providers"]) if Path(p["original"]["path"]).name == filename]
        require(occurrences and occurrences == lane[role]["inputs"] and all(
                p["original"] == record and checked(p["snapshot"]).read_bytes() == original.read_bytes()
                for p in occurrences), "provider snapshot differs")
        require(original == Path(lane["target_root"]) / "lib" / filename, "unexpected provider path")
        candidate = same_bytes(record, libs / filename)
        notes = run(arch + "-" + role, [readelf, "-W", "-n", "--dyn-syms", original])
        symbol_tables[role] = [s.strip() for s in notes.splitlines()]
        build_id = one(re.findall(r"Build ID: ([0-9a-f]{40})\b", notes))
        require(build_id == lane[role]["build_id"], "provider build ID differs")
        observed[role] = {"observed": record, "package": candidate, "build_id": build_id}
    build_id = observed["libc"]["build_id"]
    debug_file = debug / build_id[:2] / (build_id[2:] + ".debug")
    note = run(arch + "-debug", [nm.with_name("llvm-readelf"), "--notes", debug_file])
    require(re.findall(r"Build ID: ([0-9a-f]+)", note) == [build_id], "wrong debug companion")
    symbols = expected_sources(arch)
    raw = run(arch + "-symbols", [nm, "--format=posix", "--defined-only", debug_file])
    pcs = [hex(a) for a, _ in addresses(symbols, raw).values()]
    located = run(arch + "-lines", [nm.with_name("llvm-symbolizer"), "--output-style=JSON", "--no-inlines",
                                    "-e", debug_file, *pcs])
    mapped = debug_map(symbols, raw, located, *trees)
    for name, binding in (("_setjmp", "GLOBAL"), ("_longjmp", "WEAK")):
        export = lane["libc"]["exports"][name]
        fields = export.split()
        require(export in symbol_tables["libc"]
                and fields[3:6] == ["FUNC", binding, "DEFAULT"] and fields[7] == name + "@@" + version
                and (int(fields[1], 16), int(fields[2])) == (mapped[name]["address"], mapped[name]["size"]),
                "debug address or default export differs")
    ldo = lane["ldo"]
    unit = one(u for u in capture["units"] if Path(u["source"]["path"]).name == "ldo.c")
    module = one(u for u in read(row["lowering"])["units"] if u["id"] == unit["id"])
    require(unit["source"] == ldo["source"] and unit["id"] == ldo["unit_id"]
            and module["lowered"] is False and module["verified"] is True
            and all(module["module"][k] == ldo["module"][k] for k in ("path", "sha256")),
            "wrong original ldo.c unit")
    checked(ldo["source"])
    check_declarations(ldo)
    include = ["setjmp.h", "bits/setjmp.h", "bits/types/struct___jmp_buf_tag.h"]
    pairs = []
    for path in include:
        dep = one(d for d in unit["dependencies"] if Path(d["path"]) == Path(lane["target_root"]) / "include" / path)
        require(dep in ldo["headers"] and len(ldo["headers"]) == len(include), "wrong jump header")
        pairs.append({"observed": dep, "package": same_bytes(dep, headers / path)})
    obj = one(x["object"] for x in compared["objects"] if x["source"] == "ldo.c")
    require(module["object"] == obj and checked(obj) == checked(ldo["module"]).with_name("module.o"),
            "crossed ldo.c object")
    relocs = run(arch + "-relocations", [readelf, "-Wr", obj["path"]])
    calls = [s.strip() for s in relocs.splitlines() if re.search(r"\s_(?:set|long)jmp\s", s)]
    require(sorted(s.split()[2:] for s in calls) ==
            [[reloc, "0000000000000000", name, "+", "0"] for name in ("_longjmp", "_setjmp")],
            "unexpected Lua object jump relocations")
    for kind in ("reference", "diagnostic", "probe"):
        binary = checked(lane[kind]["binary"])
        if kind != "probe":
            require(lane[kind]["binary"] == compared[kind], "crossed comparison executable")
        imports = run(arch + "-" + kind, [readelf, "-W", "--dyn-syms", binary])
        for name in ("_setjmp", "_longjmp"):
            symbol = lane[kind]["imports"][name]
            require(symbol in [s.strip() for s in imports.splitlines()]
                    and symbol.split()[6:8] == ["UND", name + "@" + version], "wrong consumer symbol")
    return {"observed": observed, "debug": pin(debug_file), "sites": mapped, "ldo": ldo,
            "object": obj, "calls": calls, "headers": pairs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--input-cache", type=Path)
    parser.add_argument("--keyring", type=Path, default=Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = {"schema": "ostadix.lua-noble-jump-sources/v1", "status": "FAILED", "commands": [],
              "scope": "Two Ubuntu Noble cross targets only. Package, input and DWARF correspondences "
                       "for selected entry addresses. No configure, build, call-graph or source ownership proof.",
              "inputs": {}, "sources": {}, "packages": {}, "targets": {}, "failures": [],
              "uploader_signatures_verified": False, "configured_build_complete": False,
              "source_provider_ownership_complete": False, "provider_qualified": False,
              "provider_closure": False, "dependency_closure_complete": False, "artifact_complete": False,
              "runtime_complete": False, "runtime_accepted": False, "native_execution_qualified": False,
              "all_isa_identity_qualified": False}
    try:
        result.update(inventory=pin(args.inventory), keyring=pin(args.keyring), tool=pin(__file__),
                      offline=args.input_cache is not None)
        inventory = read(result["inventory"])
        select_input(inventory)
        selection = Selection(out, args.input_cache.resolve(strict=True) if args.input_cache else None, result)
        indices = selection.indices(checked(result["keyring"]))
        trees = selection.prepare(indices)
        for target in TARGETS:
            try:
                result["targets"][target] = map_target(selection, indices, inventory, target, trees)
            except Exception as error:
                result["failures"].append(f"{target}: {type(error).__name__}: {error}")
        for item in [result["inventory"], result["keyring"], result["tool"],
                     *(entry["file"] for entry in result["inputs"].values())]:
            checked(item)
        if not result["failures"] and result["targets"].keys() == TARGETS.keys():
            result["status"] = "SOURCES_MAPPED"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "sources.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "SOURCES_MAPPED")


if __name__ == "__main__":
    sys.exit(main())
