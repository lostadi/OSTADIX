#!/usr/bin/env python3
"""Compile every original configured zlib library unit through O-core.

Consumes the sibling application's build evidence and exact caller-held Debian
source archives. Keeps all original source bodies and Debian patches. Remaining
glibc/GCC providers are inventoried and are not claimed as lowered dependencies.
The produced executables require a separate ordinary-user comparison run.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import struct
import subprocess


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


base = load_module("omerge_ocore_application", Path(__file__).with_name("build-ocore-source-gate.py"))
identity, require, provider_identity = base.identity, base.require, base.provider_identity


def tree_inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        relative = str(path.relative_to(root))
        if path.is_symlink():
            result[relative] = {"type": "symlink", "target": os.readlink(path)}
        elif path.is_file():
            result[relative] = {"type": "file", **{k: v for k, v in identity(path).items() if k != "path"}}
        elif path.is_dir():
            result[relative] = {"type": "directory"}
        else:
            raise ValueError("unexpected special source file: " + relative)
    return result


def make_units(text, compiler, source):
    """Admit complete original Makefile compile/archive commands, never a subset."""
    units, archive_members = [], None
    for line in text.splitlines():
        argv = shlex.split(line)
        if not argv:
            continue
        if argv[0] == str(compiler):
            require(argv.count("-c") == 1 and argv.count("-o") == 1,
                    "unexpected original compile command")
            index = argv.index("-o")
            name = argv[index + 1]
            require(Path(name).name == name and name.endswith(".o"), "nonlocal object output")
            inputs = [Path(value) for value in argv if value.endswith(".c")]
            require(len(inputs) == 1 and inputs[0].resolve().is_relative_to(source),
                    "compile command does not select one original source unit")
            units.append({"object": name, "source": identity(inputs[0].resolve()), "argv": argv})
        elif Path(argv[0]).name == "ar":
            require(archive_members is None and argv[1:3] == ["rc", "libz.a"],
                    "unexpected original archive command")
            archive_members = argv[3:]
        elif line == "(ranlib libz.a || true) >/dev/null 2>&1":
            continue
        else:
            raise ValueError("unaccounted original build command: " + line)
    names = [row["object"] for row in units]
    require(names and len(names) == len(set(names)) and names == archive_members,
            "configured archive does not include exactly every original compilation unit")
    return units


def relro_symbols(binary, symbols, required_names):
    """Require each linked absolute constant table inside non-executable RELRO."""
    data = binary.read_bytes()
    offset = struct.unpack_from("<Q", data, 32)[0]
    stride, count = struct.unpack_from("<HH", data, 54)
    require(stride >= 56 and offset + stride * count <= len(data), "invalid final program headers")
    regions = []
    for i in range(count):
        cursor = offset + i * stride
        kind, flags = struct.unpack_from("<II", data, cursor)
        address = struct.unpack_from("<Q", data, cursor + 16)[0]
        length = struct.unpack_from("<Q", data, cursor + 40)[0]
        if kind == 0x6474E552:  # PT_GNU_RELRO
            require(flags & 1 == 0, "RELRO region is executable")
            regions.append((address, address + length))
    require(regions, "final static PIE lacks GNU_RELRO")
    found = []
    for line in symbols.splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[7] not in required_names or fields[6] == "UND":
            continue
        require(fields[3] == "OBJECT", "constant table is not an ELF object")
        address, length = int(fields[1], 16), int(fields[2])
        require(any(start <= address and address + length <= end for start, end in regions),
                "linked constant pointer table lies outside GNU_RELRO: " + fields[7])
        found.append({"name": fields[7], "address": address, "bytes": length})
    # Cold archive members may be absent. Every table from selected members
    # must remain a named object in this unstripped validation artifact.
    require({row["name"] for row in found} == set(required_names), "linked constant table inventory incomplete")
    return {"regions": regions, "constant_tables": found, "runtime_protection_observed": False}


def build(args):
    require(platform.machine() == "aarch64", "requires native AArch64 build host")
    output = args.output.resolve()
    require(not output.exists() and output.parent.is_dir(), "output must be new with an existing parent")
    require(shutil.disk_usage(output.parent).free >= (1 << 30) + (128 << 20),
            "needs 1 GiB reserve plus 128 MiB working space")
    directory = args.import_dir.resolve(strict=True)
    root = (directory / "root").resolve(strict=True)
    application = args.application_build.resolve(strict=True)
    archives = args.archives_dir.resolve(strict=True)
    require(all(not output.is_relative_to(p) and not p.is_relative_to(output)
                for p in (directory, application, archives)), "output must be separate from every input")
    gate = load_module("omerge_debian_gate", Path(__file__).with_name("run-deb-source-gate.py"))
    receipt = gate.verify_import(directory, "arm64")
    pin_path = Path(__file__).with_name("zlib-source-pin.json")
    pin = json.loads(pin_path.read_text())
    package = next(p for p in receipt["packages"] if p["package"] == "zlib1g-dev")
    require(package["version"] == pin["version"], "signed library version differs from pinned original source")
    archive_pins = []
    for selected in pin["files"]:
        path = (archives / selected["file"]).resolve(strict=True)
        require(path.parent == archives, "archive selection escapes input directory")
        actual = identity(path)
        require(all(actual[k] == selected[k] for k in ("bytes", "sha256")),
                "original source archive changed: " + selected["file"])
        archive_pins.append(actual)
    prior = json.loads((application / "result.json").read_text())
    require(prior["schema"] == "ostadix.omerge-ocore-source-build/v1" and prior["passed"],
            "requires successful sibling application gate")
    tools = {name: Path(os.path.abspath(getattr(args, name))) for name in
             ("clang", "ocorec", "llvm_library", "linker", "readelf", "ar", "nm", "dpkg_source", "make")}
    tool_pins = {name: identity(path) for name, path in tools.items()}
    require(tool_pins["llvm_library"]["sha256"] == args.llvm_sha256, "LLVM parser digest differs")
    for name in ("clang", "ocorec", "llvm_library", "linker", "readelf"):
        require(tool_pins[name] == prior["tools"][name], "application and library compiler tools differ: " + name)
    gcc = args.gcc_install_dir.resolve(strict=True)
    require(gcc.is_relative_to(root) and (gcc / "crtbeginS.o").is_file(), "GCC must belong to signed import")
    output.mkdir(mode=0o700)
    configured, source = output / "configured", output / "source"
    configured.mkdir()
    environment = os.environ.copy()
    for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "MAKEFLAGS", "MFLAGS", "CFLAGS", "CPPFLAGS", "LDFLAGS",
                "CC", "CXX", "AR", "ARFLAGS", "RANLIB", "NM", "CHOST", "CROSS_PREFIX"):
        environment.pop(key, None)
    environment["LC_ALL"] = "C"
    environment["PATH"] = str(tools["clang"].parent) + os.pathsep + environment.get("PATH", "")
    require(Path(shutil.which("clang", path=environment["PATH"])).resolve() == tools["clang"].resolve(),
            "selected frontend must also be the assembler on PATH")
    record = {"schema": "ostadix.omerge-ocore-zlib-build/v1", "passed": False,
              "final_programs_executed": False, "configure_probes_allowed": True,
              "complete_runtime_closure": False,
              "library_complete": False, "isa": "aarch64", "steps": [], "units": [], "programs": {},
              "script": identity(Path(__file__).resolve()), "source_pin": identity(pin_path),
              "source_archives": archive_pins, "source_package": pin["package"], "source_version": pin["version"],
              "application_build": identity(application / "result.json"), "signed_import": identity(directory / "receipt.json"),
              "tools": tool_pins,
              "build_inputs": [identity(path.resolve()) for path in
                  (Path(__file__), Path(base.__file__), Path(gate.__file__), pin_path,
                   application / "result.json", directory / "receipt.json")],
              "application_inputs": [],
              "remaining_scope": "Original glibc, GCC support and CRT bodies remain signed prebuilt providers; no kernel qualification."}

    def save():
        (output / "result.json").write_text(json.dumps(record, indent=2) + "\n")

    def run(label, argv, cwd=None, extra_env=None):
        argv = list(map(str, argv))
        process = subprocess.Popen(argv, cwd=cwd or configured, env={**environment, **(extra_env or {})},
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = process.communicate(timeout=10)
        out, err = output / (label + ".stdout"), output / (label + ".stderr")
        out.write_bytes(stdout)
        err.write_bytes(stderr)
        record["steps"].append({"name": label, "argv": argv, "cwd": str(cwd or configured),
                                "environment_overrides": extra_env or {}, "status": process.returncode,
                                "timed_out": timed_out, "leader_reaped": process.returncode is not None,
                                "stdout": identity(out), "stderr": identity(err)})
        save()
        require(not timed_out and process.returncode == 0, "command failed: " + label)
        return stdout

    try:
        dsc = next(Path(p["path"]) for p in archive_pins if p["path"].endswith(".dsc"))
        run("source-extract", [tools["dpkg_source"], "--no-check", "-x", dsc, source])
        before = tree_inventory(source)
        (output / "source-inventory.json").write_text(json.dumps(before, indent=2) + "\n")
        record["source_inventory"] = identity(output / "source-inventory.json")
        flags = ["--target=aarch64-unknown-linux-gnu", "--sysroot=" + str(root), "-O1", "-fno-builtin",
                 "-fno-vectorize", "-fno-slp-vectorize", "-fno-stack-protector",
                 "-fno-unwind-tables", "-fno-asynchronous-unwind-tables"]
        # Upstream configure runs its normal compile probes; it does not run the
        # final application binaries. The original implementation is unchanged.
        run("configure", [source / "configure", "--static"], extra_env={"CC": str(tools["clang"]),
            "CFLAGS": shlex.join(flags), "LDFLAGS": "--gcc-install-dir=" + str(gcc)})
        dry = run("make-dry-run", [tools["make"], "-n", "libz.a"]).decode()
        units = make_units(dry, tools["clang"], source)
        record["configured_inputs"] = {name: identity(configured / name) for name in ("Makefile", "zconf.h", "configure.log")}
        record["required_units"] = units
        target = ["--target", "aarch64-unknown-none"]
        owned_objects, reference_objects = [], []
        for unit in units:
            name = Path(unit["object"]).stem
            ir, module, obj, ref = [output / (name + suffix) for suffix in (".ll", ".native.json", ".o", ".reference.o")]
            native_map, verification = output / (name + ".map.json"), output / (name + ".verify.json")
            row = {"source": unit["source"], "object_name": unit["object"], "passed": False}
            record["units"].append(row)
            try:
                command = unit["argv"].copy()
                command[command.index("-o") + 1] = str(ir)
                command.remove("-c")
                command[1:1] = ["-S", "-emit-llvm"]
                run(name + "-frontend", command)
                run(name + "-import", [tools["ocorec"], ir, "--input-kind", "llvm-ir", "--emit", "mir", *target,
                    "--llvm-library", tools["llvm_library"], "--llvm-sha256", args.llvm_sha256, "-o", module])
                run(name + "-verify", [tools["ocorec"], module, "--input-kind", "native-ir", "--verify-native", "--receipt", verification])
                run(name + "-object", [tools["ocorec"], module, "--input-kind", "native-ir", "--emit", "obj", *target,
                    "--keep-asm", "--native-map", native_map, "-o", obj])
                run(name + "-map", [tools["ocorec"], module, "--input-kind", "native-ir", *target,
                    "--verify-native-map", native_map, "--map-assembly", obj.with_suffix(".s"), "--map-artifact", obj])
                command = unit["argv"].copy()
                command[command.index("-o") + 1] = str(ref)
                run(name + "-reference", command)
                row.update({"passed": True, "llvm_ir": identity(ir), "native_ir": identity(module),
                            "verification": identity(verification), "native_map": identity(native_map),
                            "owned_object": identity(obj), "owned_assembly": identity(obj.with_suffix(".s")),
                            "reference_object": identity(ref)})
                owned_objects.append(obj)
                reference_objects.append(ref)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                row["error"] = str(error)
            save()
        require(all(row["passed"] for row in record["units"]), "one or more required original units failed")
        libraries = {}
        for name, objects in (("owned", owned_objects), ("reference", reference_objects)):
            archive = output / ("libz." + name + ".a")
            run(name + "-archive", [tools["ar"], "rcsD", archive, *objects])
            members = run(name + "-members", [tools["ar"], "t", archive]).decode().splitlines()
            require(members == [p.name for p in objects], "archive membership differs from complete original unit list")
            symbols = run(name + "-symbols", [tools["nm"], "-g", "--defined-only", archive]).decode()
            exported = sorted(tuple(line.split()[-2:]) for line in symbols.splitlines() if len(line.split()) == 3)
            elf_symbols = run(name + "-elf-symbols", [tools["readelf"], "--wide", "--symbols", archive]).decode()
            contracts = []
            for line in elf_symbols.splitlines():
                fields = line.split()
                if len(fields) == 8 and fields[0].endswith(":") and fields[4] in ("GLOBAL", "WEAK") and fields[6] != "UND":
                    # Function sizes depend on code generation. Object sizes,
                    # ELF types, bindings and visibility are ABI contracts.
                    # nm's D versus R reflects section placement, including
                    # Clang's .data.rel.ro for constant pointer tables.
                    contracts.append([fields[7], *fields[3:6], int(fields[2]) if fields[3] == "OBJECT" else None])
            libraries[name] = {"archive": identity(archive), "members": members,
                               "defined_symbols": exported, "elf_contracts": sorted(contracts)}
        require(libraries["owned"]["elf_contracts"] == libraries["reference"]["elf_contracts"],
                "owned/reference complete libraries export different ELF symbol contracts")
        record["libraries"] = libraries
        record["library_complete"] = True
        # These complete zlib test programs pull every pointer-bearing member.
        # Keep the actual names derived from verified original modules.
        required_relro = sorted({global_["name"] for row in record["units"]
            for global_ in json.loads(Path(row["native_ir"]["path"]).read_text())["globals"]
            if global_["constant"] and not global_["thread_local"] and global_.get("initializer")
            and any(reloc.get("relative_to") is None for reloc in global_["initializer"]["relocations"])})
        for name in ("zpipe", "example"):
            old = prior["programs"][name]
            signed_source = root / "usr/share/doc/zlib1g-dev/examples" / (name + ".c")
            require(identity(signed_source) == old["source"], "original application source changed")
            record["application_inputs"].append(old["source"])
            for key in ("native_ir", "native_map", "owned_object", "owned_assembly"):
                require(identity(Path(old[key]["path"])) == old[key], "application artifact changed: " + key)
                record["application_inputs"].append(old[key])
            run(name + "-application-map", [tools["ocorec"], old["native_ir"]["path"], "--input-kind", "native-ir", *target,
                "--verify-native-map", old["native_map"]["path"], "--map-assembly", old["owned_assembly"]["path"],
                "--map-artifact", old["owned_object"]["path"]])
            for variant in ("owned", "reference"):
                label = name if variant == "owned" else name + ".reference"
                old_binary = old["binaries"][label]
                obj = Path(old_binary["application_object"]["path"])
                require(identity(obj) == old_binary["application_object"], "application object changed")
                record["application_inputs"].append(old_binary["application_object"])
                library = Path(libraries[variant]["archive"]["path"])
                binary, link_map = output / label, output / (label + ".link.map")
                run(label + "-link", [tools["clang"], "--target=aarch64-unknown-linux-gnu", "--sysroot=" + str(root),
                    "--gcc-install-dir=" + str(gcc), "-fuse-ld=" + str(tools["linker"]), "-fno-lto", "-static-pie",
                    obj, library, "-Wl,-Map=" + str(link_map), "-o", binary])
                elf = run(label + "-elf", [tools["readelf"], "-h", "-l", "-d", binary])
                header = binary.read_bytes()[:64]
                require(header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == 183
                        and b"INTERP" not in elf and b"(NEEDED)" not in elf and b"TEXTREL" not in elf,
                        "expected static AArch64 ELF without text relocations")
                symbol_text = run(label + "-final-symbols", [tools["readelf"], "--wide", "--symbols", binary]).decode()
                protection = relro_symbols(binary, symbol_text, required_relro)
                loads = [line[5:].strip() for line in link_map.read_text().splitlines() if line.startswith("LOAD ")]
                loaded = {Path(p).resolve(strict=True) for p in loads if p != "linker stubs"}
                require({obj.resolve(), library.resolve()} <= loaded, "link omits selected application or complete zlib archive")
                providers = loaded - {obj.resolve(), library.resolve()}
                require(providers and all(p.is_relative_to(root) and p.name != "libz.a" for p in providers),
                        "link selected unexpected provider or prebuilt zlib")
                record["programs"][label] = {"binary": identity(binary), "link_map": identity(link_map),
                    "application_object": identity(obj), "source_library": identity(library),
                    "relocation_readonly": protection,
                    "remaining_prebuilt_providers": [provider_identity(p, root, receipt["root_inventory"]) for p in sorted(providers)]}
                save()
        require(tree_inventory(source) == before, "original source changed during compilation")
        require(all(identity(p) == tool_pins[name] for name, p in tools.items()), "build tool changed")
        require(all(identity(Path(p["path"])) == p for p in archive_pins), "source archive changed")
        require(all(identity(Path(p["path"])) == p for p in record["build_inputs"]),
                "build script, helper, source pin or prerequisite receipt changed")
        require(all(identity(Path(p["path"])) == p for p in record["application_inputs"]),
                "application input changed during library build")
        require(all(identity(configured / name) == pin for name, pin in record["configured_inputs"].items()),
                "original configured build inputs changed")
        gate.verify_import(directory, "arm64")
        record["source_unchanged"] = record["signed_import_unchanged"] = True
        record["passed"] = True
    except BaseException as error:
        record["error"] = str(error)
        raise
    finally:
        save()
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("import-dir", "application-build", "archives-dir", "gcc-install-dir", "clang", "ocorec",
                   "llvm-library", "linker", "readelf", "ar", "nm", "dpkg-source", "make", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--llvm-sha256", required=True)
    args = parser.parse_args()
    try:
        result = build(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, "O-core zlib source build: " + str(error) + "\n")
    print(json.dumps({"passed": result["passed"], "output": str(args.output),
                      "library_complete": result["library_complete"], "complete_runtime_closure": False}))


if __name__ == "__main__":
    main()
