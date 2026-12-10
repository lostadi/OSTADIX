#!/usr/bin/env python3
"""Build unchanged signed zlib examples through O-core for native AArch64.

Clang supplies the C frontend and a separate reference object. O-core emits each
application object. The final static link uses explicitly recorded prebuilt
Debian providers. This build command does not execute its output programs.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess


def identity(path: Path) -> dict:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": digest}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def provider_identity(path: Path, root: Path, inventory: dict) -> dict:
    relative = str(path.relative_to(root))
    expected = inventory.get(relative)
    require(isinstance(expected, dict) and expected.get("type") == "file",
            "linked provider is not a recorded signed file: " + relative)
    actual = identity(path)
    require(actual["sha256"] == expected["sha256"] and actual["bytes"] == expected["bytes"],
            "linked provider differs from signed inventory: " + relative)
    return actual


def build(args) -> dict:
    require(platform.machine() == "aarch64", "this gate requires a native AArch64 build host")
    directory = args.import_dir.resolve(strict=True)
    root = (directory / "root").resolve(strict=True)
    output = args.output.resolve(strict=False)
    require(not output.exists(), "output must be new")
    require(not output.is_relative_to(directory) and not directory.is_relative_to(output),
            "keep output separate from the signed import")
    require(shutil.disk_usage(output.parent).free >= (1 << 30) + (64 << 20),
            "build needs a 1 GiB reserve plus 64 MiB working space")
    sibling = Path(__file__).with_name("run-deb-source-gate.py")
    spec = importlib.util.spec_from_file_location("omerge_deb_source_gate", sibling)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    receipt = gate.verify_import(directory, "arm64")
    gcc = args.gcc_install_dir.resolve(strict=True)
    require(gcc.is_relative_to(root) and (gcc / "crtbeginS.o").is_file(),
            "GCC support files must come from this signed import")
    tools = {name: Path(os.path.abspath(getattr(args, name)))
             for name in ("clang", "ocorec", "llvm_library", "linker", "readelf")}
    for name, path in tools.items():
        require(path.is_file(), "missing tool: " + name)
    require(identity(tools["llvm_library"])["sha256"] == args.llvm_sha256,
            "LLVM parser digest differs from the explicit pin")
    output.mkdir(mode=0o700)
    record = {"schema": "ostadix.omerge-ocore-source-build/v1", "passed": False,
              "isa": "aarch64", "programs_executed": False, "steps": [], "programs": {},
              "script": identity(Path(__file__).resolve()), "receipt": identity(directory / "receipt.json"),
              "tools": {name: identity(path) for name, path in tools.items()},
              "source_package": next(p for p in receipt["packages"] if p["package"] == "zlib1g-dev"),
              "provider_scope": "Prebuilt signed Debian libc, libz, startup objects and compiler support; not O-core-built libraries"}
    environment = os.environ.copy()
    for key in ("LD_PRELOAD", "LD_LIBRARY_PATH"):
        environment.pop(key, None)
    environment["LC_ALL"] = "C"
    # O-core's object emission uses the assembler mode of clang on PATH.
    environment["PATH"] = str(tools["clang"].parent) + os.pathsep + environment.get("PATH", "")
    require(Path(shutil.which("clang", path=environment["PATH"])).resolve() == tools["clang"].resolve(),
            "selected frontend directory must also expose the same clang assembler")

    def save():
        (output / "result.json").write_text(json.dumps(record, indent=2) + "\n")

    def run(label, argv):
        argv = list(map(str, argv))
        process = subprocess.Popen(argv, cwd=output, env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired as error:
                stdout, stderr = error.output or b"", error.stderr or b""
                process.stdout.close()
                process.stderr.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        out, err = output / (label + ".stdout"), output / (label + ".stderr")
        out.write_bytes(stdout)
        err.write_bytes(stderr)
        record["steps"].append({"name": label, "argv": argv, "status": process.returncode,
                                "timed_out": timed_out, "leader_reaped": process.returncode is not None,
                                "stdout": identity(out), "stderr": identity(err)})
        save()
        require(not timed_out and process.returncode == 0, "command failed: " + label)
        return stdout

    try:
        record["frontend_version"] = run("frontend-version", [tools["clang"], "--version"]).decode().splitlines()[0]
        flags = ["--target=aarch64-unknown-linux-gnu", "--sysroot=" + str(root), "-O1", "-fno-builtin",
                 "-fno-vectorize", "-fno-slp-vectorize", "-fno-stack-protector",
                 "-fno-unwind-tables", "-fno-asynchronous-unwind-tables"]
        target = ["--target", "aarch64-unknown-none"]
        for name in ("zpipe", "example"):
            source = root / "usr/share/doc/zlib1g-dev/examples" / (name + ".c")
            before = identity(source)
            ir, module, obj = [output / (name + suffix) for suffix in (".ll", ".native.json", ".o")]
            verification, native_map = output / (name + ".verify.json"), output / (name + ".map.json")
            run(name + "-frontend", [tools["clang"], *flags, "-S", "-emit-llvm", source, "-o", ir])
            run(name + "-import", [tools["ocorec"], ir, "--input-kind", "llvm-ir", "--emit", "mir", *target,
                "--llvm-library", tools["llvm_library"], "--llvm-sha256", args.llvm_sha256, "-o", module])
            run(name + "-verify", [tools["ocorec"], module, "--input-kind", "native-ir", "--verify-native",
                                   "--receipt", verification])
            run(name + "-object", [tools["ocorec"], module, "--input-kind", "native-ir", "--emit", "obj",
                                   *target, "--keep-asm", "--native-map", native_map, "-o", obj])
            run(name + "-map", [tools["ocorec"], module, "--input-kind", "native-ir", *target,
                                "--verify-native-map", native_map, "--map-assembly", obj.with_suffix(".s"),
                                "--map-artifact", obj])
            reference = output / (name + ".reference.o")
            run(name + "-reference", [tools["clang"], *flags, "-c", source, "-o", reference])
            binaries = {}
            for label, application_object in ((name, obj), (name + ".reference", reference)):
                binary, link_map = output / label, output / (label + ".link.map")
                run(label + "-link", [tools["clang"], "--target=aarch64-unknown-linux-gnu",
                    "--sysroot=" + str(root), "--gcc-install-dir=" + str(gcc),
                    "-fuse-ld=" + str(tools["linker"]), "-fno-lto", "-static-pie", application_object,
                    "-lz", "-Wl,-Map=" + str(link_map), "-o", binary])
                elf = run(label + "-elf", [tools["readelf"], "-h", "-l", "-d", binary])
                header = binary.read_bytes()[:64]
                require(header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == 183
                        and b"INTERP" not in elf and b"(NEEDED)" not in elf, "expected native static AArch64 ELF")
                loads = [line[5:].strip() for line in link_map.read_text().splitlines() if line.startswith("LOAD ")]
                # GNU ld reports its own synthetic veneers as a LOAD entry;
                # this exact label is not an input file or application object.
                generated = [name for name in loads if name == "linker stubs"]
                loaded = [Path(name).resolve(strict=True) for name in loads if name != "linker stubs"]
                require(application_object.resolve() in loaded, "link map omits the selected application object")
                providers = [path for path in loaded if path != application_object.resolve()]
                require(providers and all(path.is_relative_to(root) for path in providers),
                        "link selected a provider outside the signed import")
                binaries[label] = {"binary": identity(binary), "link_map": identity(link_map),
                                   "application_object": identity(application_object),
                                   "linker_generated": generated,
                                   "providers": [provider_identity(path, root, receipt["root_inventory"])
                                                 for path in sorted(set(providers))]}
            require(identity(source) == before, "source changed during compilation")
            record["programs"][name] = {"source": before, "llvm_ir": identity(ir), "native_ir": identity(module),
                "verification": identity(verification), "owned_object": identity(obj),
                "owned_assembly": identity(obj.with_suffix(".s")), "native_map": identity(native_map),
                "binaries": binaries}
            save()
        require(all(identity(tools[name]) == pin for name, pin in record["tools"].items()),
                "a compiler tool changed during the build")
        gate.verify_import(directory, "arm64")
        record["signed_import_unchanged"] = True
        record["passed"] = True
    except BaseException as error:
        record["error"] = str(error)
        raise
    finally:
        save()
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("import-dir", "gcc-install-dir", "clang", "ocorec", "llvm-library", "linker", "readelf", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--llvm-sha256", required=True)
    args = parser.parse_args()
    try:
        result = build(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, "O-core source build: " + str(error) + "\n")
    print(json.dumps({"passed": result["passed"], "output": str(args.output), "programs_executed": False}))


if __name__ == "__main__":
    main()
