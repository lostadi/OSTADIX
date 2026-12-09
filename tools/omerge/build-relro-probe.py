#!/usr/bin/env python3
"""Check actual O-core ELF RELRO emission on all three native target backends.

Builds, but does not execute, a separate AArch64 /proc/self/maps probe for an
ordinary-user runtime protection check. This is compiler regression evidence,
not a source-lowered libc or kernel qualification.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess


NATIVE_PROFILES = {"x86_64": (62, "R_X86_64_64"),
                   "aarch64": (183, "R_AARCH64_ABS64"),
                   "riscv64": (243, "R_RISCV_64")}


def target_profiles(catalog):
    """Fail closed when the compiler gains a backend without this gate's ABI profile."""
    if catalog.get("schema") != "ocore-target-catalog-v1":
        raise ValueError("unknown compiler target catalog")
    rows = catalog.get("targets", [])
    architectures = [row["architecture"] for row in rows]
    if len(architectures) != len(set(architectures)) or set(architectures) != set(NATIVE_PROFILES):
        raise ValueError("canonical compiler backends lack exact RELRO qualification profiles")
    for row in rows:
        if row["target"] != row["architecture"] + "-unknown-none":
            raise ValueError("canonical compiler target differs from its qualification profile")
    return [(architecture, *NATIVE_PROFILES[architecture]) for architecture in architectures]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(args):
    out = args.output.resolve()
    if out.exists():
        raise ValueError("output must be new")
    if sha(args.llvm_library) != args.llvm_sha256:
        raise ValueError("LLVM parser digest differs")
    out.mkdir(mode=0o700)
    report = {"schema": "ostadix.ocore-relro-regression/v1", "passed": False,
              "programs_executed": False, "steps": [], "targets": {}, "binaries": {}}
    environment = os.environ.copy()
    environment.pop("LD_PRELOAD", None)
    environment.pop("LD_LIBRARY_PATH", None)
    environment["LC_ALL"] = "C"
    environment["PATH"] = str(args.clang.parent) + os.pathsep + environment.get("PATH", "")
    tool_names = ("clang", "ocorec", "llvm_library", "linker", "readelf")
    report["tools"] = {name: {"path": str(getattr(args, name)), "sha256": sha(getattr(args, name))} for name in tool_names}
    report["script_sha256"] = sha(Path(__file__))
    gate_path = Path(__file__).with_name("build-ocore-zlib-gate.py")
    report["relro_gate_sha256"] = sha(gate_path)

    def save():
        (out / "result.json").write_text(json.dumps(report, indent=2) + "\n")

    def run(name, argv):
        result = subprocess.run(list(map(str, argv)), cwd=out, env=environment, capture_output=True, timeout=180)
        (out / (name + ".stdout")).write_bytes(result.stdout)
        (out / (name + ".stderr")).write_bytes(result.stderr)
        report["steps"].append({"name": name, "argv": list(map(str, argv)), "status": result.returncode,
                                "stdout_sha256": hashlib.sha256(result.stdout).hexdigest(),
                                "stderr_sha256": hashlib.sha256(result.stderr).hexdigest()})
        save()
        if result.returncode:
            raise ValueError("command failed: " + name)
        return result.stdout.decode()

    def owned(name, source, triple, flags):
        llvm, module, obj, mapping = [out / (name + suffix) for suffix in (".ll", ".native.json", ".o", ".map.json")]
        target = triple.split("-")[0] + "-unknown-none"
        run(name + "-frontend", [args.clang, "--target=" + triple, *flags, "-O1", "-fno-stack-protector",
                                "-S", "-emit-llvm", source, "-o", llvm])
        run(name + "-import", [args.ocorec, llvm, "--input-kind", "llvm-ir", "--emit", "mir", "--target", target,
                               "--llvm-library", args.llvm_library, "--llvm-sha256", args.llvm_sha256, "-o", module])
        run(name + "-verify", [args.ocorec, module, "--input-kind", "native-ir", "--verify-native",
                               "--receipt", out / (name + ".verify.json")])
        run(name + "-object", [args.ocorec, module, "--input-kind", "native-ir", "--emit", "obj", "--target", target,
                               "--keep-asm", "--native-map", mapping, "-o", obj])
        run(name + "-map", [args.ocorec, module, "--input-kind", "native-ir", "--target", target,
                            "--verify-native-map", mapping, "--map-assembly", obj.with_suffix(".s"), "--map-artifact", obj])
        return obj

    try:
        report["compiler_target_catalog"] = json.loads(run("target-catalog", [args.ocorec, "--list-targets"]))
        profiles = target_profiles(report["compiler_target_catalog"])
        source = out / "constant-pointers.c"
        source.write_text("long target = 42;\nconst long literal = 9;\nlong *const pointer = &target;\n"
                          "long *mutable_pointer = &target;\nlong read_value(void) { return *pointer + literal; }\n")
        report["fixture_source_sha256"] = sha(source)
        for arch, machine, reloc in profiles:
            obj = owned(arch, source, arch + "-unknown-linux-gnu", ["-ffreestanding"])
            assembly = obj.with_suffix(".s").read_text()
            for marker in ('.section .data.rel.ro,"aw",@progbits\n.global pointer',
                           ".section .rodata\n.global literal", ".section .data\n.global mutable_pointer"):
                if marker not in assembly:
                    raise ValueError("wrong source mutability section on " + arch)
            sections = run(arch + "-elf", [args.readelf, "--wide", "--sections", "--relocs", obj])
            if ".data.rel.ro" not in sections or reloc not in sections:
                raise ValueError("missing encoded RELRO section or absolute relocation on " + arch)
            if int.from_bytes(obj.read_bytes()[18:20], "little") != machine:
                raise ValueError("wrong actual object machine")
            report["targets"][arch] = {"elf_machine": machine, "object_sha256": sha(obj),
                                       "absolute_relocation": reloc, "passed": True}
        runtime_source = Path(__file__).with_name("relro-probe.c").resolve()
        report["runtime_source"] = {"path": str(runtime_source), "sha256": sha(runtime_source)}
        flags = ["--sysroot=" + str(args.sysroot), "-fno-builtin", "-fno-vectorize", "-fno-slp-vectorize"]
        obj = owned("runtime", runtime_source, "aarch64-unknown-linux-gnu", flags)
        reference = out / "runtime.reference.o"
        run("runtime-reference", [args.clang, "--target=aarch64-unknown-linux-gnu", *flags, "-O1",
                                   "-fno-stack-protector", "-c", runtime_source, "-o", reference])
        spec = importlib.util.spec_from_file_location("zlib_gate", gate_path)
        gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gate)
        for name, application in (("owned", obj), ("reference", reference)):
            binary = out / ("relro." + name)
            run(name + "-link", [args.clang, "--target=aarch64-unknown-linux-gnu", "--sysroot=" + str(args.sysroot),
                "--gcc-install-dir=" + str(args.gcc_install_dir), "-fuse-ld=" + str(args.linker), "-static-pie",
                "-Wl,-z,relro,-z,now", application, "-o", binary])
            dynamic = run(name + "-dynamic", [args.readelf, "-l", "-d", binary])
            if "TEXTREL" in dynamic or "INTERP" in dynamic or "(NEEDED)" in dynamic:
                raise ValueError("unexpected dynamic dependency or text relocation")
            symbols = run(name + "-symbols", [args.readelf, "--wide", "--symbols", binary])
            report["binaries"][name] = {"path": str(binary), "sha256": sha(binary),
                                        "relro": gate.relro_symbols(binary, symbols, ["relro_pointer"])}
        for name in tool_names:
            if sha(getattr(args, name)) != report["tools"][name]["sha256"]:
                raise ValueError("tool changed during build: " + name)
        if sha(Path(__file__)) != report["script_sha256"] or sha(gate_path) != report["relro_gate_sha256"]:
            raise ValueError("regression or RELRO gate changed during build")
        if sha(source) != report["fixture_source_sha256"] or sha(runtime_source) != report["runtime_source"]["sha256"]:
            raise ValueError("source fixture changed during build")
        report["passed"] = True
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        save()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("clang", "ocorec", "llvm-library", "linker", "readelf", "sysroot", "gcc-install-dir", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--llvm-sha256", required=True)
    build(parser.parse_args())
