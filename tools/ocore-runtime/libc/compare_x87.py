#!/usr/bin/env python3
"""Compare original and O-core musl creall and cimagl on native x86-64 Linux.

Use Python 3.10+, the source and build/ from x86_64.static.recipe.json
(including installed headers), LLVM 22.1.6 Linux X64, Linux x86-64 GCC and
GNU ld.bfd, a matching trusted ocorec and the pinned Rust 1.97.1 libLLVM.
Keep compare_cookie.py, x87_probe.c and x87_observe.S next to this file.
The output directory must be new. The raw observations are binary.

Only the two complex component getters change. The caller initializes an
empty x87 stack and uses canonical extended values with masked exceptions
or a clean unmasked environment. Pending unmasked exceptions, trap timing,
machine-specific instruction/data pointers and opcode, noncanonical
encodings, arithmetic and aggregate returns are outside scope.
"""
import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare_cookie as common
from compare_cookie import LIBLLVM_SHA, TARGET, pin, require, sha

PROFILE = "x87_byval_projection_v1"
SOURCES = {
    "creall": "d2d759da51b035e2fbc37c49bfee04973025ffcaeb8056a0eb32f34921276ddc",
    "cimagl": "06747629c57b54fb9fc7724dfda37429393b461a7c5a5680324ff3aa810e053a",
}
MEMBERS = {
    "creall": "feccd596955bb850c9095e9573d5b0a6f23dec9bda5676d52d5ae8bc72d0b19f",
    "cimagl": "f20a945583d767feeaab7f22685603a40f93b129733de5b0e0bd923eba6ec202",
}
OBJDUMP_SHA = "dd92d62a734cbecfb795805945a5edf4eb206a04f57cbfabde2d1832532fce50"
PROBE = HERE / "x87_probe.c"
ASSEMBLY = HERE / "x87_observe.S"


def inputs(args):
    llvm = {**common.LLVM, "llvm-objdump": OBJDUMP_SHA}
    return {
        "script": pin(Path(__file__)),
        "common": pin(Path(common.__file__)),
        "probe": pin(PROBE, "84eeb8372fd5cdb025be4bb1a17ec6a0f0e52df06dd4c5d00ec0acc97c3f43a4"),
        "assembly": pin(ASSEMBLY, "6856bb6722c8518f36e6eb59d5e9ef857661dac41f7971b7fc5331d66b50ff6c"),
        "sources": {n: pin(args.source / f"src/complex/{n}.c", s) for n, s in SOURCES.items()},
        "source_includes": common.tree(args.source, common.SOURCE_DIRS,
                                       "c72ba3a6d333033ed02d67e38cd4732c69f3671cd3d60c78fcb110450a8d6265"),
        "build_includes": common.tree(args.build, ("obj/include", "install/include"),
                                      "1438b75115ef5d3f293bbefbac994cf9bf8456769815bf572931d1bf4854d923"),
        "generated_version": pin(args.build / "obj/src/internal/version.h",
                                 "5098e3a8f94aacf5587a6cb22b8b1699919876fc269f6a7e9d3a96521b07f4b6"),
        **{name: pin(args.build / "lib" / name, expected) for name, expected in common.STARTUP.items()},
        "libLLVM": pin(args.llvm_library, LIBLLVM_SHA),
        "tools": {name: pin(path, llvm.get(name)) for name, path in args.tools.items()},
    }


def oracle(mode, swap):
    """Encode the expected return bits and machine state without using host floats."""
    require(mode in ("masked", "clear"), "unknown environment")
    bit = 1 << 63
    encodings = (
        (0, 0), (0, 1), (0, bit - 1), (1, bit), (0x3197, bit + 0x12345),
        (0x3fff, bit), (0x3fff, bit + 1), (0x4002, 0xda77449ac6a630a5),
        (0x7ffe, 2 * bit - 1), (0x7fff, bit), (0x7fff, bit + 1),
        (0x7fff, 0xbbbb11117777aaaa), (0x7fff, 0xc000000000000000), (0x7fff, 0xfdcd3456789abcde),
    )
    fields = [struct.pack("<QH", sig, exp | sign)
              for exp, sig in encodings for sign in (0, 1 << 15)]
    masked = mode == "masked"
    flags = (0, 1, 2, 4, 8, 16, 32, 63) if masked else (0,)
    data = bytearray()
    for rc in range(4):
        for pc in (0, 2, 3):
            control = (0x7f if masked else 0x40) | (pc << 8) | (rc << 10)
            for i, flag in enumerate(flags):
                mxcsr = (0x1f80 if masked else 0) | (rc << 13) | flags[(3 * i) % len(flags)]
                empty = struct.pack("<HHBI", control, flag, 0, mxcsr)
                # One push wraps TOP to 7 and sets the abridged tag of physical register 7.
                full = struct.pack("<HHBI", control, flag | (7 << 11), 1 << 7, mxcsr)
                state = empty + full + empty
                for real in fields:
                    for imag in fields:
                        for result in (imag if swap else real, imag):
                            data.extend(result + result + state)
    calls, signaling, errors = (150528, 21504, 72576) if masked else (18816, 2688, 9072)
    require(len(data) == calls * 47, "incomplete machine state oracle")
    return bytes(data), calls, signaling, errors if swap else 0


def observe(result, mode, swap):
    raw, calls, signaling, errors = oracle(mode, swap)
    note = f"observed={calls} errors={errors} signaling={signaling} unmasked={int(mode == 'clear')}\n"
    require(result.returncode == (8 if swap else 0) and result.stderr == note.encode(),
            "unexpected status or observation counts")
    require(result.stdout == raw, f"unexpected return bits or environment in {mode}, swap={swap}")
    return {"calls": calls, "signaling": signaling, "errors": errors, "exit": result.returncode,
            "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr)}


def check_module(module, digest, name):
    target = module["target"]
    require(name in SOURCES and module["format"] == "ocore-native-module-v1"
            and module["provenance"]["input_sha256"] == digest
            and target["triple"] == TARGET and target.get("strict_fp_profile") == PROFILE
            and target["pointer_bits"] == 64 and target["little_endian"] is True,
            "unexpected input or target profile")
    f, = module["functions"]
    require(f["name"] == name and f["linkage"] == "external"
            and not module["globals"] and not module["aliases"], "unexpected module contents")
    require(f.get("source_abi") == {"target_cpu": "x86-64",
                                    "target_features": "+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87"},
            "missing or different original x87 return convention")
    types, sig = module["types"], f["signature"]
    copy, = sig["argument_storage"]
    ptr, = sig["params"]
    fp = sig["result"]
    require(types[ptr] == {"kind": "pointer", "address_space": 0}
            and types[fp] == {"kind": "float", "bits": 80}
            and copy == {"param": 0, "alignment": 16, "ty": copy["ty"]}
            and types[copy["ty"]] == {"kind": "struct", "fields": [fp, fp], "packed": False}
            and sig["abi"] == "c" and sig["variadic"] is False and sig["return_storage"] is None
            and sig["param_attributes"] == [[]] and sig["result_attributes"] == [],
            "unexpected SysV byval projection ABI")
    block, = f["blocks"]
    param, = f["params"]
    require(param["ty"] == ptr and f["entry"] == block["id"], "unexpected projection entry")
    base = {"kind": "value", "id": param["id"]}
    ops = block["instructions"]
    if name == "cimagl":
        gep, load = ops
        offset = gep["operation"]["offset"]
        require(gep["result"]["ty"] == ptr
                and gep["operation"] == {"op": "gep", "base": base, "offset": offset, "inbounds": True}
                and offset == {"kind": "int", "ty": offset["ty"], "bits": "16"}
                and types[offset["ty"]] == {"kind": "int", "bits": 64}, "wrong imaginary field")
        base = {"kind": "value", "id": gep["result"]["id"]}
    else:
        load, = ops
    require(load["operation"] == {"op": "load", "pointer": base, "alignment": 16, "volatile": False}
            and load["result"]["ty"] == fp
            and block["terminator"] == {"op": "return", "value": {"kind": "value", "id": load["result"]["id"]}},
            "wrong projection or return")


def check_code(text, name):
    require("file format elf64-x86-64" in text and f"<{name}>:" in text,
            "wrong object ISA or symbol")
    instructions = re.findall(r"(?m)^\s*[0-9a-f]+:\s+(\w+)", text)
    x87 = [op for op in instructions if op.startswith("f") or op == "wait"]
    require(x87 == ["fldt", "wait"] and instructions.index("wait") == instructions.index("fldt") + 1,
            "expected an 80-bit load and wait")


def check_link(trace, image, variant):
    require(re.search(r"Class:\s+ELF64", image) and "Advanced Micro Devices X86-64" in image
            and re.search(r"Type:\s+EXEC", image) and not re.search(r"^\s*(INTERP|DYNAMIC)\s", image, re.M),
            "expected a static x86-64 executable")
    for name in SOURCES:
        lines = [line for line in trace.splitlines() if line.endswith(f"definition of {name}")]
        expected = f"{name}.{variant}.o: definition of {name}"
        require(len(lines) == 1 and (lines[0] == expected or lines[0].endswith(": " + expected)),
                f"wrong or ambiguous {name} definition")
        require(len(re.findall(rf"(?m)\sFUNC\s+GLOBAL\s+\w+\s+\d+\s+{name}$", image)) == 1,
                f"missing or duplicate {name}")


class Trial:
    run = common.Trial.run

    def __init__(self, args):
        self.args, self.out = args, args.output
        self.commands = []
        self.summary = {
            "schema": "ostadix.musl-x87-projection-comparison/v1",
            "status": "FAILED", "target": TARGET, "strict_fp_profile": PROFILE,
            "scope": "Only creall.c and cimagl.c use O-core in the owned static Linux x86-64 images.",
            "observation": "Compare 80 returned bits before and after popping, FCW/FSW/FTW, MXCSR and unchanged stack arguments.",
            "limits": "No pending unmasked exceptions, trap timing, FIP/FDP/FOP or noncanonical encodings.",
            "environment": "Empty x87 stack, 4 rounding modes, 3 precisions, 8 masked flag seeds or clean unmasked.",
            "source_revision": "0784374d561435f7c787a555aeab8ede699ed298",
            "runtime_complete": False, "provider_resolution_complete": False,
            "native_execution_qualified": False, "cross_isa_equivalence": False,
            "runs": [], "omissions": [], "units": {},
        }

    def prepare(self):
        a, tools = self.args, self.args.tools
        require(sys.platform == "linux" and platform.machine() == "x86_64", "requires native x86-64 Linux")
        self.summary["host"] = {"isa": platform.machine(), "kernel": platform.release(),
                                "cpu": next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo")
                                            .read_text().splitlines() if line.startswith("model name"))}
        self.summary["inputs"] = inputs(a)
        self.summary["versions"] = {name: self.run([tools[name], "--version"]).stdout.decode().splitlines()[0]
                                    for name in ("clang", "ld.lld", "gcc", "ld.bfd", "python3")}
        require(re.fullmatch(rb"x86_64-(?:[^-]+-)?linux(?:-[\w.-]+)?",
                             self.run([tools["gcc"], "-dumpmachine"]).stdout.strip())
                and self.summary["versions"]["ld.bfd"].startswith("GNU ld "), "requires Linux GCC and GNU ld.bfd")
        include = [a.source / name for name in common.SOURCE_DIRS]
        include.insert(2, a.build / "obj/src/internal")
        include.insert(-1, a.build / "obj/include")
        flags = [tools["clang"], "--target=" + TARGET, "-Qunused-arguments", "-std=c99", "-nostdinc",
                 "-ffreestanding", "-fexcess-precision=standard", "-frounding-math", "-fno-strict-aliasing",
                 "-Wa,--noexecstack", "-D_XOPEN_SOURCE=700", *["-I" + str(p) for p in include], "-O2",
                 "-fno-align-functions", "-pipe", "-fomit-frame-pointer", "-fno-unwind-tables",
                 "-fno-asynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections", "-w", "-fPIC"]
        archive = a.build / "lib/libc.a"
        for name in SOURCES:
            source = a.source / f"src/complex/{name}.c"
            original = f"{name}.original.o"
            self.run([*flags, "-c", source, "-o", original])
            member = self.run([tools["llvm-ar"], "p", archive, name + ".lo"]).stdout
            require(sha(member) == MEMBERS[name] and member == (self.out / original).read_bytes(),
                    f"archive member {name} differs from original compilation")
            self.inspect(original, name)
            self.run([*flags, "-S", "-emit-llvm", source, "-o", name + ".ll"])
            require(re.search(rb"(?m)^attributes #0 = .* strictfp ", (self.out / (name + ".ll")).read_bytes()),
                    "missing strictfp on original LLVM module")
            self.run([tools["llvm-as"], name + ".ll", "-o", name + ".bc"])
            self.summary["units"][name] = {"original": pin(self.out / original)}
        shutil.copyfile(archive, self.out / "without.a")
        self.run([tools["llvm-ar"], "d", "without.a", *[name + ".lo" for name in SOURCES]])
        self.summary["without_sha256"] = pin(self.out / "without.a")
        self.run([tools["clang"], "--target=" + TARGET, "-c", ASSEMBLY, "-o", "observe.o"])
        self.summary["observer_sha256"] = pin(self.out / "observe.o")
        for compiler in ("clang", "gcc"):
            target = ["--target=" + TARGET] if compiler == "clang" else []
            self.run([tools[compiler], *target, "-std=c11", "-O2", "-ffreestanding", "-fno-pie",
                      "-fno-stack-protector", "-nostdinc", "-isystem", a.build / "install/include",
                      "-Wall", "-Wextra", "-Werror", "-c", PROBE, "-o", compiler + ".o"])

    def inspect(self, obj, name):
        check_code(self.run([self.args.tools["llvm-objdump"], "-d", "--no-show-raw-insn", obj]).stdout.decode(), name)

    def lower(self, suffix):
        ocorec, target = self.args.tools["ocorec"], "x86_64-unknown-none"
        for name in SOURCES:
            key = name + "." + suffix
            source = self.out / key
            module = self.out / (key + ".mir")
            obj = self.out / (key + ".o")
            receipt = self.out / (key + ".verify.json")
            digest = pin(source)
            self.run([ocorec, source, "--input-kind", "llvm-ir", "--target", target, "--emit", "mir",
                      "--llvm-library", self.args.llvm_library, "--llvm-sha256", LIBLLVM_SHA, "-o", module])
            check_module(json.loads(module.read_bytes()), digest, name)
            self.run([ocorec, module, "--input-kind", "native-ir", "--verify-native", "--receipt", receipt])
            proof = json.loads(receipt.read_bytes())
            require(proof["verified"] is True and proof["scope"] == "structural_ir_verification"
                    and proof["module_sha256"] == pin(module), "unbound verification receipt")
            self.run([ocorec, module, "--input-kind", "native-ir", "--target", target, "--emit", "obj", "-o", obj])
            self.inspect(obj, name)
            self.summary["units"][name][suffix] = {"input": digest, "mir": pin(module),
                                                   "receipt": pin(receipt), "object": pin(obj)}

    def compare(self, variant):
        tools, lib = self.args.tools, self.args.build / "lib"
        for compiler, linker in (("clang", "ld.lld"), ("gcc", "ld.bfd")):
            caller = compiler + ".o"
            key = compiler + "-" + linker
            link = [tools[linker], "-static", "-z", "noexecstack", "-y", "creall", "-y", "cimagl",
                    lib / "crt1.o", lib / "crti.o", caller, "observe.o"]
            end = ["without.a", lib / "crtn.o", "-o"]
            if variant == "original":
                for name in SOURCES:
                    missing = key + "-missing-" + name
                    other, = set(SOURCES) - {name}
                    self.run([*link, other + ".original.o", *end, missing],
                             rejection=rb"(?:undefined symbol: |undefined reference to [^\w])" + name.encode() + rb"\b")
                    require(not (self.out / missing).exists(), "missing provider produced an executable")
                    self.summary["omissions"].append(missing)
            image = self.out / (key + "-" + variant)
            linked = self.run([*link, *[f"{name}.{variant}.o" for name in SOURCES], *end, image])
            info = self.run([tools["llvm-readelf"], "-Whls", image])
            check_link((linked.stdout + linked.stderr).decode(), info.stdout.decode(), variant)
            row = {"caller": compiler, "linker": linker, "variant": variant,
                   "caller_sha256": pin(self.out / caller), "image_sha256": pin(image), "cases": {}}
            self.summary["runs"].append(row)
            for mode in ("masked", "clear"):
                for swap in (False, True):
                    case = mode + ("-swap" if swap else "")
                    result = self.run([image, mode, *(["swap"] if swap else [])], exit_code=8 if swap else 0)
                    row["cases"][case] = observe(result, mode, swap)
                    require(row["cases"][case] == self.summary["runs"][0]["cases"][case],
                            f"{key} {case} differs from original")
            pin(image, row["image_sha256"])

    def finish(self):
        require(len(self.summary["runs"]) == 6 and len(self.summary["omissions"]) == 4,
                "incomplete x87 projection comparison")
        for name, row in self.summary["units"].items():
            pin(self.out / f"{name}.original.o", row["original"])
            for suffix in ("ll", "bc"):
                for ext, field in (("", "input"), (".mir", "mir"), (".verify.json", "receipt"), (".o", "object")):
                    pin(self.out / f"{name}.{suffix}{ext}", row[suffix][field])
        pin(self.out / "observe.o", self.summary["observer_sha256"])
        pin(self.out / "without.a", self.summary["without_sha256"])
        for row in self.summary["runs"]:
            pin(self.out / (row["caller"] + ".o"), row["caller_sha256"])
        require(inputs(self.args) == self.summary["inputs"], "inputs changed during observation")
        self.summary["status"] = "MATCHED"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for opt in ("source", "build", "llvm-bin", "ocorec", "output"):
        parser.add_argument("--" + opt, type=Path, required=True)
    parser.add_argument("--llvm-library", type=Path, help="Rust 1.97.1 x86-64 Linux stable libLLVM shared library")
    args = parser.parse_args()
    args.source, args.build, args.output = args.source.resolve(), args.build.resolve(), args.output.absolute()
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(f"--output requires a new directory ({exc})")
    trial = Trial(args)
    try:
        common.toolchain(args)
        args.tools["llvm-objdump"] = args.llvm_bin.resolve() / "llvm-objdump"
        trial.prepare()
        trial.compare("original")
        for suffix in ("ll", "bc"):
            trial.lower(suffix)
            trial.compare(suffix)
        trial.finish()
    except (OSError, ValueError, TypeError, KeyError, IndexError, StopIteration, subprocess.SubprocessError) as exc:
        print(f"compare_x87 failed ({exc})", file=sys.stderr)
        (args.output / "failure.txt").write_text(str(exc) + "\n")
    summary = args.output / "summary.json"
    summary.write_text(json.dumps(trial.summary, indent=2) + "\n")
    report = {"cwd": str(args.output), "invocation": sys.argv, "summary_sha256": pin(summary),
              "tool_paths": {name: str(path) for name, path in getattr(args, "tools", {}).items()},
              "commands": trial.commands, "artifacts": {p.name: pin(p) for p in sorted(args.output.iterdir())}}
    (args.output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(trial.summary["status"], summary)
    return 0 if trial.summary["status"] == "MATCHED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
