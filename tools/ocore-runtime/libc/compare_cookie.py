#!/usr/bin/env python3
"""Compare one owned musl fopencookie unit against the original on x86-64 Linux.

Requires Python 3.10+, the musl 1.2.5 checkout and build/ from the pinned
x86_64.static.recipe.json run (including installed headers), LLVM 22.1.6
Linux X64, GCC targeting x86-64 Linux, GNU ld.bfd, a trusted matching
ocorec and the pinned Rust 1.97.1 stable x86-64 Linux libLLVM ELF. Install
it with rustup or supply the same library with --llvm-library. The SDK bin
directory leads the subprocess PATH, including ocorec's Clang assembler.
No Git checkout of OSTADIX is required. Keep cookie_probe.c next to this file.

The optional captured .ll and SHA-256 are a pair. Regeneration must reproduce
every byte, including source filenames. After relocating musl, omit both to
use fresh IR from the same verified source and configuration. Both modes
rebuild the original object and compare it with the archive member.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
PROBE = HERE / "cookie_probe.c"
TARGET = "x86_64-unknown-linux-musl"
LIBLLVM_SHA = "ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09"
LLVM = {
    "clang": "b0b69815c3e6eec4a6b8eddbb4dfd4294a3a74472fee0b9f3258d0376f2069ad",
    "ld.lld": "538ddc45b85b312508a167184c2965e8e7af70e14caf31d258469b35986878cc",
    "llvm-ar": "88268fa52f4431274d49ac1a5cd2b325b671bd28fccf87ce2e7297e3578e0629",
    "llvm-as": "320392690e320788ea6a47e3fef57ddc87204000f88a54be72ea5070e55e8496",
    "llvm-readelf": "bda81a3a19843085a196a87ccab98a9beca60c0e2e57f91b2952e298d1c9001a",
}
SOURCE = "src/stdio/fopencookie.c"
SOURCE_SHA = "ddb2c119cc721d1d3a936b4b42e15fcff86d7d956b50e3c838e62d8ea547e0bd"
MEMBER_SHA = "23f454f86231347dba03b71516ed92aa6f704a1c1c8aa776f6da9c2260275b20"
STARTUP = {
    "crt1.o": "d503f05585657ccec5e4f223a664e88991e2a068cc6586734e9ef1feb04543b4",
    "crti.o": "d139d7bb84b5c6ca330e0449267211204714c0df175b658d0d0dff1cdb3184f6",
    "crtn.o": "3a186a7d302d8dcc2ada69820b33c4b3a5bf17075af2b341086ad21314e59746",
    "libc.a": "869d2dee05766833605380f9b16818be0100ad9119d0824dde53d94d5564381d",
}
SOURCE_DIRS = ("arch/x86_64", "arch/generic", "src/include", "src/internal", "include")
EXPECTED = b"""A R 0 4 4
A R 4 1024 5
A S 9 -6 1 3
A W 3 2
A W 5 0
A S 5 0 0 0
A R 0 8 8
A R 8 1024 1
A R 9 1024 0
A C 5 2 2 1
B R 0 1 -1
B R 0 1 1
B S 1 -1 2 8
B W 8 1
B S 8 0 0 0
B S 8 8589934629 0 8589934629
B S 8589934629 0 1 8589934629
B C 2 1 4 1
PASS abcxyfghi 123456789 8589934629
"""
# Changing each of the four incoming function pointers has its own first
# divergent event and exact failed expectation in the pinned probe.
CONTROL = {
    "r": (b"CHANGED read\n", b'FAILED 95 fread(data, 1, 5, first) == 5 && !memcmp(data, "abcde", 5)\n'),
    "w": (b"A S 9 -6 1 3\n", b'FAILED 99 fflush(first) == 0 && a.writes == 2 && !strcmp(a.data, "abcxyfghi")\n'),
    "s": (b"A R 4 1024 5\n", b"FAILED 97 fseeko(first, -2, SEEK_CUR) == 0 && a.pos == 3\n"),
    "c": (b"A R 9 1024 0\n", b"FAILED 103 fclose(first) == 0 && a.closes == 1\n"),
}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path, expected=None):
    require(path.is_file(), f"expected regular file {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    value = digest.hexdigest()
    require(expected is None or value == expected, f"SHA-256 mismatch for {path}")
    return value


def tree(root, dirs, expected):
    paths = sorted(f for folder in dirs for f in (root / folder).rglob("*") if f.is_file())
    inventory = "".join(f"{pin(p)}  {p.relative_to(root).as_posix()}\n" for p in paths)
    require(sha(inventory.encode()) == expected, f"unexpected include tree under {root}")
    return expected


def toolchain(args):
    if not args.llvm_library:
        rustup = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup"))
        args.llvm_library = rustup / "toolchains/1.97.1-x86_64-unknown-linux-gnu/lib/libLLVM.so.22.1-rust-1.97.1-stable"
    args.llvm_library = args.llvm_library.resolve()
    sdk = args.llvm_bin.resolve()
    require(os.pathsep not in str(sdk), "--llvm-bin cannot contain the PATH separator")
    search = [p for p in os.get_exec_path() if os.path.isabs(p)]
    args.path = os.pathsep.join([str(sdk), *search])
    args.tools = {name: sdk / name for name in LLVM}
    args.tools.update(ocorec=args.ocorec.resolve(), driver_python=Path(sys.executable).resolve())
    for name in ("gcc", "ld.bfd", "python3"):
        path = shutil.which(name, path=args.path)
        require(path, f"{name} is required on PATH")
        args.tools[name] = Path(path)
    require(shutil.which("clang", path=args.path) == str(args.tools["clang"]),
            "ocorec must resolve the selected LLVM assembler")


def inputs(args):
    return {
        "script": pin(Path(__file__)),
        "probe": pin(PROBE, "ff20dc6c74820232265f5070202a5b3ba978f401a5181e42c62d0d108f3b8cc9"),
        SOURCE: pin(args.source / SOURCE, SOURCE_SHA),
        "source_includes": tree(args.source, SOURCE_DIRS, "c72ba3a6d333033ed02d67e38cd4732c69f3671cd3d60c78fcb110450a8d6265"),
        "build_includes": tree(args.build, ("obj/include", "install/include"),
                               "1438b75115ef5d3f293bbefbac994cf9bf8456769815bf572931d1bf4854d923"),
        "generated_version": pin(args.build / "obj/src/internal/version.h",
                                 "5098e3a8f94aacf5587a6cb22b8b1699919876fc269f6a7e9d3a96521b07f4b6"),
        **{name: pin(args.build / "lib" / name, expected) for name, expected in STARTUP.items()},
        "capture": pin(args.llvm_ir, args.llvm_ir_sha256) if args.llvm_ir else None,
        "libLLVM": pin(args.llvm_library, LIBLLVM_SHA),
        "tools": {name: pin(path, LLVM.get(name)) for name, path in args.tools.items()},
    }


def observation(case, stdout):
    if not case:
        require(stdout == EXPECTED, "unexpected callback trace or resulting file contents")
        return
    tail, failure = CONTROL[case]
    trace = tail if case == "r" else EXPECTED.split(tail, 1)[0] + tail
    require(stdout == trace + failure, "unexpected control result " + case)


def check_module(module, digest):
    target = module["target"]
    require(module["format"] == "ocore-native-module-v1"
            and module["provenance"]["input_sha256"] == digest
            and target["triple"] == TARGET and target["strict_fp_profile"] == "integer_only_v1"
            and target["pointer_bits"] == 64 and target["little_endian"] is True, "unexpected module profile")
    types = module["types"]
    functions = module["functions"]
    named = {f["name"]: f for f in functions}
    callbacks = ["cookieread", "cookiewrite", "cookieseek", "cookieclose"]
    require(len(named) == len(functions) == 11
            and {f["name"] for f in functions if f["entry"] is not None} == {"fopencookie", *callbacks},
            "unexpected original functions")
    sig = named["fopencookie"]["signature"]
    copy, = sig["argument_storage"]
    ptr = {"kind": "pointer", "address_space": 0}
    require(copy == {"param": 2, "alignment": 8, "ty": copy["ty"]}
            and sig["abi"] == "c" and sig["variadic"] is False and sig["return_storage"] is None
            and sig["param_attributes"] == [[], [], []] and types[sig["result"]] == ptr
            and [types[i] for i in sig["params"]] == [ptr] * 3, "unexpected byval contract")
    payload = types[copy["ty"]]
    require(payload["kind"] == "struct" and payload["packed"] is False
            and [types[i] for i in payload["fields"]] == [ptr] * 4, "expected four callbacks")
    indirect = [fn["name"] for fn in functions for b in fn["blocks"] for ins in b["instructions"]
                if (op := ins["operation"])["op"] == "call" and op["callee"]["kind"] == "value"]
    require(sorted(indirect) == sorted(["cookieread", *callbacks]), "indirect call inventory mismatch")
    return {"functions": len(functions), "argument_storage": copy, "indirect_sites": indirect}


def check_link(trace, definition):
    lines = [line for line in trace.splitlines() if line.endswith("definition of fopencookie")]
    expected = f"{definition}: definition of fopencookie"
    require(len(lines) == 1 and (lines[0] == expected or lines[0].endswith(": " + expected)),
            "wrong or ambiguous fopencookie definition")


def check_image(text):
    require("ELF64" in text and "Advanced Micro Devices X86-64" in text
            and re.search(r"Type:\s+EXEC", text) and not re.search(r"^\s*(INTERP|DYNAMIC)\s", text, re.M),
            "expected a static x86-64 executable")
    for name in ("fopencookie", "cookieread", "cookiewrite", "cookieseek", "cookieclose"):
        matches = re.findall(rf"(?m)\sFUNC\s+\w+\s+\w+\s+\d+\s+{name}$", text)
        require(len(matches) == 1, f"missing or duplicate definition {name}")


class Trial:
    def __init__(self, args):
        self.args = args
        self.out = args.output
        self.commands = []
        self.summary = {
            "schema": "ostadix.musl-cookie-comparison/v1",
            "status": "FAILED", "target": TARGET, "execution": "native Linux x86-64 static",
            "scope": "Only fopencookie.c and its internal callbacks use O-core in the owned image.",
            "source_revision": "0784374d561435f7c787a555aeab8ede699ed298",
            "runtime_complete": False, "provider_resolution_complete": False,
            "native_execution_qualified": False, "cross_isa_equivalence": False,
            "runs": [], "omissions": [], "cold_refusals": [],
        }

    def run(self, command, *, exit_code=0, rejection=None):
        argv = list(map(str, command))
        key = f"{len(self.commands):03d}"
        row = {"argv": argv, "exit_code": None, "log": key}
        self.commands.append(row)
        env = {"PATH": self.args.path, "LC_ALL": "C", "TZ": "UTC"}
        if "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
        result = subprocess.run(argv, cwd=self.out, stdin=subprocess.DEVNULL, capture_output=True,
                                env=env, timeout=90)
        row["exit_code"] = result.returncode
        for name, data in (("stdout", result.stdout), ("stderr", result.stderr)):
            (self.out / f"{key}.{name}").write_bytes(data)
            row[name] = sha(data)
        if rejection:
            require(result.returncode == 1 and re.search(rejection, result.stderr),
                    f"expected refusal missing from command {key}")
        else:
            require(result.returncode == exit_code, f"unexpected command {key} status {result.returncode}")
        return result

    def prepare(self):
        a, tools = self.args, self.args.tools
        require(platform.machine() == "x86_64" and sys.platform == "linux", "requires native x86-64 Linux")
        self.summary["host"] = {"kernel": platform.release(), "machine": platform.machine(),
                                "cpu": next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo")
                                            .read_text().splitlines() if line.startswith("model name"))}
        self.summary["inputs"] = inputs(a)
        self.summary["versions"] = {name: self.run([tools[name], "--version"]).stdout.decode().splitlines()[0]
                                    for name in ("clang", "ld.lld", "gcc", "ld.bfd", "python3")}
        require(re.fullmatch(rb"x86_64-(?:[^-]+-)?linux(?:-[\w.-]+)?",
                             self.run([tools["gcc"], "-dumpmachine"]).stdout.strip())
                and self.summary["versions"]["ld.bfd"].startswith("GNU ld "), "requires Linux GCC and GNU ld.bfd")
        # Use the upstream build's C and target flags. The rebuilt member
        # must agree byte for byte before the original reference can run.
        include = [a.source / name for name in SOURCE_DIRS]
        include.insert(2, a.build / "obj/src/internal")
        include.insert(-1, a.build / "obj/include")
        flags = [tools["clang"], "--target=" + TARGET, "-Qunused-arguments", "-std=c99", "-nostdinc",
                 "-ffreestanding", "-fexcess-precision=standard", "-frounding-math", "-fno-strict-aliasing",
                 "-Wa,--noexecstack", "-D_XOPEN_SOURCE=700", *["-I" + str(p) for p in include], "-O2",
                 "-fno-align-functions", "-pipe", "-fomit-frame-pointer", "-fno-unwind-tables",
                 "-fno-asynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections", "-w", "-fPIC"]
        self.run([*flags, "-c", a.source / SOURCE, "-o", "rebuilt.o"])
        self.run([*flags, "-S", "-emit-llvm", a.source / SOURCE, "-o", "original.ll"])
        original = self.out / "original.ll"
        digest = pin(original, a.llvm_ir_sha256)
        self.summary["ir_sha256"] = digest
        archive = a.build / "lib/libc.a"
        member = self.run([tools["llvm-ar"], "p", archive, "fopencookie.lo"]).stdout
        require(sha(member) == MEMBER_SHA and member == (self.out / "rebuilt.o").read_bytes(),
                "archive member differs from original compilation")
        (self.out / "original.lo").write_bytes(member)
        self.summary["member_sha256"] = MEMBER_SHA
        shutil.copyfile(archive, self.out / "without.a")
        self.run([tools["llvm-ar"], "d", "without.a", "fopencookie.lo"])
        self.summary["without_sha256"] = pin(self.out / "without.a")
        return a.llvm_ir or original

    def lower(self, source):
        tools = self.args.tools
        ocorec, target = tools["ocorec"], "x86_64-unknown-none"
        options = ["--input-kind", "llvm-ir", "--target", target, "--emit", "mir",
                   "--llvm-library", self.args.llvm_library, "--llvm-sha256", LIBLLVM_SHA]
        self.run([ocorec, source, *options, "-o", "cookie.mir"])
        module = self.out / "cookie.mir"
        self.summary["module"] = check_module(json.loads(module.read_bytes()), self.summary["ir_sha256"])
        self.run([ocorec, module, "--input-kind", "native-ir", "--verify-native", "--receipt", "verify.json"])
        receipt = json.loads((self.out / "verify.json").read_bytes())
        require(receipt["verified"] is True and receipt["scope"] == "structural_ir_verification"
                and receipt["module_sha256"] == pin(module), "unbound native verification receipt")
        self.summary["mir_sha256"] = pin(module)
        self.run([ocorec, module, "--input-kind", "native-ir", "--target", target, "--emit", "obj", "-o", "owned.o"])
        self.summary["owned_sha256"] = pin(self.out / "owned.o")
        # Keep the original bytes intact. These separate LLVM-verified units
        # add an unused, unsupported ABI contract to the complete input.
        for tag, param in (("scalar", "byval(i8) align 8"), ("alignment", "byval([4 x ptr]) align 4")):
            cold = self.out / (tag + ".ll")
            cold.write_bytes(source.read_bytes() + f"\ndeclare void @unused_cookie_copy(ptr {param})\n".encode())
            self.run([tools["llvm-as"], cold, "-o", tag + ".bc"])
            for path in (cold, cold.with_suffix(".bc")):
                refused = self.out / (path.name + ".mir")
                self.run([ocorec, path, *options, "-o", refused],
                         rejection=rb'"stage":\s*"import".*"symbol":\s*"unused_cookie_copy".*byval requires')
                require(not refused.exists(), "unsupported unused ABI produced MIR")
                self.summary["cold_refusals"].append(path.name)

    def compare(self):
        tools, lib = self.args.tools, self.args.build / "lib"
        outcomes = {}
        for compiler in ("clang", "gcc"):
            caller = compiler + ".o"
            target = ["--target=" + TARGET] if compiler == "clang" else []
            self.run([tools[compiler], *target, "-std=c11", "-O2", "-ffreestanding", "-fno-pie",
                      "-fno-stack-protector", "-nostdinc", "-isystem", self.args.build / "install/include",
                      "-Wall", "-Wextra", "-Werror", "-c", PROBE, "-o", caller])
            reloc = self.run([tools["llvm-readelf"], "-Wr", caller]).stdout
            require(len(re.findall(rb"R_X86_64_PLT32\s+\w+\s+fopencookie - 4", reloc)) == 4,
                    "expected four caller references to fopencookie")
            for linker in ("ld.lld", "ld.bfd"):
                name = compiler + "-" + linker
                link = [tools[linker], "-static", "-z", "noexecstack", "-y", "fopencookie",
                        lib / "crt1.o", lib / "crti.o", caller]
                end = [lib / "crtn.o", "-o"]
                missing = name + "-missing"
                self.run([*link, "without.a", *end, missing],
                         rejection=rb"(?:undefined symbol: |undefined reference to [^\w])fopencookie\b")
                require(not (self.out / missing).exists(), "missing provider produced an executable")
                self.summary["omissions"].append(name)
                for variant, objects, definition in (
                        ("archive", [lib / "libc.a"], str(lib / "libc.a") + "(fopencookie.lo)"),
                        ("member", ["original.lo", "without.a"], "original.lo"),
                        ("owned", ["owned.o", "without.a"], "owned.o")):
                    filename = name + "-" + variant
                    image = self.out / filename
                    linked = self.run([*link, *objects, *end, image])
                    check_link((linked.stdout + linked.stderr).decode(), definition)
                    check_image(self.run([tools["llvm-readelf"], "-Whls", image]).stdout.decode())
                    row = {"caller": compiler, "linker": linker, "variant": variant, "caller_sha256": pin(self.out / caller),
                           "image_sha256": pin(image), "cases": {}}
                    self.summary["runs"].append(row)
                    for case in ("", *CONTROL):
                        result = self.run([image, *([case] if case else [])], exit_code=1 if case else 0)
                        require(not result.stderr, "unexpected executable stderr")
                        observation(case, result.stdout)
                        require(outcomes.setdefault(case, result.stdout) == result.stdout, "different callback trace")
                        row["cases"][case or "ordinary"] = sha(result.stdout)
                    require(pin(image) == row["image_sha256"], "linked executable changed during observation")
        require(len(self.summary["runs"]) == 12, "incomplete comparison")
        for name, key in (("owned.o", "owned"), ("without.a", "without"), ("original.lo", "member"),
                          ("cookie.mir", "mir"), ("original.ll", "ir")):
            pin(self.out / name, self.summary[key + "_sha256"])
        require(inputs(self.args) == self.summary["inputs"], "inputs changed during observation")
        self.summary.update(status="MATCHED", ordinary=12, changed_callbacks=48,
                            stdout=EXPECTED.decode(), stdout_sha256=sha(EXPECTED))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for opt in ("source", "build", "llvm-bin", "ocorec", "output"):
        parser.add_argument("--" + opt, type=Path, required=True)
    parser.add_argument("--llvm-ir", type=Path)
    parser.add_argument("--llvm-ir-sha256")
    parser.add_argument("--llvm-library", type=Path, help="Rust 1.97.1 x86-64 Linux stable libLLVM shared library")
    args = parser.parse_args()
    if (args.llvm_ir is None) != (args.llvm_ir_sha256 is None):
        parser.error("provide both --llvm-ir and --llvm-ir-sha256, or neither")
    args.source, args.build, args.output = args.source.resolve(), args.build.resolve(), args.output.absolute()
    if args.llvm_ir:
        args.llvm_ir = args.llvm_ir.resolve()
    try:
        args.output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(f"--output requires a new directory ({exc})")
    trial = Trial(args)
    try:
        toolchain(args)
        trial.lower(trial.prepare())
        trial.compare()
    except (OSError, ValueError, TypeError, KeyError, IndexError, StopIteration, subprocess.SubprocessError) as exc:
        print(f"compare_cookie failed ({exc})", file=sys.stderr)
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
