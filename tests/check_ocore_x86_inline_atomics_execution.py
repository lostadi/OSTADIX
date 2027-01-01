#!/usr/bin/env python3
"""Run original musl a_swap and a_fetch_add on native x86-64 Linux.

The C adapter instantiates two functions from the pinned upstream header.
The single-thread carrier checks return values, memory and adjacent words.
Full musl translation units, concurrent traces, providers and other ISAs
remain outside this diagnostic. Use Python 3.11+, Git and GNU Make with
standard Unix build tools on PATH. Run with --help for required inputs.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

REVISION = "0784374d561435f7c787a555aeab8ede699ed298"
HEADER = "arch/x86_64/atomic_arch.h"
HEADER_SHA = "61825911e6ff432180829f3fa51abbcd41618b05fdc746006901c69f2df41306"
ALLTYPES_SHA = "a8990c268ef62ec2e6963e757a0efad856ed4fd3611f6c28e7df17962697cc4c"
LLVM_SHA = "ed4f320c4e1ed6de7d2db6fd89faccf764d63186c2f877057ddf31065b1fac09"
TRIPLE = "x86_64-unknown-linux-musl"
PROFILE = "coherent-ram-v1"
ADAPTER = """#include <stdint.h>
#include "atomic_arch.h"
int swap(volatile int *p, int v) { return a_swap(p, v); }
int fetch_add(volatile int *p, int v) { return a_fetch_add(p, v); }
"""

# Executed by the build after Clang creates the single reference object.
INVENTORY = """import hashlib, json, pathlib, sys
adapter = pathlib.Path(sys.argv[1])
obj = pathlib.Path("header.o").resolve()
raw = obj.read_bytes()
unit = dict(id="header-adapter", kind="clang", source=str(adapter), role="runtime",
            build_step="compile-header")
data = dict(schema="ocore-runtime-unit-inventory-v1", complete=True,
            scope="one header adapter only", units=[unit], non_lowering_units=[],
            runtime_outputs=[dict(path=str(obj), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())])
pathlib.Path("unit-inventory.json").write_text(json.dumps(data, sort_keys=True))
"""


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def pin(path):
    return dict(path=str(path), sha256=digest(path), bytes=path.stat().st_size)


def write(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


def read(path):
    return json.loads(path.read_bytes())


def recipe(root):
    (root / "header.c").write_text(ADAPTER)
    (root / "inventory.py").write_text(INVENTORY)
    source = "{recipe_dir}/header.c"
    flags = ["--no-default-config", "--target=" + TRIPLE, "-std=c99", "-nostdinc",
             "-ffreestanding", "-fexcess-precision=standard", "-frounding-math",
             "-fno-strict-aliasing", "-Wa,--noexecstack", "-D_XOPEN_SOURCE=700",
             "-I{source}/arch/x86_64", "-I{source}/arch/generic", "-I{source}/src/include",
             "-I{source}/src/internal", "-Iobj/include", "-I{source}/include", "-O2",
             "-fno-align-functions", "-fomit-frame-pointer", "-fno-unwind-tables",
             "-fno-asynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections", "-fPIC"]
    steps = [
        dict(name="generate-types", argv=["make", "-f", "{source}/Makefile", "srcdir={source}",
                                         "ARCH=x86_64", "obj/include/bits/alltypes.h"]),
        dict(name="compile-header", argv=["{cc}", *flags, "-c", "-o", "header.o", source]),
        dict(name="inventory-header", argv=[sys.executable, "-I", "{recipe_dir}/inventory.py", source])]
    requirement = dict(id="header-floor", kind="clang", source=str(root / "header.c"),
                       role="runtime", build_step="compile-header")
    path = root / "header.recipe.json"
    write(path, dict(schema="ocore-runtime-recipe-v1", name="musl-x86-64-inline-atomic-header-control",
                     source=dict(url="https://git.musl-libc.org/git/musl", revision=REVISION, submodules=False),
                     toolchain=dict(llvm_version="22.1.6"), commands=steps,
                     coverage=dict(require_full_unit_inventory=True, audit_roots=["{build}"],
                                   required_outputs=["header.o"], required_units=[requirement])))
    return path


def capture(args, run):
    output = args.output / "compiled"
    run("olangc", [args.compilers / "olangc", recipe(args.output), "--native-runtime",
                   "--native-runtime-source", args.source, "--native-runtime-output", "obj",
                   "--native-isa", "x86_64-unknown-none", "--native-runtime-jobs", "1",
                   "--native-runtime-cc", args.llvm_bin / "clang",
                   "--native-runtime-cxx", args.llvm_bin / "clang++",
                   "--native-runtime-llvm-nm", args.llvm_bin / "llvm-nm",
                   "--llvm-library", args.llvm_library, "--llvm-sha256", LLVM_SHA,
                   "--atomic-profile", PROFILE, "-o", output])
    return output


def vectors():
    # Signed boundaries and wraps, then a deterministic spread of 32-bit values.
    values = [0, 1, 2, 0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001,
              0xaaaaaaaa, 0x55555555, 0xfffffffe, 0xffffffff]
    seed = 0x519d8081
    for _ in range(21):
        seed = (1664525 * seed + 1013904223) & 0xffffffff
        values.append(seed)
    return values


def expected_trace(words):
    return b"".join(struct.pack("<6I", old, amount, old, updated, 0x306fee11, 0x4712ee33)
                    for old in words for amount in words
                    for updated in (amount, (old + amount) & 0xffffffff))


# A freestanding observer, linked unchanged with either implementation. The
# negative caller deliberately invokes swap in place of the second operation.
CARRIER = r"""
extern int swap(volatile int *, int);
extern int fetch_add(volatile int *, int);
static const unsigned words[] = { INPUT_WORDS };
#define N (sizeof(words)/sizeof(words[0]))
unsigned trace[N*N*2][6];
_Static_assert(sizeof(int) == 4, "requires a 32-bit int");
void observe(void) {
    unsigned n = 0;
    for (unsigned i = 0; i < N; i++) {
        for (unsigned j = 0; j < N; j++) {
            for (unsigned op = 0; op < 2; op++) {
                volatile int cell[3] = {0x306fee11, (int)words[i], 0x4712ee33};
                int result = op && !WRONG_CALL ? fetch_add(&cell[1], (int)words[j])
                                               : swap(&cell[1], (int)words[j]);
                trace[n][0] = words[i];
                trace[n][1] = words[j];
                trace[n][2] = (unsigned)result;
                trace[n][3] = (unsigned)cell[1];
                trace[n][4] = (unsigned)cell[0];
                trace[n++][5] = (unsigned)cell[2];
            }
        }
    }
}
"""

# This Linux-only executable has no C library dependency. A failed or short
# write is also visible to the byte-for-byte oracle.
START = """
.text
.globl _start
.type _start,@function
_start:
    call observe
    mov $1,%eax
    mov $1,%edi
    lea trace(%rip),%rsi
    mov $OUTPUT_BYTES,%edx
    syscall
    xor %edi,%edi
    cmp %rdx,%rax
    setne %dil
    mov $60,%eax
    syscall
    ud2
.section .note.GNU-stack,"",@progbits
"""


def check_elf(path, kind):
    raw = path.read_bytes()
    require(raw[:7] == b"\x7fELF\x02\x01\x01" and struct.unpack_from("<HH", raw, 16) == (kind, 62),
            f"expected x86-64 little-endian ELF type {kind} in {path}")
    if kind == 2:
        offset = struct.unpack_from("<Q", raw, 32)[0]
        stride, count = struct.unpack_from("<HH", raw, 54)
        require(stride == 56 and count > 0 and offset + stride * count <= len(raw), "bad executable headers")
        require(not any(struct.unpack_from("<I", raw, offset + stride*i)[0] in (2, 3) for i in range(count)),
                "unexpected dynamic program or interpreter")


def execute(args, run, inputs):
    root = args.output
    words = vectors()
    expected = expected_trace(words)
    (root / "expected.bin").write_bytes(expected)
    (root / "caller.c").write_text(CARRIER.replace("INPUT_WORDS", ",".join(hex(x)+"u" for x in words)))
    (root / "start.s").write_text(START.replace("OUTPUT_BYTES", str(len(expected))))
    cc = [args.llvm_bin / "clang", "--no-default-config", "--target=" + TRIPLE]
    run("start", [*cc, "-c", "start.s", "-o", "start.o"])
    for name, wrong in (("caller", 0), ("control", 1)):
        run(name, [*cc, "-O2", "-ffreestanding", "-fno-stack-protector", "-fno-pie",
                   f"-DWRONG_CALL={wrong}", "-c", "caller.c", "-o", name+".o"])
    artifacts = [root / name for name in ("caller.c", "start.s", "start.o", "caller.o", "control.o")]
    carrier = list(map(pin, artifacts))
    outputs = {}
    for role, impl in inputs.items():
        check_elf(impl, 1)
        disasm = run("disasm-"+role, [args.llvm_bin / "llvm-objdump", "-d", "--no-show-raw-insn", impl])
        functions = re.split(r"(?m)^[0-9a-f]+ <([a-z_]+)>:$", disasm.decode())
        require(functions[1::2] == ["swap", "fetch_add"] and
                len(re.findall(r"\bxchgl\s+%[a-z0-9]+,\s*[^\n]*\(", functions[2])) == 1 and
                len(re.findall(r"\block\s+(?:[0-9a-f]+:\s+)?xaddl\s+%[a-z0-9]+,\s*[^\n]*\(", functions[4])) == 1,
                f"{role} requires swap with memory exchange and fetch_add with locked add")
        for caller in ("caller", "control"):
            tag = role+"-"+caller
            exe = root / tag
            run("link-"+tag, [args.llvm_bin / "ld.lld", "-static", "-e", "_start",
                              "start.o", caller+".o", impl, "-o", exe])
            check_elf(exe, 2)
            actual = run(tag, [exe])
            require(len(actual) == len(expected), "short or extra execution output")
            if caller == "caller":
                require(actual == expected, f"{role} return, updated word or guard mismatch")
            else:
                wrong = b"".join(expected[i:i+24]*2 for i in range(0, len(expected), 48))
                require(actual != expected and actual == wrong, "wrong-operation control ineffective")
            outputs[tag] = dict(binary=pin(exe), trace=pin(root / (tag+".stdout")))
    require(outputs["reference-caller"]["trace"]["sha256"] == outputs["owned-caller"]["trace"]["sha256"],
            "trace comparison differs")
    require(carrier == list(map(pin, artifacts)), "observer changed between traces")
    return dict(operations_per_run=len(expected) // 24, expected=pin(root / "expected.bin"),
                carrier=carrier, runs=outputs)


def compare_inventory(args, ir, module):
    root = args.output
    path = Path(__file__).resolve().with_name("ocore_llvm_source_inventory.py")
    spec = importlib.util.spec_from_file_location("reader", path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    source = reader.Reader(args.llvm_library, LLVM_SHA).read(ir)
    proof = reader.check_inventory(source, module)
    require(not proof["provider_resolution_complete"] and not proof["executable_semantics_qualified"],
            "inventory scope widened")
    write(root / "inventory-proof.json", proof)
    sites = source["x86_inline_atomics"]
    require(len(sites) == len(module["functions"]) == 2 and not module["globals"]
            and not module["aliases"] and not module["comdats"], "unexpected functions or globals")
    require(module["types"] == [dict(kind="pointer", address_space=0), dict(kind="int", bits=32)]
            and module["atomic_sync_scopes"][1] == dict(id=1, name=[]), "atomic type or scope")

    def operand(n):
        return dict(kind="value", id=n)

    controls = {}
    for i, (name, instruction) in enumerate([("swap", "xchg"), ("fetch_add", "add")]):
        site, function = sites[i], module["functions"][i]
        expected = dict(op="atomic_rmw", kind=instruction, pointer=operand(0), value=operand(1),
                        volatile=True, ordering="seq_cst", sync_scope=1, alignment=4)
        require(site["site"]["function"] == function["name"] == name and site["operation"] == expected
                and function["entry"] == 0 and function["params"] == [dict(id=0, ty=0), dict(id=1, ty=1)]
                and function["blocks"] == [dict(id=0, instructions=[dict(result=dict(id=2, ty=1),
                     operation=expected)], terminator=dict(op="return", value=operand(2)))],
                f"{name} must perform and return the single original atomic operation")
        for field, invalid in [("kind", "add" if i == 0 else "xchg"), ("ordering", "monotonic"),
                               ("volatile", False), ("alignment", 1)]:
            changed = json.loads(json.dumps(module))
            changed["functions"][i]["blocks"][0]["instructions"][0]["operation"][field] = invalid
            try:
                reader.check_inventory(source, changed)
            except reader.InventoryMismatch as error:
                controls[name + "-" + field] = str(error)
            else:
                raise RuntimeError(f"inventory accepted changed {name} {field}")
    return dict(reader=pin(path), proof=pin(root / "inventory-proof.json"), sites=sites, controls=controls)


def verify(args, run, output):
    root = args.output
    recipe_path = output / "source-recipe.json"
    events = output / "capture/report.json"
    coverage = output / "lowered/coverage.json"
    receipt, report, lowered = map(read, (recipe_path, events, coverage))
    require(receipt["stage"] == "complete" and receipt["success"] and receipt["source"] == str(args.source)
            and receipt["recipe"] == pin(root / "header.recipe.json") and receipt["capture_report"] == pin(events)
            and receipt["lowering_receipt"] == pin(coverage), "invalid source recipe receipt")
    for record in receipt, lowered:
        require(record["capture_complete"] and record["lowering_complete"]
                and record["requested_target"] == "x86_64-unknown-none" and not record["runtime_complete"]
                and not record["artifact_complete"] and not record["native_execution_qualified"],
                "invalid lowering or qualification state")
    compiler = args.compilers / "ocorec"
    require(lowered["compiler"] == str(compiler) and lowered["compiler_sha256"] == digest(compiler)
            and lowered["capture_sha256"] == digest(events) and not lowered["issues"] and not report["issues"]
            and lowered["captured_unit_count"] == lowered["lowered_unit_count"] ==
            lowered["required_lowering_unit_count"] == 1 and lowered["unit_lowering_complete"]
            and lowered["atomic_profile"] == "coherent_ram_v1"
            and not lowered["atomic_hardware_memory_order_qualified"], "compiler, profile or coverage changed")
    event, = report["invocations"]
    unit, = report["units"]
    output_record, = event["outputs"]
    obj = output / "build/header.o"
    require(event["units"] == [unit] and event["compiler"] == str(args.llvm_bin / "clang")
            and event["exit_code"] == unit["replay_exit_code"] == 0 and not event["capture_errors"]
            and output_record == dict(**pin(obj), symbols=dict(defined=["fetch_add", "swap"], undefined=[])),
            "unexpected reference output")
    adapter = root / "header.c"
    generated = output / "build/obj/include/bits/alltypes.h"
    deps = [adapter, generated, args.source / HEADER, args.source / "include/stdint.h",
            args.source / "arch/x86_64/bits/stdint.h"]
    require(adapter.read_text() == ADAPTER and pin(adapter) == unit["source"]
            and digest(generated) == ALLTYPES_SHA and digest(args.source / HEADER) == HEADER_SHA
            and sorted(unit["dependencies"], key=lambda d: d["path"]) == list(map(pin, sorted(deps))),
            "adapter, header, generated types or dependency set changed")
    row, = lowered["units"]
    folder = output / "lowered/unit-000000"
    ir = folder / "original-input.ll"
    captured = Path(unit["ir"]["path"])
    require(row["id"] == unit["id"] and row["verified"] and row["lowered"] and row["required_for_lowering"]
            and row["input"] == unit["ir"] and row["input"]["target_triple"] == TRIPLE
            and digest(ir) == digest(captured) == unit["ir"]["sha256"], "capture to lowering mismatch")
    mir = folder / "module.native-ir.json"
    owned = folder / "module.o"
    check = folder / "verification.json"
    verification, module = read(check), read(mir)
    require(verification["verified"] and row["verification_sha256"] == digest(check)
            and row["verification_receipt"] == str(check) and row["module"]["path"] == str(mir)
            and verification["module_sha256"] == row["module"]["sha256"] == digest(mir)
            and verification["target"] == module["target"] == row["module"]["target"]
            and module["provenance"]["input_sha256"] == digest(ir) and row["object"] == pin(owned)
            and not row["object_inventory"]["undefined_symbols"], "inconsistent verification or object")
    independent = compare_inventory(args, ir, module)
    run("reemit", [compiler, mir, "--input-kind", "native-ir", "--emit", "obj",
                   "--target", "x86_64-unknown-none", "-o", "reemit.o"])
    require(digest(root / "reemit.o") == digest(owned), "independent object emission mismatch")
    unlocked = root / "unlocked.ll"
    raw = ir.read_text()
    require(raw.count('"lock ; xadd $0, $1"') == 1, "original locked xadd missing")
    unlocked.write_text(raw.replace('"lock ; xadd $0, $1"', '"xadd $0, $1"'))
    for name, source, flags, failure in [
            ("no-profile", ir, [], "unsupported metadata kind 47"),
            ("no-lock", unlocked, ["--atomic-profile", PROFILE], "unsupported x86 inline atomic target")]:
        unexpected = root / (name + ".mir")
        run(name, [compiler, source, "--input-kind", "llvm-ir", "--target", "x86_64-unknown-none",
                   "--emit", "mir", "--llvm-library", args.llvm_library, "--llvm-sha256", LLVM_SHA,
                   *flags, "-o", unexpected], reject=failure)
        require(not unexpected.exists(), "unexpected module emitted on rejection")
    files = [recipe_path, events, coverage, check, ir, mir, obj, owned, root / "reemit.o", unlocked]
    receipts = list(map(pin, files))
    execution = execute(args, run, dict(reference=obj, owned=owned))
    require(receipts == list(map(pin, files)), "lowering files changed during execution")
    return dict(receipts=receipts, inventory=independent, execution=execution)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option, help_text in [
            ("source", f"clean Git checkout of musl {REVISION}"),
            ("llvm-bin", "LLVM 22.1.6 bin directory, including clang, clang++, llvm-nm, llvm-objdump and ld.lld"),
            ("llvm-library", "LLVM parser library with SHA-256 " + LLVM_SHA),
            ("compilers", "directory containing matching olangc and ocorec executables"),
            ("output", "fresh directory for reports, raw traces, commands and binaries")]:
        parser.add_argument("--" + option, required=True, type=lambda p: Path(p).resolve(), help=help_text)
    args = parser.parse_args()
    root = args.output
    require(not root.is_relative_to(args.source), "use an output directory outside the original checkout")
    root.mkdir(parents=True)
    commands = []
    env = dict(PATH=f"{args.llvm_bin}:/usr/bin:/bin", PYTHONDONTWRITEBYTECODE="1", LC_ALL="C")
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]

    def run(label, argv, reject=None):
        command = list(map(str, argv))
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, timeout=240)
        stdout, stderr = root / (label + ".stdout"), root / (label + ".stderr")
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        commands.append(dict(label=label, argv=command, cwd=str(root), exit_code=result.returncode,
                             stdout=pin(stdout), stderr=pin(stderr), expected_error=reject))
        if reject:
            require(result.returncode == 1 and reject.encode() in result.stderr,
                    f"{label} expected rejection {reject!r}, inspect {stderr}")
        else:
            require(result.returncode == 0, f"{label} failed ({result.returncode}), inspect {stderr}")
        return result.stdout

    report = dict(schema="ocore.musl-x86-64-inline-header-execution/v1", status="FAILED",
                  scope="Single-thread original musl header adapter, normal aligned coherent RAM.",
                  nested_address_forms="Unsupported by source inventory, including GEP on a call result "
                                       "and nested inttoptr, even when import emits MIR.",
                  whole_runtime_complete=False, concurrency_qualified=False,
                  native_execution_qualified=False, cross_isa_equivalence_qualified=False,
                  commands=commands)
    try:
        require(platform.machine() == "x86_64" and platform.system() == "Linux" and struct.calcsize("P") == 8,
                "requires an x86-64 Linux host running 64-bit Python")
        cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                   if line.startswith("model name"))
        report["environment"] = dict(cpu=cpu, machine=platform.machine(), kernel=platform.release(),
                                     python=sys.version, system=platform.system(), runner="local Linux process")
        tools = [args.llvm_bin / name for name in ("clang", "clang++", "llvm-objdump", "llvm-nm", "ld.lld")]
        tools.extend([args.compilers / "olangc", args.compilers / "ocorec", args.llvm_library,
                      Path(sys.executable), Path(__file__).resolve()])
        for tool in "make", "git":
            exe = shutil.which(tool, path=env["PATH"])
            require(exe, f"missing {tool}")
            tools.append(Path(exe))
        report["tools"] = list(map(pin, tools))
        require(digest(args.llvm_library) == LLVM_SHA, "LLVM library identity mismatch")
        git = ["git", "--no-optional-locks", "-C", args.source]
        head = run("head", [*git, "rev-parse", "HEAD"]).decode().strip()
        require(head == REVISION and digest(args.source / HEADER) == HEADER_SHA
                and not run("clean", [*git, "status", "--porcelain"]), "wrong or dirty original source")
        report["revision"] = head
        report["header"] = pin(args.source / HEADER)
        report.update(verify(args, run, capture(args, run)))
        require(not run("postcheck", [*git, "status", "--porcelain"])
                and run("post-head", [*git, "rev-parse", "HEAD"]).decode().strip() == REVISION
                and list(map(pin, tools)) == report["tools"], "source or tools changed during comparison")
        report["status"] = "HEADER_TRACES_MATCH"
    except Exception as error:
        report["failure"] = str(error)
        raise
    finally:
        write(root / "report.json", report)
    print(report["status"], report["execution"]["operations_per_run"], "operations per trace", root / "report.json")


if __name__ == "__main__":
    main()
