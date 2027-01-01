#!/usr/bin/env python3
"""Compare three retained musl x86-64 lock objects with their O-core lowering.

Use Python 3.11+, the original static x86_64 capture (build and capture
directories), its source checkout, LLVM 22.1.6, the pinned parser and ocorec.
This exercises the original compiled lock functions directly. The raw state
vectors include implementation-level edge cases outside the public pthread
initialization protocol. No concurrent or full pthread qualification follows.
"""
import argparse
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys


def sibling(filename):
    path = Path(__file__).resolve().with_name(filename + ".py")
    spec = importlib.util.spec_from_file_location(filename, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


common = sibling("check_ocore_x86_inline_atomics_execution")
inventory = sibling("ocore_llvm_source_inventory")
require, pin, read, write = common.require, common.pin, common.read, common.write

# The historical events include all 36 original dependencies, Clang invocation,
# replayed LLVM input and untouched reference object. Keep the roots relocatable.
EVENTS = {
    "pthread_spin_trylock": ("a5c414e951774374951381be6235de03",
        "aa14dd03ed74a9d5cb4186afca2e4cb036a0d627c8eecb0432a2be310464ee33"),
    "pthread_rwlock_trywrlock": ("3ec2f5bd4c2c44d98c9a58c8cb49c24f",
        "085eba242d27ee6efb25683ef05274080d096d5666333ec5c016c9d8181dc2ab"),
    "pthread_rwlock_tryrdlock": ("9562d483ed6a434488e2fd8ff51b8d85",
        "101811ece3af694a92393b59b87dc0b4d1873bf40b550b89a70b17a759c6d8c0"),
}
BUSY, AGAIN = 16, 11
WRITER = 0x7fffffff
STATES = [0, 1, 2, 15, BUSY, 17, 0x01234567, 0x55555555, WRITER-2, WRITER-1,
          WRITER, 0x80000000, 0x80000001, 0xaaaaaaa9, 0xfffffffe, 0xffffffff]


# Action digests derived from the three independently pinned events above.
# A fresh build has its own event IDs. Never substitute the historical files.
ACTIONS = {
    "pthread_spin_trylock": "54fb3e1b3c07a6e58050c2a85c8f81e94f946d899d9bdcd444863e6d768f0eb6",
    "pthread_rwlock_trywrlock": "0282506f1ae5b48ec706773683944882bbc00040ed64e2b7705686b8b4bcfda7",
    "pthread_rwlock_tryrdlock": "22b8571710f94f5b54f48a157607a9d17b1cfa1e967f2f892e1175dda635fd9e",
}


def action_key(args, name, event, unit, obj):
    """Bind the command, dependencies and program across source checkouts.

    The first two LLVM lines must name the original source. All subsequent
    bytes are fixed. The full digest is also checked, and the compiler gets
    the original input without edits.
    """
    src = Path(unit["source"]["path"]).parents[2]
    build = Path(event["cwd"])
    source = src / f"src/thread/{name}.c"
    require(src.is_absolute() and build.is_absolute() and unit["source"]["path"] == str(source),
            "unexpected original source or build path")

    def relative(p):
        if p.is_relative_to(src):
            return "source/" + str(p.relative_to(src))
        return "build/" + str(p.relative_to(build))

    argv = list(event["argv"])
    require(argv[-4:] == ["-c", "-o", f"obj/src/thread/{name}.lo", str(source)],
            "unexpected original output or source")
    argv[-1] = relative(source)
    for i, flag in enumerate(argv):
        if flag.startswith("-I/"):
            argv[i] = "-I" + relative(Path(flag[2:]))
    deps = sorted((relative(Path(d["path"])), d["bytes"], d["sha256"]) for d in unit["dependencies"])
    path = args.capture / f"capture/units/{event['id']}/unit-0.ll"
    raw = path.read_bytes()
    header = f"""; ModuleID = '{source}'
source_filename = "{source}"
""".encode()
    require(raw.startswith(header), "LLVM module and source filename do not match the capture")
    body = hashlib.sha256(raw[len(header):]).hexdigest()
    payload = [argv, deps, unit["ir"]["data_layout"], body, obj["sha256"], event["frontend"]["sha256"]]
    return hashlib.sha256(json.dumps(payload, separators=(",", ":")).encode()).hexdigest()


def original(args, name):
    inv = read(args.capture / "build/unit-inventory.json")
    require(inv["schema"] == "ocore-runtime-unit-inventory-v1" and inv["complete"] is True
            and not inv["issues"], "incomplete production inventory")
    selected, = [item for item in inv["units"] if item["source"] == f"src/thread/{name}.c"]
    plan, = [p for p in inv["original_source_units"] if p["id"] == selected["id"]]
    seen, = [r for r in inv["observed_frontend_invocations"] if r["entry"] == selected["id"]]
    key = seen["event"]
    require(re.fullmatch(r"[0-9a-f]{32}", key) and selected["invocation_ids"] == [key]
            and selected["kind"] == "clang" and selected["role"] == "runtime-libc-startup-or-compiler-helper",
            "wrong source inventory or compile event")
    event_path = args.capture / f"capture/events/{key}.json"
    historical, sha = EVENTS[name]
    if key == historical:
        require(common.digest(event_path) == sha, "wrong historical event")
    event = read(event_path)
    unit, = event["units"]
    obj, = event["outputs"]
    build = Path(event["cwd"])
    module = build.parent / "capture/units" / key / "unit-0.ll"
    # The captured IR replay drops only the unused linker selection.
    replay = list(event["argv"][:-4])
    replay.remove("-fuse-ld=lld")
    require(event["producer"] == unit["producer"] == "clang-llvm-v1" and unit["kind"] == "clang"
            and event["translation_required"] is True and event["classification"] == "compile"
            and event["build_step"]["name"] == selected["build_step"] == "build-original-libc"
            and type(seen["exit_code"]) is type(event["exit_code"]) is type(unit["replay_exit_code"]) is int
            and seen["exit_code"] == 0 and not seen["capture_errors"]
            and plan["directory"] == str(build) and plan["source"] == unit["source"]
            and event["sources"] == [unit["source"]] and event["response_files"] == []
            and event["argv"] == event["expanded_argv"] == plan["argv"]
            and seen["native_outputs"] == [obj] and plan["output"] == obj["path"] == str(build / event["argv"][-2])
            and unit["ir"]["path"] == str(module) and unit["ir"]["format"] == "llvm-text"
            and unit["replay_argv"] == [event["frontend"]["invoked_path"], *replay,
                                        "-S", "-emit-llvm", "-MD", "-MF", str(module.with_suffix(".d")),
                                        "-o", str(module), unit["source"]["path"]]
            and action_key(args, name, event, unit, obj) == ACTIONS[name],
            "capture differs from the original command, dependencies or pinned code")
    require(event["id"] == key and unit["id"] == key + ":0" and event["state"] == "finished"
            and event["exit_code"] == unit["replay_exit_code"] == 0 and not event["capture_errors"]
            and event["frontend"]["sha256"] == common.digest(args.llvm_bin / "clang")
            and unit["ir"]["target_triple"] == common.TRIPLE and not obj["symbols"]["undefined"],
            "unexpected producer, incomplete compilation or unresolved references")
    source, build = Path(unit["source"]["path"]).parents[2], Path(event["cwd"])
    inputs = []
    for entry in unit["dependencies"]:
        path = Path(entry["path"])
        local = (args.source / path.relative_to(source) if path.is_relative_to(source)
                 else args.capture / "build" / path.relative_to(build))
        require(pin(local) == dict(entry, path=str(local)), f"changed dependency {local}")
        inputs.append(local)
    require(len(set(inputs)) == 36 and args.source / common.HEADER in inputs
            and args.source / f"src/thread/{name}.c" in inputs and unit["source"] in unit["dependencies"],
            "original source dependency set incomplete")
    ir = args.capture / f"capture/units/{key}/unit-0.ll"
    ref = args.capture / f"build/obj/src/thread/{name}.lo"
    for path, recorded in ((ir, unit["ir"]), (ref, obj)):
        require(common.digest(path) == recorded["sha256"] and path.stat().st_size == recorded["bytes"],
                f"changed historical input {path}")
    return event_path, ir, ref


# Observe the public symbol twice per initial state. Read all 14 int words of
# the rwlock, with the same physical guard positions for spinlock + padding.
OBSERVER = """
#include <pthread.h>
#include <errno.h>
_Static_assert(sizeof(pthread_spinlock_t)==4 && sizeof(pthread_rwlock_t)==56, "unexpected ABI");
_Static_assert(EBUSY==16 && EAGAIN==11, "unexpected errno");
struct cell {
    unsigned left[2];
#if SPIN
    pthread_spinlock_t lock;
    int tail[13];
#else
    pthread_rwlock_t lock;
#endif
    unsigned right[2];
};
_Static_assert(sizeof(struct cell)==72, "guard offset");
static const unsigned starts[] = { INPUTS };
#define N (sizeof(starts)/sizeof(starts[0]))
unsigned trace[N*2][21];
void observe(void) {
    for (unsigned i=0; i<N; i++) {
        struct cell c = { .left = {0x3456789a, 0x11223344}, .right = {0x77773333, 0xaa55aa55} };
#if SPIN
        c.lock = (int)starts[i];
#else
        c.lock.__u.__i[0] = (int)starts[i];
#endif
        for (unsigned n=0; n<2; n++) {
            int result = FUNCTION(&c.lock);
            unsigned *row = trace[2*i+n];
            row[0]=starts[i]; row[1]=n; row[2]=(unsigned)result;
            row[3]=c.left[0]; row[4]=c.left[1];
#if SPIN
            row[5]=(unsigned)c.lock;
            for (unsigned j=1; j<14; j++) row[5+j]=(unsigned)c.tail[j-1];
#else
            for (unsigned j=0; j<14; j++) row[5+j]=(unsigned)c.lock.__u.__i[j];
#endif
            row[19]=c.right[0]; row[20]=c.right[1];
        }
    }
}
"""


def expected(name):
    trace = bytearray()
    for initial in STATES:
        word = initial
        for n in range(2):
            if name == "pthread_spin_trylock":
                # musl returns the actual observed word, including on mismatch.
                result, word = word, word or BUSY
            elif name == "pthread_rwlock_trywrlock":
                result, word = BUSY if word else 0, word or WRITER
            else:
                count = word & WRITER
                if count == WRITER:
                    result = BUSY
                elif count == WRITER - 1:
                    result = AGAIN
                else:
                    result, word = 0, (word + 1) & 0xffffffff
            trace.extend(struct.pack("<21I", initial, n, result, 0x3456789a, 0x11223344, word,
                                     *([0]*13), 0x77773333, 0xaa55aa55))
    return bytes(trace)


def compare(name, data, oracle):
    require(len(data) == len(oracle), "short or extra observation")
    for i, (a, b) in enumerate(zip(data, oracle)):
        if a != b:
            row, field = divmod(i // 4, 21)
            raise RuntimeError(f"{name} mismatch for initial 0x{STATES[row//2]:08x} "
                               f"attempt {row%2 + 1} field {field}")


def observer_dependencies(path, headers):
    # Clang 22's Make-format wrapping depends on the relocated input paths.
    # Compare the full rule, including the order and spelling of each include.
    def quoted(header):
        return os.fsencode(header).replace(b"$", b"$$").replace(b" ", b"\\ ").replace(b"#", b"\\#")
    expected = b"observer.o: observer.c " + b" ".join(map(quoted, headers)) + b"\n"
    return path.read_bytes().replace(b" \\\n  ", b" ") == expected


def observe(args, run, name, folder, objects):
    oracle = expected(name)
    (folder / "expected.bin").write_bytes(oracle)
    (folder / "start.s").write_text(common.START.replace("OUTPUT_BYTES", str(len(oracle))))
    source = OBSERVER.replace("INPUTS", ",".join(hex(x)+"u" for x in STATES))
    (folder / "observer.c").write_text(source)
    cc = [args.llvm_bin / "clang", "--no-default-config", "--target=" + common.TRIPLE]
    run("startup", [*cc, "-c", "start.s", "-o", "start.o"])
    # All seven inputs are pinned by the original event. Additional files
    # earlier in the search path must not silently replace or wrap them.
    include = args.source / "include"
    generated = args.capture / "build/obj/include"
    headers = [include / "pthread.h", include / "features.h", generated / "bits/alltypes.h",
               include / "sched.h", include / "time.h", include / "errno.h",
               args.source / "arch/generic/bits/errno.h"]
    pins = list(map(pin, headers))
    flags = ["-std=c11", "-O2", "-ffreestanding", "-fno-pie", "-fno-stack-protector",
             "-D_XOPEN_SOURCE=700", "-nostdinc", "-I", args.source / "arch/x86_64",
             "-I", args.source / "arch/generic", "-I", generated, "-I", include,
             "-DFUNCTION=" + name, f"-DSPIN={int('spin' in name)}", "-c", "observer.c",
             "-MD", "-MT", "observer.o", "-MF"]
    run("observer", [*cc, *flags, "observer.d", "-o", "observer.o"])
    require(observer_dependencies(folder / "observer.d", headers), "unexpected observer header dependencies")

    shadow = folder / "extra/pthread.h"
    shadow.parent.mkdir()
    shadow.write_text("#include_next <pthread.h>\n")
    run("extra-header", [*cc, "-Iextra", *flags, "extra.d", "-o", "extra.o"])
    require(b"extra/pthread.h" in (folder / "extra.d").read_bytes()
            and not observer_dependencies(folder / "extra.d", headers), "extra observer header accepted")
    require(pins == list(map(pin, headers)), "observer headers changed during compilation")
    observer = [pin(folder / f) for f in ("observer.c", "observer.o", "start.s", "start.o", "expected.bin",
                                          "observer.d", "extra/pthread.h", "extra.o", "extra.d")] + pins
    traces = {}
    for tag, obj in objects.items():
        common.check_elf(obj, 1)
        text = run(tag+"-disasm", [args.llvm_bin / "llvm-objdump", "-d", "--no-show-raw-insn", obj]).decode()
        require(len(re.findall(r"\block\s+(?:[0-9a-f]+:\s+)?cmpxchgl\s+%[a-z0-9]+,\s*[^\n]*\(", text)) == 1,
                "expected one locked 32-bit memory compare-exchange")
        names = run(tag+"-symbols", [args.llvm_bin / "llvm-nm", "--extern-only", obj]).decode()
        symbols = {parts[-1]: parts[:-1] for parts in map(str.split, names.splitlines())}
        zero = "0000000000000000"
        expected_symbols = ({name: [zero, "T"]} if "spin" in name else
                            {name: [zero, "W"], "__"+name: [zero, "T"]})
        require(symbols == expected_symbols, "public symbol, weak alias or unresolved provider changed")
        exe = folder / tag
        run(tag+"-link", [args.llvm_bin / "ld.lld", "-static", "-e", "_start", "start.o", "observer.o",
                          obj, "-o", exe])
        common.check_elf(exe, 2)
        data = run(tag, [exe])
        compare(name, data, oracle)
        traces[tag] = dict(binary=pin(exe), trace=pin(folder / (tag+".stdout")))
        for label, field in [("wrong-return", 2), ("wrong-state", 5), ("wrong-guard", 20)]:
            changed = bytearray(data)
            changed[(21 + field)*4] ^= 1  # second attempt from an initially unlocked object
            try:
                compare(name, changed, oracle)
            except RuntimeError as error:
                traces[tag][label] = str(error)
            else:
                raise RuntimeError(f"{label} control accepted")
    require(traces["reference"]["trace"]["sha256"] == traces["owned"]["trace"]["sha256"],
            "reference differs from owned")
    require(observer == [pin(Path(file["path"])) for file in observer], "observer changed during comparison")
    return dict(traces=traces, artifacts=observer, calls_per_run=len(STATES)*2)


def lower(args, reader, run, ir, folder):
    mir = folder / "module.mir"
    verifier = folder / "verification.json"
    obj = folder / "module.o"
    target = ["--target", "x86_64-unknown-none"]
    frontend = ["--input-kind", "llvm-ir", "--emit", "mir", *target,
                "--llvm-library", args.llvm_library, "--llvm-sha256", common.LLVM_SHA]
    profile = ["--atomic-profile", common.PROFILE]
    run("import", [args.ocorec, ir, *frontend, *profile, "-o", mir])
    run("verify", [args.ocorec, mir, "--input-kind", "native-ir", "--verify-native", "--receipt", verifier])
    module, check = read(mir), read(verifier)
    require(check["verified"] and check["module_sha256"] == common.digest(mir)
            and check["target"] == module["target"] and module["target"]["triple"] == common.TRIPLE
            and module["provenance"]["input_sha256"] == common.digest(ir), "wrong verifier receipt")
    source = reader.read(ir)
    write(folder / "proof.json", inventory.check_inventory(source, module))
    site, = source["x86_inline_atomics"]
    require(site["operation"]["op"] == "atomic_compare_exchange", "missing cmpxchg event")
    function, = module["functions"]
    pair, = [(block["instructions"], i) for block in function["blocks"]
             for i, ins in enumerate(block["instructions"])
             if ins["operation"]["op"] == "atomic_compare_exchange"]
    instructions, index = pair
    effects = instructions[index]["operation"]
    projection = instructions[index+1]["operation"]
    controls = {}
    changes = [(effects, "weak", True), (effects, "failure_ordering", "monotonic"),
               (effects, "replacement", effects["expected"]), (projection, "indices", [1])]
    for block in function["blocks"]:
        for ins in block["instructions"]:
            op = ins["operation"]
            if op["op"] == "i_cmp":
                changes.append((op, "predicate", "ne"))
            elif op["op"] == "select":
                changes.append((op, "on_true", op["on_false"]))
        term = block["terminator"]
        if term["op"] == "branch":
            changes.append((term, "on_false", term["on_true"]))
    for row, key, changed in changes:
        original_value, row[key] = row[key], changed
        try:
            inventory.check_inventory(source, module)
        except inventory.InventoryMismatch as error:
            controls[key] = str(error)
        else:
            raise RuntimeError(f"inventory accepted changed {key}")
        finally:
            row[key] = original_value
    raw = ir.read_text()
    unlocked = folder / "unlocked.ll"
    require(raw.count('"lock ; cmpxchg $3, $1"') == 1, "missing locked instruction")
    unlocked.write_text(raw.replace('"lock ; cmpxchg $3, $1"', '"cmpxchg $3, $1"'))
    for label, path, flags, reason in [
            ("no-profile", ir, [], "unsupported metadata kind 47"),
            ("no-lock", unlocked, profile, "unsupported x86 inline atomic target")]:
        unexpected = folder / (label + ".mir")
        run(label, [args.ocorec, path, *frontend, *flags, "-o", unexpected], reject=reason)
        require(not unexpected.exists(), f"{label} emitted MIR")
    run("emit", [args.ocorec, mir, "--input-kind", "native-ir", *target, "--emit", "obj", "-o", obj])
    return obj, dict(site=site, controls=controls, artifacts=list(map(pin, (
                     mir, verifier, folder / "proof.json", unlocked, obj))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name, detail in [
            ("source", "musl " + common.REVISION), ("capture", "original x86_64 static capture root"),
            ("llvm-bin", "LLVM 22.1.6 directory containing clang, llvm-objdump, llvm-nm, ld.lld"),
            ("llvm-library", "LLVM parser with SHA-256 " + common.LLVM_SHA),
            ("ocorec", "ocorec executable"), ("output", "new empty directory to create")]:
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve(), required=True, help=detail)
    args = parser.parse_args()
    root = args.output
    require(not root.is_relative_to(args.source) and not root.is_relative_to(args.capture),
            "use a separate output directory")
    root.mkdir(parents=True)
    report = dict(schema="ocore.musl-x86-64-trylock-execution/v1", status="FAILED",
                  scope="Direct single-thread calls on raw implementation states, aligned ordinary RAM",
                  runtime_complete=False, concurrency_qualified=False,
                  native_execution_qualified=False, cross_isa_equivalence_qualified=False, units={})
    env = dict(PATH=f"{args.llvm_bin}:/usr/bin:/bin", LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
    if "LD_LIBRARY_PATH" in os.environ:
        env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
    try:
        require(platform.machine() == "x86_64" and platform.system() == "Linux" and struct.calcsize("P") == 8,
                "requires an x86-64 Linux host running 64-bit Python")
        cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                   if line.startswith("model name"))
        report["environment"] = dict(cpu=cpu, machine=platform.machine(), kernel=platform.release(),
                                     python=sys.version, system=platform.system(), runner="local Linux process")
        tools = [args.llvm_bin / name for name in ("clang", "llvm-objdump", "llvm-nm", "ld.lld")]
        tools.extend([args.ocorec, args.llvm_library, Path(sys.executable), Path(__file__).resolve(),
                      Path(common.__file__), Path(inventory.__file__)])
        report["tools"] = list(map(pin, tools))
        reader = inventory.Reader(args.llvm_library, common.LLVM_SHA)
        for name in EVENTS:
            folder = root / name
            folder.mkdir()
            row = report["units"][name] = dict(commands=[])

            def run(label, argv, reject=None):
                command = list(map(str, argv))
                result = subprocess.run(command, cwd=folder, env=env, capture_output=True, timeout=30)
                stdout, stderr = folder / (label + ".stdout"), folder / (label + ".stderr")
                stdout.write_bytes(result.stdout)
                stderr.write_bytes(result.stderr)
                row["commands"].append(dict(label=label, argv=command, cwd=str(folder),
                                             exit_code=result.returncode, stdout=pin(stdout),
                                             stderr=pin(stderr), expected_error=reject))
                if reject:
                    require(result.returncode == 1 and reject.encode() in result.stderr,
                            f"{label} expected rejection {reject!r}, inspect {stderr}")
                else:
                    require(result.returncode == 0, f"{label} failed ({result.returncode}), inspect {stderr}")
                return result.stdout

            event, ir, reference = original(args, name)
            row["inputs"] = list(map(pin, (event, ir, reference)))
            row["action_sha256"] = ACTIONS[name]
            owned, row["lowering"] = lower(args, reader, run, ir, folder)
            row["execution"] = observe(args, run, name, folder, dict(reference=reference, owned=owned))
            require(row["inputs"] == list(map(pin, original(args, name)))
                    and pin(owned) == row["lowering"]["artifacts"][-1], "inputs changed during comparison")
        require(report["tools"] == list(map(pin, tools)), "tool changed during comparison")
        report["status"] = "TRYLOCK_TRACES_MATCH"
    except Exception as error:
        report["failure"] = str(error)
        raise
    finally:
        write(root / "report.json", report)
    print(report["status"], len(EVENTS), "units,", len(STATES)*2, "calls per unit", root / "report.json")


if __name__ == "__main__":
    main()
