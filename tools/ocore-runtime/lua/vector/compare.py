#!/usr/bin/env python3
"""Compare Clang and O-core vector transport with one native byte oracle.

Use a trusted, finalized local Lua acceptance report and a new output directory.
This exercises a bounded LLVM fixture and cannot qualify runtime or vector ABI support.
"""
import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("hosted_linux", ROOT / "c-compiler/compare_linux.py")
linux = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(linux)
check, pin, require = linux.check, linux.pin, linux.require
read_json = linux.hosted.read_json
PROFILE = ROOT / "acceptance/lua.profile.json"
ORACLE = Path(__file__).with_name("oracle.c")
OUTPUT_BYTES = 12 * 12 * (9 * (4 + 8) + 4 * (1 + 2 + 4 + 8) + 2)


def function(ty):
    name = {"ptr": "p", "float": "f32", "double": "f64"}.get(ty, ty)
    params = f"ptr %out, {ty} %a, {ty} %b"
    loads = ""
    if ty.startswith("i"):
        params = "ptr %out, ptr %aa, ptr %bb"
        loads = f"  %a = load {ty}, ptr %aa, align 1\n  %b = load {ty}, ptr %bb, align 1\n"
    store = f"  store <4 x {ty}> %v, ptr %out, align 1"
    if ty in ("float", "double"):
        params = f"ptr %out, ptr %bits, ptr %bytes, {ty} %a, {ty} %b"
        width = 32 if ty == "float" else 64
        store += f"""
  %ints = bitcast <4 x {ty}> %v to <4 x i{width}>
  store <4 x i{width}> %ints, ptr %bits, align 1
  %raw = bitcast {ty} %a to <{width // 8} x i8>
  store <{width // 8} x i8> %raw, ptr %bytes, align 1"""
    if ty == "i1":
        store = """  %octet = shufflevector <4 x i1> %v, <4 x i1> %v, <8 x i32> <i32 3, i32 6, i32 5, i32 4, i32 4, i32 3, i32 2, i32 1>
  store <8 x i1> %octet, ptr %out, align 1"""
    # Both inputs contribute. %s = [b,a,poison,a], %t = [b,a,a,a],
    # %v = [b,a,a,b]. No poison lane reaches the observable stores.
    return f"""define void @v_{name}({params}) {{
entry:
{loads}  %x = insertelement <2 x {ty}> poison, {ty} %a, i32 0
  %y = insertelement <2 x {ty}> zeroinitializer, {ty} %b, i32 1
  %s = shufflevector <2 x {ty}> %x, <2 x {ty}> %y, <4 x i32> <i32 3, i32 0, i32 poison, i32 0>
  %t = shufflevector <4 x {ty}> %s, <4 x {ty}> poison, <4 x i32> <i32 0, i32 3, i32 1, i32 1>
  %v = insertelement <4 x {ty}> %t, {ty} %b, i32 3
{store}
  ret void
}}
"""


def fixture(native):
    header = f'target triple = "{native["triple"]}"\ntarget datalayout = "{native["data_layout"]}"\n'
    body = "\n".join(map(function, ("ptr", "float", "double", "i1", "i8", "i16", "i32", "i64")))
    if native["abi"]:
        body += '!llvm.module.flags = !{!0}\n!0 = !{i32 1, !"target-abi", !"' + native["abi"] + '"}\n'
    return header + body


def run_lane(result, out, target, config):
    name, native = target["id"], target["native_target"]
    _, arch, machine = linux.ROUTES[name]
    directory = out / name
    directory.mkdir()
    tools = config["tools"]
    compiler = tools[target["frontend_tools"]["--native-runtime-cc"]]["path"]
    ocorec, library = tools["ocorec"]["path"], tools["llvm_library"]
    env = dict(linux.hosted.ENV, **config["environment"])
    flags, prefix = ["--target=" + native["triple"]], []
    if machine != 62:
        settings = config["clang_targets"][name]
        flags = check.clang_target_flags(target, settings)[:-1]
        prefix = [tools["qemu_" + arch]["path"]]
        if arch == "riscv64":
            prefix += ["-cpu", "rv64"]
        prefix += ["-L", Path(settings["sysroot"]) / "usr" / (arch + "-linux-gnu")]
    lane = result["lanes"][name] = {"execution": "qemu-user" if prefix else "native", "files": {}}
    files = lane["files"]

    def command(tag, argv, expected=0, execute=False):
        log = linux.command(result, directory, tag, argv, directory, linux.hosted.ENV if execute else env)
        require(log["status"] == expected, f"{name} {tag} exited {log['status']}, expected {expected}")
        return log

    def link_run(kind, expected=0):
        command(kind + "-link", [compiler, *flags, "-fuse-ld=lld", "-pie", "-Wl,-z,text",
                                 "oracle.o", kind + ".o", "-o", kind])
        binary = files[kind] = linux.hosted.executable(directory / kind, machine, require_dyn=True)
        require(not linux.copy_relocations(binary, machine), f"{name} unexpected COPY relocation")
        log = command(kind + "-execute", [*prefix, binary["path"]], expected, execute=True)
        stderr = check.pinned_isa_buffer(log["stderr"])[1]
        require(stderr == (b"bad pointer identity\n" if expected else b""), f"{name} {kind} stderr differs")
        return log["stdout"]

    source = directory / "fixture.ll"
    source.write_text(fixture(native))
    files["source"] = pin(source)
    command("oracle", [compiler, *flags, "-std=c11", "-O1", "-Wall", "-Werror", "-fPIE",
                       "-c", ORACLE, "-o", "oracle.o"])
    command("reference-obj", [compiler, *flags, "-O2", "-fPIE", "-c", source, "-o", "reference.o"])
    lane["reference"] = link_run("reference")
    command("import", [ocorec, source, "--input-kind", "llvm-ir", "--target", target["target"],
                       "--emit", "mir", "--llvm-library", library["path"], "--llvm-sha256",
                       library["sha256"], "-o", "module.json"])
    files["module.json"] = pin(directory / "module.json")
    module = read_json(files["module.json"])
    require(module["target"] == native, f"{name} imported target differs")
    verify = ["--input-kind", "native-ir", "--verify-native", "--receipt"]
    emit = ["--input-kind", "native-ir", "--target", target["target"], "--emit", "obj", "-o"]
    command("verify", [ocorec, "module.json", *verify, "verification.json"])
    command("owned-obj", [ocorec, "module.json", *emit, "owned.o"])
    lane["owned"] = link_run("owned")
    raw, observed = (check.pinned_isa_buffer(lane[k])[1] for k in ("reference", "owned"))
    require(len(raw) == OUTPUT_BYTES and raw == observed, f"{name} raw output differs")

    # First fail the verifier, then leave the mask well-typed and demand
    # detection by the independent C oracle at execution.
    pointer, = [f for f in module["functions"] if f["name"] == "v_p"]
    shuffle = pointer["blocks"][0]["instructions"][2]["operation"]
    require(shuffle["op"] == "shuffle_vector" and shuffle["mask"] == [3, 0, None, 0],
            f"{name} pointer mask changed")
    shuffle["mask"][0] = 4
    (directory / "invalid.json").write_text(json.dumps(module))
    bad = command("out-of-range", [ocorec, "invalid.json", *verify, "invalid-receipt.json"], 1)
    require(b"shuffle index exceeds" in check.pinned_isa_buffer(bad["stderr"])[1], "wrong mask diagnostic")
    shuffle["mask"] = [3, 2, None, 0]
    (directory / "wrong.json").write_text(json.dumps(module))
    command("wrong-obj", [ocorec, "wrong.json", *emit, "wrong.o"])
    link_run("wrong", 82)
    for item in ("oracle.o", "reference.o", "verification.json", "owned.o",
                 "invalid.json", "wrong.json", "wrong.o"):
        files[item] = pin(directory / item)
    for item in files.values():
        check.checked(item)
    lane["controls_passed"] = True


def compare(result, out):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63 - 1),
            "requires native x86-64 Linux with QEMU user mode")
    report = read_json(result["report"])
    require(report.get("tools_stable") is True and report.get("isa_inputs_stable") is True and report.get("finished_epoch")
            and report["profile"] == pin(PROFILE), "requires a finalized Lua report")
    targets = linux.check_catalog(report, read_json(report["profile"]))
    require(sorted(row["id"] for row in report["targets"]) == sorted(targets), "Lua report target list differs")
    result["host"] = {"isa": platform.machine(), "kernel": platform.release(),
                      "cpu": next(line.partition(":")[2].strip() for line in
                                  Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name"))}
    config = read_json(report["toolchain"])
    tools = result["tools"] = config["tools"]
    require(tools == report["tools_before"] and set(config["environment"]) <= {"PATH", "LD_LIBRARY_PATH"},
            "toolchain differs from capture")
    require(pin(shutil.which("ld.lld", path=config["environment"]["PATH"])) == tools["lld"], "wrong LLD")
    result["sysroot"] = linux.linux.verify_sysroot(config)
    result["sources"] = [pin(p) for p in (__file__, ORACLE, PROFILE, linux.__file__, linux.REGISTRY,
                                            linux.linux.__file__, linux.hosted.__file__, check.__file__,
                                            linux.isa.__file__)]
    inputs = [result["report"], report["toolchain"], *result["sources"], *tools.values()]
    for item in inputs:
        check.checked(item)
    for name, target in targets.items():
        try:
            run_lane(result, out, target, config)
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    for left, right in itertools.combinations(targets, 2):
        a, b = (result["lanes"].get(k, {}) for k in (left, right))
        match = bool(a.get("controls_passed") and b.get("controls_passed")
                     and check.pinned_isa_buffer(a["owned"])[1] == check.pinned_isa_buffer(b["owned"])[1])
        result["pairs"].append({"left": left, "right": right, "match": match})
        if not match:
            result["failures"].append(f"{left} and {right} missing or differing outputs")
    for item in inputs:
        check.checked(item)
    linux.linux.verify_sysroot(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = {"schema": "ostadix.fixed-vector-transport/v1", "report": pin(args.report),
              "status": "FAILED", "commands": [], "lanes": {}, "pairs": [], "failures": [],
              "runtime_accepted": False, "all_isa_identity_qualified": False, "native_execution_qualified": False}
    try:
        compare(result, out)
        if not result["failures"]:
            result["status"] = "FIXTURE_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "FIXTURE_MATCH")


if __name__ == "__main__":
    sys.exit(main())
