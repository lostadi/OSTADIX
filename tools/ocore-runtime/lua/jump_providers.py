#!/usr/bin/env python3
"""Inspect the original Lua jump declarations and observed GNU/Linux providers.

Use only trusted local compare_linux.py results and their original build trees.
Runs the guarded reference and diagnostic PIEs and a small ABI probe. GNU
readelf and the original toolchain, sysroots, binaries and captures are required.
None of these observations admits a provider or implements nonlocal control.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import platform
import re
import shlex
import shutil
import sys

SPEC = importlib.util.spec_from_file_location("lua_hosted", Path(__file__).with_name("compare_linux.py"))
lua = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lua)
linux, check, pin, require = lua.linux, lua.check, lua.pin, lua.require
read_json, one, ENV = lua.read_json, linux.hosted.one, linux.hosted.ENV

# These are explicit requirements of this glibc profile. Neither the name
# nor the symbol version proves a function's control or save/restore behavior.
PROFILE = {
    "x86_64-sysv": ("/lib64/ld-linux-x86-64.so.2", "GLIBC_2.2.5", 64),
    "aarch64-aapcs64": ("/lib/ld-linux-aarch64.so.1", "GLIBC_2.17", 176),
    "riscv64-lp64d": ("/lib/ld-linux-riscv64-lp64d.so.1", "GLIBC_2.27", 208),
}
EXPORTS = {"_setjmp": "GLOBAL", "_longjmp": "WEAK"}
PROBE = r"""#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
static jmp_buf b;
static sigjmp_buf sb;
static sigset_t test, current;
static int jump(int n) {
    switch (_setjmp(b)) {
    case 0:
        if (sigprocmask(SIG_BLOCK, &test, NULL)) return 1;
        _longjmp(b, n);
    case 1:  if (n != 0) return 2; break;
    case 17: if (n != 17) return 3; break;
    case -9: if (n != -9) return 4; break;
    default: return 5;
    }
    if (b[0].__mask_was_saved || sigprocmask(SIG_SETMASK, NULL, &current)
        || sigismember(&current, SIGUSR1) != 1) return 6;
    return sigprocmask(SIG_UNBLOCK, &test, NULL);
}
int main(void) {
    if (sigemptyset(&test) || sigaddset(&test, SIGUSR1)
        || sigprocmask(SIG_UNBLOCK, &test, NULL)) return 7;
    if (jump(0) || jump(17) || jump(-9)) return 8;
    if (sigsetjmp(sb, 1) == 0) {
        if (sigprocmask(SIG_BLOCK, &test, NULL)) return 9;
        siglongjmp(sb, 1);
    }
    if (!sb[0].__mask_was_saved || sigprocmask(SIG_SETMASK, NULL, &current)
        || sigismember(&current, SIGUSR1) != 0) return 10;
    printf("%zu %zu %zu %zu %zu %zu\n", sizeof(jmp_buf), _Alignof(jmp_buf),
           sizeof(b[0].__jmpbuf), offsetof(struct __jmp_buf_tag, __mask_was_saved),
           offsetof(struct __jmp_buf_tag, __saved_mask), sizeof(b[0].__saved_mask));
    return 0;
}
"""


def layout(output, expected):
    fields = ("bytes", "alignment", "machine_bytes", "mask_flag_offset", "mask_offset", "mask_bytes")
    values = [expected + 136, 8, expected, expected, expected + 8, 128]
    require(output == " ".join(map(str, values)) + "\n", "unexpected glibc jmp_buf layout")
    return dict(zip(fields, values, strict=True))


def symbols(text, version, *, exports=False):
    """GNU readelf --wide --dyn-syms --version-info --dynamic output."""
    if exports:
        require(re.findall(r"\(SONAME\).*?\[(.*?)\]", text) == ["libc.so.6"], "wrong provider SONAME")
    else:
        require(re.findall(r"\(NEEDED\).*?\[(.*?)\]", text).count("libc.so.6") == 1, "missing libc dependency")
    owner, needs = None, {}
    for line in text.splitlines():
        if match := re.search(r"File: (\S+)\s+Cnt:", line):
            owner = match[1]
        if match := re.search(r"Name: (\S+)\s+Flags: \S+\s+Version: (\d+)", line):
            require(match[2] not in needs, "duplicate version index")
            needs[match[2]] = (owner, match[1])
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 8 or not re.fullmatch(r"\d+:", fields[0]):
            continue
        name = fields[7].split("@")[0]
        if name not in EXPORTS:
            continue
        binding = EXPORTS[name] if exports else "GLOBAL"
        spelling = name + ("@@" if exports else "@") + version
        require(name not in result and fields[3:6] == ["FUNC", binding, "DEFAULT"]
                and fields[7] == spelling, "missing, ambiguous or mismatched jump symbol")
        if exports:
            require(len(fields) == 8 and fields[6].isdigit() and int(fields[6]) > 0
                    and int(fields[2]) > 0, "expected defined default jump export")
        else:
            require(len(fields) == 9 and fields[6] == "UND" and re.fullmatch(r"\(\d+\)", fields[8])
                    and needs.get(fields[8][1:-1]) == ("libc.so.6", version),
                    "jump import version does not resolve to libc")
        result[name] = line.strip()
    require(result.keys() == EXPORTS.keys(), "incomplete jump symbol inventory")
    return result


def bindings(trace, program, interpreter, version):
    """Require both observed bindings from this program in the base namespace."""
    initializers = re.findall(r"^\s*\d+:\s+calling init: (.+)$", trace, re.M)
    require(initializers.count(interpreter) == 1, "unexpected runtime loader")
    libc = one(p for p in initializers if Path(p).name == "libc.so.6")
    rows = re.findall(r"^\s*\d+:\s+binding file " + re.escape(program)
                      + r" \[0\] to (.+?) \[0\]: normal symbol \x60(_setjmp|_longjmp)' \[([^]]+)\]$",
                      trace, re.M)
    require(sorted(rows) == sorted((libc, name, version) for name in EXPORTS),
            "incorrect or missing loader jump bindings")
    return libc


def library(root, guest):
    path = Path(guest)
    require(path.is_absolute() and ".." not in path.parts, "unexpected loader path")
    local = (root / path.relative_to("/")).resolve(strict=True)
    require(local.is_relative_to(root), "provider escapes target root")
    return pin(local)


def captured_library(capture, name):
    trace = one(t for t in read_json(capture)["native_linkage"]["actual_tool_traces"] if t["kind"] == "linker")
    occurrences = []
    for i, item in enumerate(trace["providers"]):
        if Path(item["original"]["path"]).name != name:
            continue
        original = check.checked(item["original"])
        snapshot = Path(capture["path"]).parent / "native-inputs" / original["sha256"]
        require(original == item["original"] and (not occurrences or occurrences[0]["original"] == original)
                and not snapshot.is_symlink() and pin(snapshot) == item["snapshot"]
                and item["snapshot"]["sha256"] == original["sha256"], "crossed provider snapshot")
        occurrences.append({"index": i, "original": original, "snapshot": item["snapshot"]})
    require(occurrences, "missing captured provider " + name)
    return occurrences


def source_requirements(row, machine):
    unit = one(u for u in read_json(row["capture"])["units"] if Path(u["source"]["path"]).name == "ldo.c")
    headers = [check.checked(h) for h in unit["dependencies"]
               if Path(h["path"]).name in ("setjmp.h", "struct___jmp_buf_tag.h")]
    require(len(headers) == 3, "missing original jump headers")
    original = one(u for u in read_json(row["lowering"])["units"] if u["id"] == unit["id"])
    module = check.checked({k: original["module"][k] for k in ("path", "sha256")})
    body = read_json(module)
    ptr, integer, void = {"kind": "pointer", "address_space": 0}, {"kind": "int", "bits": 32}, {"kind": "void"}
    extension = ["signext"] if machine == 243 else []
    declarations = {}
    for name, params, result, args, ret in [("_setjmp", [ptr], integer, [[]], extension),
                                           ("_longjmp", [ptr, integer], void, [[], extension], [])]:
        f = one(f for f in body["functions"] if f["name"] == name)
        s = f["signature"]
        require(f["entry"] is None and not f["blocks"] and s["abi"] == "c" and s["variadic"] is False
                and [body["types"][i] for i in s["params"]] == params and body["types"][s["result"]] == result
                and s["param_attributes"] == args and s["result_attributes"] == ret
                and s["return_storage"] is None, "original jump declaration ABI differs")
        declarations[name] = {"params": params, "result": result, "signature": s,
                              "raw_control_effects": f.get("control_effects")}
    require(declarations["_setjmp"]["raw_control_effects"]["returns_twice"] is True,
            "missing original returns_twice requirement")
    return {"source": check.checked(unit["source"]), "headers": headers, "module": module,
            "unit_id": unit["id"], "declarations": declarations}


def original_run(commands, lane, key, prefix, program, args):
    directory = Path(lane["diagnostic"]["path"]).parent
    command = one(c for c in commands if c["argv"] == list(map(str, [*prefix, program, *args])))
    _, code, out, err, _ = lua.CASES["protected"]
    require(command["cwd"] == str(directory) and command["environment"] == ENV
            and type(command["status"]) is int and command["status"] == code,
            "wrong original protected-call command")
    expected = {"match": True, "status": code}
    for stream, output in (("stdout", out), ("stderr", err)):
        record = command[stream]
        require(record == pin(directory / f"{key}-protected.{stream}")
                and check.pinned_isa_buffer(record)[1] == output, "original protected-call output differs")
        expected[stream] = record["sha256"]
    require(check.exact_json(lane["runs"][key]["protected"]) == check.exact_json(expected),
            "original protected-call result differs")


def observe(result, directory, config, target, row, comparison):
    name = target["id"]
    lane = comparison["lanes"][name]
    _, arch, machine = linux.ROUTES[name]
    interp, version, state = PROFILE[name]
    root, prefix, flags = Path("/"), [], []
    tools = config["tools"]
    cc = tools[target["frontend_tools"]["--native-runtime-cc"]]["path"]
    build_env = dict(ENV, **config["environment"])
    if machine != 62:
        settings = config["clang_targets"][name]
        flags = check.clang_target_flags(target, settings)
        root = Path(settings["sysroot"]) / "usr" / (arch + "-linux-gnu")
        prefix = [tools["qemu_" + arch]["path"]]
        if arch == "riscv64":
            prefix += ["-cpu", "rv64"]
        prefix += ["-L", str(root)]
    directory.mkdir()

    def run(label, argv, env=ENV):
        command = linux.command(result, directory, label, argv, directory, env)
        require(command["status"] == 0, f"{name} {label} failed")
        return tuple(check.pinned_isa_buffer(command[k])[1].decode() for k in ("stdout", "stderr"))

    def elf(label, binary):
        require(linux.hosted.executable(Path(binary["path"]), machine, require_dyn=True) == binary,
                "unexpected ELF identity")
        text, errors = run(label + "-elf", [result["readelf"]["path"], "-W", "-l", "-d", "-n", "-V",
                                           "--dyn-syms", binary["path"]])
        require(not errors, "readelf diagnostics")
        return text

    obs = result["lanes"][name] = {"execution": "qemu-user" if prefix else "native",
                                   "target_root": str(root), "interpreter": interp, "version": version,
                                   "capture": row["capture"], "lowering": row["lowering"]}
    require(lane["execution"] == obs["execution"], "mismatched execution environment")
    obs["ldo"] = source_requirements(row, machine)
    for key, filename in (("loader", Path(interp).name), ("libc", "libc.so.6")):
        entries = captured_library(row["capture"], filename)
        provider = entries[0]["original"]
        text = elf(key, provider)
        obs[key] = {"inputs": entries, "binary": provider,
                    "build_id": one(re.findall(r"Build ID: ([0-9a-f]+)", text))}
        if key == "loader":
            require(library(root, interp) == provider, "captured loader changed")
        else:
            obs[key]["exports"] = symbols(text, version, exports=True)

    # A re-pinned unrelated diagnostic must not be launched. Reproduce its
    # bytes from the independently re-admitted ordered objects first.
    replay = directory / "lua-diagnostic"
    run("relink", [cc, *flags, "-pie", "-Wl,-z,text", "-Wl,-E",
                   *(item["object"]["path"] for item in lane["objects"]), "-lm", "-ldl", "-o", replay], build_env)
    obs["relinked"] = pin(replay)
    require(replay.read_bytes() == check.pinned_isa_buffer(lane["diagnostic"])[1], "diagnostic relink differs")

    probe = directory / "probe"
    (directory / "probe.c").write_text(PROBE)
    obs["probe_source"] = pin(directory / "probe.c")
    run("compile", [cc, *flags, "-O2", "-pie", "-MD", "-MF", "probe.d", "probe.c", "-o", probe], build_env)
    obs["dependencies"] = pin(directory / "probe.d")
    dependencies = shlex.split(check.pinned_isa_buffer(obs["dependencies"])[1].decode().replace("\\\n", " "))
    headers = [pin(directory / path) for path in dependencies[1:]
               if Path(path).name in ("setjmp.h", "struct___jmp_buf_tag.h")]
    require(sorted(headers, key=lambda p: p["path"]) == sorted(obs["ldo"]["headers"], key=lambda p: p["path"]),
            "probe and ldo.c use different jump headers")
    script, _, expected, _, _ = lua.CASES["protected"]
    for key, binary in [("reference", lane["reference"]), ("diagnostic", lane["diagnostic"]), ("probe", pin(probe))]:
        text = elf(key, binary)
        require(re.findall(r"Requesting program interpreter: ([^]]+)", text) == [interp],
                "unexpected program interpreter")
        descriptor = obs[key] = {"binary": binary, "imports": symbols(text, version)}
        # Set LD_DEBUG inside the guest. Retain the loader trace verbatim.
        env = ENV if prefix else dict(ENV, LD_DEBUG="libs:bindings")
        argv = [*prefix, "-E", "LD_DEBUG=libs:bindings"] if prefix else []
        arguments = [] if key == "probe" else ["-E", "-e", script]
        if key != "probe":
            original_run(comparison["commands"], lane, key, prefix, binary["path"], arguments)
        stdout, trace = run(key + "-bindings", [*argv, binary["path"], *arguments], env)
        guest = bindings(trace, binary["path"], interp, version)
        require(library(root, guest) == obs["libc"]["binary"], "runtime libc differs from captured libc")
        descriptor["runtime_libc"] = guest
        if key == "probe":
            descriptor["jmp_buf"] = layout(stdout, state)
        else:
            require(stdout.encode() == expected, "protected-call result changed")
        check.checked(binary)
    for key in ("loader", "libc"):
        check.checked(obs[key]["binary"])
    for item in [*headers, obs["probe_source"], obs["dependencies"], obs["capture"], obs["lowering"]]:
        check.checked(item)


def inventory(result, out):
    comparison = read_json(result["comparison"])
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and sys.maxsize == 2**63-1,
            "requires x86-64 Linux and the original QEMU user-mode tools")
    require(comparison["schema"] == "ostadix.lua-hosted-diagnostic/v1" and comparison["status"] == "HOSTED_MATCH"
            and comparison["failures"] == [] and all(comparison[key] is False for key in
            ("provider_closure", "runtime_accepted", "native_execution_qualified", "all_isa_identity_qualified")),
            "expected a successful hosted diagnostic without qualification claims")
    report = read_json(comparison["report"])
    require(report["profile"] == pin(lua.PROFILE) and report["finished_epoch"], "unexpected Lua report")
    targets = linux.check_catalog(report, read_json(report["profile"]))
    require(targets.keys() == comparison["lanes"].keys() == PROFILE.keys()
            and len(report["targets"]) == len(targets), "unexpected target inventory")
    config = read_json(report["toolchain"])
    require(config["tools"] == report["tools_before"] == comparison["tools"]
            and set(config["environment"]) <= {"PATH", "LD_LIBRARY_PATH"}, "crossed toolchain")
    path = config["environment"]["PATH"]
    require(pin(shutil.which("ld.lld", path=path)) == config["tools"]["lld"]
            and {k: pin(shutil.which(k, path=path)) for k in ("ld", "git")} == comparison["host_tools"],
            "host linker or tool mismatch")
    helpers = [pin(p) for p in (lua.__file__, linux.__file__, linux.linux.__file__, linux.hosted.__file__,
                                check.__file__, check.OBJECT_ROUTING, linux.isa.__file__)]
    require(comparison["helpers"] == helpers, "comparison helpers changed")
    result.update(report=comparison["report"], toolchain=report["toolchain"], tools=config["tools"],
                  host_tools=comparison["host_tools"], helpers=[pin(__file__), *helpers],
                  readelf=pin(shutil.which("readelf", path=ENV["PATH"])),
                  sysroot=linux.linux.verify_sysroot(config),
                  host={"isa": platform.machine(), "kernel": platform.release(),
                        "cpu": next(line.partition(":")[2].strip() for line in
                                    Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name"))})
    require(result["sysroot"] == comparison["sysroot"], "sysroot manifest differs")
    stable = [*result["tools"].values(), *result["host_tools"].values(), *result["helpers"],
              result["comparison"], result["report"], result["toolchain"], result["readelf"]]
    for item in stable:
        check.checked(item)
    for name, target in targets.items():
        try:
            lane = comparison["lanes"][name]
            expected = lua.inputs(result["report"], target, config["tools"])
            require(check.exact_json(expected) == check.exact_json({k: lane[k] for k in expected}),
                    "comparison inputs differ from original bodies")
            diagnostic = Path(result["comparison"]["path"]).parent / name / "lua-diagnostic"
            require(not diagnostic.is_symlink() and lane["diagnostic"] == pin(diagnostic),
                    "wrong hosted diagnostic")
            row = one(t for t in report["targets"] if t["id"] == name)
            observe(result, out / name, config, target, row, comparison)
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    for item in stable:
        check.checked(item)
    linux.linux.verify_sysroot(config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = {"schema": "ostadix.lua-hosted-jump-providers/v1", "status": "FAILED",
              "scope": "Hosted declarations, dynamic exports, observed bindings and bounded ABI probes only.",
              "commands": [], "lanes": {}, "failures": [], "source_provider_ownership_complete": False,
              "provider_qualified": False, "provider_closure": False, "dependency_closure_complete": False,
              "artifact_complete": False, "runtime_complete": False, "runtime_accepted": False,
              "native_execution_qualified": False, "all_isa_identity_qualified": False}
    try:
        result["comparison"] = pin(args.comparison)
        inventory(result, out)
        if not result["failures"]:
            result["status"] = "HOSTED_OBSERVED"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "inventory.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "HOSTED_OBSERVED")


if __name__ == "__main__":
    sys.exit(main())
