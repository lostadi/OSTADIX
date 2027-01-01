#!/usr/bin/env python3
"""Exercise nested Lua error handlers with the original ldo.c and hosted libc.

Use a trusted Lua runtime-check report from this checkout, including the
original source, tools and full build trees. Requires x86-64 Linux, GNU
readelf and the recorded QEMU user tools and sysroots. Recheck all 34 units,
then link a test caller with the 33 library members and observe 160 cases
per image or 96 with --main-thread. For RV64 GNU jump comparisons also pass
--rv64-jumps and --jump-asm from the same trusted checkout. This comparison
grants no runtime or jump-provider admission. With --require-rewind, compare
the RV64 save, restore or both using separately pinned selection digests
from a trusted glibc-jump-rv64-pair --gnu-objects run. Supplying both
includes both single replacements and the paired replacement. Read
rv64_jumps.expected_cleanup for the expected sequence of handler levels.
Each complete image must reject the nearest handler on the first rewind
past a live inner handler in its wrong_destination run.
"""
import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import re
import shlex
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
OBSERVER = HERE / "lua_handler_observer.c"
MAIN_OBSERVER = HERE / "lua_main_thread_observer.c"


def helper(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


frames, providers = helper("jump_frames"), helper("jump_providers")
linux, check, pin, require = frames.linux, frames.check, frames.pin, frames.require
read_json, one, ENV = frames.read_json, linux.hosted.one, linux.hosted.ENV
ROW = struct.Struct("<22I")
MODES = ["normal", "nearest", "oldest", "rethrow", "rethrow_to_oldest"]
VARIANTS = ("reference", "ldo_only", "diagnostic", "intercept")
LDO_SHA256 = "6dd1265ccbc686073580a49de19e7fb5af80133d5decee104fc012dbfaaab3b8"
SCHEMA = "ostadix.lua-nested-handlers/v1"
MAIN_SCHEMA = "ostadix.lua-main-thread-handlers/v1"
MAIN_MODES = ["normal", "direct", "baselevel", "local", "close", "replace"]


def main_thread_expected():
    """An unprotected child resets and forwards its error to the nearest main handler."""
    rows = []
    for depth, mode, error in itertools.product(range(4), MAIN_MODES, range(2, 6)):
        entered = (1 << (depth + 1)) - 1
        forwarded = mode not in ("normal", "local")
        closing = mode in ("close", "replace")
        # 1 and 2 identify distinct rooted tables. The memory error always
        # uses object 3, the original runtime's preallocated message.
        payload = 3 if error == 4 else 1
        status = (2 if mode == "replace" else error) if forwarded else 0
        copied = (2 if mode == "replace" else payload) if forwarded else 0
        caught = [0] * 4
        caught[depth] = status
        rows.append(ROW.pack(depth, MAIN_MODES.index(mode), error, entered, entered >> 1,
                             *caught, error if mode == "local" else 0,
                             4 if forwarded else 3, 1 if forwarded else 2,
                             0, status, 0x20008, 0x10003, copied, copied or 1,
                             int(closing), payload if closing else 0, status, int(forwarded)))
    return b"".join(rows)


def expected():
    """Construct outcomes from the destination handler set, independent of either build."""
    rows = []
    for depth, mode, error in itertools.product(range(8), MODES, range(2, 6)):
        entered = (1 << (depth + 1)) - 1
        returned = {"oldest": 1, "rethrow_to_oldest": 1 | (1 << depth)}.get(mode, entered)
        catches = {"normal": 0, "nearest": 1 << depth, "oldest": 1,
                   "rethrow": entered, "rethrow_to_oldest": returned}[mode]
        # A parent continues after its child's run() iff the child returned.
        counters = [0x20008 + i * 0x10001 if i <= depth else 0 for i in range(8)]
        statuses = [error if catches & (1 << i) else 0 for i in range(8)]
        rows.append(ROW.pack(depth, MODES.index(mode), error, entered, returned, returned >> 1,
                             *counters, *statuses))
    return b"".join(rows)


def outcome(kind, status, stdout, stderr, oracle):
    require(kind in VARIANTS and type(status) is int, "unknown execution or exit status")
    # The first four cases complete normally. The wrapped jump must then see
    # exactly one as its second argument and exit before the next flush.
    code, data = (86, oracle[:4 * ROW.size]) if kind == "intercept" else (0, oracle)
    require((status, stdout, stderr) == (code, data, b""), f"{kind} status or raw output differs")


def select(row, target, caller, directory):
    """Join already revalidated archive members to O-core objects in archive order."""
    name = row["id"]
    frames.fields(row, status="RED", id=target["id"], lowering=caller["lowering"])
    frames.fields(caller["frame_evidence"], status="REPRODUCED_FRAME_MATCH",
                  provider_qualified=False, library_exposure_admitted=False)
    require(caller["frame_evidence"]["buffer_layout"] and caller["frame_evidence"]["buffer_candidate_sha256"]
            and "argument_origins" in caller["frame"]["save"], "missing typed caller evidence")
    stage = one(s for s in row["stages"] if s["name"] == "original_archive_membership")
    frames.fields(stage, status="GREEN")
    archive, = stage["evidence"]["archives"]
    frames.fields(archive, extraction_verified=False)
    capture, coverage = read_json(row["capture"]), read_json(row["lowering"])
    units = {u["id"]: u for u in coverage["units"]}
    require(len(coverage["units"]) == len(capture["units"]) == 34
            and [u["id"] for u in coverage["units"]] == [u["id"] for u in capture["units"]],
            "missing or reordered compiled unit")
    require(all(u["verified"] is True and u["lowered"] is (u["id"] != caller["id"])
                for u in coverage["units"]), "inconsistent body verification or admission")
    names = {u["id"]: Path(u["source"]["path"]).name for u in capture["units"]}
    members = archive["members"]
    ordered = [m["unit"] for m in members]
    require(len(units) == len(names) == 34 and units.keys() == names.keys()
            and len(set(ordered)) == len(ordered) == 33 and set(ordered) < units.keys()
            and [names[i] for i in units if i not in ordered] == ["lua.c"]
            and ["original-lua-" + Path(names[i]).stem for i in ordered]
            == target["programs"][1]["required_units"][:-1], f"{name} library inventory differs")
    require(names[caller["id"]] == "ldo.c" and caller["source"]["sha256"] == LDO_SHA256,
            "expected exactly one verified, unresolved ldo.c")
    fresh = pin(directory / "mapped.o")
    frames.fields(caller, object=units[caller["id"]]["object"], **{"mapped.o": fresh})
    require(fresh["sha256"] == caller["object"]["sha256"] == units[caller["id"]]["object"]["sha256"],
            "reproduced caller differs")
    archive_pin = check.checked(archive["output"])
    build = Path(archive_pin["path"]).parent
    lowered = Path(row["lowering"]["path"]).parent
    emitted = {u["id"]: lowered / f"unit-{i:06d}" / "module.o" for i, u in enumerate(capture["units"])}
    rows = []
    for index, member in enumerate(members):
        uid = member["unit"]
        obj = check.checked(member["object"])
        filename = Path(names[uid]).stem + ".o"
        frames.fields(member, provider_index=index, object=pin(build / filename))
        frames.fields(units[uid], object=pin(emitted[uid]))
        frames.fields(member["archive_member"], member=filename, index=index,
                      bytes=obj["bytes"], sha256=obj["sha256"])
        rows.append(dict(unit=uid, source=names[uid], reference=obj,
                         diagnostic=fresh if uid == caller["id"] else check.checked(units[uid]["object"])))
    return dict(archive=archive_pin, members=rows, excluded_entry="lua.c",
                extraction_verified=False, unresolved=caller["failure"])


def objects(selected, kind):
    require(kind in VARIANTS, "unknown link profile")
    members = selected["members"]
    require(len(members) == 33 and len({item["source"] for item in members}) == 33
            and sum(item["source"] == "ldo.c" for item in members) == 1
            and all(item["source"] != "lua.c" for item in members), "incomplete library")
    result = []
    for item in members:
        diagnostic = kind in ("diagnostic", "intercept") or kind == "ldo_only" and item["source"] == "ldo.c"
        result.append(check.checked(item["diagnostic" if diagnostic else "reference"])["path"])
    return result


def runner(target, config):
    _, arch, machine = linux.ROUTES[target["id"]]
    require(platform.system() == "Linux" and platform.machine() == "x86_64" and sys.maxsize == 2**63 - 1,
            "requires an x86-64 Linux host with QEMU user mode")
    if machine == 62:
        return machine, Path("/"), [], []
    settings = config["clang_targets"][target["id"]]
    flags = check.clang_target_flags(target, settings)
    root = Path(settings["sysroot"]) / "usr" / (arch + "-linux-gnu")
    prefix = [check.checked(config["tools"]["qemu_" + arch])["path"]]
    if arch == "riscv64":
        prefix += ["-cpu", "rv64"]
    return machine, root, flags, [*prefix, "-L", str(root)]


def dependencies(folder, row, source, observer, ldo):
    deps = pin(folder / "observer.d")
    paths = shlex.split(frames.data(deps).decode().replace("\\\n", " "))
    require(paths[0] == "observer.o:" and pin(paths[1]) == observer, "crossed caller build")
    headers = [pin(folder / path) for path in paths[2:]]
    captured = {h["path"]: h for unit in read_json(row["capture"])["units"] for h in unit["dependencies"]}
    originals = [p for p in headers if Path(p["path"]).is_relative_to(source)]
    require({"lua.h", "lstate.h", "ldo.h", "lauxlib.h", "luaconf.h"} <= {Path(p["path"]).name for p in originals}
            and all(captured.get(p["path"]) == p for p in originals), "uncaptured Lua header")
    jump = [p for p in headers if Path(p["path"]).name in ("setjmp.h", "struct___jmp_buf_tag.h")]
    require(sorted(jump, key=str) == sorted(ldo["headers"], key=str), "wrong jump headers")
    return dict(dependencies=deps, headers=headers, object=pin(folder / "observer.o"))


def run_lane(result, out, report, config, target):
    name = target["id"]
    machine, root, flags, prefix = runner(target, config)
    interp, version, _ = providers.PROFILE[name]
    lane = result["lanes"][name] = dict(execution="qemu-user" if prefix else "native", target_root=str(root),
                                        interpreter=interp, version=version, runs={})
    row = one(t for t in report["targets"] if t["id"] == name)
    caller = result["frames"]["lanes"][name]
    lane["inputs"] = select(row, target, caller, out / "frames" / name)
    lane["ldo"] = providers.source_requirements(row, machine)
    frames.fields(lane["ldo"], source=caller["source"], unit_id=caller["id"])
    source = Path(report["selected_source_checkout"])
    flags_asm = flags[:-1] if flags else []
    compiler = check.checked(config["tools"][target["frontend_tools"]["--native-runtime-cc"]])["path"]
    unit = one(u for u in read_json(row["capture"])["units"] if u["id"] == caller["id"])
    require(unit["replay_argv"][:len(flags_asm) + 1] == [compiler, *flags_asm]
            and "-DLUA_USE_LINUX" in unit["replay_argv"], "crossed original frontend")
    env = dict(ENV, **config["environment"])
    directory = out / name
    directory.mkdir()

    def command(tag, argv, environment=ENV, status=0):
        log = linux.command(result, directory, tag, argv, directory, environment)
        require(log["status"] == status, f"{name} {tag} exited {log['status']}, expected {status}")
        return log

    def elf(tag, item):
        require(linux.hosted.executable(Path(item["path"]), machine, require_dyn=True) == item,
                "wrong ELF identity")
        log = command(tag + "-elf", [result["readelf"]["path"], "-W", "-l", "-d", "-V", "--dyn-syms",
                                     item["path"]])
        require(not frames.data(log["stderr"]), "unexpected readelf diagnostics")
        return frames.data(log["stdout"]).decode()

    for label, filename in (("loader", Path(interp).name), ("libc", "libc.so.6")):
        lane[label] = providers.captured_library(row["capture"], filename)
        text = elf(label, lane[label][0]["original"])
        if label == "loader":
            require(providers.library(root, interp) == lane[label][0]["original"], "captured loader differs")
        else:
            lane["exports"] = providers.symbols(text, version, exports=True)

    command("compile", [compiler, *flags_asm, "-I", source, "-DLUA_USE_LINUX", "-O2", "-std=gnu11",
                        "-Wall", "-Wextra", "-Werror", "-fPIE", "-MD", "-MF", "observer.d",
                        "-c", result["observer"]["path"], "-o", "observer.o"], env)
    build = lane["build"] = dependencies(directory, row, source, result["observer"], lane["ldo"])
    baseline = frames.data(result["oracle"])
    for kind in VARIANTS:
        trial = lane["runs"][kind] = {"match": False}
        try:
            inputs = objects(lane["inputs"], kind)
            extra = ["-Wl,--wrap=_longjmp"] if kind == "intercept" else []
            path = directory / kind
            command(kind + "-link", [compiler, *flags, "-pie", "-Wl,-z,text", "-Wl,-E",
                                     check.checked(build["object"])["path"], *inputs, "-lm", "-ldl",
                                     *extra, "-o", path], env)
            binary = trial["image"] = pin(path)
            text = elf(kind, binary)
            require(re.findall(r"Requesting program interpreter: ([^]]+)", text) == [interp]
                    and not linux.copy_relocations(binary, machine), "wrong interpreter or COPY relocation")
            if kind == "intercept":
                require("_longjmp@" not in text and "__wrap__longjmp" in text and "_setjmp@" + version in text,
                        "missing wrapped provider")
            else:
                trial["imports"] = providers.symbols(text, version)
            log = linux.command(result, directory, kind, [*prefix, path], directory, ENV)
            trial.update({key: log[key] for key in ("status", "stdout", "stderr")})
            outcome(kind, log["status"], frames.data(log["stdout"]), frames.data(log["stderr"]), baseline)
            if kind != "intercept":
                # Keep the loader's PID-dependent trace separate from the byte comparison.
                debug = ["-E", "LD_DEBUG=libs:bindings"] if prefix else []
                environment = ENV if prefix else dict(ENV, LD_DEBUG="libs:bindings")
                log = command(kind + "-bindings", [*prefix, *debug, path], environment)
                require(frames.data(log["stdout"]) == baseline, "loader-traced output differs")
                guest = providers.bindings(frames.data(log["stderr"]).decode(), str(path), interp, version)
                trial["libc"] = providers.library(root, guest)
                require(trial["libc"] == lane["libc"][0]["original"], "runtime libc differs from capture")
            check.checked(binary)
            trial["match"] = True
        except Exception as error:
            result["failures"].append(f"{name} {kind}: {type(error).__name__}: {error}")
    for item in [build["dependencies"], build["object"], *build["headers"], lane["inputs"]["archive"],
                 row["capture"], row["lowering"], caller["source"], caller["claimed_module"], caller["mapped.o"]]:
        check.checked(item)
    for label in ("loader", "libc"):
        for occurrence in lane[label]:
            check.checked(occurrence["original"])
            check.checked(occurrence["snapshot"])
    for kind in ("reference", "diagnostic"):
        objects(lane["inputs"], kind)


def compare_pairs(result, targets):
    """Pair every complete raw output including the deliberate interception prefix."""
    for left, right in itertools.combinations(targets, 2):
        for kind in VARIANTS:
            a, b = [result["lanes"].get(name, {}).get("runs", {}).get(kind, {}) for name in (left, right)]
            ok = (a.get("match") is True and b.get("match") is True
                  and type(a["status"]) is type(b["status"]) is int and a["status"] == b["status"]
                  and all(frames.data(a[stream]) == frames.data(b[stream]) for stream in ("stdout", "stderr")))
            result["pairs"].append(dict(left=left, right=right, kind=kind, match=ok))
            if not ok:
                result["failures"].append(f"{kind} missing or different between {left} and {right}")


def compare(result, out):
    report = read_json(result["report"])
    frames.fields(report, status="RED", complete=False, runtime_accepted=False, runtime_complete=False,
                  native_execution_qualified=False, semantic_equivalence_qualified=False,
                  all_isa_identity_qualified=False, profile=pin(frames.lua.PROFILE))
    targets = linux.check_catalog(report, read_json(report["profile"]))
    config = read_json(report["toolchain"])
    for target in targets.values():
        runner(target, config)
    result["host"] = dict(isa=platform.machine(), kernel=platform.release(),
                          cpu=next(line.partition(":")[2].strip() for line in
                                   Path("/proc/cpuinfo").read_text().splitlines() if line.startswith("model name")))
    path = config["environment"]["PATH"]
    require(pin(shutil.which("ld.lld", path=path)) == config["tools"]["lld"], "wrong LLD")
    result["host_tools"] = {key: pin(shutil.which(key, path=path)) for key in ("ld", "git")}
    result["readelf"] = pin(shutil.which("readelf", path=ENV["PATH"]))
    threaded = result["schema"] == MAIN_SCHEMA
    oracle = main_thread_expected if threaded else expected
    result["observer"] = pin(MAIN_OBSERVER if threaded else OBSERVER)
    result["helpers"] = [pin(item) for item in (__file__, frames.__file__, providers.__file__)]
    (out / "expected.bin").write_bytes(oracle())
    result["oracle"] = pin(out / "expected.bin")
    # Reconstruct all captures and the original archive membership, validate the
    # independent readmissions, then re-emit ldo.o and check its map and typed frame.
    stage = result["frames"] = dict(report=result["report"], commands=[], failures=[], lanes={},
                                    require_frame_receipt=True, require_frame_origins=True,
                                    require_buffer_candidates=True, require_buffer_layout=True,
                                    require_resume_flow=result["require_resume_flow"],
                                    require_rewind=result["require_rewind"])
    directory = out / "frames"
    directory.mkdir()
    frames.compare(stage, directory)
    require(not stage["failures"] and stage["lanes"].keys() == targets.keys(),
            "incomplete fresh frame verification: " + str(stage["failures"]))
    flows = {"resume_flow_sha256" in lane["frame_evidence"] for lane in stage["lanes"].values()}
    require(len(flows) == 1 and (not stage["require_resume_flow"] or flows == {True}),
            "mixed or missing resume flow evidence")
    result["resume_flow_checked"] = flows.pop()
    result["rewind_checked"] = all("rewind_sha256" in lane["frame_evidence"] for lane in stage["lanes"].values())
    for name, target in targets.items():
        try:
            run_lane(result, out, report, config, target)
        except Exception as error:
            result["failures"].append(f"{name}: {type(error).__name__}: {error}")
    compare_pairs(result, targets)
    for item in [result["report"], report["profile"], report["toolchain"], result["observer"], result["oracle"],
                 result["readelf"], *result["helpers"], *stage["helpers"], *result["host_tools"].values(),
                 *config["tools"].values()]:
        check.checked(item)
    require(frames.data(result["oracle"]) == oracle(), "changed expected outcomes")
    linux.linux.verify_sysroot(config)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--report", type=Path, required=True, help="trusted local Lua runtime-check report.json")
    parser.add_argument("--output", type=Path, required=True, help="new directory for handlers.json and raw observations")
    parser.add_argument("--require-resume-flow", action="store_true",
                        help="also require verified continuation and join records on every target")
    parser.add_argument("--require-rewind", action="store_true",
                        help="require the walk to the oldest handler on every target, including resume flow")
    parser.add_argument("--main-thread", action="store_true",
                        help="exercise child errors, local catches, cleanup and fallback to a main handler")
    parser.add_argument("--rv64-jumps", type=Path, metavar="JUMPS",
                        help="compare glibc-jumps --with-cross-unwind units under RV64 QEMU user, "
                             "requires --require-resume-flow or --require-rewind, excludes --main-thread")
    parser.add_argument("--jump-asm", type=Path, metavar="ASSEMBLY",
                        help="trusted glibc-jump-asm jump-asm.json for use with --rv64-jumps")
    for role, unit in (("save", "setjmp"), ("restore", "__longjmp")):
        parser.add_argument(f"--rv64-{role}-selection", type=Path, metavar="SELECTION",
                            help=f"compare O-core RV64 {role} text using {unit}/unit/selection.json "
                                 "from glibc-jump-rv64-pair --gnu-objects with --require-rewind and --rv64-jumps")
        parser.add_argument(f"--rv64-{role}-sha256", metavar="SHA256",
                            help=f"independently retained lowercase SHA-256 of the {role} selection")
    args = parser.parse_args(argv)
    if args.require_rewind:
        args.require_resume_flow = True
    if (args.rv64_jumps is None) != (args.jump_asm is None):
        parser.error("supply both --rv64-jumps and --jump-asm")
    if args.rv64_jumps and (args.main_thread or not args.require_resume_flow):
        parser.error("--rv64-jumps requires --require-resume-flow and the default nested observer")
    for role in ("save", "restore"):
        path, digest = getattr(args, f"rv64_{role}_selection"), getattr(args, f"rv64_{role}_sha256")
        option = f"--rv64-{role}"
        if (path is None) != (digest is None):
            parser.error(f"supply both {option}-selection and {option}-sha256")
        if path is not None:
            if not args.rv64_jumps or not args.require_rewind:
                parser.error(f"{option}-selection requires --rv64-jumps, --jump-asm and --require-rewind")
            if not re.fullmatch("[0-9a-f]{64}", digest):
                parser.error(f"{option}-sha256 requires 64 lowercase hex digits")
    try:
        report = pin(args.report)
    except OSError as exc:
        parser.error(f"cannot read report at {str(args.report)!r}: {exc.strerror}")
    try:
        args.output.mkdir(parents=True)
        out = args.output.resolve(strict=True)
    except OSError as exc:
        parser.error(f"cannot create a new output directory at {str(args.output)!r}: {exc.strerror}")
    result = dict(schema=MAIN_SCHEMA if args.main_thread else SCHEMA, status="FAILED", report=report, commands=[], lanes={}, pairs=[], failures=[],
                  require_resume_flow=args.require_resume_flow, resume_flow_checked=False,
                  require_rewind=args.require_rewind, rewind_checked=False,
                  modes=MAIN_MODES if args.main_thread else MODES,
                  cases_per_image=96 if args.main_thread else 160, row_bytes=ROW.size, intercepted_prefix_rows=4,
                  runtime_accepted=False, complete_olangc_artifact=False, native_execution_qualified=False,
                  all_isa_identity_qualified=False, provider_closure=False, unwind_qualified=False,
                  cross_module_control_admitted=False, rust_ovalue_boundary_qualified=False,
                  unmet=frames.UNMET, **frames.GATES)
    try:
        compare(result, out)
        if not result["failures"] and args.rv64_jumps:
            helper("rv64_handler_jumps").observe(sys.modules[__name__], result, out, args.jump_asm,
                                                args.rv64_jumps, args.rv64_restore_selection,
                                                args.rv64_restore_sha256, args.rv64_save_selection,
                                                args.rv64_save_sha256)
        if not result["failures"]:
            result["status"] = "HOSTED_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    destination = out / "handlers.json"
    destination.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], handlers=str(destination), failures=result["failures"],
                          runtime_accepted=False, provider_closure=False)))
    return int(result["status"] != "HOSTED_MATCH")


if __name__ == "__main__":
    sys.exit(main())
