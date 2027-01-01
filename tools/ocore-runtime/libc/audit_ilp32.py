"""Check a local whole-source musl capture and record every blocked ILP32 input.

This is a diagnostic over a fresh, trusted run, never a runtime admission path.
The original capture and all compiler/importer output remain available on disk.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build_inventory as inventory
import ilp32_layout
from ilp32_layout import LAYOUTS, MODULE_FLAGS

SCRIPTS = HERE.parents[2] / "scripts"
IMPORTER = SCRIPTS / "ocore_llvm_import.py"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check_elf(path, isa):
    header = path.read_bytes()[:52]
    machine, flags = {"i686": (3, 0), "armv7": (40, 0x05000000)}[isa]
    require(len(header) == 52 and header[:7] == b"\x7fELF\x01\x01\x01"
            and struct.unpack_from("<HHI", header, 16) == (1, machine, 1)
            and struct.unpack_from("<I", header, 36)[0] == flags,
            f"expected {isa} little-endian ELF32 relocatable object: {path}")


def check_ir(unit, isa, path):
    ir = unit["ir"]
    triple = inventory.PROFILES[isa]["triple"]
    require(unit["producer"] == "clang-llvm-v1" and unit["kind"] == "clang"
            and unit["replay_exit_code"] == 0 and ir == dict(inventory.info(path),
            format="llvm-text", target_triple=triple, data_layout=LAYOUTS[isa]),
            f"LLVM input hash or profile mismatch: {path}")
    text = path.read_text()
    require(re.findall(r'^target triple = "(.*)"$', text, re.M) == [triple]
            and re.findall(r'^target datalayout = "(.*)"$', text, re.M) == [LAYOUTS[isa]],
            f"incorrect LLVM triple or layout in {path}")


def arm_attributes(entries, readelf):
    names = ("CPU_arch", "CPU_arch_profile", "FP_arch", "ABI_VFP_args")
    records = {}
    for start in range(0, len(entries), 100):
        paths = [entry["output"] for entry in entries[start:start+100]]
        text = subprocess.check_output([readelf, "-A", *paths], text=True)
        groups = re.split("^File: ", text, flags=re.M)[1:] if len(paths) > 1 else [text]
        require(len(groups) == len(paths), "incomplete ARM object attribute report")
        for path, group in zip(paths, groups):
            require(len(paths) == 1 or group.splitlines()[0] == path, "wrong ARM object")
            fields = re.findall(r"TagName: (\S+)\s+Description: ([^\n]+)", group)
            attrs = {name: value for name, value in fields if name in names}
            require("CPU_arch" in attrs and len(attrs) == sum(k in names for k, _ in fields),
                    f"missing or duplicate ARM object attributes: {path}")
            records[path] = attrs
    return records


def original_units(isa, build, capture, source, readelf):
    # Reports can exceed 2 GiB. Recheck the session and its per-invocation files instead.
    session = json.loads((capture / "session.json").read_text())
    plan = json.loads((build / "full-source-plan.json").read_text())
    inv = json.loads((build / "unit-inventory.json").read_text())
    recipe = HERE / f"{isa}.static.recipe.json"
    require(session["manifest"]["sha256"] == inventory.info(recipe)["sha256"]
            and plan["helper"]["sha256"] == inventory.info(HERE / "build_inventory.py")["sha256"]
            and session["capture_worker"]["artifact"]["sha256"] in inventory.WORKER_SHAS
            and [(s["name"], s["exit_code"]) for s in session["build_steps"]]
            == [(s["name"], 0) for s in json.loads(recipe.read_text())["commands"]],
            "wrong recipe, helper, worker or incomplete original build")
    require(plan["source"] == inventory.identity(source) and plan["isa"] == isa
            and plan["configured_makefile"] == inventory.info(build / "config.mak")
            and inv["source_plan"] == inventory.info(build / "full-source-plan.json")
            and inv["complete"] is True and inv["issues"] == []
            and session["inventory_artifact"] == inventory.info(build / "unit-inventory.json"),
            "source, configuration or inventory mismatch")
    evidence = build / "source-evidence"
    graph = inventory.parse_graph((evidence / "expanded-graph.stdout").read_text())
    inventory.check_profile(graph, isa)
    entries = inventory.compiler_entries((evidence / "full-build-plan.stdout").read_text(),
                                         source, build, str(capture / "wrappers/cc"))
    inventory.require_graph_producers(graph, entries, build)
    require(graph == plan["expanded_graph"] and entries == plan["entries"] == inv["original_source_units"],
            "original Make graph or dry run differs")
    [archive] = [a for a in inv["original_archive_members"] if Path(a["artifact"]["path"]).name == "libc.a"]
    require(archive["artifact"] == inventory.info(build / "lib/libc.a")
            and [(r["member"], r["sha256"]) for r in archive["members"]]
            == [(Path(o).name, inventory.info(build / o)["sha256"]) for o in graph["AOBJS"].split()],
            "ordered libc.a membership differs")
    raw = [json.loads(p.read_text()) for p in (capture / "events").glob("*.json")]
    production = [e for e in raw if e["build_step"]["name"] == "build-original-libc"
                  and e.get("classification") == "compile"]
    events = {e["id"]: e for e in production}
    require(len(entries) == len(events) == len(production), "missing or duplicate production events")
    attrs = arm_attributes(entries, readelf) if isa == "armv7" else {}
    rows = []
    for entry, unit, observation in zip(entries, inv["units"], inv["observed_frontend_invocations"], strict=True):
        event = events.pop(observation["event"])
        original = str(Path(entry["source"]["path"]).relative_to(source))
        obj = Path(entry["output"])
        artifact = inventory.info(obj)
        [output] = event["outputs"]
        require(entry["id"] == observation["entry"] == unit["id"] and unit["source"] == original
                and unit["invocation_ids"] == [event["id"]] and event["state"] == "finished"
                and event["exit_code"] == observation["exit_code"] == 0
                and event["capture_errors"] == observation["capture_errors"]
                and event["outputs"] == observation["native_outputs"]
                and event["sources"] == [entry["source"]] and event["cwd"] == str(build)
                and event["expanded_argv"] == entry["argv"] and event["frontend"]["llvm_version"] == "22.1.6"
                and all(output[k] == v for k, v in artifact.items()), f"wrong producer: {original}")
        check_elf(obj, isa)
        row = {"id": entry["id"], "source": original, "source_sha256": entry["source"]["sha256"],
               "object": artifact, "kind": entry["source_kind"], "event": event["id"],
               "capture_errors": event["capture_errors"], "imported": False}
        if attrs:
            row["arm_attributes"] = attrs[str(obj)]
        if entry["source_kind"] == "assembly":
            require(not event["units"] and any("target-specific importer" in e for e in event["capture_errors"]),
                    f"expected unsupported source assembly: {original}")
        else:
            [llvm] = event["units"]
            require(not event["capture_errors"] and llvm["source"] == entry["source"],
                    f"missing whole C input: {original}")
            if attrs:
                require(row["arm_attributes"] == {"CPU_arch": "ARM v7", "CPU_arch_profile": "Application",
                        "FP_arch": "VFPv3-D16", "ABI_VFP_args": "AAPCS VFP"}, f"wrong ARM C ABI: {original}")
            check_ir(llvm, isa, capture / "units" / event["id"] / "unit-0.ll")
            row["ir"] = llvm["ir"]
        rows.append(row)
    probes = [unit for e in raw if e["build_step"]["name"] == "configure-original-libc"
              for unit in e.get("units", [])]
    require(probes, "no configure IR retained")
    for unit in probes:
        check_ir(unit, isa, Path(unit["ir"]["path"]))
    return rows, len(probes), len(archive["members"])


def attempt(row, args):
    if "ir" not in row:
        return "unsupported source assembly"
    base = args.output / row["id"]
    ir = row["ir"]["path"]
    pin = ["--llvm-library", str(args.llvm_library), "--llvm-sha256", args.llvm_sha256]
    target = f"{args.isa}-unknown-none"
    row["target_probe"] = inventory.run([str(args.ocorec), ir, "--input-kind", "llvm-ir",
        "--emit", "mir", "--target", target, *pin, "-o", str(base / "module.mir")],
        HERE, base / "target")
    row["direct_import"] = inventory.run([sys.executable, "-EsB", str(IMPORTER), ir,
        *pin, "-o", str(base / "module.json")], HERE, base / "import")
    # Retain unexpected results too. Never let a changed diagnostic count as an expected rejection.
    try:
        error = json.loads((base / "import.stderr").read_text())["error"]
        if (row["target_probe"]["exit_code"] == 2 and f"unsupported target `{target}`" in (base / "target.stderr").read_text()
                and row["direct_import"]["exit_code"] == 1 and error["stage"] == "import"
                and error["message"] == f"unsupported module flag {MODULE_FLAGS[args.isa]}"):
            return error["message"]
    except (TypeError, KeyError, ValueError):
        pass
    return "unexpected result"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isa", required=True, choices=LAYOUTS)
    for name in ["source", "build", "capture", "ocorec", "llvm-library", "llvm-readelf", "output"]:
        parser.add_argument("--" + name, required=True, type=lambda v: Path(v).absolute())
    parser.add_argument("--llvm-sha256", required=True)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    tools = [Path(__file__), HERE / "build_inventory.py", Path(ilp32_layout.__file__),
             IMPORTER, SCRIPTS / "ocore_llvm_bitcode.py",
             Path(sys.executable), args.ocorec, args.llvm_readelf, args.llvm_library]
    pins = [inventory.info(p) for p in tools]
    require(pins[-1]["sha256"] == args.llvm_sha256 and args.jobs > 0, "check LLVM digest and job count")
    rows, probes, members = original_units(args.isa, args.build, args.capture, args.source, args.llvm_readelf)
    args.output.mkdir(parents=True, exist_ok=False)
    with ThreadPoolExecutor(args.jobs) as pool:
        for row, reason in zip(rows, pool.map(lambda row: attempt(row, args), rows), strict=True):
            row["diagnostic"] = reason
    typed = ilp32_layout.check_all(rows, args.isa, args.llvm_library, args.llvm_sha256)
    summary = {"typed_frontend": typed, "isa": args.isa, "triple": inventory.PROFILES[args.isa]["triple"],
               "data_layout": LAYOUTS[args.isa], "source_units": len(rows), "archive_members": members,
               "source_kinds": dict(Counter(row["kind"] for row in rows)),
               "diagnostics": dict(Counter(row["diagnostic"] for row in rows)),
               "configure_ir_units": probes, "runtime_complete": False,
               "ocore_lowering_complete": False, "native_execution_qualified": False}
    inventory.write(args.output / "audit.json", {"schema": "ocore-musl-ilp32-diagnostic-v1",
        "summary": summary, "units": rows, "tools": pins, "argv": sys.argv,
        "capture": inventory.info(args.capture / "report.json")})
    print(json.dumps(summary, sort_keys=True))
    require(pins == [inventory.info(p) for p in tools], "tool changed during audit")
    require("unexpected result" not in summary["diagnostics"], "inspect changed compiler/importer results")
    require(typed["complete"], "inspect missing or changed typed LLVM layout and flags")
    return 1  # Original provider import remains unsupported.


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, ilp32_layout.llvm.ImportFailure, subprocess.SubprocessError) as exc:
        print(f"ILP32 diagnostic failed: {exc}", file=sys.stderr)
        sys.exit(2)
