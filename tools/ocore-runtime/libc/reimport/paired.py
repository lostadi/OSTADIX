"""Rebuild each original musl .S compile as a scoped olangc saved-stage diagnostic.

Run at the OSTADIX root after the five full captures, role checks, ABI inventories
and trust.py. Select the same Clang SDK on PATH. Pass --mcp for the local
OSTADIX bridge. Both routes require the selected olangc and its exact SHA-256.
These are new diagnostic commands. No historical stage, original assembler
consumption, O-core import, native artifact or target execution is established.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

SCRIPT = Path(__file__).resolve()


def inventory(capture, expected):
    """Recipe's build step. Read actual finished wrapper events in the fresh journal."""
    if hashlib.sha256(SCRIPT.read_bytes()).hexdigest() != expected:
        raise ValueError("inventory helper changed")
    session = json.loads((capture / "session.json").read_bytes())
    events = [json.loads(path.read_bytes()) for path in (capture / "events").glob("*.json")]
    rows = []
    for item in session["recipe"]["coverage"]["required_units"]:
        [event] = [e for e in events if e["build_step"]["name"] == item["build_step"]]
        [source] = event["sources"]
        [output] = event["outputs"]
        if (event["state"] != "finished" or event["exit_code"] != 0 or event["capture_errors"]
                or source["path"] != str(Path(session["source"]["path"]) / item["source"])
                or hashlib.sha256(Path(output["path"]).read_bytes()).hexdigest() != output["sha256"]):
            raise ValueError("unmatched original assembly action")
        rows.append(dict(item, id="generated-" + item["id"], invocation_ids=[event["id"]]))
    if not rows or len(rows) != len(events):
        raise ValueError("assembly event count differs")
    with Path("unit-inventory.json").open("x") as stream:
        json.dump(dict(schema="ocore-runtime-unit-inventory-v1", units=rows, complete=True,
                       helper_sha256=expected, scope="Declared diagnostic .S actions only",
                       runtime_complete=False, whole_libc_complete=False), stream, sort_keys=True)


if __name__ == "__main__" and sys.argv[1:2] == ["--inventory"]:
    inventory(Path(sys.argv[2]), sys.argv[3])
    sys.exit(0)

sys.path.insert(0, str(SCRIPT.parent))
import assembly as asm
from assembly import LANES, STAGES, abi, info, read, require, sha

ROOT = Path.cwd().resolve()
BRIDGE = ROOT / "scripts/ostadix_mcp_client.py"


def recipe(args, isa, rows):
    """Add exactly --no-default-config and -save-temps=obj to the pinned Clang argv."""
    units, commands, sources, includes, outputs = [], [], [], [], []
    flags = [arg for arg in rows[0]["original_argv"] if arg.startswith(("--target=", "-m"))]
    triple = flags[0].removeprefix("--target=")
    for row in rows:
        name, args0 = row["source"], row["original_argv"]
        require([arg for arg in args0 if arg.startswith(("--target=", "-m"))] == flags
                and row["original_problems"][-1:] == ["CONFIGURED_ASSEMBLY_OUTPUT_MISSING"]
                and not row["original_stage_retained"], "not an original missing .S action")
        path = args.source / name
        outputs.append(str(asm.object_name(name, args0, args.source)))
        sources.append(dict(info(path), path=name))
        if path.name == "dlsym_time64.S":
            includes.append(info(path.with_name("dlsym.s")))
        step = "compile-" + row["entry"]
        commands.append(dict(name=step, argv=["{cc}", "--no-default-config", *args0[:-4],
                                              "-save-temps=obj", *args0[-4:]]))
        units.append(dict(id=row["entry"], build_step=step, role="runtime", source=name, kind="clang",
                          representation="configured-assembly", target_triple=triple))
    policy = dict(schema="ocore-clang-owned-cpp-assembly-policy-v1", policy="clang-owned-cpp-assembly-v1",
                  compiler=dict(info(args.clang), invoked_path=str(args.clang)), source_root=str(args.source),
                  target_triple=triple, source_files=sources, input_files=includes)
    if isa == "riscv64":
        policy.update(march="rv64gc", mabi="lp64d")
    else:
        policy.update(saved_target_flags=flags)
    commands.insert(0, dict(name="output-dirs", argv=["mkdir", "-p", *sorted({str(Path(x).parent) for x in outputs})]))
    commands.append(dict(name="inventory", argv=[sys.executable, "-IB", str(SCRIPT), "--inventory",
                                                   "{output}", info(SCRIPT)["sha256"]]))
    return dict(schema="ocore-runtime-recipe-v1", name=f"musl-{isa}-paired-diagnostic",
                capture_profile="paired-capture-diagnostic-worker-only",
                source=dict(url="https://git.musl-libc.org/git/musl", revision=asm.MUSL_COMMIT, submodules=False),
                toolchain=dict(llvm_version="22.1.6", clang_owned_cpp_assembly=policy), commands=commands,
                env=dict(CFLAGS="", CPPFLAGS="", LDFLAGS="", LD_LIBRARY_PATH=""),
                coverage=dict(require_full_unit_inventory=True, audit_roots=["{build}"],
                              required_outputs=outputs, required_units=units))


def launch(directory, name, argv):
    command = list(map(str, argv))
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True)
    logs = {}
    for key in ("stdout", "stderr"):
        path = directory / f"{name}.{key}"
        path.write_bytes(getattr(result, key))
        logs[key] = info(path)
    record = dict(argv=command, cwd=str(ROOT), exit_code=result.returncode, **logs)
    (directory / f"{name}.json").write_bytes(abi.canonical(record))
    require(result.returncode == 0, f"{name} failed, see {directory}")
    return result.stdout


def select(args):
    require(info(args.olangc)["sha256"] == args.olangc_sha256, "olangc SHA-256 differs")
    if not args.mcp:
        return [args.olangc]
    bridge = [sys.executable, "-IB", BRIDGE, "--compact"]
    result = json.loads(launch(args.output, "capabilities", [*bridge, "o_capabilities", '{"query":"olangc"}']))
    [tool] = [tool for tool in result["structuredContent"]["commands"] if tool["id"] == "olangc"]
    require(Path(tool["resolved_path"]).resolve(strict=True) == args.olangc, "MCP selected a different olangc")
    return [*bridge, "--cli", "olangc"]


def checked(path, pin):
    require(path.is_file() and path.resolve(strict=True) == path, f"expected a physical file {path}")
    data = path.read_bytes()
    actual = dict(path=str(path), bytes=len(data), sha256=sha(data))
    require(abi.canonical(actual) == abi.canonical(pin), f"changed file {path}")
    return data


def check_context(out, held, report):
    """Recheck every role at its expected location, including the entire event directory."""
    capture = out / "capture"
    pinned = json.loads(checked(out / "paired-context.json", held["raw_inputs"]["context"]))
    paths = dict(session=capture / "session.json", recipe=out.parent / "recipe.json",
                 capture_worker=capture / "capture-worker.py", producer_registry=capture / "ocore_producer_registry.json",
                 inventory=out / "build/unit-inventory.json", member_policy=out / "paired-members.json",
                 original_order_policy=out / "paired-commands.json")
    events = sorted((capture / "events").iterdir())
    require(events and [p.name for p in events] == sorted(e["id"] + ".json" for e in report["invocations"]),
            "paired journal event membership changed")
    for path in [*paths.values(), *events]:
        require(path.is_file() and path.resolve(strict=True) == path, f"invalid journal file {path}")
    shared = {key: info(path) for key, path in paths.items()}
    stat = capture.stat()
    shared["journal"] = dict(path=str(capture), device=stat.st_dev, inode=stat.st_ino, events=[info(p) for p in events])
    require(abi.canonical([read(p) for p in events]) == abi.canonical(sorted(report["invocations"], key=lambda e: e["id"])),
            "paired journal differs from reported invocations")
    expected = dict(schema="ocore-held-mixed-capture-context-v1", report=held["raw_inputs"]["report"], **shared)
    require(abi.canonical(pinned) == abi.canonical(expected)
            and abi.canonical(held["shared_inputs"]) == abi.canonical(shared), "paired context or shared input changed")


def check_held_scope(held):
    flags = dict(source_consumption_authority=False, native_module_verified=False, native_order_meaning=False,
                 abi=False, provider_closure=False, link_performed=False, runtime_complete=False,
                 native_execution_qualified=False, all_isa_qualified=False, opaque_capture_admission=False)
    require(held["scope"] == "held-journal-mixed-representation-reconstruction"
            and held["journal_membership_order"] == "capture_event_filename_order_not_native_order"
            and held["order_binding_scope"] == "raw_prior_policy_identity_consistency_only_not_native_order_meaning"
            and abi.canonical(held["qualifications"]) == abi.canonical(flags), "wrong held scope or qualifications")


def check_reconstruction(held, report, triple):
    """Rebuild the held status and unit rows in journal order, independent of recipe order."""
    diagnostics = dict(issues=[], failed_required_units=[], uncaptured_outputs=[])
    require(all(held[k] is True for k in ("capture_complete", "reconstruction_complete", "inventory_complete",
                "inventory_roles_complete", "required_representation_complete", "scoped_capture_complete",
                "input_custody_checked")) and held["diagnostics"] == diagnostics
            and report["unit_inventory_complete"] is True and report["unit_roles_complete"] is True
            and all(report[k] == [] for k in diagnostics), "incomplete saved-stage reconstruction")
    statuses, units, inputs = [], [], []
    for index, event in enumerate(sorted(report["invocations"], key=lambda e: e["id"])):
        [unit] = event["units"]
        inputs.append(unit)
        require(event["state"] == "finished" and type(event["exit_code"]) is int and event["exit_code"] == 0
                and event.get("execution") is None and event["capture_errors"] == []
                and unit["id"] == event["id"] + ":0" and unit["representation"] == "configured-assembly"
                and event["kind"] == unit["kind"] == "clang" and event["producer"] == unit["producer"] == "clang-llvm-v1",
                "wrong or unsuccessful assembly invocation")
        statuses.append(dict(index=index, id=event["id"], state="finished", exit_code=0, execution=None, capture_errors=[]))
        units.append(dict(index=index, id=unit["id"], invocation_ids=[event["id"]], source=unit["source"],
                          target_triple=triple, representation="configured-assembly", kind="clang", producer="clang-llvm-v1",
                          disposition="checked", input=unit["configured_assembly"]["configured"],
                          input_role="configured_assembly", input_state="consumed_and_checked", reasons=[]))
    partition = dict(lowering_unit_ids=[unit["id"] for unit in inputs], non_lowering_unit_ids=[], unclassified_unit_ids=[])
    require(report["lowering_unit_ids"] == partition["lowering_unit_ids"] and report["non_lowering_units"] == []
            and report["unclassified_unit_ids"] == [] and held["partition"] == partition
            and abi.canonical(report["units"]) == abi.canonical(inputs)
            and abi.canonical(held["invocation_statuses"]) == abi.canonical(statuses)
            and abi.canonical(held["units"]) == abi.canonical(units), "different invocation statuses or unit bindings")


def check_scope(receipt, target, count):
    frontend = dict(representation="configured-assembly", target_triple=target, captured_units=count,
                    saved_stages_checked=count, matches_requested_target=True, native_module_verified=False,
                    source_consumption_authority=False, old_assembler_consumption=False, producer_attribution_proven=False)
    require(receipt["schema"] == "ocore-source-frontend-saved-stage-diagnostic-v1"
            and receipt["stage"] == "saved_stages_verified" and receipt["requested_target"] == target
            and receipt["output_kind"] == "frontend-diagnostic" and count > 0
            and abi.canonical(receipt["frontend"]) == abi.canonical(frontend)
            and all(receipt[k] is True for k in ("success", "worker_capture_complete", "scoped_capture_complete"))
            and all(receipt[k] is False for k in ("capture_complete", "lowering_complete", "artifact_complete",
                    "dependency_closure_complete", "link_performed", "native_execution_qualified", "runtime_complete"))
            and receipt["lowering_receipt"] is None and receipt["lowered_directory"] is None,
            "wrong paired diagnostic receipt or claims")


def distinct_bytes(retained, reference, produced, label):
    saved, independent = Path(retained["path"]), Path(reference["path"])
    data = checked(saved, retained)
    require(produced.is_file() and produced.resolve(strict=True) == produced and data
            and not (saved.samefile(independent) or produced.samefile(saved) or produced.samefile(independent))
            and data == checked(independent, reference) == produced.read_bytes(),
            f"different or aliased build, retained and reference {label}")
    return data


def stage_bytes(pair, produced):
    return distinct_bytes(pair["saved_stage"], pair["independent_cpp"], produced, "stages")


def compare(args, isa, rows, manifest, out):
    receipt = read(out / "source-recipe.json")
    capture = out / "capture"
    triple = manifest["toolchain"]["clang_owned_cpp_assembly"]["target_triple"]
    check_scope(receipt, triple, len(rows))
    require(checked(out.parent / "recipe.json", receipt["recipe"]) == abi.canonical(manifest)
            and receipt["source"] == str(args.source)
            and receipt["capture_worker"]["sha256"] == info(ROOT / "scripts/ocore_runtime_capture.py")["sha256"]
            and not (out / "lowered").exists(), "different recipe, worker or output scope")
    report = json.loads(checked(capture / "report.json", receipt["capture_report"]))
    held = json.loads(checked(out / "saved-stages/mixed-reverification.json", receipt["capture_verification"]))
    require(held["schema"] == "ocore-runtime-held-mixed-capture-verification-v1"
            and held["raw_inputs"]["report"] == receipt["capture_report"]
            and report["schema"] == "ocore-runtime-capture-v2" and report["capture_complete"] is True
            and len(held["units"]) == len(report["invocations"]) == receipt["frontend"]["saved_stages_checked"]
            == len(report["units"]) == len(rows), "inconsistent verified cohort")
    check_held_scope(held)
    check_context(out, held, report)
    check_reconstruction(held, report, triple)
    comparisons, stages = {}, {}
    for original, command in zip(rows, manifest["commands"][1:-1], strict=True):
        name = original["source"]
        [event] = [e for e in report["invocations"] if e["build_step"]["name"] == command["name"]]
        [unit] = event["units"]
        body = unit["configured_assembly"]
        pair = body["saved_stage_comparison"]
        source = args.source / name
        dependencies = [str(source)]
        if source.name == "dlsym_time64.S":
            dependencies.append(str(source.with_name("dlsym.s")))
        require(unit["source"] == info(source) and body["target_triple"] == triple
                and event["argv"] == event["expanded_argv"] == command["argv"][1:]
                and event["frontend"]["sha256"] == asm.CLANG and body["dependencies"] == dependencies
                and abi.canonical(body["configured"]) == abi.canonical(pair["independent_cpp"])
                and body["capture_complete"] is True and body["qualifications"]
                and all(flag is False for flag in body["qualifications"].values())
                and pair["bytes_match"] is True and pair["producer_attribution_proven"] is False
                and pair["old_assembler_consumption"] is False, "wrong or unsupported paired event")
        obj = Path(pair["original_object"]["path"])
        product = out / "build" / original["original_argv"][-2]
        data = stage_bytes(pair, product.with_suffix(".s"))
        stages[name] = sha(asm.portable(data.decode(), args.source).encode())
        original_pin = original["original_object"]
        distinct_bytes(pair["original_object"], original_pin, product, "objects")
        asm.check_elf(obj, isa, original_pin["sha256"])
        comparisons[name] = dict(event=original["event_sha256"], paired_event=event["id"],
                                 source=original["source_sha256"], original_object=original_pin["sha256"],
                                 stage=sha(data), dependencies=dependencies)
    require(len(stages) == LANES[isa][4] and sha(abi.canonical(stages)) == STAGES[isa],
            "independent saved-stage inventory differs")
    return dict(status="SAVED_STAGES_MATCH", receipt=info(out / "source-recipe.json"), comparisons=comparisons)


def run(args):
    inputs = asm.inputs(args)
    args.output.mkdir(parents=True, exist_ok=False)
    launcher = select(args)
    record = dict(schema="ostadix.musl-paired-stages/v1", olangc=info(args.olangc), mcp=args.mcp,
                  script=info(SCRIPT), inputs=inputs, lanes={}, capture_complete=False, assembly_lowered=False,
                  target_program_executed=False, native_execution_qualified=False, runtime_accepted=False)
    failures = []
    for isa, lane in inputs["lanes"].items():
        try:
            rows = [r for r in lane["actions"] if r["source"].endswith(".S")]
            require(len(rows) == LANES[isa][4], "missing original .S inputs")
            if not rows:
                record["lanes"][isa] = dict(status="NO_CPP_ASSEMBLY_INPUTS", comparisons={})
                continue
            folder = args.output / isa
            folder.mkdir()
            out = folder / "diagnostic"
            manifest = recipe(args, isa, rows)
            path = folder / "recipe.json"
            path.write_bytes(abi.canonical(manifest))
            triple = manifest["toolchain"]["clang_owned_cpp_assembly"]["target_triple"]
            result = launch(folder, "command", [*launcher, path, "--native-runtime", "--native-runtime-source",
                args.source, "--native-runtime-output", "frontend-diagnostic", "--native-isa", triple,
                "--native-runtime-jobs", "1", "--native-runtime-cc", args.clang, "--native-runtime-cxx",
                args.clang.parent / "clang++", "--native-runtime-llvm-nm", args.clang.parent / "llvm-nm", "-o", out])
            if args.mcp:
                status = json.loads(result)["structuredContent"]
                require(status["state"] == "completed" and status["exit_code"] == 0 and status["error"] is None,
                        "MCP did not report successful terminal completion")
            record["lanes"][isa] = compare(args, isa, rows, manifest, out)
        except Exception as error:
            record["lanes"][isa] = dict(status="FAILED", error=str(error))
            failures.append(isa)
    require(inputs == asm.inputs(args) and record["olangc"] == info(args.olangc) and record["script"] == info(SCRIPT),
            "inputs changed during paired replay")
    record["status"] = "FAILED" if failures else "SAVED_STAGES_MATCH"
    encoded = abi.canonical(record)
    (args.output / "report.json").write_bytes(encoded)
    print(json.dumps(dict(status=record["status"], failures=failures, report_sha256=sha(encoded),
                          comparisons=sum(len(r.get("comparisons", {})) for r in record["lanes"].values()),
                          capture_complete=False, assembly_lowered=False, runtime_accepted=False)))
    return int(bool(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("source", "abi-dir", "trust", "reference", "output", "olangc"):
        parser.add_argument("--" + key, type=lambda p: Path(p).resolve(), required=key != "reference")
    parser.add_argument("--olangc-sha256", required=True)
    parser.add_argument("--mcp", action="store_true", help="route all four builds via the local o_cli bridge")
    options = parser.parse_args()
    options.clang = Path(shutil.which("clang") or "missing")
    options.llvm_sha256 = asm.LLVM
    sys.exit(run(options))
