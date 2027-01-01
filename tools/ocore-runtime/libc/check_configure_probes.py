"""Reconstruct a trusted local musl capture, then test an exact configure-only role rule.

The diagnostic keeps the original inventory and all failed requirements intact.
It does not authorize skipping a producer in an O-core import.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "scripts")]
import build_inventory as musl
import ocore_runtime_capture as worker


def require(value, reason):
    if not value:
        raise ValueError(reason)


def recheck_report(capture, expected):
    # The i686 report alone exceeds 2 GiB. Hash the exact canonical worker
    # serialization while retaining only the reconstructed object graph.
    report = worker.make_report(capture, persist=False)
    digest = hashlib.sha256()
    for part in json.JSONEncoder(indent=2, sort_keys=True).iterencode(report):
        digest.update(part.encode())
    digest.update(b"\n")
    require(digest.hexdigest() == expected["sha256"], "capture reconstruction differs from original report")
    return report


def configure_rule(events, step, build, compiler_args, artifacts):
    """Select exact IDs. The same temporary file is overwritten with different sources."""
    require(step["name"] == "configure-original-libc" and step["cwd"] == str(build)
            and step["exit_code"] == 0, "missing original configure step")
    probes, paths = [], set()
    for event in events:
        if not event.get("units") or event["build_step"]["index"] != 0:
            continue
        [unit] = event["units"]
        [source] = event["sources"]
        path = Path(source["path"])
        args = event["expanded_argv"]
        require(event["build_step"] == {"name": step["name"], "index": 0} and event["cwd"] == str(build)
                and step["started_ns"] <= event["started_ns"] <= event["finished_ns"] <= step["finished_ns"],
                "configure event outside original step")
        require(event["kind"] == unit["kind"] == "clang" and event["classification"] == "compile"
                and event["producer"] == unit["producer"] == "clang-llvm-v1"
                and event["state"] == "finished" and event["exit_code"] == unit["replay_exit_code"] == 0
                and event["capture_errors"] == [] and event["outputs"] == [] and event["response_files"] == [],
                "unexpected compiler, failure or output on a configure probe")
        require(source == unit["source"]
                and [item for item in unit["dependencies"] if item["path"] == source["path"]] == [source]
                and path.parent == build and re.fullmatch(r"conf[0-9]+-[0-9]+-[0-9]+\.c", path.name)
                and unit["id"] == event["id"] + ":0" and source["bytes"] > 0
                and re.fullmatch(r"[a-f0-9]{64}", source["sha256"]), "invalid configure source or unit ID")
        # Upstream tryflag/trycppif compile to /dev/null. tryldflag uses a
        # shared link with the same sink. Both still have a replayed IR unit.
        require(args == event["argv"] and args[:len(compiler_args)] == compiler_args
                and args[-3:] == ["-o", "/dev/null", "./" + path.name]
                and [a for a in args if a.startswith("-o")] == ["-o"]
                and (args[-4] == "-c" or args[-6:-4] == ["-nostdlib", "-shared"]),
                "configure command is not the original discard-only probe")
        probes.append(unit["id"])
        paths.add(path)
    require(len(paths) == 1 and len(probes) == len(set(probes)), "missing or ambiguous configure inputs")
    return {"id": "original-musl-configure", "role": "configure_probe", "unit_ids": sorted(probes),
            "evidence": {"reason": "Original configure invocation with one temporary input, /dev/null "
                         "sink, no native output and no contribution to any configured runtime output.",
                         "artifacts": artifacts}}


def original_plan(isa, source, build, capture, session):
    recipe = HERE / f"{isa}.static.recipe.json"
    helper = HERE / "build_inventory.py"
    config = build / "source-configuration.json"
    plan_file = build / "full-source-plan.json"
    plan, setup = map(worker.read_json, (plan_file, config))
    graph = plan["expanded_graph"]
    musl.check_profile(graph, isa)
    require(session["recipe"] == worker.read_json(recipe)
            and session["manifest"]["sha256"] == musl.info(recipe)["sha256"]
            and plan["helper"]["sha256"] == setup["helper"]["sha256"] == musl.info(helper)["sha256"]
            and session["build"] == str(build) and session["source"]["path"] == str(source)
            and setup["source"] == plan["source"] == musl.identity(source)
            and setup["isa"] == plan["isa"] == isa and setup["result"]["exit_code"] == 0
            and setup["argv"] == setup["result"]["argv"] == musl.configure_argv(source, build, capture, isa)
            and setup["result"]["cwd"] == str(build) and plan["configuration"] == musl.info(config)
            and plan["configured_makefile"] == musl.info(build / "config.mak"),
            "recipe, profile or original configuration mismatch")
    manifest = Path(session["manifest"]["path"])
    require(session["manifest"] == musl.info(manifest) and session["issues"] == []
            and plan["triple"] == musl.PROFILES[isa]["triple"]
            and plan["helper"] == setup["helper"] == musl.info(manifest.parent / "build_inventory.py")
            and graph["CC"] in [arg[3:] for arg in setup["argv"] if arg.startswith("CC=")],
            "unexpected recipe snapshot or compiler selection")
    values = {"source": source, "build": build, "output": capture, "recipe_dir": manifest.parent}
    command = [arg.format_map(values) for arg in session["recipe"]["commands"][0]["argv"]]
    require(session["build_steps"][0]["argv"] == command, "unexpected configure command")
    logs = build / "source-evidence"
    for name in ("stdout", "stderr"):
        require(setup["result"][name] == musl.info(logs / ("configure." + name)), "configure log changed")
    require(graph == musl.parse_graph((logs / "expanded-graph.stdout").read_text())
            and plan["entries"] == musl.compiler_entries((logs / "full-build-plan.stdout").read_text(),
                 source, build, str(capture / "wrappers/cc")), "original configured producer plan changed")
    musl.require_graph_producers(graph, plan["entries"], build)
    return plan, [musl.info(source / "configure"), musl.info(config), setup["result"]["stdout"],
                  setup["result"]["stderr"], plan["configured_makefile"], musl.info(plan_file)]


def check_compiler(event, unit, clang):
    require(event["frontend"] == clang and event["compiler"] == clang["invoked_path"]
            and unit["frontend_version"] == clang["version"] and unit["replay_argv"][0] == event["compiler"],
            "replay compiler differs from recorded frontend")


def check_journal(report, inventory, plan, build, capture):
    entries = plan["entries"]
    production = [e for e in report["invocations"] if e.get("classification") == "compile"
                  and e["build_step"]["name"] == "build-original-libc"]
    events = {e["id"]: e for e in production}
    membership = report["runtime_output_membership"]
    contributing = set(membership["contributing_invocation_ids"])
    require(membership["complete"] is True and set(events) <= contributing
            and len(events) == len(production) == len(entries), "incomplete production membership")
    original = inventory["observed_frontend_invocations"]
    required = report["required_units"][-len(entries):]
    selected, failures = set(), {}
    for entry, row, item in zip(entries, original, required, strict=True):
        event = events.pop(row["event"])
        [output] = event["outputs"]
        require(entry["id"] == row["entry"] == item["id"] and item["invocation_ids"] == [event["id"]]
                and event["exit_code"] == row["exit_code"] == 0 and event["cwd"] == str(build)
                and event["expanded_argv"] == entry["argv"] and event["sources"] == [entry["source"]]
                and row["native_outputs"] == event["outputs"] and row["capture_errors"] == event["capture_errors"]
                and all(output[k] == v for k, v in musl.info(Path(entry["output"])).items()),
                f"production invocation differs for {entry['id']}")
        if entry["source_kind"] == "assembly":
            require(item["complete"] is False and not event["units"] and event["capture_errors"],
                    "a source assembly requirement changed")
            failures[entry["id"]] = event["capture_errors"]
        else:
            [unit] = event["units"]
            require(item["complete"] is True and item["captured_unit_ids"] == [unit["id"]]
                    and unit["source"] == entry["source"], "missing production C unit")
            selected.add(unit["id"])
    require(selected and failures and selected == set(report["lowering_unit_ids"]),
            "original C and assembly partition differs")
    for event in report["invocations"]:
        for unit in event.get("units", []):
            source = Path(unit["source"]["path"])
            path = capture / "units" / event["id"] / "unit-0.ll"
            expected = worker.clang_replay(event["expanded_argv"], source, [source],
                                            build, path, path.with_suffix(".d"))
            check_compiler(event, unit, report["tools"]["clang"])
            require(unit["replay_argv"] == [event["compiler"], *expected]
                    and unit["ir"]["path"] == str(path) and unit["ir"]["target_triple"] == plan["triple"]
                    and unit["ir"]["format"] == "llvm-text" and unit["replay_exit_code"] == 0,
                    "unexpected compiler, target or IR replay")
    return selected, failures


def check_failed_requirements(report, probes, assembly):
    # Do not turn an unrelated failed requirement into an assembly exclusion.
    failed = report["failed_required_units"]
    assembly_events = {item["invocation_ids"][0] for item in failed if item["id"] in assembly}
    expected = {f"{len(probes)} captured LLVM units have no explicit lowering/non-lowering role"}
    for item in failed:
        owners = set(item["failed_invocation_ids"])
        require(owners and owners <= assembly_events, "non-assembly requirement failed")
        expected.add(f"required unit incomplete: {item['id']} ({item['source']})")
    for event in report["invocations"]:
        if event["id"] in assembly_events:
            expected.update(f"invocation {event['id']}: {error}" for error in event["capture_errors"])
    require(sorted(expected) == report["issues"], "unexpected capture failure")


def check(isa, source, build, capture, output):
    report_pin = musl.info(capture / "report.json")
    session = worker.read_json(capture / "session.json")
    worker.verify_worker(session, capture)
    plan, evidence = original_plan(isa, source, build, capture, session)
    report = recheck_report(capture, report_pin)
    inventory = report["unit_inventory"]["definition"]
    steps = report["build_steps"]
    require(report["capture_complete"] is False and report["uncaptured_outputs"] == []
            and not report["non_lowering_units"] and inventory["non_lowering_units"] == []
            and inventory["complete"] is True and not inventory["issues"]
            and inventory["original_source_units"] == plan["entries"]
            and inventory["source_plan"] == evidence[-1]
            and report["unit_inventory"]["file"] == musl.info(build / "unit-inventory.json")
            and [(s["name"], s["exit_code"]) for s in steps] ==
                [(s["name"], 0) for s in session["recipe"]["commands"]],
            "incomplete original build, changed inventory or existing exclusions")
    selected, assembly = check_journal(report, inventory, plan, build, capture)
    events = report["invocations"]
    rule = configure_rule(events, steps[0], build, shlex.split(plan["expanded_graph"]["CC"])[1:], evidence)
    probes = rule["unit_ids"]
    require(probes == report["unclassified_unit_ids"], "unclassified units differ from configure probes")
    check_failed_requirements(report, probes, assembly)
    proposed = dict(inventory, non_lowering_units=[rule])
    artifact = output / "proposed-inventory.json"
    musl.write(artifact, proposed)
    required = report["required_units"]
    partition = worker.partition_units(report["units"], required, proposed, musl.info(artifact), events, steps,
        source, len(session["recipe"]["coverage"]["required_units"]), report["runtime_output_membership"])
    require(partition["complete"] is True and selected == set(partition["lowering_unit_ids"])
            and sorted(row["unit_id"] for row in partition["non_lowering_units"]) == probes,
            "incomplete or overlapping proposed roles: " + str(partition["issues"]))
    require(report_pin == musl.info(capture / "report.json"), "capture report changed during role check")
    return {"status": "ROLES_CHECKED", "isa": isa, "diagnostic_only": True,
            "original_report": report_pin, "original_inventory": report["unit_inventory"]["file"],
            "proposed_inventory": musl.info(artifact), "partition": partition,
            "summary": {"original_units": len(plan["entries"]), "production_c": len(selected),
                        "failed_configure_calls": sum(e["exit_code"] != 0 for e in events
                                                      if e["build_step"]["index"] == 0),
                        "configure_ir": len(probes), "blocked_assembly": len(assembly),
                        "incomplete_requirements": len(report["failed_required_units"])},
            "assembly_failures": assembly, "original_issues": report["issues"],
            "failed_required_units": report["failed_required_units"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "build", "capture", "output"):
        parser.add_argument("--" + name, type=lambda arg: Path(arg).resolve(), required=True)
    parser.add_argument("--isa", choices=musl.PROFILES, required=True)
    args = parser.parse_args()
    if any(args.output.is_relative_to(p) for p in (args.source, args.build, args.capture)):
        parser.error("output must be outside source, build and capture directories")
    args.output.mkdir(parents=True, exist_ok=False)
    result = {"schema": "ostadix.musl-configure-role-diagnostic/v1", "status": "FAILED",
              "capture_complete": False, "assembly_lowered": False, "runtime_accepted": False,
              "native_execution_qualified": False, "argv": sys.argv}
    try:
        result.update(check(args.isa, args.source, args.build, args.capture, args.output))
    except (ValueError, OSError, KeyError, IndexError, TypeError, subprocess.SubprocessError,
            worker.CaptureError) as error:
        result["error"] = str(error)
    musl.write(args.output / "diagnostic.json", result)
    print(json.dumps({k: result[k] for k in ("status", "summary", "error", "capture_complete") if k in result}))
    return int(result["status"] != "ROLES_CHECKED")


if __name__ == "__main__":
    sys.exit(main())
