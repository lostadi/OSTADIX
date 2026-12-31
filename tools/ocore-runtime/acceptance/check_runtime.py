#!/usr/bin/env python3
"""Drive original sources; RED is an unmet runtime, never a skipped success.

Current public olangc produces verified module sets rather than whole runtime
artifacts. This runner executes that real path and independently checks every
available original unit. It deliberately cannot promote module sets, fresh
diagnostic objects, supplied executables or a test-harness link into a complete
olangc artifact. Unsupported later contracts remain RED after attempted stages.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback


SCHEMA = "ocore-original-runtime-acceptance-v1"
TOOL_SCHEMA = "ocore-original-runtime-toolchain-v1"
IMPORT_PROFILE_OPTIONS = frozenset({"--atomic-profile", "--tls-profile", "--wide-volatile-profile", "--linux-syscall-profile"})
RAW_METADATA_OPTION = "--llvm-metadata-diagnostics"
RAW_METADATA_SCHEMA = "ocore.raw-llvm-metadata-diagnostics/v1"


class Unmet(AssertionError):
    pass


class Unverified(Unmet):
    """Evidence has not been independently reconstructed; never a GREEN gate."""



def require(condition, message):
    if not condition:
        raise Unmet(message)


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def artifact(path):
    path = Path(path).resolve(strict=True)
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": digest(path)}


def checked(record):
    require(isinstance(record, dict) and set(record) <= {"path", "bytes", "sha256"}
            and {"path", "sha256"} <= set(record), "file identity must contain path and SHA-256")
    require(isinstance(record["path"], str) and Path(record["path"]).is_absolute(),
            "pinned file path must be absolute")
    require(isinstance(record["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]),
            "pinned file requires lowercase SHA-256")
    actual = artifact(record["path"])
    require(all(actual[key] == value for key, value in record.items()),
            "file bytes differ from pin: " + record["path"])
    return actual


def pinned_isa_buffer(record):
    # Pin and consume the same bytes. A final file hash alone cannot detect a
    # transient substitution between a pin check and a separate parse/exec read.
    require(isinstance(record, dict) and {"path", "sha256"} <= set(record)
            and set(record) <= {"path", "sha256", "bytes"}, "ISA file identity fields differ")
    require(isinstance(record["path"], str) and Path(record["path"]).is_absolute(), "ISA file path must be absolute")
    require(isinstance(record["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]), "ISA file requires SHA-256")
    path = Path(record["path"]).resolve(strict=True)
    data = path.read_bytes()
    actual = {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    require(all(actual[key] == value for key, value in record.items()), "file bytes differ from pin: " + record["path"])
    return actual, data


def exact_keys(value, keys, label):
    require(isinstance(value, dict) and set(value) == set(keys), label + " fields differ")


def validate_import_profiles(profiles, message):
    require(isinstance(profiles, dict)
            and set(profiles) <= IMPORT_PROFILE_OPTIONS
            and all(isinstance(value, str) for value in profiles.values()), message)


def validate_profile(profile):
    validate_profile_structure(profile)
    for target in profile["targets"]:
        for program in target["programs"]:
            if program["behavior_driver"] is not None:
                checked(program["behavior_driver"])
    return profile


def validate_profile_structure(profile):
    """Check declarations without opening any profile-supplied path."""
    required = {"schema", "name", "implementation", "requirements", "targets"}
    require(isinstance(profile, dict) and required <= set(profile) <= required | {"isa_coverage"}, "profile fields differ")
    require(profile["schema"] == SCHEMA, "unsupported acceptance profile schema")
    require(isinstance(profile["name"], str) and profile["name"].strip(), "profile needs a name")
    impl = profile["implementation"]
    exact_keys(impl, ["kind", "upstream_url", "revision", "source_checkout", "recipe", "build_step"], "implementation")
    require(impl["kind"] in {"runtime", "compiler", "jit_engine", "library"}, "unsupported implementation role")
    require(isinstance(impl["revision"], str) and re.fullmatch(r"[0-9a-f]{40,64}", impl["revision"]), "pin original revision")
    require(all(isinstance(impl[key], str) and impl[key] for key in ["upstream_url", "source_checkout", "build_step"]), "original source/build identity is incomplete")
    req = profile["requirements"]
    exact_keys(req, ["delivery", "resource_profile", "compiler_output_routing", "jit_generation", "jit_publication", "jit_invalidation"], "requirements")
    require(req["delivery"] in {"native", "verified_ir", "oir"}, "unsupported delivery contract")
    require(isinstance(req["resource_profile"], str) and req["resource_profile"], "declare execution resources")
    require(all(type(req[key]) is bool for key in ["compiler_output_routing", "jit_generation", "jit_publication", "jit_invalidation"]), "requirement flags must be booleans")
    require(impl["kind"] != "compiler" or req["compiler_output_routing"], "compiler output routing cannot be disabled for a compiler")
    require(impl["kind"] != "jit_engine" or all(req[key] for key in ["jit_generation", "jit_publication", "jit_invalidation"]), "a JIT engine requires all generated-code gates")
    require(isinstance(profile["targets"], list) and profile["targets"], "required target matrix cannot be empty")
    ids = set()
    for target in profile["targets"]:
        exact_keys(target, ["id", "target", "native_target", "jobs", "unit_inventory", "frontend_tools", "import_profiles", "provider_profiles", "programs"], "target")
        require(isinstance(target["id"], str) and target["id"] and target["id"] not in ids, "empty or duplicate target ID")
        ids.add(target["id"])
        require(isinstance(target["target"], str) and target["target"], "declare actual target")
        require(target["native_target"] is None or isinstance(target["native_target"], dict), "declare exact native target profile")
        require(type(target["jobs"]) is int and target["jobs"] > 0, "jobs must be positive")
        require(isinstance(target["unit_inventory"], str) and target["unit_inventory"], "declare full build inventory")
        require(isinstance(target["frontend_tools"], dict) and isinstance(target["import_profiles"], dict), "declare frontend and import profiles")
        for flag, role in target["frontend_tools"].items():
            require(re.fullmatch(r"--native-runtime-(?:cc|cxx|rustc|cargo|llvm-nm|llvm-dis)", flag) and isinstance(role, str), "unsupported source-tool option")
        validate_import_profiles(target["import_profiles"], "unsupported import profile option")
        require(isinstance(target["provider_profiles"], list) and isinstance(target["programs"], list), "declare providers and original program graph")
        names = set()
        for program in target["programs"]:
            exact_keys(program, ["name", "kind", "required_units", "reference_output", "upstream_targets", "behavior_driver"], "program")
            require(isinstance(program["name"], str) and program["name"] and program["name"] not in names, "duplicate or empty program")
            names.add(program["name"])
            require(program["kind"] in {"program", "library"}, "invalid original link role")
            require(isinstance(program["required_units"], list) and program["required_units"] and len(set(program["required_units"])) == len(program["required_units"]), "program unit graph is empty or duplicated")
            require(all(isinstance(x, str) and x for x in program["required_units"]), "invalid original required-unit ID")
            require(isinstance(program["reference_output"], str) and program["reference_output"] and not Path(program["reference_output"]).is_absolute() and ".." not in Path(program["reference_output"]).parts, "reference output must belong to new source build")
            require(isinstance(program["upstream_targets"], list) and all(isinstance(x, str) and x for x in program["upstream_targets"]), "declare complete upstream behavior targets")
    return profile


def check_recipe_partition(recipe, capture, finalized_inventory=None):
    # Recipe rules are an immutable minimum. Make-derived finalized inventory
    # legitimately contributes additional rules; its exact set is checked only
    # against a separately reconstructed/pinned inventory, never capture labels.
    floor = recipe.get("coverage", {}).get("required_units", [])
    observed = capture.get("required_units", [])
    require(isinstance(floor, list) and floor, "original recipe has no nonempty required-unit inventory")
    expected = list(floor)
    if finalized_inventory is not None:
        require(finalized_inventory.get("schema") == "ocore-runtime-unit-inventory-v1" and finalized_inventory.get("complete") is True,
                "finalized inventory schema/completeness differs")
        additions = finalized_inventory.get("units")
        require(isinstance(additions, list) and additions, "finalized inventory has no required units")
        expected += additions
    require(isinstance(observed, list) and all(isinstance(row, dict) and isinstance(row.get("id"), str) for row in expected + observed), "required rules need original stable IDs")
    wanted = {row["id"]: row for row in expected}
    actual = {row["id"]: row for row in observed}
    require(len(wanted) == len(expected) and len(actual) == len(observed), "duplicate original required rule")
    missing, added = set(wanted) - set(actual), set(actual) - set(wanted)
    require(not missing and (finalized_inventory is None or not added),
            "capture required rules differ from ORIGINAL recipe/finalized inventory: missing=" + repr(sorted(missing)) + "; added=" + repr(sorted(added)))
    for name, rule in wanted.items():
        require(all(actual[name].get(key) == value for key, value in rule.items()), "captured required rule changed: " + name)
        require(isinstance(actual[name].get("captured_unit_ids"), list) and actual[name]["captured_unit_ids"], "original required rule has no captured implementation: " + name)
    return wanted


def check_capture_replay(receipt, report_pin, capture, recipe, recipe_pin,
                         source_checkout, expected_inventory, verifier_pin):
    require(receipt.get("schema") == "ocore-runtime-capture-verification-v1" and receipt.get("verified") is True,
            "trusted capture reconstruction did not verify")
    require(receipt.get("scope") == "source-capture-unit-role-partition-and-observed-native-output-membership",
            "capture verification scope differs")
    require(receipt.get("report") == report_pin, "capture verification is not bound to exact report bytes")
    canonical = hashlib.sha256(json.dumps(capture, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    require(receipt.get("report_content_sha256") == canonical, "reconstructed capture content differs")
    require(receipt.get("capture_worker_sha256") == verifier_pin["sha256"], "capture worker is not the independently selected verifier")
    directory = Path(receipt["capture_directory"]).resolve(strict=True)
    require(directory == Path(report_pin["path"]).parent, "capture journal directory differs")
    session = json.loads((directory / "session.json").read_text())
    manifest = checked(session["manifest"])
    require(manifest["sha256"] == recipe_pin["sha256"] and manifest["bytes"] == recipe_pin["bytes"] and session.get("recipe") == recipe,
            "reconstructed capture used a different original recipe")
    require(Path(session["source"]["path"]).resolve(strict=True) == Path(source_checkout).resolve(strict=True),
            "reconstructed capture used a different original source checkout")
    inventory = checked(receipt["inventory"])
    require(inventory == session.get("inventory_artifact") and inventory["path"] == str(Path(expected_inventory).resolve(strict=True)),
            "reconstructed finalized inventory path/identity differs")
    require(receipt.get("lowering_unit_ids") == capture.get("lowering_unit_ids") and
            receipt.get("provenance_unit_count") == len(capture.get("units", [])), "reconstructed original-unit partition differs")
    _, raw = pinned_isa_buffer(inventory)
    finalized = unique_json(raw)
    require(exact_json(capture["unit_inventory"]) == exact_json({"file": inventory, "definition": finalized}),
            "replayed capture and finalized inventory differ")
    check_recipe_partition(recipe, capture, finalized)
    return finalized


def check_build_steps(recipe, capture, values, source_command):
    """Replay recipe expansion against the sequential, retained build journal."""
    require(source_command and not source_command.get("timed_out"), "missing or timed-out source command")
    commands, steps = recipe["commands"], capture["build_steps"]
    require(commands and len(commands) == len(steps), "original recipe step inventory differs")
    names = set()
    previous = 0
    for index, (command, step) in enumerate(zip(commands, steps)):
        name = command.get("name", str(index))
        require(name not in names and step["name"] == name, "missing, reordered or duplicate build step")
        names.add(name)
        argv = [arg.format_map(values) for arg in command["argv"]]
        cwd = str(Path(command.get("cwd", "{build}").format_map(values)))
        require(step["argv"] == argv and step["cwd"] == cwd, "original recipe command differs: " + name)
        start, finish = step["started_ns"], step["finished_ns"]
        require(type(start) is type(finish) is int and previous <= start < finish
                and source_command["started_epoch"] <= start / 1e9
                and finish / 1e9 <= source_command["finished_epoch"],
                "build step outside the original command or out of order: " + name)
        previous = finish
        require(type(step["exit_code"]) is int and step["exit_code"] == 0,
                "unsuccessful original build step: " + name)
        log = str(Path(values["output"]) / f"build-{index}.log")
        require(step["log"] == step["log_artifact"]["path"] == log
                and exact_json(checked(step["log_artifact"])) == exact_json(step["log_artifact"]),
                "build log is not bound to its step: " + name)
    return steps


def check_build_producers(capture, target, build_step, steps, frontends):
    """Join each selected implementation unit to one successful producer."""
    native = target["native_target"]
    if not native:
        raise Unverified("original build needs a pinned frontend triple and data layout")
    require(native["triple"].split("-", 1)[0] == target["target"].split("-", 1)[0],
            "original build architecture differs from requested target")
    selected = set(capture["lowering_unit_ids"])
    units = {unit["id"]: unit for unit in capture["units"]}
    require(selected and selected <= units.keys() and len(selected) == len(capture["lowering_unit_ids"])
            and len(units) == len(capture["units"]), "empty or duplicate original unit inventory")
    contributors = set(capture["runtime_output_membership"]["contributing_invocation_ids"])
    require(len({event["id"] for event in capture["invocations"]}) == len(capture["invocations"]),
            "duplicate original build invocation")
    producers = {}
    for event in capture["invocations"]:
        for unit in event.get("units", []):
            key = unit["id"]
            if key not in selected:
                continue
            require(key not in producers and exact_json(unit) == exact_json(units[key]),
                    "duplicate or inconsistent original unit producer: " + key)
            require(event["id"] in contributors, "producer disconnected from original outputs: " + key)
            require(event["state"] == "finished" and type(event["exit_code"]) is int
                    and event["exit_code"] == 0 and event["capture_errors"] == [],
                    "unsuccessful original unit producer: " + key)
            driver = event["driver_kind"]
            if driver not in frontends or event["compiler"] != frontends[driver]["path"]:
                raise Unverified("producer needs an independently pinned executing compiler: " + key)
            require(exact_json(event["frontend"]) == exact_json(capture["tools"][driver]) and event["kind"] == unit["kind"]
                    and event["producer"] == unit["producer"], "original frontend identity differs: " + key)
            require(unit["ir"]["target_triple"] == native["triple"]
                    and unit["ir"]["data_layout"] == native["data_layout"],
                    "original unit triple or data layout differs: " + key)
            ref = event["build_step"]
            index = ref["index"]
            require(type(index) is int and 0 <= index < len(steps), "invalid producer build step")
            step = steps[index]
            require(ref["name"] == step["name"] and type(event["started_ns"]) is int
                    and type(event["finished_ns"]) is int
                    and step["started_ns"] <= event["started_ns"] < event["finished_ns"] <= step["finished_ns"],
                    "original unit producer outside its declared step: " + key)
            producers[key] = {"invocation": event["id"], "step": step["name"], "driver": driver}
    require(producers.keys() == selected, "missing selected original unit producer")
    require(any(row["step"] == build_step for row in producers.values()),
            "declared original build step produced no selected units")
    for rule in capture["required_units"]:
        if rule.get("build_step"):
            require(all(producers[key]["step"] == rule["build_step"]
                        for key in selected.intersection(rule["captured_unit_ids"])),
                    "required original unit came from a different step: " + rule["id"])
    return producers


def lowering_kind(profile):
    # Object emission covers the implementation units only. Native delivery
    # still requires a complete link, resources and the full provider graph.
    return "obj" if profile["requirements"]["delivery"] == "native" else "ir"


def source_argv(implementation, target, tools, generated, output_kind):
    require(output_kind in ("obj", "ir"), "unsupported original source output request")
    argv = [tools["olangc"]["path"], implementation["recipe"]["path"], "--native-runtime",
            "--native-runtime-source", implementation["source_checkout"],
            "--native-runtime-output", output_kind, "--native-isa", target["target"],
            "--native-runtime-unit-inventory", target["unit_inventory"],
            "--native-runtime-jobs", str(target["jobs"]), "--llvm-library", tools["llvm_library"]["path"],
            "--llvm-sha256", tools["llvm_library"]["sha256"], "-o", str(generated)]
    for flag, role in target["frontend_tools"].items():
        require(role in tools, "selected frontend tool is unpinned: " + role)
        argv += [flag, checked(tools[role])["path"]]
    for flag, value in target["import_profiles"].items():
        argv += [flag, value]
    return argv


def check_capture_command(receipt, capture, verifier, tools, target, generated, output_kind):
    """Bind the compiler's child command to the independently replayed worker."""
    process, invocation = receipt["capture_process"], receipt["capture_invocation"]
    worker = checked(receipt["capture_worker"])
    require(worker["path"] == str(generated / "driver/scripts/ocore_runtime_capture.py")
            and worker == capture["capture_worker"]["source"] and worker["sha256"] == verifier["sha256"],
            "capture worker differs from independently admitted worker")
    logical = [worker["path"], "capture", receipt["recipe"]["path"], "--source", receipt["source"],
               "--build", receipt["build"], "--output", receipt["capture_directory"],
               "--jobs", str(target["jobs"]), "--unit-inventory", receipt["unit_inventory"]]
    # Keep olangc's defaults for tools unused by the recipe. Every executing
    # frontend must separately match a pinned role below.
    for name, default in [("cc", "clang"), ("cxx", "clang++"), ("rustc", "rustc"), ("cargo", "cargo"),
                          ("llvm-nm", "llvm-nm"), ("llvm-dis", "llvm-dis")]:
        role = target["frontend_tools"].get("--native-runtime-" + name)
        logical.extend(["--" + name, tools[role]["path"] if role is not None else default])
    argv = process["argv"]
    execution = invocation["worker_execution"]
    require(invocation["schema"] == "ocore-source-capture-invocation-v1"
            and invocation["program"] == process["program"] and invocation["argv"] == argv
            and invocation["requested_target"] == target["target"]
            and invocation["requested_output_kind"] == receipt["output_kind"] == output_kind
            and invocation["source_root"] == receipt["source"] and invocation["logical_worker_argv"] == logical
            and execution["mode"] == "hash-bound-consumed-buffer-v1"
            and len(argv) >= 6 and argv[:2] == ["-I", "-c"]
            and hashlib.sha256(argv[2].encode()).hexdigest() == execution["launcher_sha256"]
            and argv[3:] == [worker["path"], str(worker["bytes"]), worker["sha256"], *logical[1:]],
            "capture command differs from original source request")
    require(type(process["exit_code"]) is int and process["exit_code"] == 0
            and process["success"] is True and process["input_postguards"]["success"] is True
            and process["input_postguards"]["errors"] == [] and receipt["worker_capture_complete"] is True
            and capture["capture_complete"] is True, "original capture process failed or its inputs changed")


def clang_target_flags(target, settings):
    """Build target options from deployment paths, never from shell fragments."""
    native = target["native_target"]
    require(isinstance(native, dict), "cross compilation requires an exact native target")
    triple = native["triple"]
    require(re.fullmatch(r"[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,3}", triple)
            and triple.split("-", 1)[0] == target["target"].split("-", 1)[0],
            "cross frontend triple and requested architecture differ")
    keys = {"sysroot", "gcc_install_dir"}
    require(isinstance(settings, dict) and set(settings) - {"plain_char"} in (keys, keys | {"march", "mabi"}),
            "cross frontend requires sysroot, GCC installation and optional march/mabi pair")
    flags = ["--target=" + triple]
    for key in ("sysroot", "gcc_install_dir"):
        value = settings[key]
        require(isinstance(value, str) and re.fullmatch(r"/[A-Za-z0-9_./+-]+", value)
                and str(Path(value).resolve(strict=True)) == value and Path(value).is_dir(),
                "expected canonical Make-safe cross directory for " + key)
        flags.append("--" + key.replace("_", "-") + "=" + value)
    if "march" in settings:
        for key in ("march", "mabi"):
            value = settings[key]
            require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]*", value),
                    "invalid cross frontend " + key)
            flags.append("-" + key + "=" + value)
    if native.get("abi"):
        require(settings.get("mabi") == native["abi"], "cross frontend ABI differs from target")
    if "plain_char" in settings:
        require(settings["plain_char"] == "signed", "unsupported plain char profile")
        flags.append("-fsigned-char")
    return [*flags, "-fuse-ld=lld"]


def check_cross_commands(capture, producers, flags, linker):
    """Require the selected target on each original compilation, replay and link."""
    def check_flags(argv, link=False):
        expected = flags if link else flags[:-1]
        observed = [arg for arg in argv if arg.startswith(("--target", "-target", "--sysroot",
                    "-isysroot", "--gcc-install-dir", "--gcc-toolchain", "-march", "-mabi",
                    "-fuse-ld", "--ld-path", "-fsigned-char", "-funsigned-char",
                    "-fno-signed-char", "-fno-unsigned-char"))]
        require(observed == expected, "cross frontend flags differ on compile, replay or link")

    events = {event["id"]: event for event in capture["invocations"]}
    for unit in capture["units"]:
        if unit["id"] in producers:
            producer = events[producers[unit["id"]]["invocation"]]
            check_flags(producer["expanded_argv"])
            check_flags(unit["replay_argv"])
    # Linux Clang emits a specific GNU ld emulation for each target. The
    # frontend triple alone cannot establish which linker mode actually ran.
    architecture = flags[0].removeprefix("--target=").split("-", 1)[0]
    emulation = {"riscv64": "elf64lriscv", "aarch64": "aarch64linux", "x86_64": "elf_x86_64",
                 "i686": "elf_i386", "armv7": "armelf_linux_eabi"}.get(architecture)
    require(emulation, "unverified cross linker emulation for " + architecture)
    contributors = set(capture["runtime_output_membership"]["contributing_invocation_ids"])
    links = [event for event in events.values() if event["kind"] == "linker" and event["id"] in contributors]
    require(links, "missing cross linker evidence")
    for child in links:
        parent = events.get(child.get("parent_invocation_id"))
        require(parent and parent["id"] in contributors and parent["kind"] == "clang"
                and child["driver_kind"] == "ld.lld"
                and child["id"] in parent["native_tool_invocation_ids"]
                and all(child["tool"][k] == parent["selected_linker"][k] == v for k, v in linker.items()),
                "cross linker differs from pinned LLD")
        for event in (parent, child):
            require(event["state"] == "finished" and type(event["exit_code"]) is int
                    and event["exit_code"] == 0 and event["capture_errors"] == [],
                    "unsuccessful cross linker or driver")
        argv = child["effective_argv"]
        require([arg for arg in argv if arg.startswith("--sysroot")] == [flags[1]],
                "cross linker sysroot differs from frontend")
        modes = [argv[i:i + 2] for i, arg in enumerate(argv) if arg.startswith(("-m", "--emulation"))]
        require(modes == [["-m", emulation]],
                "cross linker emulation differs from frontend")
        check_flags(parent["expanded_argv"], link=True)


def check_original_build(implementation, target, tools, generated, source_command, receipt_pin,
                         capture, admission, expected_flags=None, *, output_kind):
    """Check a fresh olangc build using the independently admitted capture.

    The outer command can fail during lowering after its capture child succeeded.
    Build provenance does not depend on that later result.
    """
    if admission["status"] != "GREEN":
        raise Unverified("Pinned source and recipe identity does not prove original build execution without independent capture admission")
    require(source_command and source_command["argv"][0] == tools["olangc"]["path"],
            "original build driver differs from selected compiler")
    require(source_command["argv"] == source_argv(implementation, target, tools, generated, output_kind),
            "source invocation differs from the requested build and delivery profile")
    require(source_command.get("clang_target_flags") == expected_flags,
            "cross frontend command differs from selected configuration")
    evidence = admission["evidence"]
    build, directory = generated / "build", generated / "capture"
    recipe_pin, raw = pinned_isa_buffer(implementation["recipe"])
    recipe = unique_json(raw)
    _, raw = pinned_isa_buffer(receipt_pin)
    receipt = unique_json(raw)
    report = checked(evidence["report"])
    inventory = checked(evidence["inventory"])
    source = implementation["source_checkout"]
    require(receipt_pin["path"] == str(generated / "source-recipe.json")
            and receipt["schema"] == "ocore-native-source-recipe-v1"
            and receipt["recipe"] == recipe_pin == capture["manifest"]
            and receipt["capture_report"] == report and report["path"] == str(directory / "report.json")
            and receipt["unit_inventory"] == inventory["path"]
            and receipt["build"] == capture["build"] == str(build)
            and receipt["capture_directory"] == str(directory)
            and receipt["source"] == capture["source"]["path"] == source
            and capture["source"]["clean_at_start"] is True
            and capture["source"]["revision"] == implementation["revision"]
            and capture["source"]["url"] == implementation["upstream_url"]
            and receipt["requested_target"] == target["target"],
            "original build receipt, source, recipe or admitted capture differs")
    check_capture_command(receipt, capture, evidence["capture_verifier"], tools, target, generated, output_kind)
    roles = {"clang": "cc", "nm": "llvm-nm", "llvm_dis": "llvm-dis"}
    frontends = {}
    for name, tool in capture["tools"].items():
        role = target["frontend_tools"].get("--native-runtime-" + roles.get(name, name))
        require(role in tools and tool["invoked_path"] == tools[role]["path"]
                and all(tool[key] == value for key, value in tools[role].items()),
                "captured frontend differs from selected tool: " + name)
        frontends[name] = tools[role]
    wrappers = {"cc": "cc", "cxx": "cxx", "rustc_wrapper": "rustc-wrapper", "ar": "ar",
                "ranlib": "ranlib", "llvm_ar": "llvm-ar", "llvm_ranlib": "llvm-ranlib",
                "linker": "ld", "lld": "ld.lld"}
    values = {name: str(directory / "wrappers" / file) for name, file in wrappers.items()}
    values.update(source=source, build=str(build), output=str(directory), jobs=str(target["jobs"]),
                  recipe_dir=str(Path(recipe_pin["path"]).parent))
    for name in ("cargo", "rustc"):
        if name in frontends:
            values[name] = frontends[name]["path"]
    steps = check_build_steps(recipe, capture, values, source_command)
    producers = check_build_producers(capture, target, implementation["build_step"], steps, frontends)
    if expected_flags is not None:
        check_cross_commands(capture, producers, expected_flags, checked(tools["lld"]))
    outputs = capture["unit_inventory"]["definition"]["runtime_outputs"]
    membership = capture["runtime_output_membership"]
    expected_outputs = {str(build / program["reference_output"]) for program in target["programs"]}
    require(outputs and membership["complete"] is True
            and len(outputs) == len(expected_outputs) == len(target["programs"])
            and {pin["path"] for pin in outputs} == expected_outputs
            and all(checked(pin) in membership["roots"] and build in Path(pin["path"]).parents for pin in outputs),
            "missing or unbound original build outputs")
    return {"scope": "Original recipe argv, working directories, logs, frontend producers and reference output identities only.",
            "source_receipt": receipt_pin, "capture": report, "inventory": inventory, "steps": steps,
            "frontends": frontends, "producers": producers, "reference_outputs": outputs,
            "dependency_closure_complete": False, "runtime_complete": False, "native_execution_qualified": False}


OBJECT_ROUTING = Path(__file__).resolve().with_name("object_routing.py")


def routing_checker(checker_pin):
    # Load the local verifier by the exact bytes recorded at admission. Never
    # import an executable path supplied by a report.
    require(checker_pin == artifact(OBJECT_ROUTING) and checker_pin["path"] == str(OBJECT_ROUTING),
            "object routing checker identity differs")
    pin, source = pinned_isa_buffer(checker_pin)
    spec = importlib.util.spec_from_file_location("ocore_object_routing_" + pin["sha256"], pin["path"])
    module = importlib.util.module_from_spec(spec)
    exec(compile(source, str(OBJECT_ROUTING), "exec"), module.__dict__)
    return module


def check_reference_archives(capture, inventory, target, build, tools, checker_pin):
    """Prove original archive construction independently of member extraction."""
    checker = routing_checker(checker_pin)
    records = checker.reference_archives(capture, inventory, build)
    declared = declared_program_units(capture, target["programs"])
    libraries = {str(build / p["reference_output"]): p["name"]
                 for p in target["programs"] if p["kind"] == "library"}
    require(records and len(records) == len(libraries)
            and {record["output"]["path"] for record in records} == set(libraries),
            "reference archive output inventory differs")
    events = {event["id"]: event for event in capture["invocations"]}
    for record in records:
        name = libraries[record["output"]["path"]]
        members = [entry["unit"] for entry in record["members"]]
        require(len(set(members)) == len(members) and set(members) == declared[name]
                and record["extraction_verified"] is False,
                "declared original archive unit membership differs for " + name)
        for field, role in (("archiver", "ar"), ("indexer", "ranlib")):
            require(role in tools, "missing pinned archive tool: " + role)
            pin = checked(tools[role])
            event = events[record[field]]
            driver = "llvm-" + role
            actual = capture["native_tools"][driver]
            invoked = Path(actual["invoked_path"])
            require(event["driver_kind"] == driver and exact_json(actual) == exact_json(event["tool"])
                    and invoked.name == driver and invoked.is_absolute()
                    and str(invoked.resolve(strict=True)) == pin["path"]
                    and all(actual[k] == v for k, v in pin.items()),
                    "archive tool differs from pinned " + driver)
    checked(checker_pin)
    return {"archives": records, "extraction_verified": False, "dependency_closure_complete": False,
            "complete_olangc_artifact": False, "native_execution_qualified": False}


def check_object_routing(generated, target, result, links, tools, commands, checker_pin):
    module = routing_checker(checker_pin)
    try:
        evidence = module.reconstruct(generated, target, result, links, tools, commands,
                                      check_object=check_diagnostic_object, import_snapshot=import_snapshot)
    except ValueError as error:
        raise Unmet(str(error)) from error
    require(checked(checker_pin) == checker_pin, "object routing checker changed")
    return evidence


def external_symbols(data, inventory):
    """Cross-check externally visible ELF names, without claiming linker resolution."""
    defined, undefined = [], []
    for line in data.decode("utf-8").splitlines():
        fields = line.rsplit(" ", 3)
        require(len(fields) == 4 and fields[0] and re.fullmatch(r"[A-Za-z]", fields[1])
                and all(re.fullmatch(r"[0-9a-fA-F]+", value) for value in fields[2:]),
                "unsupported llvm-nm external symbol record")
        name, kind = fields[:2]
        if kind in ("U", "w", "v"):
            undefined.append(name)
        else:
            require(kind in {"A", "B", "C", "D", "G", "I", "R", "S", "T", "V", "W"},
                    "unsupported external symbol type " + kind)
            defined.append(name)
    require(all(type(item["binding"]) is int for item in inventory["definitions"]),
            "invalid ELF definition binding")
    exported = [item["name"] for item in inventory["definitions"] if item["binding"] != 0]
    require(sorted(defined) == sorted(exported) and sorted(undefined) == sorted(inventory["undefined_symbols"]),
            "emitted ELF symbols differ from object inventory")
    helpers = [item["name"] for item in inventory["generated_floating_helper_requirements"]]
    require(set(helpers) <= set(undefined), "missing external generated floating helper")
    return {"defined": sorted(defined), "undefined": sorted(undefined), "generated_helpers": sorted(helpers)}


def object_symbols(routing, coverage, target, tools, observe):
    # Backend-generated helper calls can be absent from LLVM declarations.
    # Inspect exactly the routed objects, once per unit even across programs.
    role = target["frontend_tools"].get("--native-runtime-llvm-nm")
    require(role in tools, "emitted object symbol inventory requires a pinned llvm-nm")
    nm = checked(tools[role])
    units = {row["id"]: row for row in coverage["units"]}
    records, programs = {}, []
    for program in routing["programs"]:
        exports, imports, helpers = set(), set(), set()
        for name, item in zip(program["unit_order"], program["objects"], strict=True):
            if name not in records:
                require(units[name]["object"] == checked(item), "emitted object inventory identity differs")
                argv = [nm["path"], "--extern-only", "--no-demangle", "--format=posix", item["path"]]
                row = observe(name, argv)
                require(row["argv"] == argv and type(row["exit_code"]) is int and row["exit_code"] == 0
                        and not row.get("timed_out") and checked(row["stderr"])["bytes"] == 0,
                        "emitted object symbol inspection failed for " + name)
                _, raw = pinned_isa_buffer(row["stdout"])
                inventory = external_symbols(raw, units[name]["object_inventory"])
                require(checked(item) == item, "emitted object changed during symbol inspection")
                records[name] = dict(inventory, object=item, stdout=row["stdout"], stderr=row["stderr"])
            record = records[name]
            require(record["object"] == item, "inconsistent object for shared program unit")
            exports.update(record["defined"])
            imports.update(record["undefined"])
            helpers.update(record["generated_helpers"])
        programs.append({"name": program["name"], "external_names": sorted(imports - exports),
                         "exported_names": sorted(exports), "generated_helpers": sorted(helpers)})
    require(records and len(records) == routing["owned_unit_count"] and checked(nm) == nm,
            "incomplete or unstable emitted object symbol inspection")
    return {"scope": "ELF names only. Binding, visibility, version, archive selection and platform providers remain open.",
            "llvm_nm": nm, "units": records, "programs": programs, "dependency_closure_complete": False}


def check_lowering_result(row):
    require(row.get("verified") is True and type(row.get("lowered")) is bool,
            "required original unit was not verified: " + str(row.get("failure")))
    if row["lowered"]:
        require("failure" not in row, "successful lowering contains a failure")
    else:
        require(isinstance(row.get("failure"), str) and row["failure"].strip()
                and isinstance(row.get("source_action_contract"), dict),
                "missing evidence for original unit rejection")


def record_readmission(unit, row, result):
    # A late symbol/provider rejection can occur after verification and ELF
    # emission. Preserve independent evidence without upgrading the failed unit.
    require(result.get("status") == "GREEN" and result.get("complete_olangc_artifact") is False,
            "missing independent verification result")
    unit.update({key: value for key, value in result.items() if key not in {"status", "id"}})
    unit["body_independently_checked"] = True
    if not row["lowered"]:
        unit["lowering_failure"] = row["failure"]
        raise Unmet("required original unit was not fully lowered: " + row["failure"])
    unit["status"] = "GREEN"


def recheck_body_evidence(unit, capture, seen):
    """Later compiler invocations must not invalidate an earlier unit's evidence."""
    def recheck(record):
        pin = {k: record[k] for k in ("path", "bytes", "sha256")}
        require(type(pin["bytes"]) is int, "invalid body evidence size")
        # Rehash shared compiler, parser and capture files once per aggregate.
        path = pin["path"]
        if path not in seen:
            seen[path] = checked(pin)
        require(exact_json(pin) == exact_json(seen[path]), "conflicting body evidence pins")
        return pin

    failure = unit.get("lowering_failure")
    if unit["status"] == "RED":
        require(isinstance(failure, str) and failure.strip() and unit.get("error_type") == "Unmet"
                and unit.get("diagnostic") == "required original unit was not fully lowered: " + failure,
                "missing or contradictory late lowering diagnostic")
    else:
        require(unit["status"] == "GREEN" and not {"lowering_failure", "error_type", "diagnostic"}.intersection(unit),
                "inconsistent successful lowering result")
    require(unit.get("complete_olangc_artifact") is False, "diagnostic readmission cannot establish an artifact")

    snapshot = unit["import_snapshot"]
    proof = unique_json(pinned_isa_buffer(unit["original_ir_readmission"])[1])
    metadata = unique_json(pinned_isa_buffer(unit["metadata_diagnostic_receipt"])[1])
    require(proof["schema"] == "ocore-original-unit-body-readmission-v1"
            and proof["same_typed_module"] is True and proof["runtime_accepted"] is False
            and exact_json(proof["fresh_module"]) == exact_json(unit["module"])
            and exact_json(snapshot["capture"]) == exact_json(capture)
            and exact_json(snapshot["compiler"]) == exact_json(proof["compiler"])
            and snapshot["original_llvm"] in unit["original_inputs"]
            and exact_json(metadata["diagnostics"]) == exact_json(unit["metadata_diagnostics"])
            and all(exact_json(proof[key]) == exact_json(unit[key]) for key in
                    ("original_inputs", "claimed_module", "claimed_verification", "import_snapshot",
                     "metadata_diagnostics", "metadata_diagnostic_receipt")),
            "readmission no longer binds the same original body")
    for key in ("original_ir_readmission", "claimed_module", "module", "source_inventory", "preservation",
                "claimed_verification", "verification", "fresh_owned_diagnostic_object", "metadata_diagnostic_receipt"):
        recheck(unit[key])
    require(exact_json(recheck(unit["diagnostic_object_profile"])) == exact_json(unit["fresh_owned_diagnostic_object"]),
            "diagnostic object identity differs from its ELF profile")
    for key in ("original_llvm", "consumed_llvm", "compiler", "capture", "verification"):
        recheck(snapshot[key])
    for key in ("parser", "claimed_typed_canonical"):
        recheck(proof[key])
    # Includes the import and metadata discovery logs, raw metadata when
    # requested, and every original LLVM alias retained by the reader.
    for record in records_in([proof, metadata]):
        recheck(record)


def checked_original_bodies(selection, units, required):
    require(selection.get("status") == "GREEN" and required and len(set(required)) == len(required)
            and [unit["id"] for unit in units] == required
            and all(unit.get("body_independently_checked") is True for unit in units),
            "missing independent original body verification")
    seen = {}
    for unit in units:
        try:
            recheck_body_evidence(unit, selection["evidence"]["capture"], seen)
        except (OSError, AttributeError, KeyError, TypeError, ValueError) as error:
            raise Unmet(f"missing or invalid readmission evidence for {unit['id']}: {error}") from error
    return {"count": len(units), "scope": "Independent source import, verification and diagnostic emission only",
            "lowering_failures": [unit["id"] for unit in units if unit["status"] != "GREEN"],
            "complete_olangc_artifact": False, "native_execution_qualified": False}


def checked_complete_units(selection, units):
    if selection.get("status") != "GREEN":
        raise Unverified("available-unit checks do not establish the complete original inventory without trusted capture admission")
    require(units and all(unit["status"] == "GREEN" for unit in units),
            "some required original units lack source accounting/verification/owned diagnostic objects")
    return {"checked": len(units), "execution_attempted": False}


def check_selected_units(capture, coverage):
    selected = capture.get("lowering_unit_ids")
    require(isinstance(selected, list) and selected and len(set(selected)) == len(selected), "no complete nonempty required-unit selection")
    require(capture.get("capture_complete") is True and capture.get("unit_roles_complete") is True and not capture.get("unclassified_unit_ids"), "original capture/role inventory incomplete")
    units = capture.get("units", [])
    originals = {unit["id"]: unit for unit in units}
    require(len(originals) == len(units), "duplicate original unit")
    require(set(selected) <= {unit["id"] for unit in units}, "selected unit is absent from original capture")
    rows = coverage.get("units", [])
    require(len({unit["id"] for unit in rows}) == len(rows), "duplicate native unit")
    # olangc retains every provenance row, including independently excluded
    # configure probes and host helpers. They must not become lowered modules.
    require({unit["id"] for unit in rows} == {unit["id"] for unit in units},
            "native unit inventory silently omits or adds an original unit")
    exclusions = capture.get("non_lowering_units", [])
    excluded = {row["unit_id"] for row in exclusions}
    require(len(excluded) == len(exclusions) and not excluded.intersection(selected)
            and excluded.union(selected) == {unit["id"] for unit in units}
            and exact_json(coverage.get("non_lowering_units", [])) == exact_json(exclusions),
            "native non-lowering inventory differs from original capture")
    for row in rows:
        if row["id"] in excluded:
            original = originals[row["id"]]
            require(set(row) == {"id", "input", "verified", "lowered", "required_for_lowering", "scope"}
                    and row["required_for_lowering"] is False and row["verified"] is False and row["lowered"] is False
                    and exact_json(row["input"]) == exact_json(original["ir"])
                    and row["scope"] == "explicit non-runtime unit; retained in capture provenance",
                    "excluded original unit differs from capture or claims native lowering")
        elif coverage.get("schema") == "ocore-runtime-lowering-v1" or "required_for_lowering" in row:
            require(row.get("required_for_lowering") is True, "required original unit marked excluded")
    return originals, {unit["id"]: unit for unit in rows}


def declared_program_units(capture, programs):
    require(programs, "complete original program/library link graph is missing")
    required = capture.get("required_units", [])
    logical = {unit["id"]: set(unit["captured_unit_ids"]) for unit in required}
    require(logical and len(logical) == len(required), "invalid original logical-unit inventory")
    selected = set(capture["lowering_unit_ids"])
    declared = {}
    for program in programs:
        inputs = set()
        for name in program["required_units"]:
            require(name in logical, "program refers to unknown original unit: " + name)
            require(logical[name] and logical[name] <= selected,
                    "program rule includes missing or non-lowering units: " + name)
            inputs.update(logical[name])
        declared[program["name"]] = inputs
    require(set().union(*declared.values()) == selected, "original program graph drops required implementation units")
    return declared


def check_program_graph(capture, programs):
    declared_program_units(capture, programs)
    return {"programs": len(programs), "required_units_accounted": len(capture["lowering_unit_ids"]),
            "complete_olangc_artifact": False}


def check_link_dependencies(event, output, build):
    """Reparse the retained GNU ld/LLD Make rule independently of the journal."""
    pin = event["native_linkage"].get("dependency_trace")
    require(isinstance(pin, dict), "reference link lacks a dependency trace")
    expected = build.parent / "capture" / "units" / event["id"] / "link.d"
    require(re.fullmatch(r"[0-9a-f]{32}", event["id"]) and pin["path"] == str(expected)
            and ["--dependency-file=" + str(expected)] ==
            [arg for arg in event["effective_argv"] if arg.startswith("--dependency-file")],
            "link dependency trace belongs to a different invocation")
    _, data = pinned_isa_buffer(pin)
    lines = data.decode().replace("\\\n", " ").splitlines()
    require(lines, "empty linker dependency trace")

    def words(value):
        # Accept literal filenames, escaped characters and doubled dollars.
        # Additional Make syntax needs its own parser before admission.
        tokens = re.findall(r"\\.|\$\$|[^\\$:#;|\s]+|[ \t]+", value)
        require("".join(tokens) == value, "unsupported linker dependency expression")
        result, word = [], []
        for token in tokens:
            if token.isspace():
                if word:
                    result.append("".join(word))
                    word = []
            else:
                word.append(token[1:] if token.startswith(("\\", "$")) else token)
        if word:
            result.append("".join(word))
        return result

    cwd = Path(event["cwd"])
    target, separator, deps = lines[0].partition(":")
    targets = words(target)
    require(cwd.is_absolute() and separator and len(targets) == 1
            and (cwd / targets[0]).resolve(strict=True) == output,
            "link dependency rule target differs from reference output")
    inputs = words(deps)
    trace = event["native_linkage"]["providers"]
    require(inputs and len(inputs) == len(trace), "link dependency input count differs")
    for name, provider in zip(inputs, trace):
        path = cwd / name
        require(str(path) == provider["spelling"] and str(path.resolve()) == provider["original"]["path"],
                "ordered linker dependency differs: " + name)
    names = set(inputs)
    for line in lines[1:]:
        if line.strip():
            lhs, colon, rhs = line.partition(":")
            phony = words(lhs)
            require(colon and not rhs.strip() and len(phony) == 1 and phony[0] in names,
                    "unexpected additional linker dependency rule")
    return pin


def extract_source_archive(capture, build, event, trace, edges, position, record, context):
    """Bind the observed cause of every extraction to original, pre-lowering ELF objects."""
    checker_pin, target, tools, observe = context
    route = routing_checker(checker_pin)
    actions = {row["id"]: row for row in capture["invocations"]}
    contributors = set(capture["runtime_output_membership"]["contributing_invocation_ids"])
    driver = actions[event["parent_invocation_id"]]
    archive = record["output"]
    name = Path(archive["path"]).name
    direct = [Path(edge["object"]["path"]).name for edge in edges]
    candidates = [edge["object"] for edge in edges] + [archive]
    paths = {item["path"] for item in candidates}
    spellings = {*direct, name}
    ordered = [arg for arg in event["link_inputs"]["ordered"]
               if arg["kind"] == "file" and arg["artifact"]["path"] in paths]
    require(edges and len(paths) == len(candidates)
            and all(edge["provider_index"] < position for edge in edges)
            and [arg["spelling"] for arg in ordered] == [*direct, name]
            and [arg for arg in event["argv"] if arg in spellings] == [*direct, name]
            and exact_json([arg["index"] for arg in ordered])
            == exact_json([i for i, arg in enumerate(event["argv"]) if arg in spellings])
            and exact_json([arg["artifact"] for arg in ordered]) == exact_json(candidates)
            and all(item["path"] == str(build / Path(item["path"]).name) for item in candidates),
            "expected distinct direct objects followed by one original source archive")
    require(exact_json(event["tool"]) == exact_json(driver["selected_linker"])
            == exact_json(capture["native_tools"][event["driver_kind"]])
            and exact_json(trace["tool"]) == exact_json(event["tool"])
            and exact_json(trace["link_inputs"]) == exact_json(event["link_inputs"])
            and trace["parent_invocation_id"] == driver["id"]
            and trace["ordered_argv"] == event["expanded_argv"]
            and exact_json(trace["providers"]) == exact_json(event["native_linkage"]["providers"]),
            "original linker and archive argument trace disagree")
    output, = event["outputs"]
    for action in (event, driver):
        route.check_action(action, contributors, {k: output[k] for k in ("path", "bytes", "sha256")})
    route.precedes(actions[record["indexer"]], event)
    for edge in edges:
        producer = actions[edge["producer"]]
        route.check_action(producer, contributors, edge["object"])
        route.precedes(producer, event)
    for i in [*(edge["provider_index"] for edge in edges), position]:
        provider = trace["providers"][i]
        require(provider["spelling"] == provider["original"]["path"], "crossed original input spelling")
        route.check_provider(provider, build.parent, True)
    data, style = route.extraction_trace(event, build, tools)
    _, binary = pinned_isa_buffer({k: output[k] for k in ("path", "bytes", "sha256")})
    if style == "gnu":
        require(re.findall(rb"^OUTPUT\(([^ )]+) [^)\n]+\)$", data, re.MULTILINE)
                == [os.fsencode(Path(output["path"]).name)], "GNU map output identity differs")
    role = target["frontend_tools"].get("--native-runtime-llvm-nm")
    require(role in tools, "original archive selection needs pinned llvm-nm")
    nm = checked(tools[role])
    symbols, evidence = {}, {}
    sources = [*zip(direct, edges, strict=True),
               *((name + "(" + m["archive_member"]["member"] + ")", m) for m in record["members"])]
    require(len({edge["unit"] for _, edge in sources}) == len(sources),
            "ambiguous archive and direct input units")
    for spelling, edge in sources:
        item = edge["object"]
        require(spelling not in symbols, "duplicate archive input spelling")
        header = check_diagnostic_object(item["path"], target)
        require(exact_json({k: header[k] for k in ("path", "bytes", "sha256")}) == exact_json(item)
                and header["elf_machine"] == int.from_bytes(binary[18:20], "little"),
                "original object identity or machine differs from archive target")
        argv = [nm["path"], "--extern-only", "--no-demangle", "--format=posix", item["path"]]
        row = observe(event["id"], edge["unit"], argv)
        require(row["argv"] == argv and type(row["exit_code"]) is int and row["exit_code"] == 0
                and not row.get("timed_out") and checked(row["stderr"])["bytes"] == 0,
                "original symbol inspection failed for " + spelling)
        _, raw = pinned_isa_buffer(row["stdout"])
        symbols[spelling] = route.original_symbols(raw)
        evidence[spelling] = dict(unit=edge["unit"], stdout=row["stdout"], stderr=row["stderr"])
        route.pinned(Path(item["path"]), item)
    selection = route.archive_selection(data, style, name, direct, symbols)
    checked(nm)
    checked(checker_pin)
    checked(archive)
    pin = checked(event["native_linkage"]["archive_trace"])
    require(pin["sha256"] == hashlib.sha256(data).hexdigest(), "archive trace changed")
    by_name = {edge["archive_member"]["member"]: edge["unit"] for edge in record["members"]}
    return dict(provider_index=position, archive=archive, archive_trace=pin, style=style,
                llvm_nm=nm, original_symbols=evidence, reasons=selection["rows"],
                selected_units=[by_name[m] for m in selection["selected"]],
                unselected_units=[by_name[m] for m in selection["unselected"]],
                scope="Source archive members in archive order. Reason rows preserve trace order. "
                      "Neither list establishes link order or admission of external providers.")


def reference_link_inputs(capture, programs, inventory, build, *, archive_context=None):
    """Join independently replayed source/object edges to individual reference links.

    The build inventory includes unopened members. Selection needs a separate
    original linker trace and a rooted check of the original symbol references.
    """
    declared = declared_program_units(capture, programs)
    build = build.resolve(strict=True)
    require(capture["build"] == str(build), "reference links belong to another build")
    membership, linkage = capture["runtime_output_membership"], capture["native_linkage"]
    require(membership["complete"] is True and linkage["provider_identity_complete"] is True,
            "reference link instrumentation is incomplete")
    outputs = inventory.get("runtime_outputs", [])
    roots = {item["path"]: item for item in outputs}
    require(roots and len(roots) == len(outputs) == len(programs),
            "programs must account for each finalized reference output exactly once")
    events = {event["id"]: event for event in capture["invocations"]}
    require(len(events) == len(capture["invocations"]), "duplicate journal invocation")
    for root in membership["roots"]:
        if root["path"] not in roots:
            _, data = pinned_isa_buffer(root)
            magic = data[:8]
            require(not magic.startswith((b"\x7fELF", b"!<arch>\n", b"!<thin>\n")),
                    "native reference root missing from finalized program inventory: " + root["path"])
    links = {}
    for trace in linkage["actual_tool_traces"]:
        if trace["kind"] != "linker":
            continue
        event = events[trace["invocation_id"]]
        for output in event["outputs"]:
            if output["path"] in roots:
                links.setdefault(output["path"], []).append((trace, event, output))

    # The same object may occur on several link lines. Key on the consumer
    # as well as its input path and bytes, never on a content match alone.
    providers = {}
    for proof in reversed(linkage["provider_ownership"]):
        if "invocation_id" in proof:
            key = (proof["invocation_id"], exact_json(proof["original"]))
            providers.setdefault(key, []).append(proof)
    archives, archive_inputs = set(), set()
    for member in linkage["archive_member_ownership"]:
        archives.add(exact_json(member["archive"]))
        if member["candidate_outputs"] or member["observed_input_edges"]:
            archive_inputs.add(exact_json(member["archive"]))

    libraries = {}
    if archive_context is not None:
        pin, target, tools, _ = archive_context
        require(target["programs"] == programs, "crossed original archive profile")
        construction = check_reference_archives(capture, inventory, target, build, tools, pin)
        libraries = {exact_json(a["output"]): a for a in construction["archives"]}
    observed = []
    for program in programs:
        name = program["name"]
        path = (build / program["reference_output"]).resolve(strict=True)
        require(build in path.parents and str(path) in roots,
                "reference output is outside the build, duplicated or undeclared: " + name)
        root = checked(roots.pop(str(path)))
        require(root in membership["roots"], "reference output missing from reconstructed roots: " + name)
        if program.get("kind") == "library" and pinned_isa_buffer(root)[1].startswith(b"!<arch>\n"):
            if not libraries:
                raise Unverified("archive construction does not establish linker extraction: " + name)
            record = libraries[exact_json(root)]
            require(str(path) not in links, "source archive also claimed by an executable link")
            observed.append(dict(name=name, output=root, archive_members=record["members"],
                                 archiver=record["archiver"], indexer=record["indexer"]))
            continue
        matches = links.get(str(path), [])
        require(len(matches) == 1, "expected exactly one actual reference linker for " + name)
        trace, event, output = matches[0]
        require(all(output[k] == v for k, v in root.items()) and event["kind"] == "linker"
                and event["state"] == "finished" and event["exit_code"] == 0 and not event["capture_errors"]
                and trace["complete"] is True and trace["providers"]
                and trace["providers"] == event["native_linkage"]["providers"],
                "reference linker failed or output/trace differs: " + name)
        parent = event.get("parent_invocation_id")
        if parent is not None:
            require(event["id"] in events[parent]["native_tool_invocation_ids"],
                    "reference linker is disconnected from its driver: " + name)
        dependency_trace = check_link_dependencies(event, path, build)
        edges, external, source_archives, empty_archives = [], [], [], []
        for index, provider in enumerate(trace["providers"]):
            original = provider["original"]
            key = (event["id"], exact_json(original))
            if key[1] in archive_inputs:
                if key[1] not in libraries:
                    raise Unverified("archive member selection needs independent reconstruction: " + name)
                source_archives.append((index, libraries[key[1]]))
                continue
            proofs = providers.get(key, [])
            if not proofs:
                # A genuinely empty system archive (e.g. glibc libdl.a) has
                # neither ordinary provider records nor member occurrences.
                if archive_context and original.get("bytes") == 8 and key[1] not in archives:
                    route = routing_checker(archive_context[0])
                    route.check_provider(provider, build.parent, True)
                    require(build not in Path(original["path"]).parents
                            and not any(item["path"] == original["path"] for e in events.values()
                                        for item in e.get("outputs", []))
                            and pinned_isa_buffer(provider["snapshot"])[1] == b"!<arch>\n",
                            "missing proof is not an empty external archive")
                    empty_archives.append(dict(provider_index=index, original=original))
                    external.append(index)
                    continue
                # Replayed external archives have member records in place of
                # ordinary provider records. They establish no source edges.
                require(key[1] in archives,
                        "reference link input lacks reconstructed ownership evidence: " + original["path"])
                external.append(index)
                continue
            proof = proofs.pop()
            require(proof["snapshot"] == provider["snapshot"], "reference provider snapshot differs")
            if proof["propagated_linker_invocation_ids"]:
                raise Unverified("nested reference links need independent reconstruction: " + name)
            candidates = proof["candidate_outputs"]
            if not candidates:
                external.append(index)
                continue
            matched = [row for row in candidates if row["observed_input_match"] is True]
            require(len(matched) == 1, "missing or ambiguous reference source producer: " + original["path"])
            owner = matched[0]
            if archive_context:
                require(all(proof[key] is True for key in ("complete", "native_source_owned", "llvm_replay_owned"))
                        and exact_json({k: proof[k] for k in provider}) == exact_json(provider)
                        and proof["producer_invocation_ids"] == [owner["invocation_id"]],
                        "original archive consumer has incomplete or crossed direct object ownership")
            ids = owner["llvm_replay_unit_ids"]
            require(owner["output"] == original and owner["native_source_owned"] is True
                    and owner["llvm_replay_owned"] is True and len(ids) == 1
                    and ids[0] in {unit["id"] for unit in events[owner["invocation_id"]]["units"]},
                    "reference input lacks a unique source and replay edge: " + original["path"])
            edges.append({"provider_index": index, "producer": owner["invocation_id"],
                          "unit": ids[0], "object": original})
        actual = {edge["unit"] for edge in edges}
        extra = {}
        if empty_archives:
            extra["empty_external_archives"] = empty_archives
        if source_archives:
            require(not any(rows for (consumer, _), rows in providers.items() if consumer == event["id"]),
                    "unconsumed or duplicate original linker ownership proof")
            require(len(source_archives) == 1, "repeated or multiple source archive selection unsupported")
            position, record = source_archives[0]
            extra["source_archives"] = [extract_source_archive(
                capture, build, event, trace, edges, position, record, archive_context)]
            actual.update(member["unit"] for member in record["members"])
        require(actual == declared[name], "reference unit membership differs for " + name
                + ": missing=" + repr(sorted(declared[name] - actual))
                + ", extra=" + repr(sorted(actual - declared[name])))
        observed.append({"name": name, "output": root, "linker": event["id"],
                         "dependency_trace": dependency_trace, "inputs": edges,
                         "external_provider_indices": external, **extra})
    scope = ("Original direct objects, source archive membership and verified per-link selection"
             if libraries else "direct original implementation objects observed on each reference link")
    return {"scope": scope,
            "programs": observed, "dependency_closure_complete": False,
            "complete_olangc_artifact": False, "native_execution_qualified": False}


def check_target(module, expected):
    require(expected is not None, "actual frontend/DataLayout/ABI profile is not pinned")
    require(module.get("target") == expected, "native target/DataLayout/ABI/execution profile mismatch")


def check_diagnostic_object(path, target):
    """Check the owned emitter's ELF envelope; this does not prove code semantics."""
    machines = {"x86_64-unknown-none": ("x86_64", 62),
                "aarch64-unknown-none": ("aarch64", 183),
                "riscv64-unknown-none": ("riscv64", 243)}
    require(target["target"] in machines, "no ELF object validation profile for requested target")
    architecture, machine = machines[target["target"]]
    native = target["native_target"]
    require(isinstance(native, dict) and native.get("pointer_bits") == 64
            and native.get("little_endian") is True
            and isinstance(native.get("triple"), str)
            and native["triple"].split("-", 1)[0] == architecture,
            "native target and diagnostic ELF profile differ")
    path = Path(path)
    path = path.resolve(strict=True)
    identity_fields = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                                   info.st_gid, info.st_size, info.st_mtime_ns,
                                   info.st_ctime_ns, info.st_nlink)
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), "diagnostic object must be a regular file")
        header = stream.read(64)
        checksum = hashlib.sha256(header)
        consumed_bytes = len(header)
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
            consumed_bytes += len(chunk)
        after = os.fstat(stream.fileno())
        require(identity_fields(before) == identity_fields(after)
                and consumed_bytes == before.st_size
                and identity_fields(after) == identity_fields(path.stat()),
                "diagnostic object changed while consuming ELF bytes")
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01",
            "diagnostic object is not a complete little-endian ELF64 header")
    field = lambda offset, size: int.from_bytes(header[offset:offset + size], "little")
    require(field(16, 2) == 1 and field(18, 2) == machine and field(20, 4) == 1
            and field(52, 2) == 64 and field(58, 2) == 64,
            "diagnostic ELF type, machine, version or header layout differs from target")
    flags = field(48, 4)
    if architecture == "riscv64":
        abi_flags = {None: 0, "lp64": 0, "lp64d": 4}
        require(native.get("abi") in abi_flags, "unsupported diagnostic ELF RISC-V ABI profile")
        require(flags & ~1 == abi_flags[native.get("abi")], "diagnostic ELF flags differ from target ABI")
    else:
        require(flags == 0, "diagnostic ELF flags differ from target ABI")
    section_offset, section_count = field(40, 8), field(60, 2)
    require(section_count > 0 and section_offset >= 64
            and section_offset + section_count * 64 <= consumed_bytes
            and field(62, 2) < section_count,
            "diagnostic ELF section inventory is missing, truncated or invalid")
    return {"path": str(path), "bytes": consumed_bytes, "sha256": checksum.hexdigest(),
            "elf_type": 1, "elf_machine": machine, "elf_class_bits": 64,
            "little_endian": True, "elf_flags": flags, "target_abi": native.get("abi")}


def complete_artifact_gate(source_receipt, coverage):
    # These are deliberately necessary but insufficient. No public whole-runtime
    # artifact re-admission interface exists in the inspected source-recipe API.
    require(source_receipt.get("artifact_complete") is True and coverage.get("artifact_complete") is True,
            "olangc source workflow did not construct a complete runtime artifact")
    raise Unmet("a public olangc whole-runtime artifact validator is required; supplied manifests and test-harness links cannot qualify it")


def records_in(value):
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            if isinstance(item.get("path"), str) and isinstance(item.get("sha256"), str):
                yield item
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)


def import_snapshot(generated, capture_pin, original, index, action, row, coverage, compiler, target, parser):
    """Reconstruct olangc's path-sensitive LLVM input from the ordered capture."""
    lineage = row.get("source_action_contract")
    require(isinstance(lineage, dict) and lineage.get("schema") == "ocore-source-action-unit-lineage-v1"
            and lineage.get("final_byte_identity_stable") is True,
            "missing or incomplete original import lineage")
    require(capture_pin["path"] == str(generated / "capture/report.json")
            and exact_json(lineage["capture"]["report"]) == exact_json(capture_pin)
            and coverage["capture_report"] == capture_pin["path"]
            and coverage["capture_sha256"] == capture_pin["sha256"],
            "import lineage names a different capture report")
    ir = original["ir"]
    require(action is not None and row["id"] == original["id"] and row["required_for_lowering"] is True
            and exact_json(row["input"]) == exact_json(ir)
            and exact_json(lineage["original_unit"]) == exact_json(original)
            and exact_json(lineage["original_action"]) == exact_json(action),
            "import lineage differs from the original unit or producing action")
    require(exact_json(lineage["compiler"]) == exact_json(compiler)
            and coverage["compiler"] == compiler["path"] and coverage["compiler_sha256"] == compiler["sha256"]
            and checked(compiler) == compiler, "source import compiler identity differs")
    suffix = {"llvm-text": "ll", "llvm-bitcode": "bc"}.get(ir["format"])
    require(suffix is not None, "unknown captured LLVM representation")
    # Index all provenance units, including non-runtime units. Never take an
    # executable input path from import_argv or from an untrusted module name.
    directory = generated / "lowered" / f"unit-{index:06d}"
    source = checked({key: ir[key] for key in ("path", "bytes", "sha256")})
    held = dict(source, path=str(directory / ("original-input." + suffix)))
    require(exact_json(lineage["original_llvm"]) == exact_json(source)
            and exact_json(lineage["consumed_llvm"]) == exact_json(held),
            "consumed LLVM snapshot differs from the captured input or expected import path")
    checked(held)
    claimed = row["module"]
    require(claimed["path"] == str(directory / "module.native-ir.json")
            and exact_json(lineage["imported_mir"]) == exact_json(
                checked({key: claimed[key] for key in ("path", "sha256")})),
            "imported module differs from the source action")
    native = target["native_target"]
    require(native and ir["target_triple"] == native["triple"] and ir["data_layout"] == native["data_layout"]
            and exact_json(lineage["imported_target"]) == exact_json(claimed["target"]) == exact_json(native),
            "source import target differs from the declared ABI profile")
    arch = native["triple"].split("-", 1)[0]
    argv = [held["path"], "--input-kind", "llvm-ir", "--emit", "mir",
            "--target", arch + "-unknown-none", "-o", claimed["path"],
            "--llvm-library", parser["path"], "--llvm-sha256", parser["sha256"]]
    # Match lower_held_capture_with_compiler's fixed profile order. Replaying a
    # caller-supplied argv would let the receipt select different tool inputs.
    for flag in ("--tls-profile", "--atomic-profile", "--linux-syscall-profile", "--wide-volatile-profile"):
        if flag in target["import_profiles"]:
            argv += [flag, target["import_profiles"][flag]]
    diagnostics = coverage["metadata_diagnostics_capability"]["supported"]
    if diagnostics is True:
        argv += [RAW_METADATA_OPTION, str(directory / "llvm-metadata-diagnostics.json")]
    require(type(diagnostics) is bool and row["import_argv"] == argv,
            "source import arguments differ from the selected target, parser or profiles")
    verification = lineage["verification"]
    require(verification["path"] == row["verification_receipt"] == str(directory / "verification.json")
            and verification["sha256"] == row["verification_sha256"]
            and row["verification_mode"] == "subprocess"
            and row["verify_argv"] == [claimed["path"], "--input-kind", "native-ir",
                                       "--verify-native", "--receipt", verification["path"]],
            "source verification arguments or receipt identity differ")
    pin, raw = pinned_isa_buffer(verification)
    receipt = unique_json(raw)
    require(exact_json(pin) == exact_json(verification) and receipt["format"] == "ocore-native-verification-v1"
            and receipt["scope"] == "structural_ir_verification" and receipt["verifier"] == "ocore-native-v1"
            and receipt["verified"] is True and receipt["module_sha256"] == claimed["sha256"]
            and exact_json(receipt["target"]) == exact_json(native),
            "source verification receipt does not bind the claimed module and target")
    return {"original_llvm": source, "consumed_llvm": held, "capture": capture_pin,
            "compiler": compiler, "verification": pin}


def original_ir(unit, input_sha256):
    matches = {}
    for item in records_in(unit):
        if item["sha256"] == input_sha256 and Path(item["path"]).suffix in {".ll", ".bc"}:
            record = checked({key: item[key] for key in ["path", "sha256", "bytes"] if key in item})
            matches[record["path"]] = record
    require(matches, "native input is not an exact original captured LLVM unit")
    # Duplicate paths containing identical verified bytes are aliases, recorded
    # explicitly rather than counted as additional original units.
    return list(sorted(matches.values(), key=lambda row: row["path"]))


def exact_json(value):
    # Unlike Python's ==, this also distinguishes bool/int and int/float.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def unique_json(data, context="raw LLVM metadata"):
    def pairs(items):
        result = {}
        for name, value in items:
            require(name not in result, f"duplicate {context} field: " + name)
            result[name] = value
        return result
    return json.loads(data, object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(Unmet(f"nonfinite {context} JSON")))


def retained_metadata_diagnostics(path):
    """Retain exact attempt bytes; this alone never admits a native module."""
    try:
        path = Path(path).resolve(strict=True)
        data = path.read_bytes()
        return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "validated": False, "scope": "raw failed/unvalidated attempt evidence only"}
    except OSError as error:
        return {"path": str(path), "validated": False, "unavailable": str(error)}


def validate_metadata_diagnostics(path, module, input_pin, parser_pin):
    """Bind diagnostics to an independently verified/readmitted whole module.

    Raw printer labels/bodies never replace the typed graph or authorize a
    comparison exclusion. Module admission and exact full equality are separate.
    """
    original, original_bytes = pinned_isa_buffer(input_pin)
    parser = checked(parser_pin)
    provenance = module["provenance"]
    require(provenance["input_sha256"] == original["sha256"], "metadata module/source SHA mismatch")
    graph = provenance.get("noalias_metadata_graph_source")
    if path is None:
        require(graph is None, "canonical LLVM metadata graph requires separately retained raw diagnostics")
        return {"mode": "legacy_embedded_provenance", "validated": False,
                "deterministic_graph_source_gate": False,
                "scope": "existing independent native verification; no new deterministic metadata gate claimed"}
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    raw = unique_json(data)
    exact_keys(raw, ["schema", "input_sha256", "input_bytes", "import_complete", "parser", "alias_nodes", "graph_source"], "raw LLVM metadata")
    require(raw["schema"] == RAW_METADATA_SCHEMA and raw["import_complete"] is True
            and type(raw["input_bytes"]) is int and raw["input_bytes"] == len(original_bytes)
            and raw["input_sha256"] == original["sha256"], "raw LLVM metadata source/header/completion mismatch")
    exact_keys(raw["parser"], ["version", "sha256"], "raw LLVM metadata parser")
    version = raw["parser"]["version"]
    require(isinstance(version, list) and all(type(x) is int for x in version) and version == [22, 1, 6]
            and raw["parser"]["sha256"] == parser["sha256"]
            and isinstance(provenance.get("importer_version"), str)
            and provenance["importer_version"].endswith("; LLVM 22.1.6; library-sha256=" + parser["sha256"]),
            "raw LLVM metadata parser differs from selected library/module")
    require(exact_json(raw["graph_source"]) == exact_json(graph), "raw LLVM metadata graph differs from canonical module")
    expected = {}
    if graph is not None:
        tuples = {node["id"]: node for node in graph["nodes"] if node["kind"] == "tuple"}
        for binding in graph["alias_bindings"]:
            node = tuples.get(binding["node"])
            require(node is not None and node["metadata_kind"] == 4
                    and binding["alias_id"] not in expected, "invalid raw canonical tuple binding")
            expected[binding["alias_id"]] = node["storage"]
    else:
        require(exact_json(raw["alias_nodes"]) == exact_json(provenance.get("noalias_metadata_source", [])),
                "raw metadata differs from legacy embedded printer evidence")
        for table in ["domains", "scopes", "lists"]:
            for node in module.get("noalias_metadata", {}).get(table, []):
                require(node["id"] not in expected, "duplicate legacy metadata tuple identity")
                expected[node["id"]] = node["storage"]
    aliases = raw["alias_nodes"]
    require(isinstance(aliases, list) and len(aliases) == len(expected), "raw LLVM metadata tuple inventory mismatch")
    seen = set()
    for source in aliases:
        exact_keys(source, ["id", "metadata_kind", "printer_bytes", "printer_sha256"], "raw LLVM metadata tuple")
        alias = source["id"]
        require(type(alias) is int and alias >= 0 and alias in expected and alias not in seen
                and type(source["metadata_kind"]) is int and source["metadata_kind"] == 4,
                "raw LLVM metadata alias/kind/duplicate mismatch")
        seen.add(alias)
        printer = source["printer_bytes"]
        require(isinstance(printer, list) and all(type(byte) is int and 0 <= byte <= 255 for byte in printer),
                "raw LLVM metadata printer must contain exact bytes")
        printer = bytes(printer)
        require(source["printer_sha256"] == hashlib.sha256(printer).hexdigest(), "raw LLVM metadata printer SHA mismatch")
        label, separator, body = printer.partition(b" = ")
        require(separator and (re.fullmatch(rb"![0-9]+", label) or re.fullmatch(rb"<0x[0-9a-fA-F]+>", label)),
                "raw LLVM metadata printer header mismatch")
        storage = expected[alias]
        require(storage in {"uniqued", "distinct"} and body.startswith(b"!{" if storage == "uniqued" else b"distinct !{"),
                "raw LLVM metadata storage classification mismatch")
    return {"path": str(path), "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "validated": True, "schema": raw["schema"], "input_sha256": raw["input_sha256"],
            "input_bytes": raw["input_bytes"], "parser": raw["parser"], "tuple_count": len(aliases),
            "canonical_graph_source": graph is not None,
            "scope": "raw diagnostics separately bound; complete canonical module comparison remains exact"}


class Runner:
    def __init__(self, profile, toolchain, output):
        self.profile = validate_profile(profile)
        required = {"schema", "tools", "environment"}
        require(isinstance(toolchain, dict) and required <= set(toolchain) <= required | {"clang_targets"},
                "toolchain fields differ")
        self.clang_targets = toolchain.get("clang_targets", {})
        require(isinstance(self.clang_targets, dict)
                and self.clang_targets.keys() <= {t["id"] for t in profile["targets"]},
                "unknown cross frontend target")
        require(toolchain["schema"] == TOOL_SCHEMA and isinstance(toolchain["tools"], dict), "unsupported pinned toolchain")
        self.tools = {name: checked(pin) for name, pin in toolchain["tools"].items()}
        require({"olangc", "ocorec", "llvm_library", "inventory_helper"} <= set(self.tools), "missing required actual compiler/parser/inventory tools")
        sibling = Path(self.tools["olangc"]["path"]).parent / "ocorec"
        require(artifact(sibling)["sha256"] == self.tools["ocorec"]["sha256"], "olangc uses its sibling ocorec; selected compiler bytes differ")
        self.sibling = artifact(sibling)
        self.python = artifact(sys.executable)
        require(isinstance(toolchain["environment"], dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in toolchain["environment"].items()), "invalid explicit tool environment")
        require("OCORE_CLANG_TARGET_FLAGS" not in toolchain["environment"],
                "declare per-target Clang flags through clang_targets")
        self.environment = dict(os.environ, **toolchain["environment"])
        self.environment.pop("OCORE_CLANG_TARGET_FLAGS", None)
        self.output = Path(output).resolve()
        source = Path(profile["implementation"]["source_checkout"]).resolve()
        recipe = Path(profile["implementation"]["recipe"]["path"]).resolve()
        require(not self.output.exists() and self.output != source and source not in self.output.parents and self.output != recipe, "output must be a new directory outside original source/recipe")
        self.output.mkdir(parents=True)
        self.record = {"schema": "ocore-original-runtime-acceptance-result-v1", "name": profile["name"], "status": "RED", "complete": False,
                       "runtime_accepted": False, "runtime_complete": False, "native_execution_qualified": False,
                       "started_epoch": time.time(), "targets": [], "commands": [], "tools_before": self.tools,
                       "actual_olangc_sibling_ocorec": self.sibling, "capture_verifier_python_before": self.python, "environment_sha256": hashlib.sha256(json.dumps(toolchain["environment"], sort_keys=True).encode()).hexdigest(),
                       "scope": "actual original-source pipeline and independent unit diagnostics; no complete-artifact or engine qualification inferred from module/object checks"}
        self.save()
        pin = self.tools["inventory_helper"]
        spec = importlib.util.spec_from_file_location("ocore_acceptance_inventory_" + pin["sha256"], pin["path"])
        self.inventory = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.inventory)
        self.reader = None

    checked_isa_pin = staticmethod(checked)
    read_isa_buffer = staticmethod(pinned_isa_buffer)
    isa_artifact = staticmethod(artifact)

    def isa_environment_sha256(self):
        return hashlib.sha256(json.dumps(self.environment, sort_keys=True).encode()).hexdigest()

    def dynamic_isa_coverage(self):
        path = Path(__file__).with_name("dynamic_isa.py")
        pin, source = pinned_isa_buffer(artifact(path))
        self.record.setdefault("isa_inputs_before", {})[pin["path"]] = pin
        checker_pin = artifact(__file__)
        self.record["isa_inputs_before"][checker_pin["path"]] = checker_pin
        for key in ["profile", "toolchain"]:
            if key in self.record:
                selected = checked(self.record[key])
                self.record["isa_inputs_before"][selected["path"]] = selected
        spec = importlib.util.spec_from_file_location("ocore_dynamic_isa_" + pin["sha256"], pin["path"])
        module = importlib.util.module_from_spec(spec)
        exec(compile(source, str(path), "exec"), module.__dict__)
        summary = module.evaluate(self)
        if not summary["catalog_observed"]:
            raise Unverified("actual selected compiler catalog is unavailable; original-unit work continues")
        require(summary["status"] == "PREREQUISITES_PRESENT",
                "dynamic ISA/profile/runner/reference/pairwise prerequisites are incomplete; see isa_coverage")
        return {"scope": "actual catalog and declared prerequisites only; no runtime semantic qualification",
                "catalog": summary["catalog"], "required_isa_ids": summary["required_isa_ids"],
                "semantic_equivalence_qualified": False}

    def save(self):
        # A full disk during a later stage must leave the last checkpoint readable.
        with tempfile.NamedTemporaryFile(dir=self.output, delete=False, mode="w",
                                         encoding="utf-8") as stream:
            pending = Path(stream.name)
            try:
                stream.write(json.dumps(self.record, indent=2) + "\n")
                stream.close()
                pending.replace(self.output / "report.json")
            finally:
                pending.unlink(missing_ok=True)

    def command(self, argv, directory, label, timeout=None, *, clang_flags=None):
        directory.mkdir(parents=True, exist_ok=True)
        stdout, stderr = directory / (label + ".stdout"), directory / (label + ".stderr")
        row = {"argv": list(map(str, argv)), "cwd": str(directory), "started_epoch": time.time()}
        environment = self.environment
        if clang_flags is not None:
            row["clang_target_flags"] = clang_flags
            environment = dict(environment, OCORE_CLANG_TARGET_FLAGS=json.dumps(clang_flags))
        self.record["commands"].append(row)
        self.save()
        with stdout.open("wb") as out, stderr.open("wb") as err:
            process = subprocess.Popen(list(map(str, argv)), cwd=directory, env=environment, stdout=out, stderr=err)
            row["pid_in_launcher_namespace"] = process.pid
            try:
                self.save()
            except OSError as error:
                # Keep supervising a child already started, including its
                # timeout, before propagating a failed PID checkpoint.
                checkpoint_error = error
            else:
                checkpoint_error = None
            try:
                row["exit_code"] = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                row["timed_out"] = True
                process.terminate()
                try:
                    row["exit_code"] = process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    row["exit_code"] = process.wait()

        row.update(stdout=artifact(stdout), stderr=artifact(stderr), finished_epoch=time.time())
        if checkpoint_error is not None:
            raise checkpoint_error
        self.save()
        return row

    def stage(self, target, name, operation):
        row = {"name": name, "status": "RED"}
        target["stages"].append(row)
        self.save()
        try:
            row["evidence"] = operation()
            row["status"] = "GREEN"
        except Unverified as error:
            row.update(status="UNVERIFIED", error_type=type(error).__name__, diagnostic=str(error))
        except Exception as error:
            row.update(error_type=type(error).__name__, diagnostic=str(error))
        self.save()
        return row

    def source_identity(self):
        impl = self.profile["implementation"]
        source = Path(impl["source_checkout"]).resolve(strict=True)
        def git(*args):
            return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()
        require(git("rev-parse", "HEAD") == impl["revision"], "original source revision differs")
        require(not git("status", "--porcelain", "--untracked-files=all"), "original source checkout is not clean")
        recipe = checked(impl["recipe"])
        definition = json.loads(Path(recipe["path"]).read_text())
        require(definition.get("schema") == "ocore-runtime-recipe-v1", "not an original-source recipe")
        require(definition["source"]["revision"] == impl["revision"] and definition["source"]["url"] == impl["upstream_url"], "source/recipe upstream pin differs")
        require(any(step["name"] == impl["build_step"] for step in definition["commands"]), "original build step absent")
        require(definition.get("coverage", {}).get("require_full_unit_inventory") is True, "recipe does not require full original build inventory")
        return {"source": str(source), "revision": impl["revision"], "tree": git("rev-parse", "HEAD^{tree}"), "origin": git("remote", "get-url", "origin"), "recipe": recipe}

    def metadata_diagnostics_capability(self, directory):
        # The unit-only CLI intentionally uses __new__; initialize lazily.
        compiler = checked(self.tools["ocorec"])
        cached = getattr(self, "_metadata_diagnostics_capability", None)
        if cached is not None:
            require(cached["compiler"] == compiler, "metadata diagnostic compiler changed after discovery")
            return cached
        command = self.command([compiler["path"], "--help"], directory, "metadata-diagnostics-help")
        stdout = checked(command["stdout"])
        supported = command["exit_code"] == 0 and RAW_METADATA_OPTION in Path(stdout["path"]).read_text(errors="replace").split()
        require(checked(compiler) == compiler, "metadata diagnostic compiler changed during help discovery")
        cached = {"compiler": compiler, "command": command, "supported": supported,
                  "scope": "dispatch capability only; not module admission or semantic qualification"}
        self._metadata_diagnostics_capability = cached
        return cached

    def readmit_unit(self, original_unit, claimed_record, target, directory, *, snapshot=None):
        """Re-import original bytes; neither hashes nor symbol lists prove a body."""
        claimed = checked({key: claimed_record[key] for key in ("path", "sha256", "bytes") if key in claimed_record})
        module = json.loads(Path(claimed["path"]).read_text())
        check_target(module, target["native_target"])
        inputs = original_ir(original_unit, module["provenance"]["input_sha256"])
        source = consumed = inputs[0]
        if snapshot is not None:
            source, consumed = snapshot["original_llvm"], snapshot["consumed_llvm"]
            require(source in inputs and checked(consumed) == dict(source, path=consumed["path"]),
                    "held LLVM input does not match the original module provenance")
        claimed_receipt = directory / "claimed-verification.json"
        verified = self.command([self.tools["ocorec"]["path"], claimed["path"], "--input-kind", "native-ir", "--verify-native", "--receipt", claimed_receipt], directory, "verify-claimed")
        require(verified["exit_code"] == 0, "claimed module failed actual native verification")
        result = json.loads(claimed_receipt.read_text())
        require(result.get("verified") is True and result.get("module_sha256") == claimed["sha256"], "claimed verification is not bound to exact bytes")
        canonical = directory / "claimed-canonical.native-ir.json"
        normalized = self.command([self.tools["ocorec"]["path"], claimed["path"], "--input-kind", "native-ir", "--emit", "mir", "--target", target["target"], "-o", canonical], directory, "canonicalize-claimed")
        require(normalized["exit_code"] == 0 and canonical.is_file(), "actual typed NativeModule canonicalization failed")
        canonical_module = json.loads(canonical.read_text())
        if self.reader is None:
            self.reader = self.inventory.Reader(self.tools["llvm_library"]["path"], self.tools["llvm_library"]["sha256"])
        original = self.reader.read(source["path"])
        proof = self.inventory.check_inventory(original, canonical_module)
        for filename, value in (("original.json", original), ("preservation.json", proof)):
            (directory / filename).write_text(json.dumps(value, indent=2) + "\n")
        fresh = directory / "fresh-original.native-ir.json"
        capability = Runner.metadata_diagnostics_capability(self, directory)
        diagnostics = directory / "fresh-original.llvm-metadata-diagnostics.json" if capability["supported"] else None
        diagnostic_receipt = directory / "llvm-metadata-diagnostics.receipt.json"
        argv = [self.tools["ocorec"]["path"], consumed["path"], "--input-kind", "llvm-ir", "--emit", "mir", "--target", target["target"], "--llvm-library", self.tools["llvm_library"]["path"], "--llvm-sha256", self.tools["llvm_library"]["sha256"], "-o", fresh]
        for flag, value in target["import_profiles"].items():
            argv += [flag, value]
        if diagnostics is not None:
            argv += [RAW_METADATA_OPTION, diagnostics]
        try:
            imported = self.command(argv, directory, "import-original")
        finally:
            raw_record = retained_metadata_diagnostics(diagnostics) if diagnostics is not None else {"validated": False, "requested": False}
            diagnostic_receipt.write_text(json.dumps({"capability": capability, "diagnostics": raw_record}, indent=2) + "\n")
        require(imported["exit_code"] == 0 and fresh.is_file(), "fresh import of exact original LLVM unit failed")
        fresh_module = json.loads(fresh.read_text())
        check_target(fresh_module, target["native_target"])
        raw_record = validate_metadata_diagnostics(diagnostics, fresh_module, source, self.tools["llvm_library"])
        diagnostic_receipt.write_text(json.dumps({"capability": capability, "diagnostics": raw_record}, indent=2) + "\n")
        # The selected compiler parses/verifies/serializes the claimed NativeModule.
        # Compare every typed field, including provenance. No field is hand-erased.
        encode = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()
        same = encode(canonical_module) == encode(fresh_module)
        admission_path = directory / "readmission.json"
        admission = {"schema": "ocore-original-unit-body-readmission-v1", "method": "fresh selected O-core import and complete typed NativeModule identity; not a formal compiler-correctness proof", "original_inputs": inputs, "claimed_module": claimed, "claimed_verification": artifact(claimed_receipt), "claimed_typed_canonical": artifact(canonical), "fresh_module": artifact(fresh), "fresh_import_command": imported, "same_typed_module": same, "canonicalization": "actual selected NativeModule parse/verify/serialization; all resulting fields compared", "compiler": self.tools["ocorec"], "parser": self.tools["llvm_library"], "runtime_accepted": False}
        admission["metadata_diagnostics"] = raw_record
        if snapshot is not None:
            admission["import_snapshot"] = snapshot
        admission["metadata_diagnostic_receipt"] = artifact(diagnostic_receipt)
        admission_path.write_text(json.dumps(admission, indent=2) + "\n")
        require(same, "fresh original LLVM import does not match claimed typed NativeModule")
        fresh_pin = artifact(fresh)
        verification = directory / "verification.json"
        verified = self.command([self.tools["ocorec"]["path"], fresh, "--input-kind", "native-ir", "--verify-native", "--receipt", verification], directory, "verify-fresh")
        require(verified["exit_code"] == 0 and verification.is_file(), "fresh regenerated NativeModule verification failed")
        result = json.loads(verification.read_text())
        require(result.get("verified") is True and result.get("module_sha256") == fresh_pin["sha256"], "regenerated verification is not bound to exact bytes")
        obj = directory / "diagnostic.o"
        emitted = self.command([self.tools["ocorec"]["path"], fresh, "--input-kind", "native-ir", "--emit", "obj", "--target", target["target"], "-o", obj], directory, "emit-fresh")
        require(emitted["exit_code"] == 0 and obj.is_file(), "fresh owned diagnostic object emission failed")
        object_identity = check_diagnostic_object(obj, target)
        require(checked(claimed) == claimed and artifact(fresh) == fresh_pin and all(checked(item) == item for item in inputs), "unit inputs/regenerated bytes changed during readmission")
        object_pin = {key: object_identity[key] for key in ("path", "bytes", "sha256")}
        result = {"status": "GREEN", "original_inputs": inputs, "claimed_module": claimed, "module": fresh_pin, "original_ir_readmission": artifact(admission_path), "source_inventory": artifact(directory / "original.json"), "preservation": artifact(directory / "preservation.json"), "claimed_verification": artifact(claimed_receipt), "verification": artifact(verification), "fresh_owned_diagnostic_object": object_pin, "diagnostic_object_profile": object_identity, "complete_olangc_artifact": False}
        result["metadata_diagnostics"] = raw_record
        if snapshot is not None:
            for field in ("consumed_llvm", "compiler", "verification"):
                checked(snapshot[field])
            result["import_snapshot"] = snapshot
        result["metadata_diagnostic_receipt"] = artifact(diagnostic_receipt)
        if raw_record.get("validated") is True:
            require(checked({key: raw_record[key] for key in ("path", "bytes", "sha256")})
                    == {key: raw_record[key] for key in ("path", "bytes", "sha256")}, "raw diagnostics changed during readmission")
        # This final check binds the returned pin to the exact validated ELF stream.
        # Prepare all other receipt identities first; do not reopen the object later.
        require(checked(object_pin) == object_pin,
                "diagnostic object changed after ELF profile validation")
        return result

    def run_target(self, target):
        path = self.output / hashlib.sha256(target["id"].encode()).hexdigest()
        path.mkdir()
        result = {"id": target["id"], "requested_target": target["target"], "status": "RED", "stages": [], "units": []}
        self.record["targets"].append(result)
        identity = self.stage(result, "pinned_source_and_recipe_identity", self.source_identity)
        identity["scope"] = "Selected local source revision and recipe metadata only; no build execution."
        source_command = None
        clang_flags = None
        output_kind = lowering_kind(self.profile)
        generated = path / "source-product"
        capture_path = generated / "capture/report.json"
        coverage_path = generated / "lowered/coverage.json"
        source_path = generated / "source-recipe.json"
        def source_pipeline():
            nonlocal source_command, clang_flags
            require(identity["status"] == "GREEN", "original source identity failed")
            # An incomplete coverage matrix does not suppress source work. A
            # changed selected executable must not be invoked as a trusted tool.
            for role in ["olangc", "ocorec"]:
                checked(self.tools[role])
            argv = source_argv(self.profile["implementation"], target, self.tools, generated, output_kind)
            if target["id"] in self.clang_targets:
                clang_flags = clang_target_flags(target, self.clang_targets[target["id"]])
                require("lld" in self.tools, "cross build requires pinned lld")
                linker = shutil.which("ld.lld", path=self.environment.get("PATH"))
                require(linker and artifact(linker) == checked(self.tools["lld"]),
                        "selected ld.lld differs from pin")
            source_command = self.command(argv, path, "source-pipeline", clang_flags=clang_flags)
            require(source_path.is_file(), "actual olangc produced no source-recipe receipt")
            source_receipt = json.loads(source_path.read_text())
            result["source_receipt"] = artifact(source_path)
            for key, item in [("capture", capture_path), ("lowering", coverage_path)]:
                if item.is_file():
                    result[key] = artifact(item)
            require(source_command["exit_code"] == 0 and source_receipt.get("success") is True, "actual original-source pipeline is incomplete: " + str(source_receipt.get("error", "see retained compiler diagnostics")))
            raise Unverified("source command exited successfully; receipt flags do not prove frontend/import/verification activity")
        self.stage(result, "olangc_owned_source_pipeline", source_pipeline)
        capture = json.loads(capture_path.read_text()) if capture_path.is_file() else {}
        coverage = json.loads(coverage_path.read_text()) if coverage_path.is_file() else {}
        source_receipt = json.loads(source_path.read_text()) if source_path.is_file() else {}
        recipe_pin = checked(self.profile["implementation"]["recipe"])
        recipe = json.loads(Path(recipe_pin["path"]).read_text())
        finalized_inventory = None
        def source_admission():
            nonlocal finalized_inventory
            if "capture_verifier" not in self.tools:
                raise Unverified("independently pinned trusted capture_verifier is required; receipt booleans are not admission")
            require(capture_path.is_file(), "no captured original-source report to reconstruct")
            verifier = checked(self.tools["capture_verifier"])
            report_pin = artifact(capture_path)
            receipt_path = path / "independent-capture" / "verification.json"
            command = self.command([self.python["path"], "-I", verifier["path"], "verify-report", report_pin["path"], "--receipt", receipt_path], receipt_path.parent, "verify-capture")
            require(command["exit_code"] == 0 and receipt_path.is_file(), "trusted capture-worker reconstruction failed; see retained verify-capture diagnostics")
            require(artifact(capture_path) == report_pin and checked(verifier) == verifier, "capture report/verifier changed during replay")
            expected_inventory = (generated / "build" / target["unit_inventory"]).resolve()
            require((generated / "build").resolve() in expected_inventory.parents, "finalized inventory escapes source build")
            receipt = json.loads(receipt_path.read_text())
            finalized_inventory = check_capture_replay(receipt, report_pin, capture, recipe, recipe_pin,
                                                       self.profile["implementation"]["source_checkout"], expected_inventory, verifier)
            return {"verification": artifact(receipt_path), "report": report_pin, "command": command, "capture_verifier": verifier,
                    "inventory": checked(receipt["inventory"]), "scope": receipt["scope"],
                    "dependency_closure_complete": False, "runtime_complete": False, "native_execution_qualified": False}
        admission = self.stage(result, "independent_capture_admission", source_admission)
        def original_build():
            require(identity["status"] == "GREEN", "original source identity failed")
            return check_original_build(self.profile["implementation"], target, self.tools, generated,
                                        source_command, result.get("source_receipt"), capture, admission, clang_flags,
                                        output_kind=output_kind)
        build = self.stage(result, "original_source_and_build", original_build)
        result["original_recipe_required_rules"] = recipe.get("coverage", {}).get("required_units", [])
        unit_maps = None
        if isinstance(capture.get("lowering_unit_ids"), list) and capture["lowering_unit_ids"]:
            unit_maps = ({row["id"]: row for row in capture.get("units", []) if isinstance(row, dict) and isinstance(row.get("id"), str)},
                         {row["id"]: row for row in coverage.get("units", []) if isinstance(row, dict) and isinstance(row.get("id"), str)})
        def selected_inventory():
            nonlocal unit_maps
            check_recipe_partition(recipe, capture, finalized_inventory)
            unit_maps = check_selected_units(capture, coverage)
            if admission["status"] != "GREEN":
                raise Unverified("selected-list equality is not independently reconstructed original-recipe/journal admission")
            require(coverage.get("schema") == "ocore-runtime-lowering-v1"
                    and coverage["requested_target"] == target["target"]
                    and coverage["output_kind"] == output_kind
                    and coverage["capture_report"] == result["capture"]["path"]
                    and coverage["capture_sha256"] == result["capture"]["sha256"]
                    and checked(result["capture"]) == result["capture"],
                    "native unit selection is not bound to the requested target and admitted capture")
            return {"required_units": len(capture["lowering_unit_ids"]), "capture": artifact(capture_path)}
        selection = self.stage(result, "complete_original_unit_selection", selected_inventory)
        if unit_maps is not None:
            originals, native = unit_maps
            indices = {unit["id"]: index for index, unit in enumerate(capture.get("units", []))
                       if isinstance(unit, dict) and isinstance(unit.get("id"), str)}
            actions = {}
            for action in capture.get("invocations", []):
                if isinstance(action, dict) and isinstance(action.get("units"), list):
                    for child in action["units"]:
                        if isinstance(child, dict) and isinstance(child.get("id"), str):
                            key = child["id"]
                            actions[key] = None if key in actions else action
            for unit_id in capture["lowering_unit_ids"]:
                unit = {"id": unit_id, "status": "RED"}
                result["units"].append(unit)
                directory = path / "independent" / hashlib.sha256(unit_id.encode()).hexdigest()
                directory.mkdir(parents=True)
                try:
                    require(unit_id in native and unit_id in originals, "required unit is absent from original or native records")
                    row = native[unit_id]
                    check_lowering_result(row)
                    snapshot = None
                    if "source_action_contract" in row or coverage.get("schema") == "ocore-runtime-lowering-v1":
                        snapshot = import_snapshot(generated, result["capture"], originals[unit_id],
                                                   indices[unit_id], actions.get(unit_id), row, coverage, self.sibling,
                                                   target, self.tools["llvm_library"])
                    admitted = self.readmit_unit(originals[unit_id], row["module"], target, directory, snapshot=snapshot)
                    record_readmission(unit, row, admitted)
                except Exception as error:
                    unit.update(error_type=type(error).__name__, diagnostic=str(error))
                self.save()
        observed_rules = {row.get("id") for row in capture.get("required_units", []) if isinstance(row, dict)}
        for rule in recipe.get("coverage", {}).get("required_units", []):
            if rule.get("id") not in observed_rules:
                result["units"].append({"id": "missing-original-rule:" + str(rule.get("id")), "status": "RED", "diagnostic": "original recipe requires this implementation even though capture omitted it"})
        archive_stage = None
        if any(event.get("kind") in ("archive", "archive-index") for event in capture.get("invocations", [])):
            def archive_evidence():
                require(build["status"] == "GREEN" and admission["status"] == "GREEN",
                        "archive membership needs independently admitted build evidence")
                pin = self.record.setdefault("isa_inputs_before", {}).setdefault(
                    str(OBJECT_ROUTING), artifact(OBJECT_ROUTING))
                checked(admission["evidence"]["inventory"])
                checked(result["capture"])
                return check_reference_archives(capture, finalized_inventory, target,
                                                generated / "build", self.tools, pin)
            archive_stage = self.stage(result, "original_archive_membership", archive_evidence)
        def original_program_graph():
            check_recipe_partition(recipe, capture, finalized_inventory)
            declared = check_program_graph(capture, target["programs"])
            result["declared_program_graph_coverage"] = declared
            if admission["status"] != "GREEN":
                raise Unverified("declared graph coverage is not independent reconstruction of actual original native build/link journal")
            context = None
            if archive_stage is not None:
                if archive_stage["status"] != "GREEN":
                    raise Unverified("source archive construction has not been verified")
                def observe_original(link, unit, argv):
                    folder = path / "independent" / hashlib.sha256(unit.encode()).hexdigest()
                    return self.command(argv, folder, "original-symbols-" + link)
                context = (self.record["isa_inputs_before"][str(OBJECT_ROUTING)], target, self.tools, observe_original)
            return reference_link_inputs(capture, target["programs"], finalized_inventory,
                                         generated / "build", archive_context=context)
        links = self.stage(result, "observed_reference_link_inputs", original_program_graph)
        def output_roles():
            if any(stage["status"] != "GREEN" for stage in (admission, build, links)):
                raise Unverified("original output roles need admitted build and reference link evidence")
            checked(result["capture"])
            checked(admission["evidence"]["inventory"])
            pin = self.record.setdefault("isa_inputs_before", {}).setdefault(
                str(OBJECT_ROUTING), artifact(OBJECT_ROUTING))
            checker = routing_checker(pin)
            archives = archive_stage["evidence"]["archives"] if archive_stage is not None else []
            return checker.reference_output_roles(
                capture, target, build["evidence"]["reference_outputs"], links["evidence"], archives, self.tools,
                declared_program_units(capture, target["programs"]), read_pin=pinned_isa_buffer,
                check_object=check_diagnostic_object)
        roles = self.stage(result, "observed_reference_output_roles", output_roles)
        def dynamic_inputs():
            if roles["status"] != "GREEN":
                raise Unverified("missing independently reconstructed reference inputs and output roles")
            if not any(p["kind"] == "program" for p in roles["evidence"]["programs"]):
                raise Unverified("no original executable for dynamic dependency inspection")
            checked(result["capture"])
            checker = routing_checker(self.record["isa_inputs_before"][str(OBJECT_ROUTING)])
            return checker.reference_dynamic_inputs(capture, target, roles["evidence"], read_pin=pinned_isa_buffer)
        dependencies = self.stage(result, "observed_reference_dynamic_inputs", dynamic_inputs)
        def archive_inputs():
            if roles["status"] != "GREEN":
                raise Unverified("external archive inputs require the original reference output roles")
            if not any(p["kind"] == "program" for p in roles["evidence"]["programs"]):
                raise Unverified("no executable for external archive inspection")
            checked(result["capture"])
            checker = routing_checker(self.record["isa_inputs_before"][str(OBJECT_ROUTING)])
            def inspect(linker, label, payload):
                key = hashlib.sha256(exact_json([linker, label])).hexdigest()
                folder = path / "independent" / "archive-inputs" / key
                folder.mkdir(parents=True)
                original = folder / "original.o"
                original.write_bytes(payload)
                header = check_diagnostic_object(original, target)
                tool = checked(self.tools[target["frontend_tools"]["--native-runtime-llvm-nm"]])
                argv = [tool["path"], "--extern-only", "--no-demangle", "--format=posix", str(original)]
                command = self.command(argv, folder, "symbols")
                require(command["argv"] == argv and type(command["exit_code"]) is int
                        and command["exit_code"] == 0 and not command.get("timed_out")
                        and checked(command["stderr"])["bytes"] == 0,
                        "original external archive symbol inspection failed")
                defined, undefined = checker.original_symbols(pinned_isa_buffer(command["stdout"])[1])
                require(header == check_diagnostic_object(original, target) and tool == checked(tool),
                        "archive object or symbol reader changed")
                return dict(object=header, llvm_nm=tool, stdout=command["stdout"], stderr=command["stderr"],
                            defined=sorted(defined), undefined=sorted(undefined))
            return checker.reference_archive_inputs(capture, target, links["evidence"], roles["evidence"],
                                                    self.tools, read_pin=pinned_isa_buffer, inspect=inspect)
        extracted = self.stage(result, "observed_reference_archive_inputs", archive_inputs)
        def complete_program_graph():
            if dependencies["status"] != "GREEN" or extracted["status"] != "GREEN":
                raise Unverified("missing original dynamic or archive input evidence")
            raise Unverified("matching captured SONAMEs does not establish loader selection or provider closure")
        self.stage(result, "original_program_graph", complete_program_graph)
        def original_bodies():
            require(selection["status"] == "GREEN", "missing admitted original unit selection")
            checked(selection["evidence"]["capture"])
            checked(result["lowering"])
            checked(admission["evidence"]["inventory"])
            return checked_original_bodies(selection, result["units"], capture["lowering_unit_ids"])
        bodies = self.stage(result, "independently_verified_original_bodies", original_bodies)
        def all_units():
            checked_units = checked_complete_units(selection, result["units"])
            require(bodies["status"] == "GREEN", "missing independently verified original bodies")
            return checked_units
        independent = self.stage(result, "all_original_units_independently_checked", all_units)
        if output_kind == "obj":
            def original_objects():
                if any(stage["status"] != "GREEN" for stage in (build, links, independent)):
                    raise Unverified("object routing needs admitted build, reference link and all original units")
                checker_pin = self.record.setdefault("isa_inputs_before", {}).setdefault(
                    str(OBJECT_ROUTING), artifact(OBJECT_ROUTING))
                return check_object_routing(generated, target, result, links["evidence"], self.tools,
                                            self.record["commands"], checker_pin)
            routing = self.stage(result, "ordered_olangc_object_inputs", original_objects)

            def inspect_symbols():
                if routing["status"] != "GREEN":
                    raise Unverified("missing original object routes")
                def observe(name, argv):
                    folder = path / "independent" / hashlib.sha256(name.encode()).hexdigest()
                    return self.command(argv, folder, "emitted-symbols")
                return object_symbols(routing["evidence"], coverage, target, self.tools, observe)
            self.stage(result, "emitted_object_symbol_inventory", inspect_symbols)

        def providers():
            for pin in target["provider_profiles"]:
                checked(pin)
            require(not target["provider_profiles"], "required provider source profiles must be run and composed by olangc; supplied packages are not accepted")
            require(result["units"] and all(unit["status"] == "GREEN" for unit in result["units"]), "provider closure cannot ignore failed or missing original implementation units")
            require(coverage.get("native_module_dependency_closure_complete") is True and coverage.get("symbol_closure_complete") is True, "original implementation/provider native symbol closure is incomplete")
            raise Unverified("provider/native symbol closure must be reconstructed from verified modules and actual artifact references; asserted closure booleans are not proof")
        self.stage(result, "original_provider_and_native_symbol_closure", providers)
        self.stage(result, "complete_olangc_artifact", lambda: complete_artifact_gate(source_receipt, coverage))
        def unmet(message):
            raise Unmet(message)
        self.stage(result, "resources_and_reference_vs_owned_behavior", lambda: unmet("requires an admitted complete olangc artifact, explicit resource bindings, and complete unchanged upstream behavior; original reference build executables are not owned products"))
        for gate in ["compiler_output_routing", "jit_generation", "jit_publication", "jit_invalidation"]:
            if self.profile["requirements"][gate]:
                self.stage(result, gate, lambda gate=gate: unmet("required " + gate + " needs its distinct actual olangc generated-code/artifact path"))
        self.stage(result, "original_sources_unchanged", lambda: self.same_source(identity))
        result["status"] = "GREEN" if result["stages"] and all(row["status"] == "GREEN" for row in result["stages"]) else "RED"
        self.save()

    def same_source(self, before):
        require(before["status"] == "GREEN", "original source identity was not admitted")
        after = self.source_identity()
        require(after == before["evidence"], "original source/recipe identity changed")
        return after

    def run(self):
        self.record["global_stages"] = []
        global_result = {"stages": self.record["global_stages"]}
        stage = self.stage(global_result, "dynamic_isa_coverage_prerequisites", self.dynamic_isa_coverage)
        stage["scope"] = "actual selected compiler catalog and declared prerequisites; never execution or functional identity"
        self.save()
        # Global omissions never suppress the independent diagnostics of declared units.
        for target in self.profile["targets"]:
            try:
                self.run_target(target)
            except Exception as error:
                self.record.setdefault("failures", []).append({"target": target["id"], "error_type": type(error).__name__, "diagnostic": str(error)})
                self.save()
        self.record["tools_after"] = {name: artifact(pin["path"]) for name, pin in self.tools.items()}
        self.record["capture_verifier_python_after"] = artifact(self.python["path"])
        self.record["tools_stable"] = self.record["capture_verifier_python_after"] == self.python and self.record["tools_before"] == self.record["tools_after"] and artifact(self.sibling["path"]) == self.sibling
        self.record["isa_inputs_after"] = {}
        for path, before in self.record.get("isa_inputs_before", {}).items():
            try:
                self.record["isa_inputs_after"][path] = artifact(path)
            except Exception as error:
                self.record["isa_inputs_after"][path] = {"error_type": type(error).__name__, "diagnostic": str(error)}
        self.record["isa_inputs_stable"] = not self.record.get("isa_input_failures") and self.record.get("isa_inputs_before", {}) == self.record["isa_inputs_after"]
        self.record["all_isa_identity_qualified"] = False
        self.record["semantic_equivalence_qualified"] = False
        self.record.update(stage="complete", finished_epoch=time.time())
        good = (self.record["isa_inputs_stable"] and all(row["status"] == "GREEN" for row in self.record["global_stages"]) and self.record.get("isa_coverage", {}).get("semantic_equivalence_qualified") is True) and self.record["tools_stable"] and not self.record.get("failures") and len(self.record["targets"]) == len(self.profile["targets"]) and all(row["status"] == "GREEN" for row in self.record["targets"])
        self.record.update(status="GREEN" if good else "RED", complete=good, runtime_accepted=good)
        self.save()
        return 0 if good else 1


def unit_readmission_cli(arguments):
    """Diagnostic entry: successful unit identity never accepts a runtime."""
    parser = argparse.ArgumentParser(
        prog="o runtime-check readmit-unit",
        description="Re-import one pinned LLVM unit and compare its complete typed body. "
                    "This diagnostic cannot establish runtime acceptance.")
    parser.add_argument("request", type=Path, help="trusted JSON request with original LLVM and claimed module pins")
    parser.add_argument("--tools", type=Path, required=True, help="trusted compiler, LLVM library and inventory helper manifest")
    parser.add_argument("--output", type=Path, required=True, help="new directory for report.json and diagnostic outputs")
    parser.add_argument("--json", action="store_true", help="print a compact diagnostic summary and the saved report identity")
    args = parser.parse_args(arguments)
    try:
        summary = run_unit_readmission(args)
    except Exception as error:
        summary = {"status": "UNQUALIFIED_RUNTIME", "runtime_accepted": False, "diagnostic_status": "FAIL",
                   "error_type": type(error).__name__, "diagnostic": str(error)}
    passed = summary["diagnostic_status"] == "PASS"
    stream = sys.stdout if passed or "report" in summary else sys.stderr
    if args.json:
        print(json.dumps(summary), file=stream)
    else:
        # Names, paths and child diagnostics can contain terminal controls.
        print("Unit comparison", summary["diagnostic_status"], file=stream)
        if "unit_id" in summary:
            print("Unit", json.dumps(summary["unit_id"]), file=stream)
        if "diagnostic" in summary:
            print("Reason", json.dumps(summary["diagnostic"]), file=stream)
        if "report" in summary:
            print("Report", json.dumps(summary["report"]["path"]), file=stream)
        print("Runtime remains unqualified.", file=stream)
    return 0 if passed else 1


def run_unit_readmission(args):
    request_pin, request_data = pinned_isa_buffer(artifact(args.request))
    tools_pin, tools_data = pinned_isa_buffer(artifact(args.tools))
    request = unique_json(request_data, "unit request")
    exact_keys(request, ["schema", "unit_id", "original_unit", "claimed_module", "target"], "unit readmission request")
    require(request["schema"] == "ocore-original-unit-readmission-request-v1" and isinstance(request["unit_id"], str), "unsupported unit diagnostic request")
    target = request["target"]
    exact_keys(target, ["target", "native_target", "import_profiles"], "unit target")
    require(isinstance(target["target"], str) and isinstance(target["native_target"], dict), "explicit target profile required")
    validate_import_profiles(target["import_profiles"], "unknown or malformed import profile")
    toolchain = unique_json(tools_data, "unit toolchain")
    # Standalone unit readmission invokes no frontend.
    toolchain.pop("clang_targets", None)
    exact_keys(toolchain, ["schema", "tools", "environment"], "unit toolchain")
    require(toolchain["schema"] == TOOL_SCHEMA and isinstance(toolchain["tools"], dict), "unsupported pinned tools")
    runner = Runner.__new__(Runner)
    runner.tools = {name: checked(pin) for name, pin in toolchain["tools"].items()}
    require({"ocorec", "llvm_library", "inventory_helper"} <= set(runner.tools), "unit diagnosis requires compiler/parser/inventory pins")
    require(isinstance(toolchain["environment"], dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in toolchain["environment"].items()), "invalid tool environment")
    runner.environment = dict(os.environ, **toolchain["environment"])
    runner.output = args.output.resolve()
    require(not runner.output.exists(), "unit diagnostic output must be a new directory")
    runner.output.mkdir(parents=True)
    runner.record = {"schema": "ocore-original-unit-readmission-result-v1", "status": "UNQUALIFIED_RUNTIME", "complete": False, "runtime_accepted": False, "runtime_complete": False, "native_execution_qualified": False, "original_capture_admitted": False, "complete_original_inventory_admitted": False, "complete_olangc_artifact": False, "scope": "diagnostic identity of the supplied original LLVM unit only; no upstream origin/capture, runtime artifact, behavior or execution acceptance", "request": request_pin, "toolchain": tools_pin, "checker_before": artifact(__file__), "tools_before": runner.tools, "commands": [], "started_epoch": time.time()}
    unit = {"id": request["unit_id"], "status": "RED"}
    runner.record["unit"] = unit
    runner.save()
    try:
        spec = importlib.util.spec_from_file_location("ocore_unit_inventory_" + runner.tools["inventory_helper"]["sha256"], runner.tools["inventory_helper"]["path"])
        runner.inventory = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = runner.inventory
        spec.loader.exec_module(runner.inventory)
        runner.reader = None
        unit.update(runner.readmit_unit(request["original_unit"], request["claimed_module"], target, runner.output / "unit"))
    except Exception as error:
        unit.update(error_type=type(error).__name__, diagnostic=str(error))
    # A vanished input invalidates a comparison but must still leave a final
    # report, including the original unit diagnostic and any other changed pins.
    def recheck(path):
        try:
            return artifact(path)
        except (OSError, RuntimeError) as error:
            return {"error_type": type(error).__name__, "diagnostic": str(error)}

    runner.record.update(tools_after={name: recheck(pin["path"]) for name, pin in runner.tools.items()},
                         checker_after=recheck(__file__), request_after=recheck(args.request),
                         toolchain_after=recheck(args.tools))
    stable = all(runner.record[before] == runner.record[after] for before, after in (
        ("tools_before", "tools_after"), ("checker_before", "checker_after"),
        ("request", "request_after"), ("toolchain", "toolchain_after")))
    if not stable:
        unit["status"] = "RED"
    runner.record.update(tools_and_request_stable=stable, unit_readmission_complete=stable and unit["status"] == "GREEN", finished_epoch=time.time(), stage="diagnostic-complete")
    runner.record["diagnostic_status"] = "PASS" if runner.record["unit_readmission_complete"] else "FAIL"
    runner.save()
    summary = {key: runner.record[key] for key in (
        "status", "diagnostic_status", "runtime_accepted", "native_execution_qualified",
        "unit_readmission_complete", "tools_and_request_stable")}
    summary.update(unit_id=unit["id"], report=artifact(runner.output / "report.json"))
    if not stable:
        summary["diagnostic"] = "Request, tools or checker changed during the comparison"
    elif "diagnostic" in unit:
        summary["diagnostic"] = unit["diagnostic"]
    return summary


def resolve_profile_inputs(profile, profile_path, source_checkout):
    """Keep portable profile paths independent of the runner and child cwd."""
    impl = profile["implementation"]
    for item, key in [(impl, "source_checkout"), (impl["recipe"], "path")]:
        value = item[key]
        require(isinstance(value, str) and value, "empty original source or recipe path")
        if not Path(value).is_absolute():
            item[key] = str((profile_path.parent / value).resolve())
    if source_checkout is not None:
        impl["source_checkout"] = str(source_checkout.resolve())
    return profile


def main():
    if sys.argv[1:2] == ["readmit-unit"]:
        return unit_readmission_cli(sys.argv[2:])
    # Keep discovery separate from builds (including the readmit-unit entry).
    options = sys.argv[1:sys.argv.index("--")] if "--" in sys.argv else sys.argv[1:]
    if "--list-profiles" in options:
        import runpy
        module = Path(__file__).resolve().with_name("runtime_profiles.py")
        return runpy.run_path(str(module))["list_profiles"](sys.argv[1:], validate_profile_structure)

    parser = argparse.ArgumentParser(
        prog="o runtime-check",
        usage="""%(prog)s --list-profiles [--json]
       %(prog)s PROFILE.json --tools TOOLS.json --output NEW_DIR
                       [--source-checkout CHECKOUT]
       %(prog)s readmit-unit --help""",
        description="""Start with --list-profiles to read this checkout's profiles without building.
Add --json for CLI arguments and matching MCP job templates.

A check runs build commands. Use trusted profiles, sources and tools.
RED means acceptance is unmet and the command exits nonzero.""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Discover profiles from the shell or the local MCP bridge
  o runtime-check --list-profiles
  ostadix-mcp-client --cli runtime-check --list-profiles --json

For Linux tool setup, run this from the repository root
  python3 -IB tools/ocore-runtime/c-compiler/prepare_linux_tools.py --help

Run a trusted profile. If NEW_DIR/report.json exists, inspect the result.
  o runtime-check PROFILE.json --source-checkout CHECKOUT \\
    --tools TOOLS.json --output NEW_DIR
  o runtime-report NEW_DIR --next

See o guide compiler for background jobs and o guide reports for saved results.
For direct Python use, replace o runtime-check with
  python3 -IB tools/ocore-runtime/acceptance/check_runtime.py""")
    parser.add_argument("profile", type=Path, metavar="PROFILE.json", help="trusted profile path, such as one from --list-profiles")
    parser.add_argument("--source-checkout", type=Path, metavar="CHECKOUT", help="override the profile path with a clean checkout of the pinned revision")
    parser.add_argument("--tools", type=Path, required=True, metavar="TOOLS.json", help="toolchain manifest with compiler and frontend pins")
    parser.add_argument("--output", type=Path, required=True, metavar="NEW_DIR", help="new directory outside the source checkout for report.json and build products")
    args = parser.parse_args()
    try:
        profile_pin, profile_source = pinned_isa_buffer(artifact(args.profile))
        tool_pin, tool_source = pinned_isa_buffer(artifact(args.tools))
        profile = resolve_profile_inputs(json.loads(profile_source), Path(profile_pin["path"]), args.source_checkout)
        runner = Runner(profile, json.loads(tool_source), args.output)
        runner.record["selected_source_checkout"] = profile["implementation"]["source_checkout"]
        runner.record.update(profile=profile_pin, toolchain=tool_pin, runner=artifact(__file__))
        runner.save()
        code = runner.run()
        print(json.dumps({"status": runner.record["status"], "runtime_accepted": runner.record["runtime_accepted"], "report": artifact(runner.output / "report.json")}))
        return code
    except Exception as error:
        # Configuration/tool failures are also unmet acceptance, never a skip.
        print(json.dumps({"status": "RED", "runtime_accepted": False, "error_type": type(error).__name__, "diagnostic": str(error)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
