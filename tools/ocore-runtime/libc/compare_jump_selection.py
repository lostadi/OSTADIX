#!/usr/bin/env python3
"""Assemble checked musl diagnostic selections and compare on x86-64 Linux.

Use a trusted local comparison and a trusted ocore_jump_transfers example.
Only locally constructed commands run. No diagnostic executable is launched
until every selected object and linked executable matches the retained
reference bytes. Negative controls challenge that gate without dispatch.
"""
import argparse
import importlib.util
import itertools
import json
from pathlib import Path
import platform
import re
import shutil
import sys


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("compare_jumps", HERE / "compare_jumps.py")
caller = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(caller)
oracle = caller.linux.helper("check_transfers", HERE)
exact, require, checked = oracle.exact, oracle.require, oracle.checked
pin, command = caller.pin, caller.command
STEMS = ("setjmp", "longjmp")
CASES = (("original", "driver.o", 0), ("wrong-value", "inject.o", 24))
KINDS = ("reference", "owned")


def read_json(item):
    return json.loads(checked(item), object_pairs_hook=oracle.unique)


def reject(result, label, check, *args):
    try:
        check(*args)
    except ValueError as error:
        result["rejections"][label] = str(error)
        return
    raise ValueError("accepted " + label)


def identical(observed, expected):
    require(observed == expected, "different bytes")


def plan_text(plan, unit, configured):
    """Only typed aliases plus one simple instruction per selected site."""
    rows = unit["inventory"]["records"]
    labels = []
    for row in rows:
        if row["kind"] == "label":
            span = row["span"]
            name = configured[span["start"]:span["end"]].decode()
            require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*:", name), "wrong alias spelling")
            labels.append(name[:-1])
    count = sum(row["kind"] == "instruction" for row in rows)
    assembly = plan["assembly"]
    data = assembly.encode()
    expected = dict(lane=unit["lane"], stem=unit["stem"], target=unit["target"], aliases=labels,
                    instructions=count, assembly=assembly, identity=oracle.identity(data), relifted=True)
    exact(plan, expected, "wrong selection ownership or extent")
    head = ([f".global {name}" for name in labels] + [f".type {name}, %function" for name in labels]
            + [name + ":" for name in labels])
    lines = assembly.split("\n")
    require(labels and count and data != configured and lines[:len(head)] == head and lines[-1] == ""
            and len(lines) == 1 + len(head) + count
            and all(re.fullmatch(r"  [a-z]+(?: [a-z0-9%(), #$*\[\]-]+)?", line)
                    for line in lines[len(head):-1]), "unexpected assembly form")
    return data


def select(result, out, example, comparison):
    args = [example, "--comparison", comparison, "--with-origins"]
    plain = command(result, out, "transfers", args, caller.ENV)
    selected = command(result, out, "selected", [*args, "--select-assembly"], caller.ENV)
    transfers, bundle = read_json(plain["stdout"]), read_json(selected["stdout"])
    require(not checked(plain["stderr"]) and not checked(selected["stderr"]), "unexpected example diagnostics")
    exact(bundle, dict(schema="ostadix.musl-jump-selected/v1", transfers=transfers, plans=bundle["plans"],
                       provider_qualified=False, runtime_accepted=False, executable=False), "wrong selection envelope")
    command(result, out, "verify", [result["python"]["path"], "-IB", HERE / "check_transfers.py",
            "--comparison", comparison, "--transfers", plain["stdout"]["path"], "--with-origins",
            "--output", out / "checked"], caller.ENV)
    result["verification"] = pin(out / "checked/validation.json")
    receipt = read_json(result["verification"])
    require(receipt["status"] == "ABI_DATAFLOW_MATCH" and receipt["cpp_origin_map"] is True
            and receipt["failures"] == [] and receipt["provider_qualified"] is False
            and receipt["transfers"] == oracle.identity(checked(plain["stdout"]))
            and receipt["comparison"] == oracle.identity(checked(result["comparison"])), "wrong verification receipt")
    order = list(itertools.product(caller.linux.ROUTES, STEMS))
    require([(u["lane"], u["stem"]) for u in transfers["units"]] == order
            and type(bundle["plans"]) is list and len(bundle["plans"]) == len(order), "incomplete selections")
    return dict(zip(order, zip(transfers["units"], bundle["plans"])))


def original(report, source, lane, name):
    return checked(report["lanes"][lane]["files"][name], source / lane / name)


def compile_pair(result, folder, report, tools, env, lane, selections):
    """Build from source first. Never execute a compiler chosen by report data."""
    route = result["compiler_route"]
    _, arch, _ = caller.linux.ROUTES[lane]
    target = selections[lane, "setjmp"][0]["target"]
    source = Path(report["source"]["path"])
    destination = folder / "transfer-objects"
    command(result, folder, "compile", [
        route["olangc"]["path"], route["recipe"]["path"], "--native-runtime",
        "--native-runtime-source", source, "--native-runtime-cc", tools["cc"]["path"],
        "--native-isa", arch, "--native-runtime-output", "transfer-objects", "-o", destination], env)
    files = result["lanes"][lane]["files"]

    def take(name):
        path = destination / name
        files["transfer-objects/" + name] = item = pin(path)
        return checked(item, path)

    def decode(raw):
        return json.loads(raw, object_pairs_hook=oracle.unique)

    receipt = decode(take("transfers.json"))
    recipe = take("recipe.json")
    identical(recipe, checked(route["recipe"]))
    profile = report["lanes"][lane]["profile"]
    config = dict(recipe=oracle.identity(recipe), revision=oracle.REVISION, target=target,
                  triple=profile["triple"], profile=selections[lane, "setjmp"][0]["inventory"]["profile"])
    for name, item in (("cc", tools["cc"]), ("git", report["git"]), ("olangc", route["olangc"])):
        config[name] = {key: item[key] for key in ("bytes", "sha256")}
    rows = receipt["units"]
    exact(receipt, dict(schema="ocore-native-transfer-objects-v1", configuration=config, units=rows,
                        failures=[], objects_matched=True, provider_qualified=False, runtime_accepted=False,
                        runtime_complete=False, native_execution_qualified=False, executable=False,
                        all_isa_identity_qualified=False), "wrong compiler transfer envelope")
    require(type(rows) is list and len(rows) == 2, "incomplete compiler transfer build")
    objects = {}
    for row, stem, role in zip(rows, STEMS, ("save", "restore"), strict=True):
        unit, plan = selections[lane, stem]
        cpp = arch == "riscv64"
        path = f"src/setjmp/{arch}/{stem}." + ("S" if cpp else "s")
        raw = checked(report["lanes"][lane]["original_sources"][stem], source / path)
        configured = take(f"{role}/configured.s")
        exact(oracle.identity(configured), unit["configured"], "wrong configured source")
        actions = [("source", report["git"]["path"], ["--no-replace-objects", "-C", str(source),
                    "cat-file", "blob", oracle.REVISION + ":" + path], raw)]
        cc = tools["cc"]["path"]
        prefix = ["--no-default-config", "--target=" + profile["triple"], *profile["flags"]]
        if cpp:
            identical(take(f"{role}/original.S"), raw)
            identical(take(f"{role}/inputs"), b"configured: original.S\n")
            actions.append(("preprocess", cc, [*prefix, "-E", "-P", "-nostdinc", "-MD", "-MF", "inputs",
                                               "-MT", "configured", "original.S", "-o", "configured.s"], b""))
        else:
            identical(configured, raw)
        actions.extend((name, cc, [*prefix, "-c", inp, "-o", obj], b"") for name, inp, obj in
                       [("reference", "configured.s", "reference.o"), ("assemble", "selected.s", "selected.o")])
        events = []
        for label, program, args, stdout in actions:
            identical(take(f"{role}/{label}.stdout"), stdout)
            identical(take(f"{role}/{label}.stderr"), b"")
            events.append(dict(action=label, program=program, args=args, exit=0,
                               stdout=oracle.identity(stdout), stderr=oracle.identity(b""),
                               **{key: env[key] for key in ("PATH", "LD_LIBRARY_PATH") if key in env}))
        inv, ops = (take(f"{role}/{name}.json") for name in ("inventory", "operations"))
        witness = dict(unit["inventory"]["source"], files=[dict(id=1, logical_path="configured.s" if cpp else path,
                       identity=unit["configured"])], build_configuration=oracle.identity(oracle.encode(receipt["configuration"])),
                       frontend_event=oracle.identity(oracle.encode(row["events"][:-2])))
        exact(decode(inv), dict(unit["inventory"], records=oracle.records(configured), source=witness),
              "compiler source inventory differs")
        exact(decode(ops), unit["ops"], "compiler operations differ from independently checked transfer")
        identical(take(f"{role}/selected.s"), plan_text(plan, unit, configured))
        objects[stem] = obj = take(f"{role}/selected.o")
        identical(take(f"{role}/reference.o"), obj)
        product = dict(original=unit["original"], configured=unit["configured"], inventory=oracle.identity(inv),
                       operations=oracle.identity(ops), operation_count=len(unit["ops"]), aliases=plan["aliases"],
                       assembly=plan["identity"], instructions=plan["instructions"], object=oracle.identity(obj))
        exact(row, dict(role=role, path=path, product=product, events=events), "wrong compiler transfer record")
    return objects


def build(result, out, report, source, tools, env, selections, lane, phase):
    _, arch, machine = caller.linux.ROUTES[lane]
    profile = caller.musl.PROFILES[arch]
    exact(report["lanes"][lane]["profile"], profile, "wrong target profile")
    cc = [tools["cc"]["path"], "--target=" + profile["triple"], *profile["flags"]]
    folder = out / lane
    row = result["lanes"][lane]
    files = row["files"]

    def retain(name, data):
        path = folder / name
        with path.open("xb") as stream:
            stream.write(data)
        files[name] = pin(path)

    def baseline(name):
        return original(report, source, lane, name)

    if phase == "objects":
        folder.mkdir()
        objects = (compile_pair(result, folder, report, tools, env, lane, selections)
                   if "compiler_route" in result else None)
        matched = set()
        for stem in STEMS:
            try:
                unit, plan = selections[lane, stem]
                asm, obj = stem + ".s", stem + ".o"
                configured = baseline(asm)
                candidate = plan_text(plan, unit, configured)
                reject(result, f"{lane}/{stem}/missing-alias", plan_text, dict(plan, aliases=[]), unit, configured)
                reject(result, f"{lane}/{stem}/unverified", plan_text, dict(plan, relifted=False), unit, configured)
                retain(asm, candidate)
                if objects is not None:
                    retain(obj, objects[stem])
                else:
                    command(result, folder, "assemble-" + stem, [*cc, "-c", asm, "-o", obj], env)
                    files[obj] = pin(folder / obj)
                identical(checked(files[obj]), baseline(obj))
                matched.add(stem)
            except Exception as error:
                result["failures"].append(f"{phase}/{lane}/{stem}: {type(error).__name__}: {error}")
        if matched != set(STEMS):
            return
        # Real corrupt restore objects from the caller controls must fail
        # object identity. Never link or execute these alternatives here.
        for wrong in ("changed.o", "skipped.o", "setjmp.o"):
            reject(result, f"{lane}/replacement/{wrong}", identical, baseline(wrong), checked(files["longjmp.o"]))
        return

    for stem in STEMS:
        identical(checked(files[stem + ".o"]), baseline(stem + ".o"))
    for name in ("driver.o", "inject.o", "reference.o", "owned.o"):
        retain(name, baseline(name))
    for case, harness, _ in CASES:
        for kind in KINDS:
            name = f"{kind}-{case}"
            command(result, folder, "link-" + name,
                    [*cc, "-fuse-ld=lld", "-nostdlib", "-static", harness, kind + ".o",
                     "setjmp.o", "longjmp.o", "-o", name], env)
            files[name] = caller.check_static(folder / name, machine)
            expected = baseline(name)
            identical(checked(files[name]), expected)
            reject(result, f"{lane}/{name}/wrong-stack", identical, baseline(kind + "-wrong-stack"), expected)


def execute(result, out, report, source, tools, lane):
    _, arch, machine = caller.linux.ROUTES[lane]
    prefix = [] if arch == "x86_64" else [tools["qemu_" + arch]["path"]]
    if arch == "riscv64":
        prefix += ["-cpu", "rv64"]
    row = result["lanes"][lane]
    row["execution"] = "qemu-user" if prefix else "native"
    for case, _, status in CASES:
        for kind in KINDS:
            name = f"{kind}-{case}"
            file = out / lane / name
            exact(caller.check_static(file, machine), row["files"][name], "changed executable")
            identical(checked(row["files"][name]), original(report, source, lane, name))
            run = command(result, file.parent, "run-" + name, [*prefix, file], caller.ENV, status)
            require(not checked(run["stdout"]) and not checked(run["stderr"]), "unexpected output")
            row["runs"][name] = dict(status=run["status"], stdout=run["stdout"]["sha256"],
                                     stderr=run["stderr"]["sha256"])
            exact(row["runs"][name], report["lanes"][lane]["runs"][name], "different original observation")


def compare(result, out, example, comparison, olangc=None):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63 - 1),
            "requires x86-64 Linux and guarded user-mode QEMU")
    result["host"] = dict(isa=platform.machine(), kernel=platform.release(), cpu=next(
        line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
        if line.startswith("model name")))
    result.update(example=pin(example), comparison=pin(comparison), python=pin(sys.executable))
    result["helpers"] = [pin(name) for name in (__file__, oracle.__file__, caller.__file__, caller.origins.__file__,
        caller.musl.__file__, caller.linux.__file__, caller.linux.hosted.__file__, caller.check.__file__)]
    report = read_json(result["comparison"])
    source = comparison.parent
    result["toolchain"] = report["toolchain"]
    settings = read_json(result["toolchain"])
    tools, env = settings["tools"], dict(caller.ENV, **settings["environment"])
    require(set(settings["environment"]) <= {"PATH", "LD_LIBRARY_PATH"}, "unexpected environment")
    for name, role in (("clang", "cc"), ("ld.lld", "lld")):
        exact(pin(shutil.which(name, path=env["PATH"])), tools[role], "compiler selection differs")
    inputs = [result[k] for k in ("comparison", "toolchain", "example", "python")] + result["helpers"]
    inputs.extend(tools[k] for k in ("cc", "lld", "qemu_aarch64", "qemu_riscv64"))
    for item in inputs:
        caller.check.checked(item)
    if olangc:
        route = result["compiler_route"] = dict(olangc=pin(olangc), recipe=pin(HERE / "musl-transfers.recipe.json"))
        exact(route["olangc"], tools["olangc"], "use the pinned olangc from the caller comparison")
        exact(pin(shutil.which("git", path=env["PATH"])), report["git"], "Git selection differs")
        inputs.extend([route["olangc"], route["recipe"], report["git"]])
    selected = select(result, out, example, comparison)
    for lane in caller.linux.ROUTES:
        result["lanes"][lane] = dict(files={}, runs={})
    # Complete and verify the whole matrix at each stage. One failed
    # object prevents all links, and one failed link prevents all dispatch.
    for phase in ("objects", "executables", "execution"):
        for lane in caller.linux.ROUTES:
            try:
                if phase == "execution":
                    execute(result, out, report, source, tools, lane)
                else:
                    build(result, out, report, source, tools, env, selected, lane, phase)
            except Exception as error:
                result["failures"].append(f"{phase}/{lane}: {type(error).__name__}: {error}")
        for item in inputs:
            caller.check.checked(item)
        for row in result["lanes"].values():
            for item in row["files"].values():
                caller.check.checked(item)
        if result["failures"]:
            return
    for a, b in itertools.combinations(caller.linux.ROUTES, 2):
        left, right = (result["lanes"][k]["runs"] for k in (a, b))
        match = left == right and len(left) == len(CASES) * len(KINDS)
        result["pairs"].append(dict(left=a, right=b, match=match))
        if not match:
            result["failures"].append(f"different results {a} and {b}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("--comparison", "--example", "--output"):
        parser.add_argument(name, type=Path, required=True)
    parser.add_argument("--olangc", type=Path,
                        help="build and use paired transfer objects with this trusted pinned compiler")
    args = parser.parse_args()
    comparison, out = args.comparison.resolve(strict=True), args.output.resolve()
    require(not out.is_relative_to(comparison.parent), "keep output separate from original comparison")
    out.mkdir(parents=True)
    result = dict(schema="ostadix.musl-jump-selection-comparison/v1", status="FAILED", failures=[], lanes={},
                  pairs=[], commands=[], rejections={}, runtime_accepted=False, provider_qualified=False,
                  native_execution_qualified=False, unwind_qualified=False, all_isa_identity_qualified=False)
    try:
        compare(result, out, args.example.resolve(strict=True), comparison, args.olangc)
        if not result["failures"]:
            result["status"] = "SELECTION_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "selection.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], failures=result["failures"], rejections=len(result["rejections"]))))
    return int(result["status"] != "SELECTION_MATCH")


if __name__ == "__main__":
    sys.exit(main())
