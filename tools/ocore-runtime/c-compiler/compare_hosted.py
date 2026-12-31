#!/usr/bin/env python3
"""Compare a trusted local chibicc acceptance run with a hosted diagnostic link.

Run on native Linux x86-64 with GNU make, binutils, cc, tar and Git installed.
This executes the supplied report's code. Use only your own trusted build and
a fresh output directory. Neither executable qualifies a standalone O-core build.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys


ACCEPTANCE = Path(__file__).resolve().parents[1] / "acceptance"
SPEC = importlib.util.spec_from_file_location("acceptance", ACCEPTANCE / "check_runtime.py")
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)
require = check.require
pin = check.artifact
REVISION = "90d1f7f199cc55b13c7fdb5839d1409806633fdb"
TARGET = "x86_64-sysv"
MACHINES = {TARGET: 62, "aarch64-aapcs64": 183, "riscv64-lp64d": 243}
# Freeze only time(3). The two fresh Git archives retain identical commit
# timestamps for __TIMESTAMP__. No edits to the compiler, Makefile or tests.
CLOCK = """#include <time.h>
time_t time(time_t *p) {
    const time_t now = 1609459200;
    if (p) *p = now;
    return now;
}
"""
MAKE = ["make", "-j1", "-o", "chibicc", "test-all"]
ENV = {"PATH": "/usr/bin:/bin", "TZ": "UTC", "LC_ALL": "C", "GIT_NO_REPLACE_OBJECTS": "1"}


def read_json(item):
    return check.unique_json(check.pinned_isa_buffer(item)[1])


def one(rows):
    item, = rows
    return item


def executable(path, machine=62, *, require_dyn=False):
    require(machine in MACHINES.values(), "unknown executable target")
    require(path.is_file() and not path.is_symlink() and os.access(path, os.X_OK),
            f"expected executable file {path}")
    with path.open("rb") as stream:
        header = stream.read(64)
    flags = int.from_bytes(header[48:52], "little")
    # LP64D uses EF_RISCV_FLOAT_ABI_DOUBLE. Only EF_RISCV_RVC may vary.
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
            and int.from_bytes(header[16:18], "little") in ((3,) if require_dyn else (2, 3))
            and int.from_bytes(header[18:20], "little") == machine
            and int.from_bytes(header[20:24], "little") == 1
            and int.from_bytes(header[24:32], "little") > 0
            and (flags & ~1 == 4 if machine == 243 else flags == 0)
            and int.from_bytes(header[52:54], "little") == 64,
            f"expected ELF64 executable with machine {machine} and matching ABI flags: {path}")
    return pin(path)


def verify_readmission(unit, folder, snapshot, claimed, report, spec):
    """Rejoin each independently verified body to its original ordered input."""
    compiler = report["tools_before"]["ocorec"]
    parser = report["tools_before"]["llvm_library"]

    def material(record, filename):
        expected = folder / filename
        require(not expected.is_symlink() and record == pin(expected),
                f"independent file pin differs for {filename}")
        return read_json(record)

    def successful(argv):
        option = "--receipt" if "--receipt" in argv else "-o"
        output = argv[argv.index(option) + 1]
        # A second producer with different arguments invalidates this binding.
        producers = [row for row in report["commands"] if output in row["argv"]
                     and any(flag in ("-o", "--receipt") and arg == output
                             for flag, arg in zip(row["argv"], row["argv"][1:]))]
        require(len(producers) == 1 and producers[0]["argv"] == argv,
                f"missing, ambiguous or different producer for {output}")
        command = producers[0]
        require(type(command["exit_code"]) is int and command["exit_code"] == 0
                and not command.get("timed_out") and command["cwd"] == str(folder),
                f"unsuccessful or misplaced diagnostic command for {unit['id']}")
        for key in ("stdout", "stderr"):
            check.checked(command[key])
        return command

    require(check.exact_json(unit.get("import_snapshot")) == check.exact_json(snapshot)
            and unit.get("original_inputs") == [snapshot["original_llvm"]],
            f"original or consumed LLVM snapshot differs for {unit['id']}")
    proof = material(unit["original_ir_readmission"], "readmission.json")
    require(proof["schema"] == "ocore-original-unit-body-readmission-v1"
            and proof["same_typed_module"] is True and proof["compiler"] == compiler
            and proof["parser"] == parser and proof["fresh_module"] == unit["module"]
            and all(check.exact_json(proof[k]) == check.exact_json(unit[k]) for k in
                    ("original_inputs", "claimed_module", "claimed_verification", "import_snapshot")),
            f"independent readmission differs for {unit['id']}")
    require(unit["claimed_module"] == check.checked({k: claimed[k] for k in ("path", "sha256")}),
            "claimed module differs from original lowering")
    for field, filename in [("source_inventory", "original.json"), ("preservation", "preservation.json")]:
        inventory = material(unit[field], filename)
        require(inventory["source"] == snapshot["original_llvm"] and inventory["llvm_library"] == parser,
                f"independent {field} inputs differ")

    module = material(unit["module"], "fresh-original.native-ir.json")
    canonical = material(proof["claimed_typed_canonical"], "claimed-canonical.native-ir.json")
    check.check_target(module, spec["native_target"])
    require(module["provenance"]["input_sha256"] == snapshot["original_llvm"]["sha256"]
            and check.exact_json(canonical) == check.exact_json(module),
            "fresh module differs from original input or canonical body")
    for key, field, filename in [("claimed_module", "claimed_verification", "claimed-verification.json"),
                                 ("module", "verification", "verification.json")]:
        receipt = material(unit[field], filename)
        require(receipt["verified"] is True and receipt["module_sha256"] == unit[key]["sha256"]
                and receipt["target"] == spec["native_target"], f"{field} is not bound to module")
        successful([compiler["path"], unit[key]["path"], "--input-kind", "native-ir",
                    "--verify-native", "--receipt", unit[field]["path"]])
    successful([compiler["path"], claimed["path"], "--input-kind", "native-ir",
                "--emit", "mir", "--target", spec["target"], "-o", proof["claimed_typed_canonical"]["path"]])
    argv = [compiler["path"], snapshot["consumed_llvm"]["path"], "--input-kind", "llvm-ir",
            "--emit", "mir", "--target", spec["target"], "--llvm-library", parser["path"],
            "--llvm-sha256", parser["sha256"], "-o", unit["module"]["path"]]
    for flag, value in spec["import_profiles"].items():
        argv += [flag, value]
    receipt = material(unit["metadata_diagnostic_receipt"], "llvm-metadata-diagnostics.receipt.json")
    diagnostics = None
    if receipt["capability"]["supported"] is True:
        diagnostics = folder / "fresh-original.llvm-metadata-diagnostics.json"
        argv += [check.RAW_METADATA_OPTION, str(diagnostics)]
    require(receipt["diagnostics"] == unit["metadata_diagnostics"] == proof["metadata_diagnostics"]
            == check.validate_metadata_diagnostics(diagnostics, module, snapshot["original_llvm"], parser),
            "independent metadata diagnostics differ")
    require(check.exact_json(proof["fresh_import_command"]) == check.exact_json(successful(argv)),
            "fresh import command differs from readmission")
    successful([compiler["path"], unit["module"]["path"], "--input-kind", "native-ir",
                "--emit", "obj", "--target", spec["target"], "-o", str(folder / "diagnostic.o")])


def check_command_logs(row, directory, label):
    require(row["cwd"] == str(directory) and type(row["exit_code"]) is int and not row.get("timed_out"),
            "incomplete or misplaced " + label + " command")
    for stream in ("stdout", "stderr"):
        expected = directory / (label + "." + stream)
        require(not expected.is_symlink() and row[stream] == pin(expected), label + " log identity differs")


def verify_capture_command(report, target, root, admission):
    tools = report["tools_before"]
    verifier = tools["capture_verifier"]
    python = report["capture_verifier_python_before"]
    require(python == report["capture_verifier_python_after"] == check.checked(python),
            "capture Python identity changed")
    directory = root / "independent-capture"
    receipt = directory / "verification.json"
    expected = [python["path"], "-I", verifier["path"], "verify-report",
                target["capture"]["path"], "--receipt", str(receipt)]
    producers = [row for row in report["commands"] if str(receipt) in row["argv"]]
    require(len(producers) == 1 and producers[0]["argv"] == expected
            and check.exact_json(admission["command"]) == check.exact_json(producers[0])
            and producers[0]["exit_code"] == 0 and admission["capture_verifier"] == verifier
            and admission["report"] == target["capture"]
            and not receipt.is_symlink() and admission["verification"] == pin(receipt),
            "missing, ambiguous or failed capture verification command")
    check_command_logs(producers[0], directory, "verify-capture")


def validated_capture(report_pin, profile_path, revision, target_id):
    """Reconstruct a trusted local source product before any hosted link."""
    require(target_id in MACHINES, "no hosted ELF profile for requested target")
    report = read_json(report_pin)
    require(isinstance(report, dict) and report.get("schema") == "ocore-original-runtime-acceptance-result-v1"
            and report.get("tools_stable") is True and report.get("isa_inputs_stable") is True,
            "expected a finalized stable original-runtime report, wait for the acceptance run to finish")
    require(report["runner"] == pin(check.__file__), "acceptance runner changed")
    for before, after in [("tools_before", "tools_after"), ("isa_inputs_before", "isa_inputs_after")]:
        require(report[before] == report[after], "tool or ISA inputs changed")
        for item in report[before].values():
            check.checked(item)
    profile_pin = pin(profile_path)
    require(report["profile"] == profile_pin, "expected pinned repository profile")
    source = Path(report["selected_source_checkout"]).resolve(strict=True)
    profile = check.validate_profile(check.resolve_profile_inputs(
        read_json(profile_pin), Path(profile_pin["path"]), source))
    spec = one(t for t in profile["targets"] if t["id"] == target_id)
    target = one(t for t in report["targets"] if t["id"] == target_id)
    require(spec["target"] == target["requested_target"],
            "wrong frontend profile")

    def evidence(name):
        row = one(s for s in target["stages"] if s["name"] == name)
        require(row["status"] == "GREEN", f"missing independent evidence for {name}")
        return row["evidence"]

    identity = evidence("pinned_source_and_recipe_identity")
    impl = profile["implementation"]
    require(identity == evidence("original_sources_unchanged")
            and identity["source"] == str(source)
            and identity["origin"] == impl["upstream_url"]
            and identity["revision"] == impl["revision"] == revision
            and identity["recipe"] == check.checked(impl["recipe"]), "source identity differs")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=source, env=ENV, text=True).strip()

    require(git("rev-parse", "HEAD") == revision and git("rev-parse", "HEAD^{tree}") == identity["tree"]
            and git("remote", "get-url", "origin") == identity["origin"]
            and not git("status", "--porcelain", "--untracked-files=all"), "source checkout changed")
    root = Path(report_pin["path"]).parent / hashlib.sha256(target_id.encode()).hexdigest()
    product = root / "source-product"
    require(target["capture"] == pin(product / "capture/report.json"), "capture path differs")
    capture = read_json(target["capture"])
    admission = evidence("independent_capture_admission")
    verify_capture_command(report, target, root, admission)
    tools = report["tools_before"]
    require(report["actual_olangc_sibling_ocorec"] == tools["ocorec"]
            == pin(Path(tools["olangc"]["path"]).with_name("ocorec")), "unexpected source compiler sibling")
    inventory = check.check_capture_replay(
        read_json(admission["verification"]), target["capture"], capture,
        read_json(identity["recipe"]), identity["recipe"], source,
        product / "build" / spec["unit_inventory"], report["tools_before"]["capture_verifier"])
    original = evidence("original_source_and_build")
    command = one(row for row in report["commands"] if "--native-runtime" in row["argv"]
                  and str(product) in row["argv"])
    require(command["argv"][0] == report["tools_before"]["olangc"]["path"]
            and command["cwd"] == str(root), "unexpected source pipeline compiler or directory")
    # Provider closure may fail after capture. Keep the actual exit and
    # diagnostics, and require the source receipt to agree about success.
    check_command_logs(command, root, "source-pipeline")
    require(target["source_receipt"] == pin(product / "source-recipe.json"), "source receipt path or bytes differ")
    require(read_json(target["source_receipt"])["success"] is (command["exit_code"] == 0),
            "source pipeline status differs from receipt")
    clang_targets = read_json(report["toolchain"]).get("clang_targets", {})
    flags = check.clang_target_flags(spec, clang_targets[target_id]) if target_id in clang_targets else None
    if flags is None:
        require(target_id == TARGET, "cross build needs explicit flags")
        for argv in [*(event["expanded_argv"] for event in capture["invocations"] if event["kind"] == "clang"),
                     *(unit["replay_argv"] for unit in capture["units"])]:
            require(not set(argv).intersection({"-fsigned-char", "-funsigned-char",
                                                "-fno-signed-char", "-fno-unsigned-char"}),
                    "unexpected native plain char override")
    reconstructed = check.check_original_build(
        impl, spec, report["tools_before"], product, command, target["source_receipt"], capture,
        {"status": "GREEN", "evidence": admission}, flags, output_kind=check.lowering_kind(profile))
    require(check.exact_json(original) == check.exact_json(reconstructed),
            "original build evidence differs")
    return report, spec, target, product, capture, inventory, evidence


def inputs(report_pin, target_id=TARGET):
    report, spec, target, product, capture, inventory, evidence = validated_capture(
        report_pin, ACCEPTANCE / "chibicc.profile.json", REVISION, target_id)
    root = product.parent
    identity = evidence("pinned_source_and_recipe_identity")
    original = evidence("original_source_and_build")
    selection = evidence("complete_original_unit_selection")
    require(selection["capture"] == target["capture"] and selection["required_units"] == 9
            and evidence("all_original_units_independently_checked")["checked"] == 9,
            "incomplete selection")
    links = check.reference_link_inputs(capture, spec["programs"], inventory, product / "build")
    require(links == evidence("observed_reference_link_inputs"), "observed link changed")
    link = one(links["programs"])
    reference = product / "build/chibicc"
    require(link["output"] == one(original["reference_outputs"]) == executable(reference, MACHINES[target_id]),
            "reference executable differs")
    units = {u["id"]: u for u in target["units"]}
    ordered = [edge["unit"] for edge in link["inputs"]]
    require(len(ordered) == len(units) == len(target["units"]) == len(capture["lowering_unit_ids"]) == 9
            and set(units) == set(ordered) == set(capture["lowering_unit_ids"]),
            "incomplete or duplicated diagnostic input")
    require(target.get("lowering") == pin(product / "lowered/coverage.json")
            == read_json(target["source_receipt"])["lowering_receipt"], "lowering pin differs")
    coverage = read_json(target["lowering"])
    require(coverage["schema"] == "ocore-runtime-lowering-v1"
            and coverage["requested_target"] == spec["target"], "lowering target differs")
    originals, lowered = check.check_selected_units(capture, coverage)
    indices = {u["id"]: i for i, u in enumerate(capture["units"])}
    actions = {a["id"]: a for a in capture["invocations"]}
    for name in ordered:
        unit = units[name]
        folder = root / "independent" / hashlib.sha256(name.encode()).hexdigest()
        path = folder / "diagnostic.o"
        require(unit["status"] == "GREEN" and not path.is_symlink()
                and unit["fresh_owned_diagnostic_object"] == pin(path)
                and check.check_diagnostic_object(path, spec) == unit["diagnostic_object_profile"],
                f"diagnostic object changed for {name}")
        row = lowered[name]
        require(row["lowered"] is True and row["verified"] is True,
                f"original unit was not lowered and verified for {name}")
        producer = actions[original["producers"][name]["invocation"]]
        snapshot = check.import_snapshot(
            product, target["capture"], originals[name], indices[name], producer, row, coverage,
            report["tools_before"]["ocorec"], spec, report["tools_before"]["llvm_library"])
        verify_readmission(unit, folder, snapshot, row["module"], report, spec)
    # Fresh independent objects are the byte oracle. Only the source
    # compiler's own objects in reconstructed reference order enter the link.
    routing = check.check_object_routing(
        product, spec, target, links, report["tools_before"], report["commands"],
        report["isa_inputs_before"].get(str(check.OBJECT_ROUTING)))
    require(check.exact_json(routing) == check.exact_json(evidence("ordered_olangc_object_inputs")),
            "reconstructed olangc object inputs differ from retained evidence")
    def observed_symbols(name, argv):
        unit_dir = root / "independent" / hashlib.sha256(name.encode()).hexdigest()
        observations = [row for row in report["commands"] if row["argv"] == argv]
        require(len(observations) == 1 and observations[0]["cwd"] == str(unit_dir)
                and all(observations[0][key] == pin(unit_dir / ("emitted-symbols." + key))
                        for key in ("stdout", "stderr")), "missing or crossed object symbol observation")
        return observations[0]

    symbols = check.object_symbols(routing, coverage, spec, report["tools_before"], observed_symbols)
    require(check.exact_json(symbols) == check.exact_json(evidence("emitted_object_symbol_inventory")),
            "retained object symbol evidence differs")
    program = one(routing["programs"])
    require(program["unit_order"] == ordered and program["output"] == link["output"]
            and len(program["objects"]) == len(ordered), "unexpected ordered olangc object inputs")
    return {"source": identity, "profile": report["profile"], "reference": link["output"],
            "unit_order": ordered, "objects": program["objects"], "routing": routing}


def compare(out, result):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63 - 1),
            "requires native Linux x86-64")
    result["host"]["cpu"] = next(line.partition(":")[2].strip()
                                  for line in Path("/proc/cpuinfo").read_text().splitlines()
                                  if line.startswith("model name"))
    require(not any(c.isspace() or c in ":$" for c in str(out)), "LD_PRELOAD cannot quote this path")
    tools = {tool: pin(shutil.which(tool, path=ENV["PATH"]))
             for tool in ("make", "cc", "as", "ld", "git", "tar", "sh", "bash")}
    tools["python"] = pin(sys.executable)
    tools["checker"] = pin(SPEC.origin)
    tools["comparison"] = pin(__file__)
    result["tools"] = tools
    selected = result["inputs"] = inputs(result["acceptance_report"])
    source = Path(selected["source"]["source"])
    work = out / "work"
    preload = out / "clock.so"
    fixed = dict(ENV, LD_PRELOAD=str(preload))
    failures = result["failures"]

    def command(label, argv, cwd=out, env=ENV, must_pass=True):
        stdout = out / (label + ".stdout")
        stderr = out / (label + ".stderr")
        row = {"label": label, "argv": list(map(str, argv)), "cwd": str(cwd), "env": env}
        result["commands"].append(row)
        with stdout.open("xb") as a, stderr.open("xb") as b:
            row["status"] = subprocess.run(argv, cwd=cwd, env=env, stdout=a, stderr=b).returncode
        row.update(stdout=pin(stdout), stderr=pin(stderr))
        if row["status"]:
            failures.append(label)
            require(not must_pass, f"{label} failed")
        return row

    (out / "clock.c").write_text(CLOCK)
    command("clock", ["cc", "-shared", "-fPIC", "clock.c", "-o", preload])
    result.update(clock_source=pin(out / "clock.c"), clock_library=pin(preload))
    diagnostic = out / "diagnostic-chibicc"
    command("link", ["cc", "-pie", "-Wl,-z,text", *(p["path"] for p in selected["objects"]), "-o", diagnostic])
    runs = result["runs"] = {}
    for label, compiler in (("reference", selected["reference"]), ("diagnostic", executable(diagnostic, require_dyn=True))):
        run = runs[label] = {"compiler": compiler, "artifacts": {}}
        archive = command(label + "-archive", ["git", "archive", "--format=tar", REVISION], source)
        run["archive"] = archive["stdout"]
        if label == "diagnostic":
            require(run["archive"]["sha256"] == runs["reference"]["archive"]["sha256"],
                    "the two source archives differ")
        work.mkdir()
        command(label + "-extract", ["tar", "-xf", archive["stdout"]["path"]], work)
        expected = sorted(p.with_suffix(".exe").name for p in (work / "test").glob("*.c"))
        require(len(expected) == 41, "upstream test inventory changed")
        shutil.copy2(compiler["path"], work / "chibicc")
        require(executable(work / "chibicc")["sha256"] == compiler["sha256"], "compiler copy differs")
        make = command(label, MAKE, work, fixed, must_pass=False)
        run.update(status=make["status"], stdout=make["stdout"], stderr=make["stderr"])
        require(executable(work / "chibicc")["sha256"] == compiler["sha256"], "test rebuilt compiler")
        dest = out / label
        work.rename(dest)
        for prefix in ["test", "stage2/test"]:
            actual = sorted(p.name for p in (dest / prefix).glob("*.exe"))
            if actual != expected:
                failures.append(f"{label} {prefix} executable inventory differs")
        for item in ["stage2/chibicc", *(f"{p}/{n}" for p in ["test", "stage2/test"] for n in expected)]:
            try:
                run["artifacts"][item] = executable(dest / item)
            except (OSError, check.Unmet) as error:
                failures.append(str(error))
        for item in ["test/macro.exe", "stage2/test/macro.exe"]:
            if item in run["artifacts"]:
                macro = (dest / item).read_bytes()
                if b"00:00:00\0" not in macro or b"Jan  1 2021\0" not in macro:
                    failures.append(f"{label} {item} missing controlled __TIME__ or __DATE__")

    a, b = runs.values()
    for name in ["stdout", "stderr"]:
        if check.pinned_isa_buffer(a[name])[1] != check.pinned_isa_buffer(b[name])[1]:
            failures.append(name + " differs")
    require(len(a["artifacts"]) == len(b["artifacts"]) == 83, "incomplete comparison")
    for name, item in a["artifacts"].items():
        if check.pinned_isa_buffer(item)[1] != check.pinned_isa_buffer(b["artifacts"][name])[1]:
            failures.append(name + " differs")
    require(selected == inputs(result["acceptance_report"]), "inputs changed during run")
    for tool in [*tools.values(), result["clock_library"], result["clock_source"], a["compiler"], b["compiler"]]:
        check.checked(tool)
    for row in result["commands"]:
        check.checked(row["stdout"])
        check.checked(row["stderr"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True, help="trusted local report.json")
    parser.add_argument("--output", type=Path, required=True, help="new results directory")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    result = {"schema": "ostadix.chibicc-hosted-comparison/v1",
              "profile": "native Linux x86-64, hosted PIE of routed olangc objects with host cc and libc, UTC time(3) fixed for __TIME__",
              "clock_epoch": 1609459200, "comparison": "zero exits, exact stdout/stderr and all 83 ELF files",
              "host": {"isa": platform.machine(), "kernel": platform.release()},
              "runtime_accepted": False, "native_execution_qualified": False,
              "status": "FAILED", "commands": [], "failures": []}
    try:
        result["acceptance_report"] = pin(args.report)
        compare(out, result)
        if not result["failures"]:
            result["status"] = "HOSTED_MATCH"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    finally:
        (out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"output": str(out), "status": result["status"], "failures": result["failures"]}))
    return int(result["status"] != "HOSTED_MATCH")


if __name__ == "__main__":
    sys.exit(main())
