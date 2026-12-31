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


def executable(path):
    require(path.is_file() and not path.is_symlink() and os.access(path, os.X_OK),
            f"expected executable file {path}")
    with path.open("rb") as stream:
        header = stream.read(64)
    require(len(header) == 64 and header[:7] == b"\x7fELF\x02\x01\x01"
            and int.from_bytes(header[16:18], "little") in (2, 3)
            and header[18:24] == b"\x3e\x00\x01\x00\x00\x00"
            and int.from_bytes(header[24:32], "little") > 0
            and header[48:54] == b"\0\0\0\0\x40\0",
            f"expected x86-64 ELF executable {path}")
    return pin(path)


def inputs(report_pin):
    report = read_json(report_pin)
    require(report["schema"] == "ocore-original-runtime-acceptance-result-v1"
            and report["tools_stable"] is True and report["isa_inputs_stable"] is True,
            "expected a stable original-runtime report")
    for before, after in [("tools_before", "tools_after"), ("isa_inputs_before", "isa_inputs_after")]:
        require(report[before] == report[after], "tool or ISA inputs changed")
        for item in report[before].values():
            check.checked(item)
    profile_pin = pin(ACCEPTANCE / "chibicc.profile.json")
    require(report["profile"] == profile_pin, "expected repository chibicc profile")
    source = Path(report["selected_source_checkout"]).resolve(strict=True)
    profile = check.validate_profile(check.resolve_profile_inputs(
        read_json(profile_pin), Path(profile_pin["path"]), source))
    spec = one(t for t in profile["targets"] if t["id"] == TARGET)
    target = one(t for t in report["targets"] if t["id"] == TARGET)
    require(spec["target"] == target["requested_target"] == "x86_64-unknown-none",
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
            and identity["revision"] == impl["revision"] == REVISION
            and identity["recipe"] == check.checked(impl["recipe"]), "source identity differs")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=source, env=ENV, text=True).strip()

    require(git("rev-parse", "HEAD") == REVISION and git("rev-parse", "HEAD^{tree}") == identity["tree"]
            and git("remote", "get-url", "origin") == identity["origin"]
            and not git("status", "--porcelain", "--untracked-files=all"), "source checkout changed")
    root = Path(report_pin["path"]).parent / hashlib.sha256(TARGET.encode()).hexdigest()
    product = root / "source-product"
    require(target["capture"] == pin(product / "capture/report.json"), "capture path differs")
    capture = read_json(target["capture"])
    admission = evidence("independent_capture_admission")
    inventory = check.check_capture_replay(
        read_json(admission["verification"]), target["capture"], capture,
        read_json(identity["recipe"]), identity["recipe"], source,
        product / "build" / spec["unit_inventory"], report["tools_before"]["capture_verifier"])
    original = evidence("original_source_and_build")
    command = one(row for row in report["commands"] if "--native-runtime" in row["argv"]
                  and str(product) in row["argv"])
    reconstructed = check.check_original_build(
        impl, spec, report["tools_before"], product, command, target["source_receipt"], capture,
        {"status": "GREEN", "evidence": admission})
    require(check.exact_json(original) == check.exact_json(reconstructed),
            "original build evidence differs")
    selection = evidence("complete_original_unit_selection")
    require(selection["capture"] == target["capture"] and selection["required_units"] == 9
            and evidence("all_original_units_independently_checked")["checked"] == 9,
            "incomplete selection")
    links = check.reference_link_inputs(capture, spec["programs"], inventory, product / "build")
    require(links == evidence("observed_reference_link_inputs"), "observed link changed")
    link = one(links["programs"])
    reference = product / "build/chibicc"
    require(link["output"] == one(original["reference_outputs"]) == executable(reference),
            "reference executable differs")
    units = {u["id"]: u for u in target["units"]}
    ordered = [edge["unit"] for edge in link["inputs"]]
    require(len(ordered) == len(units) == len(target["units"]) == len(capture["lowering_unit_ids"]) == 9
            and set(units) == set(ordered) == set(capture["lowering_unit_ids"]),
            "incomplete or duplicated diagnostic input")
    objects = []
    for name in ordered:
        unit = units[name]
        folder = root / "independent" / hashlib.sha256(name.encode()).hexdigest()
        path = folder / "diagnostic.o"
        require(unit["status"] == "GREEN" and not path.is_symlink()
                and unit["fresh_owned_diagnostic_object"] == pin(path)
                and check.check_diagnostic_object(path, spec) == unit["diagnostic_object_profile"],
                f"diagnostic object changed for {name}")
        snapshot = unit["import_snapshot"]
        require(check.checked(snapshot["original_llvm"]) == one(unit["original_inputs"])
                and check.checked(snapshot["consumed_llvm"])["sha256"] == snapshot["original_llvm"]["sha256"]
                and snapshot["capture"] == target["capture"]
                and snapshot["compiler"] == report["tools_before"]["ocorec"],
                f"original input or import pin differs for {name}")
        module = check.checked(unit["module"])
        verification = read_json(unit["verification"])
        require(module == pin(folder / "fresh-original.native-ir.json")
                and unit["verification"] == pin(folder / "verification.json")
                and verification["verified"] is True and verification["module_sha256"] == module["sha256"],
                f"diagnostic module verification differs for {name}")
        check.check_target(read_json(module), spec["native_target"])
        command = one(row for row in report["commands"] if row["argv"][-1:] == [str(path)])
        require(command["exit_code"] == 0 and command["argv"] == [
            report["tools_before"]["ocorec"]["path"], module["path"], "--input-kind", "native-ir",
            "--emit", "obj", "--target", spec["target"], "-o", str(path)], "object producer differs")
        objects.append(unit["fresh_owned_diagnostic_object"])
    return {"source": identity, "profile": profile_pin, "reference": link["output"],
            "unit_order": ordered, "objects": objects}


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
    command("link", ["cc", "-no-pie", *(p["path"] for p in selected["objects"]), "-o", diagnostic])
    runs = result["runs"] = {}
    for label, compiler in (("reference", selected["reference"]), ("diagnostic", executable(diagnostic))):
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
              "profile": "native Linux x86-64 with host cc and libc, UTC time(3) fixed for __TIME__",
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
