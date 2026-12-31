#!/usr/bin/env python3
"""Rebuild the original CPython Parser/token.c and run the hosted x86-64 oracle.

Use a clean, trusted CPython Git checkout at the revision in cpython.recipe.json,
Linux x86-64, Python 3.10+, Git, GNU make, host C development headers and tools,
the LLVM 22.1.6 SDK (Clang, LLD, llvm-nm, llvm-objcopy), ocorec from this
checkout, and its supported LLVM reader library with an expected SHA-256.
The upstream configure and make commands execute locally. Use plain absolute
build paths, with a new output directory outside the source checkout.

Example from the OSTADIX root
  python3 -IB tools/ocore-runtime/cpython/check_token.py \\
    --source "$CPYTHON" --output "$OUT" --ocorec "$OCOREC" \\
    --llvm-bin "$LLVM_BIN" --llvm-library "$LLVM_LIBRARY" --llvm-sha256 "$LLVM_SHA256"

Then run the existing whole-source and provenance controls
  PATH="$LLVM_BIN:$PATH" OCORE_TEST_LLVM22_BIN="$LLVM_BIN" OCORE_TEST_OCOREC="$OCOREC" \\
    OCORE_TEST_CPYTHON_CAPTURE="$OUT/capture/report.json" \\
    OCORE_TEST_CPYTHON_MODULE="$OUT/token.native.json" OCORE_TEST_CPYTHON_OBJECT="$OUT/token.o" \\
    python3 -B -m unittest -v tests.test_ocore_cpython_token

Exit 0 covers this translation unit and its corrupted-oracle control only.
capture/report.json retains the incomplete full-runtime requirements.
oracle/proof.json retains the hosted comparison. No ISA parity is qualified.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
from check_ocore_cpython_token import checked, info
from ocore_runtime_capture import CaptureError, native_source_output, ordered_dependency_paths

RECIPE = ROOT / "tools/ocore-runtime/cpython.recipe.json"
TOKEN = "Parser/token.c"
TOKEN_SHA256 = "bb984e00f27d524340fe43e889e987ce4685c9cd8a016dce1bab1a631f10aa48"
EXPECTED = "OCORE-CPYTHON-TOKEN digest=ca50f3d7524d5a30 byte_cases=16843008 edge_cases=12719"


def token_recipe():
    # Restrict only what gets built. Keep all runtime requirements intact.
    recipe = json.loads(RECIPE.read_bytes())
    configure, build = recipe["commands"]
    if (configure["name"] != "configure" or build["argv"] != ["make", "-j{jobs}"]
            or not recipe["coverage"]["require_full_unit_inventory"]):
        raise ValueError("review changed CPython build recipe before running this gate")
    build["name"] = "build-original-Parser-token-only"
    build["argv"].append("Parser/token.o")
    return recipe


def check_dependencies(unit, source, build, llvm):
    """Bind Clang's actual -MD rule to this replay without re-running saved argv."""
    depfile = llvm.with_suffix(".d")
    main = source / TOKEN
    if depfile.resolve(strict=True) != depfile:
        raise ValueError("original Clang dependency output mismatch")
    rules = depfile.read_text().replace("\\\n", " ").splitlines()
    if len(rules) != 1 or not rules[0].startswith(str(llvm) + ":"):
        raise ValueError("expected one dependency rule for the captured LLVM unit")
    # Keep missing prerequisites fatal. The capture worker records unique
    # canonical paths sorted by name, including the original source.
    paths = {p.resolve(strict=True) for p in ordered_dependency_paths(depfile, build)}
    required = {main, build / "pyconfig.h", source / "Include/Python.h", source / "Include/internal/pycore_token.h"}
    if not required <= paths or sorted(paths) != [checked(item) for item in unit["dependencies"]]:
        raise ValueError("incomplete or changed CPython token dependency pins")


def capture_input(output, source, recipe, clang):
    report = json.loads((output / "capture/report.json").read_bytes())
    if not report["build_steps"]:
        raise ValueError(f"capture could not start. Check source revision and SDK in {output}/capture/report.json")
    if (report["schema"] != "ocore-runtime-capture-v1"
            or report["source"]["revision"] != recipe["source"]["revision"]
            or report["source"]["path"] != str(source)
            or report["source"]["clean_at_start"] is not True
            or checked(report["manifest"]) != output / "token.recipe.json"
            or json.loads((output / "token.recipe.json").read_bytes()) != recipe
            or any(report[key] is not False for key in ("capture_complete", "runtime_complete",
                    "ocore_lowering_complete", "dependency_closure_complete", "native_execution_qualified"))):
        raise ValueError("expected the pinned, incomplete CPython capture")
    steps = report["build_steps"]
    values = {"source": source, "build": output / "build", "jobs": 1}
    if len(steps) != 2 or any(
            step["name"] != cmd["name"] or step["argv"] != [arg.format_map(values) for arg in cmd["argv"]]
            or step["cwd"] != str(output / "build")
            or type(step["exit_code"]) is not int or step["exit_code"] != 0
            for step, cmd in zip(steps, recipe["commands"])):
        raise ValueError(f"configure and make Parser/token.o must both succeed. Inspect {output}/capture/build-*.log")
    units = [(event, unit) for event in report["invocations"] for unit in event["units"]
             if "ir" in unit and unit["source"]["path"].endswith("/" + TOKEN)]
    if len(units) != 1:
        raise ValueError("expected one original Parser/token.c LLVM capture")
    event, unit = units[0]
    original, = event["outputs"]
    if (type(event["exit_code"]) is not int or event["exit_code"] != 0 or event["capture_errors"] != []
            or type(unit["replay_exit_code"]) is not int or unit["replay_exit_code"] != 0
            or type(event["build_step"]["index"]) is not int
            or event["build_step"] != {"index": 1, "name": steps[1]["name"]}
            or checked(unit["source"]) != source / TOKEN or unit["source"]["sha256"] != TOKEN_SHA256
            or checked(original) != output / "build/Parser/token.o"
            or unit["ir"]["target_triple"] != "x86_64-unknown-linux-gnu"):
        raise ValueError("original token source, object or LLVM capture mismatch")
    llvm = checked(unit["ir"])
    if (llvm.parent.parent != output / "capture/units" or llvm.parent.name != event["id"]
            or llvm.name != "unit-0.ll"):
        raise ValueError("LLVM input must come from this capture")
    expected_id = event["id"] + ":0"
    worker = info(SCRIPTS / "ocore_runtime_capture.py")
    worker["path"] = str(output / "capture/capture-worker.py")
    argv = event["argv"]
    if (event["kind"] != "clang" or event["driver_kind"] != "clang" or unit["kind"] != "clang"
            or event["classification"] != "compile" or event["producer"] != "clang-llvm-v1"
            or unit["producer"] != event["producer"] or unit["id"] != expected_id
            or event["sources"] != [unit["source"]] or len(event["units"]) != 1
            or event["cwd"] != str(output / "build") or event["compiler"] != str(clang)
            or event["frontend"] != report["tools"]["clang"]
            or event["frontend"]["llvm_version"] != recipe["toolchain"]["llvm_version"]
            or event["capture_worker"] != worker or report["capture_worker"]["artifact"] != worker
            or event["response_files"] != [] or argv != event["expanded_argv"]
            or not isinstance(argv, list) or not all(isinstance(arg, str) for arg in argv)
            or argv[-3:] != ["-o", "Parser/token.o", str(source / TOKEN)]
            or [arg for arg in argv if arg.startswith("-o")] != ["-o"]):
        raise ValueError("original token producer, worker or compile command mismatch")
    check_dependencies(unit, source, output / "build", llvm)
    edge = native_source_output(event, original)
    if (edge["native_source_owned"] is not True or edge["llvm_replay_owned"] is not True
            or edge["llvm_replay_unit_ids"] != [expected_id]):
        raise ValueError("original token object and LLVM replay lack a common source command")
    journal = output / "capture/events" / (event["id"] + ".json")
    if json.loads(journal.read_bytes()) != event:
        raise ValueError("token compilation differs from the recorded worker event")
    return llvm


def check_result(proof, output, source, llvm, compiler):
    expected = {
        "schema": "ocore-cpython-token-development-proof-v1",
        "scope": "whole-upstream-token-source-hosted-x86-compiler-development-gate",
        "capture": info(output / "capture/report.json"),
        "source": info(source / TOKEN), "llvm": info(llvm), "compiler": info(compiler),
        "harness": info(ROOT / "tests/fixtures/ocore_cpython_token_harness.c"),
        "independent_verification": info(output / "oracle/verification.json"),
        "oracle_copy": info(output / "oracle/oracle.o"), "executable": info(output / "oracle/token.elf"),
        "own_object": info(output / "token.o"), "native_module": info(output / "token.native.json"),
        "original_oracle_object": info(output / "build/Parser/token.o"),
        "function_definitions": 3, "globals": 69, "token_name_count": 67,
        "exhaustive_byte_cases": {"one": 256, "two": 65536, "three": 16777216},
        "int32_boundary_cases": 12719, "output": EXPECTED,
    }
    if (json.dumps({key: proof[key] for key in expected}, sort_keys=True) != json.dumps(expected, sort_keys=True)
            or proof["independently_corrupted_oracle_rejected"] is not True
            or proof["matched_original_object"] is not True or proof["reproducible_own_object"] is not True
            or any(proof[key] is not False for key in ("runtime_complete", "full_runtime_capture_complete",
                       "dependency_closure_complete", "native_execution_qualified", "all_three_equivalent"))):
        raise ValueError("hosted token comparison, corrupted oracle or scope mismatch")


def replay(args):
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ValueError("this hosted gate requires x86-64 Linux")
    source, sdk, compiler, library = (path.resolve(strict=True) for path in
                                      (args.source, args.llvm_bin, args.ocorec, args.llvm_library))
    output = args.output.resolve()
    if output.is_relative_to(source):
        raise ValueError("use a new output directory outside the source checkout")
    recipe = token_recipe()
    if info(source / TOKEN)["sha256"] != TOKEN_SHA256:
        raise ValueError("unexpected original CPython token.c SHA-256")
    if info(library)["sha256"] != args.llvm_sha256:
        raise ValueError("LLVM library SHA-256 mismatch")
    tools = [compiler, library, *(sdk / name for name in ("clang", "clang++", "llvm-nm", "llvm-objcopy", "ld.lld"))]
    pins = [info(path) for path in tools]
    output.mkdir(parents=True, mode=0o700)
    manifest = output / "token.recipe.json"
    manifest.write_text(json.dumps(recipe, indent=2) + "\n")
    (output / "tools.json").write_text(json.dumps(pins, indent=2) + "\n")
    env = {key: os.environ[key] for key in ("HOME", "TMPDIR", "LD_LIBRARY_PATH") if key in os.environ}
    env.update(PATH=str(sdk) + os.pathsep + os.environ["PATH"], O_LANG_ROOT=str(ROOT),
               PYTHONDONTWRITEBYTECODE="1", GIT_NO_LAZY_FETCH="1", LC_ALL="C")

    def run(name, *command, expected=0):
        argv = list(map(str, command))
        with (output / (name + ".stdout")).open("wb") as stdout, (output / (name + ".stderr")).open("wb") as stderr:
            status = subprocess.run(argv, cwd=ROOT, env=env, stdout=stdout, stderr=stderr).returncode
        (output / (name + ".json")).write_text(json.dumps({"argv": argv, "exit_code": status}, indent=2) + "\n")
        if status != expected:
            raise ValueError(f"{name} exited {status}, expected {expected}. Inspect {output}/{name}.stderr")

    # Capture exits 1 for the unresolved full runtime. Require both build
    # steps and the original unit to succeed independently before lowering.
    run("capture", sys.executable, "-IB", SCRIPTS / "ocore_runtime_capture.py", "capture", manifest,
        "--source", source, "--build", output / "build", "--output", output / "capture",
        "--cc", sdk / "clang", "--cxx", sdk / "clang++", "--llvm-nm", sdk / "llvm-nm", "--jobs", "1", expected=1)
    llvm = capture_input(output, source, recipe, sdk / "clang")
    module, obj = output / "token.native.json", output / "token.o"
    run("import", compiler, llvm, "--input-kind", "llvm-ir", "--target", "x86_64-unknown-none", "--emit", "mir",
        "--llvm-library", library, "--llvm-sha256", args.llvm_sha256, "-o", module)
    run("compile", compiler, module, "--input-kind", "native-ir", "--target", "x86_64-unknown-none",
        "--emit", "obj", "--keep-asm", "-o", obj)
    run("compare", sys.executable, "-IB", SCRIPTS / "check_ocore_cpython_token.py", output / "capture/report.json",
        "--native-ir", module, "--object", obj, "--ocorec", compiler, "--clang", sdk / "clang",
        "--nm", sdk / "llvm-nm", "--objcopy", sdk / "llvm-objcopy", "--output", output / "oracle")
    proof = json.loads((output / "oracle/proof.json").read_bytes())
    check_result(proof, output, source, llvm, compiler)
    if pins != [info(path) for path in tools]:
        raise ValueError("compiler, SDK or LLVM library changed during replay")
    return proof


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag in ("source", "output", "ocorec", "llvm-bin", "llvm-library"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--llvm-sha256", required=True)
    try:
        print(json.dumps(replay(parser.parse_args()), indent=2))
    except (ValueError, KeyError, TypeError, OSError, CaptureError) as error:
        parser.exit(1, f"CPython token replay failed. {error}\n")


if __name__ == "__main__":
    main()
