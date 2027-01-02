"""Run the required integer-unary and funnel-shift controls after CI provisioning."""

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

from scripts import prepare_ci_llvm_profile as provision
from scripts.check_ocore_native_equivalence import TARGETS, canonical_target_coverage


SUITES = {
    "tests.test_ocore_llvm_integer_unary": 4,
    "tests.test_ocore_llvm_funnel_shift": 17,
    "tests.test_ocore_llvm_funnel_shifts": 4,
}


def digest(path):
    return provision.identity(path)["sha256"]


def run_suites():
    reports = {}
    for module, expected in SUITES.items():
        suite = unittest.defaultTestLoader.loadTestsFromName(module)
        discovered = suite.countTestCases()
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        passed = (result.wasSuccessful() and discovered == result.testsRun == expected
                  and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses)
        reports[module] = dict(expected=expected, discovered=discovered, executed=result.testsRun,
                               skipped=len(result.skipped), errors=len(result.errors), failures=len(result.failures),
                               expected_failures=len(result.expectedFailures),
                               unexpected_successes=len(result.unexpectedSuccesses), passed=passed)
    return reports


def check_execution(record, qemu):
    canonical_target_coverage(TARGETS)
    expected = {(isa, kind) for isa in TARGETS for kind in ("reference", "native")}
    rows = record["records"]
    if (record["ok"] is not True or record["checks_per_executable"] != 40058
            or len(rows) != len(expected) or {(r["isa"], r["kind"]) for r in rows} != expected
            or any(type(r["exit_code"]) is not int or r["exit_code"] != 0
                   or r["stdout"] != "OCORE-FUNNEL-SHIFT PASS\n" or r["triple"] != TARGETS[r["isa"]][1]
                   or r["runner"] != ([] if r["isa"] == "x86_64" else [qemu[r["isa"]]])
                   or r["sha256"] != digest(r["executable"]) for r in rows)):
        raise ValueError("incomplete or failed funnel-shift execution pairs")


def check_receipts(output):
    profiles = ["aarch64", "riscv64-lp64", "riscv64-lp64d", "x86_64"]
    receipts = [json.loads(p.read_bytes()) for p in output.glob("funnel-source-*/receipt.json")]
    if sorted(row["compiler_invoked"] for row in receipts) != [False, True]:
        raise RuntimeError("missing funnel-shift source or compiler evidence")
    for row in receipts:
        inputs = sorted(r["abi_profile"] for r in row["records"] if "abi_profile" in r)
        objects = sorted(r["profile"] for r in row["records"] if "profile" in r)
        if (not row["stable"] or not row["native_artifacts_preserved"] or inputs != profiles
                or objects != (profiles if row["compiler_invoked"] else [])):
            raise RuntimeError("incomplete or changed funnel-shift profiles or artifacts")


def run_controls(root, report):
    profile = provision.load_profile()
    setup = json.loads((root / "setup/environment.json").read_bytes())
    compiler = json.loads((root / "compiler-pin.json").read_bytes())
    sdk = Path(setup["OCORE_TEST_CLANG"]).parent
    parser = setup["OCORE_TEST_LLVM_LIBRARY"]
    qemu = {isa: shutil.which("qemu-" + isa) for isa in ("aarch64", "riscv64")}
    if not all(qemu.values()):
        raise RuntimeError("both QEMU user runners are required")
    paths = [compiler["path"], parser, *qemu.values(),
             *(sdk / name for name in ("clang", "ld.lld", "llvm-as", "llvm-dis"))]
    pins = {str(path): digest(path) for path in paths}
    report["tools"] = pins
    if (pins[compiler["path"]] != compiler["sha256"] or pins[parser] != profile["parser"]["sha256"]
            or pins[parser] != setup["OCORE_TEST_LLVM_SHA256"]):
        raise RuntimeError("changed integer-control compiler or parser")
    provision.verify_subset(sdk.parent, profile)
    output = Path(tempfile.mkdtemp(dir=root, prefix="integer-controls-")).resolve()
    os.environ.update(setup)
    # Always use the four reviewed captures from this checkout and the frozen compiler.
    os.environ.pop("OCORE_FUNNEL_MULTF3_ROOT", None)
    os.environ.update(OCOREC=compiler["path"], OCORE_FUNNEL_OCOREC=compiler["path"],
                      OCORE_TEST_LLVM22_BIN=str(sdk), OCORE_TEST_LLVM_AS=str(sdk / "llvm-as"),
                      LD_LLD=str(sdk / "ld.lld"), OCORE_TEST_REQUIRE_ALL_ISAS="1",
                      OCORE_TEST_QEMU_AARCH64=qemu["aarch64"], OCORE_TEST_QEMU_RISCV64=qemu["riscv64"],
                      OCORE_FUNNEL_RETAIN=str(output), OCORE_TEST_FUNNEL_OUTPUT_DIR=str(output))
    report["output"] = str(output)
    report["suites"] = run_suites()
    if (report["suites"].keys() != SUITES.keys()
            or not all(row["passed"] for row in report["suites"].values())):
        raise RuntimeError("required integer suites failed or did not run completely")
    [log] = output.glob("run-*/execution.json")
    report["execution"] = json.loads(log.read_bytes())
    check_execution(report["execution"], qemu)
    check_receipts(output)
    provision.verify_subset(sdk.parent, profile)
    if any(digest(path) != sha for path, sha in pins.items()):
        raise RuntimeError("changed integer-control tool")
    report["passed"] = True


def main(root=Path("target/ocore-constrained-fp")):
    report = dict(schema="ostadix.ci-integer-controls/v1", passed=False,
                  original_multf3_executed=False, whole_runtime_lowering=False)
    try:
        run_controls(root, report)
    except Exception as error:
        report["error"] = str(error)
        raise
    finally:
        (root / "integer-controls-result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
