#!/usr/bin/env python3
"""Sample the unchanged chibicc TLS test from a trusted native comparison.

Run only your own retained x86-64 Linux builds. This independent diagnostic
keeps every raw output. It cannot change the original comparison or establish
the complete set of traces of either runtime.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import subprocess
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("hosted", HERE / "compare_hosted.py")
hosted = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hosted)
pin, require = hosted.pin, hosted.require
SOURCES = {
    "tls.c": "e592080eb631f7615cc20010d9fb5f44043f7a0620f307438ae0d64a1898132a",
    "test.h": "6497da96d7f9267ea5e6a3bf64b60fcf9333475c279d0a00818b7c9ad2e698b9",
    "common": "9a985e5a988f317e6043b1afcceae0c633f272f2620bc7dae7f15192c7d87e5a",
}
TESTS = ("test/tls.exe", "stage2/test/tls.exe")
REPEATS = 128


def traces():
    # Each successful ASSERT prints in one printf. The main thread prints
    # the create result after starting the worker and the join result after
    # completion. The worker's six lines must remain in program order.
    initial = ["v1 => 0", "v2 => 5", "v3 => 7"]
    create = ["pthread_create(&thr, ((void *)0), thread_main, ((void *)0)) => 0"]
    worker = initial + ["v1 => 1", "v2 => 2", "v3 => 3"]
    final = ["pthread_join(thr, ((void *)0)) => 0", "v1 => 0", "v2 => 5", "v3 => 3", "OK", ""]
    return {"\n".join(initial + worker[:i] + create + worker[i:] + final).encode(): i
            for i in range(len(worker) + 1)}


def inputs(report, root):
    require((platform.system(), platform.machine(), sys.maxsize) == ("Linux", "x86_64", 2**63 - 1),
            "native x86-64 Linux required")
    require(report["schema"] == "ostadix.chibicc-hosted-comparison/v1" and report["host"]["isa"] == "x86_64"
            and report["runtime_accepted"] is False and report["native_execution_qualified"] is False
            and set(report["runs"]) == {"reference", "diagnostic"}, "wrong comparison")
    selected = {}
    for role in ("reference", "diagnostic"):
        run = report["runs"][role]
        require(type(run["status"]) is int and run["status"] == 0, "nonzero original make status")
        for name, expected in SOURCES.items():
            path = root / role / "test" / name
            require(path.resolve(strict=True) == path and pin(path)["sha256"] == expected,
                    "different TLS fixture")
        for test in TESTS:
            path = root / role / test
            require(path.resolve(strict=True) == path and hosted.executable(path) == run["artifacts"][test],
                    "changed TLS executable")
            selected[role + "/" + test] = run["artifacts"][test]
    require(len({item["sha256"] for item in selected.values()}) == 1, "different TLS executable bytes")
    return selected


def sample(result, out, comparison):
    report = hosted.read_json(result["comparison"])
    selected = inputs(report, comparison.parent)
    result["host"] = dict(isa=platform.machine(), kernel=platform.release(), cpu=next(
        line.partition(":")[2].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
        if line.startswith("model name")))
    result["helpers"] = [pin(name) for name in (hosted.__file__, hosted.check.__file__, sys.executable)]
    expected = traces()
    require(len(expected) == 7, "ambiguous trace model")
    before = next(iter(expected))
    lines = before.splitlines(keepends=True)
    invalid = [b"".join(lines[:3] + lines[4:]), before + b"\n", before.replace(b"v3 => 3", b"v3 => 7", 1),
               b"".join(lines[:3] + lines[4:11] + lines[3:4] + lines[11:]),
               b"".join(lines[:7] + lines[8:9] + lines[7:8] + lines[9:])]
    require(all(bad not in expected for bad in invalid), "invalid trace accepted")
    result.update(executables=selected, comparison_status=report["status"],
                  controls_rejected=len(invalid), repeats_per_executable=REPEATS, environment=hosted.ENV,
                  expected={hashlib.sha256(data).hexdigest(): n for data, n in expected.items()})
    for name in selected:
        result["observations"][name] = []
    for repeat in range(REPEATS):
        for name, item in selected.items():
            path = comparison.parent / name
            require(hosted.executable(path) == item, "changed executable before sampling")
            try:
                run = subprocess.run([path], cwd=out, env=hosted.ENV, stdin=subprocess.DEVNULL,
                                     capture_output=True, timeout=10)
            except subprocess.TimeoutExpired as error:
                result["observations"][name].append(dict(index=repeat, status="timeout",
                    stdout_hex=(error.stdout or b"").hex(), stderr_hex=(error.stderr or b"").hex()))
                result["failures"].append(dict(test=name, index=repeat, reason="timeout"))
                continue
            position = expected.get(run.stdout)
            # Preserve exact bytes, including all newlines and non-UTF-8 output.
            row = dict(index=repeat, status=run.returncode, stdout_hex=run.stdout.hex(),
                       stderr_hex=run.stderr.hex(), worker_lines_before_create_print=position)
            result["observations"][name].append(row)
            if position is None or run.returncode != 0 or run.stderr:
                result["failures"].append(dict(test=name, index=repeat))
    require(inputs(report, comparison.parent) == selected and pin(comparison) == result["comparison"],
            "changed inputs during sampling")
    for item in [*result["helpers"], result["checker"]]:
        hosted.check.checked(item)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--comparison", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    comparison, out = args.comparison.resolve(strict=True), args.output.resolve()
    require(not out.is_relative_to(comparison.parent), "output must be separate from comparison")
    out.mkdir()
    result = dict(schema="ostadix.chibicc-tls-samples/v1", comparison=pin(comparison), checker=pin(__file__),
                  status="FAILED", observations={}, failures=[], runtime_accepted=False,
                  all_traces_qualified=False, native_execution_qualified=False)
    try:
        sample(result, out, comparison)
        if not result["failures"]:
            result["status"] = "SAMPLES_IN_MODEL"
    except Exception as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
    (out / "samples.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(status=result["status"], failures=result["failures"])))
    return int(result["status"] == "FAILED")


if __name__ == "__main__":
    sys.exit(main())
