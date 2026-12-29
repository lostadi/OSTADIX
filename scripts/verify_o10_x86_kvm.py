#!/usr/bin/env python3
"""Execute an actual x86-64 Linux KVM/O10 hosted lifecycle qualification.
Exit 77 is unsupported, never qualified; nonzero other than 77 is failure.
No system configuration changes, kernel installation, or arbitrary guest inputs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = [
    ROOT / "ocore/runtime/common/o10_codec.oc",
    ROOT / "ocore/runtime/common/o10_executor.oc",
    ROOT / "tests/fixtures/o10_x86_kvm.c",
]


def sha(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def qualify(receipt):
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        receipt["reason"] = "Linux x86_64 required"
        return 77
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        receipt["reason"] = "KVM access required"
        return 77
    compiler = Path(os.environ.get("OCOREC_BIN", ROOT / "target/debug/ocorec")).resolve()
    clang = shutil.which("clang")
    if not compiler.is_file() or not clang:
        receipt["reason"] = "Set OCOREC_BIN to existing compiler; clang required"
        return 77
    receipt["compiler"] = {"path": str(compiler), "sha256": sha(compiler)}
    receipt["clang"] = {"path": clang,
                        "version": subprocess.check_output([clang, "--version"], text=True)}
    receipt["head"] = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    receipt["sources"] = {str(p.relative_to(ROOT)): sha(p) for p in [*SOURCES, Path(__file__).resolve()]}
    with tempfile.TemporaryDirectory(prefix="o10-x86-kvm-") as directory:
        output = Path(directory)
        commands = [
            [str(compiler), *(str(p) for p in SOURCES[:2]), "--target",
             "x86_64-unknown-none", "--emit", "obj", "-o", str(output / "native.o")],
            [clang, "-std=c17", "-Wall", "-Wextra", "-Werror", "-O2", "-no-pie",
             str(SOURCES[2]), str(output / "native.o"), "-o", str(output / "selftest")],
            [str(output / "selftest")],
        ]
        for index, command in enumerate(commands):
            try:
                result = subprocess.run(command, cwd=output, capture_output=True,
                                        text=True, errors="replace", timeout=60)
            except subprocess.TimeoutExpired as error:
                receipt["commands"].append({"argv": command, "timeout": True,
                    "stdout": error.stdout.decode(errors="replace") if error.stdout else "",
                    "stderr": error.stderr.decode(errors="replace") if error.stderr else ""})
                return 1
            receipt["commands"].append({"argv": command, "returncode": result.returncode,
                                       "stdout": result.stdout, "stderr": result.stderr})
            if result.returncode != 0:
                return 77 if index == 2 and result.returncode == 77 else 1
        receipt["artifact_sha256"] = {name: sha(output / name)
                                      for name in ("native.o", "selftest")}
        if "O10 x86 hosted KVM lifecycle, reset, retry, stale handles, survivor: PASS" not in result.stdout:
            return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", type=Path, help="Write new JSON evidence file")
    args = parser.parse_args()
    receipt = {"scope": "hosted Linux KVM x86_64, fixed synthetic guest, not bare-metal O10",
               "host": dict(platform.uname()._asdict()), "commands": []}
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.exists():
        fields = ("vendor_id", "model name", "flags")
        receipt["cpuinfo"] = {line.split(":", 1)[0].strip(): line.split(":", 1)[1].strip()
                              for line in cpuinfo.read_text().split("\n\n", 1)[0].splitlines()
                              if ":" in line and line.split(":", 1)[0].strip() in fields}
    try:
        status = qualify(receipt)
    except (OSError, subprocess.SubprocessError) as error:
        receipt["reason"] = str(error)
        status = 1
    receipt["result"] = "PASS" if status == 0 else "UNSUPPORTED" if status == 77 else "FAIL"
    report = json.dumps(receipt, indent=2) + "\n"
    if args.receipt:
        with args.receipt.open("x") as output:
            output.write(report)
    print(report, end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
