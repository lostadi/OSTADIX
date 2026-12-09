#!/usr/bin/env python3
"""Observe source-emitted constant table relocation and protection as an ordinary user."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(args):
    if 0 in os.getresuid() or platform.machine() != "aarch64":
        raise ValueError("requires ordinary-user native AArch64 execution")
    if args.output.exists():
        raise ValueError("output must be new")
    build_hash = sha(args.build_evidence)
    build = json.loads(args.build_evidence.read_text())
    if build.get("schema") != "ostadix.ocore-relro-regression/v1" or not build.get("passed"):
        raise ValueError("requires successful compiler regression build evidence")
    for name in ("owned", "reference"):
        binary = getattr(args, name)
        if sha(binary) != build["binaries"][name]["sha256"]:
            raise ValueError("binary differs from build evidence: " + name)
    args.output.mkdir(mode=0o700)
    report = {"schema": "ostadix.ocore-relro-native-comparison/v1", "passed": False,
              "runner_sha256": sha(Path(__file__)), "build_evidence_sha256": build_hash,
              "uid": os.getuid(), "resuid": list(os.getresuid()),
              "architecture": platform.machine(), "kernel_release": os.uname().release,
              "host_python_release": platform.release(),
              "runner": "direct native subprocess", "steps": [],
              "runtime_protection_observed": False}
    context = Path("/proc/self/attr/current")
    if context.is_file():
        report["selinux_context"] = context.read_text().strip("\0\n")
    environment = os.environ.copy()
    for name in ("LD_PRELOAD", "LD_LIBRARY_PATH"):
        environment.pop(name, None)
    environment["LC_ALL"] = "C"
    try:
        for name in ("reference", "owned"):
            binary = getattr(args, name).resolve(strict=True)
            process = subprocess.Popen([str(binary)], cwd=args.output, env=environment,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       start_new_session=True)
            timed_out = False
            try:
                stdout, stderr = process.communicate(timeout=20)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate(timeout=5)
            (args.output / (name + ".stdout")).write_bytes(stdout)
            (args.output / (name + ".stderr")).write_bytes(stderr)
            report["steps"].append({"role": name, "argv": [str(binary)],
                                    "artifact_sha256": sha(binary), "status": process.returncode,
                                    "timed_out": timed_out, "leader_reaped": process.returncode is not None,
                                    "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                                    "stderr_sha256": hashlib.sha256(stderr).hexdigest()})
            if timed_out or process.returncode != 0 or stdout != b"value=42 permissions=r--\n" or stderr:
                raise ValueError("relocation/protection observation failed: " + name)
        if sha(args.build_evidence) != build_hash or sha(Path(__file__)) != report["runner_sha256"]:
            raise ValueError("runner or build evidence changed during execution")
        if any(sha(getattr(args, name)) != build["binaries"][name]["sha256"] for name in ("owned", "reference")):
            raise ValueError("binary changed during execution")
        report["runtime_protection_observed"] = report["passed"] = True
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("owned", "reference", "build-evidence", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    compare(parser.parse_args())
