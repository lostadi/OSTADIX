#!/usr/bin/env python3
"""Direct ordinary-user comparison of the source-owned AArch64 branch probe.

Hardware capability and PAC key observations do not establish BTI page
enforcement, GCS provider closure, fault injection coverage or unwind execution.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cpu_identity():
    allowed = {"CPU implementer", "CPU architecture", "CPU variant", "CPU part", "CPU revision",
               "Hardware", "model name"}
    groups = []
    for block in Path("/proc/cpuinfo").read_text().split("\n\n"):
        identity = {}
        for line in block.splitlines():
            key, separator, value = line.partition(":")
            if separator and key.strip() in allowed:
                identity[key.strip()] = value.strip()
        if identity:
            groups.append(identity)
    if not groups:
        raise ValueError("native CPU identity is unavailable")
    sanitized = json.dumps(groups, sort_keys=True, separators=(",", ":")).encode()
    return {"source": "/proc/cpuinfo", "identity_groups": groups,
            "sanitized_sha256": hashlib.sha256(sanitized).hexdigest(), "serial_fields_retained": False}


def compare(args):
    if os.uname().machine != "aarch64" or os.geteuid() == 0:
        raise ValueError("requires direct AArch64 execution under an ordinary user")
    if any(os.environ.get(name) for name in ("PROOT_TMP_DIR", "PROOT_LOADER", "QEMU_LD_PREFIX")):
        raise ValueError("emulated/traced execution environment is outside this gate")
    if args.output.exists():
        raise ValueError("output must be new")
    args.output.mkdir(mode=0o700)
    build_hash = sha(args.build_receipt)
    build = json.loads(args.build_receipt.read_text())
    if build.get("schema") != "ostadix.aarch64-branch-diagnostic-build/v1" or build.get("passed") is not True:
        raise ValueError("requires a passing production source-owned build receipt")
    report = {"schema": "ostadix.aarch64-branch-diagnostic-run/v1", "passed": False,
              "build_receipt_sha256": build_hash, "script_sha256": sha(Path(__file__)),
              "execution": "direct ordinary-user native subprocess", "isa": os.uname().machine,
              "kernel_release": os.uname().release, "cpu": cpu_identity(), "uid": os.geteuid(), "runs": [],
              "full_runtime_source_closure_complete": False, "bti_page_enforcement_observed": False,
              "gcs_execution_qualified": False, "unwind_execution_qualified": False}
    env = {key: value for key, value in os.environ.items() if key not in ("LD_PRELOAD", "LD_LIBRARY_PATH")}
    pattern = rb"result=49412 paca=([01]) bti=([01]) pac_keys=(-?[0-9]+) keys_errno=([0-9]+)\n"
    outputs = []
    try:
        for name in ("owned", "reference"):
            binary = getattr(args, name).resolve()
            expected = build["binaries"][name]["sha256"]
            if sha(binary) != expected:
                raise ValueError("binary differs from the source-owned build receipt: " + name)
            child = subprocess.Popen([str(binary)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     cwd=args.output, env=env, start_new_session=True)
            timed_out = False
            try:
                stdout, stderr = child.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                stdout, stderr = child.communicate()
                timed_out = True
            (args.output / (name + ".stdout")).write_bytes(stdout)
            (args.output / (name + ".stderr")).write_bytes(stderr)
            match = re.fullmatch(pattern, stdout)
            row = {"implementation": name, "binary_sha256": expected, "status": child.returncode, "timed_out": timed_out,
                   "stdout_sha256": hashlib.sha256(stdout).hexdigest(), "stderr_sha256": hashlib.sha256(stderr).hexdigest()}
            report["runs"].append(row)
            if timed_out or child.returncode != 0 or stderr or match is None or sha(binary) != expected:
                raise ValueError("native diagnostic result differs: " + name)
            paca, bti, keys, keys_errno = map(int, match.groups())
            row["observations"] = {"hwcap_paca": bool(paca), "hwcap2_bti": bool(bti),
                                   "pr_pac_get_enabled_keys": keys, "prctl_errno": keys_errno,
                                   "apia_key_enabled": bool(keys >= 0 and keys & 1)}
            outputs.append(stdout)
        if outputs[0] != outputs[1]:
            raise ValueError("owned and original-reference results differ")
        if sha(args.build_receipt) != build_hash or sha(Path(__file__)) != report["script_sha256"]:
            raise ValueError("comparison input changed during execution")
        report["passed"] = True
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        (args.output / "result.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build-receipt", "owned", "reference", "output"):
        parser.add_argument("--" + name, type=lambda value: Path(value).resolve(), required=True)
    compare(parser.parse_args())
