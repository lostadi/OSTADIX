#!/usr/bin/env python3
"""Compare source-built O-core programs with native Clang reference programs.

Run directly as an ordinary AArch64 user; no PRoot or emulator is invoked.
Provider source ownership belongs to the separately retained build evidence;
ELF inspection and matching behavior cannot establish library lowering.
This runner performs no build or installation.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import stat
import struct
import subprocess
import sys
import zlib


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def native_static_binary(path: Path) -> dict:
    require(path.is_file() and os.access(path, os.X_OK), "missing executable: " + str(path))
    data = path.read_bytes()
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01", "expected little-endian ELF64")
    require(struct.unpack_from("<H", data, 18)[0] == 183, "expected native AArch64 ELF")
    require(struct.unpack_from("<H", data, 16)[0] in (2, 3), "expected executable ELF type")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(size >= 56 and count > 0 and offset + size * count <= len(data), "invalid program headers")
    for i in range(count):
        header = offset + i * size
        kind = struct.unpack_from("<I", data, header)[0]
        require(kind != 3, "dynamic interpreter is outside this static qualification")
        if kind == 2:
            start = struct.unpack_from("<Q", data, header + 8)[0]
            length = struct.unpack_from("<Q", data, header + 32)[0]
            require(length % 16 == 0 and start + length <= len(data), "invalid dynamic table")
            for cursor in range(start, start + length, 16):
                tag = struct.unpack_from("<q", data, cursor)[0]
                if tag == 0:
                    break
                require(tag != 1, "external dynamic dependency is outside this static qualification")
    return {"sha256": digest(data), "bytes": len(data), "elf_machine": 183,
            "mode": stat.S_IMODE(path.stat().st_mode)}


def qualify(paths: dict[str, dict[str, Path]], output: Path) -> dict:
    ids = os.getresuid() if hasattr(os, "getresuid") else (os.getuid(), os.geteuid())
    require(0 not in ids, "run as an ordinary user")
    require(platform.machine() == "aarch64", "native AArch64 execution is required")
    output = output.parent.resolve(strict=True) / output.name
    require(not output.exists() and not output.is_symlink(), "output must be new")
    identities = {}
    for role, programs in paths.items():
        identities[role] = {}
        for name, path in programs.items():
            paths[role][name] = path.resolve(strict=True)
            require(not paths[role][name].is_relative_to(output), "binary cannot be within new output")
            identities[role][name] = native_static_binary(paths[role][name])
    output.mkdir(mode=0o700)
    report = {"schema": "ostadix.ocore-native-source-comparison/v1", "passed": False,
              "runner_sha256": digest(Path(__file__).read_bytes()), "uid": os.getuid(),
              "resuid": list(ids), "architecture": platform.machine(),
              "host_python_release": platform.release(), "runner": "direct native subprocess",
              "providers": "Not inferred from execution; consult exact artifact-bound build evidence for source ownership.",
              "artifacts": identities, "steps": [], "checks": {}}
    context = Path("/proc/self/attr/current")
    if context.is_file():
        report["selinux_context"] = context.read_text().strip("\0\n")
    environment = os.environ.copy()
    for name in ("LD_PRELOAD", "LD_LIBRARY_PATH"):
        environment.pop(name, None)
    environment["LC_ALL"] = "C"

    def invoke(role: str, program: str, label: str, args: list[str], data: bytes):
        process = subprocess.Popen([str(paths[role][program]), *args], cwd=output,
                                   env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        timed_out = False
        leader_reaped = False
        stdout = stderr = b""
        try:
            stdout, stderr = process.communicate(data, timeout=20)
            leader_reaped = True
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
                leader_reaped = True
            except subprocess.TimeoutExpired as error:
                stdout, stderr = error.output or b"", error.stderr or b""
                for pipe in (process.stdin, process.stdout, process.stderr):
                    if pipe:
                        pipe.close()
                try:
                    process.wait(timeout=5)
                    leader_reaped = True
                except subprocess.TimeoutExpired:
                    pass
        step = {"name": label, "role": role, "program": program, "arguments": args,
                "input_bytes": len(data), "input_sha256": digest(data),
                "status": process.returncode, "timed_out": timed_out,
                "leader_reaped": leader_reaped, "stdout_bytes": len(stdout),
                "stdout_sha256": digest(stdout), "stderr_bytes": len(stderr),
                "stderr_sha256": digest(stderr)}
        report["steps"].append(step)
        (output / (label + "." + role + ".stdout")).write_bytes(stdout)
        (output / (label + "." + role + ".stderr")).write_bytes(stderr)
        require(not timed_out, "native command timed out: " + label + "/" + role)
        return process.returncode, stdout, stderr

    def compare(label: str, args: list[str], data: bytes, success: bool = True):
        reference = invoke("reference", "zpipe", label, args, data)
        owned = invoke("ocore", "zpipe", label, args, data)
        require(reference == owned, "reference mismatch: " + label)
        require((reference[0] == 0) == success, "unexpected reference status: " + label)
        return owned

    try:
        examples = {}
        gzip_outputs = {}
        markers = (b"uncompress(): hello, hello!", b"gzread(): hello, hello!",
                   b"gzgets() after gzseek:  hello!", b"inflate(): hello, hello!",
                   b"large_inflate(): OK", b"after inflateSync(): hello, hello!",
                   b"inflate with dictionary: hello, hello!")
        for role in ("reference", "ocore"):
            filename = role + ".gz"
            examples[role] = invoke(role, "example", "example", [filename], b"")
            require(examples[role][0] == 0 and not examples[role][2], "example failed: " + role)
            require(all(marker in examples[role][1] for marker in markers), "upstream marker missing: " + role)
            gzip_outputs[role] = (output / filename).read_bytes()
            require(gzip.decompress(gzip_outputs[role]) == b"hello, hello!\0", "wrong example gzip content")
        require(examples["reference"] == examples["ocore"], "upstream example output mismatch")
        require(gzip_outputs["reference"] == gzip_outputs["ocore"], "upstream gzip bytes mismatch")
        report["checks"]["upstream_example_exact"] = True
        report["gzip_sha256"] = digest(gzip_outputs["ocore"])
        payloads = {"empty": b"", "small": b"O-core native source\0\xff\n",
                    "mixed": bytes(range(256)) * 2048 + b"".join(
                        hashlib.sha256(i.to_bytes(4, "little")).digest() for i in range(16384)) +
                        b"Omerge native source gate\0\xff"}
        report["inputs"] = {name: {"bytes": len(value), "sha256": digest(value)}
                            for name, value in payloads.items()}
        mixed_compressed = b""
        for name, payload in payloads.items():
            _, compressed, error = compare(name + "-compress", [], payload)
            require(not error and zlib.decompress(compressed) == payload, "independent decode mismatch: " + name)
            _, decoded, error = compare(name + "-decompress", ["-d"], compressed)
            require(not error and decoded == payload, "roundtrip mismatch: " + name)
            _, decoded, error = compare(name + "-cross-decode", ["-d"], zlib.compress(payload, 1))
            require(not error and decoded == payload, "independent encoder mismatch: " + name)
            if name == "mixed":
                mixed_compressed = compressed
        report["checks"]["empty_small_mixed_exact"] = True
        report["checks"]["independent_codec_crosschecks"] = True
        corrupt = bytearray(mixed_compressed)
        corrupt[len(corrupt) // 2] ^= 0x40
        for label, payload in (("corrupt", bytes(corrupt)), ("truncated", mixed_compressed[:-4])):
            status, _, error = compare(label, ["-d"], payload, False)
            require(status == 253 and error == b"zpipe: invalid or incomplete deflate data\n",
                    "malformed input did not produce expected upstream error: " + label)
        report["checks"]["malformed_status_and_partial_output_exact"] = True
        after = {role: {name: native_static_binary(path) for name, path in programs.items()}
                 for role, programs in paths.items()}
        require(after == identities, "input executable changed during qualification")
        report["checks"]["input_artifacts_unchanged"] = True
        report["passed"] = True
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("ocore", "reference"):
        for name in ("example", "zpipe"):
            parser.add_argument("--" + role + "-" + name, type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths = {role: {name: getattr(args, role + "_" + name) for name in ("example", "zpipe")}
             for role in ("ocore", "reference")}
    try:
        report = qualify(paths, args.output)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, "native comparison: " + str(error) + "\n")
    print(json.dumps({"passed": report["passed"], "checks": report["checks"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
