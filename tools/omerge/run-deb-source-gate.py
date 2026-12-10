#!/usr/bin/env python3
"""Compile signed upstream zlib examples, test them, and install/remove a local .deb.

Run as the ordinary user that owns a fresh Omerge Debian import. PRoot translates
paths; it is not a hostile-code sandbox. No host package database is used.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import stat
import subprocess
import sys
import zlib

PACKAGE = "omerge-source-smoke"
SOURCE = "usr/share/doc/zlib1g-dev/examples/"
TARGETS = {"aarch64": ("arm64", 183), "x86_64": ("amd64", 62), "riscv64": ("riscv64", 243)}


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_import(directory: Path, architecture: str) -> dict:
    receipt = json.loads((directory / "receipt.json").read_text())
    require(receipt.get("schema") == "omerge-deb-import-v1" and receipt.get("ok") is True,
            "a successful Omerge import receipt is required")
    require(receipt.get("architecture") == architecture, "foreign-ISA execution is not allowed")
    inventory = receipt.get("root_inventory")
    require(isinstance(inventory, dict) and bool(inventory), "missing imported file inventory")
    root = directory / "root"
    # Recheck the recorded inputs. This does not re-authenticate an untrusted
    # receipt: use one produced by Omerge's pinned signed-origin import.
    for name, expected in inventory.items():
        relative = Path(name)
        require(not relative.is_absolute() and ".." not in relative.parts, "invalid inventory path")
        target = root / relative
        if expected["type"] == "symlink":
            require(target.is_symlink() and os.readlink(target) == expected["target"], "changed link: " + name)
        elif expected["type"] == "file":
            require(target.is_file() and not target.is_symlink() and target.resolve().is_relative_to(root),
                    "changed file boundary: " + name)
            require(target.stat().st_size == expected["bytes"] and sha(target) == expected["sha256"] and
                    stat.S_IMODE(target.stat().st_mode) == expected["mode"], "changed imported file: " + name)
        else:
            raise ValueError("unsupported inventory entry: " + name)
    for name in ("example.c", "zpipe.c"):
        require(SOURCE + name in inventory, "signed zlib example is missing")
    return receipt


def run_gate(directory: Path, output: Path) -> dict:
    ids = os.getresuid() if hasattr(os, "getresuid") else (os.getuid(), os.geteuid())
    require(0 not in ids, "run this gate as an ordinary user, not root")
    require(platform.machine() in TARGETS, "unqualified native ISA")
    architecture, elf_machine = TARGETS[platform.machine()]
    directory = directory.resolve(strict=True)
    root = (directory / "root").resolve(strict=True)
    output = output.resolve(strict=False)
    require(not output.exists() and not output.is_symlink(), "output directory must be new")
    require(not output.is_relative_to(directory) and not directory.is_relative_to(output), "keep output separate from import")
    require(shutil.disk_usage(directory).free >= (1 << 30) + (32 << 20), "gate needs its 1 GiB free-space reserve")
    receipt = verify_import(directory, architecture)
    gcc = (root / "usr/bin/gcc").resolve(strict=True)
    require(gcc.is_relative_to(root), "compiler symlink escapes the imported root")
    header = gcc.read_bytes()[:64]
    require(header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == elf_machine,
            "compiler is not a native little-endian ELF64 executable")
    payload_paths = (root / "opt" / PACKAGE, root / "usr/share/doc" / PACKAGE)
    require(all(not path.exists() and not path.is_symlink() for path in payload_paths),
            "preserve an existing fixture package")
    proot = shutil.which("proot")
    require(proot is not None, "native PRoot is required")
    output.mkdir(mode=0o700, parents=True)
    report = {"schema": "ostadix.omerge-deb-source-gate/v1", "passed": False,
              "host_uid": os.getuid(), "architecture": architecture, "host_python_release": platform.release(),
              "receipt_sha256": sha(directory / "receipt.json"), "gate_sha256": sha(Path(__file__)),
              "sources": {name: sha(root / SOURCE / name) for name in ("example.c", "zpipe.c")},
              "packages": [{key: p[key] for key in ("package", "version", "architecture", "sha256")}
                           for p in receipt["packages"]], "steps": [], "checks": {}}
    environment = os.environ.copy()
    for key in ("LD_PRELOAD", "LD_LIBRARY_PATH"):
        environment.pop(key, None)
    proot_help = subprocess.run([proot, "--help"], env=environment, capture_output=True,
                                check=True, timeout=15).stdout
    # Termux PRoot documents this compatibility mode for Android's hard-link
    # restriction. Normal Linux PRoot can use ordinary filesystem hard links.
    link_options = ["--link2symlink"] if b"--link2symlink" in proot_help else []
    report["proot_link2symlink"] = bool(link_options)
    for name in ("dev", "proc", "tmp", "opt"):
        require(not (root / name).is_symlink(), "runtime directory must not be a symlink: " + name)
        (root / name).mkdir(exist_ok=True)
    # The package import intentionally skips maintainer scripts. Supply only
    # the documented helper aliases needed by this disposable runtime.
    for name in ("sh", "env", "rm", "rmdir", "mkdir", "cp", "chmod", "ln", "cat", "diff"):
        link = root / "usr/bin" / name
        if not link.exists() and not link.is_symlink():
            link.symlink_to("busybox")
    base = [proot, "--kill-on-exit", *link_options, "-0", "-r", str(root), "-b", "/dev", "-b", "/proc",
            "-b", str(output) + ":/tmp", "-w", "/tmp", "/usr/bin/env", "-i",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/tmp", "TMPDIR=/tmp", "LC_ALL=C"]

    def execute(label: str, arguments: list[str], data: bytes = b"", success: bool = True):
        process = subprocess.Popen([*base, *arguments], env=environment, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        timed_out = False
        try:
            stdout, stderr = process.communicate(data, timeout=90)
        except subprocess.TimeoutExpired:
            timed_out = True
            # This unreaped child owns the new process group; do not target an
            # external PID. Stop its descendants before collecting output.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired as error:
                stdout, stderr = error.output or b"", error.stderr or b""
                # A detached descendant may retain a pipe. Do not wait for it
                # indefinitely or signal a process outside our own group.
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        (output / (label + ".stdout")).write_bytes(stdout)
        (output / (label + ".stderr")).write_bytes(stderr)
        report["steps"].append({"name": label, "arguments": arguments, "status": process.returncode,
                                "timed_out": timed_out, "leader_reaped": process.returncode is not None,
                                "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                                "stderr_sha256": hashlib.sha256(stderr).hexdigest()})
        if timed_out:
            raise RuntimeError("timed out: " + label)
        require((process.returncode == 0) == success, "unexpected command status: " + label)
        return stdout, stderr

    try:
        kernel, _ = execute("kernel-release", ["/usr/bin/busybox", "uname", "-r"])
        report["kernel"] = kernel.decode().strip()
        version, _ = execute("compiler-version", ["/usr/bin/gcc", "--version"])
        report["compiler"] = version.decode().splitlines()[0]
        for name in ("example", "zpipe"):
            execute("compile-" + name, ["/usr/bin/gcc", "-O2", "-Wall", "-Wextra", "-static-pie",
                    "/" + SOURCE + name + ".c", "-lz", "-o", "/tmp/" + name])
            elf, _ = execute("elf-" + name, ["/usr/bin/readelf", "-l", "-d", "/tmp/" + name])
            header = (output / name).read_bytes()[:64]
            require(int.from_bytes(header[18:20], "little") == elf_machine and
                    b"INTERP" not in elf and b"(NEEDED)" not in elf, "binary is not native static ELF")
        (output / "invalid.c").write_text("#error OMERGE_EXPECTED_INVALID_SOURCE\n")
        _, error = execute("invalid-source", ["/usr/bin/gcc", "/tmp/invalid.c", "-o", "/tmp/invalid"], success=False)
        require(b"OMERGE_EXPECTED_INVALID_SOURCE" in error and not (output / "invalid").exists(),
                "invalid-source rejection was not proven")
        example, _ = execute("example", ["/tmp/example", "/tmp/example.gz"])
        markers = (b"uncompress(): hello, hello!", b"gzread(): hello, hello!", b"gzgets() after gzseek:  hello!",
                   b"inflate(): hello, hello!", b"large_inflate(): OK", b"after inflateSync(): hello, hello!",
                   b"inflate with dictionary: hello, hello!")
        require(all(marker in example for marker in markers), "missing upstream example result")
        require(gzip.decompress((output / "example.gz").read_bytes()) == b"hello, hello!\0", "gzip result mismatch")
        # Binary data spans many 16 KiB zpipe chunks, including all byte values.
        payload = bytes(range(256)) * 2048 + b"".join(
            hashlib.sha256(i.to_bytes(4, "little")).digest() for i in range(16384)) + b"Omerge native source gate\0\xff"
        compressed, _ = execute("compress", ["/tmp/zpipe"], payload)
        require(zlib.decompress(compressed) == payload, "independent decompression mismatch")
        decoded, _ = execute("decompress", ["/tmp/zpipe", "-d"], compressed)
        require(decoded == payload, "source-built roundtrip mismatch")
        cross, _ = execute("cross-decompress", ["/tmp/zpipe", "-d"], zlib.compress(payload, 1))
        require(cross == payload, "independent compression mismatch")
        corrupt = bytearray(compressed)
        corrupt[len(corrupt) // 2] ^= 0x40
        for label, value in (("corrupt", bytes(corrupt)), ("truncated", compressed[:-4])):
            _, error = execute(label, ["/tmp/zpipe", "-d"], value, success=False)
            require(b"invalid or incomplete deflate data" in error, "wrong malformed-input failure")
        report["checks"].update(source_build=True, native_static_elf=True, invalid_source_rejected=True,
                               upstream_examples=True, gzip_independent_check=True, roundtrip_bytes=len(payload),
                               independent_codec_crosscheck=True, corrupt_and_truncated_rejected=True)
        package = output / "package"
        (package / "DEBIAN").mkdir(parents=True)
        target = package / "opt" / PACKAGE / "bin"
        target.mkdir(parents=True)
        for name in ("example", "zpipe"):
            shutil.copy2(output / name, target / name)
        # Both binaries are static, so this fixture intentionally needs no
        # packages registered in the otherwise empty private dpkg database.
        (package / "DEBIAN/control").write_text(
            "Package: " + PACKAGE + "\nVersion: 1.0\nArchitecture: " + architecture +
            "\nMaintainer: Local Omerge validation <noreply@example.invalid>\n"
            "Description: Native source-built zlib example qualification fixture\n")
        copyright_dir = package / "usr/share/doc" / PACKAGE
        copyright_dir.mkdir(parents=True)
        shutil.copy2(root / "usr/share/doc/zlib1g-dev/copyright", copyright_dir / "copyright")
        execute("build-deb", ["/usr/bin/dpkg-deb", "--root-owner-group", "--build", "/tmp/package", "/tmp/" + PACKAGE + ".deb"])
        state = output / "dpkg-state"
        (state / "updates").mkdir(parents=True)
        (state / "status").touch()
        dpkg = ["/usr/bin/dpkg", "--instdir=/", "--admindir=/tmp/dpkg-state", "--log=/tmp/dpkg.log"]
        execute("install-deb", [*dpkg, "--install", "/tmp/" + PACKAGE + ".deb"])
        installed = "/opt/" + PACKAGE + "/bin/"
        status, _ = execute("package-status", ["/usr/bin/dpkg-query", "--admindir=/tmp/dpkg-state", "-W", "-f=${Status}", PACKAGE])
        require(status == b"install ok installed", "package installation was not registered")
        require(all(sha(root / installed.lstrip("/") / name) == sha(output / name)
                    for name in ("example", "zpipe")), "installed file hash mismatch")
        installed_result, _ = execute("installed-binary", [installed + "zpipe", "-d"], compressed)
        require(installed_result == payload, "installed binary failed")
        execute("remove-deb", [*dpkg, "--purge", PACKAGE])
        require(all(not path.exists() and not path.is_symlink() for path in payload_paths),
                "package files remain after purge")
        execute("removed-package-status", ["/usr/bin/dpkg-query", "--admindir=/tmp/dpkg-state", "-W", PACKAGE], success=False)
        report["checks"].update(deb_built=True, private_install_registered=True, installed_binary_passed=True,
                               private_package_purged=True)
        report["artifacts"] = {name: sha(output / name) for name in ("example", "zpipe", PACKAGE + ".deb")}
        report["passed"] = True
    except BaseException as error:
        report["error"] = str(error)
        raise
    finally:
        (output / "result.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--import-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = run_gate(args.import_dir, args.output)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, "omerge source gate: " + str(error) + "\n")
    print(json.dumps({"passed": result["passed"], "checks": result["checks"], "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
