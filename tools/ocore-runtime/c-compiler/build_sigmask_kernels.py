#!/usr/bin/env python3
"""Build two unmodified Linux kernels for isolated signal-mask measurements.

Supply linux_7.0.0.orig.tar.gz as recorded in the Ubuntu linux 7.0.0-56.56
source package. Requires Python 3.11+, GNU tar, GNU Make, flex, bison, bc,
an LLVM suite on PATH (tested with 21), libc headers and normal Kbuild host
prerequisites. No network or system installation. Keep the output directory
for replay, including both architecture-specific .config files and logs.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ARCHIVE_SHA256 = "c6343795c8c7e4feff55f5b309365c8e0eaf49cd6abcb412e32315313f149536"
BASE = ("EXPERT MULTIUSER PRINTK BINFMT_ELF BLK_DEV_INITRD RD_GZIP BLOCK BLK_DEV "
        "TTY VIRTIO_MENU VIRTIO VIRTIO_MMIO VIRTIO_BLK DEVTMPFS POSIX_TIMERS "
        "MMU 64BIT OF").split()
LANES = {
    "arm64": ("aarch64-aapcs64", "ARM_AMBA ARM_GIC ARM_GIC_V3 ARM_ARCH_TIMER "
              "SERIAL_AMBA_PL011 SERIAL_AMBA_PL011_CONSOLE ARM_PSCI_FW"),
    "riscv": ("riscv64-lp64d", "ARCH_RV64I ARCH_VIRT RISCV_SBI RISCV_TIMER RISCV_INTC "
              "SIFIVE_PLIC RISCV_ISA_C FPU SERIAL_8250 SERIAL_8250_CONSOLE SERIAL_OF_PLATFORM"),
}
TOOLS = ("tar make flex bison bc clang ld.lld llvm-ar llvm-nm llvm-objcopy llvm-objdump "
         "llvm-readelf llvm-strip").split()


def pin(file):
    with file.open("rb") as stream:
        return dict(bytes=file.stat().st_size, sha256=hashlib.file_digest(stream, "sha256").hexdigest())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def configuration(file, arch):
    enabled = {s[7:-2] for s in file.read_text().splitlines() if s.startswith("CONFIG_") and s.endswith("=y")}
    required = set(BASE + LANES[arch][1].split())
    require(required <= enabled, f"{arch} missing options {sorted(required - enabled)}")
    require(not enabled.intersection(("NET", "MODULES")), "unexpected network or loadable-module support")


def build(archive, root, report):
    require(not any(ch.isspace() for ch in str(root)), "Kbuild requires a whitespace-free output directory")
    report.update(source=pin(archive), builder=pin(Path(__file__)))
    require(report["source"]["sha256"] == ARCHIVE_SHA256, "wrong Linux source archive")
    env = dict(PATH=os.environ["PATH"], HOME=str(root), LC_ALL="C", TZ="UTC", TMPDIR=str(root),
               SOURCE_DATE_EPOCH="0", KBUILD_BUILD_TIMESTAMP="1970-01-01 00:00:00 +0000",
               KBUILD_BUILD_USER="ostadix", KBUILD_BUILD_HOST="guest", KBUILD_BUILD_VERSION="1")
    programs = {}
    for tool in TOOLS:
        program = shutil.which(tool)
        require(program, f"missing {tool}")
        programs[tool] = Path(program)
    report["tools"] = {name: pin(path) for name, path in programs.items()}

    def run(label, *arguments):
        argv = list(map(str, arguments))
        record = dict(name=label, argv=argv, log=label + ".log")
        report["commands"].append(record)
        log = root / record["log"]
        with log.open("xb") as stream:
            result = subprocess.run(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=stream, stderr=subprocess.STDOUT)
        record.update(status=result.returncode, output=pin(log))
        require(result.returncode == 0, f"{label} failed, see {log}")

    run("llvm", "clang", "--version")
    run("extract", "tar", "--no-same-owner", "-xzf", archive)
    source = root / "linux-7.0"
    for arch, (key, features) in LANES.items():
        obj = root / arch
        obj.mkdir()
        make = ["make", "-C", source, f"O={obj}", "ARCH=" + arch, "LLVM=1", "LLVM_IAS=1", "-j2"]
        run(arch + "-tiny", *make, "tinyconfig")
        config = obj / ".config"
        args = [s for name in BASE + features.split() for s in ("--enable", name)]
        run(arch + "-config", source / "scripts/config", "--file", config, *args,
            "--disable", "NET", "--disable", "MODULES", "--set-str", "LOCALVERSION", "-ostadix-sigmask")
        run(arch + "-resolve", *make, "olddefconfig")
        configuration(config, arch)
        run(arch + "-build", *make, "Image")
        configuration(config, arch)
        report["kernels"][key] = dict(image=pin(obj / "arch" / arch / "boot/Image"), config=pin(config))
    require(report["source"] == pin(archive), "source archive changed")
    require(report["tools"] == {name: pin(path) for name, path in programs.items()}, "tool changed")
    report["status"] = "BUILT"


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--linux-archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        args.output.mkdir(parents=True, mode=0o700)
    except OSError as error:
        parser.error(f"choose an unused output directory ({error})")
    report = dict(schema="ostadix.glibc-sigmask-kernels/v1", status="FAILED", kernels={}, commands=[], failures=[])
    try:
        build(args.linux_archive.resolve(strict=True), args.output.resolve(strict=True), report)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report["failures"].append(str(error))
    manifest = args.output / "kernels.json"
    manifest.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(report=str(manifest), status=report["status"], failures=report["failures"])))
    return 0 if report["status"] == "BUILT" else 1


if __name__ == "__main__":
    sys.exit(main())
