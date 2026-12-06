#!/usr/bin/env python3
"""Verify a signed omerge BusyBox import, then execute it in the RV64 supervisor under QEMU."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import platform
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

import build_okernel_debian_carrier as carrier
import omerge_origins as origins

ROOT = Path(__file__).resolve().parents[1]
SLOT = ROOT / "ocore/slots/lkl"
BUILDER = SLOT / "riscv64/build-supervisor.sh"
BUSYBOX = "usr/bin/busybox"
MARKERS = (
    "RV64 Linux slot boot: PASS",
    "RV64 Linux personality entered U-mode: PASS",
    "RV64 Linux personality stdout: Linux 6.18.0+",
    "RV64 Linux personality exit_group=0: PASS",
    "RV64 signed Debian execution: PASS",
)


def checked_file(base: Path, name: str) -> Path:
    if Path(name).name != name or name in {"", ".", ".."}:
        raise ValueError(f"expected basename in import receipt: {name!r}")
    result = base / name
    if result.is_symlink() or not result.is_file():
        raise ValueError(f"missing retained regular file: {result}")
    return result


def archive_binary(archive: Path) -> bytes:
    # The selected archive has already matched the signed Packages record.
    data = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", archive], timeout=60)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        members = [m for m in tar if Path(m.name).as_posix() == BUSYBOX]
        if len(members) != 1 or not members[0].isreg():
            raise ValueError("archive must supply one regular usr/bin/busybox")
        return tar.extractfile(members[0]).read()


def validate_elf(staged: Path, inventory: dict, archive_bytes: bytes) -> None:
    data = staged.read_bytes()
    if (inventory.get("type") != "file" or inventory.get("bytes") != len(data)
            or inventory.get("sha256") != hashlib.sha256(data).hexdigest() or data != archive_bytes):
        raise ValueError("staged BusyBox, root inventory and signed package payload differ")
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", data, 16) != (2, 243):
        raise ValueError("expected a static RISC-V ELF64 executable")
    if struct.unpack_from("<I", data, 48)[0] & 6 != 4:
        raise ValueError("expected double-float RV64 Linux ABI")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    if size != 56 or not count or offset + size * count > len(data):
        raise ValueError("invalid program header table")
    types = [struct.unpack_from("<I", data, offset + i * size)[0] for i in range(count)]
    if 1 not in types or 2 in types or 3 in types:
        raise ValueError("BusyBox must be statically linked")


def verify_release(signed: Path, keyring: Path, gpg_home: str) -> list[str]:
    # Debian may co-sign with keys of adjacent distributions. gpgv returns
    # 2 for an unknown co-signer even when a pinned signature is valid.
    result = subprocess.run(["gpgv", "--homedir", gpg_home, "--status-fd", "1", "--keyring", keyring, signed],
                            capture_output=True, text=True, timeout=60)
    status = [line.split()[1:] for line in result.stdout.splitlines() if line.startswith("[GNUPG:] ")]
    signers = {row[-1] for row in status if row[0] == "VALIDSIG"}
    unknown = {row[1] for row in status if row[0] == "NO_PUBKEY"}
    errors = {row[1] for row in status if row[0] == "ERRSIG"}
    fatal = {"BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NODATA", "FAILURE", "ERROR"}
    if (not signers or not signers <= carrier.KEY_FINGERPRINTS or any(row[0] in fatal for row in status)
            or (result.returncode != 0 and not (result.returncode == 2 and errors and errors == unknown))):
        raise ValueError(f"signature verification failed for {signed.name}: {result.stderr.strip()}")
    return sorted(signers)


def verify_import(directory: Path) -> tuple[Path, dict]:
    receipt = checked_file(directory, "receipt.json")
    record = json.loads(receipt.read_bytes())
    if (record["schema"] != "omerge-deb-import-v1" or record["ok"] is not True
            or record["architecture"] != "riscv64" or record["maintainer_scripts_run"] is not False
            or record["requested_packages"] != ["busybox-static"] or len(record["packages"]) != 1):
        raise ValueError("requires a successful single busybox-static riscv64 import")
    package = record["packages"][0]
    if package["package"] != "busybox-static" or package["architecture"] != "riscv64":
        raise ValueError("unexpected package or architecture")
    apt = directory / "apt"
    lists = apt / "var/lib/apt/lists"
    keyring = checked_file(apt, "debian-archive.pgp")
    if carrier.keyring_fingerprints(keyring) != carrier.KEY_FINGERPRINTS:
        raise ValueError("retained keyring differs from pinned Debian 13 keys")
    releases = record["release_files"]
    signature_keys = {}
    with tempfile.TemporaryDirectory() as gpg_home:
        for release in releases:
            signed = checked_file(lists, release["file"])
            signature_keys[signed.name] = verify_release(signed, keyring, gpg_home)
    indexes = origins.release_indexes(lists, releases, "riscv64")
    if set(indexes) != {"trixie", "trixie-updates", "trixie-security"}:
        raise ValueError("expected all three signed Debian trixie releases")
    by_hash = {release["sha256"]: release["file"] for release in releases}
    archive = checked_file(apt / "var/cache/apt/archives", package["file"])
    if archive.stat().st_size != package["bytes"] or carrier.iso.sha(archive) != package["sha256"]:
        raise ValueError("retained archive differs from import receipt")
    if not package["signed_origins"]:
        raise ValueError("missing signed package origin")
    for origin in package["signed_origins"]:
        release_hash, index = origin["release_sha256"], origin["index"]
        if index not in {f"{component}/binary-riscv64/Packages" for component in carrier.COMPONENTS.split()}:
            raise ValueError("unexpected Packages index")
        suite, entries = next(((s, t) for s, (h, t) in indexes.items() if h == release_hash), (None, {}))
        if index not in entries or entries[index][0] != origin["index_sha256"]:
            raise ValueError("signed release does not attest the recorded Packages index")
        prefix = by_hash[release_hash].removesuffix("InRelease") + index.replace("/", "_")
        candidates = [p for p in lists.iterdir() if p.name in
                      {prefix + suffix for suffix in ("", ".lz4", ".gz", ".xz", ".bz2", ".zst")}]
        if len(candidates) != 1:
            raise ValueError("expected one retained Packages index")
        mirror = record["distribution"]["security_mirror" if suite == "trixie-security" else "mirror"]
        matches = origins.matching_packages(candidates[0], entries[index], mirror.rstrip("/") + "/",
                                            {package["sha256"].encode(): package})
        if package["sha256"] not in matches:
            raise ValueError("signed Packages index does not attest the BusyBox archive")
    staged = directory / "root" / BUSYBOX
    if staged.is_symlink() or staged.resolve(strict=True) != staged:
        raise ValueError("expected regular BusyBox under import root")
    payload = archive_binary(archive)
    validate_elf(staged, record["root_inventory"][BUSYBOX], payload)
    elf = {"path": str(staged), "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest()}
    return staged, {"receipt": carrier.iso.identity(receipt), "keyring": carrier.iso.identity(keyring),
                    "release_signers": signature_keys, "archive": carrier.iso.identity(archive), "package": package, "elf": elf}


def check_serial(raw: bytes) -> None:
    lines = raw.decode("utf-8", errors="replace").splitlines()
    if any(line.startswith("RV64 Linux personality FAIL:") for line in lines):
        raise ValueError("guest reported a personality failure")
    if not any(line.startswith("OpenSBI v") for line in lines):
        raise ValueError("missing OpenSBI boot banner")
    if [line for line in lines if line in MARKERS] != list(MARKERS):
        raise ValueError("missing, duplicated or out-of-order personality serial records")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--import-dir", required=True, type=Path)
    parser.add_argument("--lkl-object", required=True, type=Path)
    parser.add_argument("--qemu", default=os.getenv("QEMU_RISCV64_BIN", "qemu-system-riscv64"))
    parser.add_argument("--opensbi", type=Path, default=os.getenv("OPENSBI_BIN"), required=not os.getenv("OPENSBI_BIN"))
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args(argv)
    out = carrier.iso.new_output(args.output_dir)
    receipt = {"schema": "omerge-rv64-personality-v1", "ok": False, "machine": "QEMU virt",
               "harts": 1, "ram_mib": 256, "execution": "RV64 system emulation",
               "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()},
               "commands": []}

    def run(label, command, timeout):
        command = list(map(str, command))
        log = {"argv": command, "cwd": str(ROOT)}
        receipt["commands"].append(log)
        with (out / f"{label}.stdout").open("wb") as stdout, (out / f"{label}.stderr").open("wb") as stderr:
            result = subprocess.run(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    timeout=timeout)
        log["returncode"] = result.returncode
        if result.returncode:
            raise ValueError(f"{label} exited {result.returncode}; see {out}/{label}.stderr")

    try:
        if args.timeout <= 0:
            raise ValueError("timeout must be positive")
        busybox, receipt["import"] = verify_import(args.import_dir.resolve(strict=True))
        lkl = args.lkl_object.resolve(strict=True)
        with lkl.open("rb") as obj:
            header = obj.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or header[16:20] != struct.pack("<HH", 1, 243):
            raise ValueError("expected an RV64 ELF relocatable lkl.o")
        firmware = args.opensbi.resolve(strict=True)
        qemu = shutil.which(args.qemu)
        if not qemu:
            raise ValueError("qemu-system-riscv64 is required")
        cc = shutil.which(os.environ.get("CC", "gcc"))
        ocorec = shutil.which(os.environ.get("OCOREC_BIN", str(ROOT / "target/debug/ocorec")))
        if not cc or not ocorec:
            raise ValueError("builder requires CC and OCOREC_BIN")
        files = [Path(qemu).resolve(), firmware, lkl, busybox, Path(__file__).resolve(), Path(cc), Path(ocorec),
                 Path(carrier.__file__), Path(origins.__file__), Path(carrier.iso.__file__),
                 ROOT / "ocore/runtime/riscv64/linux_slot.oc", ROOT / "ocore/boot/riscv64/entry.S",
                 *[p for p in sorted((SLOT / "riscv64").glob("*")) if p.is_file()],
                 SLOT / "okslot.c", SLOT / "okslot.h", SLOT / "okslot_switch_riscv64.S"]
        receipt["inputs"] = [carrier.iso.identity(p) for p in files]
        for name, tool in (("qemu", qemu), ("cc", cc), ("ocorec", ocorec)):
            run(name + "-version", [tool, "--version"], 30)
        build = out / "build"
        run("build", [BUILDER, lkl, busybox, build], args.timeout)
        supervisor = build / "supervisor.elf"
        # The builder links a byte-for-byte .incbin of the verified user ELF.
        # Check the actual firmware input before any stdout can count as evidence.
        embedded = busybox.read_bytes()
        if (hashlib.sha256(embedded).hexdigest() != receipt["import"]["elf"]["sha256"]
                or supervisor.read_bytes().count(embedded) != 1):
            raise ValueError("linked supervisor must contain the signed BusyBox ELF exactly once")
        receipt["supervisor"] = carrier.iso.identity(supervisor)
        serial = out / "qemu.stdout"
        run("qemu", [qemu, "-M", "virt", "-smp", "1", "-m", "256M", "-accel", "tcg", "-nographic",
                     "-monitor", "none", "-no-reboot", "-bios", firmware, "-kernel", supervisor], args.timeout)
        check_serial(serial.read_bytes())
        receipt["serial"] = carrier.iso.identity(serial)
        if receipt["inputs"] != [carrier.iso.identity(p) for p in files] or receipt["supervisor"] != carrier.iso.identity(supervisor):
            raise ValueError("input or supervisor changed during execution")
        receipt["ok"] = True
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        receipt["error"] = str(error)
        print(f"RV64 personality gate failed: {error}", file=sys.stderr)
    finally:
        carrier.iso.save(out / "receipt.json", receipt)
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
