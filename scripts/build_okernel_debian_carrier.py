#!/usr/bin/env python3
"""Build an X12 ISO carrier from signed Debian 13 (trixie) amd64 packages.

The carrier is the Linux layer that drives physical hardware beneath the
captured O-core monitor. This profile takes the Debian kernel, all of its
modules, the Debian firmware packages and the userland the live scripts need
from the Debian archive, instead of copying the build host's installed files.

Original APT resolves and downloads the package closure in a private
configuration. It trusts only a keyring whose primary keys are exactly the
pinned Debian 13 archive keys, and APT verifies the signed Release files and
every package checksum. Packages are unpacked with dpkg-deb; no maintainer
script runs and nothing is installed on the host. No sudo is used and every
output directory is new.

The result uses the same carrier schema as `build_okernel_x12_iso.py carrier`
and is assembled into an ISO by `build_okernel_x12_iso.py build`. Including a
driver or firmware file is not a test of that device. Physical hardware,
native driver lowering and persistence remain unqualified.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pwd
import re
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("okernel_x12_iso", ROOT / "scripts/build_okernel_x12_iso.py")
iso = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(iso)

PROFILE = "debian-13-amd64"
SUITE = "trixie"
MIRROR = "http://deb.debian.org/debian"
SECURITY_MIRROR = "http://deb.debian.org/debian-security"
COMPONENTS = "main contrib non-free non-free-firmware"
# Debian 13 archive automatic, security automatic and stable release keys.
# Cross-checked on 2026-12-03 between https://ftp-master.debian.org/keys/ and
# the Ubuntu-signed debian-archive-keyring 2025.1ubuntu1 package.
KEY_FINGERPRINTS = frozenset({
    "04B54C3CDCA79751B16BC6B5225629DF75B188BD",
    "5E04A1E3223A19A20706E20F9904613D4CCE68C6",
    "41587F7DB8C774BCCF131416762F67A0B2C39DE4",
})
KERNEL_PACKAGE = "linux-image-amd64"
USERLAND = ("busybox-static", "bash", "tmux", "python3", "kmod", "iproute2", "wpasupplicant",
            "rfkill", "iw", "kbd", "console-setup-linux", "ncurses-base", "ncurses-term", "libc-bin")
FIRMWARE = ("firmware-linux", "firmware-amd-graphics", "firmware-atheros", "firmware-brcm80211",
            "firmware-cirrus", "firmware-intel-graphics", "firmware-intel-misc", "firmware-intel-sound",
            "firmware-iwlwifi", "firmware-libertas", "firmware-mediatek", "firmware-misc-nonfree",
            "firmware-nvidia-graphics", "firmware-qcom-soc", "firmware-realtek", "firmware-sof-signed",
            "firmware-ti-connectivity", "bluez-firmware")
# Debian builds these as modules; the host-captured kernel had them built in.
# The bootstrap needs them before it can find and mount the read-only ISO.
BOOTSTRAP_MODULES = ("squashfs", "cdrom", "xhci_pci", "ehci_pci", "ohci_pci", "uhci_hcd", "virtio_scsi")
MERGED = {"bin": "usr/bin", "sbin": "usr/sbin", "lib": "usr/lib", "lib64": "usr/lib64"}
MODULE_SUFFIXES = (".ko", ".ko.xz", ".ko.zst", ".ko.gz")


def keyring_fingerprints(keyring: Path) -> set[str]:
    with tempfile.TemporaryDirectory(prefix="okernel-debian-gpg-") as home:
        listing = subprocess.run([str(iso.tool("gpg")), "--homedir", home, "--batch", "--with-colons",
                                  "--show-keys", str(keyring)], capture_output=True, text=True, timeout=60)
    if listing.returncode:
        raise ValueError("keyring is unreadable: " + listing.stderr[-500:])
    primary, state = set(), None
    for line in listing.stdout.splitlines():
        fields = line.split(":")
        if fields[0] in ("pub", "sub", "sec", "ssb"):
            state = fields[0]
        elif fields[0] == "fpr" and state == "pub":
            primary.add(fields[9])
            state = None
    return primary


def apt_root(output: Path, keyring: Path, mirror: str, security: str, architecture: str = "amd64",
             backports_packages: tuple[str, ...] = ()) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", architecture):
        raise ValueError("invalid Debian architecture")
    if any(not re.fullmatch(r"[a-z0-9][a-z0-9+.\-]+", name) for name in backports_packages):
        raise ValueError("backports allowlist requires concrete package names")
    apt = output / "apt"
    for directory in ("etc/apt/sources.list.d", "etc/apt/trusted.gpg.d", "etc/apt/preferences.d", "etc/apt/apt.conf.d",
                      "var/lib/apt/lists/partial", "var/cache/apt/archives/partial", "var/lib/dpkg"):
        (apt / directory).mkdir(parents=True)
    (apt / "var/lib/dpkg/status").write_bytes(b"")
    shutil.copyfile(keyring, apt / "debian-archive.pgp")
    sources = "".join(
        f"Types: deb\nURIs: {uri}\nSuites: {suites}\nComponents: {COMPONENTS}\n"
        f"Architectures: {architecture}\nSigned-By: {apt / 'debian-archive.pgp'}\n\n"
        for uri, suites in ((mirror, f"{SUITE} {SUITE}-updates" + (f" {SUITE}-backports" if backports_packages else "")),
                            (security, f"{SUITE}-security")))
    (apt / "etc/apt/sources.list.d/debian.sources").write_text(sources)
    config = {
        "Dir": f"{apt}/", "Dir::State": f"{apt}/var/lib/apt/", "Dir::State::status": f"{apt}/var/lib/dpkg/status",
        "Dir::Cache": f"{apt}/var/cache/apt/", "Dir::Etc": f"{apt}/etc/apt/", "Dir::Etc::sourcelist": "/dev/null",
        "Dir::Etc::sourceparts": f"{apt}/etc/apt/sources.list.d/", "Dir::Etc::trusted": "/dev/null",
        "Dir::Etc::trustedparts": f"{apt}/etc/apt/trusted.gpg.d/", "Dir::Etc::preferencesparts": f"{apt}/etc/apt/preferences.d/",
        "APT::Architecture": architecture, "APT::Install-Recommends": "false", "APT::Install-Suggests": "false",
        "APT::Sandbox::User": pwd.getpwuid(os.getuid()).pw_name,
        "Acquire::Languages": "none", "Acquire::ForceHash": "SHA256", "Acquire::AllowInsecureRepositories": "false",
        "Acquire::AllowDowngradeToInsecureRepositories": "false", "Debug::NoLocking": "true",
    }
    (apt / "apt.conf").write_text("".join(f'{key} "{value}";\n' for key, value in config.items())
                                  + f'APT::Architectures {{ "{architecture}"; }};\n')
    if backports_packages:
        (apt / "etc/apt/preferences.d/omerge-backports").write_text(
            "Package: " + " ".join(backports_packages) + f"\nPin: release n={SUITE}-backports\nPin-Priority: 1001\n\n"
            f"Package: *\nPin: release n={SUITE}-backports\nPin-Priority: -1\n")
    return apt


def resolve_and_download(apt: Path, packages: list[str], output: Path, record: dict) -> list[dict]:
    environment = {"APT_CONFIG": str(apt / "apt.conf"), "LC_ALL": "C"}
    iso.run(record, "apt-update", [iso.tool("apt-get"), "update"], output, 900, environment)
    releases = []
    for path in sorted((apt / "var/lib/apt/lists").glob("*InRelease")):
        date = next((line.split(":", 1)[1].strip() for line in path.read_text(errors="replace").splitlines()
                     if line.startswith("Date:")), None)
        releases.append({"file": path.name, "bytes": path.stat().st_size, "sha256": iso.sha(path), "date": date})
    backports = record.get("distribution", {}).get("backports_packages", [])
    if len(releases) != (4 if backports else 3):
        raise ValueError("expected signed trixie, trixie-updates, trixie-security" +
                         (" and trixie-backports" if backports else "") + " Release files")
    record["release_files"] = releases
    plan = iso.run(record, "apt-plan", [iso.tool("apt-get"), "install", "--print-uris", "-qq", *packages],
                   output, 600, environment)
    selected = []
    for line in plan.stdout.decode().splitlines():
        uri, filename, size, checksum = line.split()
        uri = uri.strip("'")
        if not checksum.startswith("SHA256:") or not filename.endswith(".deb"):
            raise ValueError("APT planned a package without a SHA256 digest: " + line)
        selected.append({"uri": uri, "file": filename, "bytes": int(size), "sha256": checksum[7:]})
    if not selected:
        raise ValueError("APT planned no packages")
    if backports:
        # This optional staging lane preserves room for the running device.
        archive_bytes = sum(item["bytes"] for item in selected)
        budget = archive_bytes * 8 + (256 << 20)
        available = shutil.disk_usage(output).free
        record["storage_preflight"] = {"archive_bytes": archive_bytes, "estimated_budget_bytes": budget,
                                       "available_bytes": available, "reserve_bytes": 1 << 30}
        if available < budget + (1 << 30):
            raise ValueError("backports staging estimate would violate one-GiB reserve")
    iso.run(record, "apt-download", [iso.tool("apt-get"), "install", "--download-only", "-y", "-qq", *packages],
            output, 3600, environment)
    archives = apt / "var/cache/apt/archives"
    for item in selected:
        path = archives / item["file"]
        if not path.is_file() or path.stat().st_size != item["bytes"] or iso.sha(path) != item["sha256"]:
            raise ValueError("downloaded package differs from the signed index: " + item["file"])
        fields = subprocess.check_output([str(iso.tool("dpkg-deb")), "--show", "--showformat",
                                          "${Package}\t${Version}\t${Architecture}", str(path)], text=True)
        item["package"], item["version"], item["architecture"] = fields.split("\t")
        item["path"] = str(path)
    if len({item["package"] for item in selected}) != len(selected):
        raise ValueError("APT selected one package name twice")
    return sorted(selected, key=lambda item: item["package"])


def merged_path(name: str) -> PurePosixPath | None:
    path = PurePosixPath(name)
    parts = [part for part in path.parts if part not in (".", "")]
    if not parts:
        return None
    if path.is_absolute() or ".." in parts:
        raise ValueError("package member escapes the root: " + name)
    if parts[0] in MERGED:
        parts = [*MERGED[parts[0]].split("/"), *parts[1:]]
    return PurePosixPath(*parts)


def member_path(root: Path, relative: PurePosixPath, create_parents: bool) -> Path:
    directory = root
    for part in relative.parts[:-1]:
        directory /= part
        if directory.is_symlink():
            directory = directory.resolve(strict=True)
            if not directory.is_relative_to(root) or not directory.is_dir():
                raise ValueError("package directory link leaves the staging root: " + str(relative))
        if create_parents:
            directory.mkdir(mode=0o755, exist_ok=True)
    return directory / relative.name


def same_regular_member(path: Path, source, size: int) -> bool:
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        return False
    with path.open("rb") as existing:
        return all(block == existing.read(len(block)) for block in iter(lambda: source.read(1024 * 1024), b""))


def unpack(package: dict, root: Path, owners: dict) -> None:
    root = root.resolve(strict=True)
    command = [str(iso.tool("dpkg-deb")), "--fsys-tarfile", package["path"]]
    with (subprocess.Popen(command, stdout=subprocess.PIPE) as stream, stream.stdout,
          tarfile.open(fileobj=stream.stdout, mode="r|") as archive):
        for member in archive:
            top = PurePosixPath(member.name).parts
            top = [part for part in top if part != "."]
            if (len(top) == 1 and top[0] in MERGED and member.issym()
                    and member.linkname.rstrip("/") in (MERGED[top[0]], "/" + MERGED[top[0]])):
                continue  # base-files ships the merged-/usr links the root already has
            relative = merged_path(member.name)
            if relative is None:
                continue
            target = member_path(root, relative, create_parents=True)
            owner = owners.get(str(relative))
            if member.isdir():
                if target.is_symlink():
                    continue
                target.mkdir(mode=0o755, exist_ok=True)
                continue
            if member.issym():
                if target.is_symlink() and os.readlink(target) == member.linkname:
                    continue
                if target.exists() or target.is_symlink():
                    raise ValueError(f"{package['package']} replaces {relative} owned by {owner}")
                target.symlink_to(member.linkname)
            elif member.islnk():
                link = merged_path(member.linkname)
                if link is None:
                    raise ValueError("invalid package hardlink source: " + member.linkname)
                source = member_path(root, link, create_parents=False)
                if source.is_symlink() or not source.is_file():
                    raise ValueError("missing regular package hardlink source: " + member.linkname)
                if target.exists() or target.is_symlink():
                    raise ValueError(f"{package['package']} replaces {relative} owned by {owner}")
                shutil.copyfile(source, target)
                target.chmod(stat.S_IMODE(source.stat().st_mode))
            elif member.isreg():
                with archive.extractfile(member) as source:
                    if target.exists() or target.is_symlink():
                        if not same_regular_member(target, source, member.size):
                            raise ValueError(f"{package['package']} replaces {relative} owned by {owner}")
                        continue
                    with target.open("xb") as destination:
                        shutil.copyfileobj(source, destination)
                target.chmod(member.mode & 0o7777)
            else:
                raise ValueError(f"{package['package']} has a special file {relative}")
            owners[str(relative)] = package["package"]
        # Consume any tar padding remaining after the end-of-archive marker.
        while stream.stdout.read(65536):
            pass
    if stream.returncode:
        raise ValueError("dpkg-deb could not read " + package["file"])


def prepare(args, output: Path, record: dict) -> None:
    keyring = args.keyring.resolve(strict=True)
    found = keyring_fingerprints(keyring)
    if found != KEY_FINGERPRINTS:
        raise ValueError("keyring primary keys differ from the pinned Debian 13 archive keys: " + ", ".join(sorted(found)))
    record.update(profile=PROFILE, distribution={"name": "Debian", "release": "13", "suite": SUITE,
                  "mirror": args.mirror, "security_mirror": args.security_mirror,
                  "keyring": iso.identity(keyring), "key_fingerprints": sorted(KEY_FINGERPRINTS)})
    apt = apt_root(output, keyring, args.mirror, args.security_mirror)
    requested = [KERNEL_PACKAGE, *USERLAND, *FIRMWARE, *args.package]
    record["requested_packages"] = requested
    packages = resolve_and_download(apt, requested, output, record)
    record["packages"] = [{key: item[key] for key in ("package", "version", "architecture", "uri", "bytes", "sha256")}
                          for item in packages]
    root = output / "root"
    root.mkdir()
    for directory in ("usr/bin", "usr/sbin", "usr/lib", "usr/lib64", "usr/local/sbin", "etc", "dev/pts",
                      "proc", "sys", "run", "tmp", "root", "media/okernel", "var/tmp"):
        (root / directory).mkdir(mode=0o755, parents=True, exist_ok=True)
    for name, link in MERGED.items():
        (root / name).symlink_to(link)
    owners: dict[str, str] = {}
    for package in packages:
        unpack(package, root, owners)
    record["maintainer_scripts_run"] = False
    modules = sorted((root / "usr/lib/modules").iterdir())
    if len(modules) != 1:
        raise ValueError("expected exactly one Debian kernel module tree")
    release = modules[0].name
    kernel = root / "boot" / ("vmlinuz-" + release)
    config = root / "boot" / ("config-" + release)
    if not kernel.is_file() or not config.is_file():
        raise ValueError("Debian kernel image or configuration is missing for " + release)
    shutil.copyfile(kernel, output / "vmlinuz")
    (root / "usr/share/okernel").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(config, root / "usr/share/okernel/linux.config")
    busybox = root / "usr/bin/busybox"
    applets = subprocess.check_output([str(busybox), "--list"], text=True).split()
    for name in applets:
        path = root / "usr/bin" / name
        if not path.exists() and not path.is_symlink():
            path.symlink_to("busybox")
    for required in ("mdev", "cttyhack", "setsid", "switch_root", "sha256sum", "udhcpc", "modprobe"):
        if not (root / "usr/bin" / required).exists() and not (root / "usr/sbin" / required).exists():
            raise ValueError("carrier lacks a command the live scripts use: " + required)
    for required in ("usr/bin/bash", "usr/bin/tmux", "usr/bin/python3", "usr/bin/kmod", "usr/sbin/wpa_supplicant",
                     "usr/sbin/wpa_cli", "usr/bin/wpa_passphrase", "usr/sbin/rfkill", "usr/bin/ip", "usr/bin/setfont",
                     "usr/share/consolefonts/Uni3-TerminusBold32x16.psf.gz", "usr/share/terminfo/l/linux"):
        if not (root / required).exists():
            raise ValueError("carrier lacks " + required)
    iso.run(record, "private-depmod", [iso.tool("depmod"), "-b", root, release], output)
    (root / "etc/passwd").write_text("root:x:0:0:OKernel live:/root:/bin/bash\n")
    (root / "etc/group").write_text("root:x:0:\n")
    (root / "etc/nsswitch.conf").write_text("passwd: files\ngroup: files\nhosts: files dns\n")
    (root / "etc/hosts").write_text("127.0.0.1 localhost\n::1 localhost\n")
    (root / "etc/mdev.conf").write_text('$MODALIAS=.* 0:0 660 @/sbin/modprobe "$MODALIAS"\n')
    (root / "etc/ld.so.conf").write_text("/usr/lib/x86_64-linux-gnu\n/usr/lib\n")
    loader = root / "usr/lib64/ld-linux-x86-64.so.2"
    python = (root / "usr/bin/python3").resolve()
    version = subprocess.check_output([str(loader), "--library-path", str(root / "usr/lib/x86_64-linux-gnu"),
                                       str(python), "-I", "-c",
                                       "import sys;print('.'.join(map(str,sys.version_info[:3])))"],
                                      text=True, env={"LC_ALL": "C"}).strip()
    record["python_payload"] = {"path": "/" + str(python.relative_to(root)), "version": version,
                                "stdlib": "/usr/lib/python" + ".".join(version.split(".")[:2])}
    kernel_package = next(item for item in packages if item["package"].startswith("linux-image-") and item["package"] != KERNEL_PACKAGE)
    record.update(release=release, kernel={"path": "/boot/vmlinuz-" + release, "package": kernel_package["package"],
                  "version": kernel_package["version"], "bytes": kernel.stat().st_size, "sha256": iso.sha(kernel)},
                  copied_kernel=iso.identity(output / "vmlinuz"), bootstrap_modules=list(BOOTSTRAP_MODULES),
                  physical_hardware_qualified=False, native_driver_lowering=False, persistent_storage=False,
                  network_tools={name: "/usr/" + ("sbin/" if name in ("wpa_supplicant", "wpa_cli", "rfkill") else "bin/") + name
                                 for name in ("ip", "wpa_supplicant", "wpa_cli", "wpa_passphrase", "rfkill", "iw")},
                  network_scope="Debian WPA supplicant/CLI, iw and BusyBox DHCP; no host network configuration or credentials.")
    record["root_inventory"] = iso.inventory(root)
    record["module_count"] = sum(name.endswith(MODULE_SUFFIXES) for name in record["root_inventory"])
    record["firmware_file_count"] = sum(name.startswith("usr/lib/firmware/") for name in record["root_inventory"])
    record["ok"] = True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--keyring", type=Path, required=True,
                        help="OpenPGP keyring holding exactly the pinned Debian 13 archive keys")
    parser.add_argument("--mirror", default=MIRROR)
    parser.add_argument("--security-mirror", default=SECURITY_MIRROR)
    parser.add_argument("--package", action="append", default=[], help="additional Debian package (repeatable)")
    args = parser.parse_args()
    output = iso.new_output(args.output)
    record = {"schema": iso.CARRIER_SCHEMA, "scope": __doc__, "ok": False}
    try:
        prepare(args, output, record)
    except BaseException as error:
        record["error"] = f"{type(error).__name__}: {error}"
        iso.save(output / "carrier.json", record)
        raise
    iso.save(output / "carrier.json", record)
    print(json.dumps({"ok": True, "output": str(output), "release": record["release"],
                      "packages": len(record["packages"]), "modules": record["module_count"],
                      "firmware_files": record["firmware_file_count"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
