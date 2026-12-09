#!/usr/bin/env python3
"""Stage a signed Debian package and its dependency closure for an OKernel Linux personality."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit


SCRIPTS = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("okernel_debian_carrier", SCRIPTS / "build_okernel_debian_carrier.py")
carrier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(carrier)
iso = carrier.iso
origins = iso.load_module(SCRIPTS / "omerge_origins.py", "omerge_origins")


def import_deb(args: argparse.Namespace) -> dict:
    """Create a private APT root, an unpacked payload and its input/output receipt."""
    requested = list(dict.fromkeys(args.package))
    if not requested or any(not re.fullmatch(r"[a-z0-9][a-z0-9+.\-]+", name) for name in requested):
        raise ValueError("--package requires a concrete Debian binary package name")
    backports = list(dict.fromkeys(args.backports_package))
    if not set(backports).issubset(requested):
        raise ValueError("each --backports-package must also be an explicit --package")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]*", args.architecture)
            or args.architecture in {"all", "any", "source"}):
        raise ValueError("--architecture requires a concrete Debian binary architecture")
    for mirror in (args.mirror, args.security_mirror):
        url = urlsplit(mirror)
        if (url.scheme not in {"http", "https"} or not url.hostname or url.username is not None
                or url.query or url.fragment or any(char.isspace() for char in mirror)):
            raise ValueError("invalid Debian repository mirror URL")
    destination = args.output.expanduser().absolute()
    if any(char in str(destination) for char in '"\\\n\r'):
        raise ValueError("output path cannot be represented in the private APT configuration")
    keyring = args.keyring.expanduser().resolve(strict=True)
    output = iso.new_output(destination)
    try:
        apt = carrier.apt_root(output, keyring, args.mirror, args.security_mirror, args.architecture, tuple(backports))
        archive_keyring = apt / "debian-archive.pgp"
        if carrier.keyring_fingerprints(archive_keyring) != carrier.KEY_FINGERPRINTS:
            raise ValueError("keyring must contain exactly the pinned Debian 13 archive keys")
        origins.configure_verifier(apt)
        record = {
            "schema": "omerge-deb-import-v1", "architecture": args.architecture,
            "requested_packages": requested, "maintainer_scripts_run": False,
            "distribution": {"name": "Debian", "release": "13", "suite": carrier.SUITE,
                             "mirror": args.mirror, "security_mirror": args.security_mirror,
                             "keyring": iso.identity(archive_keyring),
                             "key_fingerprints": sorted(carrier.KEY_FINGERPRINTS)},
        }
        if backports:
            record["distribution"]["backports_packages"] = backports
        packages = carrier.resolve_and_download(apt, requested, output, record)
        for package in packages:
            if package["architecture"] not in {args.architecture, "all"}:
                raise ValueError(f"{package['package']} has unexpected architecture {package['architecture']}")
        missing = set(requested) - {item["package"] for item in packages}
        if missing:
            raise ValueError("unresolved requested packages: " + ", ".join(sorted(missing)))
        origins.bind_origins(apt, output, record, packages)
        root = output / "root"
        root.mkdir()
        for name, target in carrier.MERGED.items():
            (root / target).mkdir(parents=True, exist_ok=True)
            (root / name).symlink_to(target)
        owners = {}
        for package in packages:
            carrier.unpack(package, root, owners)
        record["packages"] = [{k: v for k, v in item.items() if k != "path"} for item in packages]
        record["root_inventory"] = iso.inventory(root)
        record["ok"] = True
        pending = output / "receipt.json.tmp"
        iso.save(pending, record)
        pending.rename(output / "receipt.json")
        return record
    except BaseException:
        shutil.rmtree(output)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="omerge import-deb", description=__doc__)
    parser.add_argument("--package", action="append", required=True, help="binary package name (repeatable)")
    parser.add_argument("--backports-package", action="append", default=[],
                        help="allow this explicitly requested package from signed trixie-backports (repeatable)")
    parser.add_argument("--architecture", required=True, help="Debian architecture, e.g. riscv64")
    parser.add_argument("--keyring", type=Path, required=True, help="the three pinned Debian 13 archive keys")
    parser.add_argument("--output", type=Path, required=True, help="new directory for the private APT state, payload and receipt")
    parser.add_argument("--mirror", default="https://deb.debian.org/debian")
    parser.add_argument("--security-mirror", default="https://deb.debian.org/debian-security")
    args = parser.parse_args(argv)
    try:
        record = import_deb(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"omerge: {error}\n")
    print(json.dumps({"receipt": str(args.output.expanduser().absolute() / "receipt.json"),
                      "packages": len(record["packages"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
