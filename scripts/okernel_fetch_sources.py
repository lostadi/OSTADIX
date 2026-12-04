#!/usr/bin/env python3
"""Fetch, on this machine, the complete corresponding source for the foreign
components an OKernel image uses, so none of it is carried in this repository.

Fetched and verified:
- the Linux Kernel Library at the commit pinned in ocore/slots/lkl/build-lkl.sh,
  as a git archive whose SHA-256 is recorded;
- for a Debian carrier (carrier.json from build_okernel_debian_carrier.py), the
  Debian source package of every binary package it contains, at the exact
  version it contains, from the signed trixie, trixie-updates and
  trixie-security indexes (InRelease verified against the pinned Debian
  archive keys; every file checked against the signed SHA-256).

A SOURCES.json manifest lists every file with its origin, size and SHA-256.
This is the interim form of what omerge will do per machine: install foreign
kernels and their sources from package repositories, autonomously.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("okernel_debian_carrier",
                                               ROOT / "scripts/build_okernel_debian_carrier.py")
carrier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(carrier)

LKL_SCRIPT = ROOT / "ocore/slots/lkl/build-lkl.sh"
LKL_URL = "https://github.com/lkl/linux.git"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def pinned_lkl_commit() -> str:
    match = re.search(r'^LKL_COMMIT="([0-9a-f]{40})"$', LKL_SCRIPT.read_text(), re.M)
    if not match:
        raise ValueError("no pinned LKL_COMMIT in " + str(LKL_SCRIPT))
    return match.group(1)


def fetch_lkl(output: Path) -> dict:
    commit = pinned_lkl_commit()
    work = output / "lkl.git"
    if not (work / "HEAD").exists():
        subprocess.run(["git", "init", "-q", "--bare", str(work)], check=True)
    subprocess.run(["git", "-C", str(work), "fetch", "-q", "--depth", "1", LKL_URL, commit], check=True, timeout=3600)
    archive = output / f"lkl-{commit[:12]}.tar.gz"
    with archive.open("wb") as handle:
        subprocess.run(["git", "-C", str(work), "archive", "--format=tar.gz",
                        f"--prefix=lkl-{commit[:12]}/", commit], check=True, stdout=handle, timeout=3600)
    return {"component": "linux-kernel-library", "license": "GPL-2.0", "origin": LKL_URL, "commit": commit,
            "files": [{"file": archive.name, "bytes": archive.stat().st_size, "sha256": sha256(archive)}]}


def debian_apt(output: Path, keyring: Path) -> Path:
    found = carrier.keyring_fingerprints(keyring)
    if found != set(carrier.KEY_FINGERPRINTS):
        raise ValueError("keyring does not hold exactly the pinned Debian 13 archive keys")
    shutil.rmtree(output / "apt", ignore_errors=True)  # fresh indexes on every run
    apt = carrier.apt_root(output, keyring, carrier.MIRROR, carrier.SECURITY_MIRROR)
    sources = apt / "etc/apt/sources.list.d/debian.sources"
    # Binary indexes too: binNMU versions (+bN) map to their source only
    # through the binary package's Source field.
    sources.write_text(sources.read_text().replace("Types: deb\n", "Types: deb deb-src\n"))
    (apt / "etc/apt/apt.conf.d").mkdir(exist_ok=True)
    return apt


def apt_env(apt: Path) -> dict:
    return {"APT_CONFIG": str(apt / "apt.conf"), "LC_ALL": "C", "PATH": "/usr/bin:/bin"}


def fetch_debian(output: Path, keyring: Path, packages: list[dict]) -> list[dict]:
    apt = debian_apt(output, keyring)
    env = apt_env(apt)
    subprocess.run(["apt-get", "update", "-qq"], check=True, env=env, cwd=output, timeout=1800)
    # One source package per binary package; apt resolves binary name=version
    # to its source and prints only SHA256-verified URIs.
    planned: dict[str, dict] = {}
    unresolved = []
    specs = [f"{p['package']}={p['version']}" for p in packages]
    # Debian's kernel image is built from the signed template package; the
    # kernel's actual source is the "linux" source package of that version.
    specs += sorted({f"linux={p['version']}" for p in packages if p["package"].startswith("linux-image-")})
    for spec in sorted(specs):
        plan = subprocess.run(["apt-get", "source", "--print-uris", "-qq", spec], capture_output=True,
                              text=True, env=env, cwd=output, timeout=600)
        lines = [line for line in plan.stdout.splitlines() if line.startswith("'")]
        if plan.returncode or not lines:
            unresolved.append(spec)
            continue
        for line in lines:
            uri, filename, size, checksum = line.split()
            if not checksum.startswith("SHA256:"):
                raise ValueError("source file without SHA256 in the signed index: " + line)
            planned.setdefault(filename, {"uri": uri.strip("'"), "file": filename, "bytes": int(size),
                                          "sha256": checksum[7:], "for": []})["for"].append(spec)
    if unresolved:
        raise ValueError("no signed source found for: " + ", ".join(unresolved))
    target = output / "debian"
    target.mkdir(exist_ok=True)
    for item in planned.values():
        path = target / item["file"]
        if not (path.is_file() and path.stat().st_size == item["bytes"] and sha256(path) == item["sha256"]):
            subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(path), item["uri"]], check=True, timeout=7200)
        if path.stat().st_size != item["bytes"] or sha256(path) != item["sha256"]:
            raise ValueError("downloaded source differs from the signed index: " + item["file"])
    return sorted(planned.values(), key=lambda item: item["file"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--carrier", type=Path, help="carrier.json of a Debian carrier whose sources to fetch")
    parser.add_argument("--keyring", type=Path, help="pinned Debian 13 archive keyring (needed with --carrier)")
    parser.add_argument("--skip-lkl", action="store_true")
    args = parser.parse_args(argv)
    if args.carrier and not args.keyring:
        parser.error("--carrier needs --keyring")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": "ostadix.okernel-sources/v1", "components": []}
    if not args.skip_lkl:
        manifest["components"].append(fetch_lkl(output))
        print("fetched Linux Kernel Library source", file=sys.stderr)
    if args.carrier:
        record = json.loads(args.carrier.read_text())
        packages = record["packages"]
        files = fetch_debian(output, args.keyring.resolve(), packages)
        manifest["components"].append({
            "component": "debian-carrier-sources", "distribution": record.get("distribution"),
            "binary_packages": len(packages), "files": files})
        print(f"fetched {len(files)} Debian source files for {len(packages)} binary packages", file=sys.stderr)
    (output / "SOURCES.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    total = sum(item["bytes"] for component in manifest["components"] for item in component["files"])
    print(f"SOURCES.json: {sum(len(c['files']) for c in manifest['components'])} files, {total} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
