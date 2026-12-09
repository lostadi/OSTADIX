"""Bind imported .debs to records in APT's authenticated Debian indexes."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from urllib.parse import unquote, urljoin


def apt_helper() -> str:
    apt = shutil.which("apt-get")
    if apt is None:
        raise ValueError("apt-get is not installed")
    helper = Path(apt).absolute().parent.parent / "lib/apt/apt-helper"
    if not helper.is_file() or not os.access(helper, os.X_OK):
        raise ValueError("matching apt-helper is not installed")
    return str(helper)


def configure_verifier(apt: Path) -> None:
    """Keep APT's multi-signature processing with Termux GnuPG 2.5."""
    if not sys.prefix.startswith("/data/data/com.termux/"):
        return
    gpg = shutil.which("gpg")
    if not gpg:
        raise ValueError("GnuPG is not installed")
    options = subprocess.check_output([gpg, "--dump-options"], text=True).splitlines()
    if "--proc-all-sigs" not in options:
        raise ValueError("GnuPG lacks required multi-signature verification")
    # gpgv 2.5 can stop at the first unknown older Debian signature. Process
    # every signature using GPG's documented option, then let APT evaluate its
    # unchanged status protocol. apt-key supplies an explicit private keyring.
    # No extra keys, home configuration, keyserver or trust bypass is enabled.
    wrapper = apt / "omerge-gpgv"
    wrapper.write_text("#!" + sys.executable + "\nimport os, sys\n"
                       "os.execv(" + repr(gpg) + ", [" + repr(gpg) +
                       ", '--no-options', '--batch', '--no-default-keyring', '--proc-all-sigs', '--verify', *sys.argv[1:]])\n")
    wrapper.chmod(0o700)
    with (apt / "apt.conf").open("a") as config:
        config.write('APT::Key::gpgvcommand "' + str(wrapper) + '";\n')


def release_indexes(lists: Path, receipts: list[dict], architecture: str, *, allow_backports: bool = False) -> dict:
    by_suite = {}
    for receipt in receipts:
        raw = (lists / receipt["file"]).read_bytes()
        if hashlib.sha256(raw).hexdigest() != receipt["sha256"]:
            raise ValueError(f"InRelease changed after APT verification: {receipt['file']}")
        content = raw.decode()
        suite = re.search(r"^Codename: (\S+)$", content, re.M)
        architectures = re.search(r"^Architectures: (.+)$", content, re.M)
        table = re.search(r"^SHA256:\n((?: [^\n]+\n)+)", content, re.M)
        if not suite or not table or suite[1] in by_suite:
            raise ValueError(f"missing or ambiguous release metadata: {receipt['file']}")
        allowed = {"trixie", "trixie-updates", "trixie-security"}
        if allow_backports:
            allowed.add("trixie-backports")
        if suite[1] not in allowed:
            raise ValueError(f"unexpected Debian suite in signed release: {suite[1]}")
        if not architectures or architecture not in architectures[1].split():
            raise ValueError(f"{suite[1]} does not publish architecture {architecture}")
        entries = {}
        for line in table[1].splitlines():
            digest, size, name = line.split()
            entries[name] = (digest, int(size))
        by_suite[suite[1]] = (receipt["sha256"], entries)
    return by_suite


def matching_packages(index: Path, expected: tuple[str, int], repo_uri: str, wanted: dict) -> set:
    """Read a Packages index once, including when APT stores it compressed."""
    digest = hashlib.sha256()
    size = 0
    matches = set()
    pending = b""
    with subprocess.Popen([apt_helper(), "cat-file", str(index)],
                          stdout=subprocess.PIPE) as reader:
        assert reader.stdout is not None
        with reader.stdout as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                digest.update(chunk)
                size += len(chunk)
                paragraphs = (pending + chunk).split(b"\n\n")
                pending = paragraphs.pop() if chunk else b""
                for paragraph in paragraphs:
                    checksum = re.search(rb"^SHA256: ([0-9a-f]{64})$", paragraph, re.M)
                    if checksum is None or checksum[1] not in wanted:
                        continue
                    package = wanted[checksum[1]]
                    fields = dict(re.findall(rb"^(Package|Version|Architecture|Filename|Size): (.+)$",
                                             paragraph, re.M))
                    if (fields[b"Package"].decode() == package["package"]
                            and fields[b"Version"].decode() == package["version"]
                            and fields[b"Architecture"].decode() == package["architecture"]
                            and int(fields[b"Size"]) == package["bytes"]
                            and unquote(urljoin(repo_uri, fields[b"Filename"].decode())) == unquote(package["uri"])):
                        matches.add(package["sha256"])
                if not chunk:
                    break
        if reader.wait() or (digest.hexdigest(), size) != expected:
            raise ValueError(f"Packages index differs from its signed InRelease: {index.name}")
    return matches


def bind_origins(apt: Path, output: Path, record: dict, packages: list[dict]) -> None:
    lists = apt / "var/lib/apt/lists"
    backports = set(record.get("distribution", {}).get("backports_packages", []))
    releases = release_indexes(lists, record["release_files"], record["architecture"], allow_backports=bool(backports))
    wanted = {p["sha256"].encode(): p for p in packages}
    origins = {p["sha256"]: [] for p in packages}
    fields = "$(CODENAME)\t$(METAKEY)\t$(FILENAME)\t$(REPO_URI)\t$(TRUSTED)"
    targets = subprocess.check_output(
        ["apt-get", "indextargets", "--format", fields, "Created-By: Packages"],
        env=dict(os.environ, APT_CONFIG=str(apt / "apt.conf"), LC_ALL="C"), cwd=output, text=True,
    )
    for target in targets.splitlines():
        suite, key, filename, uri, trusted = target.split("\t")
        if trusted != "yes" or suite not in releases or Path(filename).parent != lists:
            raise ValueError(f"unrecognized APT package index: {filename}")
        release_sha, indexes = releases[suite]
        if key not in indexes:
            raise ValueError(f"missing {key} in {suite} InRelease")
        for sha in matching_packages(Path(filename), indexes[key], uri, wanted):
            if suite == "trixie-backports" and wanted[sha.encode()]["package"] not in backports:
                continue
            origins[sha].append({"release_sha256": release_sha, "index": key,
                                 "index_sha256": indexes[key][0]})
    for package in packages:
        evidence = origins[package["sha256"]]
        if not evidence:
            raise ValueError(f"no signed package index attests {package['package']}={package['version']}")
        package["signed_origins"] = evidence
