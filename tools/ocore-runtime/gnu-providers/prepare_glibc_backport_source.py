#!/usr/bin/env python3
"""Package the declared Clang backport on the exact Debian glibc source.

The original upstream archive is copied byte for byte.  The derived Debian
archive appends one explicit quilt patch and embeds the original signed dsc,
input hashes and backport provenance.  The new dsc is deliberately unsigned;
this is a local adaptation, not a Debian release or a semantic qualification.
No source package is installed and no original input is modified.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import shutil
import tarfile

from prepare_glibc_recipe import INPUTS, artifact
from stage_linux_headers import verify as verify_headers


VERSION = "2.41-12+deb13u6+ostadixclang1"
PATCH_NAME = "ostadix/glibc-2.41-clang.patch"


def prepare(inputs: Path, output: Path, patch: Path, provenance: Path, epoch: int,
            linux_headers: Path) -> dict:
    for selected in INPUTS:
        observed = artifact(inputs / selected["file"])
        if any(observed[k] != selected[k] for k in ("bytes", "sha256")):
            raise ValueError("original Debian input differs: " + selected["file"])
    metadata = json.loads(provenance.read_text())
    observed_patch = artifact(patch)
    if any(observed_patch[k] != metadata["backport"][k] for k in ("bytes", "sha256")):
        raise ValueError("backport patch differs from its provenance manifest")
    if metadata["original_source_package"]["version"] != "2.41-12+deb13u6":
        raise ValueError("backport targets another original source version")
    if epoch < 0:
        raise ValueError("source date epoch must be nonnegative")
    headers = verify_headers(linux_headers)
    header_identity = {"manifest_sha256": headers["manifest_sha256"],
                       "tree_subdirectory": "debian/ostadix-linux-headers"}
    output.mkdir(parents=True, exist_ok=False)
    # Retain all original pins alongside the derived package for review/replay.
    for selected in INPUTS:
        shutil.copyfile(inputs / selected["file"], output / selected["file"])
    entries = {}
    with tarfile.open(inputs / INPUTS[2]["file"], "r:xz") as source:
        for member in source:
            if not (member.name == "debian" or member.name.startswith("debian/")):
                raise ValueError("unexpected Debian archive member")
            entries[member.name] = (copy.copy(member),
                                    source.extractfile(member).read() if member.isfile() else None)

    def replace(name: str, content: bytes) -> None:
        member = tarfile.TarInfo(name)
        member.mode = 0o644
        member.size = len(content)
        entries[name] = (member, content)

    series = entries["debian/patches/series"][1]
    replace("debian/patches/series", series.rstrip(b"\n") + b"\n" + PATCH_NAME.encode() + b"\n")
    replace("debian/patches/" + PATCH_NAME, patch.read_bytes())
    for name, path in {**headers["files"], "headers-manifest.json": headers["manifest"]}.items():
        content = path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        if (name == "headers-manifest.json" and digest != headers["manifest_sha256"]
                or name != "headers-manifest.json" and digest != headers["pins"][name]["sha256"]):
            raise ValueError("staged kernel headers changed while packaging: " + name)
        replace(header_identity["tree_subdirectory"] + "/" + name, content)
    lineage = {"schema": "ostadix.glibc-derived-source/v1", "version": VERSION,
               "original_inputs": INPUTS, "backport": metadata,
               "authentication": "unsigned local adaptation; original dsc retained separately",
               "source_date_epoch": epoch, "linux_headers": header_identity}
    replace("debian/ostadix-source-provenance.json", (json.dumps(lineage, indent=2) + "\n").encode())
    replace("debian/ostadix-original-source.dsc", (inputs / INPUTS[0]["file"]).read_bytes())
    # Changing the package version makes the derived identity unambiguous.
    changelog = entries["debian/changelog"][1]
    old = b"glibc (2.41-12+deb13u6)"
    if not changelog.startswith(old):
        raise ValueError("unexpected original changelog version")
    replace("debian/changelog", changelog.replace(old, ("glibc (" + VERSION + ")").encode(), 1))
    archive = output / ("glibc_" + VERSION + ".debian.tar.xz")
    with tarfile.open(archive, "w:xz", format=tarfile.PAX_FORMAT) as target:
        for name in sorted(entries):
            member, content = entries[name]
            member.uid = member.gid = 0
            member.uname = member.gname = "root"
            member.mtime = epoch
            member.pax_headers = {}
            target.addfile(member, io.BytesIO(content) if content is not None else None)
    archives = [output / INPUTS[1]["file"], archive]
    fields = ["Format: 3.0 (quilt)", "Source: glibc", "Version: " + VERSION,
              "X-OSTADIX-Origin: unsigned local Clang compatibility backport",
              "Checksums-Sha256:"]
    for path in archives:
        fields.append(" " + hashlib.sha256(path.read_bytes()).hexdigest() + " " + str(path.stat().st_size) + " " + path.name)
    fields.append("Files:")
    for path in archives:
        fields.append(" " + hashlib.md5(path.read_bytes()).hexdigest() + " " + str(path.stat().st_size) + " " + path.name)
    dsc = output / ("glibc_" + VERSION + ".dsc")
    dsc.write_text("\n".join(fields) + "\n")

    def pin(path: Path) -> dict:
        observed = artifact(path)
        return {"file": path.name, "bytes": observed["bytes"], "sha256": observed["sha256"]}

    selection = {"package": "glibc", "version": VERSION,
                 "dsc": pin(dsc), "archives": [pin(p) for p in archives],
                 "original_inputs": INPUTS, "backport_sha256": observed_patch["sha256"],
                 "linux_headers": header_identity}
    (output / "source-input-selection.json").write_text(json.dumps(selection, indent=2) + "\n")
    return selection


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--patch", type=Path, default=Path(__file__).with_name("glibc-2.41-clang.patch"))
    parser.add_argument("--provenance", type=Path, default=Path(__file__).with_name("glibc-2.41-clang-backport.json"))
    parser.add_argument("--source-date-epoch", type=int, required=True)
    parser.add_argument("--linux-headers", type=Path, required=True)
    args = parser.parse_args()
    result = prepare(args.source_inputs, args.output, args.patch, args.provenance,
                     args.source_date_epoch, args.linux_headers)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
