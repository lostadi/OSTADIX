#!/usr/bin/env python3
"""Copy an unchanged Debian Linux UAPI include view for a glibc source build.

Debian installs asm/ in a multiarch subdirectory.  glibc's --with-headers
expects linux/, asm-generic/ and asm/ at one root.  This stages that layout
without modifying the selected sysroot or consulting the host's headers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil


def verify(headers: Path) -> dict:
    """Verify the complete staged membership and every copied header byte."""
    headers = headers.resolve(strict=True)
    manifest_path = headers / "headers-manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("staged manifest must be a regular file")
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw)
    if manifest.get("schema") != "ostadix.glibc-linux-headers/v1":
        raise ValueError("unsupported staged header manifest")
    selected = {}
    for entry in manifest["files"]:
        name = entry["path"]
        relative = Path(name)
        if (relative.is_absolute() or ".." in relative.parts
                or not relative.parts or relative.parts[0] not in ("linux", "asm", "asm-generic")
                or name in selected):
            raise ValueError("invalid or repeated staged header path")
        path = headers / relative
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(headers):
            raise ValueError("staged header is not a contained regular file: " + name)
        content = path.read_bytes()
        if len(content) != entry["bytes"] or hashlib.sha256(content).hexdigest() != entry["sha256"]:
            raise ValueError("staged header differs: " + name)
        selected[name] = path
    members = list(headers.rglob("*"))
    if any(p.is_symlink() for p in members):
        raise ValueError("staged headers must contain no symlinks")
    observed = {p.relative_to(headers).as_posix() for p in members if not p.is_dir()}
    if observed != set(selected) | {"headers-manifest.json"}:
        raise ValueError("staged header membership differs")
    return {"manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "files": selected, "manifest": manifest_path,
            "pins": {entry["path"]: entry for entry in manifest["files"]}}


def stage(sysroot: Path, multiarch: str, output: Path, *, portable_manifest: bool = False) -> dict:
    sysroot = sysroot.resolve(strict=True)
    include = (sysroot / "usr/include").resolve(strict=True)
    if not include.is_relative_to(sysroot):
        raise ValueError("include directory escapes the selected sysroot")
    if not multiarch or Path(multiarch).name != multiarch or multiarch in (".", ".."):
        raise ValueError("multiarch must be one directory component")
    selected = {}
    for name in ("linux", "asm-generic", "asm"):
        candidates = (include / name, include / multiarch / name)
        source = next((p for p in candidates if p.is_dir()), None)
        if source is None:
            raise ValueError("selected UAPI headers lack " + name)
        selected[name] = source
    output.mkdir(parents=True, exist_ok=False)
    records = []
    for name, source in selected.items():
        for path in sorted(source.rglob("*")):
            if path.is_dir():
                continue
            if not path.is_file() or not path.resolve().is_relative_to(sysroot):
                raise ValueError("nonregular or escaping UAPI header: " + str(path))
            relative = Path(name) / path.relative_to(source)
            target = output / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            content = path.read_bytes()
            target.write_bytes(content)
            shutil.copymode(path, target)
            records.append({"path": relative.as_posix(),
                            "source": str(path.relative_to(include)),
                            "bytes": len(content),
                            "sha256": hashlib.sha256(content).hexdigest()})
    if not (output / "linux/version.h").is_file() or not (output / "asm/errno.h").is_file():
        raise ValueError("staged Linux UAPI headers are incomplete")
    # A portable package records paths relative to its selected sysroot. The
    # runner's command receipt retains the concrete acquisition/extraction paths.
    manifest = {"schema": "ostadix.glibc-linux-headers/v1",
                "include": "usr/include" if portable_manifest else str(include),
                "sysroot": "." if portable_manifest else str(sysroot),
                "multiarch": multiarch, "files": records}
    (output / "headers-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sysroot", type=Path, required=True)
    parser.add_argument("--multiarch", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--portable-manifest", action="store_true")
    args = parser.parse_args()
    result = stage(args.sysroot, args.multiarch, args.output,
                   portable_manifest=args.portable_manifest)
    print(json.dumps({"output": str(args.output.resolve()), "files": len(result["files"])}))


if __name__ == "__main__":
    main()
