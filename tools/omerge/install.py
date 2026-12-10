#!/usr/bin/env python3
"""Install the complete standalone Omerge source closure in a user prefix."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[2]
REQUIRED = ("LICENSE", "tools/omerge/omerge.py", "tools/omerge/install.py",
            "tools/omerge/README.md", "tools/omerge/run-gate.sh",
            "tools/omerge/orangepi-rv2.make.conf", "scripts/omerge_import_deb.py",
            "tools/omerge/validation/android-arm64-20261209.json",
            "scripts/omerge_origins.py", "scripts/build_okernel_debian_carrier.py",
            "scripts/build_okernel_x12_iso.py")


def closure(source: Path) -> dict[str, bytes]:
    files = list(REQUIRED)
    files += [str(path.relative_to(source)) for path in sorted((source / "tools/omerge/overlay").rglob("*"))
              if path.is_file()]
    if "tools/omerge/overlay/profiles/repo_name" not in files:
        raise ValueError("Omerge overlay is missing")
    result = {}
    for name in files:
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("required regular source is missing: " + name)
        result[name] = path.read_bytes()
    return result


def install(prefix: Path, source: Path = SOURCE) -> dict:
    ids = os.getresuid() if hasattr(os, "getresuid") else (os.getuid(), os.geteuid())
    if 0 in ids:
        raise ValueError("install as an ordinary user, not root")
    files = closure(source)
    identity = hashlib.sha256()
    for name, data in sorted(files.items()):
        identity.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    digest = identity.hexdigest()
    prefix = prefix.expanduser().resolve()
    store = prefix / "share/ostadix/omerge"
    destination = store / digest
    link = prefix / "bin/omerge"
    if link.exists() or link.is_symlink():
        if not link.is_symlink() or not link.resolve().is_relative_to(store):
            raise ValueError("preserving existing unmanaged command: " + str(link))
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    launcher = ("#!" + sys.executable + "\nimport runpy\nfrom pathlib import Path\n"
                "runpy.run_path(str(Path(__file__).resolve().parents[1] / 'tools/omerge/omerge.py'), run_name='__main__')\n").encode()
    files["bin/omerge"] = launcher
    record = {"schema": "ostadix.omerge-install/v1", "source_sha256": digest,
              "python": sys.executable, "files": {name: hashlib.sha256(data).hexdigest()
                                                     for name, data in sorted(files.items())}}
    if destination.exists():
        for name, data in files.items():
            if (destination / name).is_symlink() or (destination / name).read_bytes() != data:
                raise ValueError("existing version differs from its source; preserving it")
    else:
        temporary = Path(tempfile.mkdtemp(prefix=".install-", dir=store))
        try:
            for name, data in files.items():
                target = temporary / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(0o700 if name == "bin/omerge" or name.endswith(".sh") else 0o600)
            (temporary / "INSTALL.json").write_text(json.dumps(record, indent=2) + "\n")
            temporary.rename(destination)
        finally:
            if temporary.exists():
                shutil.rmtree(temporary)
    link.parent.mkdir(parents=True, exist_ok=True)
    temporary_link = link.parent / (".omerge-" + str(os.getpid()))
    try:
        temporary_link.symlink_to(destination / "bin/omerge")
        temporary_link.replace(link)
    finally:
        if temporary_link.is_symlink():
            temporary_link.unlink()
    return {"command": str(link), "source_root": str(destination), **record}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, default=Path.home() / ".local")
    args = parser.parse_args()
    try:
        print(json.dumps(install(args.prefix), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, "omerge install: " + str(error) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
