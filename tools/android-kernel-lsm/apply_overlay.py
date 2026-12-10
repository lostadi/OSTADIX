#!/usr/bin/env python3
"""Apply the built-in LSM to the reviewed Android common source revision.

Checks relevant upstream file identities before modifying anything. The hashes
qualify these integration surfaces, not the entire source tree or a boot image.
No configuration, boot image, device, or installed service is changed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
COMMIT = "91d825611104e75e1a9e0e0f6b25580eddb68828"
PINNED = {
    "Makefile": "2da3a033914d55e1e1db7ce0e7b8072d12ce9babce40cc319f2ca4d1a834f8ab",
    "arch/arm64/Kconfig": "8343ed33c58a0458af9a9e35263d2931ae86974228458f0d9afb4dbff02b3fb2",
    "kernel/bpf/trampoline.c": "133cc04a34aeeb9b9f3ecfba45bd2ef99a07503535439ad1584150d889dc8114",
    "include/linux/lsm_hook_defs.h": "fe7b747b9571de71aa0f179077904f18dcf7988497acf9f600c2600cb25ad99a",
    "security/security.c": "a8e6ee9284fb51e0e3b73ea75704a6d46422e280e316c461a38e9e4b0f77e578",
    "include/linux/lsm_hooks.h": "26d78320324b4c4663cfd71d3439f87790d8dba775818b1bf04b2c1bc2fdb1e7",
    "security/Kconfig": "45bff91a8d89d71f442fed7abb6db45a350f667bb94898ffc8558600febc3bf4",
    "security/Makefile": "30a964a32a41a5b1b8737d9208d29c7ecb583de8fd6e5236e19dae1daae8bfde",
}
ADDITIONS = {
    "security/Kconfig": b'\nsource "security/ostadix/Kconfig"\n',
    "security/Makefile": b'\nobj-$(CONFIG_SECURITY_OSTADIX) += ostadix/\n',
}
FILES = ("Kconfig", "Makefile", "lsm.c", "ostadix_lsm.h")


def digest(content):
    return hashlib.sha256(content).hexdigest()


def regular_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a real regular file: {path}")
    return path.read_bytes()


def apply(tree, check_only=False):
    if not tree.is_dir():
        raise ValueError("Kernel source directory is missing")
    if (tree / ".git").exists():
        head = subprocess.check_output(
            ["git", "-C", str(tree), "rev-parse", "HEAD"], text=True).strip()
        if head != COMMIT:
            raise ValueError(f"Unexpected kernel source commit: {head}")
    receipt_path = tree / "ostadix-overlay.json"
    receipt = json.loads(regular_file(receipt_path)) if receipt_path.exists() else {}
    previous = receipt.get("installed_sha256", {})
    writes = {}
    # All validation completes before any write. Accept original or our exact
    # append-only integration, so repeated application is deterministic.
    for name, expected in PINNED.items():
        content = regular_file(tree / name)
        addition = ADDITIONS.get(name, b"")
        original = content
        if addition and content.endswith(addition):
            original = content[:-len(addition)]
        if digest(original) != expected:
            raise ValueError(f"Kernel integration source identity mismatch: {name}")
        if addition:
            writes[name] = original + addition
    for name in FILES:
        target_name = "security/ostadix/" + name
        content = regular_file(ROOT / name)
        target = tree / target_name
        if target.exists() or target.is_symlink():
            existing = regular_file(target)
            if existing != content and digest(existing) != previous.get(target_name):
                raise ValueError(f"Refusing to overwrite an unrecognized file: {target}")
        writes[target_name] = content
    result = {
        "schema_version": 1,
        "upstream_commit": COMMIT,
        "verified_upstream_files": PINNED,
        "installed_sha256": {name: digest(data) for name, data in writes.items()},
        "config_required": {"CONFIG_SECURITY_OSTADIX": "y", "CONFIG_LSM_append": "ostadix"},
        "git_head_matches_pin": (tree / ".git").exists(),
        "whole_tree_identity_verified": False,
        "checked_only": check_only,
    }
    if not check_only:
        for name, data in writes.items():
            target = tree / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        receipt_path.write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel_tree", type=Path)
    parser.add_argument("--check", action="store_true", help="Validate without writing")
    args = parser.parse_args()
    try:
        result = apply(args.kernel_tree.resolve(), args.check)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, str(error) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
