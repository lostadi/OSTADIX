"""List colocated acceptance declarations without loading any referenced files."""

import argparse
import json
import os
from pathlib import Path
import re
import shlex
import stat
import sys


SCHEMA = "ostadix.runtime-profiles/v1"


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def pin_shape(pin):
    if not (isinstance(pin, dict) and {"path", "sha256"} <= set(pin) <= {"path", "sha256", "bytes"}
            and isinstance(pin["path"], str) and pin["path"].strip()
            and isinstance(pin["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])
            and ("bytes" not in pin or type(pin["bytes"]) is int and pin["bytes"] >= 0)):
        raise ValueError("expected a file path, lowercase SHA-256 and optional byte count")


def describe(path, validate):
    # No traversal into subdirectories, redirected profiles, FIFOs or paths
    # named by a declaration (including optional behavior drivers).
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected a regular profile file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected a regular profile file")
        profile = json.load(stream, object_pairs_hook=unique)
    json.dumps(profile, allow_nan=False)
    validate(profile)
    impl = profile["implementation"]
    pin_shape(impl["recipe"])
    if "isa_coverage" in profile:
        pin_shape(profile["isa_coverage"])
    display = [str(path), profile["name"], impl["upstream_url"]]
    targets = []
    archive = False
    for target in profile["targets"]:
        for provider in target["provider_profiles"]:
            pin_shape(provider)
        display.extend([target["id"], target["target"]])
        programs = []
        for program in target["programs"]:
            if program["behavior_driver"] is not None:
                pin_shape(program["behavior_driver"])
            display.extend([program["name"], program["reference_output"]])
            programs.append({field: program[field] for field in ("name", "kind", "reference_output")})
            archive |= program["kind"] == "library" and program["reference_output"].endswith(".a")
        targets.append({"id": target["id"], "target": target["target"], "programs": programs})
    if any(not field.strip() or not field.isprintable() for field in display):
        raise ValueError("profile display fields require printable text")
    args = [str(path), "--source-checkout", "CHECKOUT", "--tools", "TOOLS.json", "--output", "NEW_DIR"]
    return {"name": profile["name"], "kind": impl["kind"], "path": str(path),
            "upstream_url": impl["upstream_url"], "revision": impl["revision"], "targets": targets,
            "linux_archive_tools": archive, "cli": ["o", "runtime-check", *args],
            "mcp": {"tool": "o_cli", "arguments": {"command": "runtime-check", "args": args,
                                                   "background": True}}}


def catalog(validate):
    profiles, names = [], set()
    directory = Path(__file__).resolve().parent
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(".profile.json"):
            continue
        try:
            item = describe(path, validate)
            if item["name"] in names:
                raise ValueError(f"duplicate profile name {item['name']!r}")
            names.add(item["name"])
            profiles.append(item)
        except (AssertionError, AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError) as error:
            raise ValueError(f"{path.name!r} failed validation ({error})") from error
    if not profiles:
        raise ValueError(f"no *.profile.json files found in {directory}")
    return {"schema": SCHEMA, "inspection_only": True, "profiles": profiles}


def render(data):
    print("Original source profiles in this checkout")
    print("Discovery reads declarations only. Builds can execute commands. Use trusted inputs.")
    print("Replace CHECKOUT, TOOLS.json and NEW_DIR with absolute paths. Use a clean checkout at the listed revision.")
    for item in data["profiles"]:
        print()
        print(f"{item['name']} ({item['kind']})")
        print(f"  {item['upstream_url']} at {item['revision']}")
        for target in item["targets"]:
            outputs = ", ".join(p["reference_output"] for p in target["programs"])
            print(f"  {target['id']}  {outputs}")
        if item["linux_archive_tools"]:
            print("  Include --archive-tools when preparing Linux tool pins.")
        print("  " + shlex.join(item["cli"]))
    print()
    print("Use o runtime-check --help for tool setup and o runtime-report NEW_DIR --next to inspect open checks.")


def list_profiles(arguments, validate):
    parser = argparse.ArgumentParser(
        prog="o runtime-check", allow_abbrev=False,
        description="List profiles from this checkout without opening the files they reference.",
        epilog="Run o runtime-check --help for build options and tool setup.")
    parser.add_argument("--list-profiles", action="count", required=True, help="show checkout profiles without building")
    parser.add_argument("--json", action="count", help="include CLI and background o_cli argument templates")
    args = parser.parse_args(arguments)
    if args.list_profiles != 1 or (args.json or 0) > 1:
        parser.error("supply each option once")
    try:
        data = catalog(validate)
    except (OSError, ValueError) as error:
        message = f"Cannot list runtime profiles ({error})"
        print(json.dumps({"schema": SCHEMA, "inspection_only": True, "error": message})
              if args.json else message, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(data))
    else:
        render(data)
    return 0
