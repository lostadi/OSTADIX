#!/usr/bin/env python3
"""Retain glibc's expanded configured make graph before unit-inventory binding.

The last makefile deliberately stops parsing after emitting the variables, so
make cannot remake included files or execute target recipes.  Make's original
parse-time shell expressions still run.  This planning artifact is NOT an
admissible complete unit inventory: source/command resolution, variant matching,
generated stdin assembly and output membership must subsequently be bound.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


KEYS = ("subdir", "subdirs", "sources", "objects", "all-object-suffixes",
        "object-suffixes-for-libc", "routines", "aux", "sysdep_routines",
        "elided-routines", "static-only-routines", "shared-only-routines",
        "extra-libs", "extra-objs", "install-lib", "install-bin", "install-sbin",
        "others", "generated", "+sysdep_dirs", "sysdirs", "MAKEFILE_LIST",
        "objpfx", "common-objpfx", "CC", "CFLAGS", "CPPFLAGS")
PREFIX = "OCORE_GLIBC_GRAPH_"
STOP = "OCORE_GLIBC_GRAPH_STOP_AFTER_EXPANSION"


def info(path: Path) -> dict:
    content = path.read_bytes()
    return {"path": str(path.resolve()), "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest()}


def parse_diagnostics(stderr: str, stop_line: str, directory: Path,
                      makefiles: list[dict]) -> list[dict]:
    """Bind the supported GNU make diagnostics to the actual parsed closure.

    Keep occurrence order: one target may be overridden several times.  These
    are parse diagnostics, not permission to execute either recipe.  Dynamic
    recipe origins (for example eval or a custom recipe prefix) are unsupported;
    source-stored tab-prefixed recipes give us an independent origin check.
    This does not sandbox makefiles or authenticate arbitrary parse-time shell
    output: the selected makefiles and their shell effects remain trusted inputs.
    """
    lines = stderr.splitlines()
    if not lines or lines[-1] != stop_line or lines.count(stop_line) != 1:
        raise ValueError("make diagnostics do not end at exactly one deliberate parse stop")
    parsed = {record["path"]: record for record in makefiles}

    def rule_origin(text: bytes) -> bool:
        # A colon inside a variable/function expansion is not a rule separator
        # (in particular, $(warning ...) must not impersonate this diagnostic).
        closing = []
        for index, char in enumerate(text):
            if index and text[index - 1:index] == b"$" and char in (40, 123):
                closing.append(41 if char == 40 else 125)
            elif closing and char == (40 if closing[-1] == 41 else 123):
                closing.append(closing[-1])
            elif closing and char == closing[-1]:
                closing.pop()
            elif not closing and char == 35:
                return False
            elif not closing and char == 61:
                return False
            elif not closing and char == 58:
                return not text[index:].lstrip(b":").startswith(b"=")
        return False

    def origin(path: str, number: str, recipe: bool) -> dict:
        resolved = str((directory / path).resolve())
        if resolved not in parsed:
            raise ValueError("make diagnostic origin was not parsed: " + path)
        content = Path(resolved).read_bytes()
        if hashlib.sha256(content).hexdigest() != parsed[resolved]["sha256"]:
            raise ValueError("makefile bytes changed while binding diagnostics: " + path)
        source_lines = content.splitlines()
        line = int(number)
        if line < 1 or line > len(source_lines):
            raise ValueError("make diagnostic origin line is out of range: " + path)
        text = source_lines[line - 1]
        if recipe and not text.startswith(b"\t"):
            raise ValueError("make recipe diagnostic has no source-stored recipe origin: " + path)
        if not recipe and (text.startswith((b"\t", b"#")) or not rule_origin(text)):
            raise ValueError("make duplicate-target diagnostic has no source-stored rule origin: " + path)
        return {"reported_path": path, "path": resolved, "line": line,
                "source_line_sha256": hashlib.sha256(text).hexdigest()}

    recipe_pattern = re.compile(
        r"([^\n]+):([1-9][0-9]*): warning: (overriding recipe|ignoring old recipe) for target '([^'\n]+)'")
    duplicate_pattern = re.compile(
        r"([^\n]+):([1-9][0-9]*): target '([^'\n]+)' given more than once in the same rule")
    diagnostics = []
    index = 0
    while index < len(lines) - 1:
        raw = lines[index]
        match = recipe_pattern.fullmatch(raw)
        if match is not None:
            path, number, kind, target = match.groups()
            previous = recipe_pattern.fullmatch(lines[index + 1])
            if (kind != "overriding recipe" or previous is None
                    or previous[3] != "ignoring old recipe" or previous[4] != target):
                raise ValueError("unpaired or mismatched make recipe diagnostic: " + raw)
            diagnostics.append({"kind": "recipe_override", "target": target,
                                "new": origin(path, number, True),
                                "old": origin(previous[1], previous[2], True),
                                "raw": lines[index:index + 2]})
            index += 2
            continue
        match = duplicate_pattern.fullmatch(raw)
        if match is None:
            raise ValueError("unexpected make parse diagnostic: " + raw)
        path, number, target = match.groups()
        diagnostics.append({"kind": "duplicate_target", "target": target,
                            "origin": origin(path, number, False), "raw": [raw]})
        index += 1
    return diagnostics


def export(source: Path, build: Path, output: Path, make: str) -> dict:
    source, build = source.resolve(strict=True), build.resolve(strict=True)
    output = output.resolve()
    executable = shutil.which(make)
    if executable is None:
        raise ValueError("GNU make is required")
    make = str(Path(executable).resolve(strict=True))
    tool = info(Path(make))
    tool["version"] = subprocess.check_output([make, "--version"], text=True)
    helper = info(Path(__file__))
    output.mkdir(parents=True, exist_ok=False)
    trailer = output / "graph.mk"
    # Keep the source makefiles unchanged and emit final recursively-expanded values.
    trailer.write_text("".join("$(info " + PREFIX + key + "=$(" + key + "))\n"
                               for key in KEYS)
                       + "$(info " + PREFIX + "library-routines=$(foreach lib,$(extra-libs),$(lib):$(all-$(lib)-routines);))\n"
                       + "$(info " + PREFIX + "libc-object-variants=$(foreach o,$(object-suffixes-for-libc),$o:$(o-objects);))\n"
                       + "$(info " + PREFIX + "extra-library-variants=$(foreach lib,$(extra-libs),$(lib):$(object-suffixes-$(lib));))\n"
                       + "$(error " + STOP + ")\n")

    def query(subdir: str | None, phase: str) -> dict:
        directory = source / subdir if subdir else source
        name = subdir or "root"
        argv = [make, "-r", "-s", "-n", "--debug=v", "--no-print-directory", "-C", str(directory),
                "objdir=" + str(build), "-f", "Makefile", "-f", str(trailer)]
        if subdir:
            argv.extend(["subdir=" + subdir, "..=../"])
        env = {key: value for key, value in os.environ.items()
               if key not in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS")}
        env["LC_ALL"] = "C"
        process = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        out, err = output / (phase + "-" + name + ".stdout"), output / (phase + "-" + name + ".stderr")
        out.write_text(process.stdout)
        err.write_text(process.stderr)
        if process.returncode != 2 or STOP not in process.stderr:
            raise ValueError("make graph did not reach its deliberate parse stop: " + name)
        stop_line = str(trailer) + ":" + str(len(trailer.read_text().splitlines())) + ": *** " + STOP + ".  Stop."
        fields = {}
        for line in process.stdout.split("\n"):
            if line.startswith(PREFIX):
                key, value = line[len(PREFIX):].split("=", 1)
                if key in fields:
                    raise ValueError("ambiguous expanded make graph field: " + name + ":" + key)
                fields[key] = value
        if set(fields) != set(KEYS) | {"library-routines", "libc-object-variants", "extra-library-variants"}:
            raise ValueError("missing expanded make graph fields: " + name)
        files = [info(directory / path) for path in fields["MAKEFILE_LIST"].split()]
        parsed_paths = {record["path"] for record in files}
        attempts = []
        for line in process.stdout.splitlines():
            match = re.fullmatch(r"Reading makefile '([^'\n]+)'(.*)\.\.\.", line)
            if match is None:
                continue
            path, flags = match.groups()
            required = "(don't care)" not in flags
            parsed = str((directory / path).resolve()) in parsed_paths
            attempts.append({"path": path, "required": required, "parsed": parsed})
            if required and not parsed:
                raise ValueError("required make include was not parsed: " + name + ": " + path)
        if not attempts:
            raise ValueError("GNU make did not report its include attempts")
        diagnostics = parse_diagnostics(process.stderr, stop_line, directory, files)
        return {"subdir": subdir, "argv": argv, "exit_code": process.returncode,
                "intentional_parse_stop": True, "stdout": info(out), "stderr": info(err),
                "environment_overrides": {"LC_ALL": "C", "removed": ["MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"]},
                "include_attempts": attempts, "makefiles": files, "fields": fields,
                "parse_diagnostics": diagnostics}

    root = query(None, "discovery")
    subdirs = root["fields"]["subdirs"].split()
    if not subdirs or len(subdirs) != len(set(subdirs)):
        raise ValueError("configured subdirectory membership is absent or repeated")
    if any(Path(name).name != name or name in (".", "..") for name in subdirs):
        raise ValueError("invalid configured subdirectory name")
    discovery = [root]
    for subdir in subdirs:
        discovery.append(query(subdir, "discovery"))
    # The discovery pass finds the original include closure rather than guessing
    # it from glibc filenames. Bind that closure before the retained second pass.
    paths = {record["path"] for row in discovery for record in row["makefiles"]}
    before = {path: info(Path(path)) for path in sorted(paths)}
    rows = [query(None, "bound")]
    rows.extend(query(subdir, "bound") for subdir in subdirs)
    for old, new in zip(discovery, rows):
        if old["fields"] != new["fields"]:
            raise ValueError("make graph changed between discovery and bound expansion: " + str(old["subdir"]))
        if old["include_attempts"] != new["include_attempts"]:
            raise ValueError("make include attempts changed during expansion")
        if old["parse_diagnostics"] != new["parse_diagnostics"]:
            raise ValueError("make parse diagnostics changed during expansion")
        if old["makefiles"] != new["makefiles"]:
            raise ValueError("makefile bytes changed or include closure changed during expansion")
    if any(info(Path(path)) != identity for path, identity in before.items()):
        raise ValueError("makefile bytes changed during bound expansion")
    if info(Path(make)) != {key: value for key, value in tool.items() if key != "version"}:
        raise ValueError("make executable changed during expansion")
    if info(Path(__file__)) != helper:
        raise ValueError("graph helper changed during expansion")
    result = {"schema": "ostadix.glibc-expanded-make-graph/v1", "source": str(source),
              "build": str(build), "helper": helper, "make": tool,
              "bound_makefiles": list(before.values()), "discovery_rows": discovery, "rows": rows,
              "make_expansion_complete": True, "unit_inventory_complete": False,
              "limitations": ["Original make parse-time shell expressions run; their external inputs and effects are not an admitted source/build closure.",
                              "Supported recipe diagnostics require source-stored tab-prefixed recipe origins; dynamically synthesized origins and custom recipe prefixes are not admitted.",
                              "Diagnostic origin binding is not authentication of arbitrary shell output from untrusted makefiles."],
              "required_next_steps": ["Resolve every source and generated assembly action.",
                                      "Bind every configured output variant to its original invocation.",
                                      "Check archive/link membership and explicit roles for all units."]}
    (output / "graph.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--make", default="make")
    args = parser.parse_args()
    result = export(args.source, args.build, args.output, args.make)
    print(json.dumps({"subdirectories": len(result["rows"]) - 1,
                      "unit_inventory_complete": False}))


if __name__ == "__main__":
    main()
