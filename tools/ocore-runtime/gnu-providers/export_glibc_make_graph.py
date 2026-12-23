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
import shlex
import subprocess


KEYS = ("subdir", "subdirs", "sources", "objects", "all-object-suffixes",
        "object-suffixes-for-libc", "routines", "aux", "sysdep_routines",
        "elided-routines", "static-only-routines", "shared-only-routines",
        "extra-libs", "extra-objs", "install-lib", "install-bin", "install-sbin",
        "others", "generated", "+sysdep_dirs", "sysdirs", "MAKEFILE_LIST",
        "objpfx", "common-objpfx", "CC", "CFLAGS", "CPPFLAGS",
        "build-shared", "build-programs", "install-bin-script", "install-rootsbin",
        "install-others", "sysdep-others", "py-const", "extra-libs-others",
        "extra-libs-noinstall", "modules-names", "rtld-subdirs", "rtld-modules",
        "rtld-CFLAGS", "rtld-CPPFLAGS", ".DEFAULT_GOAL", "MAKECMDGOALS")

# These are GNU make expressions, not a Python interpretation of make filters.
# The three object branches follow extra-lib.mk's archive prerequisites; paths
# and occurrence order are retained even when an object appears more than once.
EXPRESSIONS = {
    "library-routines": "$(foreach lib,$(extra-libs),$(lib):$(all-$(lib)-routines);)",
    "libc-object-variants": "$(foreach o,$(object-suffixes-for-libc),$o:$(o-objects);)",
    "extra-library-variants": "$(foreach lib,$(extra-libs),$(lib):$(object-suffixes-$(lib));)",
    "extra-library-objects": "$(foreach lib,$(extra-libs),$(foreach o,$(object-suffixes-$(lib)),$(lib)/$o:$(patsubst %,$(objpfx)%$o,$(if $(filter .os,$o),$(filter-out $($(lib)-static-only-routines),$(all-$(lib)-routines)),$(if $(filter .oS,$o),$(filter $($(lib)-static-only-routines),$(all-$(lib)-routines)),$(filter-out $($(lib)-shared-only-routines),$(all-$(lib)-routines)))));))",
    "extra-library-filter-inputs": "$(foreach lib,$(extra-libs),$(lib)/static-only:$($(lib)-static-only-routines);$(lib)/shared-only:$($(lib)-shared-only-routines);$(lib)/inhibit:$($(lib)-inhibit-o);$(lib)/so-version:$($(lib).so-version);)",
    "extra-library-outputs": "$(foreach lib,$(extra-libs),$(lib):$(alltypes-$(lib));)",
    "extra-library-root-classes": "$(foreach lib,$(extra-libs),$(lib)/lib-noranlib:$(if $(object-suffixes-$(lib)),$(if $(filter $(lib),$(extra-libs-others)),,$(alltypes-$(lib)) $(if $(filter yes,$(build-shared)),$(objpfx)$(lib).so$($(lib).so-version))));$(lib)/others:$(if $(object-suffixes-$(lib)),$(if $(filter $(lib),$(extra-libs-others)),$(alltypes-$(lib))) $(if $(filter .os,$(object-suffixes-$(lib))),$(objpfx)$(lib).so$($(lib).so-version)));)",
    "rtld-members": "$(foreach dir,$(rtld-subdirs),$(dir):$(rtld-$(dir));)",
    "rtld-child-modules": "$(foreach dir,$(rtld-subdirs),$(dir):$(addprefix rtld-,$(rtld-$(dir)));)",
    "rtld-child-commands": "$(foreach *,$(rtld-subdirs),$*:$(rtld-subdir-make);)",
    "rtld-archive-inputs": "$(foreach dir,$(rtld-subdirs),$(addprefix $(common-objpfx)$(dir)/rtld-,$(rtld-$(dir))))",
    "rtld-required-outputs": "$(addprefix $(objpfx),$(rtld-modules))",
    "subdir-source-dirs": "$(foreach dir,$(subdirs),$(dir):$($(dir)-srcdir);)",
    "rtld-source-dirs": "$(foreach dir,$(rtld-subdirs),$(dir):$($(dir)-srcdir);)",
    "declared-output-classes": "extra-objects:$(addprefix $(objpfx),$(extra-objs));installed-libraries:$(addprefix $(objpfx),$(install-lib));programs:$(if $(filter yes,$(build-programs)),$(addprefix $(objpfx),$(install-bin) $(install-rootsbin) $(install-sbin) $(others) $(sysdep-others)));scripts:$(if $(filter yes,$(build-programs)),$(addprefix $(objpfx),$(install-bin-script)));python-constants:$(py-const);install-only-locations:$(install-others);module-names:$(modules-names);",
    "profile-origins": "$(foreach key,build-shared build-programs install-bin-script install-others,$(key):$(origin $(key))/$(flavor $(key));)",
}
PREFIX = "OCORE_GLIBC_GRAPH_"
FIELD_SEPARATOR = "\x1f"  # ASCII unit separator, reserved for the make stdout protocol.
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
    expansions = {key: "$(" + key + ")" for key in KEYS} | EXPRESSIONS
    trailer.write_text("".join("$(info " + FIELD_SEPARATOR + PREFIX + key + "=" + value
                               + FIELD_SEPARATOR + ")\n" for key, value in expansions.items())
                       + "$(error " + STOP + ")\n")

    def context(kind: str, subdir: str | None, modules: list[str] | None = None,
                original_command: list[str] | None = None) -> dict:
        return {"id": (("ordinary-subdir-" + subdir if subdir else "ordinary-root") if kind == "ordinary"
                       else kind + ("-" + subdir if kind == "rtld-child" else "")),
                "kind": kind, "subdir": subdir, "modules": modules,
                "original_recursive_command": original_command}

    def query(ctx: dict, phase: str) -> dict:
        subdir = ctx["subdir"]
        directory = source / subdir if subdir else source
        name = ctx["id"]
        argv = [make, "-r", "-s", "-n", "--debug=v", "--no-print-directory", "-C", str(directory),
                "objdir=" + str(build)]
        if ctx["kind"] == "rtld-driver":
            argv.extend(["-f", str(build / "elf/librtld.mk"), "-f", "rtld-Rules"])
        else:
            argv.extend(["-f", "Makefile"])
            if ctx["kind"] == "rtld-child":
                argv.extend(["-f", "../elf/rtld-Rules", "rtld-all",
                             "rtld-modules=" + " ".join(ctx["modules"])])
        argv.extend(["-f", str(trailer)])
        if subdir:
            argv.extend(["subdir=" + subdir, "..=../"])
        env = {key: value for key, value in os.environ.items()
               if key not in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS")}
        env["LC_ALL"] = "C"
        process = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        out, err = output / (phase + "-" + name + ".stdout"), output / (phase + "-" + name + ".stderr")
        out.write_bytes(process.stdout)
        err.write_bytes(process.stderr)
        stderr = process.stderr.decode()
        if process.returncode != 2 or STOP not in stderr:
            raise ValueError("make graph did not reach its deliberate parse stop: " + name)
        stop_line = str(trailer) + ":" + str(len(trailer.read_text().splitlines())) + ": *** " + STOP + ".  Stop."
        # Values from GNU make 'define' can include newlines, even text that
        # looks like another field or an include attempt. Keep those lines
        # inside the value. Refuse collisions with the reserved delimiter.
        chunks = process.stdout.decode().split(FIELD_SEPARATOR)
        if len(chunks) != 2 * len(expansions) + 1:
            raise ValueError("ambiguous expanded make graph framing: " + name)
        fields = {}
        for key, payload in zip(expansions, chunks[1::2]):
            header = PREFIX + key + "="
            if not payload.startswith(header):
                raise ValueError("missing or out-of-order expanded make graph field: " + name + ":" + key)
            fields[key] = payload[len(header):]
        validate_program_outputs(fields, name)
        files = [info(directory / path) for path in fields["MAKEFILE_LIST"].split()]
        parsed_paths = {record["path"] for record in files}
        attempts = []
        for line in "".join(chunks[::2]).splitlines():
            if line.startswith(PREFIX):
                raise ValueError("ambiguous expanded make graph field: " + name)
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
        diagnostics = parse_diagnostics(stderr, stop_line, directory, files)
        ordered_paths = [record["path"] for record in files]
        first = build / "elf/librtld.mk" if ctx["kind"] == "rtld-driver" else directory / "Makefile"
        if not ordered_paths or ordered_paths[0] != str(first.resolve()):
            raise ValueError("original context first makefile changed: " + name)
        if ordered_paths[-1] != str(trailer):
            raise ValueError("graph trailer is not the final parsed makefile")
        if ctx["kind"].startswith("rtld-"):
            rule = str((source / "elf/rtld-Rules").resolve())
            if ordered_paths.count(rule) != 1:
                raise ValueError("rtld rule include membership is not exact")
            if ctx["kind"] == "rtld-driver" and ordered_paths[1] != rule:
                raise ValueError("original rtld driver include order changed")
        return {"context": ctx, "subdir": subdir, "argv": argv, "exit_code": process.returncode,
                "intentional_parse_stop": True, "stdout": info(out), "stderr": info(err),
                "environment_overrides": {"LC_ALL": "C", "removed": ["MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"]},
                "include_attempts": attempts, "makefiles": files, "fields": fields,
                "parse_diagnostics": diagnostics}

    def names(value: str, label: str, unique: bool = True) -> list[str]:
        result = value.split()
        if not result or (unique and len(result) != len(set(result))):
            raise ValueError(label + " membership is absent or repeated")
        if any(not re.fullmatch(r"[A-Za-z0-9_+.-]+", name) or name in (".", "..") for name in result):
            raise ValueError("invalid " + label + " name")
        return result

    def groups(value: str, expected: list[str], label: str) -> dict[str, str]:
        result = {}
        for part in value.split(";"):
            if not part.strip():
                continue
            key, separator, members = part.strip().partition(":")
            if not separator or key in result:
                raise ValueError("ambiguous " + label + " group")
            result[key] = members.strip()
        if list(result) != expected:
            raise ValueError(label + " context membership changed or is incomplete")
        return result

    def validate_program_outputs(fields: dict[str, str], name: str) -> None:
        # Recursive make variables may change when expanded a second time,
        # even if discovery and bound passes agree. Check both output lists
        # against the captured inputs, retaining order and repeated names.
        profile = fields["build-programs"]
        outputs = groups(fields["declared-output-classes"],
                         ["extra-objects", "installed-libraries", "programs", "scripts",
                          "python-constants", "install-only-locations", "module-names"],
                         "declared output classes")
        inputs = {"programs": ("install-bin", "install-rootsbin", "install-sbin", "others", "sysdep-others"),
                  "scripts": ("install-bin-script",)}
        for label, keys in inputs.items():
            members = [item for key in keys for item in fields[key].split()]
            if profile not in ("yes", "no") and (profile or members):
                raise ValueError("unsupported or absent build-programs profile: " + name)
            expected = [fields["objpfx"] + item for item in members] if profile == "yes" else []
            if outputs[label].split() != expected:
                raise ValueError(label + " output class differs from captured program inputs: " + name)

    def expand(phase: str) -> tuple[list[dict], list[str]]:
        root = query(context("ordinary", None), phase)
        subdirs = names(root["fields"]["subdirs"], "configured subdirectory")
        overrides = groups(root["fields"]["subdir-source-dirs"], subdirs, "source directory")
        if any(overrides.values()):
            raise ValueError("external subdirectory source overrides are unsupported")
        rows = [root] + [query(context("ordinary", subdir), phase) for subdir in subdirs]
        shared = root["fields"]["build-shared"]
        if shared not in ("yes", "no"):
            raise ValueError("unsupported or absent build-shared profile")
        if any(row["fields"]["build-shared"] not in ("", shared) for row in rows):
            raise ValueError("conflicting build-shared profiles across ordinary contexts")
        if shared == "no":
            return rows, subdirs
        if "elf" not in subdirs:
            raise ValueError("shared build has no configured elf context")
        # Bind the outer argv profile to its source-stored original callsite.
        # Unknown driver recipes are not guessed from the existence of librtld.mk.
        elf = next(row for row in rows if row["subdir"] == "elf")
        elf_path = source / "elf/Makefile"
        callsite = ["$(objpfx)rtld-libc.a: $(objpfx)librtld.mk FORCE",
                    "\t$(MAKE) -f $< -f rtld-Rules"]
        source_lines = elf_path.read_text().splitlines()
        locations = [index for index in range(len(source_lines) - 1)
                     if source_lines[index:index + 2] == callsite]
        if len(locations) != 1:
            raise ValueError("unsupported or absent original rtld driver callsite")
        driver = query(context("rtld-driver", "elf"), phase)
        driver["driver_origin"] = {
            "makefile": next(record for record in elf["makefiles"] if record["path"] == str(elf_path)),
            "line": locations[0] + 1, "source_lines": callsite,
            "inherited_variables": {"subdir": "elf", "objdir": str(build), "..": "../"},
            "explicit_goals": [], "original_makefile_order": [str(build / "elf/librtld.mk"), "rtld-Rules"]}
        rows.append(driver)
        fields = driver["fields"]
        if fields["build-shared"] != "yes":
            raise ValueError("rtld driver has a conflicting build-shared profile")
        if fields[".DEFAULT_GOAL"] != "rtld-all" or fields["MAKECMDGOALS"]:
            raise ValueError("rtld outer driver does not use the original default goal")
        children = names(fields["rtld-subdirs"], "rtld subdirectory")
        if any(child not in subdirs for child in children):
            raise ValueError("rtld child is outside configured subdirectories")
        overrides = groups(fields["rtld-source-dirs"], children, "rtld source directory")
        if any(overrides.values()):
            raise ValueError("external rtld source overrides are unsupported")
        members = groups(fields["rtld-members"], children, "rtld members")
        modules = groups(fields["rtld-child-modules"], children, "rtld modules")
        commands = groups(fields["rtld-child-commands"], children, "rtld commands")
        targets = []
        for child in children:
            original_members = names(members[child], "rtld object", unique=False)
            if any(not member.endswith(".os") for member in original_members):
                raise ValueError("unsupported rtld object suffix")
            expected = ["rtld-" + member for member in original_members]
            if modules[child].split() != expected:
                raise ValueError("rtld module prefix expansion disagrees with original members")
            command = shlex.split(commands[child])
            expected_tail = ["subdir=" + child, "-C", "../" + child, "..=../",
                             "objdir=" + str(build), "-f", "Makefile", "-f", "../elf/rtld-Rules",
                             "rtld-all", "rtld-modules=" + " ".join(expected)]
            if len(command) != len(expected_tail) + 1 or command[1:] != expected_tail:
                raise ValueError("unsupported original rtld recursive command: " + child)
            # GNU Make normally retains its invocation path in $(MAKE). Resolve
            # the original command exactly as a child of source/elf would: bare
            # commands use PATH; paths are relative to the driver directory.
            # A test wrapper must preserve its own argv[0] when exec'ing make so
            # recursive commands retain the selected, pinned wrapper identity.
            driver_directory = source / "elf"
            # execvp resolves relative and empty PATH entries after the driver's
            # chdir. shutil.which otherwise uses this Python process's cwd.
            driver_path = os.pathsep.join(
                str(driver_directory / entry) for entry in os.get_exec_path())
            executable = (str(driver_directory / command[0]) if "/" in command[0]
                          else shutil.which(command[0], path=driver_path))
            if (executable is None or Path(executable).resolve() != Path(make)
                    or info(Path(executable)) != {key: value for key, value in tool.items() if key != "version"}):
                raise ValueError("original rtld recursive executable is not the selected pinned make: " + child)
            row = query(context("rtld-child", child, expected, command), phase)
            if row["fields"]["build-shared"] != fields["build-shared"]:
                raise ValueError("rtld child has a conflicting build-shared profile")
            if (row["fields"]["rtld-modules"].split() != expected
                    or row["fields"]["MAKECMDGOALS"] != "rtld-all"):
                raise ValueError("rtld child discarded or changed required modules")
            expected_targets = [fields["common-objpfx"] + child + "/" + module for module in expected]
            if row["fields"]["rtld-required-outputs"].split() != expected_targets:
                raise ValueError("rtld child output prefix differs from driver")
            targets.extend(expected_targets)
            rows.append(row)
        if fields["rtld-archive-inputs"].split() != targets:
            raise ValueError("rtld archive inputs differ from ordered child obligations")
        return rows, subdirs

    discovery, subdirs = expand("discovery")
    # Bind the complete include closure across every declared ordinary and rtld
    # context, then independently rediscover context membership in the bound pass.
    paths = {record["path"] for row in discovery for record in row["makefiles"]}
    before = {path: info(Path(path)) for path in sorted(paths)}
    rows, bound_subdirs = expand("bound")
    if (subdirs != bound_subdirs or [row["context"] for row in discovery]
            != [row["context"] for row in rows]):
        raise ValueError("make context inventory changed between discovery and bound expansion")
    for old, new in zip(discovery, rows):
        if old.get("driver_origin") != new.get("driver_origin"):
            raise ValueError("rtld driver source origin changed during expansion")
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
    definition_origins = []
    definition_pattern = re.compile(r"^(?:override\s+|export\s+)*(build-shared|build-programs|install-bin-script|install-others)\s*(?::=|::=|\?=|\+=|=)")
    for path in sorted(paths - {str(trailer)}):
        for number, line in enumerate(Path(path).read_text().splitlines(), 1):
            match = definition_pattern.match(line)
            if match:
                definition_origins.append({"path": path, "line": number,
                                           "variable": match[1], "source_line": line})
    if any(info(Path(path)) != identity for path, identity in before.items()):
        raise ValueError("makefile bytes changed while reading definition origins")
    if info(Path(make)) != {key: value for key, value in tool.items() if key != "version"}:
        raise ValueError("make executable changed while reading definition origins")
    if info(Path(__file__)) != helper:
        raise ValueError("graph helper changed while reading definition origins")
    result = {"schema": "ostadix.glibc-expanded-make-graph/v2", "source": str(source),
              "build": str(build), "helper": helper, "make": tool,
              "bound_makefiles": list(before.values()), "discovery_rows": discovery, "rows": rows,
              "configured_subdirectories": subdirs,
              "context_inventory": [row["context"] for row in rows],
              "make_expansion_complete": True,
              "make_expansion_scope": "All declared exporter contexts: ordinary root/subdirectories and, for a shared build, generated rtld driver/children.",
              "declared_context_inventory_complete": True,
              "dependency_graph_complete": False, "action_graph_complete": False,
              "unit_inventory_complete": False, "assembly_lowering_qualified": False,
              "expansion_expressions": EXPRESSIONS,
              "profile_and_script_definition_candidates": definition_origins,
              "definition_origin_scope": "Source-stored assignment candidates in the bound include closure; GNU origin/flavor fields describe effective values, but this scan does not decide conditional assignment precedence.",
              "limitations": ["Expanded variables and output classes do not enumerate all target dependencies, actions, source resolutions, or installation mappings.",
                              "Original make parse-time shell expressions run; their external inputs and effects are not an admitted source/build closure.",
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
    print(json.dumps({"subdirectories": len(result["configured_subdirectories"]),
                      "contexts": len(result["rows"]), "unit_inventory_complete": False}))


if __name__ == "__main__":
    main()
