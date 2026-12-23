#!/usr/bin/env python3
"""Collect installed dpkg source-package candidates for captured native providers."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess


# Load only the sibling helper, including under python3 -I.
spec = importlib.util.spec_from_file_location("provider_sources", Path(__file__).with_name("provider_sources.py"))
sources = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sources)

DPKG = Path("/usr/bin/dpkg-query")
NAME = r"[a-z0-9][a-z0-9+.-]+"
VERSION = r"(?:[0-9]+:)?[0-9][a-zA-Z0-9.+~-]*"
FIELDS = "\t".join("${" + key + "}" for key in (
    "binary:Package", "Package", "Architecture", "Version", "Source", "source:Package", "source:Version", "Status"))


def query(log, *args):
    argv = [str(DPKG), *args]
    result = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    log.append({"argv": argv, "exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr})
    lines = result.stdout.splitlines()
    if result.returncode or result.stderr or len(lines) != 1:
        raise ValueError("failed, ambiguous or diverted dpkg lookup")
    return lines[0]


def package(log, owner):
    row = query(log, "--show", "--showformat=" + FIELDS + "\n", "--", owner)
    binary, name, arch, version, raw_source, source, source_version, status = row.split("\t")
    if (binary != owner or binary not in (name, name + ":" + arch)
            or not re.fullmatch(NAME, name) or not re.fullmatch(r"[a-z0-9-]+", arch)
            or status not in ("install ok installed", "hold ok installed")):
        raise ValueError("dpkg package identity or installation status differs")
    # Binary-only rebuilds can carry a different explicit source version.
    declared = re.fullmatch(f"({NAME})(?: \\(({VERSION})\\))?", raw_source or name)
    if (not declared or not re.fullmatch(VERSION, version)
            or (source, source_version) != (declared[1], declared[2] or version)):
        raise ValueError("inconsistent dpkg binary or source version")
    return {"binary_package": binary, "architecture": arch, "binary_version": version,
            "source_package": source, "source_version": source_version, "providers": []}


def check_file(provider):
    name = provider["path"]
    path = Path(name)
    if (not path.is_absolute() or name != str(path) or ".." in path.parts
            or re.search(r"[?*\[\]\\\x00-\x1f]", name) or not path.is_file() or path.resolve() != path):
        raise ValueError("expected a literal, canonical regular provider path")
    if not sources.observe_provider(provider, provider)["matches"]:
        raise ValueError("installed provider bytes differ from capture")


def catalog(reports):
    tool = sources.artifact(DPKG)
    inputs, providers, packages, gaps, queries = [], {}, {}, [], []
    for path in reports:
        raw, pin = sources.read_input(path)
        rows = sources.provider_rows(json.loads(raw))
        inputs.append(pin)
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                gaps.append({"kind": "unidentified_provider", "report_sha256": pin["sha256"], "occurrence": index})
                continue
            origin = row.get("original", row.get("archive"))
            if not sources.valid_identity(origin):
                root = origin is None and sources.valid_identity(row.get("root"))
                gaps.append({"kind": "unowned_capture_root" if root else "unidentified_provider",
                             "report_sha256": pin["sha256"], "occurrence": index, "root": row.get("root"),
                             "reason": row.get("reason")})
                continue
            provider = {key: origin[key] for key in ("path", "bytes", "sha256")}
            providers.setdefault((origin["path"], origin["sha256"], origin["bytes"]), provider)

    for provider in providers.values():
        try:
            check_file(provider)
            owner, separator, found = query(queries, "--search", "--", provider["path"]).partition(": ")
            if (not separator or found != provider["path"]
                    or not re.fullmatch(NAME + r"(?::[a-z0-9-]+)?", owner)):
                raise ValueError("dpkg search did not return exactly one owner for this path")
            candidate = packages.get(owner) or package(queries, owner)
            check_file(provider)
            candidate["providers"].append(dict(provider, ownership="installed-package-database-claim"))
            packages[owner] = candidate
        except (ValueError, OSError) as error:
            gaps.append({"kind": "package_lookup_unverified", "provider": provider, "diagnostic": str(error)})
    if not providers:
        gaps.append({"kind": "no_identified_providers"})
    if not tool["stable_during_read"] or sources.artifact(DPKG) != tool:
        raise ValueError("dpkg-query changed during observation")
    return {"schema": "ocore-native-provider-package-candidates-v1",
            "scope": "Installed package database candidates only. Source ownership and lowering remain unverified.",
            "producer": sources.artifact(Path(__file__)), "provider_sources": sources.artifact(Path(sources.__file__)),
            "dpkg_query": tool, "input_artifacts": inputs,
            "provider_identities": len(providers), "queries": queries, "packages": list(packages.values()),
            "gaps": gaps, "complete": False, "source_provider_ownership_complete": False,
            "dependency_closure_complete": False, "ocore_lowering_complete": False,
            "native_execution_qualified": False, "runtime_complete": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = catalog(args.report)
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"output": str(args.output), "providers": result["provider_identities"],
                      "packages": len(result["packages"]), "gaps": len(result["gaps"]), "complete": False}))


if __name__ == "__main__":
    main()
