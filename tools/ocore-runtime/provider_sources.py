#!/usr/bin/env python3
"""Map observed native providers to exact source-package candidates.

This read-only diagnostic retains every occurrence and cold archive member. It
does not admit a package database assertion as source ownership, execute builds,
or count supplied native libraries as O-core-lowered dependencies. Source index
authentication belongs to the supplied source-index provenance receipt.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re


def load_helper(name: str, path: Path):
    """Use repository implementations even when running under python3 -I."""
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HERE = Path(__file__).resolve().parent
# This reader decodes byte ranges independently of capture.native_archive_members.
payload = load_helper("payload_inventory", HERE / "rust/payload_inventory.py")
capture = load_helper("ocore_runtime_capture", HERE.parents[1] / "scripts/ocore_runtime_capture.py")


def artifact(path: Path) -> dict:
    before = path.stat()
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    after = path.stat()
    return {"path": str(path.absolute()), "bytes": after.st_size,
            "sha256": h.hexdigest(), "stable_during_read":
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_size, after.st_mtime_ns, after.st_ctime_ns)}


def read_input(path: Path) -> tuple[bytes, dict]:
    """Parse precisely the bytes whose digest is retained in the inventory."""
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    stable = (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    if not stable:
        raise ValueError("source-candidate input changed during observation")
    return raw, {"path": str(path.absolute()), "bytes": len(raw),
                 "sha256": hashlib.sha256(raw).hexdigest(), "stable_during_read": True}


def deb822(text: str) -> list[dict]:
    """Keep source-index multiline checksum records without interpreting code."""
    result, current, field = [], {}, None
    for line in [*text.splitlines(), ""]:
        if not line.strip():
            if current:
                result.append(current)
            current, field = {}, None
        elif line.startswith((" ", "\t")):
            if field is None:
                raise ValueError("source metadata continuation has no field")
            current[field] += "\n" + line[1:]
        else:
            field, separator, value = line.partition(":")
            if not separator or not field or field in current:
                raise ValueError("malformed or duplicate source metadata field")
            current[field] = value.lstrip()
    return result


def source_archives(stanza: dict) -> list[dict]:
    result = []
    for line in stanza.get("Checksums-Sha256", "").splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3:
            raise ValueError("malformed source archive SHA-256 metadata")
        sha, size, name = parts
        if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
            raise ValueError("invalid source archive SHA-256")
        if (Path(name).name != name or name in {".", ".."} or "\\" in name
                or any(ord(c) < 32 for c in name)):
            raise ValueError("source archive name is not a single filename")
        if not re.fullmatch(r"0|[1-9][0-9]*", size):
            raise ValueError("invalid source archive size")
        result.append({"filename": name, "bytes": int(size), "sha256": sha,
                       "repository_path": stanza.get("Directory", "") + "/" + name})
    if not result:
        raise ValueError("source package lacks SHA-256 archive metadata")
    return result


def debian_source_inputs(metadata: dict, directory: Path) -> dict:
    """Bind source pins in capture order. No signature, extraction or build claim."""
    descriptors, archives = [], []
    for archive in metadata["archives"]:
        pin = {"file": archive["filename"], "bytes": archive["bytes"], "sha256": archive["sha256"]}
        (descriptors if pin["file"].endswith(".dsc") else archives).append(pin)
    if len(descriptors) != 1:
        raise ValueError("expected exactly one Debian source descriptor")
    dsc, = descriptors
    raw, observed = read_input(directory / dsc["file"])
    if any(observed[k] != dsc[k] for k in ("bytes", "sha256")):
        raise ValueError("Debian source descriptor changed before parsing")
    fields = metadata["fields"]
    selected = {"package": fields["Package"], "version": fields["Version"],
                "dsc": dsc, "archives": archives}
    parsed = capture._debian_dsc(raw, selected)
    if "Format" in fields and parsed["Format"] != fields["Format"]:
        raise ValueError("source format differs from index")
    return selected


def verify_archive_members(entry: dict, gaps: list) -> None:
    """Check each reported member, keeping unowned subsets and repeated uses."""
    grouped = {}
    for position, ref in enumerate(entry["occurrences"]):
        if "archive_member" in ref:
            ref["archive_member_matches_recorded"] = False
            grouped.setdefault(ref["observation_index"], []).append(position)
    for index, positions in grouped.items():
        observation = entry["observations"][index]
        if not observation["matches"]:
            continue  # The enclosing provider has its own gap.
        gap = {"kind": "archive_member_unverified", "provider": entry["provider"],
               "observation_index": index}
        try:
            with payload.mapped_artifact(observation["observed"]) as data:
                members = payload.archive_members(data)
        except (ValueError, OSError) as error:
            gaps.append(dict(gap, occurrence_indices=positions, diagnostic=str(error)))
            continue
        failures = []
        for position in positions:
            ref = entry["occurrences"][position]
            claim = ref["archive_member"]
            number = claim.get("index") if isinstance(claim, dict) else None
            if type(number) is not int or not 0 <= number < len(members):
                failures.append(position)
                continue
            actual = members[number]
            if (type(claim.get("bytes")) is not int or claim["bytes"] != actual["bytes"]
                    or claim.get("member") != actual["name"] or claim.get("sha256") != actual["sha256"]):
                failures.append(position)
                continue
            ref["archive_member_matches_recorded"] = True
            ref["archive_member_data_offset"] = actual["data_offset"]
        if failures:
            gaps.append(dict(gap, occurrence_indices=failures,
                             diagnostic="member index, name, size or SHA-256 differs from archive"))


def valid_identity(item) -> bool:
    return (isinstance(item, dict) and isinstance(item.get("path"), str)
            and bool(item["path"]) and "\0" not in item["path"]
            and type(item.get("bytes")) is int and item["bytes"] >= 0
            and isinstance(item.get("sha256"), str)
            and re.fullmatch("[0-9a-f]{64}", item["sha256"]) is not None)


def observe_provider(original: dict, expected: dict) -> dict:
    """A snapshot must match both its own pin and the original provider."""
    result = {"expected": expected, "matches": False}
    if not valid_identity(expected) or any(expected[k] != original[k] for k in ("bytes", "sha256")):
        result["observation_error"] = "snapshot identity differs from original provider"
        return result
    try:
        path = Path(expected["path"])
        if not path.is_file():
            raise OSError("provider path is not a regular file")
        observed = artifact(path)
        result["observed"] = observed
        result["matches"] = observed["stable_during_read"] and all(
            observed[k] == original[k] for k in ("sha256", "bytes"))
    except OSError as error:
        result["observation_error"] = str(error)
    return result


def provider_rows(report, input_kind="capture") -> list:
    if not isinstance(report, dict):
        raise ValueError("provider report must be an object")
    if input_kind == "capture":
        linkage = report.get("native_linkage")
        if report.get("schema") != "ocore-runtime-capture-v1" or not isinstance(linkage, dict):
            raise ValueError("expected a source capture with native linkage")
        rows = linkage.get("unowned_native_providers")
    else:
        if report.get("schema") != "ocore-hosted-native-provider-observation-v1":
            raise ValueError("hosted provider observation schema is unsupported")
        rows = report.get("providers")
    if not isinstance(rows, list):
        raise ValueError("provider occurrence list is missing or malformed")
    return rows


def inventory(reports: list[Path], catalog_path: Path, metadata_paths: list[Path],
              archives_directory: Path | None = None,
              provenance_paths: list[Path] | None = None,
              observation_paths: list[Path] | None = None) -> dict:
    gaps, providers, inputs, observation_indices = [], {}, [], {}
    seen_members = set()
    for report_path, input_kind in [(path, "capture") for path in reports] + [
            (path, "hosted-loader-observation") for path in (observation_paths or [])]:
        raw, identity = read_input(report_path)
        occurrences = provider_rows(json.loads(raw), input_kind)
        prefix = "/native_linkage/unowned_native_providers/" if input_kind == "capture" else "/providers/"
        inputs.append(identity)
        for index, occurrence in enumerate(occurrences):
            if not isinstance(occurrence, dict):
                gaps.append({"kind": "unidentified_provider", "report": identity,
                             "pointer": prefix + str(index)})
                continue
            original = occurrence.get("original", occurrence.get("archive"))
            if original is None and input_kind == "capture" and valid_identity(occurrence.get("root")):
                gaps.append({"kind": "unowned_capture_root", "report": identity,
                             "pointer": prefix + str(index), "root": occurrence["root"],
                             "reason": occurrence.get("reason")})
                continue
            if not valid_identity(original):
                gaps.append({"kind": "unidentified_provider", "report": identity,
                             "pointer": prefix + str(index)})
                continue
            key = (original["path"], original["sha256"], original["bytes"])
            entry = providers.setdefault(key, {"provider": original, "observations": [],
                "occurrences": [], "archive_members": [], "package_candidates": []})
            reference = {"artifact_sha256": identity["sha256"],
                         "pointer": prefix + str(index), "input_kind": input_kind,
                         "invocation_id": occurrence.get("invocation_id")}
            if "archive_member" in occurrence:
                reference["archive_member"] = occurrence["archive_member"]
            # One archive may have thousands of member rows per invocation.
            # Deduplicate only identical observations, never different copies
            # of the same provider across captures or hosted loader records.
            expected = occurrence.get("snapshot", original)
            observation_key = (key, json.dumps(expected, sort_keys=True))
            if observation_key not in observation_indices:
                observation_indices[observation_key] = len(entry["observations"])
                entry["observations"].append(observe_provider(original, expected))
            reference["observation_index"] = observation_indices[observation_key]
            entry["occurrences"].append(reference)
            if "snapshot" in occurrence and "snapshot" not in entry:
                entry["snapshot"] = expected
                entry["snapshot_observation_index"] = reference["observation_index"]
            if "archive_member" in occurrence:
                member_key = (key, json.dumps(occurrence["archive_member"], sort_keys=True))
                if member_key not in seen_members:
                    seen_members.add(member_key)
                    entry["archive_members"].append(occurrence["archive_member"])

    if not providers:
        gaps.append({"kind": "no_identified_providers"})
    raw, catalog_identity = read_input(catalog_path)
    catalog = json.loads(raw)
    if (not isinstance(catalog, dict) or catalog.get("schema") != "ocore-native-provider-package-candidates-v1"
            or not isinstance(catalog.get("packages"), list)):
        raise ValueError("package candidate catalog schema is unsupported")
    inputs.append(catalog_identity)
    packages = []
    for index, package in enumerate(catalog["packages"]):
        if (not isinstance(package, dict)
                or not all(isinstance(package.get(field), str) and package[field].strip()
                           for field in ("binary_package", "binary_version", "source_package", "source_version"))
                or not isinstance(package.get("providers"), list)
                or not all(isinstance(claim, dict) for claim in package["providers"])):
            gaps.append({"kind": "malformed_package_candidate", "package_index": index})
            continue
        packages.append((index, package))
    source_metadata = {}
    for metadata_path in metadata_paths:
        raw, identity = read_input(metadata_path)
        inputs.append(identity)
        for index, stanza in enumerate(deb822(raw.decode())):
            if "Package" in stanza and "Version" in stanza:
                source_metadata.setdefault((stanza["Package"], stanza["Version"]), []).append(
                    {"metadata_artifact_sha256": identity["sha256"], "stanza_index": index,
                     "fields": stanza, "archives": source_archives(stanza)})
    sources = {}
    for entry in providers.values():
        observations = entry["observations"]
        # Preserve the v1 single-observation fields for existing consumers.
        first = observations[entry.get("snapshot_observation_index", 0)]
        for field in ("observed", "observation_error"):
            if field in first:
                entry[field] = first[field]
        failed = [i for i, observation in enumerate(observations) if not observation["matches"]]
        entry["provider_bytes_match_recorded"] = not failed
        if failed:
            gaps.append({"kind": "provider_bytes_unverified", "provider": entry["provider"],
                         "observation_indices": failed})
        verify_archive_members(entry, gaps)
        for index, package in packages:
            owned = [claim for claim in package.get("providers", [])
                     if claim.get("path") == entry["provider"]["path"]]
            if not owned:
                continue
            if any(not valid_identity(claim) or claim.get("sha256") != entry["provider"]["sha256"] or
                   claim.get("bytes") != entry["provider"]["bytes"] for claim in owned):
                gaps.append({"kind": "package_provider_hash_mismatch", "package_index": index,
                             "provider": entry["provider"]})
                continue
            source = (package.get("source_package"), package.get("source_version"))
            candidate = {"catalog_artifact_sha256": catalog_identity["sha256"],
                         "pointer": f"/packages/{index}", "binary_package": package.get("binary_package"),
                         "binary_version": package.get("binary_version"), "source_package": source[0],
                         "source_version": source[1], "ownership_claims": owned,
                         "source_ownership_admitted": False}
            entry["package_candidates"].append(candidate)
            source_entry = sources.setdefault(source, {"package": source[0], "version": source[1],
                    "provider_identities": [], "metadata_candidates": source_metadata.get(source, []),
                    "source_implementation_lowered": False})
            source_entry["provider_identities"].append(entry["provider"])
        if not entry["package_candidates"]:
            gaps.append({"kind": "provider_has_no_package_source_candidate", "provider": entry["provider"],
                         "scope": "non-package source producers or unsupported package metadata remain explicit"})

    for source, entry in sources.items():
        if not entry["metadata_candidates"]:
            gaps.append({"kind": "exact_source_version_metadata_missing", "package": source[0], "version": source[1]})
        for metadata in entry["metadata_candidates"]:
            for archive in metadata["archives"]:
                if archives_directory is None:
                    archive["available_and_sha256_verified"] = False
                    continue
                path = archives_directory / archive["filename"]
                try:
                    if path.is_symlink() or not path.is_file():
                        raise OSError("expected a regular source archive, not a symlink")
                    observed = artifact(path)
                    archive["observed"] = observed
                    archive["available_and_sha256_verified"] = observed["stable_during_read"] and all(
                        archive[k] == observed[k] for k in ("sha256", "bytes"))
                except OSError as error:
                    archive["available_and_sha256_verified"] = False
                    archive["observation_error"] = str(error)
                if not archive["available_and_sha256_verified"]:
                    gaps.append({"kind": "source_archive_unavailable_or_mismatched", "archive": archive})
            if all(a["available_and_sha256_verified"] for a in metadata["archives"]):
                try:
                    metadata["debian_source_inputs"] = debian_source_inputs(metadata, archives_directory)
                except (capture.CaptureError, OSError, ValueError) as error:
                    gaps.append({"kind": "debian_source_inputs_unverified", "package": source[0],
                                 "version": source[1], "diagnostic": str(error),
                                 "metadata_artifact_sha256": metadata["metadata_artifact_sha256"],
                                 "stanza_index": metadata["stanza_index"]})

    provenance = [artifact(path) for path in (provenance_paths or [])]
    return {"schema": "ocore-native-provider-source-candidates-v1",
            "producer": artifact(Path(__file__)),
            "archive_reader": artifact(Path(payload.__file__)),
            "debian_source_reader": artifact(Path(capture.__file__)),
            "scope": "hash-bound diagnostic candidates; package claims and source-index provenance are not source/lowering admission",
            "input_artifacts": inputs, "source_index_provenance_inputs": provenance,
            "providers": list(providers.values()), "source_packages": list(sources.values()),
            "provider_occurrences": sum(len(entry["occurrences"]) for entry in providers.values()),
            "gaps": gaps, "complete": False, "source_provider_ownership_complete": False,
            "dependency_closure_complete": False, "ocore_lowering_complete": False,
            "native_execution_qualified": False, "runtime_complete": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, action="append", required=True)
    parser.add_argument("--package-catalog", type=Path, required=True)
    parser.add_argument("--source-metadata", type=Path, action="append", default=[])
    parser.add_argument("--source-archives", type=Path)
    parser.add_argument("--source-index-provenance", type=Path, action="append", default=[])
    parser.add_argument("--provider-observation", type=Path, action="append", default=[],
                        help="Explicit hosted loader observation; never an actual linker-capture receipt")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = inventory(args.report, args.package_catalog, args.source_metadata,
                       args.source_archives, args.source_index_provenance, args.provider_observation)
    with args.output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(json.dumps({"output": str(args.output), "providers": len(report["providers"]),
                      "source_packages": len(report["source_packages"]),
                      "provider_occurrences": report["provider_occurrences"],
                      "gaps": len(report["gaps"]), "runtime_complete": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
