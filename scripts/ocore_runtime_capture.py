#!/usr/bin/env python3
"""Capture source-built runtime/compiler LLVM units without claiming O-core support.

By default compiler wrappers execute the original command unchanged, then replay
successful translation units into a separate LLVM-output directory. The explicit
rust-embedded-bc-v1 policy instead records and executes an instrumented Rust
command, retaining same-producer ELF embedded bitcode without a frontend replay.
Every invocation gets an
atomic journal record, including failed probes and unsupported assembly. A capture
is not a linker, an LLVM importer, a sandbox, or an OSTADIX platform port.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import stat
import tarfile
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

RECIPE_SCHEMA = "ocore-runtime-recipe-v1"
REPORT_SCHEMA = "ocore-runtime-capture-v1"
MIXED_REPORT_SCHEMA = "ocore-runtime-capture-v2"
IDENTITY_ASSEMBLY_POLICY = "clang-identity-assembly-v1"
IDENTITY_ASSEMBLY_FORMAT = "configured-assembly-source-v1"
INVENTORY_SCHEMA = "ocore-runtime-unit-inventory-v1"
CARGO_PARENT_VARIABLE = "OCORE_CAPTURE_CARGO_PARENT"
# Filled only from the independently registered observer implementation. Neither
# a supplied parent record nor its session may choose the production worker.
REGISTERED_CARGO_OBSERVER_SHA256 = "518ad7b62e4e3735919cf43f5e048b53dde0723a52eb7f7bc51c90efd321df9d"
RUST_EMBEDDED_POLICY = "rust-embedded-bc-v1"
REGISTERED_RUST_PAYLOAD_SHA256 = "0190404305ffa887b60d5f23e9af64029c1fe770ce6c705d19a65ee3a89d6767"
PRODUCER_REGISTRY_FILE = "ocore_producer_registry.json"
REGISTERED_PRODUCER_REGISTRY_SHA256 = '210d674f30c31c02de4e13fa22553e7a02e50b4f3642b193ff4a271e7cc6db48'
# These are implemented by this trusted worker, not recipe-selected modules.
BUILTIN_CAPTURE_ADAPTERS = frozenset({"clang", "rustc"})
NATIVE_TOOL_KINDS = {"ld": "linker", "ld.lld": "linker", "ld.bfd": "linker",
                     "ld.gold": "linker", "ar": "archive", "llvm-ar": "archive",
                     "ranlib": "archive-index", "llvm-ranlib": "archive-index"}
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".C", ".m", ".mm"}
ASM_SUFFIXES = {".s", ".S", ".asm"}
HEADER_SUFFIXES = {".h", ".hh", ".hpp", ".hxx"}
HEADER_LANGUAGES = {"c-header", "c++-header", "objective-c-header", "objective-c++-header"}
PAIR_OPTIONS = {"-o", "-I", "-D", "-U", "-include", "-imacros", "-isystem",
                "-include-pch", "-include-pth",
                "-iquote", "-idirafter", "-isysroot", "--sysroot", "-target",
                "--target", "-x", "-Xclang", "-Xpreprocessor", "-Xlinker",
                "-mllvm", "-B", "-resource-dir", "-MF", "-MT", "-MQ",
                "-gcc-toolchain", "--gcc-toolchain"}


class CaptureError(Exception):
    pass


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def read_json(path: Path) -> dict:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise CaptureError(f"{path}: expected a JSON object")
    return value


def file_info(path: Path) -> dict:
    path = path.resolve()
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"path": str(path), "sha256": digest.hexdigest(), "bytes": path.stat().st_size}


def worker_digest(expected_worker_sha256: str | None = None) -> str:
    if expected_worker_sha256 is None:
        if "__file__" not in globals():
            raise CaptureError("embedded capture verification requires an explicit trusted worker SHA-256")
        expected_worker_sha256 = file_info(Path(__file__))["sha256"]
    if not re.fullmatch(r"[0-9a-f]{64}", expected_worker_sha256):
        raise CaptureError("trusted capture worker SHA-256 must be an exact lowercase digest")
    return expected_worker_sha256


def producer_registry(path: Path | None = None) -> dict:
    if path is None:
        if "__file__" not in globals():
            raise CaptureError("embedded producer registry requires a verified capture snapshot")
        path = Path(__file__).resolve().with_name(PRODUCER_REGISTRY_FILE)
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != REGISTERED_PRODUCER_REGISTRY_SHA256:
        raise CaptureError("producer registry differs from its independently registered SHA-256")
    # Hash and parse the same bytes. The registry is data, never executable code.
    registry = json.loads(raw)
    if (not isinstance(registry, dict) or set(registry) != {"schema", "capability_scope", "producers"}
            or registry["schema"] != "ocore-producer-registry-v1"
            or not isinstance(registry["producers"], list) or not registry["producers"]):
        raise CaptureError("invalid registered producer registry")
    ids, kinds, wrappers = set(), set(), set()
    for item in registry["producers"]:
        if (set(item) != {"id", "adapter", "unit_kind", "wrappers", "capture", "import"}
                or item["adapter"] not in BUILTIN_CAPTURE_ADAPTERS
                or item["unit_kind"] != item["adapter"]):
            raise CaptureError("producer requires a statically implemented trusted adapter")
        if item["id"] in ids or item["unit_kind"] in kinds:
            raise CaptureError("duplicate registered producer identity")
        ids.add(item["id"]); kinds.add(item["unit_kind"])
        for wrapper in item["wrappers"]:
            if set(wrapper) != {"name", "kind"} or wrapper["name"] in wrappers:
                raise CaptureError("invalid registered producer wrapper inventory")
            wrappers.add(wrapper["name"])
        if (set(item["capture"]) != {"available", "policies"}
                or type(item["capture"]["available"]) is not bool
                or set(item["import"]) != {"available", "adapter", "formats"}
                or type(item["import"]["available"]) is not bool
                or item["import"]["adapter"] not in {None, "llvm-ir"}):
            raise CaptureError("invalid separate producer capture/import capabilities")
    return registry


def registered_producer(kind: str, producer_id: str | None = None, registry: dict | None = None) -> dict:
    registry = producer_registry() if registry is None else registry
    matches = [item for item in registry["producers"] if item["unit_kind"] == kind]
    if len(matches) != 1:
        raise CaptureError("unregistered producer unit kind: " + str(kind))
    producer = matches[0]
    if producer_id is not None and producer_id != producer["id"]:
        raise CaptureError("unregistered or mismatched producer ID: " + str(producer_id))
    if not producer["capture"]["available"]:
        raise CaptureError("registered producer has no supported capture adapter: " + producer["id"])
    return producer


def producer_policy(kind: str, recipe: dict, registry: dict | None = None) -> dict:
    producer = registered_producer(kind, registry=registry)
    policy = (recipe.get("toolchain", {}).get("rust_capture_policy")
              if producer["adapter"] == "rustc" else None) or "frontend-replay-v1"
    if policy not in producer["capture"]["policies"]:
        raise CaptureError("unsupported registered producer capture policy: " + str(policy))
    return producer["capture"]["policies"][policy]


def require_import_format(kind: str, format_: str, registry: dict | None = None) -> dict:
    producer = registered_producer(kind, registry=registry)
    capability = producer["import"]
    if (not capability["available"] or capability["adapter"] != "llvm-ir"
            or format_ not in capability["formats"]):
        raise CaptureError(f"unsupported import format {format_!r} for registered producer {producer['id']}")
    return capability


def verified_producer_registry(session: dict, directory: Path) -> dict:
    worker = session.get("capture_worker")
    if not isinstance(worker, dict):
        raise CaptureError("capture worker requires its registered producer registry snapshot")
    record = worker.get("producer_registry")
    if not isinstance(record, dict) or record.get("schema") != "ocore-producer-registry-snapshot-v1":
        raise CaptureError("capture worker requires its registered producer registry snapshot")
    path = directory.resolve() / PRODUCER_REGISTRY_FILE
    artifact, source = record.get("artifact"), record.get("source")
    if not isinstance(artifact, dict) or not isinstance(source, dict):
        raise CaptureError("producer registry snapshot requires artifact and source identity objects")
    if path.is_symlink() or artifact.get("path") != str(path):
        raise CaptureError("producer registry snapshot path differs from the capture worker")
    registry = producer_registry(path)
    if (artifact != file_info(path) or artifact.get("sha256") != REGISTERED_PRODUCER_REGISTRY_SHA256
            or source.get("sha256") != REGISTERED_PRODUCER_REGISTRY_SHA256
            or source.get("bytes") != artifact.get("bytes")):
        raise CaptureError("producer registry snapshot identity changed")
    return registry


def wrapper_bytes(directory: Path, kind: str, worker: dict) -> bytes:
    script = worker["artifact"]["path"]
    digest = worker["artifact"]["sha256"]
    return (f"#!{worker['python']['invoked_path']}\nimport hashlib, pathlib, sys\n"
            f"script = {script!r}\n"
            "source = pathlib.Path(script).read_bytes()\n"
            f"if hashlib.sha256(source).hexdigest() != {digest!r}:\n"
            "    raise SystemExit('frozen capture worker SHA-256 mismatch')\n"
            f"sys.argv = [script, {'_native-tool' if kind in NATIVE_TOOL_KINDS else '_compiler'!r}, '--session', {str(directory)!r}, "
            f"'--kind', {kind!r}, '--', *sys.argv[1:]]\n"
            "exec(compile(source, script, 'exec'), {'__name__': '__main__', '__file__': script})\n").encode()


def snapshot_worker(directory: Path, rust_policy: str | None = None) -> dict:
    """New captures execute one immutable copy, independent of later repo edits."""
    source = Path(__file__).resolve()
    original = file_info(source)
    snapshot = directory / "capture-worker.py"
    snapshot.write_bytes(source.read_bytes())
    snapshot.chmod(0o444)
    artifact = file_info(snapshot)
    if artifact["sha256"] != original["sha256"] or artifact["bytes"] != original["bytes"]:
        raise CaptureError("capture worker source changed while snapshotting")
    worker = {"schema": "ocore-runtime-capture-worker-v1", "source": original, "artifact": artifact,
              "python": {**file_info(Path(sys.executable)), "invoked_path": sys.executable}, "wrappers": {}}
    registry_source = source.with_name(PRODUCER_REGISTRY_FILE)
    registry = producer_registry(registry_source)
    registry_original = file_info(registry_source)
    registry_snapshot = directory / PRODUCER_REGISTRY_FILE
    registry_snapshot.write_bytes(registry_source.read_bytes())
    registry_snapshot.chmod(0o444)
    worker["producer_registry"] = {"schema": "ocore-producer-registry-snapshot-v1",
                                   "source": registry_original, "artifact": file_info(registry_snapshot)}
    verified_producer_registry({"capture_worker": worker}, directory)
    if rust_policy is not None:
        if rust_policy != RUST_EMBEDDED_POLICY:
            raise CaptureError("unsupported Rust capture policy")
        helper = source.parent.parent / "tools/ocore-runtime/rust/payload_inventory.py"
        original_helper = file_info(helper)
        if original_helper["sha256"] != REGISTERED_RUST_PAYLOAD_SHA256:
            raise CaptureError("Rust payload extractor differs from its independently registered SHA-256")
        helper_snapshot = directory / "rust-payload-extractor.py"
        helper_snapshot.write_bytes(helper.read_bytes())
        helper_snapshot.chmod(0o444)
        worker["rust_payload_extractor"] = {"schema": "ocore-rust-payload-extractor-worker-v1",
            "source": original_helper, "artifact": file_info(helper_snapshot)}
        if worker["rust_payload_extractor"]["artifact"]["sha256"] != REGISTERED_RUST_PAYLOAD_SHA256:
            raise CaptureError("Rust payload extractor changed during snapshotting")
    (directory / "wrappers").mkdir(exist_ok=True)
    for name, kind in wrapper_kinds(registry):
        path = directory / "wrappers" / name
        path.write_bytes(wrapper_bytes(directory, kind, worker))
        path.chmod(0o755)
        worker["wrappers"][name] = file_info(path)
    return worker


def wrapper_kinds(registry: dict | None = None) -> list[tuple[str, str]]:
    registry = producer_registry() if registry is None else registry
    return [(wrapper["name"], wrapper["kind"]) for item in registry["producers"] for wrapper in item["wrappers"]] + [
        (name, name) for name in NATIVE_TOOL_KINDS]


def verify_worker(session: dict, directory: Path, expected_worker_sha256: str | None = None) -> dict:
    """A rewritten journal cannot choose a different trusted worker implementation."""
    expected = worker_digest(expected_worker_sha256)
    worker = session.get("capture_worker")
    if not isinstance(worker, dict) or worker.get("schema") != "ocore-runtime-capture-worker-v1":
        raise CaptureError("legacy/unbound capture worker: a fresh immutable worker capture is required")
    artifact = worker["artifact"]
    if artifact["sha256"] != expected:
        raise CaptureError("capture worker differs from the trusted verifier worker SHA-256; recapture is required")
    if Path(artifact["path"]).resolve() != directory.resolve() / "capture-worker.py" or file_info(Path(artifact["path"])) != artifact:
        raise CaptureError("frozen capture worker artifact changed or relocated")
    if worker["source"]["sha256"] != expected or worker["source"]["bytes"] != artifact["bytes"]:
        raise CaptureError("capture worker original-source binding differs from its immutable snapshot")
    registry = verified_producer_registry(session, directory)
    python = worker["python"]
    if file_info(Path(python["invoked_path"])) != {key: python[key] for key in ("path", "sha256", "bytes")}:
        raise CaptureError("capture worker Python interpreter changed")
    if set(worker["wrappers"]) != {name for name, _ in wrapper_kinds(registry)}:
        raise CaptureError("capture worker wrapper inventory is incomplete")
    for name, kind in wrapper_kinds(registry):
        path = directory / "wrappers" / name
        if file_info(path) != worker["wrappers"][name] or path.read_bytes() != wrapper_bytes(directory, kind, worker):
            raise CaptureError("capture worker wrapper changed or does not execute the frozen worker: " + name)
    if session.get("recipe", {}).get("toolchain", {}).get("rust_capture_policy") is not None:
        rust_payload_extractor(session, directory)
    return worker


def rust_payload_extractor(session: dict, directory: Path) -> dict:
    worker = session.get("capture_worker")
    if not isinstance(worker, dict):
        raise CaptureError("embedded Rust capture requires its pinned payload extractor snapshot")
    record = worker.get("rust_payload_extractor")
    if (not isinstance(record, dict) or record.get("schema") != "ocore-rust-payload-extractor-worker-v1"
            or session.get("recipe", {}).get("toolchain", {}).get("rust_capture_policy") != RUST_EMBEDDED_POLICY):
        raise CaptureError("embedded Rust capture requires its pinned payload extractor snapshot")
    artifact = record.get("artifact", {})
    source = record.get("source")
    if not isinstance(source, dict):
        raise CaptureError("Rust payload extractor requires its original-source identity object")
    path = directory.resolve() / "rust-payload-extractor.py"
    raw = cargo_artifact_bytes(artifact, path)
    if (artifact["sha256"] != REGISTERED_RUST_PAYLOAD_SHA256
            or source.get("sha256") != REGISTERED_RUST_PAYLOAD_SHA256
            or source.get("bytes") != artifact["bytes"]):
        raise CaptureError("Rust payload extractor differs from its independently registered SHA-256")
    namespace = {"__name__": "ocore_capture_rust_payload", "__file__": str(path)}
    exec(compile(raw, str(path), "exec"), namespace)
    return namespace


def cargo_invocation_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise CaptureError("Cargo/compiler invocation ID must be exact lowercase UUID hex")
    return value


def cargo_artifact_bytes(record: object, expected_path: Path | None = None) -> bytes:
    """Read a typed immutable artifact; do not trust a parent-supplied digest."""
    if (not isinstance(record, dict) or set(record) != {"path", "bytes", "sha256"}
            or not isinstance(record["path"], str)
            or type(record["bytes"]) is not int or record["bytes"] < 0
            or not isinstance(record["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])):
        raise CaptureError("invalid Cargo parent artifact record")
    path = Path(record["path"])
    if (not path.is_absolute() or path.is_symlink()
            or (expected_path is not None and path != expected_path.resolve())):
        raise CaptureError("Cargo parent artifact path mismatch")
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise CaptureError("Cargo parent artifact changed during observation")
    observed = {"path": str(path.resolve()), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    if observed != record:
        raise CaptureError("Cargo parent artifact bytes or identity changed")
    return raw


def validate_cargo_parent(binding: object, session_path: Path, session: dict, source_worker: dict,
                          expected_observer_sha256: str | None = None) -> dict:
    """Bind observation identity; final Cargo collection checks actual parentage.

    The expected-digest argument is an internal hermetic-test seam. Production
    compiler wrappers have no CLI/environment override for the registered pin.
    """
    trusted = REGISTERED_CARGO_OBSERVER_SHA256 if expected_observer_sha256 is None else expected_observer_sha256
    if not isinstance(trusted, str) or not re.fullmatch(r"[0-9a-f]{64}", trusted):
        raise CaptureError("independently registered Cargo observer SHA-256 is required")
    if not isinstance(binding, dict) or set(binding) != {
            "id", "observer_session", "observer_worker", "source_capture_worker"}:
        raise CaptureError("invalid Cargo parent binding fields")
    cargo_invocation_id(binding["id"])
    record = binding["observer_session"]
    if not isinstance(record, dict) or not isinstance(record.get("path"), str):
        raise CaptureError("invalid Cargo observer session artifact")
    observer_root = Path(record["path"]).parent
    observed_session = json.loads(cargo_artifact_bytes(record, observer_root / "session.json"))
    if (not isinstance(observed_session, dict)
            or observed_session.get("schema") != "ocore-cargo-parent-observer-session-v1"):
        raise CaptureError("Cargo observer session schema mismatch")
    cargo_artifact_bytes(binding["observer_worker"], observer_root / "worker.py")
    if (binding["observer_worker"] != observed_session.get("observer_worker")
            or binding["observer_worker"]["sha256"] != trusted):
        raise CaptureError("Cargo observer differs from independently registered worker")
    capture_worker = session.get("capture_worker")
    if (not isinstance(capture_worker, dict)
            or observed_session.get("source_capture") != str(session_path.resolve())
            or observed_session.get("source_capture_worker") != capture_worker
            or binding["source_capture_worker"] != source_worker
            or capture_worker.get("artifact") != source_worker):
        raise CaptureError("Cargo parent belongs to a different source-capture session or worker")
    cargo_artifact_bytes(source_worker, session_path / "capture-worker.py")
    return binding


def write_exclusive_json(path: Path, value: object) -> dict:
    """Publish complete bytes atomically and refuse every existing receipt."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write((json.dumps(value, indent=2, sort_keys=True) + "\n").encode())
        os.link(temporary, path)  # An existing destination is never replaced.
    finally:
        temporary.unlink(missing_ok=True)
    return file_info(path)


def publish_cargo_child(binding: dict, session_path: Path, event_path: Path, event: dict,
                        expected_observer_sha256: str | None = None) -> dict:
    """A final journal edge is evidence, never source/compiler admission."""
    child_id = cargo_invocation_id(event.get("id"))
    parent_id = cargo_invocation_id(binding.get("id"))
    if (event.get("kind") not in {"clang", "rustc"} or event.get("state") != "finished"
            or type(event.get("exit_code")) is not int
            or event.get("cargo_parent_invocation_id") != parent_id
            or event.get("cargo_parent") != binding
            or event.get("capture_worker") != binding["source_capture_worker"]
            or event_path.resolve() != session_path.resolve() / "events" / (child_id + ".json")):
        raise CaptureError("Cargo compiler journal final parent/worker binding mismatch")
    current_session = read_json(session_path / "session.json")
    validate_cargo_parent(binding, session_path, current_session, event["capture_worker"], expected_observer_sha256)
    if read_json(event_path) != event:
        raise CaptureError("Cargo compiler journal changed before child publication")
    receipt = {"schema": "ocore-cargo-compiler-child-v1", "cargo_parent_invocation_id": parent_id,
               "capture_invocation_id": child_id, "capture_event": file_info(event_path),
               "observer_session": binding["observer_session"], "source_capture_worker": binding["source_capture_worker"]}
    observer_root = Path(binding["observer_session"]["path"]).parent
    return write_exclusive_json(observer_root / "children" / parent_id / (child_id + ".json"), receipt)


def run_text(argv: list[str], cwd: Path | None = None) -> str:
    result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True)
    if result.returncode:
        raise CaptureError(f"command failed ({result.returncode}): {shlex.join(argv)}\n{result.stderr}")
    return result.stdout.strip()


def tool_info(command: str, kind: str) -> dict:
    executable = shutil.which(command)
    if executable is None:
        raise CaptureError(f"missing {kind} executable: {command}")
    path = Path(executable).absolute()
    arguments = [str(path), "-vV"] if kind == "rustc" else [str(path), "--version"]
    version = run_text(arguments)
    result = {"invoked_path": str(path), "version": version, **file_info(path)}
    if kind == "rustc":
        result["release"] = next((line.removeprefix("release: ") for line in version.splitlines()
                                  if line.startswith("release: ")), None)
        result["commit"] = next((line.removeprefix("commit-hash: ") for line in version.splitlines()
                                 if line.startswith("commit-hash: ")), None)
        result["llvm_version"] = next((line.removeprefix("LLVM version: ") for line in version.splitlines()
                                       if line.startswith("LLVM version: ")), None)
        result["default_sysroot"] = run_text([str(path), "--print", "sysroot"])
        sysroot = Path(result["default_sysroot"])
        actual = sysroot / "bin" / "rustc"
        result["actual_producer_identity_complete"] = False
        if actual.is_file():
            candidate = file_info(actual)
            result["queried_sysroot_compiler"] = candidate
            if candidate == {key: result[key] for key in ("path", "sha256", "bytes")}:
                result["executing_binary"] = candidate
                result["actual_producer_identity_complete"] = True
    else:
        match = re.search(r"(?:clang|LLVM) version\s+(\d+\.\d+\.\d+)", version)
        result["llvm_version"] = match.group(1) if match else None
        if kind == "cargo":
            release = re.search(r"^cargo (\d+\.\d+\.\d+)", version)
            result["release"] = release.group(1) if release else None
    return result


def cargo_tool_info(command: str, rust_info: dict) -> dict:
    """Keep a queried Cargo candidate distinct from the selected executable.

    A Rust sysroot query is not observation of Cargo executing. In particular,
    missing Rust producer evidence must not turn cwd/cargo into an identity.
    """
    cargo = tool_info(command, "cargo")
    cargo["actual_producer_identity_complete"] = False
    sysroot = rust_info.get("default_sysroot")
    if isinstance(sysroot, str) and sysroot and Path(sysroot).is_absolute():
        candidate = Path(sysroot) / "bin" / "cargo"
        if candidate.is_file():
            artifact = file_info(candidate)
            cargo["queried_sysroot_cargo"] = artifact
            invoked = {key: cargo[key] for key in ("path", "sha256", "bytes")}
            if artifact == invoked:
                cargo["executing_binary"] = artifact
                cargo["actual_producer_identity_complete"] = True
    return cargo


def validate_recipe(recipe: dict, registry: dict | None = None) -> None:
    registry = producer_registry() if registry is None else registry
    if recipe.get("schema") != RECIPE_SCHEMA:
        raise CaptureError(f"recipe schema must be {RECIPE_SCHEMA}")
    if not isinstance(recipe.get("name"), str) or not recipe["name"]:
        raise CaptureError("recipe needs a nonempty name")
    source = recipe.get("source", {})
    if source_origin_kind(source) == DEBIAN_ORIGIN:
        validate_debian_source(source)
    elif source_origin_kind(source) == ARCHIVE_ORIGIN:
        validate_archive_source(source)
    else:
        if not re.fullmatch(r"[0-9a-f]{40}", source.get("revision", "")):
            raise CaptureError("source.revision must pin a full 40-digit Git commit")
        if not isinstance(source.get("url"), str):
            raise CaptureError("source.url must record its origin")
    toolchain = recipe.get("toolchain", {})
    if any(key in owner for owner in (recipe, toolchain) for key in
           ("producer_registry", "producer_plugins", "producer_adapters")):
        raise CaptureError("recipes cannot supply producer registries or executable adapters")
    if not re.fullmatch(r"\d+\.\d+\.\d+", toolchain.get("llvm_version", "")):
        raise CaptureError("toolchain.llvm_version must pin an exact version")
    if "rust_capture_policy" in toolchain and toolchain["rust_capture_policy"] != RUST_EMBEDDED_POLICY:
        raise CaptureError("toolchain.rust_capture_policy must be rust-embedded-bc-v1 when present")
    if (toolchain.get("clang_assembly_capture") is not None
            and toolchain.get("clang_owned_cpp_assembly") is not None):
        raise CaptureError("owned CPP and identity assembly capture cannot both be selected")
    identity_assembly_policy(recipe, registry)
    try:
        owned_policy = owned_cpp_policy(recipe, registry)
    except (RuntimeError, ValueError) as error:
        raise CaptureError("toolchain.clang_owned_cpp_assembly: " + str(error)) from error
    commands = recipe.get("commands")
    if not isinstance(commands, list) or not commands:
        raise CaptureError("recipe needs build commands")
    for command in commands:
        if not isinstance(command, dict) or not isinstance(command.get("argv"), list) or not command["argv"]:
            raise CaptureError("each build command needs an argv array")
        if not all(isinstance(value, str) for value in command["argv"]):
            raise CaptureError("command argv elements must be strings")
    coverage = recipe.get("coverage", {})
    requirements = coverage.get("required_units", [])
    if not isinstance(requirements, list) or not requirements:
        raise CaptureError("coverage.required_units must declare required source units")
    ids = set()
    for item in requirements:
        if not isinstance(item, dict) or not item.get("id") or not item.get("source"):
            raise CaptureError("each required unit needs id and source")
        if item["id"] in ids:
            raise CaptureError(f"duplicate required unit id: {item['id']}")
        ids.add(item["id"])
        if any(key in item for key in ("adapter", "plugin", "registry", "producer_options")):
            raise CaptureError("required units select registered producer IDs, not executable adapters")
        producer = registered_producer(item.get("kind"), item.get("producer"), registry)
        producer_policy(producer["unit_kind"], recipe, registry)
        if item.get("representation") not in {None, "llvm", "configured-assembly"}:
            raise CaptureError("unsupported required unit representation")
        if item.get("representation") == "configured-assembly":
            if producer["unit_kind"] != "clang" or (identity_assembly_policy(recipe, registry) is None
                                                    and owned_policy is None):
                raise CaptureError("configured assembly requirement lacks its selected registered policy")


def verify_source(recipe: dict, source: Path) -> dict:
    head = run_text(["git", "rev-parse", "HEAD"], source)
    if head != recipe["source"]["revision"]:
        raise CaptureError(f"source commit mismatch: expected {recipe['source']['revision']}, got {head}")
    dirty = run_text(["git", "status", "--porcelain", "--untracked-files=normal"], source)
    if dirty:
        raise CaptureError(f"source checkout must be clean before capture:\n{dirty}")
    submodules = run_text(["git", "submodule", "status", "--recursive"], source)
    if any(line.startswith(("-", "+", "U")) for line in submodules.splitlines()):
        raise CaptureError("source submodules must be initialized at their pinned commits")
    return {"path": str(source), "url": recipe["source"]["url"], "revision": head,
            "commit_timestamp": run_text(["git", "show", "-s", "--format=%ct", "HEAD"], source),
            "submodules": submodules.splitlines(), "clean_at_start": True}


# Versioned caller-pinned Debian origin. Archive pins are selected content,
# never proof that a Debian signing key or source ownership was authenticated.
DEBIAN_ORIGIN = "debian-source-v1"
DEBIAN_TREE_SCHEMA = "ocore-debian-logical-source-tree-v1"

def _debian_need(condition, message):
    if not condition:
        raise CaptureError("Debian source origin: " + message)

def _debian_selected(pin, file_key="file"):
    _debian_need(isinstance(pin, dict), "selected input descriptor is not an object")
    _debian_need(set(pin) == {file_key, "bytes", "sha256"}, "selected input descriptor fields differ")
    name=pin[file_key]
    _debian_need(isinstance(name,str) and bool(name) and not any(ord(c)<32 for c in name), "invalid selected input name")
    if file_key == "file":
        _debian_need(name not in {".",".."} and "/" not in name and "\\" not in name, "archive filename is not a leaf")
    else:
        _debian_need(Path(name).is_absolute() and str(Path(name).resolve())==name, "extractor path is not canonical absolute")
    _debian_need(type(pin["bytes"]) is int and pin["bytes"]>=0, "selected input length is not a nonnegative integer")
    _debian_need(isinstance(pin["sha256"],str) and re.fullmatch(r"[0-9a-f]{64}",pin["sha256"]) is not None, "selected input SHA256 is malformed")

def source_origin_kind(source):
    _debian_need(isinstance(source,dict), "source descriptor is not an object")
    if "kind" in source:
        _debian_need(source["kind"] in (DEBIAN_ORIGIN, ARCHIVE_ORIGIN), "unsupported source origin tag")
        return source["kind"]
    decisive={"dsc","archives","extractor","expected_tree_sha256","archive","extraction","source_date_epoch"}
    _debian_need(not (decisive & set(source)), "legacy Git source cannot carry Debian origin fields")
    return "legacy-git"

def validate_debian_source(source):
    required={"kind","package","version","dsc","archives","extractor","expected_tree_sha256","authentication"}
    _debian_need(isinstance(source,dict) and set(source)==required, "recipe source fields differ")
    _debian_need(source["kind"]==DEBIAN_ORIGIN, "recipe source tag differs")
    for key in ("package","version"):
        _debian_need(isinstance(source[key],str) and bool(source[key]) and not any(c.isspace() or ord(c)<32 for c in source[key]), "invalid package/version")
    _debian_selected(source["dsc"])
    _debian_need(source["dsc"]["file"].endswith(".dsc"), "selected dsc filename differs")
    _debian_need(isinstance(source["archives"],list) and bool(source["archives"]), "archive list is empty or absent")
    for pin in source["archives"]: _debian_selected(pin)
    names=[source["dsc"]["file"],*[p["file"] for p in source["archives"]]]
    _debian_need(len(names)==len(set(names)), "duplicate selected package filename")
    _debian_selected(source["extractor"],"path")
    _debian_need(isinstance(source["expected_tree_sha256"],str) and re.fullmatch(r"[0-9a-f]{64}",source["expected_tree_sha256"]) is not None, "caller-held expected tree digest is missing or malformed")
    _debian_need(source["authentication"]=={"mode":"caller-pinned"}, "only explicitly unauthenticated caller-pinned content is supported")

def _debian_identity(st):
    return {"device":st.st_dev,"inode":st.st_ino,"mode":st.st_mode,"nlink":st.st_nlink,
            "uid":st.st_uid,"gid":st.st_gid,"bytes":st.st_size,"mtime_ns":st.st_mtime_ns,"ctime_ns":st.st_ctime_ns}

def _debian_pin(path, expected=None):
    path=Path(path)
    _debian_need(path.is_absolute() and path.resolve()==path, "input path is not canonical absolute")
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before=_debian_identity(os.fstat(fd))
        _debian_need(stat.S_ISREG(before["mode"]), "input is not a regular file")
        h=hashlib.sha256(); size=0
        while True:
            b=os.read(fd,1024*1024)
            if not b: break
            size+=len(b); h.update(b)
        _debian_need(_debian_identity(os.fstat(fd))==before and _debian_identity(path.lstat())==before,
                     "held/named input identity changed")
        result={"path":str(path),**before,"sha256":h.hexdigest()}
        _debian_need(size==before["bytes"], "input read length differs")
        if expected is not None:
            _debian_need(result["bytes"]==expected["bytes"] and result["sha256"]==expected["sha256"], "selected input bytes/SHA256 differ")
        return result
    finally:
        os.close(fd)

def _debian_snapshot(source, destination, expected):
    original=_debian_pin(source,expected)
    incoming=os.open(source,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    outgoing=None
    try:
        _debian_need(_debian_identity(os.fstat(incoming))=={k:original[k] for k in _debian_identity(os.fstat(incoming))}, "input changed before snapshot")
        outgoing=os.open(destination,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,0o600)
        h=hashlib.sha256(); size=0
        while True:
            b=os.read(incoming,1024*1024)
            if not b: break
            h.update(b); size+=len(b); view=memoryview(b)
            while view:
                n=os.write(outgoing,view)
                _debian_need(n>0,"snapshot short write"); view=view[n:]
        _debian_need(size==expected["bytes"] and h.hexdigest()==expected["sha256"],"selected input changed while snapshotting")
        _debian_need(_debian_pin(source)==original,"original package input changed during snapshot")
        os.fchmod(outgoing,0o400); os.fsync(outgoing)
        sealed=_debian_identity(os.fstat(outgoing)); os.lseek(outgoing,0,os.SEEK_SET)
        saved=hashlib.sha256(); saved_size=0
        while True:
            b=os.read(outgoing,1024*1024)
            if not b: break
            saved.update(b); saved_size+=len(b)
        _debian_need(saved_size==size and saved.hexdigest()==h.hexdigest() and _debian_identity(os.fstat(outgoing))==sealed,"snapshot same-FD readback differs")
        saved_pin={"path":str(destination),**sealed,"sha256":saved.hexdigest()}
    finally:
        errors=[]
        for fd in (outgoing,incoming):
            if fd is not None:
                try: os.close(fd)
                except OSError as e: errors.append(str(e))
        _debian_need(not errors,"snapshot close failed: "+repr(errors))
    _debian_need(_debian_pin(destination)==saved_pin,"created snapshot named identity differs")
    return {"selected":expected,"original":original,"snapshot":saved_pin}

def _debian_dsc(raw, source):
    text=raw.decode("utf-8")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        lines=text.splitlines(); start=next((i for i,s in enumerate(lines) if i>0 and not s),None)
        _debian_need(start is not None,"malformed clearsigned dsc")
        finish=next((i for i in range(start+1,len(lines)) if lines[i]=="-----BEGIN PGP SIGNATURE-----"),None)
        _debian_need(finish is not None and "-----END PGP SIGNATURE-----" in lines[finish:],"malformed signature armor")
        text="\n".join(s[2:] if s.startswith("- ") else s for s in lines[start+1:finish])
    fields={}; key=None
    for line in text.splitlines():
        if not line: continue
        if line[0].isspace():
            _debian_need(key is not None,"dsc continuation without field"); fields[key]+="\n"+line[1:]
        else:
            key,sep,value=line.partition(":")
            _debian_need(bool(sep) and bool(key) and key not in fields,"malformed or duplicate dsc field")
            fields[key]=value.lstrip()
    _debian_need(fields.get("Format")=="3.0 (quilt)","unsupported source format (requires 3.0 (quilt))")
    _debian_need(fields.get("Source")==source["package"] and fields.get("Version")==source["version"],"dsc package/version differ")
    archives=[]
    for line in fields.get("Checksums-Sha256","").splitlines():
        if not line.strip(): continue
        row=line.split(); _debian_need(len(row)==3,"malformed dsc Checksums-Sha256 row")
        sha,size,name=row
        _debian_need(re.fullmatch(r"0|[1-9][0-9]*",size) is not None,"malformed dsc archive length")
        item={"file":name,"bytes":int(size),"sha256":sha}; _debian_selected(item); archives.append(item)
    _debian_need(bool(archives) and len({p["file"] for p in archives})==len(archives),"missing/duplicate dsc archive row")
    _debian_need(archives==source["archives"],"complete ordered dsc archive list differs from caller-held list")
    return fields

def _debian_archive_preflight(paths):
    entries=[]; links={}; primary=0; packaging=0
    names={path.name for path in paths}
    signatures=[]
    for path in paths:
        name=path.name
        # A quilt source may list detached signatures between its tarballs.
        # These are dsc-bound inputs, included in all snapshots and postguards.
        # Only the corresponding orig tar is unpacked. Armor is not authentication.
        if name.endswith(".asc"):
            archive_name=name[:-4]
            _debian_need(archive_name in names and re.fullmatch(
                r".+\.orig(?:-[A-Za-z0-9][A-Za-z0-9-]*)?\.tar\.(?:gz|bz2|xz|lzma|zst)", archive_name),
                "detached signature lacks a matching orig archive")
            with path.open("rb") as stream:
                _debian_need(stream.readline().rstrip(b"\r\n")==b"-----BEGIN PGP SIGNATURE-----",
                             "malformed detached signature armor")
                for line in stream:
                    if line.rstrip(b"\r\n")==b"-----END PGP SIGNATURE-----":
                        _debian_need(not stream.read(1),"trailing data in detached signature armor")
                        break
                else:
                    raise CaptureError("Debian source origin: malformed detached signature armor")
            signatures.append({"file":name,"archive":archive_name,"verified":False})
            continue
        if ".debian.tar" in name: role="debian"; packaging+=1; component=""
        elif ".orig.tar" in name: role="orig"; primary+=1; component=""
        elif ".orig-" in name and ".tar" in name:
            role="component"; component=name.split(".orig-",1)[1].split(".tar",1)[0]
            _debian_need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*",component) is not None,"unsafe orig component name")
        else: raise CaptureError("Debian source origin: unsupported source archive filename")
        rows=[]
        try:
            with tarfile.open(path,"r:*") as archive:
                for member in archive:
                    raw=member.name
                    _debian_need(not raw.startswith("/") and "\\" not in raw and not any(ord(c)<32 for c in raw),"unsafe archive member path")
                    parts=[p for p in raw.split("/") if p not in {"","."}]
                    _debian_need(".." not in parts,"unsafe archive member path")
                    if not parts: _debian_need(member.isdir(),"unsafe archive root entry"); continue
                    _debian_need(member.isfile() or member.isdir() or member.issym(),"unsupported special/hardlink archive member")
                    rows.append((parts,member.issym(),member.linkname,member.isdir()))
        except (tarfile.TarError,EOFError) as e:
            raise CaptureError("Debian source origin: unsupported or malformed tar archive: "+str(e)) from e
        _debian_need(bool(rows),"source archive has no members")
        if role!="debian":
            tops={r[0][0] for r in rows}; _debian_need(len(tops)==1,"orig archive lacks one leading directory")
        for parts,symlink,target,is_directory in rows:
            if role=="debian": _debian_need(parts[0]=="debian","Debian tar member lies outside debian/")
            else:
                if len(parts)==1:
                    _debian_need(is_directory,"non-directory orig leading-root member")
                parts=([component] if component else [])+parts[1:]
            if not parts: continue
            logical="/".join(parts); entries.append(logical)
            if symlink:
                _debian_need(bool(target) and not target.startswith("/") and "\\" not in target and not any(ord(c)<32 for c in target),"unsafe archive symlink")
                _debian_need(logical not in links or links[logical]==target,"ambiguous archive symlink replacement")
                links[logical]=target
    _debian_need(primary==1 and packaging==1,"requires exactly one primary orig and one Debian archive")
    def resolve(parts):
        pending=list(parts); stack=[]; seen=set()
        while pending:
            part=pending.pop(0)
            if part in {"","."}: continue
            if part=="..":
                _debian_need(bool(stack),"escaping archive symlink"); stack.pop(); continue
            stack.append(part); key="/".join(stack)
            if key in links:
                state=(key,tuple(pending)); _debian_need(state not in seen,"cyclic archive symlink")
                seen.add(state); stack.pop(); pending=links[key].split("/")+pending
        return stack
    for name in entries: resolve(name.split("/"))
    safety={"archives":len(paths)-len(signatures),"members":len(entries),
            "special_files_allowed":False,"escaping_links_allowed":False}
    if signatures:
        safety["detached_signatures"]=signatures
    return safety

def debian_source_tree(root):
    root=Path(root); _debian_need(root.is_absolute() and root.resolve()==root and root.is_dir(),"materialized tree root differs")
    logical=[]; physical=[]; pending=[root]
    while pending:
        directory=pending.pop(); before=_debian_identity(directory.lstat())
        _debian_need(stat.S_ISDIR(before["mode"]),"tree directory became a link or special file")
        children=sorted(directory.iterdir(),key=lambda p:p.name)
        for path in children:
            relative=path.relative_to(root).as_posix(); st=path.lstat(); mode=stat.S_IMODE(st.st_mode)
            _debian_need(not any(ord(c)<32 for c in relative) and not (mode & 0o7000),"unsafe tree name/mode")
            row={"path":relative,"mode":mode}
            if stat.S_ISDIR(st.st_mode):
                logical.append({**row,"kind":"directory"}); physical.append({"path":str(path),**_debian_identity(st)}); pending.append(path)
            elif stat.S_ISREG(st.st_mode):
                pin=_debian_pin(path); _debian_need(pin["nlink"]==1,"tree contains a hardlinked file")
                logical.append({**row,"kind":"file","bytes":pin["bytes"],"sha256":pin["sha256"]}); physical.append(pin)
            elif stat.S_ISLNK(st.st_mode):
                target=os.readlink(path)
                _debian_need(not Path(target).is_absolute() and path.resolve().is_relative_to(root),"escaping tree symlink")
                _debian_need(_debian_identity(path.lstat())==_debian_identity(st) and os.readlink(path)==target,"tree symlink changed")
                logical.append({**row,"kind":"symlink","target":target}); physical.append({"path":str(path),**_debian_identity(st),"target":target})
            else: raise CaptureError("Debian source origin: unsupported special tree member")
        _debian_need(_debian_identity(directory.lstat())==before,"tree directory changed during observation")
    logical.sort(key=lambda x:x["path"]); physical.sort(key=lambda x:x["path"])
    manifest={"schema":DEBIAN_TREE_SCHEMA,"entries":logical}
    raw=json.dumps(manifest,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return {"sha256":hashlib.sha256(raw).hexdigest(),"manifest":manifest,"physical":physical,
            "root_identity":_debian_identity(root.lstat())}

def _debian_patch_evidence(root):
    series=root/"debian/patches/series"; entries=[]
    if series.exists():
        series_pin=_debian_pin(series)
        for line in series.read_text().splitlines():
            row=shlex.split(line,comments=True)
            if not row: continue
            name=row[0]
            _debian_need(not Path(name).is_absolute() and ".." not in name.split("/"),"unsafe quilt patch path")
            path=(series.parent/name).resolve()
            _debian_need(path.is_relative_to(series.parent.resolve()),"escaping quilt patch")
            entries.append({"name":name,"options":row[1:],"file":_debian_pin(path)})
        _debian_need(_debian_pin(series)==series_pin,"patch series changed")
    else: series_pin=None
    applied=root/".pc/applied-patches"
    actual=applied.read_text().splitlines() if applied.exists() else []
    _debian_need(actual==[p["name"] for p in entries],"applied quilt patch order differs from source series")
    return {"series":series_pin,"entries":entries,"applied":actual,"applied_file":_debian_pin(applied) if applied.exists() else None}

def _debian_materialize(recipe,input_root,directory):
    source=recipe["source"]; validate_debian_source(source)
    input_root=Path(input_root)
    _debian_need(input_root.is_absolute() and input_root.resolve()==input_root and input_root.is_dir(),"package input root is not canonical")
    owner=Path(directory)/"source-origin"
    _debian_need(not owner.exists() and not owner.is_relative_to(input_root) and not input_root.is_relative_to(owner),"materialization owner overlaps package inputs or exists")
    owner.mkdir(mode=0o700); snapshots=owner/"inputs"; snapshots.mkdir(mode=0o700); (owner/"tmp").mkdir(mode=0o700)
    tree=owner/"source"; log=owner/"extract.log"; receipt_path=owner/"materialization.json"
    receipt={"schema":"ocore-debian-source-materialization-v1","success":False,"input_root":str(input_root),"source_root":str(tree),
             "caller_expected_tree_sha256":source["expected_tree_sha256"],"argv":None,"exit_code":None,"errors":[],
             "signed_metadata_authentication_verified":False,"interpreter_helper_closure_qualified":False,
             "source_ownership_qualified":False,"runtime_qualified":False}
    write_json(receipt_path,receipt)
    try:
        inputs=[_debian_snapshot(input_root/p["file"],snapshots/p["file"],p) for p in [source["dsc"],*source["archives"]]]
        dsc=snapshots/source["dsc"]["file"]; fields=_debian_dsc(dsc.read_bytes(),source)
        safety=_debian_archive_preflight([snapshots/p["file"] for p in source["archives"]])
        tool=_debian_pin(Path(source["extractor"]["path"]),source["extractor"])
        _debian_need(tool["mode"] & 0o111,"selected extractor is not executable")
        argv=[tool["path"],"--extract",str(dsc),str(tree)]
        environment={"PATH":os.environ.get("PATH","/usr/bin:/bin"),"LANG":"C.UTF-8","LC_ALL":"C.UTF-8","TZ":"UTC",
                     "HOME":os.environ.get("HOME","/nonexistent"),"TMPDIR":str(owner/"tmp")}
        receipt.update({"inputs":inputs,"extractor":tool,"argv":argv,"environment":environment,"source_format":fields["Format"],"archive_safety":safety})
        write_json(receipt_path,receipt)
        with log.open("xb") as stream:
            result=subprocess.run(argv,cwd=owner,env=environment,stdout=stream,stderr=stream)
            stream.flush(); os.fsync(stream.fileno())
        receipt["exit_code"]=result.returncode; receipt["log"]=_debian_pin(log); write_json(receipt_path,receipt)
        for item in inputs:
            _debian_need(_debian_pin(Path(item["original"]["path"]))==item["original"],"original package input postguard failed")
            _debian_need(_debian_pin(Path(item["snapshot"]["path"]))==item["snapshot"],"package snapshot postguard failed")
        _debian_need(_debian_pin(Path(tool["path"]))==tool,"extractor byte/identity postguard failed")
        _debian_need(result.returncode==0,"extractor failed; retained materialization.json and extract.log")
        observed=debian_source_tree(tree)
        _debian_need(observed["sha256"]==source["expected_tree_sha256"],"materialized tree differs from caller-held expected digest")
        patches=_debian_patch_evidence(tree)
        receipt["success"]=True; receipt["actual_tree_sha256"]=observed["sha256"]; write_json(receipt_path,receipt)
        return {"kind":DEBIAN_ORIGIN,"path":str(tree),"input_root":str(input_root),"package":source["package"],"version":source["version"],
                "inputs":inputs,"extractor":tool,"tree":observed,"patches":patches,"materialization":_debian_pin(receipt_path),
                "log":receipt["log"],"authentication":{"mode":"caller-pinned","signed_metadata_verified":False},
                "interpreter_helper_closure_qualified":False,"source_ownership_qualified":False}
    except BaseException as error:
        receipt["errors"].append(str(error)); receipt["success"]=False
        write_json(receipt_path,receipt)
        raise

def _debian_revalidate(recipe,source,context):
    validate_debian_source(recipe["source"])
    _debian_need(isinstance(context,dict) and context.get("kind")==DEBIAN_ORIGIN,"tagged materialized source record is missing")
    _debian_need(context.get("path")==str(source) and Path(context["path"]).resolve()==source,"realized source path differs")
    _debian_need(context.get("package")==recipe["source"]["package"] and context.get("version")==recipe["source"]["version"],"source package identity differs")
    selected=[recipe["source"]["dsc"],*recipe["source"]["archives"]]
    _debian_need(isinstance(context.get("inputs"),list) and len(context["inputs"])==len(selected),"source origin input list differs")
    root=Path(context["input_root"])
    for expected,item in zip(selected,context["inputs"]):
        _debian_need(item["selected"]==expected and item["original"]["path"]==str(root/expected["file"]),"source input selection/root differs")
        _debian_need(Path(item["snapshot"]["path"]).name==expected["file"],"source input snapshot filename differs")
        for key in ("original","snapshot"):
            _debian_need(_debian_pin(Path(item[key]["path"]),expected)==item[key],"source origin input postguard failed")
    _debian_dsc(Path(context["inputs"][0]["snapshot"]["path"]).read_bytes(),recipe["source"])
    tool=_debian_pin(Path(recipe["source"]["extractor"]["path"]),recipe["source"]["extractor"])
    _debian_need(tool==context["extractor"],"source extractor postguard failed")
    _debian_need(_debian_pin(Path(context["materialization"]["path"]))==context["materialization"] and _debian_pin(Path(context["log"]["path"]))==context["log"],"materialization receipt/log changed")
    receipt=read_json(Path(context["materialization"]["path"]))
    _debian_need(receipt.get("schema")=="ocore-debian-source-materialization-v1","materialization receipt schema differs")
    _debian_need(receipt.get("success") is True,"materialization did not complete successfully")
    _debian_need(type(receipt.get("exit_code")) is int and receipt["exit_code"]==0,"materialization exit_code must be exact integer zero")
    _debian_need(type(receipt.get("errors")) is list and receipt["errors"]==[],"materialization errors must be an actual empty list")
    _debian_need(receipt.get("inputs")==context["inputs"] and receipt.get("extractor")==tool and receipt.get("source_root")==str(source),"materialization evidence join differs")
    _debian_need(all(receipt.get(key) is False for key in (
        "signed_metadata_authentication_verified","interpreter_helper_closure_qualified",
        "source_ownership_qualified","runtime_qualified")),"materialization qualification claim differs")
    recorded=receipt.get("archive_safety")
    _debian_need(isinstance(recorded,dict),"archive safety receipt missing")
    if any(p["file"].endswith(".asc") for p in selected) or "detached_signatures" in recorded:
        safety=_debian_archive_preflight([Path(item["snapshot"]["path"]) for item in context["inputs"][1:]])
        _debian_need(json.dumps(recorded,sort_keys=True)==json.dumps(safety,sort_keys=True),
                     "archive or detached signature inventory differs")
    actual=debian_source_tree(source)
    _debian_need(actual["sha256"]==recipe["source"]["expected_tree_sha256"] and actual==context["tree"],"complete source tree bytes/modes/membership/identity changed")
    _debian_need(_debian_patch_evidence(source)==context["patches"],"source quilt patch evidence changed")
    _debian_need(context.get("authentication")=={"mode":"caller-pinned","signed_metadata_verified":False} and context.get("source_ownership_qualified") is False and context.get("interpreter_helper_closure_qualified") is False,"source authentication/qualification claim differs")
    return context

# Generic caller-selected archive materialization. This is not capture admission.
ARCHIVE_ORIGIN = "original-archive-v1"
ARCHIVE_TREE_SCHEMA = "ocore-original-archive-logical-source-tree-v1"


def _archive_need(condition, message):
    if not condition:
        raise CaptureError("Original archive origin: " + message)


def validate_archive_source(source):
    required = {"kind", "name", "version", "url", "archive", "extractor", "extraction",
                "expected_tree_sha256", "source_date_epoch", "authentication"}
    _archive_need(type(source) is dict and set(source) == required, "source descriptor fields differ")
    _archive_need(source["kind"] == ARCHIVE_ORIGIN, "source descriptor tag differs")
    for key in ("name", "version", "url"):
        _archive_need(type(source[key]) is str and bool(source[key])
                      and not any(ord(c) < 32 or ord(c) == 127 for c in source[key]),
                      "invalid source identity field: " + key)
    _debian_selected(source["archive"])
    _debian_selected(source["extractor"], "path")
    _archive_need(type(source["extraction"]) is dict
                  and set(source["extraction"]) == {"profile", "strip_components"}
                  and source["extraction"]["profile"] == "gnu-tar-strip-v1"
                  and type(source["extraction"]["strip_components"]) is int
                  and source["extraction"]["strip_components"] in (0, 1),
                  "unsupported extraction profile or strip count")
    _archive_need(type(source["source_date_epoch"]) is int and source["source_date_epoch"] >= 0,
                  "source_date_epoch must be an explicit nonnegative integer")
    _archive_need(type(source["expected_tree_sha256"]) is str
                  and re.fullmatch(r"[0-9a-f]{64}", source["expected_tree_sha256"]) is not None,
                  "independently selected logical tree digest is absent or malformed")
    _archive_need(type(source["authentication"]) is dict and source["authentication"] == {"mode": "caller-pinned"},
                  "unsupported authentication policy; caller pinning is not authenticity verification")


def _archive_pin(path, expected=None, *, contents=False):
    path = Path(path)
    _archive_need(path.is_absolute() and path.resolve() == path, "input path is not canonical physical")
    descriptor = None
    failures = []
    result = raw = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        before = _debian_identity(os.fstat(descriptor))
        _archive_need(stat.S_ISREG(before["mode"]) and before["nlink"] == 1,
                      "input must be a regular singleton")
        _archive_need(_debian_identity(path.lstat()) == before, "input held/named identity differs")
        if expected is not None and "device" in expected:
            _archive_need(set(expected) == {"path", "sha256", *before}
                          and all(type(expected[key]) is int for key in before),
                          "selected physical input field names/types differ")
            _archive_need(expected.get("path") == str(path)
                          and {key: expected.get(key) for key in before} == before,
                          "selected physical input identity differs before reading")
        hasher, size, pieces = hashlib.sha256(), 0, []
        while True:
            part = os.read(descriptor, 1024 * 1024)
            if not part:
                break
            hasher.update(part)
            size += len(part)
            if contents:
                pieces.append(part)
        _archive_need(size == before["bytes"], "input full-read length differs")
        _archive_need(_debian_identity(os.fstat(descriptor)) == before
                      and _debian_identity(path.lstat()) == before, "input changed while reading")
        result = {"path": str(path), **before, "sha256": hasher.hexdigest()}
        if expected is not None:
            _archive_need(result["bytes"] == expected["bytes"] and result["sha256"] == expected["sha256"],
                          "selected input bytes/SHA256 differ")
            if "device" in expected:
                _archive_need(result == expected, "selected physical input pin differs")
        if contents:
            raw = b"".join(pieces)
    except BaseException as error:
        failures.append(str(error))
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except BaseException as error:
                failures.append("input close: " + str(error))
    _archive_need(not failures, "; ".join(failures))
    return (result, raw) if contents else result


def _archive_held_pin(descriptor, path):
    before = _debian_identity(os.fstat(descriptor))
    _archive_need(stat.S_ISREG(before["mode"]) and before["nlink"] == 1
                  and _debian_identity(Path(path).lstat()) == before, "held file/named native identity differs")
    hasher, size = hashlib.sha256(), 0
    while True:
        part = os.pread(descriptor, 1024 * 1024, size)
        if not part:
            break
        hasher.update(part)
        size += len(part)
    _archive_need(size == before["bytes"] and _debian_identity(os.fstat(descriptor)) == before
                  and _debian_identity(Path(path).lstat()) == before, "held full-byte/post-native identity differs")
    return {"path": str(path), **before, "sha256": hasher.hexdigest()}


def _archive_snapshot(source, directory, directory_fd, selected):
    original = _archive_pin(source, selected)
    incoming = outgoing = None
    failures = []
    saved = None
    destination = directory / selected["file"]
    try:
        incoming = os.open(source, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        _archive_need(_debian_identity(os.fstat(incoming)) == {k: original[k] for k in _debian_identity(os.fstat(incoming))},
                      "original changed before snapshot")
        outgoing = os.open(selected["file"], os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                           0o600, dir_fd=directory_fd)
        hasher, size = hashlib.sha256(), 0
        while True:
            part = os.read(incoming, 1024 * 1024)
            if not part:
                break
            hasher.update(part)
            size += len(part)
            pending = memoryview(part)
            while pending:
                count = os.write(outgoing, pending)
                _archive_need(count > 0, "snapshot write made no progress")
                pending = pending[count:]
        _archive_need(size == selected["bytes"] and hasher.hexdigest() == selected["sha256"],
                      "selected archive changed during snapshot")
        _archive_need(_archive_pin(source, original) == original, "original archive snapshot postguard differs")
        os.fchmod(outgoing, 0o400)
        os.fsync(outgoing)
        native = _debian_identity(os.fstat(outgoing))
        os.lseek(outgoing, 0, os.SEEK_SET)
        check, count = hashlib.sha256(), 0
        while True:
            part = os.read(outgoing, 1024 * 1024)
            if not part:
                break
            check.update(part)
            count += len(part)
        _archive_need(count == size and check.hexdigest() == hasher.hexdigest()
                      and _debian_identity(os.fstat(outgoing)) == native
                      and _debian_identity(destination.lstat()) == native,
                      "snapshot same-FD/named full readback differs")
        saved = {"path": str(destination), **native, "sha256": check.hexdigest()}
        os.fsync(directory_fd)
    except BaseException as error:
        failures.append(str(error))
    finally:
        for descriptor in (outgoing, incoming):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except BaseException as error:
                    failures.append("snapshot close: " + str(error))
    _archive_need(not failures, "; ".join(failures))
    _archive_need(_archive_pin(destination, saved) == saved, "snapshot final physical pin differs")
    return {"selected": selected, "original": original, "snapshot": saved}


def _archive_tar_inventory(path, selected, strip_components):
    _archive_pin(path, selected)
    descriptor = None
    failures = []
    rows, by_path, links = [], {}, {}
    roots = set()
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        native = _debian_identity(os.fstat(descriptor))
        _archive_need(native == {key: selected[key] for key in native}, "archive changed before tar parsing")
        with os.fdopen(os.dup(descriptor), "rb") as stream, tarfile.open(fileobj=stream, mode="r:*") as archive:
            for member in archive:
                raw = member.name
                _archive_need(type(raw) is str and raw and not raw.startswith("/") and "\\" not in raw
                              and not any(ord(c) < 32 or ord(c) == 127 for c in raw), "unsafe archive member path")
                parts = [part for part in raw.split("/") if part not in ("", ".")]
                _archive_need(".." not in parts, "archive traversal member")
                _archive_need(member.isfile() or member.isdir() or member.issym(),
                              "unsupported special or hardlink archive member")
                _archive_need(not (member.mode & 0o7000), "unsupported special archive mode")
                _archive_need(not (set(member.pax_headers) - {"path", "linkpath", "mtime", "atime", "ctime", "comment"}),
                              "unsupported extended tar attributes")
                if "comment" in member.pax_headers:
                    comment = member.pax_headers["comment"]
                    # Supported metadata profile: retain text exactly; never interpret it as source identity.
                    _archive_need(type(comment) is str and "\x00" not in comment, "unsupported PAX comment text")
                    try:
                        comment.encode("utf-8", "strict")
                    except UnicodeEncodeError:
                        _archive_need(False, "PAX comment is not strict UTF-8")
                if not parts:
                    _archive_need(False, "explicit dot-root archive entries are unsupported; select a single-prefix strip profile")
                else:
                    roots.add(parts[0])
                if strip_components and len(parts) == 1:
                    _archive_need(member.isdir(), "stripping would discard a source file")
                logical = "/".join(parts[strip_components:])
                _archive_need(logical not in by_path, "duplicate normalized archive member")
                row = {"archive_path": raw, "path": logical, "mode": member.mode & 0o777}
                if "comment" in member.pax_headers:
                    row["pax_comment"] = member.pax_headers["comment"]
                if member.isdir():
                    row["kind"] = "directory"
                elif member.issym():
                    target = member.linkname
                    _archive_need(type(target) is str and target and not target.startswith("/") and "\\" not in target
                                  and not any(ord(c) < 32 or ord(c) == 127 for c in target), "unsafe archive symlink target")
                    row.update(kind="symlink", target=target)
                    links[logical] = target
                else:
                    hasher, size = hashlib.sha256(), 0
                    file = archive.extractfile(member)
                    _archive_need(file is not None, "regular archive member body is unavailable")
                    with file:
                        while True:
                            part = file.read(1024 * 1024)
                            if not part:
                                break
                            hasher.update(part)
                            size += len(part)
                    _archive_need(size == member.size, "truncated archive member body")
                    row.update(kind="file", bytes=size, sha256=hasher.hexdigest())
                rows.append(row)
                by_path[logical] = row
        _archive_need(rows and (strip_components == 0 or len(roots) == 1),
                      "archive has no members or lacks a unique stripped root")
        for name in by_path:
            parts = name.split("/") if name else []
            for index in range(1, len(parts)):
                parent = "/".join(parts[:index])
                _archive_need(parent not in by_path or by_path[parent]["kind"] == "directory",
                              "archive member has a non-directory or symlink ancestor")
        def resolve(parts):
            pending, stack, active = list(parts), [], set()
            while pending:
                part = pending.pop(0)
                if isinstance(part, tuple):
                    active.remove(part[1])
                    continue
                if part in ("", "."):
                    continue
                if part == "..":
                    _archive_need(bool(stack), "escaping archive symlink")
                    stack.pop()
                    continue
                stack.append(part)
                name = "/".join(stack)
                if name in links:
                    _archive_need(name not in active, "cyclic archive symlink")
                    active.add(name)
                    stack.pop()
                    pending = links[name].split("/") + [("end-link", name)] + pending
            return stack
        resolved = {name: "/".join(resolve(name.split("/"))) for name in by_path}
        directory_names = {""}
        for name, row in by_path.items():
            parts = name.split("/") if name else []
            directory_names.update("/".join(parts[:index]) for index in range(1, len(parts)))
            if row["kind"] == "directory":
                directory_names.add(name)
        edges = {name: set() for name in directory_names}
        for name in directory_names - {""}:
            edges[name.rpartition("/")[0]].add(name)
        for name in links:
            if resolved[name] in directory_names:
                edges[name.rpartition("/")[0]].add(resolved[name])
        indegree = {name: 0 for name in directory_names}
        for targets in edges.values():
            for target in targets:
                indegree[target] += 1
        ready = [name for name, degree in indegree.items() if degree == 0]
        visited = 0
        while ready:
            name = ready.pop()
            visited += 1
            for target in edges[name]:
                indegree[target] -= 1
                if indegree[target] == 0:
                    ready.append(target)
        _archive_need(visited == len(directory_names), "cyclic archive directory symlink graph")
        _archive_need(_debian_identity(os.fstat(descriptor)) == native
                      and _debian_identity(Path(path).lstat()) == native, "archive changed while parsing")
    except BaseException as error:
        failures.append(str(error))
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except BaseException as error:
                failures.append("archive parser close: " + str(error))
    _archive_need(not failures, "; ".join(failures))
    _archive_need(_archive_pin(path, selected) == selected, "archive parser final pin differs")
    manifest = {"schema": "ocore-original-archive-member-inventory-v1", "strip_components": strip_components,
                "entries": sorted(rows, key=lambda row: row["path"])}
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return {"manifest": manifest, "sha256": hashlib.sha256(raw).hexdigest(),
            "members": len(rows), "all_regular_member_bytes_hashed": True,
            "hardlinks_special_files_symlink_ancestors_allowed": False}


def _archive_source_tree(root):
    observed = debian_source_tree(root)
    observed["manifest"] = {"schema": ARCHIVE_TREE_SCHEMA, "entries": observed["manifest"]["entries"]}
    raw = json.dumps(observed["manifest"], sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    observed["sha256"] = hashlib.sha256(raw).hexdigest()
    return observed


def _archive_record(owner, owner_fd, name, value):
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    descriptor = None
    failures = []
    result = None
    try:
        descriptor = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=owner_fd)
        pending = memoryview(raw)
        while pending:
            count = os.write(descriptor, pending)
            _archive_need(count > 0, "record write made no progress")
            pending = pending[count:]
        os.fchmod(descriptor, 0o400)
        os.fsync(descriptor)
        native = _debian_identity(os.fstat(descriptor))
        _archive_need(os.pread(descriptor, len(raw) + 1, 0) == raw
                      and _debian_identity((owner / name).lstat()) == native, "record held/named readback differs")
        result = {"path": str(owner / name), **native, "sha256": hashlib.sha256(raw).hexdigest()}
        os.fsync(owner_fd)
    except BaseException as error:
        failures.append(str(error))
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except BaseException as error:
                failures.append("record close: " + str(error))
    _archive_need(not failures, "; ".join(failures))
    _archive_need(_archive_pin(owner / name, result) == result, "record final pin differs")
    return result


def _archive_materialize(recipe, input_root, directory):
    source = recipe["source"]
    validate_archive_source(source)
    input_root, directory = Path(input_root), Path(directory)
    for path in (input_root, directory):
        _archive_need(path.is_absolute() and path.resolve() == path and path.is_dir(), "input/output root is not physical")
    owner = directory / "source-origin"
    _archive_need(not os.path.lexists(owner) and not owner.is_relative_to(input_root)
                  and not input_root.is_relative_to(owner), "new materialization owner overlaps inputs or exists")
    directories, files, close_rows, post_rows, errors = [], [], [], [], []
    owner_fd = None
    item = tool = safety = observed = log_pin = final_pin = None
    native_code = None
    receipt = {"schema": "ocore-original-archive-materialization-v1", "provisional": True,
               "requires_returned_finalization": True, "input_root": str(input_root), "source_root": str(owner / "source"),
               "selected": source, "caller_expected_tree_sha256": source["expected_tree_sha256"],
               "source_date_epoch": source["source_date_epoch"], "constructor_entered": False,
               "native_terminal_known": False, "exit_code": None, "materialization_observed": False,
               "authenticated": False, "source_ownership_qualified": False, "runtime_qualified": False,
               "extractor_interpreter_children_libraries_qualified": False, "errors": errors}
    def hold_directory(path, descriptor):
        row = {"path": str(path), "fd": descriptor, "identity": None}
        directories.append(row)
        row["identity"] = _debian_identity(os.fstat(descriptor))
        _archive_need(_debian_identity(path.lstat()) == row["identity"], "directory held/named differs")
        return descriptor
    def hold_file(path, descriptor, expected):
        files.append({"path": str(path), "fd": descriptor, "pin": expected})
        before = _debian_identity(os.fstat(descriptor))
        _archive_need(before == {key: expected[key] for key in before}, "held input file identity differs")
        return descriptor
    try:
        parent_fd = hold_directory(directory, os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        os.mkdir("source-origin", 0o700, dir_fd=parent_fd)
        owner_fd = hold_directory(owner, os.open("source-origin", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd))
        children = {}
        for name in ("inputs", "tmp", "source"):
            os.mkdir(name, 0o700, dir_fd=owner_fd)
            children[name] = hold_directory(owner / name, os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=owner_fd))
        _archive_record(owner, owner_fd, "materialization-intent.json", receipt)
        item = _archive_snapshot(input_root / source["archive"]["file"], owner / "inputs", children["inputs"], source["archive"])
        safety = _archive_tar_inventory(Path(item["snapshot"]["path"]), item["snapshot"], source["extraction"]["strip_components"])
        tool = _archive_pin(Path(source["extractor"]["path"]), source["extractor"])
        _archive_need(bool(tool["mode"] & 0o111), "selected extractor is not executable")
        tool_fd = hold_file(Path(tool["path"]), os.open(tool["path"], os.O_RDONLY | os.O_NOFOLLOW), tool)
        archive_fd = hold_file(Path(item["snapshot"]["path"]), os.open(source["archive"]["file"], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=children["inputs"]), item["snapshot"])
        log_fd = os.open("extract.log", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=owner_fd)
        files.append({"path": str(owner / "extract.log"), "fd": log_fd, "pin": None, "generated_log": True})
        argv = [f"/proc/self/fd/{tool_fd}", "--extract", "--file", f"/proc/self/fd/{archive_fd}",
                "--directory", f"/proc/self/fd/{children['source']}",
                "--strip-components=" + str(source["extraction"]["strip_components"]),
                "--no-same-owner", "--same-permissions", "--delay-directory-restore"]
        environment = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
                       "HOME": str(owner), "TMPDIR": str(owner / "tmp"),
                       "SOURCE_DATE_EPOCH": str(source["source_date_epoch"])}
        receipt.update(inputs=[item], extractor=tool, archive_safety=safety, argv=argv, environment=environment)
        receipt["native_dispatch_may_follow_this_intent"] = True
        _archive_record(owner, owner_fd, "extractor-dispatch-intent.json", receipt)
        receipt["constructor_entered"] = True
        result = subprocess.run(argv, cwd=owner, env=environment, stdout=log_fd, stderr=log_fd,
                                pass_fds=(tool_fd, archive_fd, children["source"]))
        _archive_need(type(result.returncode) is int, "extractor terminal is not an exact integer")
        native_code = result.returncode
        receipt.update(native_terminal_known=True, exit_code=native_code)
        os.fsync(log_fd)
        log_pin = _archive_held_pin(log_fd, owner / "extract.log")
        _archive_need(_debian_identity(os.fstat(log_fd)) == {key: log_pin[key] for key in _debian_identity(os.fstat(log_fd))},
                      "known-terminal log held/named differs")
        files[-1]["pin"] = log_pin
        receipt["log"] = log_pin
        _archive_record(owner, owner_fd, "extractor-terminal.json", receipt)
        _archive_need(native_code == 0, "selected extractor failed; partial source remains unadmitted")
        observed = _archive_source_tree(owner / "source")
        _archive_need(observed["sha256"] == source["expected_tree_sha256"], "materialized complete logical tree differs from prior selection")
        receipt.update(materialization_observed=True, actual_tree_sha256=observed["sha256"])
    except BaseException as error:
        errors.append(str(error))
    finally:
        for expected in [item["original"], item["snapshot"], tool] if item is not None and tool is not None else ([item["original"], item["snapshot"]] if item is not None else []):
            row = {"path": expected["path"], "passed": False}
            try:
                _archive_need(_archive_pin(Path(expected["path"]), expected) == expected, "input/snapshot/extractor postguard differs")
                row["passed"] = True
            except BaseException as error:
                row["error"] = str(error)
                errors.append(str(error))
            post_rows.append(row)
        for row in files:
            guarded = {"path": row["path"], "passed": False, "consumption_skipped_unknown": False}
            try:
                if row.get("generated_log") and type(native_code) is not int:
                    guarded["consumption_skipped_unknown"] = True
                    continue
                _archive_need(row["pin"] is not None, "held file pin is absent")
                before = _debian_identity(os.fstat(row["fd"]))
                _archive_need(before == {key: row["pin"][key] for key in before}, "held input/log identity postguard differs")
                _archive_need(_archive_pin(Path(row["path"]), row["pin"]) == row["pin"], "named input/log postguard differs")
                guarded["passed"] = True
            except BaseException as error:
                guarded["error"] = str(error)
                errors.append(str(error))
            finally:
                post_rows.append(guarded)
        for row in directories:
            try:
                for status in (os.fstat(row["fd"]), Path(row["path"]).lstat()):
                    actual = _debian_identity(status)
                    _archive_need(all(actual[key] == row["identity"][key] for key in ("device", "inode", "mode", "uid", "gid")),
                                  "materialization directory physical core changed")
                os.fsync(row["fd"])
            except BaseException as error:
                errors.append(str(error))
        for row in files:
            descriptor, row["fd"] = row["fd"], None
            close = {"path": row["path"], "known": False}
            try:
                os.close(descriptor)
                close["known"] = True
            except BaseException as error:
                close["error"] = str(error)
                errors.append(str(error))
            close_rows.append(close)
        receipt.update(postguards=post_rows, file_closes=close_rows, errors=list(errors),
                       generated_tree_and_log_consumption_skipped_unknown=type(native_code) is not int)
        if owner_fd is not None:
            try:
                final_pin = _archive_record(owner, owner_fd, "materialization.json", receipt)
            except BaseException as error:
                errors.append("final receipt publication: " + str(error))
        for row in reversed(directories):
            descriptor, row["fd"] = row["fd"], None
            close = {"path": row["path"], "known": False}
            try:
                os.close(descriptor)
                close["known"] = True
            except BaseException as error:
                close["error"] = str(error)
                errors.append(str(error))
            close_rows.append(close)
    _archive_need(not errors and native_code == 0 and type(native_code) is int and observed is not None and final_pin is not None,
                  "materialization incomplete (native_terminal_known=" + repr(type(native_code) is int)
                  + ", native_exit=" + repr(native_code) + "): " + repr(errors))
    return {"kind": ARCHIVE_ORIGIN, "path": str(owner / "source"), "input_root": str(input_root),
            "name": source["name"], "version": source["version"], "url": source["url"],
            "source_date_epoch": source["source_date_epoch"], "inputs": [item], "extractor": tool,
            "archive_safety": safety, "tree": observed, "materialization": final_pin, "log": log_pin,
            "finalization": {"all_closes_known": True, "expected_close_count": len(files) + len(directories),
                             "known_close_count": sum(row["known"] is True for row in close_rows),
                             "scope": "held operational files/directories; pin/snapshot/record close failures independently raise",
                             "closes": close_rows},
            "authentication": {"policy": source["authentication"], "authenticated": False, "signed_metadata_verified": False},
            "extractor_interpreter_children_libraries_qualified": False, "source_ownership_qualified": False,
            "capture_admitted": False, "runtime_qualified": False}


def _archive_revalidate(recipe, source, context):
    selected = recipe["source"]
    validate_archive_source(selected)
    _archive_need(type(context) is dict and context.get("kind") == ARCHIVE_ORIGIN, "typed materialized source context is absent")
    _archive_need(context.get("path") == str(source) and Path(source).resolve() == Path(source), "materialized source path differs")
    owner = Path(source).parent
    _archive_need(Path(source).name == "source" and owner.name == "source-origin", "materialized source namespace differs")
    for key in ("name", "version", "url", "source_date_epoch"):
        _archive_need(context.get(key) == selected[key] and type(context.get(key)) is type(selected[key]), "source identity/epoch differs")
    final = context.get("finalization")
    _archive_need(type(final) is dict and final.get("all_closes_known") is True
                  and type(final.get("closes")) is list and bool(final["closes"])
                  and type(final.get("expected_close_count")) is int and final["expected_close_count"] == 8
                  and type(final.get("known_close_count")) is int and final["known_close_count"] == 8
                  and len(final["closes"]) == 8
                  and all(type(row) is dict and row.get("known") is True for row in final["closes"]), "materialization closes are not known")
    _archive_need(type(context.get("inputs")) is list and len(context["inputs"]) == 1, "complete archive input list differs")
    item = context["inputs"][0]
    _archive_need(item.get("selected") == selected["archive"]
                  and item["original"]["path"] == str(Path(context["input_root"]) / selected["archive"]["file"])
                  and item["snapshot"]["path"] == str(owner / "inputs" / selected["archive"]["file"]), "archive selection/input root differs")
    for key in ("original", "snapshot"):
        _archive_need(item[key].get("bytes") == selected["archive"]["bytes"]
                      and item[key].get("sha256") == selected["archive"]["sha256"], "selected archive byte/SHA relation differs")
        _archive_pin(Path(item[key]["path"]), item[key])
    tool = _archive_pin(Path(selected["extractor"]["path"]), context["extractor"])
    _archive_need(tool["bytes"] == selected["extractor"]["bytes"] and tool["sha256"] == selected["extractor"]["sha256"], "selected extractor differs")
    _archive_need(context["materialization"]["path"] == str(owner / "materialization.json")
                  and context["log"]["path"] == str(owner / "extract.log"), "materialization receipt/log namespace differs")
    _, raw = _archive_pin(Path(context["materialization"]["path"]), context["materialization"], contents=True)
    receipt = json.loads(raw)
    _archive_need(receipt.get("schema") == "ocore-original-archive-materialization-v1"
                  and receipt.get("provisional") is True and receipt.get("requires_returned_finalization") is True,
                  "materialization receipt schema/scope differs")
    _archive_need(receipt.get("native_terminal_known") is True and type(receipt.get("exit_code")) is int
                  and receipt["exit_code"] == 0 and receipt.get("materialization_observed") is True
                  and receipt.get("constructor_entered") is True,
                  "materialization did not observe exact native zero")
    _archive_need(type(receipt.get("errors")) is list and receipt["errors"] == [], "materialization errors are not an empty list")
    _archive_need(receipt.get("selected") == selected and receipt.get("inputs") == context["inputs"]
                  and receipt.get("extractor") == tool and receipt.get("source_root") == str(source), "receipt/input/tool/source join differs")
    expected_post_paths = sorted([item["original"]["path"], item["snapshot"]["path"], tool["path"],
                                  tool["path"], item["snapshot"]["path"], context["log"]["path"]])
    _archive_need(type(receipt.get("postguards")) is list and len(receipt["postguards"]) == 6
                  and all(type(row) is dict and row.get("passed") is True for row in receipt["postguards"])
                  and sorted(row.get("path", "") for row in receipt["postguards"]) == expected_post_paths,
                  "materialization postguards are incomplete")
    expected_close_paths = [tool["path"], item["snapshot"]["path"], str(owner / "extract.log"),
                            str(owner / "source"), str(owner / "tmp"), str(owner / "inputs"),
                            str(owner), str(owner.parent)]
    _archive_need([row.get("path") for row in final["closes"]] == expected_close_paths
                  and receipt.get("file_closes") == final["closes"][:3], "materialization close inventory differs")
    _archive_pin(Path(context["log"]["path"]), context["log"])
    _archive_need(receipt.get("log") == context["log"], "extractor log receipt differs")
    safety = _archive_tar_inventory(Path(item["snapshot"]["path"]), item["snapshot"], selected["extraction"]["strip_components"])
    _archive_need(safety == context["archive_safety"] and receipt.get("archive_safety") == safety, "complete archive member inventory differs")
    actual = _archive_source_tree(source)
    _archive_need(actual == context["tree"] and actual["sha256"] == selected["expected_tree_sha256"]
                  and receipt.get("actual_tree_sha256") == actual["sha256"], "complete source tree bytes/modes/native identities changed")
    _archive_need(context.get("authentication") == {"policy": selected["authentication"], "authenticated": False, "signed_metadata_verified": False}
                  and all(context.get(key) is False for key in ("extractor_interpreter_children_libraries_qualified",
                           "source_ownership_qualified", "capture_admitted", "runtime_qualified")), "source authenticity/admission claims differ")
    _archive_need(all(receipt.get(key) is False for key in ("authenticated", "source_ownership_qualified",
                         "runtime_qualified", "extractor_interpreter_children_libraries_qualified")),
                  "materialization receipt authenticity/qualification claims differ")
    return context


def verify_source_origin(recipe, source, *, directory=None, context=None):
    kind = source_origin_kind(recipe.get("source",{}))
    if kind == ARCHIVE_ORIGIN:
        if directory is not None:
            _archive_need(context is None, "ambiguous materialization/readmission request")
            return _archive_materialize(recipe, source, directory)
        return _archive_revalidate(recipe, source, context)
    if kind != DEBIAN_ORIGIN:
        _debian_need(not isinstance(context,dict) or "kind" not in context,"legacy Git recipe/source origin tag differs")
        return verify_source(recipe,source)
    if directory is not None:
        _debian_need(context is None,"ambiguous materialization/readmission request")
        return _debian_materialize(recipe,source,directory)
    return _debian_revalidate(recipe,source,context)
def source_default_epoch(environment, source):
    if source.get("kind")==DEBIAN_ORIGIN:
        environment.pop("SOURCE_DATE_EPOCH",None)
    elif source.get("kind") == ARCHIVE_ORIGIN:
        epoch = source.get("source_date_epoch")
        _archive_need(type(epoch) is int and epoch >= 0, "explicit archive source epoch is absent")
        _archive_need("SOURCE_DATE_EPOCH" not in environment or environment["SOURCE_DATE_EPOCH"] == str(epoch),
                      "source epoch conflicts with selected original archive")
        environment["SOURCE_DATE_EPOCH"] = str(epoch)
    else:
        environment.setdefault("SOURCE_DATE_EPOCH",source["commit_timestamp"])


def expand_response_files(args: list[str], cwd: Path, depth: int = 0,
                          rust: bool = False) -> tuple[list[str], list[dict]]:
    if depth > 16:
        raise CaptureError("compiler response-file recursion exceeds 16 levels")
    expanded, files = [], []
    for arg in args:
        if arg.startswith("@") and len(arg) > 1:
            path = Path(arg[1:])
            path = path if path.is_absolute() else cwd / path
            # rustc uses one argument per line; Clang uses GNU shell quoting.
            raw = rust_response_lines(path.read_bytes()) if rust else shlex.split(path.read_text())
            # rustc's Expander::push explicitly does not recursively expand
            # response lines. Clang's GNU response semantics are recursive.
            content, nested = (raw, []) if rust else expand_response_files(raw, cwd, depth + 1, rust)
            expanded.extend(content)
            files.append(file_info(path))
            files.extend(nested)
        else:
            expanded.append(arg)
    return expanded, files


def rust_response_lines(raw: bytes) -> list[str]:
    text = raw.decode("utf-8")
    if not text:
        return []
    lines = text.split("\n")
    trailing_newline = text.endswith("\n")
    if trailing_newline:
        lines.pop()
    return [line[:-1] if line.endswith("\r") and (index < len(lines) - 1 or trailing_newline) else line
            for index, line in enumerate(lines)]


def rust_argfile_gap(args: list[str]) -> dict | None:
    if any("\0" in arg for arg in args):
        return {"kind": "rust_nul_response_argument_unsupported",
                "message": "NUL response arguments cannot be flattened into OS argv; original command forwarded"}
    if "--" in args:
        # A -- token may be an option value rather than the getopts terminator.
        # This bounded capture profile does not reinterpret either form.
        return {"kind": "rust_option_terminator_unsupported",
                "message": "Rust -- argument boundaries retain exact original parsing; original command forwarded"}
    if any(arg == "-Zshell-argfiles" or arg == "shell-argfiles" and index > 0 and args[index - 1] == "-Z"
           or arg.startswith("@shell:") for index, arg in enumerate(args)):
        return {"kind": "rust_shell_argfiles_unsupported",
                "message": "stateful shell argfiles require an explicit supported parser; original command forwarded"}
    if any(arg.startswith("@") for arg in args):
        return {"kind": "rust_literal_response_argument_unsupported",
                "message": "literal @ arguments inside original response files must not be recursively flattened; original command forwarded"}
    return None


def clang_inputs(args: list[str], cwd: Path) -> list[Path]:
    result, i = [], 0
    explicit_language = option_value(args, "-x")
    while i < len(args):
        arg = args[i]
        if arg in PAIR_OPTIONS:
            i += 2
            continue
        if not arg.startswith("-") and (Path(arg).suffix in SOURCE_SUFFIXES | ASM_SUFFIXES
                                         or explicit_language in {"c", "c++", "objective-c", "objective-c++"} | HEADER_LANGUAGES
                                         or explicit_language is None and Path(arg).suffix in HEADER_SUFFIXES):
            path = Path(arg)
            result.append((path if path.is_absolute() else cwd / path).resolve())
        i += 1
    return result


def clang_languages(args: list[str]) -> list[str]:
    """Retain ordered -x LANG and -xLANG selections, excluding option values."""
    result, index = [], 0
    while index < len(args):
        arg = args[index]
        if arg == "-x" and index + 1 < len(args):
            result.append(args[index + 1])
            index += 2
        elif arg.startswith("-x") and len(arg) > 2:
            result.append(arg[2:])
            index += 1
        elif arg in PAIR_OPTIONS | {"-l", "-L"}:
            index += 2
        else:
            index += 1
    return result


def clang_stdin_input(args: list[str]) -> bool:
    """Recognize a positional stdin input, not an option's '-' value."""
    index = 0
    while index < len(args):
        if args[index] in PAIR_OPTIONS | {"-l", "-L"}:
            index += 2
        elif args[index] == "-":
            return True
        else:
            index += 1
    return False


def clang_driver_query(args: list[str]) -> bool:
    """Driver-only queries never read translation-unit stdin."""
    return any(arg in {"--version", "-V", "-vV", "-###"}
               or arg.startswith(("--print", "-print", "-dump")) for arg in args)


def clang_header_compile(args: list[str], inputs: list[Path]) -> bool:
    """A frontend AST cache has no independent executable translation unit."""
    language = option_value(args, "-x")
    return bool(inputs) and (language in HEADER_LANGUAGES or
                            language is None and all(path.suffix in HEADER_SUFFIXES for path in inputs))


def clang_compiler_inputs(args: list[str], cwd: Path) -> list[dict]:
    """Bind explicit compiler caches separately from executable linker inputs."""
    result = []
    for index, arg in enumerate(args):
        if arg in {"-include-pch", "-include-pth"}:
            if index + 1 >= len(args):
                raise CaptureError("missing compiler-cache argument to " + arg)
            path = (cwd / args[index + 1]).resolve()
            result.append({**file_info(path), "artifact_kind": "clang-precompiled-header"})
    return result


def native_binary_link_input(path: Path) -> bool:
    """Recognize positional ELF/archive inputs without relying on a suffix.

    This is a discovery hint, not format or provider admission. LLVM bitcode
    is deliberately excluded: Clang may treat it as a frontend input depending
    on the filename and language flags. An unreadable probe must not prevent
    the original compiler/linker from reporting its own result.
    """
    try:
        if not path.is_file():
            return False
        with path.open("rb") as stream:
            header = stream.read(8)
    except OSError:
        return False
    return header.startswith((b"\x7fELF", b"!<arch>\n", b"!<thin>\n"))


def clang_replay(args: list[str], source: Path, inputs: list[Path], cwd: Path,
                 output: Path, depfile: Path, stdin_source: Path | None = None) -> list[str]:
    result, i = [], 0
    remove_pairs = {"-o", "-MF", "-MT", "-MQ", "-Xlinker", "-L", "-l"}
    remove_single = {"-c", "-S", "-emit-llvm", "-MD", "-MMD", "-MP", "-MG",
                     "-shared", "-static", "-pie", "-rdynamic", "-s"}
    input_paths = set(inputs)
    while i < len(args):
        arg = args[i]
        if arg in remove_pairs:
            i += 2
            continue
        if arg in remove_single or arg.startswith(("-Wl,", "-L", "-l", "-fuse-ld=")):
            i += 1
            continue
        if arg in PAIR_OPTIONS:
            if i + 1 >= len(args):
                raise CaptureError(f"missing argument to {arg}")
            result.extend(args[i:i + 2])
            i += 2
            continue
        if arg == "-" and stdin_source is not None:
            i += 1
            continue
        if not arg.startswith("-"):
            path = (cwd / arg).resolve()
            if (path in input_paths or path.suffix in {".o", ".obj", ".a", ".so", ".dylib"}
                    or native_binary_link_input(path)):
                i += 1
                continue
        result.append(arg)
        i += 1
    # Keep the original spelling: absolute replay paths change __FILE__/__BASE_FILE__.
    source_arg = next((arg for arg in args if not arg.startswith("-")
                       and (cwd / arg).resolve() == source), str(source))
    if source == stdin_source:
        source_arg = "-"
    return [*result, "-S", "-emit-llvm", "-MD", "-MF", str(depfile),
            "-o", str(output), source_arg]


def rust_replay(args: list[str], output: Path) -> list[str]:
    result, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg in {"-o", "--out-dir", "--emit"}:
            i += 2
            continue
        if arg.startswith(("--out-dir=", "--emit=")):
            i += 1
            continue
        if arg == "-C" and i + 1 < len(args) and args[i + 1].startswith("incremental="):
            i += 2
            continue
        if arg.startswith("-Cincremental="):
            i += 1
            continue
        result.append(arg)
        i += 1
    return [*result, "--emit=llvm-ir,dep-info", "--out-dir", str(output)]


def rust_translation(args: list[str], inputs: list[Path]) -> bool:
    query = any(arg in {"-E", "-M", "-MM", "-fsyntax-only", "--version", "-V", "-vV"}
                or arg.startswith(("--print", "-print", "-dump")) for arg in args)
    emit = option_value(args, "--emit")
    metadata_only = emit is not None and not any(item.split("=", 1)[0] in {
        "link", "obj", "asm", "llvm-ir", "llvm-bc"} for item in emit.split(","))
    return bool(inputs) and not query and not metadata_only


def retained_rust_arguments(event: dict) -> tuple[list[str], list[dict]]:
    """Resolve original @ locators using immutable recorded bytes, not mtime."""
    retained = event.get("rust_response_files")
    if not isinstance(retained, list):
        raise CaptureError("Rust original response-file byte inventory is missing")
    by_path = {}
    for item in retained:
        if not isinstance(item, dict) or set(item) != {"source", "artifact"}:
            raise CaptureError("Rust retained response-file record has invalid fields")
        source = item["source"]
        raw = cargo_artifact_bytes(item["artifact"])
        if (source.get("bytes"), source.get("sha256")) != (len(raw), hashlib.sha256(raw).hexdigest()):
            raise CaptureError("Rust response-file original bytes differ from their immutable snapshot")
        previous = by_path.setdefault(source["path"], (source, raw))
        if previous != (source, raw):
            raise CaptureError("Rust response-file locator has ambiguous original bytes")
    gap = event.get("rust_capture", {}).get("argfile_gap")
    if gap and gap.get("kind") == "rust_argfile_read_unsupported":
        if retained:
            raise CaptureError("opaque original Rust argfile failure has unexpected parsed response bytes")
        return event["argv"], []
    def expand(args):
        result, files = [], []
        for arg in args:
            if arg.startswith("@") and len(arg) > 1:
                path = Path(arg[1:])
                path = (path if path.is_absolute() else Path(event["cwd"]) / path).resolve()
                if str(path) not in by_path:
                    raise CaptureError("Rust original response-file locator lacks retained bytes")
                source, raw = by_path[str(path)]
                result.extend(rust_response_lines(raw))
                files.append(source)
            else:
                result.append(arg)
        return result, files
    expanded, files = expand(event["argv"])
    if files != [item["source"] for item in retained]:
        raise CaptureError("Rust retained response-file inventory differs from original ordered locators")
    return expanded, files


def rust_instrumentation(args: list[str], enabled: bool) -> tuple[list[str], list[dict]]:
    """Canonicalize only capture options; retain every other expanded argument.

    Rust response files are expanded before this call, with original files hashed
    in the journal. No Cargo/stage/CGU filename establishes a producer byte edge.
    """
    if not enabled or rust_argfile_gap(args) is not None:
        return list(args), []
    result, changes, seen, index = [], [], set(), 0
    while index < len(args):
        arg, codegen, count = args[index], None, 1
        if arg in {"-C", "--codegen"} and index + 1 < len(args):
            codegen, count = args[index + 1], 2
        elif arg.startswith("--codegen="):
            codegen = arg[len("--codegen="):]
        elif arg.startswith("-C") and len(arg) > 2:
            codegen = arg[2:]
        name = codegen.split("=", 1)[0] if codegen is not None else None
        if name in {"embed-bitcode", "save-temps"}:
            incoming = args[index:index + count]
            value = codegen.split("=", 1)[1] if "=" in codegen else "yes"
            if value not in {"yes", "no", "true", "false", "on", "off", "y", "n"}:
                # Keep invalid original options for the actual frontend; never
                # erase their diagnostic by changing the value to true.
                seen.add(name)
                result.extend(incoming)
                index += count
                continue
            # One canonical occurrence avoids a later false overriding true.
            replacement = [] if name in seen else ["-C", name + "=yes"]
            seen.add(name)
            result.extend(replacement)
            changes.append({"index": index, "incoming": incoming, "executed": replacement,
                            "reason": "retain-original-producer-embedded-bitcode" if name == "embed-bitcode"
                                      else "retain-original-producer-temporary-artifacts"})
        else:
            result.extend(args[index:index + count])
        index += count
    for name in ("embed-bitcode", "save-temps"):
        if name not in seen:
            result.extend(["-C", name + "=yes"])
            changes.append({"index": len(args), "incoming": [], "executed": ["-C", name + "=yes"],
                            "reason": "explicit-opt-in-capture-option"})
    return result, changes


def option_value(args: list[str], option: str) -> str | None:
    for i, arg in enumerate(args):
        if arg == option and i + 1 < len(args):
            return args[i + 1]
        if arg.startswith(option + "="):
            return arg[len(option) + 1:]
    return None


def native_outputs(kind: str, args: list[str], inputs: list[Path], cwd: Path,
                   stdin_source: Path | None = None) -> list[Path]:
    explicit = option_value(args, "-o")
    if explicit:
        return [(cwd / explicit).resolve()]
    if kind == "clang":
        if clang_header_compile(args, inputs):
            return [Path(str(path) + ".gch") for path in inputs]
        if "-c" in args or "-S" in args:
            suffix = (".ll" if "-S" in args else ".bc") if "-emit-llvm" in args else (".s" if "-S" in args else ".o")
            return [cwd / (("-" if path == stdin_source else path.stem) + suffix) for path in inputs]
        return [cwd / "a.out"] if inputs else []
    directory = (cwd / (option_value(args, "--out-dir") or ".")).resolve()
    name = option_value(args, "--crate-name") or (inputs[0].stem if inputs else None)
    if name is None or not directory.is_dir():
        return []
    extra = ""
    for i, arg in enumerate(args):
        codegen = args[i + 1] if arg == "-C" and i + 1 < len(args) else arg.removeprefix("-C")
        if codegen.startswith("extra-filename="):
            extra = codegen.split("=", 1)[1]
    stems = {name + extra, "lib" + name + extra}
    suffixes = {"", ".rlib", ".rmeta", ".o", ".obj", ".a", ".so", ".dylib", ".dll", ".exe", ".bc", ".ll", ".d", ".s"}
    return [path for path in directory.iterdir() if path.is_file() and path.suffix in suffixes
            and (path.stem in stems or path.name in stems)]


def inspect_symbols(path: Path, nm: str) -> dict:
    result = {}
    for label, flag in [("defined", "--defined-only"), ("undefined", "--undefined-only")]:
        output = run_text([nm, "--format=posix", "--extern-only", flag, str(path)])
        result[label] = sorted({line.split()[0] for line in output.splitlines()
                                if line.strip() and not line.rstrip().endswith(":")})
    return result


def dependency_files(path: Path, cwd: Path) -> list[dict]:
    if not path.is_file():
        raise CaptureError(f"compiler did not emit dependency file: {path}")
    text = path.read_text().replace("\\\n", " ")
    # Rust emits multiple target rules; deduplicate the prerequisites of all rules.
    files = set()
    for line in text.splitlines():
        if ":" not in line:
            continue
        for item in shlex.split(line.split(":", 1)[1]):
            candidate = (cwd / item).resolve()
            if candidate.is_file():
                files.add(candidate)
    return [file_info(item) for item in sorted(files)]


def ir_info(path: Path, decoder: dict | None = None) -> dict:
    with path.open("rb") as stream:
        magic = stream.read(4)
    if magic in {b"BC\xc0\xde", b"\xde\xc0\x17\x0b"}:
        if decoder is None:
            raise CaptureError("original embedded bitcode requires a pinned LLVM decoder")
        artifact = {key: decoder[key] for key in ("path", "sha256", "bytes")}
        if file_info(Path(decoder["invoked_path"])) != artifact:
            raise CaptureError("embedded bitcode LLVM decoder artifact changed")
        # Stream complete decoder output. LLVM text is only a metadata view of
        # the exact original BC input, never another compiler invocation.
        command = [decoder["invoked_path"], str(path), "-o", "-"]
        triple = layout = None
        with tempfile.TemporaryFile() as stderr, subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=stderr) as result:
            for line in result.stdout:
                if line.startswith(b'target triple = "'):
                    triple = line.decode().split('"')[1]
                elif line.startswith(b'target datalayout = "'):
                    layout = line.decode().split('"')[1]
            result.stdout.close()
            status = result.wait()
            stderr.seek(0)
            error = stderr.read()
        if status or triple is None or layout is None:
            raise CaptureError("embedded bitcode LLVM decode failed: " + error.decode(errors="replace"))
        if file_info(Path(decoder["invoked_path"])) != artifact:
            raise CaptureError("embedded bitcode LLVM decoder changed during observation")
        return {**file_info(path), "format": "llvm-bitcode", "target_triple": triple,
                "data_layout": layout, "decoder": artifact, "decode_argv": command}
    text = path.read_text()
    triple = re.search(r'^target triple = "([^"]+)"', text, re.MULTILINE)
    layout = re.search(r'^target datalayout = "([^"]+)"', text, re.MULTILINE)
    if not triple or not layout:
        raise CaptureError(f"LLVM unit lacks target triple/DataLayout: {path}")
    return {**file_info(path), "format": "llvm-text", "target_triple": triple.group(1),
            "data_layout": layout.group(1)}


def retain_range(source: dict, offset: int, size: int, destination: Path) -> dict:
    if (type(offset) is not int or type(size) is not int or offset < 0 or size < 0
            or offset + size > source["bytes"]):
        raise CaptureError("original Rust artifact byte range is invalid")
    path = Path(source["path"])
    if file_info(path) != source:
        raise CaptureError("original Rust native output changed before range extraction")
    with path.open("rb") as stream, destination.open("xb") as output:
        stream.seek(offset)
        remaining = size
        while remaining:
            data = stream.read(min(remaining, 1024 * 1024))
            if not data:
                raise CaptureError("original Rust artifact was truncated during range extraction")
            output.write(data)
            remaining -= len(data)
    if file_info(path) != source:
        raise CaptureError("original Rust native output changed during range extraction")
    return file_info(destination)


def rust_output_evidence(event: dict, extractor: dict) -> dict:
    """Reconstruct every original output/member edge, resource and gap."""
    edges, resources, gaps = [], [], []
    for output in event.get("outputs", []):
        artifact = {key: output[key] for key in ("path", "sha256", "bytes")}
        if file_info(Path(artifact["path"])) != artifact:
            raise CaptureError("Rust original producer output changed")
        if Path(artifact["path"]).suffix == ".d":
            resources.append({"artifact": artifact, "kind": "rust_dependency_file",
                "native_code": False, "ownership_qualified": False})
            continue
        with Path(artifact["path"]).open("rb") as stream:
            header = stream.read(8)
        if header == b"rust\0\0\0\x0a" and Path(artifact["path"]).suffix == ".rmeta":
            resources.append({"artifact": artifact, "kind": "rust_v10_metadata",
                "header_bytes": list(header), "native_code": False, "ownership_qualified": False})
            continue
        if header == b"!<arch>\n":
            try:
                with extractor["mapped_artifact"](artifact) as data:
                    members = extractor["archive_members"](data)
                indices = [member["index"] for member in members]
            except extractor["PayloadError"] as error:
                gaps.append({"artifact": artifact, **error.record()})
                continue
        else:
            indices, members = [None], []
        for member_index in indices:
            try:
                edges.append(extractor["extract_embedded_bitcode"](artifact, member_index))
            except extractor["PayloadError"] as error:
                member = members[member_index] if member_index is not None else None
                gap = {"artifact": artifact, "member": member, **error.record()}
                metadata = False
                if error.kind == "embedded_bitcode_missing":
                    with extractor["mapped_artifact"](artifact) as data:
                        begin = member["data_offset"] if member is not None else 0
                        size = member["bytes"] if member is not None else artifact["bytes"]
                        sections = extractor["elf_sections"](data, begin, size)["sections"]
                        metadata = (any(bytes(section["name_bytes"]) in {b".rmeta", b".rmeta-link"}
                                        for section in sections)
                                    and not any(section["flags"] & 6 and section["type"] != 7
                                                for section in sections))
                        if metadata:
                            gap["metadata_sections"] = sections
                (resources if metadata else gaps).append(gap)
    if not edges:
        gaps.append({"kind": "original_native_cgu_edge_missing",
            "message": "no producer-output ELF embedded bitcode edge; save-temp names are not ownership evidence"})
    return {"edges": edges, "resources": resources, "gaps": gaps}


def capture_rust_cgus(event: dict, directory: Path, session: dict) -> None:
    extractor = rust_payload_extractor(session, directory.parents[1])
    evidence = rust_output_evidence(event, extractor)
    event["saved_cgus"] = []
    event["rust_cgu_gaps"], event["rust_native_resources"] = evidence["gaps"], evidence["resources"]
    for edge in evidence["edges"]:
        artifact, index = edge["container"], len(event["saved_cgus"])
        try:
            object_artifact = artifact
            if edge["member"] is not None:
                member = edge["member"]
                object_artifact = retain_range(artifact, member["data_offset"], member["bytes"],
                                              directory / f"cgu-{index}.o")
            bitcode = retain_range(artifact, edge["edge"]["container_offset"], edge["edge"]["bytes"],
                                   directory / f"cgu-{index}.bc")
            record = {"schema": "ocore-rust-native-bitcode-edge-v1",
                "compiler_invocation_id": event["id"],
                "cargo_parent_invocation_id": event.get("cargo_parent_invocation_id"),
                "object": object_artifact, "bitcode": bitcode, "edge": edge["edge"]}
            if edge["member"] is not None:
                record["container"] = {"artifact": artifact, "member": edge["member"]}
            event["saved_cgus"].append(record)
            extractor["verify_saved_cgu"](record, event)
            event["units"].append({"id": f"{event['id']}:{index}", "kind": "rustc",
                "source": event["sources"][0], "ir": ir_info(Path(bitcode["path"]), session["tools"]["llvm_dis"]),
                "frontend_version": event["frontend"]["version"], "dependencies": event["sources"],
                "saved_cgu_index": index, "capture_policy": RUST_EMBEDDED_POLICY,
                "source_production_ownership_verified": False,
                "native_machine_equivalence_verified": False, "post_lto_equivalence_verified": False})
        except (CaptureError, OSError, ValueError, KeyError) as error:
            event["rust_cgu_gaps"].append({"artifact": artifact,
                "member_index": edge["member"]["index"] if edge["member"] is not None else None,
                "kind": "embedded_cgu_capture_failed", "message": str(error)})
    for gap in event["rust_cgu_gaps"]:
        event["capture_errors"].append("Rust embedded CGU gap: " + gap["kind"] + ": " + gap["message"])


def verify_rust_capture_event(event: dict, session: dict, directory: Path) -> None:
    policy = session.get("recipe", {}).get("toolchain", {}).get("rust_capture_policy")
    if policy is None or event.get("kind") != "rustc":
        if event.get("rust_capture") is not None or event.get("saved_cgus") is not None:
            raise CaptureError("Rust embedded CGUs occur outside their explicit capture policy")
        return
    if policy != RUST_EMBEDDED_POLICY:
        raise CaptureError("unsupported Rust capture policy")
    args, responses = retained_rust_arguments(event)
    if args != event.get("expanded_argv") or responses != event.get("response_files"):
        raise CaptureError("Rust incoming response bytes or expanded arguments changed")
    argfile_gap = rust_argfile_gap(args)
    if (event.get("rust_capture", {}).get("argfile_gap") or {}).get("kind") == "rust_argfile_read_unsupported":
        argfile_gap = {"kind": "rust_argfile_read_unsupported",
                      "message": "original Rust argfile could not be decoded by capture; original command forwarded"}
    inputs = [] if argfile_gap is not None else [(Path(event["cwd"]) / arg).resolve() for arg in args
              if not arg.startswith("-") and arg.endswith(".rs")]
    applied = rust_translation(args, inputs) and argfile_gap is None
    executed, changes = rust_instrumentation(args, applied)
    expected = {"policy": policy, "applied": applied, "transformations": changes,
        "original_command_executed": (executed if applied else event["argv"]) == event["argv"], "frontend_replay_used": False,
        "post_lto_equivalence_verified": False, "argfile_gap": argfile_gap}
    if event.get("rust_capture") != expected or event.get("executed_argv") != (executed if applied else event["argv"]):
        raise CaptureError("Rust capture policy or executed arguments differ from original inputs")
    if event.get("replay_argv") is not None or event.get("replay_exit_code") is not None:
        raise CaptureError("embedded Rust capture cannot substitute a frontend replay for a native byte edge")
    if argfile_gap and "Rust argfile capture gap: " + argfile_gap["message"] not in event.get("capture_errors", []):
        raise CaptureError("unsupported Rust argfile diagnostic was omitted")
    if not applied:
        if event.get("saved_cgus") or event.get("units"):
            raise CaptureError("uninstrumented/unsupported Rust command cannot claim captured embedded CGUs")
        return
    extractor = rust_payload_extractor(session, directory)
    records = event.get("saved_cgus", [])
    observed = set()
    for record in records:
        try:
            edge = extractor["verify_saved_cgu"](record, event)
            key = (edge["container"]["path"], edge["container"]["sha256"],
                   edge["member"]["index"] if edge["member"] is not None else None)
            if key in observed:
                raise CaptureError("Rust saved CGU inventory repeats an original object/member edge")
            observed.add(key)
        except extractor["PayloadError"] as error:
            raise CaptureError("Rust saved CGU readmission: " + error.kind + ": " + str(error)) from error
    evidence = rust_output_evidence(event, extractor)
    expected_edges = {(edge["container"]["path"], edge["container"]["sha256"],
                       edge["member"]["index"] if edge["member"] is not None else None)
                      for edge in evidence["edges"]}
    if applied and event.get("exit_code") == 0:
        if event.get("rust_native_resources") != evidence["resources"]:
            raise CaptureError("Rust original resource inventory changed or was omitted")
        derived_gaps = [gap for gap in event.get("rust_cgu_gaps", [])
                        if gap.get("kind") != "embedded_cgu_capture_failed"]
        if derived_gaps != evidence["gaps"]:
            raise CaptureError("Rust original unsupported/missing byte-edge gaps changed or were omitted")
        for gap in evidence["gaps"]:
            message = "Rust embedded CGU gap: " + gap["kind"] + ": " + gap["message"]
            if message not in event.get("capture_errors", []):
                raise CaptureError("Rust original byte-edge gap diagnostic was omitted")
    if observed != expected_edges:
        raise CaptureError("Rust saved CGU inventory differs from all original embedded object/member edges")
    if applied and event.get("exit_code") == 0:
        units = event.get("units", [])
        unit_indices = set()
        for unit in units:
            index = unit.get("saved_cgu_index")
            if type(index) is int and index in unit_indices:
                raise CaptureError("Rust LLVM inventory duplicates an original embedded CGU")
            if type(index) is int:
                unit_indices.add(index)
            if (type(index) is not int or not 0 <= index < len(records)
                    or {key: unit["ir"][key] for key in ("path", "sha256", "bytes")} != records[index]["bitcode"]
                    or unit.get("capture_policy") != policy or unit.get("kind") != "rustc"
                    or unit.get("source_production_ownership_verified") is not False
                    or unit.get("native_machine_equivalence_verified") is not False
                    or unit.get("post_lto_equivalence_verified") is not False):
                raise CaptureError("Rust LLVM unit is not bound to its original embedded bitcode edge")
        if not event.get("capture_errors") and {unit["saved_cgu_index"] for unit in units} != set(range(len(records))):
            raise CaptureError("Rust original embedded CGU inventory is incomplete")



def verified_rust_native_member_copies(event: dict, session: dict, directory: Path) -> list[dict]:
    """Readmit original CGU edges before indexing possible exact native copies.

    This binds copy contents to an original archive member, not to a guessed
    save-temp filename. It grants neither source-provider ownership nor native
    machine/post-LTO equivalence. All ordinary worker/source gates still apply.
    """
    verify_rust_capture_event(event, session, directory)
    if (event.get("kind") != "rustc" or event.get("state") != "finished"
            or event.get("exit_code") != 0 or event.get("capture_errors")
            or not event.get("rust_capture", {}).get("applied")):
        return []
    origins = []
    for record in event.get("saved_cgus", []):
        container = record.get("container")
        if container is None:
            continue
        member = container["member"]
        origins.append({"invocation_id": event["id"], "archive": container["artifact"],
                        "member_index": member["index"], "member_name": member["name"],
                        "member_name_bytes": member["name_bytes"],
                        "object": record["object"], "bitcode": record["bitcode"],
                        "embedded_bitcode_edge": record["edge"]})
    return origins


def rust_native_member_copy_index(origins: list[dict]) -> dict:
    index = {}
    for origin in origins:
        key = (bytes(origin["member_name_bytes"]), origin["object"]["sha256"], origin["object"]["bytes"])
        index.setdefault(key, []).append(origin)
    return index


def exact_rust_native_member_copy(artifact: dict, index: dict) -> dict | None:
    key = (os.fsencode(Path(artifact["path"]).name), artifact["sha256"], artifact["bytes"])
    matches = index.get(key, [])
    if len(matches) != 1:
        return None
    origin = matches[0]
    return {**artifact, "captured_origin": origin["archive"]["path"],
            "captured_origin_kind": "verified-rust-archive-member-copy",
            "captured_rust_member": origin, "source_production_ownership_verified": False,
            "native_machine_equivalence_verified": False, "post_lto_equivalence_verified": False}


def observed_link_inputs(args: list[str], cwd: Path) -> dict:
    files, libraries, search_paths, ordered = [], [], [], []
    # Normalize driver forwarding once. A paired compiler operand or an
    # -Xlinker operand is literal, even when it begins with -Wl, itself.
    expanded, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg == "-Xlinker" and i + 1 < len(args):
            expanded.append(args[i + 1])
            i += 2
        elif arg in PAIR_OPTIONS | {"-l", "-L", "--extern"} and i + 1 < len(args):
            expanded.extend(args[i:i + 2])
            i += 2
        else:
            expanded.extend(arg[4:].split(",") if arg.startswith("-Wl,") else [arg])
            i += 1
    args = expanded
    # These values are output names, interpreter selections or scalar options,
    # not positional object inputs. This is not a complete linker grammar;
    # input-bearing script/just-symbols operands and actual tool traces remain
    # separate evidence, and dependency_closure_complete stays false.
    non_input_pairs = {"-Map", "--Map", "--output", "--dynamic-linker", "-e", "--entry",
                       "-m", "-z", "--rpath", "--rpath-link", "-rpath", "-rpath-link",
                       "--defsym", "--wrap", "--section-start", "--exclude-libs",
                       "--orphan-handling", "--sort-section", "--oformat"}
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in {"-l", "-L"} and i + 1 < len(args):
            (libraries if arg == "-l" else search_paths).append(args[i + 1])
            ordered.append({"index": i, "kind": "library" if arg == "-l" else "search-path", "value": args[i + 1]})
            i += 2
            continue
        if arg in (PAIR_OPTIONS - {"-Xlinker"}) | non_input_pairs:
            ordered.append({"index": i, "kind": "option", "argv": args[i:i + 2]})
            i += 2
            continue
        if arg == "--extern" and i + 1 < len(args):
            arg = args[i + 1].split("=", 1)[-1]
            i += 1
        elif arg.startswith("--extern="):
            arg = arg[len("--extern="):].split("=", 1)[-1]
        if arg.startswith("-l") and len(arg) > 2:
            libraries.append(arg[2:])
            ordered.append({"index": i, "kind": "library", "value": arg[2:]})
        elif arg.startswith("-L") and len(arg) > 2:
            search_paths.append(arg[2:])
            ordered.append({"index": i, "kind": "search-path", "value": arg[2:]})
        elif not arg.startswith("-"):
            path = (cwd / arg).resolve()
            if (path.suffix in {".o", ".obj", ".a", ".so", ".rlib", ".rmeta", ".dylib"} and path.is_file()
                    or native_binary_link_input(path)):
                artifact = file_info(path)
                files.append(artifact)
                ordered.append({"index": i, "kind": "file", "spelling": arg, "artifact": artifact})
            else:
                ordered.append({"index": i, "kind": "argument", "value": arg})
        else:
            ordered.append({"index": i, "kind": "transition" if arg in {
                "--start-group", "--end-group", "-(", "-)", "--as-needed", "--no-as-needed",
                "--whole-archive", "--no-whole-archive", "-Bstatic", "-Bdynamic", "-static",
                "--push-state", "--pop-state"} else "argument", "value": arg})
        i += 1
    return {"files": files, "libraries": libraries, "search_paths": search_paths,
            "ordered": ordered, "expanded_argv": args, "dependency_closure_complete": False}


def ordered_dependency_paths(path: Path, cwd: Path) -> list[Path]:
    """Read the first linker Make rule, retaining provider order and escaping."""
    text = path.read_text().replace("\\\n", " ")
    first = text.splitlines()[0]
    split = re.search(r"(?<!\\):", first)
    if split is None:
        raise CaptureError("linker dependency trace has no target rule")
    tokens, token, escaped = [], "", False
    for char in first[split.end():]:
        if escaped:
            token += char
            escaped = False
        elif char == "\\":
            escaped = True
        elif char.isspace():
            if token:
                tokens.append(token.replace("$$", "$"))
                token = ""
        else:
            token += char
    if escaped:
        raise CaptureError("unfinished linker dependency escape")
    if token:
        tokens.append(token.replace("$$", "$"))
    return [(cwd / name).absolute() for name in tokens]


def original_linker_map(args: list[str], cwd: Path) -> dict | None:
    """Find GNU ld's last explicit map filename without changing its argv.

    Directory/percent/stdout destinations need separate realization support.
    Refusing capture of those cases must not prevent the original link.
    """
    selected = None
    i = 0
    paired = PAIR_OPTIONS | {"-l", "-L", "-e", "-z", "-m", "-T", "-R", "-Y", "-y", "-b", "-c",
                             "--script", "--default-script", "--entry", "--output", "--dynamic-linker",
                             "--library", "--library-path", "--rpath", "--rpath-link", "-rpath", "-rpath-link",
                             "--retain-symbols-file", "--just-symbols", "--defsym", "--wrap", "--format",
                             "--oformat", "--version-script", "--dynamic-list", "--exclude-libs",
                             "--orphan-handling", "--section-start", "--sort-section", "-plugin", "--plugin"}
    while i < len(args):
        arg = args[i]
        if arg in {"-M", "--print-map"}:
            raise CaptureError("original linker stdout map requires separate capture support")
        if arg in {"-Map", "--Map"}:
            if i + 1 >= len(args):
                raise CaptureError("original linker map option lacks its filename")
            selected = {"argv_index": i, "argv": args[i:i + 2], "spelling": args[i + 1]}
            i += 2
            continue
        if arg.startswith(("-Map=", "--Map=")):
            selected = {"argv_index": i, "argv": [arg], "spelling": arg.split("=", 1)[1]}
        elif arg.startswith(("-Map", "--Map")):
            raise CaptureError("unsupported original linker map option syntax")
        if arg in paired:
            i += 2
        else:
            i += 1
    if selected is None:
        return None
    spelling = selected["spelling"]
    path = (cwd / spelling).absolute()
    if not spelling or spelling == "-" or "%" in spelling or path.is_symlink() or path.is_dir():
        raise CaptureError("original linker map requires an ordinary explicit file destination")
    return {**selected, "path": str(path)}


def snapshot_linker_map(selection: dict, directory: Path, output: str) -> dict:
    """Retain this producer's map before a later link reuses its filename.

    The descriptor/path identities and a second streamed hash reject observed
    concurrent mutation. Like other native traces this is a trusted-producer
    observation, not authentication of unrelated concurrent writers.
    """
    path = Path(selection["path"])
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    destination = directory / "producer-link.map"
    created = False

    def identity(value):
        return [value.st_dev, value.st_ino, value.st_mode, value.st_size,
                value.st_mtime_ns, value.st_ctime_ns]

    try:
        with os.fdopen(descriptor, "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise CaptureError("original linker map is not a regular file")
            if "before_link" in selection and selection["before_link"] == identity(before):
                raise CaptureError("original linker map was not rewritten by this invocation")
            digest = hashlib.sha256()
            with destination.open("xb") as snapshot:
                created = True
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
                    snapshot.write(block)
            source.seek(0)
            repeated = hashlib.sha256()
            for block in iter(lambda: source.read(1024 * 1024), b""):
                repeated.update(block)
            if (identity(before) != identity(os.fstat(source.fileno()))
                    or identity(before) != identity(path.lstat()) or digest.digest() != repeated.digest()):
                raise CaptureError("original linker map changed while snapshotting")
        # An original map name may be reused by multiple links. Bind the
        # producer's OUTPUT record, rather than treating any existing map as
        # evidence for this invocation. Ambiguous/custom maps remain incomplete.
        outputs = []
        with destination.open("rb") as snapshot:
            for line in snapshot:
                line = line.rstrip(b"\r\n")
                if line.startswith(b"OUTPUT(") and line.endswith(b")"):
                    spelling, separator, target = line[7:-1].rpartition(b" ")
                    if separator and target:
                        outputs.append(os.fsdecode(spelling))
        if outputs != [output]:
            raise CaptureError("original linker map does not identify this exact output")
        destination.chmod(0o444)
        return {"selection": selection,
                "original": {"path": str(path), "sha256": digest.hexdigest(), "bytes": before.st_size},
                "snapshot": file_info(destination)}
    except BaseException:
        if created:
            destination.unlink(missing_ok=True)
        raise


def preserve_native_input(path: Path, directory: Path) -> dict:
    """Keep linker-read temporary inputs before the compiler removes them."""
    original = file_info(path)
    snapshot = directory / "native-inputs" / original["sha256"]
    snapshot.parent.mkdir(exist_ok=True)
    if not snapshot.exists():
        temporary = snapshot.with_name(snapshot.name + "." + uuid.uuid4().hex)
        shutil.copyfile(path, temporary)
        if file_info(temporary)["sha256"] != original["sha256"]:
            temporary.unlink()
            raise CaptureError("native provider changed while snapshotting: " + str(path))
        temporary.chmod(0o444)
        temporary.replace(snapshot)
    artifact = file_info(snapshot)
    if artifact["sha256"] != original["sha256"] or artifact["bytes"] != original["bytes"]:
        raise CaptureError("native provider snapshot changed")
    return {"spelling": str(path), "original": original, "snapshot": artifact}


def native_archive_members(path: Path) -> list[dict]:
    members, names = [], b""
    archive_size = path.stat().st_size

    def bsd_symbol_index(name: str, data: bytes) -> bool:
        if name not in {"__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED"}:
            return False
        width = 8 if name.startswith("__.SYMDEF_64") else 4
        if len(data) < width * 2:
            return False
        for byteorder in ("little", "big"):
            entries_size = int.from_bytes(data[:width], byteorder)
            strings_offset = width + entries_size + width
            if entries_size % (width * 2) or strings_offset > len(data):
                continue
            strings_size = int.from_bytes(data[width + entries_size:strings_offset], byteorder)
            if strings_offset + strings_size > len(data) or any(data[strings_offset + strings_size:]):
                continue
            strings = data[strings_offset:strings_offset + strings_size]
            for offset in range(width, width + entries_size, width * 2):
                name_offset = int.from_bytes(data[offset:offset + width], byteorder)
                member_offset = int.from_bytes(data[offset + width:offset + width * 2], byteorder)
                if (name_offset >= len(strings) or b"\0" not in strings[name_offset:]
                        or not 8 <= member_offset < archive_size):
                    break
            else:
                return True
        return False

    with path.open("rb") as stream:
        if stream.read(8) != b"!<arch>\n":
            raise CaptureError("ordinary native archive membership is required: " + str(path))
        while header := stream.read(60):
            if len(header) != 60 or header[58:] != b"`\n":
                raise CaptureError("invalid native archive member header")
            size, name = int(header[48:58].strip()), header[:16].decode().rstrip()
            data = stream.read(size)
            if len(data) != size or size % 2 and len(stream.read(1)) != 1:
                raise CaptureError("truncated native archive member")
            if name == "//":
                names = data
                continue
            if name in {"/", "/SYM64/"}:
                continue
            if name.startswith("#1/"):
                count = int(name[3:])
                if count > len(data):
                    raise CaptureError("invalid extended archive name")
                name, data = data[:count].rstrip(b"\0").decode(), data[count:]
            elif name.startswith("/") and name[1:].isdigit():
                offset = int(name[1:])
                if offset >= len(names):
                    raise CaptureError("invalid archive name-table offset")
                name = names[offset:].split(b"/\n", 1)[0].decode()
            else:
                name = name.rstrip("/")
            if bsd_symbol_index(name, data):
                continue
            members.append({"index": len(members), "member": name,
                            "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return members


def native_tool(session_path: Path, name: str, original_args: list[str]) -> int:
    """Delegate an actual selected native linker/archive tool and journal it.

    Supported ELF linkers receive output-only dependency/map trace options. The
    original arguments and tool remain explicit; unknown tools run unchanged but
    cannot establish complete linkage evidence. No library is resolved by an
    unordered guess at -l flags.
    """
    session = read_json(session_path / "session.json")
    event_id = uuid.uuid4().hex
    directory = session_path / "units" / event_id
    directory.mkdir(parents=True)
    event_path = session_path / "events" / (event_id + ".json")
    cwd = Path.cwd().resolve()
    event = {"id": event_id, "kind": NATIVE_TOOL_KINDS[name], "driver_kind": name,
             "cwd": str(cwd), "argv": original_args, "started_ns": time.time_ns(),
             "state": "running", "sources": [], "units": [], "outputs": [], "capture_errors": [],
             "parent_invocation_id": os.environ.get("OCORE_CAPTURE_PARENT_EVENT"),
             "classification": "native-tool", "translation_required": False}
    if session.get("build_steps") and session["build_steps"][-1].get("exit_code") is None:
        event["build_step"] = {"index": len(session["build_steps"]) - 1, "name": session["build_steps"][-1]["name"]}
    write_json(event_path, event)
    code = 127
    program = None
    executed = False
    try:
        event["capture_worker"] = file_info(Path(__file__))
        verify_worker(session, session_path, event["capture_worker"]["sha256"])
        tool = session["native_tools"][name]
        selected = os.environ.get("OCORE_CAPTURE_LINKER_IDENTITY")
        if selected and event["kind"] == "linker" and event.get("parent_invocation_id"):
            parent = read_json(session_path / "events" / (event["parent_invocation_id"] + ".json"))
            candidate = json.loads(selected)
            if candidate != parent.get("selected_linker") or file_info(Path(candidate["invoked_path"])) != {key: candidate[key] for key in ("path", "sha256", "bytes")}:
                raise CaptureError("driver-selected original linker identity changed")
            tool = candidate
        event["tool"] = tool
        program = tool["invoked_path"]
        args, responses = expand_response_files(original_args, cwd)
        event["expanded_argv"], event["response_files"] = args, responses
        event["link_inputs"] = observed_link_inputs(args, cwd)
        if args and all(arg in {"--version", "-v", "--help", "-V"} for arg in args):
            event["classification"] = "query"
            executed = True
            code = subprocess.run([program, *original_args]).returncode
            return code
        effective = list(original_args)
        output = option_value(args, "-o")
        trace = {"schema": "ocore-native-linkage-v1", "complete": False,
                 "ordered_argv": args, "providers": [], "archive_members": [], "issues": []}
        event["native_linkage"] = trace
        if event["kind"] == "linker":
            is_lld = "LLD" in tool["version"]
            supported = is_lld or "GNU ld" in tool["version"]
            occupied = any(arg.startswith(("--dependency-file", "--why-extract")) for arg in args)
            producer_map = None
            if supported and not occupied and not any(arg in {"--version", "--help", "-V", "--"} for arg in args):
                depfile, mapfile = directory / "link.d", directory / "link.map"
                try:
                    if not is_lld:
                        producer_map = original_linker_map(args, cwd)
                        if producer_map is not None:
                            if output is None:
                                raise CaptureError("original linker map capture requires an explicit output")
                            try:
                                before = Path(producer_map["path"]).lstat()
                                producer_map["before_link"] = [before.st_dev, before.st_ino, before.st_mode,
                                                               before.st_size, before.st_mtime_ns, before.st_ctime_ns]
                            except FileNotFoundError:
                                producer_map["before_link"] = None
                except CaptureError as error:
                    trace["issues"].append(str(error))
                if not trace["issues"]:
                    effective += ["--dependency-file=" + str(depfile)]
                    if is_lld:
                        mapfile = directory / "why-extract.tsv"
                        effective += ["--why-extract=" + str(mapfile)]
                    elif producer_map is None:
                        effective += ["-Map=" + str(mapfile)]
                    trace["instrumentation"] = "actual-linker-dependency-and-archive-trace"
            else:
                trace["issues"].append("unknown or conflicting linker trace instrumentation")
            event["effective_argv"] = effective
            executed = True
            code = subprocess.run([program, *effective]).returncode
            # Snapshot the original selected map as soon as the producer
            # returns. A failed link can produce a useful diagnostic map but
            # cannot establish complete membership; unchanged stale maps fail
            # the before/after identity check instead of claiming new output.
            if producer_map is not None and not trace["issues"]:
                try:
                    observed_map = snapshot_linker_map(producer_map, directory, output)
                    trace["producer_map"] = observed_map
                    trace["archive_trace"] = observed_map["snapshot"]
                except (CaptureError, OSError, ValueError) as error:
                    trace["issues"].append(str(error))
            if code == 0 and not trace["issues"]:
                try:
                    trace["dependency_trace"] = file_info(depfile)
                    if producer_map is None:
                        trace["archive_trace"] = file_info(mapfile)
                    for path in ordered_dependency_paths(depfile, cwd):
                        trace["providers"].append(preserve_native_input(path, session_path))
                    trace["complete"] = bool(output and trace["providers"])
                except (CaptureError, OSError, ValueError) as error:
                    trace["issues"].append(str(error))
        else:
            # Archive contents, including cold/unextracted members, belong to
            # the declared closure. MRI scripts/thin archives remain explicit
            # unsupported cases rather than disappearing from an inventory.
            if event["kind"] == "archive":
                flags = args[0].lstrip("-") if args else ""
                candidates = [arg for arg in args[1:] if not arg.startswith("-")]
                ordinary = bool(flags) and set(flags) <= set("rqcsDUvSu") and bool(set(flags) & set("rq"))
                if not candidates or not ordinary or any(arg.startswith("-") for arg in args[1:]):
                    trace["issues"].append("archive command requires a supported ordinary archive operation")
                else:
                    output = candidates[0]
                    # An update reads retained members from the previous archive.
                    # Preserve that input before ar changes it; a later output
                    # hash cannot reconstruct the cold members' causal history.
                    prior = (cwd / output).resolve()
                    if prior.is_file():
                        trace["providers"].append({**preserve_native_input(prior, session_path),
                                                   "role": "archive-before-update"})
                    for spelling in candidates[1:]:
                        path = (cwd / spelling).resolve()
                        if path.is_file():
                            trace["providers"].append(preserve_native_input(path, session_path))
                        else:
                            trace["issues"].append("archive member input unavailable: " + spelling)
            else:
                output = next((arg for arg in args if not arg.startswith("-")), None)
                if output and (cwd / output).is_file():
                    trace["providers"].append(preserve_native_input(cwd / output, session_path))
            event["effective_argv"] = effective
            executed = True
            code = subprocess.run([program, *effective]).returncode
            trace["complete"] = code == 0 and bool(output) and not trace["issues"]
        if code == 0 and output and (cwd / output).is_file():
            artifact = file_info(cwd / output)
            artifact["symbols"] = inspect_symbols(cwd / output, session["tools"]["nm"]["invoked_path"])
            event["outputs"].append(artifact)
            if event["kind"] in {"archive", "archive-index"}:
                trace["archive_members"] = native_archive_members(cwd / output)
        event["capture_errors"].extend("native linkage: " + issue for issue in trace["issues"])
    except (CaptureError, OSError, ValueError, KeyError) as error:
        event["capture_errors"].append(str(error))
        # A diagnostic recorder failure never substitutes its status for an
        # upstream tool that has not yet executed.
        if not executed and program is not None:
            try:
                event["effective_argv"] = original_args
                code = subprocess.run([program, *original_args]).returncode
            except OSError as native_error:
                event["capture_errors"].append("native tool execution: " + str(native_error))
    finally:
        event.update(exit_code=code, state="finished", finished_ns=time.time_ns())
        write_json(event_path, event)
        if event.get("parent_invocation_id"):
            write_json(session_path / "native-parents" / event["parent_invocation_id"] / (event_id + ".json"),
                       {"event": file_info(event_path)})
    return code


def driver_link_plan(program: str, args: list[str], directory: Path, environment: dict, name: str = "driver-link-plan") -> dict:
    result = subprocess.run([program, *args, "-###"], env=environment, capture_output=True)
    path = directory / (name + ".txt")
    path.write_bytes(result.stdout + result.stderr)
    commands = []
    for line in result.stderr.decode(errors="replace").splitlines():
        if line.lstrip().startswith('"'):
            commands.append(shlex.split(line))
    return {"diagnostic_only": True, "argv": [program, *args, "-###"],
            "exit_code": result.returncode, "artifact": file_info(path), "commands": commands}



# Retain evidence around the original action; never replay or admit assembly.
def _assembly_capture_identity(status):
    return {key: str(getattr(status, value)) for key, value in (
        ("dev", "st_dev"), ("ino", "st_ino"), ("mode", "st_mode"),
        ("uid", "st_uid"), ("gid", "st_gid"), ("nlink", "st_nlink"),
        ("size", "st_size"), ("mtime_ns", "st_mtime_ns"), ("ctime_ns", "st_ctime_ns"))}


def _assembly_capture_hash_fd(descriptor):
    digest, offset = hashlib.sha256(), 0
    while True:
        data = os.pread(descriptor, 1024 * 1024, offset)
        if not data:
            return offset, digest.hexdigest()
        digest.update(data)
        offset += len(data)


def _assembly_capture_problem(context, code, detail):
    context["record"]["problems"].append({"code": code, "detail": str(detail)})


def _assembly_capture_required(kind, args, inputs, header_compile):
    # Same predicates as compiler()'s existing post-native classification.
    if type(header_compile) is not bool:
        raise CaptureError("assembly capture-only header classification is not a bool")
    query = any(arg in {"-E", "-M", "-MM", "-fsyntax-only", "--version", "-V", "-vV", "-###"}
                or arg.startswith(("--print", "-print", "-dump")) for arg in args)
    metadata_only = (kind == "rustc" and option_value(args, "--emit") is not None
                     and not any(item.split("=", 1)[0] in {"link", "obj", "asm", "llvm-ir", "llvm-bc"}
                                 for item in option_value(args, "--emit").split(",")))
    return bool(inputs) and not query and not metadata_only and not header_compile


def _assembly_capture_copy(context, source, name, role):
    import stat
    source = Path(source)
    if os.path.realpath(source) != os.path.abspath(source):
        raise CaptureError("capture-only source path contains a symlink")
    descriptor = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    row = {"fd": descriptor, "path": str(source), "role": role,
           "identity": None, "bytes": None, "sha256": None}
    context["files"].append(row)
    status = os.fstat(descriptor)
    row["identity"] = _assembly_capture_identity(status)
    if (not stat.S_ISREG(status.st_mode) or status.st_nlink != 1
            or _assembly_capture_identity(os.lstat(source)) != row["identity"]):
        raise CaptureError("capture-only input is not a held/named singleton regular file")
    destination = context["directory"] / name
    target = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=context["directory_fd"])
    saved = {"fd": target, "path": str(destination), "role": "retained-" + role,
             "identity": None, "bytes": None, "sha256": None}
    context["files"].append(saved)
    digest, offset = hashlib.sha256(), 0
    while True:
        data = os.pread(descriptor, 1024 * 1024, offset)
        if not data:
            break
        digest.update(data)
        written = 0
        while written < len(data):
            count = os.write(target, data[written:])
            if count <= 0:
                raise CaptureError("capture-only retained write made no progress")
            written += count
        offset += len(data)
    row.update(bytes=offset, sha256=digest.hexdigest())
    if (_assembly_capture_identity(os.fstat(descriptor)) != row["identity"]
            or _assembly_capture_identity(os.lstat(source)) != row["identity"]
            or offset != status.st_size):
        raise CaptureError("capture-only source changed while retained")
    os.fchmod(target, 0o400)
    os.fsync(target)
    saved.update(identity=_assembly_capture_identity(os.fstat(target)),
                 bytes=offset, sha256=digest.hexdigest())
    if (_assembly_capture_hash_fd(target) != (offset, digest.hexdigest())
            or _assembly_capture_identity(os.lstat(destination)) != saved["identity"]):
        raise CaptureError("capture-only retained bytes/native identity differ")
    os.fsync(context["directory_fd"])
    return {"source_path": str(source), "identity": row["identity"],
            "bytes": offset, "sha256": digest.hexdigest(),
            "retained": {key: saved[key] for key in ("path", "identity", "bytes", "sha256")}}



def _assembly_capture_object_options(args, *, capture_only=False):
    """Classify only a declared driver-option grammar, never raw membership.

    Shared paired options consume their next token even when that operand
    resembles -c/-S/-emit-llvm/-o. Unknown option forms refuse this evidence
    profile; they do not prevent the original command or source retention.
    """
    modes, outputs = set(), []
    no_operand = {
        "--no-default-config", "-pipe", "-pthread", "-nostdinc", "-nostdinc++", "-nostdlib",
        "-nostartfiles", "-nodefaultlibs", "-shared", "-static", "-pie", "-no-pie",
        "-fPIC", "-fpic", "-fPIE", "-fpie", "-fno-pic", "-fno-PIC",
        "-fno-pie", "-fno-PIE", "-ffreestanding", "-fno-stack-protector",
        "-fstack-protector", "-fstack-protector-strong", "-fno-builtin", "-fno-common",
        "-fexceptions", "-fno-exceptions", "-funwind-tables", "-fno-unwind-tables",
        "-fasynchronous-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-fomit-frame-pointer", "-fno-omit-frame-pointer", "-fno-ident",
        "-frounding-math", "-fno-math-errno", "-m32", "-m64", "-mrelax",
        "-mno-relax", "-msave-restore", "-mno-save-restore", "-msoft-float", "-mhard-float",
        "-Wall", "-Wextra", "-Werror", "-Wno-error", "-Wno-unused-command-line-argument",
        "-Werror=unused-command-line-argument", "-Wno-error=unused-command-line-argument",
        "-Wa,--noexecstack", "-Wa,--fatal-warnings", "-save-temps",
        "-g", "-ggdb", "-gline-tables-only", "-gmlt", "-O", "-Os", "-Oz", "-Og", "-Ofast",
        *["-O" + str(value) for value in range(4)],
        *["-g" + str(value) for value in range(4)],
        *["-ggdb" + str(value) for value in range(4)],
        *["-gdwarf-" + str(value) for value in range(2, 6)]}
    if capture_only:
        # The separate identity-assembly policy keeps its narrower grammar.
        no_operand.update({
            # Complete Clang tokens used by the static musl builds. These flags
            # consume no separate argument and select neither a mode nor an
            # output name. Keep the exact spellings, including joined values.
            "-Qunused-arguments", "-fuse-ld=lld", "-std=c99", "-fexcess-precision=standard",
            "-fno-strict-aliasing", "-fno-align-functions", "-ffunction-sections", "-fdata-sections",
            "-marm", "-mfpu=vfpv3-d16", "-mfloat-abi=hard", "-w", "-Wno-pointer-to-int-cast",
            "-Werror=implicit-function-declaration", "-Werror=implicit-int", "-Werror=pointer-sign",
            "-Werror=pointer-arith", "-Werror=int-conversion", "-Werror=incompatible-pointer-types",
            "-Waddress", "-Warray-bounds", "-Wchar-subscripts", "-Wduplicate-decl-specifier",
            "-Winit-self", "-Wreturn-type", "-Wsequence-point", "-Wstrict-aliasing",
            "-Wunused-function", "-Wunused-label", "-Wunused-variable",
        })
    joined_value_options = {"-march", "-mabi", "-mcpu", "-mtune", "-save-temps"}
    index = 0
    while index < len(args):
        value = args[index]
        if value == "--":
            break
        if value in PAIR_OPTIONS:
            if index + 1 >= len(args):
                raise CaptureError("missing operand in original-object option grammar: " + value)
            if value == "-o":
                outputs.append((index, args[index + 1]))
            index += 2
            continue
        if value in {"-c", "-S", "-emit-llvm"}:
            modes.add(value)
        elif value in no_operand:
            pass
        elif (any(value.startswith(prefix) and len(value) > len(prefix) for prefix in ("-I", "-D", "-U"))
              or ("=" in value and value.split("=", 1)[0] in (PAIR_OPTIONS | joined_value_options) - {"-o"})):
            pass
        elif value.startswith("-x") and len(value) > 2:
            pass  # Effective per-input language is checked by the selected policy.
        elif value.startswith("-"):
            raise CaptureError("unsupported or ambiguous original-object option form: " + value)
        index += 1
    return modes, outputs



def _assembly_capture_objects_before(context, args, inputs, cwd):
    """Select original compile outputs before execution, without resolving links.

    This is a retained-byte evidence contract, not an assembler invocation or
    object/target importer. A stale output cannot become fresh merely because
    its bytes change. Unsupported naming remains an explicit capture gap.
    """
    record = context["record"]
    selection = record["original_object_selection"]
    selection["argv_grammar"] = "paired-options-and-explicit-no-operand-flags-v1"
    try:
        modes, output_options = _assembly_capture_object_options(args, capture_only=True)
    except CaptureError as error:
        selection["profile"] = "unsupported-original-object-option-grammar"
        _assembly_capture_problem(context, "OBJECT_OUTPUT_SELECTION_UNSUPPORTED", error)
        return
    if "-c" not in modes or "-S" in modes or "-emit-llvm" in modes:
        selection.update(profile="not-an-original-object-compile", required=False)
        return
    selection["required"] = True
    sources = [Path(value) for value in inputs]
    assembly = [value for value in sources if value.suffix in ASM_SUFFIXES]
    candidates = []
    if output_options:
        index, explicit_path = output_options[0]
        if (len(output_options) != 1 or explicit_path == "-" or len(sources) != 1):
            _assembly_capture_problem(context, "OBJECT_OUTPUT_SELECTION_UNSUPPORTED",
                                      "explicit original object requires one separate non-stdout -o and one source")
            return
        selection["profile"] = "separate-explicit-output-v1"
        candidates = [(assembly[0], Path(explicit_path), index)]
    else:
        selection["profile"] = "per-source-default-object-v1"
        # Include all input basenames in the collision check, including any
        # C-family source in this same original invocation.
        names = [source.stem + ".o" for source in sources]
        if len(set(names)) != len(names):
            _assembly_capture_problem(context, "OBJECT_OUTPUT_SELECTION_COLLISION",
                                      "multiple original sources select the same default object")
            return
        candidates = [(source, Path(source.stem + ".o"), None) for source in assembly]
    for source, path, argv_index in candidates:
        source = Path(os.path.abspath(Path(cwd) / source))
        path = Path(os.path.abspath(Path(cwd) / path))
        row = {"selector": {"schema": "ocore-original-assembly-object-selector-v1",
                            "original_event_id": record["original_event_id"],
                            "source_path": str(source), "output_path": str(path),
                            "naming_profile": selection["profile"],
                            "explicit_output_argv_index": argv_index},
               "path": str(path), "before_identity": None, "eligible": False,
               "retained": None, "fresh_named_file_after_original_action": False,
               "format_validated": False, "target_abi_profile_admitted": False,
               "producer_source_consumption_proven": False, "producer_attribution_proven": False}
        record["original_object_outputs"].append(row)
        if os.path.realpath(path) != os.path.abspath(path):
            _assembly_capture_problem(context, "OBJECT_OUTPUT_PATH_SYMLINK", path)
            continue
        if any(os.path.abspath(Path(cwd) / value) == str(path) for value in sources):
            _assembly_capture_problem(context, "OBJECT_OUTPUT_ALIASES_SOURCE", path)
            continue
        try:
            row["before_identity"] = _assembly_capture_identity(os.lstat(path))
            _assembly_capture_problem(context, "PREEXISTING_OBJECT_NOT_ATTRIBUTED", path)
        except FileNotFoundError:
            row["eligible"] = True
    selection["selected_count"] = len(record["original_object_outputs"])
    selection["selection_complete"] = (selection["selected_count"] == len(assembly)
                                        and all(row["eligible"] for row in record["original_object_outputs"]))


def _assembly_capture_only_before(session_path, event, args, inputs, cwd, kind, header_compile):
    try:
        if kind != "clang" or not _assembly_capture_required(kind, args, inputs, header_compile):
            return None
        assembly = [Path(value) for value in inputs if Path(value).suffix in ASM_SUFFIXES]
        if not assembly:
            return None
    except Exception as error:
        event["capture_errors"].append("assembly capture-only classification failed: " + str(error))
        return None
    record = {
        "schema": "ocore-original-assembly-action-capture-only-v1",
        "original_event_id": event["id"], "original_argv": list(event["argv"]),
        "expanded_argv": list(args), "cwd": str(cwd),
        "response_files": event.get("response_files", []),
        "compiler": event.get("compiler"), "frontend": event.get("frontend"),
        "declared_build_environment_subset": dict(event.get("build_environment", {})),
        "full_native_environment_captured": False, "original_command_replayed": False,
        "additional_frontend_invocations": 0, "compiler_source_consumption_proven": False,
        "include_incbin_generated_header_toolchild_closure_complete": False,
        "target_abi_profile_admitted": False, "capture_complete": False,
        "import_available": False, "admission": False, "qualification": False,
        "sources": [], "problems": [], "custody": [], "closes": [],
        "original_object_selection": {"required": False, "profile": None,
                                      "selected_count": 0, "selection_complete": False},
        "original_object_outputs": [], "original_object_bytes_retained": False,
        "original_action_terminal_known": False, "native_exit_code": None}
    event.setdefault("assembly_capture_only", []).append(record)
    context = {"record": record, "files": [], "directories": [],
               "directory": None, "directory_fd": None}
    try:
        import uuid
        session_path = Path(session_path)
        if os.path.realpath(session_path) != os.path.abspath(session_path):
            raise CaptureError("capture-only session path contains a symlink")
        root = os.open(session_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        context["directories"].append({"fd": root, "path": str(session_path),
                                      "identity": _assembly_capture_identity(os.fstat(root))})
        try:
            os.mkdir("assembly-capture-only", 0o700, dir_fd=root)
        except FileExistsError:
            pass
        common = os.open("assembly-capture-only", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                         dir_fd=root)
        common_path = session_path / "assembly-capture-only"
        context["directories"].append({"fd": common, "path": str(common_path),
                                      "identity": _assembly_capture_identity(os.fstat(common))})
        name = uuid.uuid4().hex
        os.mkdir(name, 0o700, dir_fd=common)
        directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=common)
        context["directory"], context["directory_fd"] = common_path / name, directory
        context["directories"].append({"fd": directory, "path": str(context["directory"]),
                                      "identity": _assembly_capture_identity(os.fstat(directory))})
        for row in context["directories"]:
            for status in (os.fstat(row["fd"]), os.lstat(row["path"])):
                actual = _assembly_capture_identity(status)
                if any(actual[key] != row["identity"][key] for key in ("dev", "ino", "mode", "uid", "gid")):
                    raise CaptureError("capture-only directory held/named core differs")
        os.fsync(common)
        os.fsync(root)
        positions = [i for i, value in enumerate(args) if value == "-o"]
        saves = [value for value in args if value == "-save-temps" or value.startswith("-save-temps=")]
        naming_supported = (saves == ["-save-temps=obj"] and "-c" in args and len(inputs) == 1
                            and len(positions) == 1 and positions[0] + 1 < len(args)
                            and args[positions[0] + 1] != "-"
                            and not any(value.startswith(("-dumpbase", "-dumpdir", "-auxbase"))
                                        for value in args))
        _assembly_capture_objects_before(context, args, inputs, cwd)
        output = None
        if naming_supported:
            output = Path(args[positions[0] + 1])
            if not output.is_absolute():
                output = Path(cwd) / output
            explicit_output = output
            output = output.with_suffix(".s")
        for index, source in enumerate(assembly):
            if not source.is_absolute():
                source = Path(cwd) / source
            row = {"source_path": str(source), "suffix": source.suffix,
                   "source_retention": None, "stage_candidate": None}
            record["sources"].append(row)
            try:
                row["source_retention"] = _assembly_capture_copy(
                    context, source, f"source-{index:06d}{source.suffix}", "original-source")
            except Exception as error:
                _assembly_capture_problem(context, "SOURCE_RETENTION_FAILED", error)
            if source.suffix == ".s":
                row["stage_candidate"] = {"selection": "plain-assembly-source-bytes-only",
                                          "configured_stage_output_proven": False,
                                          "include_incbin_closure_complete": False}
            elif output is None:
                row["stage_candidate"] = {"selection": "unsupported-or-ambiguous-save-temps-layout",
                                          "retained": None, "producer_attribution_proven": False}
                _assembly_capture_problem(context, "CONFIGURED_ASSEMBLY_OUTPUT_MISSING",
                    "requires one source, -c, one separate non-stdout -o and exactly -save-temps=obj; "
                    "other naming profiles are unsupported; no separate -E action is run")
            else:
                stage = {"path": str(output), "selection": "save-temps=obj-location-candidate",
                         "producer_attribution_proven": False, "retained": None}
                row["stage_candidate"] = stage
                if os.path.abspath(source) == os.path.abspath(output):
                    stage["eligible"] = False
                    _assembly_capture_problem(context, "STAGE_ALIASES_SOURCE", output)
                elif os.path.realpath(output) == os.path.realpath(explicit_output):
                    # With -o NAME.s the final object can occupy the expected
                    # saved stage path even when the driver exits successfully.
                    stage["eligible"] = False
                    _assembly_capture_problem(context, "STAGE_ALIASES_OBJECT", output)
                else:
                    try:
                        stage["before_identity"] = _assembly_capture_identity(os.lstat(output))
                        stage["eligible"] = False
                        _assembly_capture_problem(context, "PREEXISTING_STAGE_NOT_ATTRIBUTED", output)
                    except FileNotFoundError:
                        stage["before_identity"], stage["eligible"] = None, True
    except Exception as error:
        _assembly_capture_problem(context, "PRE_ACTION_RETENTION_FAILED", error)
    return context


def _assembly_capture_only_after(context, native_status, event):
    if context is None:
        return
    record = context["record"]
    record["original_action_terminal_known"] = type(native_status) is int
    record["native_exit_code"] = native_status
    try:
        if type(native_status) is not int or native_status != 0:
            _assembly_capture_problem(context, "ORIGINAL_ACTION_FAILED_OR_UNKNOWN", native_status)
        for index, row in enumerate(record["sources"]):
            stage = row["stage_candidate"]
            if stage is None or not stage.get("eligible"):
                continue
            if type(native_status) is not int:
                stage["consumption_skipped_reason"] = "ORIGINAL_ACTION_TERMINAL_UNKNOWN"
                stage["fresh_named_file_after_original_action"] = False
                _assembly_capture_problem(context, "STAGE_OUTPUT_CONSUMPTION_SKIPPED_UNKNOWN", stage["path"])
                continue
            # A driver may create or replace a link during the invocation.
            if any(os.path.realpath(obj["path"]) == os.path.realpath(stage["path"])
                   for obj in record["original_object_outputs"]):
                stage["eligible"] = False
                stage["fresh_named_file_after_original_action"] = False
                _assembly_capture_problem(context, "STAGE_ALIASES_OBJECT", stage["path"])
                continue
            try:
                stage["retained"] = _assembly_capture_copy(context, Path(stage["path"]),
                    f"stage-{index:06d}.s", "stage-output-candidate")
                stage["fresh_named_file_after_original_action"] = True
            except Exception as error:
                stage["fresh_named_file_after_original_action"] = False
                _assembly_capture_problem(context, "STAGE_RETENTION_FAILED", error)
        for index, row in enumerate(record["original_object_outputs"]):
            if type(native_status) is not int or native_status != 0:
                row["consumption_skipped_reason"] = (
                    "ORIGINAL_ACTION_TERMINAL_UNKNOWN" if type(native_status) is not int
                    else "ORIGINAL_ACTION_FAILED")
                continue
            if not row["eligible"]:
                continue
            try:
                row["retained"] = _assembly_capture_copy(
                    context, Path(row["path"]), f"object-{index:06d}.native",
                    "original-object-output-candidate")
                row["fresh_named_file_after_original_action"] = True
            except Exception as error:
                _assembly_capture_problem(context, "OBJECT_RETENTION_FAILED", error)
    except Exception as error:
        _assembly_capture_problem(context, "POST_ACTION_RETENTION_FAILED", error)
    finally:
        for item in context["files"]:
            observed = {"path": item["path"], "role": item["role"],
                        "full_hash_attempted": item["sha256"] is not None, "passed": False}
            try:
                if item["identity"] is None:
                    raise CaptureError("capture-only file baseline unavailable")
                if (_assembly_capture_identity(os.fstat(item["fd"])) != item["identity"]
                        or _assembly_capture_identity(os.lstat(item["path"])) != item["identity"]):
                    raise CaptureError("capture-only file held/named native identity changed")
                if (item["sha256"] is None
                        or _assembly_capture_hash_fd(item["fd"]) != (item["bytes"], item["sha256"])):
                    raise CaptureError("capture-only full-byte baseline unavailable or changed")
                if (_assembly_capture_identity(os.fstat(item["fd"])) != item["identity"]
                        or _assembly_capture_identity(os.lstat(item["path"])) != item["identity"]):
                    raise CaptureError("capture-only posthash native identity changed")
                observed["passed"] = True
            except Exception as error:
                observed["error"] = str(error)
                _assembly_capture_problem(context, "FILE_CUSTODY_FAILED", error)
            record["custody"].append(observed)
        for item in reversed(context["directories"]):
            try:
                for status in (os.fstat(item["fd"]), os.lstat(item["path"])):
                    actual = _assembly_capture_identity(status)
                    if any(actual[key] != item["identity"][key] for key in ("dev", "ino", "mode", "uid", "gid")):
                        raise CaptureError("capture-only directory core changed")
                os.fsync(item["fd"])
            except Exception as error:
                _assembly_capture_problem(context, "DIRECTORY_CUSTODY_FAILED", error)
        for item in [*context["files"], *reversed(context["directories"])]:
            descriptor, item["fd"] = item["fd"], None
            close = {"path": item["path"], "known": False}
            try:
                os.close(descriptor)
                close["known"] = True
            except Exception as error:
                close["error"] = str(error)
                _assembly_capture_problem(context, "CLOSE_FAILED", error)
            record["closes"].append(close)
        record["retention_passed"] = not record["problems"]
        record["original_object_bytes_retained"] = (
            record["retention_passed"] and type(native_status) is int and native_status == 0
            and record["original_object_selection"]["required"]
            and record["original_object_selection"]["selection_complete"]
            and bool(record["original_object_outputs"])
            and all(row["retained"] is not None for row in record["original_object_outputs"]))
        record["capture_complete"], record["admission"] = False, False
        for problem in record["problems"]:
            event["capture_errors"].append("assembly capture-only " + problem["code"] + ": " + problem["detail"])


# Distinct captured representation; no NativeModule, ABI or Rust admission token.
def identity_assembly_policy(recipe, registry=None):
    value = recipe.get("toolchain", {}).get("clang_assembly_capture")
    if value is None:
        return None
    keys = {"schema", "policy", "compiler", "target_triple", "march", "mabi", "elf_flags", "source_files"}
    if (not isinstance(value, dict) or set(value) != keys
            or value["schema"] != "ocore-clang-identity-assembly-policy-v1"
            or value["policy"] != IDENTITY_ASSEMBLY_POLICY):
        raise CaptureError("identity assembly requires its exact versioned policy")
    contract = registered_producer("clang", registry=registry)["capture"]["policies"].get(IDENTITY_ASSEMBLY_POLICY)
    if (not isinstance(contract, dict) or contract.get("format") != IDENTITY_ASSEMBLY_FORMAT
            or contract.get("frontend_replay") is not False or contract.get("import_available") is not False):
        raise CaptureError("identity assembly capture policy is not registered")
    if (not isinstance(value["target_triple"], str) or not re.fullmatch(r"riscv64-[A-Za-z0-9_.-]+", value["target_triple"])
            or not isinstance(value["march"], str) or not re.fullmatch(r"rv64[a-z0-9_]+", value["march"])
            or value["mabi"] not in {"lp64", "lp64d"} or type(value["elf_flags"]) is not int
            or value["elf_flags"] not in {0, 1, 4, 5}
            or value["elf_flags"] & 6 != (4 if value["mabi"] == "lp64d" else 0)):
        raise CaptureError("identity assembly requires an explicit RV64 target/object profile")
    compiler = value["compiler"]
    if not isinstance(compiler, dict) or set(compiler) != {"path", "invoked_path", "bytes", "sha256"}:
        raise CaptureError("identity assembly requires exact physical/invoked compiler pins")
    _identity_pin(compiler)
    if not isinstance(compiler["invoked_path"], str) or not Path(compiler["invoked_path"]).is_absolute():
        raise CaptureError("identity assembly compiler invocation must be absolute")
    sources, seen = value["source_files"], set()
    if not isinstance(sources, list) or not sources:
        raise CaptureError("identity assembly requires immutable original .s file pins")
    for source in sources:
        if not isinstance(source, dict) or set(source) != {"path", "bytes", "sha256"}:
            raise CaptureError("invalid original .s pin")
        path = source["path"]
        if (not isinstance(path, str) or not path or "\0" in path or Path(path).is_absolute()
                or any(part in {".", "..", ""} for part in path.split("/"))
                or Path(path).as_posix() != path or Path(path).suffix != ".s" or path in seen
                or type(source["bytes"]) is not int or source["bytes"] <= 0
                or not isinstance(source["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", source["sha256"])):
            raise CaptureError("original .s pins must be unique relative files with exact bytes/hash")
        seen.add(path)
    return value


def _identity_pin(record):
    if (not isinstance(record, dict) or not isinstance(record.get("path"), str)
            or "\0" in record["path"] or not Path(record["path"]).is_absolute()
            or type(record.get("bytes")) is not int or record["bytes"] <= 0
            or not isinstance(record.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])):
        raise CaptureError("invalid identity assembly consumed-file pin")
    return {key: record[key] for key in ("path", "bytes", "sha256")}


def _identity_consumed(record):
    """Return the SAME bytes hashed and decoded under one held regular-file FD."""
    expected = _identity_pin(record)
    path = Path(expected["path"])
    if str(path.resolve()) != str(path):
        raise CaptureError("identity assembly input is a path alias")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise CaptureError("identity assembly requires a single-link regular input")
        native, chunks = _assembly_capture_identity(before), []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        if ({"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} != expected
                or _assembly_capture_identity(os.fstat(descriptor)) != native
                or _assembly_capture_identity(os.lstat(path)) != native):
            raise CaptureError("identity assembly consumed bytes/native identity differ or changed")
        return raw, native
    finally:
        os.close(descriptor)


def _identity_source(raw, forbidden_directives=None, *, hash_comments=True):
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CaptureError("identity assembly source is not UTF-8") from error
    if "\x00" in text:
        raise CaptureError("identity assembly source contains NUL")
    statements, current = [], []
    index, quoted, block = 0, False, False
    while index < len(text):
        value = text[index]
        if block:
            if text.startswith("*/", index):
                block = False
                current.append(" ")
                index += 2
            else:
                index += 1
            continue
        if quoted:
            current.append(value)
            if value == "\\":
                if index + 1 >= len(text):
                    raise CaptureError("identity assembly has unfinished string escape")
                current.append(text[index + 1])
                index += 2
                continue
            if value == '"':
                quoted = False
            index += 1
            continue
        if text.startswith("/*", index):
            block = True
            index += 2
            continue
        if hash_comments and value == "#":
            while index < len(text) and text[index] != "\n":
                index += 1
            continue
        if value == '"':
            quoted = True
            current.append(value)
        elif value == "\\":
            raise CaptureError("identity assembly has unsupported outside-string escape")
        elif value in ";\n":
            statements.append("".join(current).strip())
            current = []
        else:
            current.append(value)
        index += 1
    if quoted or block:
        raise CaptureError("identity assembly has unfinished string/comment")
    statements.append("".join(current).strip())

    def label_end(statement):
        if not statement.startswith('"'):
            match = re.match(r"(?:[A-Za-z_.$][A-Za-z0-9_.$]*|[0-9]+\$?)\s*:", statement)
            return None if match is None else match.end()
        offset = 1
        while offset < len(statement):
            if statement[offset] == "\\":
                offset += 2
                continue
            if statement[offset] == '"':
                offset += 1
                while offset < len(statement) and statement[offset].isspace():
                    offset += 1
                return offset + 1 if offset < len(statement) and statement[offset] == ":" else None
            offset += 1
        raise CaptureError("identity assembly has unfinished quoted label")

    forbidden = ({"include", "incbin", "macro", "endm", "rept", "irp", "irpc", "endr",
                  "altmacro", "noaltmacro", "else", "elseif", "endif"}
                 if forbidden_directives is None else set(forbidden_directives))
    conditionals = forbidden_directives is None
    for statement in statements:
        while statement:
            end = label_end(statement)
            if end is None:
                break
            statement = statement[end:].lstrip()
        directive = re.match(r"\.([A-Za-z_][A-Za-z0-9_]*)\b", statement)
        if directive is not None:
            name = directive.group(1).lower()
            if name in forbidden or (conditionals and name.startswith("if")):
                raise CaptureError("identity assembly has unsupported source dependency/generation directive: ." + name)


def _identity_elf(raw, profile):
    """ELF envelope only; original object semantics/ABI remain separate."""
    if len(raw) < 64 or raw[:7] != b"\x7fELF\x02\x01\x01" or raw[7] not in {0, 3} or raw[8] != 0:
        raise CaptureError("identity assembly requires ELF64 little-endian output")
    def number(offset, width):
        if offset < 0 or width > len(raw) - offset:
            raise CaptureError("ELF field outside consumed bytes")
        return int.from_bytes(raw[offset:offset + width], "little")
    if number(16, 2) != 1 or number(18, 2) != 243 or number(20, 4) != 1 or number(52, 2) != 64:
        raise CaptureError("identity assembly requires ELF64 RV64 ET_REL headers")
    flags = number(48, 4)
    if flags != profile["elf_flags"]:
        raise CaptureError("original object flags differ from held target/float profile")
    if number(32, 8) or number(54, 2) or number(56, 2):
        raise CaptureError("ET_REL program headers are unsupported")
    offset, size, count, names = number(40, 8), number(58, 2), number(60, 2), number(62, 2)
    if size != 64 or not count or not 0 < names < count or offset < 64 or offset > len(raw) or count > (len(raw) - offset) // size:
        raise CaptureError("ELF section table absent/extended/out of bounds")
    sections = []
    for index in range(count):
        base = offset + index * size
        row = {"name": number(base, 4), "type": number(base + 4, 4), "offset": number(base + 24, 8),
               "bytes": number(base + 32, 8), "link": number(base + 40, 4), "align": number(base + 48, 8)}
        if row["type"] != 8 and (row["offset"] > len(raw) or row["bytes"] > len(raw) - row["offset"]):
            raise CaptureError("ELF section outside consumed object")
        if row["link"] >= count or row["align"] and row["align"] & (row["align"] - 1):
            raise CaptureError("ELF section link/alignment invalid")
        sections.append(row)
    names_row = sections[names]
    if names_row["type"] != 3 or not names_row["bytes"]:
        raise CaptureError("ELF section-name table invalid")
    table = raw[names_row["offset"]:names_row["offset"] + names_row["bytes"]]
    if table[0] != 0 or any(row["name"] >= len(table) or b"\0" not in table[row["name"]:] for row in sections):
        raise CaptureError("ELF section name outside consumed table")
    return {"format": "elf64-le-rel-rv64-envelope-v1", "machine": 243, "flags": flags,
            "section_count": count, "object_semantics_verified": False}


def _identity_command(args, cwd, inputs, profile):
    modes, outputs = _assembly_capture_object_options(args)
    if modes != {"-c"} or len(inputs) != 1 or inputs[0].suffix != ".s":
        raise CaptureError("identity assembly requires one original lower-case .s object compile")
    language, positional, targets, arches, abis = None, [], [], [], []
    index, after_separator, no_default_config = 0, False, False
    forbidden = {"-Xclang", "-Xpreprocessor", "-Xlinker", "-mllvm", "-B", "-resource-dir",
                 "-gcc-toolchain", "--gcc-toolchain", "--gcc-install-dir", "-m32", "-m64",
                 "-msoft-float", "-mhard-float", "-include", "-imacros", "-include-pch", "-include-pth",
                 "--config", "--config-user-dir", "--config-system-dir", "-fno-integrated-as",
                 "-no-integrated-as", "-cc1", "-cc1as", "-save-temps", "-MF", "-MJ",
                 "-dependency-file", "-serialize-diagnostics", "-mcpu", "-mtune"}
    while index < len(args):
        value = args[index]
        if value == "--" and not after_separator:
            after_separator = True
            index += 1
            continue
        if not after_separator:
            if (value in forbidden or (value.startswith("-B") and len(value) > 2)
                    or any(value.startswith(option + "=") for option in forbidden)):
                raise CaptureError("identity assembly driver/preprocessor/ABI/secondary-output overrides are unsupported")
            if value.startswith("@"):
                raise CaptureError("identity assembly does not admit response-file reopening")
            if value == "--no-default-config":
                no_default_config = True
            if value == "-x":
                if index + 1 >= len(args):
                    raise CaptureError("missing effective language operand")
                language = None if args[index + 1] == "none" else args[index + 1]
                index += 2
                continue
            if value.startswith("-x") and len(value) > 2:
                language = None if value[2:] == "none" else value[2:]
                index += 1
                continue
            if value in {"-target", "--target"}:
                if index + 1 >= len(args):
                    raise CaptureError("missing explicit target operand")
                targets.append(args[index + 1])
                index += 2
                continue
            if value.startswith(("--target=", "-target=")):
                targets.append(value.split("=", 1)[1])
            elif value.startswith("-march="):
                arches.append(value.split("=", 1)[1])
            elif value.startswith("-mabi="):
                abis.append(value.split("=", 1)[1])
            elif value in PAIR_OPTIONS:
                if index + 1 >= len(args):
                    raise CaptureError("missing paired original-driver operand: " + value)
                index += 2
                continue
            elif not value.startswith("-"):
                path = Path(value)
                path = Path(os.path.abspath(path if path.is_absolute() else cwd / path))
                effective = language or ("assembler" if path.suffix == ".s" else "assembler-with-cpp" if path.suffix == ".S" else None)
                positional.append((path, effective))
        else:
            path = Path(value)
            path = Path(os.path.abspath(path if path.is_absolute() else cwd / path))
            effective = language or ("assembler" if path.suffix == ".s" else "assembler-with-cpp" if path.suffix == ".S" else None)
            positional.append((path, effective))
        index += 1
    if (len(positional) != 1 or positional[0][0] != inputs[0]
            or str(positional[0][0].resolve()) != str(positional[0][0]) or positional[0][1] != "assembler"):
        raise CaptureError("actual original effective input is not identity-mapped assembler-only .s")
    if (not targets or targets[-1] != profile["target_triple"] or not arches or arches[-1] != profile["march"]
            or not abis or abis[-1] != profile["mabi"]):
        raise CaptureError("actual original target/march/mabi differ from held profile")
    if not no_default_config:
        raise CaptureError("identity assembly requires explicit --no-default-config")
    if outputs:
        if len(outputs) != 1 or outputs[0][1] == "-":
            raise CaptureError("identity assembly original output is ambiguous")
        output = Path(os.path.abspath(cwd / outputs[0][1]))
    else:
        output = Path(os.path.abspath(cwd / (inputs[0].stem + ".o")))
    return {"source_path": str(inputs[0]), "output_path": str(output), "effective_language": "assembler",
            "target_triple": targets[-1], "march": arches[-1], "mabi": abis[-1]}


def _identity_before(session, event, args, inputs, cwd, environment):
    policy = identity_assembly_policy(session["recipe"])
    if policy is None or not any(path.suffix in ASM_SUFFIXES for path in inputs):
        return None
    record = {"schema": "ocore-identity-assembly-action-observation-v1",
              "policy_sha256": hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
              "selection": None, "compiler_guard": {}, "execution": {}, "issues": [],
              "driver_override_names": sorted(name for name in environment if name.startswith(("CCC_", "CLANG_CONFIG_"))),
              "source_consumption_proven": False, "producer_attribution_proven": False,
              "target_abi_profile_admitted": False, "admission": False}
    context = {"record": record, "compiler_fd": None, "compiler_native": None, "policy": policy}
    event["clang_identity_assembly_capture"] = record
    try:
        record["selection"] = _identity_command(args, cwd, inputs, policy)
        if record["driver_override_names"]:
            raise CaptureError("identity assembly refuses actual passed driver/config override variables")
        compiler = policy["compiler"]
        if (event.get("compiler") != compiler["invoked_path"] or not isinstance(event.get("frontend"), dict)
                or event["frontend"].get("invoked_path") != compiler["invoked_path"]
                or _identity_pin(event["frontend"]) != _identity_pin(compiler)
                or str(Path(compiler["invoked_path"]).resolve()) != compiler["path"]):
            raise CaptureError("actual original compiler differs from held invocation/image pin")
        _, native = _identity_consumed(compiler)
        descriptor = os.open(compiler["path"], os.O_RDONLY | os.O_NOFOLLOW)
        context["compiler_fd"] = descriptor
        context["compiler_native"] = _assembly_capture_identity(os.fstat(descriptor))
        if context["compiler_native"] != native or _assembly_capture_hash_fd(descriptor) != (compiler["bytes"], compiler["sha256"]):
            raise CaptureError("compiler changed before its held execution interval")
        record["compiler_guard"]["before"] = {"pin": _identity_pin(compiler), "native": native}
    except (CaptureError, OSError, KeyError, TypeError, ValueError) as error:
        record["issues"].append("before original action: " + str(error))
    return context


def _identity_run(context, argv, environment, stdin_bytes):
    record, execution = context["record"], context["record"]["execution"]
    execution.update(attempt_entered=True, completion_known=False, reaped=False, pid=None, image=None,
                     dispatch_state="constructor_entered_no_handle_unknown")
    try:
        child = subprocess.Popen(argv, env=environment, stdin=subprocess.PIPE if stdin_bytes is not None else None)
    except BaseException:
        # Constructor entry can already have had effects. No not-dispatched claim.
        raise
    execution["pid"] = child.pid
    execution["dispatch_state"] = "child_handle_returned_completion_unknown"
    try:
        descriptor = os.open(f"/proc/{child.pid}/exe", os.O_RDONLY)
        try:
            native = _assembly_capture_identity(os.fstat(descriptor))
            observed = _assembly_capture_hash_fd(descriptor)
            compiler = context["policy"]["compiler"]
            if (native != context["compiler_native"] or observed != (compiler["bytes"], compiler["sha256"])
                    or _assembly_capture_identity(os.fstat(descriptor)) != native):
                raise CaptureError("genuine launched image differs from held compiler")
            execution["image"] = {"pin": _identity_pin(compiler), "native": native,
                                  "observation": "held-proc-exe-before-original-child-wait"}
        finally:
            os.close(descriptor)
    except (CaptureError, OSError, KeyError, TypeError, ValueError) as error:
        record["issues"].append("actual launched image unavailable/different: " + str(error))
    try:
        child.communicate(input=stdin_bytes)
    except BaseException:
        execution["dispatch_state"] = "child_handle_returned_completion_unknown"
        raise
    execution.update(completion_known=True, reaped=True, exit_code=child.returncode,
                     dispatch_state="known_reaped")
    return child.returncode


def _identity_after(context, native_status):
    if context is None:
        return
    record, descriptor = context["record"], context["compiler_fd"]
    guard = record["compiler_guard"]
    try:
        if descriptor is None:
            raise CaptureError("original compiler held descriptor unavailable")
        expected, compiler = context["compiler_native"], context["policy"]["compiler"]
        if (_assembly_capture_identity(os.fstat(descriptor)) != expected
                or _assembly_capture_identity(os.lstat(compiler["path"])) != expected
                or _assembly_capture_hash_fd(descriptor) != (compiler["bytes"], compiler["sha256"])
                or _assembly_capture_identity(os.fstat(descriptor)) != expected):
            raise CaptureError("held original compiler changed across native action")
        guard["after"] = {"pin": _identity_pin(compiler), "native": expected}
    except (CaptureError, OSError, KeyError, TypeError, ValueError) as error:
        record["issues"].append("after original action: " + str(error))
    finally:
        context["compiler_fd"], guard["close_known"] = None, False
        if descriptor is not None:
            try:
                os.close(descriptor)
                guard["close_known"] = True
            except OSError as error:
                record["issues"].append("compiler close failed: " + str(error))
        record["native_status_known"] = type(native_status) is int
        record["native_exit_code"] = native_status


def _identity_record_equal(actual, expected):
    """Compare saved JSON records without Python bool/int/float coercion."""
    if type(actual) is not type(expected):
        return False
    try:
        return json.dumps(actual, sort_keys=True, separators=(",", ":"), allow_nan=False) == json.dumps(
            expected, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError):
        return False


def is_identity_assembly_unit(unit):
    return isinstance(unit, dict) and (unit.get("representation") == "configured-assembly" or "configured_assembly" in unit)


def captured_producer_unit(unit):
    return isinstance(unit, dict) and ("ir" in unit or "representation" in unit or "configured_assembly" in unit
                                     or unit.get("capture_policy") == IDENTITY_ASSEMBLY_POLICY)


def captured_unit_target(unit):
    payload = unit.get("configured_assembly" if is_identity_assembly_unit(unit) else "ir", {})
    return payload.get("target_triple") if isinstance(payload, dict) else None


def capture_report_schema(recipe):
    if isinstance(recipe, dict) and isinstance(recipe.get("toolchain"), dict) and recipe["toolchain"].get("clang_owned_cpp_assembly") is not None:
        return "ocore-runtime-capture-v2"
    return MIXED_REPORT_SCHEMA if recipe.get("toolchain", {}).get("clang_assembly_capture") is not None else REPORT_SCHEMA



def _identity_original_terminal(event):
    """Require original child and raw terminal agreement without reading files."""
    observation = event.get("clang_identity_assembly_capture")
    execution = observation.get("execution") if isinstance(observation, dict) else None
    records = event.get("assembly_capture_only")
    raw = records[0] if isinstance(records, list) and len(records) == 1 and isinstance(records[0], dict) else None
    if (not isinstance(observation, dict)
            or observation.get("schema") != "ocore-identity-assembly-action-observation-v1"
            or not isinstance(execution, dict)
            or execution.get("attempt_entered") is not True
            or execution.get("completion_known") is not True
            or execution.get("reaped") is not True
            or execution.get("dispatch_state") != "known_reaped"
            or type(execution.get("pid")) is not int or execution["pid"] <= 0
            or type(execution.get("exit_code")) is not int
            or observation.get("native_status_known") is not True
            or type(observation.get("native_exit_code")) is not int
            or type(event.get("exit_code")) is not int
            or not isinstance(raw, dict)
            or raw.get("schema") != "ocore-original-assembly-action-capture-only-v1"
            or raw.get("original_event_id") != event.get("id")
            or raw.get("original_action_terminal_known") is not True
            or type(raw.get("native_exit_code")) is not int):
        raise CaptureError("identity assembly original terminal is UNKNOWN")
    code = execution["exit_code"]
    if (observation["native_exit_code"] != code or event["exit_code"] != code
            or raw["native_exit_code"] != code):
        raise CaptureError("identity assembly original terminal observations differ; terminal is UNKNOWN")
    if code != 0:
        raise CaptureError("identity assembly original action failed with known exit " + str(code))


def _identity_required_delivery_refusal(event, source, index):
    """A recorded missing delivery may only refuse; it never authorizes input."""
    rows = event.get("identity_assembly_delivery_refusals", [])
    if type(rows) is not list:
        raise CaptureError("identity assembly delivery refusal inventory is malformed")
    seen = set()
    sources = event.get("sources")
    records = event.get("assembly_capture_only")
    for row in rows:
        if (type(row) is not dict or set(row) != {"id", "source_path", "reason"}
                or type(row.get("id")) is not str or type(row.get("source_path")) is not str
                or row.get("reason") != "identity assembly ordinary required unit delivery was incomplete"
                or row["id"] in seen):
            raise CaptureError("identity assembly delivery refusal inventory is malformed or duplicate")
        seen.add(row["id"])
        prefix = str(event.get("id")) + ":"
        suffix = row["id"][len(prefix):] if row["id"].startswith(prefix) else ""
        if (not suffix.isdecimal() or str(int(suffix)) != suffix or not isinstance(sources, list)
                or int(suffix) >= len(sources) or not isinstance(sources[int(suffix)], dict)
                or sources[int(suffix)].get("path") != row["source_path"]
                or Path(row["source_path"]).suffix not in ASM_SUFFIXES):
            raise CaptureError("identity assembly delivery refusal source membership differs")
        bound = [entry for raw in records if isinstance(raw, dict)
                 and raw.get("schema") == "ocore-original-assembly-action-capture-only-v1"
                 and raw.get("original_event_id") == event.get("id")
                 and isinstance(raw.get("original_object_selection"), dict)
                 and raw["original_object_selection"].get("required") is True
                 and isinstance(raw.get("sources"), list)
                 for entry in raw["sources"] if isinstance(entry, dict)
                 and entry.get("source_path") == row["source_path"]
                 and entry.get("suffix") == Path(row["source_path"]).suffix]
        if not bound:
            raise CaptureError("identity assembly delivery refusal lacks raw required source membership")
        if row["id"] == str(event.get("id")) + ":" + str(index):
            if row["source_path"] != str(source):
                raise CaptureError("identity assembly delivery refusal source differs")
            raise CaptureError(row["reason"])


def retain_identity_assembly_refusal_units(event, session, directory):
    """Retain missing required assembly rows from original raw membership only."""
    if (event.get("kind") != "clang"
            or session.get("recipe", {}).get("toolchain", {}).get("clang_assembly_capture") is None):
        return
    records = event.get("assembly_capture_only", [])
    sources, units = event.get("sources"), event.get("units")
    if not isinstance(records, list) or not isinstance(sources, list) or not isinstance(units, list):
        raise CaptureError("identity assembly required refusal inputs are malformed")
    required = []
    for raw in records:
        if (not isinstance(raw, dict)
                or raw.get("schema") != "ocore-original-assembly-action-capture-only-v1"
                or raw.get("original_event_id") != event.get("id")):
            event["capture_errors"].append("identity assembly raw required action membership differs")
            continue
        selection = raw.get("original_object_selection")
        if not isinstance(selection, dict) or type(selection.get("required")) is not bool:
            event["capture_errors"].append("identity assembly raw required selection is malformed")
            continue
        if selection["required"] is not True:
            continue
        raw_sources = raw.get("sources")
        if not isinstance(raw_sources, list):
            event["capture_errors"].append("identity assembly raw required source inventory is malformed")
            continue
        for row in raw_sources:
            if (not isinstance(row, dict) or type(row.get("source_path")) is not str
                    or row.get("suffix") not in ASM_SUFFIXES
                    or Path(row["source_path"]).suffix != row["suffix"]):
                event["capture_errors"].append("identity assembly raw required source row is malformed")
                continue
            path = row["source_path"]
            if not any(isinstance(member, dict) and member.get("path") == path for member in sources):
                event["capture_errors"].append("identity assembly raw required source is absent from original source membership: " + path)
                continue
            required.append(path)
    if not required:
        return
    for index, source_record in enumerate(sources):
        if not isinstance(source_record, dict) or type(source_record.get("path")) is not str:
            event["capture_errors"].append("identity assembly original source membership is malformed")
            continue
        path = source_record["path"]
        count = required.count(path)
        if not count:
            continue
        if count != 1 or sum(isinstance(row, dict) and row.get("path") == path for row in sources) != 1:
            event["capture_errors"].append("identity assembly raw/original required source occurrence is ambiguous: " + path)
        identity = str(event.get("id")) + ":" + str(index)
        existing = [row for row in units if isinstance(row, dict) and row.get("id") == identity]
        if existing:
            if len(existing) != 1 or not is_identity_assembly_unit(existing[0]):
                event["capture_errors"].append("identity assembly duplicate or non-assembly required unit identity: " + identity)
            continue
        refusals = event.setdefault("identity_assembly_delivery_refusals", [])
        if type(refusals) is not list or any(isinstance(row, dict) and row.get("id") == identity for row in refusals):
            raise CaptureError("identity assembly required delivery refusal inventory is malformed or duplicate")
        refusals.append({"id": identity, "source_path": path,
                         "reason": "identity assembly ordinary required unit delivery was incomplete"})
        item = reconstruct_identity_assembly_unit(event, session, directory, Path(path), index, require_finished=False)
        if item["configured_assembly"]["capture_complete"] is not False:
            raise CaptureError("identity assembly missing ordinary delivery unexpectedly became complete")
        units.append(item)
        event["capture_errors"].extend("identity assembly " + item["id"] + ": " + reason
                                       for reason in item["configured_assembly"]["issues"])


def reconstruct_identity_assembly_unit(event, session, directory, source, index, require_finished=True):
    source = Path(source)
    payload = {"schema": "ocore-identity-assembly-capture-v1", "format": IDENTITY_ASSEMBLY_FORMAT,
               "policy_sha256": None, "target_triple": None, "profile": None, "configured": None,
               "original_object": None, "native_output": None, "original_whole_output": None, "elf": None,
               "capture_complete": False, "issues": [], "source_consumption_proven": False,
               "producer_attribution_proven": False, "target_abi_profile_admitted": False,
               "import_available": False, "admission": False, "runtime_complete": False}
    unit = {"id": f"{event.get('id', 'invalid')}:{index}", "source": {"path": str(source)},
            "kind": "clang", "producer": "clang-llvm-v1", "representation": "configured-assembly",
            "capture_policy": IDENTITY_ASSEMBLY_POLICY, "configured_assembly": payload}
    def need(condition, message):
        if not condition:
            raise CaptureError(message)
    try:
        source_members = event.get("sources")
        if (type(index) is int and isinstance(source_members, list)
                and 0 <= index < len(source_members) and isinstance(source_members[index], dict)):
            unit["source"] = source_members[index]
        _identity_original_terminal(event)
        _identity_required_delivery_refusal(event, source, index)
        policy = identity_assembly_policy(session["recipe"])
        need(policy is not None, "identity assembly lacks its selected original policy")
        profile = {key: policy[key] for key in ("target_triple", "march", "mabi", "elf_flags")}
        policy_hash = hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        payload.update(policy_sha256=policy_hash, target_triple=profile["target_triple"], profile=profile)
        need(event.get("kind") == "clang" and event.get("producer") == "clang-llvm-v1",
             "identity assembly original producer differs")
        need(type(index) is int and index == 0 and len(event["sources"]) == 1,
             "identity assembly requires the complete one-source original invocation")
        source_record = event["sources"][index]
        source_pin = _identity_pin(source_record)
        unit["source"] = source_record
        need(source_pin["path"] == str(source), "identity assembly original source member differs")
        need(type(event.get("exit_code")) is int and event["exit_code"] == 0
             and event.get("translation_required") is True, "identity assembly original action did not succeed")
        need(not require_finished or event.get("state") == "finished", "identity assembly original action is unfinished")
        cwd = Path(event["cwd"])
        root, build = Path(session["source"]["path"]), Path(session["build"])
        need(all(path.is_absolute() and path.resolve() == path for path in (cwd, root, build, source)),
             "identity assembly source/build/cwd is not an exact physical absolute path")
        args = event["argv"]
        need(isinstance(args, list) and all(isinstance(value, str) for value in args), "identity assembly argv is malformed")
        # The native driver reopens response files. This profile does not claim
        # a held interval for them or substitute an expanded invocation.
        need(not any(value.startswith("@") for value in args) and event.get("response_files") == []
             and event.get("expanded_argv") == args, "identity assembly response-file/default expansion is unsupported")
        inputs = clang_inputs(args, cwd)
        selection = _identity_command(args, cwd, inputs, policy)
        need(inputs == [source] and selection["source_path"] == str(source),
             "identity assembly effective original input differs")
        relative_source_path = source.relative_to(root).as_posix()
        held = [row for row in policy["source_files"] if row["path"] == relative_source_path]
        need(len(held) == 1, "identity assembly source is absent from its held original source selection")
        expected_source = {"path": str(source), "bytes": held[0]["bytes"], "sha256": held[0]["sha256"]}
        need(source_pin == expected_source, "identity assembly original source pin differs")
        source_raw, source_native = _identity_consumed(expected_source)
        _identity_source(source_raw)
        observation = event["clang_identity_assembly_capture"]
        need(observation.get("schema") == "ocore-identity-assembly-action-observation-v1"
             and observation.get("policy_sha256") == policy_hash and _identity_record_equal(observation.get("selection"), selection)
             and observation.get("issues") == [] and observation.get("driver_override_names") == []
             and observation.get("native_status_known") is True
             and type(observation.get("native_exit_code")) is int and observation["native_exit_code"] == 0,
             "identity assembly action/image/profile observation is incomplete")
        compiler = policy["compiler"]
        compiler_pin = _identity_pin(compiler)
        need(event.get("compiler") == compiler["invoked_path"]
             and event["frontend"].get("invoked_path") == compiler["invoked_path"]
             and _identity_pin(event["frontend"]) == compiler_pin
             and str(Path(compiler["invoked_path"]).resolve()) == compiler["path"],
             "identity assembly actual original compiler differs")
        _, compiler_native = _identity_consumed(compiler)
        guard = observation["compiler_guard"]
        expected_guard = {"pin": compiler_pin, "native": compiler_native}
        need(_identity_record_equal(guard.get("before"), expected_guard) and _identity_record_equal(guard.get("after"), expected_guard)
             and guard.get("close_known") is True, "identity assembly original compiler custody is incomplete")
        execution = observation["execution"]
        need(execution.get("attempt_entered") is True and execution.get("completion_known") is True
             and execution.get("reaped") is True and execution.get("dispatch_state") == "known_reaped"
             and type(execution.get("pid")) is int and execution["pid"] > 0
             and type(execution.get("exit_code")) is int and execution["exit_code"] == 0
             and _identity_record_equal(execution.get("image"), {"pin": compiler_pin, "native": compiler_native,
                    "observation": "held-proc-exe-before-original-child-wait"}),
             "identity assembly actual launched image/terminal is incomplete")
        records = event["assembly_capture_only"]
        need(isinstance(records, list) and len(records) == 1, "identity assembly raw original action is not unique")
        raw = records[0]
        need(raw.get("schema") == "ocore-original-assembly-action-capture-only-v1"
             and raw.get("original_event_id") == event["id"] and raw.get("original_argv") == args
             and raw.get("expanded_argv") == args and raw.get("cwd") == str(cwd)
             and raw.get("response_files") == [] and raw.get("compiler") == event["compiler"]
             and raw.get("frontend") == event["frontend"] and raw.get("problems") == []
             and raw.get("retention_passed") is True and raw.get("original_object_bytes_retained") is True
             and raw.get("original_action_terminal_known") is True and type(raw.get("native_exit_code")) is int
             and raw["native_exit_code"] == 0 and raw.get("capture_complete") is False and raw.get("admission") is False,
             "identity assembly raw original-action retention differs or failed")
        need(len(raw["sources"]) == 1 and len(raw["original_object_outputs"]) == 1,
             "identity assembly required original source/output membership differs")
        source_row, output_row = raw["sources"][0], raw["original_object_outputs"][0]
        need(source_row["source_path"] == str(source) and source_row["suffix"] == ".s"
             and _identity_record_equal(source_row["stage_candidate"], {"selection": "plain-assembly-source-bytes-only",
                 "configured_stage_output_proven": False, "include_incbin_closure_complete": False}),
             "identity assembly raw source/stage is not the original plain .s")
        object_options = _assembly_capture_object_options(args)[1]
        naming = "separate-explicit-output-v1" if object_options else "per-source-default-object-v1"
        output_path = Path(selection["output_path"])
        relative_output_path = output_path.relative_to(build).as_posix()
        need(output_row["path"] == str(output_path) and output_row.get("before_identity") is None
             and output_row.get("eligible") is True and output_row.get("fresh_named_file_after_original_action") is True
             and _identity_record_equal(output_row.get("selector"), {"schema": "ocore-original-assembly-object-selector-v1",
                 "original_event_id": event["id"], "source_path": str(source), "output_path": str(output_path),
                 "naming_profile": naming, "explicit_output_argv_index": object_options[0][0] if object_options else None}),
             "identity assembly original output selector/freshness differs")
        selected = raw["original_object_selection"]
        need(selected.get("required") is True and selected.get("profile") == naming
             and type(selected.get("selected_count")) is int and selected["selected_count"] == 1
             and selected.get("selection_complete") is True, "identity assembly original whole output selection is incomplete")
        source_copy, object_copy = source_row["source_retention"], output_row["retained"]
        need(source_copy["source_path"] == str(source)
             and type(source_copy["bytes"]) is int and source_copy["bytes"] == expected_source["bytes"] and source_copy["sha256"] == expected_source["sha256"]
             and _identity_record_equal(source_copy["identity"], source_native), "identity assembly original source retained identity differs")
        configured_pin, object_pin = _identity_pin(source_copy["retained"]), _identity_pin(object_copy["retained"])
        configured_path, object_path = Path(configured_pin["path"]), Path(object_pin["path"])
        retention_directory = configured_path.parent
        need(retention_directory.parent == Path(directory) / "assembly-capture-only"
             and re.fullmatch(r"[0-9a-f]{32}", retention_directory.name) is not None
             and object_path.parent == retention_directory and configured_path.name == "source-000000.s"
             and object_path.name == "object-000000.native", "identity assembly retained namespace membership differs")
        configured_raw, configured_native = _identity_consumed(configured_pin)
        object_raw, object_native = _identity_consumed(object_pin)
        need(configured_raw == source_raw and _identity_record_equal(configured_native, source_copy["retained"]["identity"])
             and _identity_record_equal(object_native, object_copy["retained"]["identity"]),
             "identity assembly consumed retained bytes/native identities differ")
        native_pin = {"path": str(output_path), "bytes": len(object_raw), "sha256": hashlib.sha256(object_raw).hexdigest()}
        native_raw, native_identity = _identity_consumed(native_pin)
        need(native_raw == object_raw and object_copy["source_path"] == str(output_path)
             and type(object_copy["bytes"]) is int and object_copy["bytes"] == len(object_raw) and object_copy["sha256"] == native_pin["sha256"]
             and _identity_record_equal(object_copy["identity"], native_identity), "identity assembly actual original object retained identity differs")
        outputs = event["outputs"]
        need(isinstance(outputs, list) and [_identity_pin(row) for row in outputs] == [native_pin],
             "identity assembly complete original native output membership differs")
        expected_files = {str(source): "original-source", str(configured_path): "retained-original-source",
                          str(output_path): "original-object-output-candidate", str(object_path): "retained-original-object-output-candidate"}
        custody = raw["custody"]
        need(len(custody) == len(expected_files) and len({row["path"] for row in custody}) == len(custody)
             and all(row["path"] in expected_files and row["role"] == expected_files[row["path"]]
                     and row.get("passed") is True and row.get("full_hash_attempted") is True
                     and "error" not in row for row in custody), "identity assembly full original/retained file custody differs")
        expected_closes = set(expected_files) | {str(Path(directory)), str(retention_directory.parent), str(retention_directory)}
        closes = raw["closes"]
        need(len(closes) == len(expected_closes) and {row["path"] for row in closes} == expected_closes
             and all(row.get("known") is True and "error" not in row for row in closes),
             "identity assembly held file/directory close completion differs")
        elf = _identity_elf(object_raw, profile)
        payload.update(configured=configured_pin, original_object=object_pin, native_output=native_pin, elf=elf,
                       original_whole_output={"source": relative_source_path, "output": relative_output_path,
                           "naming_profile": naming, "selector_authority_verified": False},
                       capture_complete=True)
        unit["dependencies"] = [str(source)]
    except (CaptureError, OSError, KeyError, TypeError, ValueError, IndexError, AttributeError) as error:
        payload["issues"].append(str(error))
    return unit


def verify_identity_assembly_unit(event, session, directory, unit):
    sources = event.get("sources", [])
    matches = [(index, row) for index, row in enumerate(sources)
               if unit.get("id") == f"{event.get('id')}:{index}"]
    if len(matches) != 1:
        raise CaptureError("identity assembly unit does not have one exact original source member")
    index, source = matches[0]
    expected = reconstruct_identity_assembly_unit(event, session, directory, Path(source["path"]), index)
    if not _identity_record_equal(expected, unit) or expected["configured_assembly"]["capture_complete"] is not True:
        raise CaptureError("identity assembly independent reconstruction differs or is incomplete")
    return {"schema": "ocore-identity-assembly-capture-verification-v1", "capture_verified": True,
            "unit_id": unit["id"], "policy_sha256": expected["configured_assembly"]["policy_sha256"],
            "source_consumption_proven": False, "producer_attribution_proven": False,
            "target_abi_profile_admitted": False, "import_available": False, "admission": False, "runtime_complete": False}


def _owned_cpp_hash(raw):
    import hashlib
    return hashlib.sha256(raw).hexdigest()


def _owned_cpp_native(info):
    return {'device': info.st_dev, 'inode': info.st_ino, 'mode': info.st_mode,
            'uid': info.st_uid, 'gid': info.st_gid, 'nlink': info.st_nlink,
            'bytes': info.st_size, 'mtime_ns': info.st_mtime_ns,
            'ctime_ns': info.st_ctime_ns}


def _owned_cpp_expected(pin):
    import re
    if not isinstance(pin, dict) or set(pin) != {'path', 'bytes', 'sha256'}:
        raise RuntimeError('invalid owned CPP pin shape')
    if not isinstance(pin['path'], str) or not pin['path'] or type(pin['bytes']) is not int or pin['bytes'] < 0:
        raise RuntimeError('invalid owned CPP path/length')
    if not isinstance(pin['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', pin['sha256']):
        raise RuntimeError('invalid owned CPP digest')
    return pin


def _owned_cpp_pin(path):
    import stat
    path = Path(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise RuntimeError('owned CPP operand is not physical regular')
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': _owned_cpp_hash(raw)}


def _owned_cpp_fd_bytes(fd):
    import os
    os.lseek(fd, 0, os.SEEK_SET)
    chunks = []
    while True:
        raw = os.read(fd, 1048576)
        if not raw:
            return b''.join(chunks)
        chunks.append(raw)


def _owned_cpp_blob(root, raw):
    import os
    root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError('owned CPP blob root is not physical')
    path = root / _owned_cpp_hash(raw)
    try:
        with path.open('xb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    except FileExistsError:
        if path.is_symlink() or path.read_bytes() != raw:
            raise RuntimeError('owned CPP blob conflict')
    return _owned_cpp_pin(path)


def _owned_cpp_root(value):
    import stat
    path = Path(value)
    info = path.lstat()
    if stat.S_ISREG(info.st_mode):
        return path.resolve(strict=True).parent
    if stat.S_ISDIR(info.st_mode):
        return path.resolve(strict=True)
    raise RuntimeError('owned CPP session is not physical file/directory')


OWNED_CPP_POLICY = 'clang-owned-cpp-assembly-v1'
OWNED_CPP_FORMAT = 'configured-assembly-preprocessed-source-v1'


# These are exact original driver selections for the saved-stage diagnostic.
# Do not invent an explicit ABI or architecture option for a target where
# Clang selected it implicitly. Target admission remains separate.
_OWNED_CPP_SAVED_FLAGS = {
    'aarch64-unknown-linux-musl': (),
    'i686-unknown-linux-musl': ('-march=i686', '-mtune=generic'),
    'armv7-unknown-linux-musleabihf': ('-march=armv7-a', '-marm', '-mfpu=vfpv3-d16', '-mfloat-abi=hard'),
}


def _owned_cpp_saved_flags(policy):
    target = policy.get('target_triple')
    if not isinstance(target, str) or target not in _OWNED_CPP_SAVED_FLAGS:
        raise RuntimeError('unsupported saved CPP target')
    expected = ['--target=' + target, *_OWNED_CPP_SAVED_FLAGS[target]]
    if policy.get('saved_target_flags') != expected:
        raise RuntimeError('saved CPP policy target flags differ')
    return expected


def owned_cpp_policy(recipe, registry=None):
    import re
    toolchain = recipe.get('toolchain') if isinstance(recipe, dict) else None
    policy = toolchain.get('clang_owned_cpp_assembly') if isinstance(toolchain, dict) else None
    if policy is None:
        return None
    if toolchain.get('clang_assembly_capture') is not None:
        raise RuntimeError('owned CPP and identity assembly capture cannot both be selected')
    keys = {'schema', 'policy', 'compiler', 'source_root', 'target_triple', 'source_files', 'input_files'}
    saved_target = isinstance(policy, dict) and 'saved_target_flags' in policy
    keys.update({'saved_target_flags'} if saved_target else {'march', 'mabi'})
    if not isinstance(policy, dict) or set(policy) != keys or policy['schema'] != 'ocore-clang-owned-cpp-assembly-policy-v1' or policy['policy'] != OWNED_CPP_POLICY:
        raise RuntimeError('unsupported owned CPP policy')
    selected = registered_producer('clang', registry=registry)['capture']['policies'].get(OWNED_CPP_POLICY)
    if not _identity_record_equal(selected, {'format': OWNED_CPP_FORMAT, 'frontend_replay': True, 'import_available': False}):
        raise RuntimeError('owned CPP registry policy differs')
    root = Path(policy['source_root'])
    if not root.is_absolute() or root.is_symlink() or not root.is_dir() or root.resolve(strict=True) != root:
        raise RuntimeError('owned CPP source root is not physical')
    if saved_target:
        _owned_cpp_saved_flags(policy)
    else:
        if not isinstance(policy['target_triple'], str) or not re.fullmatch(r'riscv64[^ /]*', policy['target_triple']):
            raise RuntimeError('owned CPP first profile requires original RV64 target')
        if not isinstance(policy['march'], str) or not re.fullmatch(r'rv64[a-z0-9_]+', policy['march']) or policy['mabi'] not in ('lp64', 'lp64d'):
            raise RuntimeError('unsupported owned CPP ISA/ABI profile')
    compiler = policy['compiler']
    if not isinstance(compiler, dict) or set(compiler) != {'path', 'invoked_path', 'bytes', 'sha256'}:
        raise RuntimeError('invalid owned CPP compiler selection')
    _owned_cpp_expected({key: compiler[key] for key in ('path', 'bytes', 'sha256')})
    if not Path(compiler['path']).is_absolute() or not Path(compiler['invoked_path']).is_absolute() or Path(compiler['invoked_path']).resolve(strict=True) != Path(compiler['path']):
        raise RuntimeError('owned CPP compiler alias differs')
    seen = set()
    if not isinstance(policy['source_files'], list) or not policy['source_files'] or not isinstance(policy['input_files'], list):
        raise RuntimeError('owned CPP source/include selection absent')
    for pin in policy['source_files']:
        _owned_cpp_expected(pin)
        path = Path(pin['path'])
        if path.is_absolute() or '..' in path.parts or path.suffix != '.S' or pin['path'] in seen:
            raise RuntimeError('invalid/duplicate original CPP source')
        seen.add(pin['path'])
    for pin in policy['input_files']:
        _owned_cpp_expected(pin)
        if not Path(pin['path']).is_absolute() or pin['path'] in seen:
            raise RuntimeError('invalid/duplicate original CPP closure input')
        seen.add(pin['path'])
    return policy


def _registered_assembly_report_policy(recipe, registry=None):
    original = identity_assembly_policy(recipe, registry)
    return original if original is not None else owned_cpp_policy(recipe, registry)


def _owned_cpp_arguments(args, source, directory, policy, dependency):
    if not isinstance(args, list) or any(not isinstance(arg, str) for arg in args):
        raise RuntimeError('owned CPP original argv is not a string array')
    cwd = Path(directory).resolve(strict=True)
    selected = Path(source)
    if not selected.is_absolute():
        selected = cwd / selected
    selected = selected.resolve(strict=True)
    output = []
    dispositions = []
    seen_source = seen_compile = seen_output = 0
    # Separate, opt-in dual observation. Only an actual driver flag can
    # request a saved stage. Never use a token swallowed by a paired option.
    saved = '-save-temps=obj' in args
    saved_flags = _owned_cpp_saved_flags(policy) if 'saved_target_flags' in policy else []
    parsed_flags = []
    if saved_flags and not saved:
        raise RuntimeError('saved CPP target requires -save-temps=obj')
    seen_save = seen_config = 0
    original_output = None
    profiles = {'target_triple': [], 'march': [], 'mabi': []}
    pairs = {'-I', '-D', '-U', '-isystem', '-iquote', '-idirafter',
             '-include', '-imacros', '--sysroot', '-isysroot', '-MT', '-MQ'}
    search_flags = {'-I', '-isystem', '-iquote', '-idirafter', '--sysroot', '-isysroot'}
    plain = {'-nostdinc', '-nostdinc++', '-undef', '-pthread', '-pipe',
             '-w', '-Wall', '-Wextra', '-Werror', '-g', '-g0', '-O0',
             '-O1', '-O2', '-O3', '-Os', '-Oz', '--no-default-config'}
    index = 0
    if saved:
        if saved_flags and policy['target_triple'] in ('aarch64-unknown-linux-musl', 'armv7-unknown-linux-musleabihf'):
            plain.add('-fno-stack-protector')
        # Exact side-effect-free driver options observed in static
        # builds. Keep all of them on the new action, including -fPIC.
        plain.update({
            '-Qunused-arguments', '-fuse-ld=lld', '-std=c99', '-ffreestanding',
            '-fexcess-precision=standard', '-frounding-math', '-fno-strict-aliasing',
            '-Wa,--noexecstack', '-fno-align-functions', '-fomit-frame-pointer',
            '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
            '-ffunction-sections', '-fdata-sections', '-fPIC',
            '-Wno-pointer-to-int-cast', '-Werror=implicit-function-declaration',
            '-Werror=implicit-int', '-Werror=pointer-sign', '-Werror=pointer-arith',
            '-Werror=int-conversion', '-Werror=incompatible-pointer-types', '-Waddress',
            '-Warray-bounds', '-Wchar-subscripts', '-Wduplicate-decl-specifier',
            '-Winit-self', '-Wreturn-type', '-Wsequence-point', '-Wstrict-aliasing',
            '-Wunused-function', '-Wunused-label', '-Wunused-variable',
        })
        if any(arg in ('-MD', '-MMD', '-MP', '-MF', '-MT', '-MQ') for arg in args):
            raise RuntimeError('saved CPP forbids original dependency side files')
    if any(arg.startswith('@') for arg in args):
        raise RuntimeError('owned CPP refuses response files; their contents are not held')
    if '--no-default-config' not in args:
        raise RuntimeError('owned CPP requires --no-default-config; Clang config files are not held')
    while index < len(args):
        start = index
        arg = args[index]
        index += 1
        disposition = 'preserved-for-new-cpp'
        if arg == '--no-default-config':
            seen_config += 1
            output.append(arg)
        elif arg == '-save-temps=obj':
            seen_save += 1
            disposition = 'original-saved-stage-not-recreated-by-new-action'
        elif arg == '-c':
            seen_compile += 1
            disposition = 'original-compile-mode-replaced-in-new-action'
        elif arg == '-o':
            if index == len(args) or not args[index] or args[index] == '-':
                raise RuntimeError('owned CPP original output is absent/stdout')
            original_output = Path(args[index])
            index += 1
            seen_output += 1
            disposition = 'original-object-output-not-used-by-new-action'
        elif arg in ('-MD', '-MMD', '-MP'):
            disposition = 'original-dependency-mode-replaced-in-new-action'
        elif arg == '-MF':
            if index == len(args) or not args[index] or args[index] == '-':
                raise RuntimeError('owned CPP original dependency output invalid')
            index += 1
            disposition = 'original-dependency-output-not-used-by-new-action'
        elif arg in saved_flags:
            parsed_flags.append(arg)
            output.append(arg)
        elif arg in ('--target', '-target', '-march', '-mabi'):
            if index == len(args) or not args[index]:
                raise RuntimeError('owned CPP target operand absent')
            value = args[index]
            index += 1
            key = {'--target': 'target_triple', '-target': 'target_triple',
                   '-march': 'march', '-mabi': 'mabi'}[arg]
            profiles[key].append(value)
            output.extend((arg, value))
        elif arg.startswith(('--target=', '-target=', '-march=', '-mabi=')):
            name, value = arg.split('=', 1)
            if not value:
                raise RuntimeError('owned CPP target value absent')
            key = {'--target': 'target_triple', '-target': 'target_triple',
                   '-march': 'march', '-mabi': 'mabi'}[name]
            profiles[key].append(value)
            output.append(arg)
        elif arg == '-x':
            if index == len(args) or args[index] != 'assembler-with-cpp':
                raise RuntimeError('owned CPP requires original assembler-with-cpp')
            output.extend((arg, args[index]))
            index += 1
        elif arg in pairs:
            if index == len(args) or not args[index]:
                raise RuntimeError('owned CPP original flag operand absent')
            value = args[index]
            index += 1
            if arg in ('-include', '-imacros') and value == '-':
                raise RuntimeError('owned CPP cannot consume an unheld stdin include')
            if arg in search_flags:
                _owned_cpp_physical_directory(cwd, value)
            output.extend((arg, value))
        elif (arg.startswith(('-I', '-D', '-U')) and len(arg) > 2):
            if arg.startswith('-I'):
                _owned_cpp_physical_directory(cwd, arg[2:])
            output.append(arg)
        elif arg.startswith('--sysroot=') and len(arg) > len('--sysroot='):
            _owned_cpp_physical_directory(cwd, arg[len('--sysroot='):])
            output.append(arg)
        elif arg in plain:
            output.append(arg)
        elif not arg.startswith('-') and arg:
            candidate = Path(arg)
            if not candidate.is_absolute():
                candidate = cwd / candidate
            if candidate.resolve(strict=True) != selected:
                raise RuntimeError('owned CPP has another positional input')
            seen_source += 1
            output.append(arg)
        else:
            raise RuntimeError('unsupported original flag in owned CPP action: ' + arg)
        dispositions.append({'index': start, 'argv': args[start:index],
                             'disposition': disposition})
    if (seen_source, seen_compile, seen_output) != (1, 1, 1):
        raise RuntimeError('owned CPP requires one original source/-c/-o')
    if saved:
        save_flags = [arg for arg in args if arg == '-save-temps' or arg.startswith('-save-temps=')]
        if (seen_save != 1 or save_flags != ['-save-temps=obj'] or
                seen_config != 1 or args.count('--no-default-config') != 1):
            raise RuntimeError('saved CPP requires a single parsed save flag and config guard')
        obj = cwd / original_output
        if (obj.suffix not in ('.o', '.lo') or obj.resolve() != obj or cwd not in obj.parents
                or obj.with_suffix('.s').resolve() != obj.with_suffix('.s')):
            raise RuntimeError('saved CPP requires distinct physical build outputs')
    if saved_flags:
        raw = [arg for arg in args if arg.startswith(('--target', '-target', '-m'))]
        if parsed_flags != saved_flags or raw != saved_flags or any(profiles.values()):
            raise RuntimeError('saved CPP original target flags differ')
    else:
        for key, values in profiles.items():
            if values != [policy[key]]:
                raise RuntimeError('owned CPP original target selection differs: ' + key)
    output.extend(('-E', '-MD', '-MF', str(dependency)))
    return output, dispositions


def _owned_cpp_physical_directory(cwd, value):
    # The child opens headers by path after the seal. A symlinked search
    # directory could be retargeted during the run while the dependency file
    # still names the held header, so every search path must be physical.
    import os
    path = value if os.path.isabs(value) else os.path.join(str(cwd), value)
    if os.path.realpath(path) != os.path.abspath(path):
        raise RuntimeError('owned CPP search directory is reached through a symlink: ' + value)


def _owned_cpp_environment(environment):
    if not isinstance(environment, dict) or any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in environment.items()):
        raise RuntimeError('owned CPP effective environment is not a string map')
    forbidden = ('CCC_OVERRIDE_OPTIONS', 'DEPENDENCIES_OUTPUT',
                 'SUNPRO_DEPENDENCIES', 'CC_PRINT_OPTIONS',
                 'CC_PRINT_OPTIONS_FILE', 'LD_PRELOAD',
                 'DYLD_INSERT_LIBRARIES', 'DYLD_FORCE_FLAT_NAMESPACE')
    if any(environment.get(key) for key in forbidden) or any(
            value and (key.startswith('LD_') or key == 'GLIBC_TUNABLES')
            for key, value in environment.items()):
        raise RuntimeError('unsupported effectful owned CPP environment option')
    return dict(environment)


# Owned CPP action: a new preprocessing child of the selected original Clang.
# Its output is never an old-assembler witness. The policy, pin, argument and
# environment helpers it uses are defined above.

_OWNED_CPP_PENDING_OWNERS = {}


def _owned_cpp_same(actual, expected, message):
    if not _identity_record_equal(actual, expected):
        raise ValueError(message)


def _owned_cpp_false_qualifications():
    return dict.fromkeys((
        "source_consumption_authority", "old_assembler_consumption", "abi",
        "provider_closure", "native_module_verified", "runtime_complete",
        "native_execution_qualified", "all_isa_qualified"), False)


def _owned_cpp_issue(owner, message):
    owner.record["issues"].append(str(message))


def _owned_cpp_park_unknown(owner, reason):
    # A numeric PID is never retried after an uncertain wait/constructor.  The
    # original owner, Child and held descriptors stay in this non-resuming slot.
    import json
    import os
    try:
        owner.pending_unknown = True
        owner.transport_known = False
        owner.record["execution"]["state"] = "pending-UNKNOWN-refused"
        _owned_cpp_issue(owner, reason)
        _OWNED_CPP_PENDING_OWNERS.setdefault(id(owner), owner)
        try:
            owner._post_inputs("pending_unknown_input_postguards")
        except BaseException as error:
            _owned_cpp_issue(owner, "pending input postguard failed: " + str(error))
        try:
            if owner.directory is not None:
                raw = json.dumps(owner.record, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False).encode("utf-8")
                path = owner.directory / "pending-unknown.json"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
                try:
                    _owned_cpp_write(fd, raw)
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except BaseException as error:
            _owned_cpp_issue(owner, "pending receipt publication failed: " + str(error))
    finally:
        # This latch is created before Popen; nobody signals it to resume the
        # pipeline.  No timeout, signal, output read or unrelated-child adoption.
        while True:
            try:
                owner.park_latch.wait()
            except BaseException:
                pass


def _owned_cpp_wait(owner):
    import os
    execution = owner.record["execution"]
    child = owner.child
    if owner.pending_unknown:
        _owned_cpp_park_unknown(owner, "attempted to resume a pending UNKNOWN owner")
    if execution["wait_status_observed"] is True:
        if (child is None or execution["reaped"] is not True or
                type(execution["exit_code"]) is not int or
                type(child.returncode) is not int or
                child.returncode != execution["exit_code"] or
                execution["state"] != "known-reaped"):
            _owned_cpp_park_unknown(owner, "inconsistent committed original wait status")
        return execution["exit_code"]
    if child is None or execution["wait_attempt_active"] is True or child.returncode is not None:
        _owned_cpp_park_unknown(owner, "original child status unavailable before exclusive wait")
    execution["state"] = "waiting-original-child"
    execution["wait_attempt_active"] = True
    try:
        observed_pid, status = os.waitpid(child.pid, 0)
    except BaseException as error:
        # Includes ECHILD and an escaping EINTR.  Either may have lost the only
        # trustworthy status; neither becomes exit 0 or another numeric-PID wait.
        _owned_cpp_park_unknown(owner, "exclusive wait status UNKNOWN: " + str(error))
    execution["wait_status"] = status
    if (observed_pid != child.pid or type(status) is not int or
            not (os.WIFEXITED(status) or os.WIFSIGNALED(status))):
        _owned_cpp_park_unknown(owner, "exclusive wait did not return the original terminal status")
    code = os.waitstatus_to_exitcode(status)
    child.returncode = code
    execution["exit_code"] = code
    execution["reaped"] = True
    execution["wait_status_observed"] = True
    execution["wait_attempt_active"] = False
    execution["state"] = "known-reaped"
    return code


def _owned_cpp_write(fd, raw):
    import os
    offset = 0
    while offset < len(raw):
        count = os.write(fd, raw[offset:])
        if count <= 0:
            raise OSError("owned CPP spool made no write progress")
        offset += count


def _owned_cpp_invoke(owner, reference_code):
    import os
    import selectors
    import signal
    import subprocess
    execution = owner.record["execution"]
    owner.record["reference_exit_code"] = reference_code if type(reference_code) is int else None
    if type(reference_code) is not int or reference_code != 0:
        _owned_cpp_issue(owner, "new CPP refused: original reference did not finish with known exit 0")
    if owner.record["issues"]:
        return
    owner._post_inputs("new_cpp_prelaunch_guards")
    if owner.record["issues"]:
        return
    if (owner.park_latch is None or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL or
            not hasattr(os, "waitpid") or not hasattr(os, "waitstatus_to_exitcode")):
        _owned_cpp_issue(owner, "exclusive original-child wait prerequisites unavailable")
        return
    execution["constructor_entered"] = True
    execution["state"] = "constructor-entered-UNKNOWN"
    try:
        owner.child = subprocess.Popen(
            [owner.program, *owner.arguments], cwd=owner.cwd, env=owner.environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as error:
        # subprocess raises OSError only when fork failed or the child's exec
        # failed and was already reaped by Popen: no child of ours remains.
        execution["state"] = "constructor-refused-no-child"
        _owned_cpp_issue(owner, "new CPP could not be started: " + str(error))
        return
    except BaseException as error:
        _owned_cpp_park_unknown(owner, "Popen entered without a returned owned handle: " + str(error))
    execution["handle_returned"] = True
    execution["pid"] = owner.child.pid
    execution["state"] = "owned-running"
    streams = {"stdout": {"bytes": 0, "eof": False},
               "stderr": {"bytes": 0, "eof": False}}
    owner.record["streams"] = streams
    selector = selectors.DefaultSelector()
    read_handles = []
    try:
        for name, pipe, spool_fd in (("stdout", owner.child.stdout, owner.output_fd),
                                     ("stderr", owner.child.stderr, owner.stderr_fd)):
            if pipe is None:
                raise RuntimeError("owned CPP did not return both original output pipes")
            read_handles.append(pipe)
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, (name, spool_fd))
        while selector.get_map():
            for key, _mask in selector.select():
                name, spool_fd = key.data
                try:
                    chunk = os.read(key.fileobj.fileno(), 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    streams[name]["eof"] = True
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                streams[name]["bytes"] += len(chunk)
                if spool_fd is not None:
                    try:
                        _owned_cpp_write(spool_fd, chunk)
                    except BaseException as error:
                        _owned_cpp_issue(owner, name + " spool refused: " + str(error))
                        # Continue draining the actual pipe without consuming the
                        # failed file as a result.  A refusal is permanent.
                        selector.modify(key.fileobj, selectors.EVENT_READ, (name, None))
    except BaseException as error:
        _owned_cpp_issue(owner, "owned CPP pipe transport refused: " + str(error))
    finally:
        selector.close()
        for pipe in read_handles:
            try:
                pipe.close()
            except BaseException as error:
                _owned_cpp_issue(owner, "owned pipe close failed: " + str(error))
        code = _owned_cpp_wait(owner)
    owner.transport_known = (execution["wait_status_observed"] is True and
                             execution["state"] == "known-reaped" and
                             not owner.record["issues"] and
                             all(row["eof"] is True for row in streams.values()))
    if code != 0:
        _owned_cpp_issue(owner, "new CPP original child exited " + str(code))


def _owned_cpp_post_inputs(owner, field):
    import os
    import stat
    rows = {}
    for row in owner.record["inputs"]:
        path = row["pin"]["path"]
        if path in rows:
            _owned_cpp_issue(owner, "duplicate held CPP input row: " + path)
        else:
            rows[path] = row
    evidence = []
    for path, fd in owner.fds:
        result = {"pin": None, "checked": False, "native_after": None,
                  "observed": None, "error": None}
        try:
            row = rows.get(path)
            if row is None:
                raise ValueError("opened input has no complete original seal")
            result["pin"] = row["pin"]
            before = os.fstat(fd)
            raw = _owned_cpp_fd_bytes(fd)
            after = os.fstat(fd)
            named = Path(path).lstat()
            result["native_after"] = _owned_cpp_native(after)
            result["observed"] = {"bytes": len(raw), "sha256": _owned_cpp_hash(raw)}
            row["native_after"] = result["native_after"]
            if not stat.S_ISREG(named.st_mode):
                raise ValueError("named input no longer denotes a regular file")
            for native in (_owned_cpp_native(before), _owned_cpp_native(after),
                           _owned_cpp_native(named)):
                _owned_cpp_same(native, row["native_before"], "held CPP input native identity changed")
            _owned_cpp_same(result["observed"],
                            {"bytes": row["pin"]["bytes"], "sha256": row["pin"]["sha256"]},
                            "held CPP input bytes changed")
            result["checked"] = True
        except BaseException as error:
            result["error"] = str(error)
            _owned_cpp_issue(owner, field + ": " + path + ": " + str(error))
        evidence.append(result)
    owner.record[field] = evidence
    alias = {"checked": False, "invoked_path": None, "physical_path": None, "error": None}
    try:
        if owner.policy is None:
            raise ValueError("original compiler policy was not sealed")
        compiler = owner.policy["compiler"]
        alias["invoked_path"] = compiler["invoked_path"]
        alias["physical_path"] = compiler["path"]
        row = rows.get(compiler["path"])
        if row is None:
            raise ValueError("original compiler descriptor was not sealed")
        invoked, physical = Path(compiler["invoked_path"]), Path(compiler["path"])
        if invoked.resolve(strict=True) != physical or not invoked.samefile(physical):
            raise ValueError("original compiler alias changed")
        _owned_cpp_same(_owned_cpp_native(physical.lstat()), row["native_before"],
                        "original compiler physical identity changed")
        alias["checked"] = True
    except BaseException as error:
        alias["error"] = str(error)
        _owned_cpp_issue(owner, field + " compiler alias: " + str(error))
    owner.record[field + "_compiler_alias"] = alias


class _OwnedCppAction:
    def __init__(self, session_path, session, event, args, sources, environment, program):
        import json
        import os
        import stat
        import threading
        import uuid
        self.child = None
        self.park_latch = threading.Event()  # Before any Popen constructor entry.
        self.pending_unknown = False
        self.transport_known = False
        self.finished = False
        self.output_fd = self.stderr_fd = None
        self.fds = []
        self.environment = {}
        self.policy = self.directory = None
        self.expected_paths = set()
        self.record = {
            "schema": "ocore-owned-cpp-action-v1", "policy": OWNED_CPP_POLICY,
            "reference_event_id": event.get("id"), "original_argv": list(args),
            "original_directory": event.get("cwd"), "directory": None,
            "spool_directory": None, "inputs": [], "closes": [], "output_closes": [],
            "issues": [], "configuration": None, "policy_sha256": None,
            "argv": [], "argument_dispositions": [], "output": None, "stderr": None,
            "dependency_file": None, "dependencies": [], "reference_exit_code": None,
            "execution": {"constructor_entered": False, "handle_returned": False,
                          "reaped": False, "pid": None, "exit_code": None,
                          "wait_status_observed": False, "wait_attempt_active": False,
                          "state": "not-dispatched"},
            "qualifications": _owned_cpp_false_qualifications()}
        event["owned_cpp_action"] = self.record
        try:
            self.policy = owned_cpp_policy(session["recipe"])
            if self.policy is None:
                raise ValueError("owned CPP policy was not independently selected")
            if len(sources) != 1:
                raise ValueError("owned CPP first profile requires exactly one original source")
            self.cwd = Path(event["cwd"]).resolve(strict=True)
            self.environment = _owned_cpp_environment(environment)
            source = Path(sources[0])
            source = (source if source.is_absolute() else self.cwd / source).resolve(strict=True)
            if source.suffix != ".S":
                raise ValueError("owned CPP profile requires original uppercase .S")
            relative = source.relative_to(Path(self.policy["source_root"])).as_posix()
            selected = [pin for pin in self.policy["source_files"] if pin["path"] == relative]
            if len(selected) != 1:
                raise ValueError("original source is missing or ambiguous in held source policy")
            compiler = self.policy["compiler"]
            if str(program) != compiler["invoked_path"] or Path(program).resolve(strict=True) != Path(compiler["path"]):
                raise ValueError("new CPP must use the actual original selected Clang driver")
            namespace = _owned_cpp_root(session_path) / "owned-cpp"
            namespace.mkdir(mode=0o700, exist_ok=True)
            if namespace.resolve(strict=True) != namespace:
                raise ValueError("owned CPP namespace is not physical")
            self.directory = namespace / uuid.uuid4().hex
            self.directory.mkdir(mode=0o700)
            dependency = self.directory / "configured.d"
            output, stderr = self.directory / "configured.s", self.directory / "stderr"
            self.arguments, dispositions = _owned_cpp_arguments(args, source, self.cwd, self.policy, dependency)
            raw_policy = json.dumps(self.policy, sort_keys=True, separators=(",", ":"),
                                    ensure_ascii=False).encode("utf-8")
            configuration = _owned_cpp_blob(namespace / "blobs", raw_policy)
            self.record.update(directory=str(self.cwd), spool_directory=str(self.directory),
                               output_path=str(output), stderr_path=str(stderr), dependency_path=str(dependency),
                               argv=[str(program), *self.arguments], argument_dispositions=dispositions,
                               configuration=configuration, policy_sha256=_owned_cpp_hash(raw_policy))
            main = dict(selected[0], path=str(source))
            expected = [("compiler", {key: compiler[key] for key in ("path", "bytes", "sha256")}),
                        ("original_source", main)]
            expected.extend(("input", pin) for pin in self.policy["input_files"])
            seen = set()
            for role, pin in expected:
                _owned_cpp_expected(pin)
                path = Path(pin["path"])
                if str(path) in seen or not path.is_absolute() or path.resolve(strict=True) != path:
                    raise ValueError("duplicate or nonphysical held original CPP input")
                seen.add(str(path))
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
                self.fds.append((str(path), fd))
                before = os.fstat(fd)
                raw = _owned_cpp_fd_bytes(fd)
                after, named = os.fstat(fd), path.lstat()
                if not stat.S_ISREG(before.st_mode):
                    raise ValueError("held original CPP input is not regular")
                _owned_cpp_same({"path": str(path), "bytes": len(raw), "sha256": _owned_cpp_hash(raw)},
                                pin, "original CPP input does not match held raw pin")
                for native in (_owned_cpp_native(after), _owned_cpp_native(named)):
                    _owned_cpp_same(native, _owned_cpp_native(before), "original CPP input changed during seal")
                retained = None if role == "compiler" else _owned_cpp_blob(namespace / "blobs", raw)
                self.record["inputs"].append({"role": role, "pin": pin,
                                              "native_before": _owned_cpp_native(before),
                                              "native_after": None, "retained": retained})
                if role != "compiler":
                    self.expected_paths.add(str(path))
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
            self.output_fd = os.open(output, flags, 0o600)
            self.stderr_fd = os.open(stderr, flags, 0o600)
            self.program = str(program)
        except BaseException as error:
            _owned_cpp_issue(self, "owned CPP preparation refused: " + str(error))

    def _post_inputs(self, field="input_postguards"):
        _owned_cpp_post_inputs(self, field)

    def finish(self, reference_code):
        if self.finished:
            return
        try:
            _owned_cpp_finish(self, reference_code)
        finally:
            self.finished = True


def _owned_cpp_snapshot_fd(fd, path):
    import os
    import stat
    before = os.fstat(fd)
    raw = _owned_cpp_fd_bytes(fd)
    after, named = os.fstat(fd), Path(path).lstat()
    if not stat.S_ISREG(before.st_mode) or not stat.S_ISREG(named.st_mode):
        raise ValueError("owned CPP result is not a regular file")
    _owned_cpp_same(_owned_cpp_native(before), _owned_cpp_native(after), "owned CPP result changed during read")
    _owned_cpp_same(_owned_cpp_native(before), _owned_cpp_native(named), "owned CPP result alias changed")
    pin = {"path": str(path), "bytes": len(raw), "sha256": _owned_cpp_hash(raw)}
    _owned_cpp_same(_owned_cpp_pin(Path(path)), pin, "owned CPP result postcheck changed bytes")
    return raw, pin


def _owned_cpp_dependency_names(raw):
    import os
    if not isinstance(raw, bytes) or not raw or b"\0" in raw or b"\r" in raw or not raw.endswith(b"\n"):
        raise ValueError("unsupported or incomplete owned CPP dependency stream")
    parts, token, side, finished = [[], []], bytearray(), 0, False
    def emit():
        if token:
            parts[side].append(bytes(token))
            token.clear()
    index = 0
    while index < len(raw):
        byte = raw[index]
        if byte == 92:
            index += 1
            if index == len(raw):
                raise ValueError("unfinished Make escape")
            escaped = raw[index]
            if escaped == 10:
                emit()
            elif escaped in (9, 32, 35, 36, 58, 92):
                token.append(escaped)
            else:
                raise ValueError("unsupported Make escape")
        elif byte == 36:
            if index + 1 >= len(raw) or raw[index + 1] != 36:
                raise ValueError("Make expansion is not an original dependency filename")
            token.append(36)
            index += 1
        elif byte == 58:
            emit()
            if side != 0 or not parts[0]:
                raise ValueError("unsupported dependency rule delimiter")
            side = 1
        elif byte in (9, 32):
            emit()
        elif byte == 10:
            emit()
            if index != len(raw) - 1:
                raise ValueError("multiple dependency rules are outside this profile")
            finished = True
        elif byte in b"#*;?[]|%=":
            raise ValueError("unsupported Make dependency operator")
        else:
            token.append(byte)
        index += 1
    if not finished or side != 1 or not parts[0] or not parts[1]:
        raise ValueError("dependency stream has no complete target/input rule")
    return [os.fsdecode(value) for value in parts[1]]


def _owned_cpp_finish(owner, reference_code):
    import os
    try:
        _owned_cpp_invoke(owner, reference_code)
        owner._post_inputs("after_cpp_input_guards")
        execution = owner.record["execution"]
        # Known nonzero status may retain stderr diagnostics.  UNKNOWN never
        # reaches this path and no UNKNOWN output file is consumed.
        if owner.transport_known and execution["state"] == "known-reaped" and owner.stderr_fd is not None:
            os.fsync(owner.stderr_fd)
            _raw, pin = _owned_cpp_snapshot_fd(owner.stderr_fd, owner.record["stderr_path"])
            if pin["bytes"] != owner.record["streams"]["stderr"]["bytes"]:
                raise ValueError("stderr spool does not contain the full observed pipe stream")
            owner.record["stderr"] = pin
        if owner.record["issues"]:
            return
        if (not owner.transport_known or execution["state"] != "known-reaped" or
                type(execution["exit_code"]) is not int or execution["exit_code"] != 0):
            raise ValueError("new CPP output has no known successful owned transport")
        dependency = Path(owner.record["dependency_path"])
        fd = os.open(dependency, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            raw, pin = _owned_cpp_snapshot_fd(fd, dependency)
        finally:
            os.close(fd)
        owner.record["dependency_file"] = pin
        names = _owned_cpp_dependency_names(raw)
        dependencies = []
        for name in names:
            path = Path(name)
            path = (path if path.is_absolute() else owner.cwd / path).resolve(strict=True)
            if str(path) not in owner.expected_paths:
                raise ValueError("actual CPP dependency was absent from preheld original closure: " + str(path))
            dependencies.append(str(path))
        mains = [row["pin"]["path"] for row in owner.record["inputs"] if row["role"] == "original_source"]
        if len(mains) != 1 or mains[0] not in dependencies:
            raise ValueError("actual CPP dependency stream omits the held original source")
        owner.record["dependencies"] = dependencies
        os.fsync(owner.output_fd)
        _raw, output = _owned_cpp_snapshot_fd(owner.output_fd, owner.record["output_path"])
        if output["bytes"] != owner.record["streams"]["stdout"]["bytes"]:
            raise ValueError("assembly spool does not contain the full observed pipe stream")
        owner.record["output"] = output
    except BaseException as error:
        _owned_cpp_issue(owner, "owned CPP finish refused: " + str(error))
    finally:
        if owner.child is not None:
            for pipe in (owner.child.stdout, owner.child.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except BaseException as error:
                        _owned_cpp_issue(owner, "final pipe close failed: " + str(error))
            _owned_cpp_wait(owner)
        elif owner.record["execution"]["constructor_entered"] is True:
            _owned_cpp_park_unknown(owner, "constructor entered but no original handle was returned")
        owner._post_inputs("input_postguards")
        for path, fd in owner.fds:
            close = {"path": path, "known": False}
            try:
                os.close(fd)
                close["known"] = True
            except BaseException as error:
                close["error"] = str(error)
                _owned_cpp_issue(owner, "held original descriptor close failed: " + str(error))
            owner.record["closes"].append(close)
        owner.fds.clear()
        for role in ("output_fd", "stderr_fd"):
            fd = getattr(owner, role)
            if fd is None:
                continue
            close = {"role": role, "known": False}
            try:
                os.close(fd)
                close["known"] = True
            except BaseException as error:
                close["error"] = str(error)
                _owned_cpp_issue(owner, "owned result descriptor close failed: " + str(error))
            owner.record["output_closes"].append(close)
            setattr(owner, role, None)
        owner.environment.clear()


def _owned_cpp_before(session_path, session, event, args, sources, environment, program):
    try:
        toolchain = session["recipe"].get("toolchain")
        if not isinstance(toolchain, dict) or toolchain.get("clang_owned_cpp_assembly") is None:
            return None
        if _owned_cpp_is_query(event):
            return None
        if not any(Path(source).suffix == ".S" for source in sources):
            return None
        if event.get("producer") != registered_producer("clang")["id"]:
            raise ValueError("owned CPP profile requires the actual original registered Clang adapter")
        return _OwnedCppAction(session_path, session, event, args, sources, environment, program)
    except BaseException as error:
        event["capture_errors"].append("owned CPP preseal refused: " + str(error))
        return None


def _owned_cpp_after(owner, reference_code):
    if owner is not None:
        owner.finish(reference_code)


def is_owned_cpp_assembly_unit(unit):
    # Classification retains failed new-policy rows too; this grants no witness.
    return isinstance(unit, dict) and unit.get("capture_policy") == OWNED_CPP_POLICY


def _owned_cpp_frame(event, session, directory, source, index, require_finished, reference_code):
    import json
    import os
    import re
    policy = owned_cpp_policy(session["recipe"])
    if policy is None or event.get("producer") != registered_producer("clang")["id"]:
        raise ValueError("not the selected original Clang CPP action")
    sources = event.get("sources")
    if type(index) is not int or index < 0 or not isinstance(sources, list) or len(sources) != 1 or index >= len(sources):
        raise ValueError("original source occurrence is missing or ambiguous")
    source_row = sources[index]
    if not isinstance(source_row, dict) or not isinstance(source_row.get("path"), str):
        raise ValueError("original source has no genuine full file record")
    cwd = Path(event["cwd"]).resolve(strict=True)
    original = Path(source_row["path"])
    original = (original if original.is_absolute() else cwd / original).resolve(strict=True)
    supplied = Path(source)
    supplied = (supplied if supplied.is_absolute() else cwd / supplied).resolve(strict=True)
    if original != supplied or original.suffix != ".S" or event.get("translation_required") is not True:
        raise ValueError("not the required original uppercase assembly occurrence")
    if require_finished is True:
        if event.get("state") != "finished":
            raise ValueError("detached reference event is not finished")
        code = event.get("exit_code")
    elif require_finished is False:
        code = reference_code
    else:
        raise ValueError("invalid reference-finality mode")
    if type(code) is not int or code != 0:
        raise ValueError("original reference outcome is not known exit 0")
    action = event.get("owned_cpp_action")
    if not isinstance(action, dict) or action.get("schema") != "ocore-owned-cpp-action-v1" or action.get("policy") != OWNED_CPP_POLICY:
        raise ValueError("original event has no owned CPP action record")
    _owned_cpp_same(action.get("issues"), [], "owned CPP action retained a refusal")
    _owned_cpp_same(action.get("reference_event_id"), event.get("id"), "CPP action belongs to another event")
    if type(action.get("reference_exit_code")) is not int or action["reference_exit_code"] != code:
        raise ValueError("CPP action reference status differs")
    execution = action.get("execution")
    if not isinstance(execution, dict) or execution.get("state") != "known-reaped":
        raise ValueError("CPP execution is not known reaped")
    for flag in ("constructor_entered", "handle_returned", "reaped", "wait_status_observed"):
        if execution.get(flag) is not True:
            raise ValueError("CPP execution lacks " + flag)
    if execution.get("wait_attempt_active") is not False:
        raise ValueError("CPP wait is still active or malformed")
    if type(execution.get("pid")) is not int or execution["pid"] <= 0:
        raise ValueError("CPP execution has no actual positive PID")
    status, exit_code = execution.get("wait_status"), execution.get("exit_code")
    if (type(status) is not int or type(exit_code) is not int or exit_code != 0 or
            not os.WIFEXITED(status) or os.waitstatus_to_exitcode(status) != 0):
        raise ValueError("CPP execution has no exact successful wait status")
    namespace = _owned_cpp_root(directory) / "owned-cpp"
    spool = Path(action.get("spool_directory", ""))
    if (not spool.is_absolute() or spool.parent != namespace or
            re.fullmatch(r"[0-9a-f]{32}", spool.name) is None or
            spool.resolve(strict=True) != spool or not spool.is_dir()):
        raise ValueError("CPP output is outside its physical owned namespace")
    compiler = policy["compiler"]
    _owned_cpp_same(event.get("compiler"), compiler["invoked_path"], "CPP uses another original compiler")
    _owned_cpp_same(action.get("original_argv"), event.get("argv"), "CPP original argv differs")
    _owned_cpp_same(action.get("original_directory"), event.get("cwd"), "CPP original cwd differs")
    _owned_cpp_same(action.get("directory"), str(cwd), "CPP effective cwd differs")
    arguments, dispositions = _owned_cpp_arguments(event["argv"], original, cwd, policy, spool / "configured.d")
    _owned_cpp_same(action.get("argv"), [compiler["invoked_path"], *arguments], "CPP derived argv differs")
    _owned_cpp_same(action.get("argument_dispositions"), dispositions, "CPP flag dispositions differ")
    raw_policy = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    configuration = {"path": str(namespace / "blobs" / _owned_cpp_hash(raw_policy)),
                     "bytes": len(raw_policy), "sha256": _owned_cpp_hash(raw_policy)}
    _owned_cpp_expected(configuration)
    _owned_cpp_same(action.get("configuration"), configuration, "CPP configuration pin differs")
    _owned_cpp_same(action.get("policy_sha256"), configuration["sha256"], "CPP policy digest differs")
    _owned_cpp_same(_owned_cpp_pin(Path(configuration["path"])), configuration, "CPP configuration bytes changed")
    relative = original.relative_to(Path(policy["source_root"])).as_posix()
    selected = [pin for pin in policy["source_files"] if pin["path"] == relative]
    if len(selected) != 1:
        raise ValueError("original source policy selection is missing or ambiguous")
    expected = [("compiler", {key: compiler[key] for key in ("path", "bytes", "sha256")}),
                ("original_source", dict(selected[0], path=str(original)))]
    expected.extend(("input", pin) for pin in policy["input_files"])
    return policy, action, spool, cwd, expected


def _owned_cpp_checked_inputs(policy, action, spool, expected):
    rows = action.get("inputs")
    if not isinstance(rows, list) or len(rows) != len(expected):
        raise ValueError("owned CPP input inventory is incomplete")
    _owned_cpp_same(action.get("qualifications"), _owned_cpp_false_qualifications(),
                    "CPP action cannot grant source/ABI/native qualification")
    seen = set()
    for row, (role, pin) in zip(rows, expected):
        _owned_cpp_expected(pin)
        if not isinstance(row, dict):
            raise ValueError("malformed CPP original input row")
        _owned_cpp_expected(row.get("pin"))
        _owned_cpp_same(row.get("role"), role, "CPP input role differs")
        _owned_cpp_same(row.get("pin"), pin, "CPP original input pin differs")
        path = Path(pin["path"])
        if pin["path"] in seen or not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError("duplicate or nonphysical CPP original input")
        seen.add(pin["path"])
        native = _owned_cpp_native(path.lstat())
        _owned_cpp_same(row.get("native_before"), native, "CPP original input native identity changed")
        _owned_cpp_same(row.get("native_after"), native, "CPP original input lacks exact postguard")
        _owned_cpp_same(_owned_cpp_pin(path), pin, "CPP original input bytes changed")
        if role == "compiler":
            if row.get("retained") is not None:
                raise ValueError("CPP compiler is not an embedded original-source buffer")
        else:
            retained = {"path": str(spool.parent / "blobs" / pin["sha256"]),
                        "bytes": pin["bytes"], "sha256": pin["sha256"]}
            _owned_cpp_expected(row.get("retained"))
            _owned_cpp_same(row["retained"], retained, "CPP retained input pin differs")
            _owned_cpp_same(_owned_cpp_pin(Path(retained["path"])), retained, "CPP retained input bytes changed")
    compiler = policy["compiler"]
    invoked, physical = Path(compiler["invoked_path"]), Path(compiler["path"])
    if invoked.resolve(strict=True) != physical or not invoked.samefile(physical):
        raise ValueError("CPP compiler alias changed")
    for phase in ("new_cpp_prelaunch_guards", "after_cpp_input_guards", "input_postguards"):
        guards = action.get(phase)
        if not isinstance(guards, list) or len(guards) != len(expected):
            raise ValueError("CPP input guard phase is missing occurrences")
        for guard, row, (_role, pin) in zip(guards, rows, expected):
            if not isinstance(guard, dict) or guard.get("checked") is not True or guard.get("error") is not None:
                raise ValueError("CPP input guard retained a refusal")
            _owned_cpp_same(guard.get("pin"), pin, "CPP guard pin differs")
            _owned_cpp_same(guard.get("native_after"), row["native_before"], "CPP guard native identity differs")
            _owned_cpp_same(guard.get("observed"), {"bytes": pin["bytes"], "sha256": pin["sha256"]},
                            "CPP guard observed bytes differ")
        alias = action.get(phase + "_compiler_alias")
        _owned_cpp_same(alias, {"checked": True, "invoked_path": compiler["invoked_path"],
                                "physical_path": compiler["path"], "error": None},
                        "CPP compiler alias guard differs")
    _owned_cpp_same(action.get("closes"), [{"path": pin["path"], "known": True} for _role, pin in expected],
                    "CPP original input descriptor closes are incomplete")
    _owned_cpp_same(action.get("output_closes"), [{"role": role, "known": True} for role in ("output_fd", "stderr_fd")],
                    "CPP result descriptor closes are incomplete")
    return rows


def _owned_cpp_source_dependencies(raw, policy):
    # ARM uses '#' for immediates. Treating one as a line comment can hide
    # another statement after a semicolon. Preprocessor line markers are
    # harmless here because they never begin with a directive or a label.
    if 'saved_target_flags' in policy:
        # Reject ambiguous assembler file references even in comments and
        # strings on these diagnostic targets. CPP dependency files cannot
        # establish which additional files the assembler consumed.
        directive = re.search(rb'\.(?:include|incbin)\b', raw, re.IGNORECASE)
        if directive:
            raise CaptureError('unsupported assembler file directive: ' + directive[0].decode('ascii'))
        _identity_source(raw, hash_comments=policy['target_triple'] == 'i686-unknown-linux-musl')
    else:
        _identity_source(raw, forbidden_directives=("include", "incbin"))


def _owned_cpp_checked_outputs(action, spool, cwd, expected, policy):
    import os
    paths = {"output": spool / "configured.s", "stderr": spool / "stderr",
             "dependency_file": spool / "configured.d"}
    for key, path in paths.items():
        path_field = {"output": "output_path", "stderr": "stderr_path", "dependency_file": "dependency_path"}[key]
        _owned_cpp_same(action.get(path_field), str(path), "CPP result path differs")
        pin = action.get(key)
        _owned_cpp_expected(pin)
        if pin["path"] != str(path):
            raise ValueError("CPP result pin names another owned file")
        _owned_cpp_same(_owned_cpp_pin(path), pin, "CPP result bytes changed")
    streams = action.get("streams")
    if not isinstance(streams, dict) or set(streams) != {"stdout", "stderr"}:
        raise ValueError("CPP stream transport inventory differs")
    for name, key in (("stdout", "output"), ("stderr", "stderr")):
        row = streams[name]
        if (not isinstance(row, dict) or set(row) != {"bytes", "eof"} or row.get("eof") is not True or
                type(row.get("bytes")) is not int or row["bytes"] < 0 or row["bytes"] != action[key]["bytes"]):
            raise ValueError("CPP complete pipe transport differs from owned result bytes")
    dependency = paths["dependency_file"]
    fd = os.open(dependency, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        raw, pin = _owned_cpp_snapshot_fd(fd, dependency)
    finally:
        os.close(fd)
    _owned_cpp_same(pin, action["dependency_file"], "CPP dependency bytes changed during reconstruction")
    allowed = {pin["path"] for role, pin in expected if role != "compiler"}
    dependencies = []
    for name in _owned_cpp_dependency_names(raw):
        path = Path(name)
        path = (path if path.is_absolute() else cwd / path).resolve(strict=True)
        if str(path) not in allowed:
            raise ValueError("CPP dependency was not preheld before the new invocation")
        dependencies.append(str(path))
    mains = [pin["path"] for role, pin in expected if role == "original_source"]
    if len(mains) != 1 or mains[0] not in dependencies:
        raise ValueError("CPP dependencies omit the selected original source")
    _owned_cpp_same(action.get("dependencies"), dependencies, "CPP dependency occurrence order differs")
    # Assembler-level file inclusion survives preprocessing and is outside the
    # held closure; refuse it rather than describe an incomplete dependency set.
    output = paths["output"]
    fd = os.open(output, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        configured_raw, configured_pin = _owned_cpp_snapshot_fd(fd, output)
    finally:
        os.close(fd)
    _owned_cpp_same(configured_pin, action["output"], "CPP output bytes changed during reconstruction")
    try:
        _owned_cpp_source_dependencies(configured_raw, policy)
    except CaptureError as error:
        raise ValueError("owned CPP output: " + str(error)) from error
    return action["output"]


def _owned_cpp_saved_stage(event, session, directory, cwd, configured):
    """Compare two separately produced intermediates, without granting consumption authority."""
    original = event['argv']
    compiler = session['recipe']['toolchain']['clang_owned_cpp_assembly']['compiler']
    _owned_cpp_same({key: event['frontend'][key] for key in compiler}, compiler,
                    'saved CPP frontend differs from original compiler pin')
    modes, outputs = _assembly_capture_object_options(original, capture_only=True)
    if modes != {'-c'} or len(outputs) != 1 or Path(session['build']) != cwd:
        raise ValueError('saved CPP requires a single compile in the original build directory')
    index, filename = outputs[0]
    obj = cwd / filename
    stage = obj.with_suffix('.s')
    source = _identity_pin(event['sources'][0])
    [out] = event['outputs']
    if out['path'] != str(obj) or event['expanded_argv'] != original or event['response_files']:
        raise ValueError('saved CPP object, expanded argv or response file differs')
    [raw] = event['assembly_capture_only']
    [held] = raw['sources']
    [candidate] = raw['original_object_outputs']
    stage_candidate = held['stage_candidate']
    container = Path(held['source_retention']['retained']['path']).parent
    if (container.parent != _owned_cpp_root(directory) / 'assembly-capture-only'
            or not re.fullmatch('[0-9a-f]{32}', container.name)):
        raise ValueError('saved CPP retained namespace differs')
    custody, closes = [], []
    cpp_bytes, _ = _identity_consumed(configured)

    def copy(role, path, pin, recorded, name):
        retained = dict(pin, path=str(container / name))
        original_bytes, native = _identity_consumed(dict(pin, path=str(path)))
        retained_bytes, snapshot = _identity_consumed(retained)
        if original_bytes != retained_bytes or (role == 'stage-output-candidate' and retained_bytes != cpp_bytes):
            raise ValueError('saved CPP retained bytes differ')
        expected = dict(source_path=str(path), bytes=pin['bytes'], sha256=pin['sha256'],
                        identity=native, retained=dict(retained, identity=snapshot))
        _owned_cpp_same(recorded, expected, 'saved CPP retained pin or native identity differs')
        for label, item in ((role, str(path)), ('retained-' + role, retained['path'])):
            custody.append(dict(role=label, path=item, full_hash_attempted=True, passed=True))
            closes.append(dict(path=item, known=True))
        return retained

    copy('original-source', source['path'], source, held['source_retention'], 'source-000000.S')
    # The new CPP digest is the expected digest for both original stage names.
    saved = copy('stage-output-candidate', stage, configured, stage_candidate['retained'], 'stage-000000.s')
    obj_copy = copy('original-object-output-candidate', obj, _identity_pin(out),
                    candidate['retained'], 'object-000000.native')
    closes.extend(dict(path=str(path), known=True) for path in (container, container.parent, container.parent.parent))
    common = dict(before_identity=None, eligible=True, fresh_named_file_after_original_action=True,
                  producer_attribution_proven=False)
    naming = 'separate-explicit-output-v1'
    selector = dict(schema='ocore-original-assembly-object-selector-v1', original_event_id=event['id'],
                    source_path=source['path'], output_path=str(obj), naming_profile=naming,
                    explicit_output_argv_index=index)
    expected = dict(schema='ocore-original-assembly-action-capture-only-v1', original_event_id=event['id'],
        original_argv=original, expanded_argv=original, cwd=str(cwd), response_files=[],
        compiler=event['compiler'], frontend=event['frontend'], declared_build_environment_subset=event['build_environment'],
        full_native_environment_captured=False, original_command_replayed=False, additional_frontend_invocations=0,
        compiler_source_consumption_proven=False, include_incbin_generated_header_toolchild_closure_complete=False,
        target_abi_profile_admitted=False, capture_complete=False, import_available=False, admission=False,
        qualification=False, problems=[], custody=custody, closes=closes, retention_passed=True,
        original_action_terminal_known=True, native_exit_code=0, original_object_bytes_retained=True,
        original_object_selection=dict(required=True, profile=naming, selected_count=1, selection_complete=True,
                                        argv_grammar='paired-options-and-explicit-no-operand-flags-v1'),
        sources=[dict(source_path=source['path'], source_retention=held['source_retention'], suffix='.S',
                      stage_candidate=dict(common, path=str(stage), selection='save-temps=obj-location-candidate',
                                           retained=stage_candidate['retained']))],
        original_object_outputs=[dict(common, selector=selector, path=str(obj), format_validated=False,
                                      target_abi_profile_admitted=False, producer_source_consumption_proven=False,
                                      retained=candidate['retained'])])
    _owned_cpp_same(raw, expected, 'saved CPP retention evidence differs')
    return dict(saved_stage=saved, independent_cpp=configured, original_object=obj_copy,
                bytes_match=True, producer_attribution_proven=False, old_assembler_consumption=False)


def reconstruct_owned_cpp_unit(event, session, directory, source, index,
                               require_finished=True, reference_code=None):
    import copy
    sources = event.get("sources")
    source_row = (copy.deepcopy(sources[index]) if isinstance(sources, list) and type(index) is int
                  and 0 <= index < len(sources) else None)
    payload = {"format": OWNED_CPP_FORMAT, "target_triple": None, "march": None, "mabi": None,
               "configured": None, "configuration": None, "frontend_event": None,
               "inputs": [], "dependencies": [], "capture_complete": False, "issues": [],
               "qualifications": _owned_cpp_false_qualifications()}
    unit = {"id": str(event.get("id")) + ":" + str(index), "kind": event.get("kind"),
            "producer": event.get("producer"), "source": source_row,
            "representation": "configured-assembly", "capture_policy": OWNED_CPP_POLICY,
            "configured_assembly": payload}
    try:
        policy, action, spool, cwd, expected = _owned_cpp_frame(
            event, session, directory, source, index, require_finished, reference_code)
        payload["target_triple"] = policy["target_triple"]
        if "saved_target_flags" in policy:
            flags = _owned_cpp_saved_flags(policy)
            payload["saved_target_flags"] = flags
            payload["march"] = next((arg[7:] for arg in flags if arg.startswith("-march=")), None)
        else:
            payload.update(march=policy["march"], mabi=policy["mabi"])
        rows = _owned_cpp_checked_inputs(policy, action, spool, expected)
        configured = _owned_cpp_checked_outputs(action, spool, cwd, expected, policy)
        if '-save-temps=obj' in event['argv']:
            payload['saved_stage_comparison'] = _owned_cpp_saved_stage(event, session, directory, cwd, configured)
        payload.update(configured=configured, configuration=action["configuration"],
                       frontend_event=copy.deepcopy(action), inputs=copy.deepcopy(rows),
                       dependencies=list(action["dependencies"]), capture_complete=True)
    except BaseException as error:
        payload["issues"].append("owned CPP reconstruction refused: " + str(error))
    return unit


def reconstruct_registered_assembly_unit(event, session, directory, source, index,
                                        require_finished=True, reference_code=None):
    toolchain = session["recipe"].get("toolchain")
    if (isinstance(toolchain, dict) and toolchain.get("clang_owned_cpp_assembly") is not None
            and Path(source).suffix == ".S"):
        return reconstruct_owned_cpp_unit(event, session, directory, source, index,
                                          require_finished=require_finished, reference_code=reference_code)
    return reconstruct_identity_assembly_unit(event, session, directory, source, index,
                                              require_finished=require_finished)


def _verify_owned_cpp_assembly_unit(event, session, directory, unit):
    if is_owned_cpp_assembly_unit(unit):
        sources = event.get("sources")
        if not isinstance(sources, list):
            raise ValueError("owned CPP event has no full original source inventory")
        selected = [(index, row) for index, row in enumerate(sources)
                    if _identity_record_equal(row, unit.get("source"))]
        if len(selected) != 1 or not isinstance(selected[0][1], dict) or not isinstance(selected[0][1].get("path"), str):
            raise ValueError("owned CPP original source ownership is missing or ambiguous")
        index, row = selected[0]
        expected = reconstruct_owned_cpp_unit(event, session, directory, Path(row["path"]), index)
        _owned_cpp_same(unit, expected, "owned CPP unit differs from genuine event reconstruction")
        if expected["configured_assembly"]["capture_complete"] is not True:
            raise ValueError("owned CPP unit retained a required reconstruction refusal")
        return
    return verify_identity_assembly_unit(event, session, directory, unit)


def verify_registered_assembly_unit(event, session, directory, unit):
    if is_owned_cpp_assembly_unit(unit):
        try:
            return _verify_owned_cpp_assembly_unit(event, session, directory, unit)
        except RuntimeError as error:
            raise CaptureError('owned CPP unit refused: ' + str(error)) from error
    return verify_identity_assembly_unit(event, session, directory, unit)


def _owned_cpp_is_query(event):
    args = event.get('expanded_argv', event.get('argv'))
    return isinstance(args, list) and all(isinstance(arg, str) for arg in args) and any(
        arg in {'-E', '-M', '-MM', '-fsyntax-only', '--version', '-V', '-vV', '-###'}
        or arg.startswith(('--print', '-print', '-dump')) for arg in args)


def retain_owned_cpp_refusal_units(event, session, directory):
    toolchain = session.get('recipe', {}).get('toolchain')
    if not isinstance(toolchain, dict) or toolchain.get('clang_owned_cpp_assembly') is None:
        return
    if event.get('kind') != 'clang':
        return
    if event.get('translation_required') is False or _owned_cpp_is_query(event):
        return
    sources = event.get('sources')
    if not isinstance(sources, list):
        event['capture_errors'].append('owned CPP required-source inventory absent')
        return
    for index, source in enumerate(sources):
        if not isinstance(source, dict) or not isinstance(source.get('path'), str):
            event['capture_errors'].append('owned CPP original source has no full file record')
            continue
        if Path(source['path']).suffix != '.S':
            continue
        expected_id = str(event.get('id')) + ':' + str(index)
        same_id = [unit for unit in event['units'] if isinstance(unit, dict)
                   and _identity_record_equal(unit.get('id'), expected_id)]
        matches = [unit for unit in same_id if is_owned_cpp_assembly_unit(unit)
                   and _identity_record_equal(unit.get('source'), source)]
        if len(same_id) == 1 and len(matches) == 1:
            continue
        unit = reconstruct_owned_cpp_unit(event, session, directory, Path(source['path']), index)
        if same_id:
            reason = 'owned CPP required occurrence has ambiguous/conflicting existing id: ' + expected_id
            event['capture_errors'].append(reason)
            unit['configured_assembly']['issues'].append(reason)
            unit['configured_assembly']['capture_complete'] = False
        # Keep every pre-existing row. A conflicting ID is a retained refusal,
        # never an overwrite or permission to omit this original occurrence.
        event['units'].append(unit)
        event['capture_errors'].extend('owned CPP ' + unit['id'] + ': ' + reason
                                      for reason in unit['configured_assembly']['issues'])


def compiler(session_path: Path, kind: str, original_args: list[str], *,
             expected_cargo_observer_sha256: str | None = None) -> int:
    _owned_cpp_owner = None
    session = read_json(session_path / "session.json")
    # The original command's adapter comes only from independently registered
    # file bytes. Verify the session's worker claim in the guarded provenance
    # path below: an unbound claim must neither authorize ownership nor replace
    # the original command's result with a capture-only exception.
    registry_path = session_path.resolve() / PRODUCER_REGISTRY_FILE
    if registry_path.is_symlink():
        raise CaptureError("producer registry snapshot path differs from the capture worker")
    registry = producer_registry(registry_path)
    aliases = {wrapper["kind"]: item for item in registry["producers"] for wrapper in item["wrappers"]}
    if kind not in aliases:
        raise CaptureError("unregistered producer wrapper kind: " + str(kind))
    producer = aliases[kind]
    driver_kind = kind
    kind = producer["unit_kind"]
    event_id = uuid.uuid4().hex
    directory = session_path / "units" / event_id
    directory.mkdir(parents=True)
    event_path = session_path / "events" / (event_id + ".json")
    cwd = Path.cwd().resolve()
    program = session["tools"][driver_kind]["invoked_path"]
    if kind == "rustc":
        # Cargo RUSTC_WRAPPER passes the actual stage-specific rustc first.
        if not original_args:
            raise CaptureError("Rust wrapper requires the real compiler as its first argument")
        program, original_args = original_args[0], original_args[1:]
    event = {"id": event_id, "kind": kind, "producer": producer["id"],
             "driver_kind": driver_kind, "compiler": program, "cwd": str(cwd),
             "argv": original_args, "started_ns": time.time_ns(), "state": "running",
             "units": [], "capture_errors": [], "outputs": [],
             "parent_invocation_id": os.environ.get("OCORE_CAPTURE_PARENT_EVENT")}
    # Recipes execute steps sequentially; parallel compiler children belong to
    # the currently active step. Older journals can be resolved by timestamps.
    if session.get("build_steps"):
        step = session["build_steps"][-1]
        if step.get("exit_code") is None:
            event["build_step"] = {"index": len(session["build_steps"]) - 1, "name": step["name"]}
    event["build_environment"] = {key: os.environ[key] for key in
        ["CPPFLAGS", "CFLAGS", "CXXFLAGS", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
         "RUSTC_BOOTSTRAP", "RUSTC_WRAPPER", "RUSTC_WRAPPER_REAL", "RUSTC_STAGE",
         "RUSTC_REAL", "RUSTC_SNAPSHOT", "RUSTC_SYSROOT", "RUSTC_LIBDIR", "RUSTC_HOST_LINKER",
         "RUSTC_LINK_STD_INTO_RUSTC_DRIVER", "CARGO_MANIFEST_DIR", "CARGO_TARGET_DIR", "OUT_DIR",
         "HOST", "TARGET", "OPT_LEVEL", "PROFILE", "DEBUG", "NUM_JOBS", "LD_LIBRARY_PATH", "LIBRARY_PATH", "COMPILER_PATH",
         "PKG_CONFIG_PATH", "SOURCE_DATE_EPOCH", CARGO_PARENT_VARIABLE] if key in os.environ}
    write_json(event_path, event)
    native_code = 127
    cargo_parent = None
    try:
        executing_worker = file_info(Path(__file__))
        event["capture_worker"] = executing_worker
        bound = None
        try:
            bound = verify_worker(session, session_path, executing_worker["sha256"])
            if executing_worker != bound["artifact"]:
                bound = None
                raise CaptureError("compiler invocation did not execute its frozen capture worker")
        except (CaptureError, OSError, KeyError, TypeError) as error:
            # Old development captures retain original native behavior and all
            # diagnostic units; they cannot be retroactively admitted as bound.
            event["capture_errors"].append("capture worker provenance: " + str(error))
        if CARGO_PARENT_VARIABLE in os.environ:
            try:
                if bound is None:
                    raise CaptureError("Cargo parent requires the currently executing bound capture worker")
                cargo_parent = validate_cargo_parent(json.loads(os.environ[CARGO_PARENT_VARIABLE]),
                    session_path, session, executing_worker, expected_cargo_observer_sha256)
                event["cargo_parent_invocation_id"] = cargo_parent["id"]
                event["cargo_parent"] = cargo_parent
            except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
                event["capture_errors"].append("Cargo parent provenance: " + str(error))
        rust_policy = session.get("recipe", {}).get("toolchain", {}).get("rust_capture_policy") if kind == "rustc" else None
        argfile_gap = None
        try:
            args, response_files = expand_response_files(original_args, cwd, rust=kind == "rustc")
        except (CaptureError, OSError, UnicodeError):
            if kind != "rustc" or rust_policy != RUST_EMBEDDED_POLICY:
                raise
            args, response_files = list(original_args), []
            argfile_gap = {"kind": "rust_argfile_read_unsupported",
                "message": "original Rust argfile could not be decoded by capture; original command forwarded"}
        event["expanded_argv"] = args
        event["response_files"] = response_files
        if rust_policy is not None and rust_policy != RUST_EMBEDDED_POLICY:
            raise CaptureError("unsupported Rust capture policy")
        if rust_policy is not None:
            argfile_gap = argfile_gap or rust_argfile_gap(args)
            if argfile_gap:
                event["capture_errors"].append("Rust argfile capture gap: " + argfile_gap["message"])
        event["link_inputs"] = observed_link_inputs(args if argfile_gap is None else [], cwd)
        # Unsupported Rust parsing cannot invent source/link ownership or try
        # to turn a response-file NUL into an OS filesystem path.
        inputs = [] if argfile_gap is not None else (clang_inputs(args, cwd) if kind == "clang" else [
            (cwd / arg).resolve() for arg in args if not arg.startswith("-") and arg.endswith(".rs")])
        stdin_source = None
        stdin_bytes = None
        if kind == "clang" and clang_stdin_input(args) and not clang_driver_query(args):
            # Save exactly once, then feed identical bytes to both invocations.
            # Keep '-' in argv: replacing it with the snapshot filename changes
            # __FILE__, __BASE_FILE__, language inference and quoted includes.
            stdin_bytes = sys.stdin.buffer.read()
            stdin_source = directory / "stdin-source"
            stdin_source.write_bytes(stdin_bytes)
            event["stdin_source"] = file_info(stdin_source)
            inputs.append(stdin_source)
        event["sources"] = [file_info(path) for path in inputs]
        executed_args = original_args
        if rust_policy is not None:
            event.setdefault("cargo_parent_invocation_id", None)
            event["rust_response_files"] = [{"source": artifact,
                "artifact": retain_range(artifact, 0, artifact["bytes"], directory / f"response-{index}.rsp")}
                for index, artifact in enumerate(response_files)]
            applied = rust_translation(args, inputs) and argfile_gap is None
            instrumented, transformations = rust_instrumentation(args, applied)
            # Queries retain their exact incoming response-file invocation.
            executed_args = instrumented if applied else original_args
            event["rust_capture"] = {"policy": rust_policy, "applied": applied,
                "transformations": transformations, "original_command_executed": executed_args == original_args,
                "frontend_replay_used": False, "post_lto_equivalence_verified": False, "argfile_gap": argfile_gap}
            event["executed_argv"] = executed_args
        header_compile = kind == "clang" and clang_header_compile(args, inputs)
        if kind == "clang":
            try:
                compiler_inputs = clang_compiler_inputs(args, cwd)
                if compiler_inputs:
                    event["compiler_inputs"] = compiler_inputs
            except (OSError, CaptureError) as error:
                # Preserve the original frontend result, including a missing
                # or invalid cache diagnostic, instead of skipping execution.
                event["capture_errors"].append("compiler-cache input: " + str(error))
        if kind == "rustc":
            info = tool_info(program, "rustc")
            explicit_sysroot = option_value(args, "--sysroot")
            info["effective_sysroot"] = (info["default_sysroot"] if explicit_sysroot is None else explicit_sysroot) if argfile_gap is None else None
            info["sysroot_source"] = ("queried-default" if explicit_sysroot is None else "explicit-argv") if argfile_gap is None else "unresolved-argfile"
            event["frontend"] = info
            expected = session["recipe"]["toolchain"]
            if info["llvm_version"] != expected["llvm_version"]:
                raise CaptureError(f"stage rustc uses LLVM {info['llvm_version']}, expected {expected['llvm_version']}")
            if expected.get("rustc_release") and info["release"] != expected["rustc_release"]:
                raise CaptureError(f"stage rustc release mismatch: {info['release']}")
        else:
            event["frontend"] = session["tools"][driver_kind]
        native_environment = dict(os.environ)
        native_environment["OCORE_CAPTURE_PARENT_EVENT"] = event_id
        if kind == "clang" and not any(arg in {"-c", "-S", "-E", "-M", "-MM", "-fsyntax-only", "--version"} for arg in args):
            baseline_environment = dict(native_environment)
            wrapper_dir = str(session_path / "wrappers")
            for key in ["PATH", "COMPILER_PATH"]:
                baseline_environment[key] = os.pathsep.join(part for part in baseline_environment.get(key, "").split(os.pathsep) if part != wrapper_dir)
            event["original_driver_link_plan"] = driver_link_plan(program, original_args, directory, baseline_environment, "original-driver-link-plan")
            event["driver_link_plan"] = driver_link_plan(program, original_args, directory, native_environment)
            links = [command for command in event["original_driver_link_plan"]["commands"]
                     if Path(command[0]).name in {"ld", "ld.lld", "ld.bfd", "ld.gold"}]
            if len(links) == 1:
                event["selected_linker"] = tool_info(links[0][0], "native-tool")
                native_environment["OCORE_CAPTURE_LINKER_IDENTITY"] = json.dumps(event["selected_linker"])
                write_json(event_path, event)
        _owned_cpp_owner = _owned_cpp_before(session_path, session, event, original_args, inputs, native_environment, program)
        _assembly_action_capture = _assembly_capture_only_before(session_path, event, args, inputs, cwd, kind, header_compile)
        _identity_action_capture = (_identity_before(session, event, args, inputs, cwd, native_environment)
                                    if kind == "clang" else None)
        _assembly_native_status = None
        try:
            if _identity_action_capture is None:
                native_code = subprocess.run([program, *executed_args], env=native_environment,
                                             **({"input": stdin_bytes} if stdin_source is not None else {})).returncode
            else:
                native_code = _identity_run(_identity_action_capture,
                    [program, *executed_args], native_environment, stdin_bytes)
            _assembly_native_status = native_code
        finally:
            try:
                _assembly_capture_only_after(_assembly_action_capture, _assembly_native_status, event)
            finally:
                _identity_after(_identity_action_capture, _assembly_native_status)
        _owned_cpp_after(_owned_cpp_owner, native_code)
        event["exit_code"] = native_code
        query = any(arg in {"-E", "-M", "-MM", "-fsyntax-only", "--version", "-V", "-vV", "-###"}
                    or arg.startswith(("--print", "-print", "-dump")) for arg in args)
        metadata_only = kind == "rustc" and option_value(args, "--emit") is not None and not any(
            item.split("=", 1)[0] in {"link", "obj", "asm", "llvm-ir", "llvm-bc"}
            for item in option_value(args, "--emit").split(","))
        event["translation_required"] = bool(inputs) and not query and not metadata_only and not header_compile
        event["classification"] = "query" if query else "precompiled-header" if header_compile else "analysis-only" if metadata_only else "compile" if inputs else "link-or-query"
        if native_code == 0 and not query and event.get("driver_link_plan", {}).get("commands"):
            links = [command for command in event["driver_link_plan"]["commands"]
                     if Path(command[0]).name in {"ld", "ld.lld", "ld.bfd", "ld.gold"}]
            event["linkage_capture_required"] = bool(links)
            if links:
                children = [read_json(Path(read_json(path)["event"]["path"]))
                            for path in (session_path / "native-parents" / event_id).glob("*.json")]
                event["native_tool_invocation_ids"] = [child["id"] for child in children
                    if child.get("parent_invocation_id") == event_id and child.get("kind") == "linker"]
                if not event["native_tool_invocation_ids"]:
                    event["capture_errors"].append("actual driver linker bypassed the pinned native-tool wrapper; linkage remains uninstrumented")
        if native_code == 0 and not query:
            for path in native_outputs(kind, args, inputs, cwd, stdin_source):
                if path.is_file():
                    item = file_info(path)
                    if header_compile:
                        with path.open("rb") as stream:
                            if stream.read(4) != b"CPCH":
                                raise CaptureError("header-cache invocation did not produce a Clang serialized AST: " + str(path))
                        item["artifact_kind"] = "clang-precompiled-header"
                        item["header_sources"] = event["sources"]
                        depfile = option_value(args, "-MF")
                        if depfile:
                            item["dependencies"] = dependency_files((cwd / depfile).resolve(), cwd)
                    # Metadata/text output is not a native symbol table.
                    if not header_compile and path.suffix not in {".rmeta", ".d", ".ll", ".s"}:
                        try:
                            item["symbols"] = inspect_symbols(path, session["tools"]["nm"]["invoked_path"])
                        except CaptureError as error:
                            item["symbol_error"] = str(error)
                            event["capture_errors"].append(str(error))
                    event["outputs"].append(item)
                    with path.open("rb") as stream:
                        if stream.read(8) == b"!<arch>\n":
                            item["archive_members"] = native_archive_members(path)
        if native_code == 0 and event["translation_required"]:
            if kind == "clang":
                replay_inputs = inputs
                languages = clang_languages(args)
                if stdin_source is not None and (len(inputs) != 1 or len(languages) != 1 or args.count("-") != 1):
                    event["capture_errors"].append("stdin LLVM replay requires one source and one explicit language selection")
                    replay_inputs = []
                for index, source in enumerate(replay_inputs):
                    if source == stdin_source and languages[0] not in {
                            "c", "c++", "objective-c", "objective-c++"}:
                        event["capture_errors"].append("stdin LLVM replay requires an explicit supported C-family language")
                        continue
                    if source.suffix in ASM_SUFFIXES:
                        if source.suffix == ".S" and session["recipe"].get("toolchain", {}).get("clang_owned_cpp_assembly") is not None:
                            item = reconstruct_registered_assembly_unit(event, session, session_path,
                                source, index, require_finished=False, reference_code=native_code)
                            event["units"].append(item)
                            event["capture_errors"].extend(f"owned CPP {item['id']}: {reason}"
                                for reason in item["configured_assembly"]["issues"])
                        elif session["recipe"].get("toolchain", {}).get("clang_assembly_capture") is None:
                            event["capture_errors"].append(f"assembly translation unit requires an explicit target-specific importer: {source}")
                        else:
                            item = reconstruct_identity_assembly_unit(event, session, session_path,
                                                                      source, index, require_finished=False)
                            event["units"].append(item)
                            event["capture_errors"].extend(f"identity assembly {item['id']}: {reason}"
                                for reason in item["configured_assembly"]["issues"])
                        continue
                    output, depfile = directory / f"unit-{index}.ll", directory / f"unit-{index}.d"
                    replay = [program, *clang_replay(args, source, inputs, cwd, output, depfile, stdin_source)]
                    with (directory / f"unit-{index}.stderr").open("wb") as stderr:
                        result = subprocess.run(replay, stdout=stderr, stderr=stderr,
                            **({"input": stdin_bytes} if source == stdin_source else {}))
                    item = {"id": f"{event_id}:{index}", "source": file_info(source), "kind": kind,
                            "frontend_version": event["frontend"]["version"], "replay_argv": replay,
                            "replay_exit_code": result.returncode}
                    if result.returncode == 0:
                        item["ir"] = ir_info(output)
                        item["dependencies"] = dependency_files(depfile, cwd)
                    else:
                        event["capture_errors"].append(f"LLVM replay failed for {source}: exit {result.returncode}")
                    event["units"].append(item)
            elif rust_policy == RUST_EMBEDDED_POLICY:
                capture_rust_cgus(event, directory, session)
            else:
                replay = [program, *rust_replay(args, directory)]
                with (directory / "replay.stderr").open("wb") as stderr:
                    result = subprocess.run(replay, stdout=stderr, stderr=stderr)
                event["replay_argv"] = replay
                event["replay_exit_code"] = result.returncode
                paths = sorted(directory.glob("*.ll"))
                if result.returncode or not paths:
                    event["capture_errors"].append(f"Rust LLVM replay failed or emitted no units: exit {result.returncode}")
                deps = [item for path in directory.glob("*.d") for item in dependency_files(path, cwd)]
                for index, path in enumerate(paths):
                    event["units"].append({"id": f"{event_id}:{index}", "kind": kind,
                                           "source": file_info(inputs[0]), "ir": ir_info(path),
                                           "frontend_version": event["frontend"]["version"], "dependencies": deps})
    except (CaptureError, OSError, ValueError) as error:
        event["capture_errors"].append(str(error))
    finally:
        _owned_cpp_after(_owned_cpp_owner, None)
        event["exit_code"] = native_code
        event["state"] = "finished"
        event["finished_ns"] = time.time_ns()
        try:
            retain_identity_assembly_refusal_units(event, session, session_path)
        except Exception as error:
            # Capture accounting must not replace the original child outcome.
            event["capture_errors"].append("identity assembly required refusal accounting: " + str(error))
        try:
            retain_owned_cpp_refusal_units(event, session, session_path)
        except Exception as error:
            event["capture_errors"].append("owned CPP required refusal accounting: " + str(error))
        for unit in event["units"]:
            unit["producer"] = producer["id"]
        write_json(event_path, event)
        if cargo_parent is not None:
            try:
                publish_cargo_child(cargo_parent, session_path, event_path, event, expected_cargo_observer_sha256)
            except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
                # A missing/duplicate/tampered edge is a capture failure; it
                # must not replace the upstream compiler's actual exit status.
                event["capture_errors"].append("Cargo compiler-child receipt: " + str(error))
                write_json(event_path, event)
    # Forward the observed result of the executed command (instrumented only
    # under the explicit Rust policy), never a counterfactual original result.
    # A failed LLVM replay/byte-edge capture is
    # recorded and rejects the final capture, while later required units still
    # get built and inventoried instead of disappearing after the first gap.
    return native_code


def relative_source(path: str, source: Path) -> str:
    try:
        return str(Path(path).relative_to(source))
    except ValueError:
        return path


def check_requirements(requirements: list[dict], events: list[dict], source: Path) -> list[dict]:
    results = []
    for requirement in requirements:
        matching = [event for event in events if event["kind"] == requirement["kind"]
                    and (not requirement.get("build_step") or event.get("build_step", {}).get("name") == requirement["build_step"])
                    and (not requirement.get("invocation_ids") or event["id"] in requirement["invocation_ids"])
                    and any(fnmatch.fnmatchcase(relative_source(item["path"], source), requirement["source"])
                            for item in event.get("sources", []))]
        units = [unit for event in matching for unit in event.get("units", [])
                 if captured_producer_unit(unit)
                 and fnmatch.fnmatchcase(relative_source(unit["source"]["path"], source), requirement["source"])
                 and (not requirement.get("representation") or requirement["representation"] ==
                      ("configured-assembly" if is_identity_assembly_unit(unit) else "llvm"))
                 and (not requirement.get("target_triple") or captured_unit_target(unit) == requirement["target_triple"])]
        failures = [event["id"] for event in matching if event.get("exit_code", 1) != 0
                    or event.get("capture_errors") or event.get("state") != "finished"]
        results.append({**requirement, "captured_unit_ids": [unit["id"] for unit in units],
                        "failed_invocation_ids": failures, "complete": bool(units) and not failures})
    return results


def runtime_output_membership(recipe: dict, inventory: dict | None, events: list[dict], build: Path) -> dict:
    """Trace captured native object production into declared final output roots.

    This proves observed build/link membership, not a complete platform/library
    closure. Explicit inventory roots must include dynamically loaded extensions.
    """
    roots, issues, reached, visited, members = {}, [], set(), {}, []
    producers = {}
    by_hash = {}
    for event in events:
        for output in event.get("outputs", []):
            if output.get("artifact_kind") == "clang-precompiled-header":
                continue
            producers.setdefault((output["path"], output["sha256"]), []).append(event)
            by_hash.setdefault(output["sha256"], []).append((event, output))
    for pattern in recipe["coverage"].get("required_outputs", []):
        for path in build.glob(pattern):
            if path.is_file():
                info = file_info(path)
                roots[info["path"]] = info
    try:
        for artifact in (inventory or {}).get("runtime_outputs", []):
            actual = file_info(Path(artifact["path"]))
            if not Path(artifact["path"]).is_absolute() or actual["sha256"] != artifact.get("sha256"):
                raise CaptureError("explicit runtime output requires an absolute path and matching SHA-256")
            if "bytes" in artifact and actual["bytes"] != artifact["bytes"]:
                raise CaptureError("explicit runtime output size mismatch")
            roots[actual["path"]] = actual
    except (CaptureError, OSError, KeyError, TypeError) as error:
        issues.append(f"runtime output inventory: {error}")
    pending = list(roots.values())
    while pending:
        artifact = pending.pop()
        key = (artifact["path"], artifact["sha256"])
        if key in visited:
            continue
        visited[key] = artifact
        matches = producers.get(key, [])
        if not matches:
            # Exact copies retain the original captured production evidence.
            matches = [event for event, _ in by_hash.get(artifact["sha256"], [])]
        for event in matches:
            reached.add(event["id"])
            pending.extend(event.get("link_inputs", {}).get("files", []))
            pending.extend({**provider["original"], "snapshot": provider["snapshot"]}
                           for provider in event.get("native_linkage", {}).get("providers", []))
        try:
            path = Path(artifact.get("snapshot", {}).get("path", artifact["path"]))
            if not path.is_file() or file_info(path)["sha256"] != artifact["sha256"]:
                raise CaptureError(f"recorded runtime-link input unavailable or changed: {path}")
            with path.open("rb") as archive:
                magic = archive.read(8)
                if magic.startswith(b"CPCH"):
                    raise CaptureError(f"compiler header cache is not an executable runtime-link input: {path}")
                if magic == b"!<thin>\n":
                    raise CaptureError(f"thin archive membership is unsupported: {path}")
                if magic != b"!<arch>\n":
                    continue
                for member in native_archive_members(path):
                    members.append({"archive": artifact["path"], "archive_sha256": artifact["sha256"],
                                    "archive_bytes": artifact["bytes"], **member})
                    for event, output in by_hash.get(member["sha256"], []):
                        # Member names distinguish separately compiled same-source
                        # host helpers from the final runtime's native object.
                        if output["bytes"] == member["bytes"] and Path(output["path"]).name == Path(member["member"]).name:
                            reached.add(event["id"])
                            pending.extend(event.get("link_inputs", {}).get("files", []))
                            pending.extend({**provider["original"], "snapshot": provider["snapshot"]}
                                           for provider in event.get("native_linkage", {}).get("providers", []))
        except (CaptureError, OSError, ValueError, UnicodeError) as error:
            issues.append(f"runtime output membership: {error}")
    return {"roots": [roots[key] for key in sorted(roots)], "referenced_files": list(visited.values()),
            "archive_members": members, "contributing_invocation_ids": sorted(reached),
            "complete": bool(roots) and not issues, "issues": sorted(set(issues))}


class RustNativeLinkageContext:
    """Private report-time context, never constructed from a report boolean.

    make_report creates this only after verify_worker/registry reconstruction.
    The returned evidence is embedded-byte provenance, not source production,
    original-command equivalence, a frontend replay, or native equivalence.
    """
    def __init__(self, session, directory, registry, worker_artifact):
        self.session, self.directory, self.registry = session, directory, registry
        self.worker_artifact = worker_artifact
        self.extractor = rust_payload_extractor(session, directory)
        self.cache = {}

    def _identities(self, owner):
        if owner.get("capture_worker") != self.worker_artifact:
            raise CaptureError("Rust native edge has mixed capture-worker identity")
        for artifact in [self.worker_artifact, owner.get("frontend", {}), *owner.get("sources", [])]:
            path = artifact.get("invoked_path", artifact.get("path"))
            if not isinstance(path, str) or file_info(Path(path)) != {
                    key: artifact.get(key) for key in ("path", "sha256", "bytes")}:
                raise CaptureError("Rust native edge worker/frontend/source bytes changed")
        if owner.get("compiler") != owner.get("frontend", {}).get("invoked_path"):
            raise CaptureError("Rust native edge compiler differs from selected frontend")

    def owner_edges(self, owner):
        key = (owner.get("id"), hashlib.sha256(
            json.dumps(owner, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        if any(old[0] == key[0] and old != key for old in self.cache):
            raise CaptureError("Rust native action identity reused with different evidence")
        if key in self.cache:
            return self.cache[key][1]
        if (owner.get("kind") != "rustc" or owner.get("producer") != "rustc-llvm-v1"
                or owner.get("driver_kind") != "rustc"):
            raise CaptureError("registered Rust embedded producer differs")
        producer = registered_producer("rustc", owner["producer"], self.registry)
        if (producer.get("adapter") != "rustc"
                or RUST_EMBEDDED_POLICY not in producer.get("capture", {}).get("policies", {})):
            raise CaptureError("registered Rust embedded policy unavailable")
        if (owner.get("state") != "finished" or type(owner.get("exit_code")) is not int
                or owner["exit_code"] != 0 or owner.get("capture_errors") != []):
            raise CaptureError("Rust native producing action is not complete")
        if owner.get("cargo_parent_invocation_id") is not None:
            raise CaptureError("Cargo parent semantic context unsupported; independently admitted observer action required")
        if (owner.get("rust_capture", {}).get("policy") != RUST_EMBEDDED_POLICY
                or owner.get("rust_capture", {}).get("applied") is not True):
            raise CaptureError("Rust native edge requires applied embedded-bitcode capture")
        self._identities(owner)
        verify_rust_capture_event(owner, self.session, self.directory)
        if owner.get("rust_cgu_gaps") != []:
            raise CaptureError("Rust native complete owning-action byte-edge floor has gaps")
        records, units = owner.get("saved_cgus"), owner.get("units")
        if not isinstance(records, list) or not records or not isinstance(units, list) or len(records) != len(units):
            raise CaptureError("Rust native complete saved-edge/unit floor differs")
        rows, selectors = [], set()
        for record in records:
            try:
                extracted = self.extractor["verify_saved_cgu"](record, owner)
            except self.extractor["PayloadError"] as error:
                raise CaptureError("Rust native edge readmission: " + error.kind + ": " + str(error)) from error
            matches = [unit for unit in units if
                       {key: unit.get("ir", {}).get(key) for key in ("path", "sha256", "bytes")} == record["bitcode"]]
            if len(matches) != 1:
                raise CaptureError("Rust native bitcode edge has ambiguous or absent admitted unit")
            unit = matches[0]
            if (unit.get("source") not in owner.get("sources", [])
                    or unit.get("dependencies") != owner.get("sources")
                    or unit.get("kind") != "rustc"
                    or unit.get("producer") not in (None, owner["producer"])):
                raise CaptureError("Rust native unit source/producer floor differs")
            member = extracted["member"]
            # These are RAW inputs to the existing general-helper selector.
            # Only that consumer's selected Paths roots normalize the path.
            selector_input = {
                "profile": "native-container-member-name-v1",
                "container": extracted["container"]["path"],
                "member_name_bytes": None if member is None else member["name_bytes"],
            }
            selector_key = json.dumps(selector_input, sort_keys=True, separators=(",", ":"))
            if selector_key in selectors:
                raise CaptureError("ambiguous stable native output selector")
            selectors.add(selector_key)
            rows.append({
                "compiler_invocation_id": owner["id"],
                "cargo_parent_invocation_id": owner.get("cargo_parent_invocation_id"),
                "unit_id": unit["id"],
                "container": extracted["container"],
                "member": member,
                "object": record["object"],
                "bitcode": record["bitcode"],
                "edge": extracted["edge"],
                "selector_input": selector_input,
                "original_argv": owner["argv"],
                "expanded_argv": owner["expanded_argv"],
                "executed_argv": owner["executed_argv"],
                "rust_capture": owner["rust_capture"],
                "source_production_ownership_verified": False,
                "native_machine_equivalence_verified": False,
                "post_lto_equivalence_verified": False,
                "scope": "verified-original-native-container-member-embedded-byte-edge",
            })
        self.cache[key] = (owner, rows)
        return rows

    def postguard(self):
        # Verify the WHOLE owning action again, not only linked/passing CGUs.
        # This also rereads every output/resource and retained argument file.
        for key, (owner, rows) in self.cache.items():
            current = hashlib.sha256(json.dumps(owner, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            if current != key[1]:
                raise CaptureError("Rust native producing action changed during reconstruction")
            self._identities(owner)
            verify_rust_capture_event(owner, self.session, self.directory)


def rust_native_source_output(owner, output, context, member=None):
    result = {
        "invocation_id": owner["id"],
        "output": {key: output[key] for key in ("path", "sha256", "bytes")},
        "native_source_owned": False, "llvm_replay_unit_ids": [], "llvm_replay_owned": False,
        "native_embedded_bitcode_edge_verified": False,
        "native_embedded_bitcode_edges": [],
        "source_production_ownership_verified": False,
        "native_machine_equivalence_verified": False, "post_lto_equivalence_verified": False,
        "postguard_required": True,
    }
    try:
        if not isinstance(context, RustNativeLinkageContext):
            raise CaptureError("Rust native edge lacks verified report-time producer context")
        # Match exact producer-container identity, never an enclosing crate or
        # saved-CGU position. The numeric member position is a byte-range
        # locator WITHIN this verified container, not a fresh-action selector.
        edges = [edge for edge in context.owner_edges(owner)
                 if all(edge["container"][key] == output[key] for key in ("path", "sha256", "bytes"))]
        if member is not None:
            edges = [edge for edge in edges if edge["member"] is not None
                     and edge["member"]["index"] == member["index"]
                     and edge["member"]["name"] == member["member"]
                     and edge["member"]["sha256"] == member["sha256"]
                     and edge["member"]["bytes"] == member["bytes"]]
        if not edges:
            raise CaptureError("Rust native output/member lacks an exact produced bitcode edge")
        result["native_embedded_bitcode_edge_verified"] = True
        result["native_embedded_bitcode_edges"] = edges
        result["reason"] = "embedded byte edge verified; source production and frontend replay are not established"
    except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
        result["reason"] = str(error)
    return result



def rust_observed_byte_evidence(rows):
    """Exactly one observed owner; content-only candidates cannot select it."""
    observed = [row for row in rows if row.get("observed_input_match") is True]
    valid = len(observed) == 1 and observed[0].get("native_embedded_bitcode_edge_verified") is True
    return {"native_embedded_bitcode_edge_verified": valid,
            "native_embedded_bitcode_edges": observed[0]["native_embedded_bitcode_edges"] if valid else [],
            "rust_byte_edge_candidates": rows,
            "rust_byte_edge_reason": "one observed native byte-edge producer" if valid else "absent or ambiguous observed native byte-edge producer",
            "source_production_ownership_verified": False,
            "native_machine_equivalence_verified": False,
            "post_lto_equivalence_verified": False}


def invalidate_rust_byte_evidence(value):
    if isinstance(value, dict):
        if "native_embedded_bitcode_edge_verified" in value:
            value["native_embedded_bitcode_edge_verified"] = False
            value["rust_byte_edge_postguard_passed"] = False
        for item in value.values():
            invalidate_rust_byte_evidence(item)
    elif isinstance(value, list):
        for item in value:
            invalidate_rust_byte_evidence(item)


def rust_context_evidence(context, postguards_passed):
    return {"schema": "ocore-rust-native-embedded-byte-evidence-v1",
            "selected_report_context": isinstance(context, RustNativeLinkageContext),
            "postguards_passed": postguards_passed,
            "owning_actions": [] if context is None else [
                {"compiler_invocation_id": owner["id"], "edges": rows}
                for owner, rows in context.cache.values()],
            "scope": "same-producer-native-container-member-to-embedded-bitcode-bytes-only",
            "authentic_link_or_archive_extraction_order_qualified": False,
            "source_production_ownership_verified": False,
            "original_flags_equivalence_verified": False,
            "frontend_replay_ownership_verified": False,
            "native_machine_equivalence_verified": False,
            "post_lto_equivalence_verified": False,
            "all_compiler_runtime_provider_artifact_ISA_qualification": False}



def native_source_output(owner: dict, output: dict, identity_cache: dict | None = None, rust_context=None) -> dict:
    """Derive an ordinary source/object edge, never an enclosing-crate guess.

    The native output and its LLVM replay came from separate compiler commands.
    Their common source/command provenance does not prove O-core lowering.
    """
    if owner.get("kind") == "rustc":
        return rust_native_source_output(owner, output, rust_context)
    result = {"invocation_id": owner["id"], "output": {key: output[key] for key in ("path", "sha256", "bytes")},
              "native_source_owned": False, "llvm_replay_unit_ids": [], "llvm_replay_owned": False}
    try:
        if owner.get("state") != "finished" or owner.get("exit_code") != 0:
            raise CaptureError("source producer did not finish successfully")
        # Rust rlib/CGU outputs have no recorded native-member-to-LLVM-unit edge.
        # A crate's nonempty units cannot supply one, even for ELF metadata or
        # .bundled_lib wrappers containing a whole prebuilt native archive.
        if owner.get("kind") != "clang":
            raise CaptureError("native output has no supported source-to-object command mapping")
        for identity in (owner["capture_worker"], owner["frontend"]):
            path = identity.get("invoked_path", identity["path"])
            if identity_cache is None:
                actual = file_info(Path(path))
            else:
                stat = Path(path).stat()
                stamp = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
                cached = identity_cache.get(path)
                if cached is None or cached["stat"] != stamp:
                    actual = file_info(Path(path))
                    after = Path(path).stat()
                    if stamp != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise CaptureError("source producer identity changed while hashing")
                    identity_cache[path] = {"artifact": actual, "stat": stamp,
                                            "initial_artifact": cached["initial_artifact"] if cached else actual}
                actual = identity_cache[path]["artifact"]
            if actual != {key: identity[key] for key in ("path", "sha256", "bytes")}:
                raise CaptureError("source producer worker/frontend identity changed")
        args, original, cwd = owner["expanded_argv"], owner["argv"], Path(owner["cwd"])
        if not cwd.is_absolute() or not isinstance(args, list) or not isinstance(original, list) or not all(isinstance(arg, str) for arg in args + original):
            raise CaptureError("source producer lacks original command/cwd provenance")
        expanded, responses = expand_response_files(original, cwd)
        if expanded != args or responses != owner.get("response_files", []):
            raise CaptureError("source producer expanded command/response identity changed")
        if owner["compiler"] != owner["frontend"]["invoked_path"]:
            raise CaptureError("source producer command differs from its recorded frontend")
        if "-c" not in args or any(arg in args for arg in ("-S", "-E", "-emit-llvm", "-fsyntax-only")):
            raise CaptureError("native output is not an ordinary source-to-object compilation")
        inputs = clang_inputs(args, cwd)
        if clang_header_compile(args, inputs) or not inputs:
            raise CaptureError("native output is not a source translation unit")
        sources = owner["sources"]
        if [source["path"] for source in sources] != [str(path) for path in inputs]:
            raise CaptureError("source producer command does not match its recorded inputs")
        explicit = option_value(args, "-o")
        if explicit:
            if len(inputs) != 1:
                raise CaptureError("combined source output lacks a per-unit mapping")
            mapping = [(inputs[0], (cwd / explicit).resolve())]
        else:
            mapping = [(source, (cwd / (source.stem + ".o")).resolve()) for source in inputs]
        matched = [source for source, path in mapping if str(path) == output["path"]]
        if len(matched) != 1:
            raise CaptureError("native output lacks an unambiguous source/object mapping")
        source = next(item for item in sources if item["path"] == str(matched[0]))
        if file_info(matched[0]) != source:
            raise CaptureError("source producer original source identity changed")
        result.update(source=source, native_source_owned=True,
                      command={"argv": original, "expanded_argv": args, "cwd": str(cwd)},
                      capture_worker=owner["capture_worker"], frontend=owner["frontend"])
        units = [unit for unit in owner.get("units", []) if unit.get("source") == source and unit.get("kind") == "clang"]
        valid = []
        for unit in units:
            ir = unit.get("ir")
            if unit.get("replay_exit_code") != 0 or not ir or ir_info(Path(ir["path"])) != ir:
                continue
            dependencies = unit.get("dependencies")
            if (not isinstance(dependencies, list) or source not in dependencies
                    or any(file_info(Path(item["path"])) != item for item in dependencies)):
                continue
            expected = [owner["compiler"], *clang_replay(args, matched[0], inputs, cwd,
                        Path(ir["path"]), Path(ir["path"]).with_suffix(".d"))]
            if unit.get("replay_argv") == expected and unit.get("frontend_version") == owner["frontend"]["version"]:
                valid.append(unit["id"])
        # Multiple matching replays need an explicit association rather than
        # selecting an arbitrary first LLVM unit.
        result["llvm_replay_unit_ids"] = valid
        result["llvm_replay_owned"] = len(units) == 1 and len(valid) == 1
        if not result["llvm_replay_owned"]:
            result["reason"] = "native source origin has no unambiguous corresponding successful LLVM replay"
    except (CaptureError, OSError, KeyError, TypeError, ValueError) as error:
        result["reason"] = str(error)
    return result


def linkage_evidence(events: list[dict], membership: dict, rust_context=None) -> dict:
    """Reconstruct member source origin and report LLVM replay separately."""
    issues, traces, unowned, replay_gaps, member_evidence, provider_evidence = [], [], [], [], [], []
    outputs_by_hash, source_cache, provider_cache, identity_cache = {}, {}, {}, {}
    for event in events:
        for output in event.get("outputs", []):
            outputs_by_hash.setdefault(output["sha256"], []).append((event, output))

    def owners(artifact):
        return [(owner, output) for owner, output in outputs_by_hash.get(artifact["sha256"], [])
                if output["bytes"] == artifact["bytes"]]

    def preceding(owner, consumer):
        if consumer is None:
            return True
        start, end, observed = owner.get("started_ns"), owner.get("finished_ns"), consumer.get("started_ns")
        return (isinstance(start, int) and isinstance(end, int) and isinstance(observed, int)
                and 0 <= start <= end <= observed)

    def candidates(artifact, consumer):
        rows = []
        for owner, output in owners(artifact):
            key = (owner["id"], output["path"], output["sha256"], output["bytes"])
            if key not in source_cache:
                source_cache[key] = native_source_output(owner, output, identity_cache, rust_context)
            row = dict(source_cache[key])
            row["observed_input_match"] = output["path"] == artifact["path"] and preceding(owner, consumer)
            rows.append(row)
        return rows

    def provider_bytes(provider):
        original, snapshot = provider["original"], provider["snapshot"]
        key = (snapshot["path"], snapshot["sha256"], snapshot["bytes"])
        if key not in provider_cache:
            provider_cache[key] = file_info(Path(snapshot["path"])) == snapshot
        if (not provider_cache[key] or snapshot["sha256"] != original["sha256"]
                or snapshot["bytes"] != original["bytes"]):
            raise CaptureError("native provider snapshot changed: " + provider["spelling"])
        return Path(snapshot["path"])

    # One traversal only. Repeated archive members can share the observed
    # tool bytes, never the decision that a particular owner's pin matches.
    archive_tools = {}

    def tool_stamp(path):
        stat = path.stat()
        resolved = path.resolve(strict=True)
        return (str(resolved), stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)

    def archive_tool_matches(tool):
        path = Path(tool["invoked_path"])
        stamp = tool_stamp(path)
        cached = archive_tools.get(path)
        if cached is None:
            artifact = file_info(path)
            if tool_stamp(path) != stamp or artifact["path"] != stamp[0]:
                raise CaptureError("archive tool changed while hashing: " + str(path))
            cached = archive_tools[path] = {"stat": stamp, "artifact": artifact}
        elif cached["stat"] != stamp:
            raise CaptureError("archive tool changed during reconstruction: " + str(path))
        return cached["artifact"] == {field: tool[field] for field in ("path", "sha256", "bytes")}

    def member_ownership(archive, member, consumer=None):
        """Walk observed ar/ranlib inputs; preserve old/cold and duplicate members."""
        result = {"archive": archive, "archive_member": member,
                  "candidate_outputs": [],
                  "observed_input_edges": [], "native_source_owned": False, "llvm_replay_owned": False}
        # Content candidates remain visible even when no causal archive input
        # joins them. A matching name or an enclosing Rust CGU supplies no edge.
        result["candidate_outputs"] = candidates({**member, "path": ""}, None)
        rust_candidates = []
        pending, seen = [(archive, member, consumer)], set()
        while pending:
            current, current_member, observed = pending.pop()
            key = (current["path"], current["sha256"], current_member["index"],
                   observed["id"] if observed else None)
            if key in seen:
                continue
            seen.add(key)
            for owner, output in owners(current):
                if owner.get("kind") == "rustc" and preceding(owner, observed):
                    row = rust_native_source_output(owner, output, rust_context, current_member)
                    row["observed_input_match"] = output["path"] == current["path"]
                    rust_candidates.append(row)
                trace = owner.get("native_linkage", {})
                if (owner.get("kind") not in {"archive", "archive-index"}
                        or owner.get("state") != "finished" or owner.get("exit_code") != 0
                        or trace.get("complete") is not True or not preceding(owner, observed)):
                    continue
                tool = owner.get("tool", {})
                if not archive_tool_matches(tool):
                    continue
                for index, provider in enumerate(trace["providers"]):
                    path = provider_bytes(provider)
                    original = provider["original"]
                    if original["sha256"] == current_member["sha256"] and original["bytes"] == current_member["bytes"]:
                        matched = candidates(original, owner)
                        rust_candidates.extend(matched)
                        edge = {"archive": current, "archive_member": current_member,
                                "archive_producer_invocation_id": owner["id"], "provider_index": index,
                                "provider": provider, "candidate_outputs": matched}
                        result["observed_input_edges"].append(edge)
                        result["native_source_owned"] |= any(row["observed_input_match"] and row["native_source_owned"] for row in matched)
                        result["llvm_replay_owned"] |= any(row["observed_input_match"] and row["llvm_replay_owned"] for row in matched)
                    else:
                        with path.open("rb") as stream:
                            magic = stream.read(8)
                        if magic == b"!<arch>\n":
                            for prior in native_archive_members(path):
                                if (prior["sha256"], prior["bytes"]) == (current_member["sha256"], current_member["bytes"]):
                                    result["observed_input_edges"].append({
                                        "archive": current, "archive_member": current_member,
                                        "archive_producer_invocation_id": owner["id"],
                                        "provider_index": index, "provider": provider,
                                        "prior_archive_member": prior})
                                    pending.append((original, prior, owner))
        result.update(rust_observed_byte_evidence(rust_candidates))
        result["complete"] = result["native_source_owned"]
        if not result["native_source_owned"]:
            result["reason"] = "archive member lacks an observed source/object input edge"
        elif not result["llvm_replay_owned"]:
            result["replay_reason"] = "native source origin has no unambiguous corresponding successful LLVM replay"
        member_evidence.append(result)
        return result

    def archive_ownership(artifact, path, identity, consumer=None):
        for member in native_archive_members(path):
            proof = member_ownership(artifact, member, consumer)
            if not proof["native_source_owned"]:
                unowned.append({**identity, "archive_member": member, "reason": proof["reason"]})
            if not proof["llvm_replay_owned"]:
                replay_gaps.append({**identity, "archive_member": member,
                                    "native_source_owned": proof["native_source_owned"],
                                    "reason": proof.get("replay_reason", proof.get("reason"))})

    def ordinary_ownership(artifact, identity, consumer=None):
        rows = candidates(artifact, consumer)
        # Executable/shared or partial-link containers propagate observed linker
        # inputs; their native tool event cannot manufacture a source owner.
        containers = [owner["id"] for owner, _ in owners(artifact)
                      if owner.get("kind") == "linker" and owner.get("state") == "finished"
                      and owner.get("exit_code") == 0 and preceding(owner, consumer)
                      and owner.get("native_linkage", {}).get("complete") is True
                      and owner.get("native_linkage", {}).get("providers")
                      and owner["id"] in reached]
        origin = any(row["observed_input_match"] and row["native_source_owned"] for row in rows)
        replay = any(row["observed_input_match"] and row["llvm_replay_owned"] for row in rows)
        proof = {**identity, "candidate_outputs": rows, "native_source_owned": origin,
                 "llvm_replay_owned": replay, "propagated_linker_invocation_ids": containers,
                 "complete": bool(containers) or origin}
        proof.update(rust_observed_byte_evidence(rows))
        provider_evidence.append(proof)
        if not proof["complete"]:
            unowned.append({**identity, "reason": "native provider lacks a source/object input edge"})
        if not containers and not replay:
            replay_gaps.append({**identity, "native_source_owned": origin,
                                "reason": "native provider lacks a corresponding successful LLVM replay"})

    reached = set(membership["contributing_invocation_ids"])
    for event in events:
        trace = event.get("native_linkage")
        if trace is None or event["id"] not in reached:
            continue
        traces.append({"invocation_id": event["id"], "kind": event["kind"],
                       "tool": event["tool"], "parent_invocation_id": event.get("parent_invocation_id"),
                       "ordered_argv": trace["ordered_argv"], "link_inputs": event["link_inputs"],
                       "providers": trace["providers"], "archive_members": trace["archive_members"],
                       "complete": trace["complete"]})
        if trace["complete"] is not True:
            issues.append("required native tool has incomplete instrumentation: " + event["id"])
        for artifact in [trace.get("dependency_trace"), trace.get("archive_trace")]:
            if artifact and file_info(Path(artifact["path"])) != artifact:
                issues.append("actual native-tool trace changed: " + event["id"])
        if file_info(Path(event["tool"]["invoked_path"])) != {key: event["tool"][key] for key in ("path", "sha256", "bytes")}:
            issues.append("actual selected native-tool binary changed: " + event["id"])
        for provider in trace["providers"]:
            snapshot, original = provider["snapshot"], provider["original"]
            try:
                path = provider_bytes(provider)
            except CaptureError as error:
                issues.append(str(error))
                continue
            with path.open("rb") as stream:
                magic = stream.read(8)
            identity = {"invocation_id": event["id"], **provider,
                        "producer_invocation_ids": sorted({owner["id"] for owner, _ in owners(original)})}
            if magic == b"!<arch>\n":
                archive_ownership(original, path, identity, event)
            else:
                ordinary_ownership(original, identity, event)
    for root in membership["roots"]:
        root_owners = owners(root)
        with Path(root["path"]).open("rb") as stream:
            header = stream.read(18)
        elf_linked = header.startswith(b"\x7fELF") and len(header) >= 18 and int.from_bytes(header[16:18], "little" if header[5] == 1 else "big") in {2, 3}
        if elf_linked and not any(owner.get("kind") == "linker" and owner.get("state") == "finished"
                                  and owner.get("exit_code") == 0 and owner.get("native_linkage", {}).get("complete") is True
                                  and owner.get("native_linkage", {}).get("providers") and owner["id"] in reached
                                  for owner, _ in root_owners):
            issues.append("native runtime output lacks an actual captured linker trace: " + root["path"])
        if header.startswith(b"!<arch>\n"):
            archive_ownership(root, Path(root["path"]), {"archive": root})
        else:
            ordinary_ownership(root, {"root": root})
    rust_postguards = False
    if rust_context is not None:
        try:
            rust_context.postguard()
            rust_postguards = True
        except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
            issues.append("Rust native byte-edge postguard: " + str(error))
            invalidate_rust_byte_evidence(member_evidence + provider_evidence)
    # Rehash each cached identity after the whole traversal. A file replaced
    # during reconstruction cannot leave an earlier candidate silently trusted.
    for path, cached in identity_cache.items():
        try:
            if file_info(Path(path)) != cached["initial_artifact"]:
                issues.append("source producer worker/frontend identity changed during reconstruction: " + path)
        except OSError as error:
            issues.append("source producer worker/frontend identity unavailable: " + str(error))
    for path, cached in archive_tools.items():
        try:
            if (tool_stamp(path) != cached["stat"] or file_info(path) != cached["artifact"]
                    or tool_stamp(path) != cached["stat"]):
                issues.append("archive tool changed during reconstruction: " + str(path))
        except OSError as error:
            issues.append("archive tool unavailable: " + str(error))
    all_proofs = member_evidence + provider_evidence
    origin_complete = all(proof["native_source_owned"] or proof.get("propagated_linker_invocation_ids") for proof in all_proofs)
    return {"schema": "ocore-native-linkage-evidence-v1", "actual_tool_traces": traces,
            "provider_identity_complete": bool(membership["roots"]) and not issues,
            "issues": sorted(set(issues)), "unowned_native_providers": unowned,
            "archive_member_ownership": member_evidence, "provider_ownership": provider_evidence,
            "native_source_ownership_complete": bool(traces) and origin_complete and not issues,
            "source_provider_ownership_complete": bool(traces) and not unowned and not issues,
            "llvm_replay_ownership_complete": bool(traces) and not replay_gaps and not issues,
            "unmatched_llvm_replays": replay_gaps,
            "ownership_level": "observed-native-source-object-input-edges; LLVM-replay-coverage-separate",
            "rust_native_embedded_bitcode_evidence": rust_context_evidence(rust_context, rust_postguards),
            "dependency_closure_complete": False,
            "scope": "actual-linker-archive-inputs; dynamic-platform-and-declared-source-closure-still-required"}


def partition_units(units: list[dict], required: list[dict], inventory: dict | None,
                    inventory_info: dict | None, events: list[dict], steps: list[dict],
                    source: Path, recipe_required_count: int = 0, membership: dict | None = None,
                    registry: dict | None = None) -> dict:
    """Assign every represented producer unit a role, retaining all refusals.

    Runtime selections come from the complete build inventory and recipe floors.
    Exclusions require an inventory rule and hashed evidence; source names alone
    never silently turn an implementation unit into a configure probe.
    """
    known = {unit["id"]: unit for unit in units}
    issues = []
    if len(known) != len(units):
        issues.append("duplicate captured LLVM unit IDs")
    # Only the units this report carries are verified. A journal unit outside
    # that set is refused here when it presents a producer representation or
    # reuses the id of a carried unit: it never meets a requirement, never
    # becomes a lowering unit and never owns a carried unit.
    carried, presented, journal = {}, {}, {}
    for unit in units:
        carried[unit["id"]] = carried.get(unit["id"], 0) + 1
    for event in events:
        for unit in event.get("units", []):
            journal[unit["id"]] = journal.get(unit["id"], 0) + 1
            if captured_producer_unit(unit):
                presented[unit["id"]] = presented.get(unit["id"], 0) + 1
    refused = {unit_id for unit_id, count in presented.items() if count > carried.get(unit_id, 0)}
    refused.update(unit_id for unit_id, count in carried.items() if journal.get(unit_id, 0) > count)
    if refused:
        issues.append(f"{len(refused)} unit ids are presented or reused by journal units this report "
                      "does not carry and verify: " + ", ".join(sorted(map(str, refused))))
        for item in required:
            if any(unit_id in refused for unit_id in item["captured_unit_ids"]):
                item["captured_unit_ids"] = [unit_id for unit_id in item["captured_unit_ids"]
                                             if unit_id not in refused]
                item["complete"] = False
                issues.append(f"required unit incomplete: {item.get('id')} ({item.get('source')})")
    # Floors establish necessary runtime capabilities; the full inventory decides
    # which source/target/stage variants are actually runtime implementations.
    selected_requirements = required[recipe_required_count:] if inventory_info else required
    lowering = {unit_id for item in selected_requirements for unit_id in item["captured_unit_ids"]}
    excluded = {}
    # An owner is the event of a unit this report carries, never of another
    # journal unit that only shares its id.
    owners = {unit["id"]: event for event in events for unit in event.get("units", [])
              if known.get(unit["id"]) == unit}
    step_evidence = {}
    rule_ids = set()

    def step_for(event: dict) -> dict | None:
        # Resolve old journals from actual sequential build-step intervals.
        matches = [(index, step) for index, step in enumerate(steps)
                   if step.get("started_ns", 0) <= event.get("started_ns", -1)
                   and event.get("finished_ns", event.get("started_ns", -1)) <= step.get("finished_ns", -1)]
        if len(matches) != 1:
            return None
        index, step = matches[0]
        recorded = event.get("build_step")
        if recorded is not None and recorded != {"index": index, "name": step["name"]}:
            return None
        if index in step_evidence:
            return step_evidence[index]
        evidence = {"index": index, "name": step["name"], "argv": step["argv"],
                    "cwd": step["cwd"], "exit_code": step["exit_code"]}
        try:
            evidence["log"] = file_info(Path(step["log"]))
        except OSError:
            return None
        step_evidence[index] = evidence
        return evidence

    for rule in (inventory or {}).get("non_lowering_units", []):
        try:
            if not isinstance(rule, dict) or not isinstance(rule.get("id"), str) or not rule["id"]:
                raise CaptureError("non-lowering rule needs an ID")
            if rule["id"] in rule_ids:
                raise CaptureError(f"duplicate non-lowering rule ID: {rule['id']}")
            rule_ids.add(rule["id"])
            if rule.get("role") not in {"configure_probe", "host_build_tool"}:
                raise CaptureError(f"{rule['id']}: non-lowering role must be configure_probe or host_build_tool")
            evidence = rule.get("evidence")
            if not isinstance(evidence, dict) or not isinstance(evidence.get("reason"), str) or not evidence["reason"].strip():
                raise CaptureError(f"{rule['id']}: non-lowering evidence needs an explicit reason")
            artifacts = evidence.get("artifacts")
            if not isinstance(artifacts, list) or not artifacts:
                raise CaptureError(f"{rule['id']}: non-lowering evidence needs hashed build artifacts")
            verified_artifacts = []
            for artifact in artifacts:
                if not Path(artifact["path"]).is_absolute():
                    raise CaptureError(f"{rule['id']}: evidence artifact paths must be absolute")
                actual = file_info(Path(artifact["path"]))
                if actual["sha256"] != artifact.get("sha256") or ("bytes" in artifact and actual["bytes"] != artifact["bytes"]):
                    raise CaptureError(f"{rule['id']}: non-lowering artifact hash/size mismatch")
                verified_artifacts.append(actual)
            if "unit_ids" in rule:
                ids = rule["unit_ids"]
                if not isinstance(ids, list) or not ids or not all(isinstance(item, str) for item in ids):
                    raise CaptureError(f"{rule['id']}: unit_ids must contain exact captured unit IDs")
                if len(set(ids)) != len(ids) or any(item not in known for item in ids):
                    raise CaptureError(f"{rule['id']}: duplicate or unavailable captured unit ID")
                selected = ids
            else:
                if not isinstance(rule.get("source"), str) or not isinstance(rule.get("build_step"), str):
                    raise CaptureError(f"{rule['id']}: source selectors need kind, source and build_step")
                registered_producer(rule.get("kind"), rule.get("producer"), registry)
                selected = []
                for unit_id, unit in known.items():
                    event = owners[unit_id]
                    step = step_for(event)
                    if unit["kind"] == rule["kind"] and fnmatch.fnmatchcase(relative_source(unit["source"]["path"], source), rule["source"]) and step and step["name"] == rule["build_step"]:
                        selected.append(unit_id)
                if not selected:
                    raise CaptureError(f"{rule['id']}: non-lowering selector matched no captured units")
            for unit_id in selected:
                if unit_id in lowering or unit_id in excluded:
                    raise CaptureError(f"{rule['id']}: conflicting role for captured unit {unit_id}")
                if membership is None or not membership["complete"]:
                    raise CaptureError(f"{rule['id']}: declared runtime-output membership is incomplete")
                if owners[unit_id]["id"] in membership["contributing_invocation_ids"]:
                    raise CaptureError(f"{rule['id']}: excluded unit contributes to a declared runtime output: {unit_id}")
                step = step_for(owners[unit_id])
                if step is None:
                    raise CaptureError(f"{rule['id']}: captured unit has no unique recorded build step")
                excluded[unit_id] = {"unit_id": unit_id, "role": rule["role"], "rule_id": rule["id"],
                                     "evidence": {"reason": evidence["reason"], "artifacts": verified_artifacts,
                                                  "inventory": inventory_info, "build_step": step}}
        except (CaptureError, OSError, KeyError, TypeError) as error:
            issues.append(f"unit role inventory: {error}")
    for event in events:
        ids = {unit["id"] for unit in event.get("units", []) if known.get(unit["id"]) == unit}
        if ids & lowering and ids & set(excluded):
            issues.append(f"frontend invocation has both runtime and non-runtime codegen units: {event['id']}")
    unclassified = sorted(set(known) - lowering - set(excluded))
    if unclassified:
        issues.append(f"{len(unclassified)} captured LLVM units have no explicit lowering/non-lowering role")
    return {"lowering_unit_ids": sorted(lowering),
            "non_lowering_units": [excluded[key] for key in sorted(excluded)],
            "unclassified_unit_ids": unclassified, "complete": not issues, "issues": issues}


def native_object_audit_candidate(path: Path) -> bool:
    """Discover relocatable objects by bytes, independently of their filename.

    This is a conservative audit selector, never format validation or source
    admission. Keep historical suffix obligations even for malformed outputs;
    ELF relocatables, archives and LLVM bitcode also need producing evidence
    when a build names them .os, .oS or with no conventional suffix.
    """
    if path.suffix in {".o", ".obj", ".rlib"}:
        return True
    with path.open("rb") as stream:
        header = stream.read(20)
    if header.startswith((b"!<arch>\n", b"!<thin>\n", b"BC\xc0\xde", b"\xde\xc0\x17\x0b")):
        return True
    if not header.startswith(b"\x7fELF"):
        return False
    if len(header) < 20 or header[4] not in {1, 2} or header[5] not in {1, 2} or header[6] != 1:
        raise CaptureError("unclassifiable ELF output: " + str(path))
    return int.from_bytes(header[16:18], "little" if header[5] == 1 else "big") == 1


def make_report(directory: Path, persist: bool = True, expected_worker_sha256: str | None = None,
                unit_observer=None) -> dict:
    session = read_json(directory / "session.json")
    recipe = session["recipe"]
    events = [read_json(path) for path in sorted((directory / "events").glob("*.json"))]
    source, build = Path(session["source"]["path"]), Path(session["build"])
    issues = list(session.get("issues", []))
    registry = None
    worker = None
    try:
        worker = verify_worker(session, directory, expected_worker_sha256)
        registry = verified_producer_registry(session, directory)
        validate_recipe(recipe, registry)
        for event in events:
            if event.get("capture_worker") != worker["artifact"]:
                issues.append(f"compiler invocation has unbound/mixed capture worker provenance: {event['id']}")
            native_event = (event.get("driver_kind") in NATIVE_TOOL_KINDS
                            and NATIVE_TOOL_KINDS[event["driver_kind"]] == event.get("kind")
                            and not event.get("units"))
            if not native_event:
                producer = registered_producer(event.get("kind"), event.get("producer"), registry)
                if event.get("driver_kind") not in {item["kind"] for item in producer["wrappers"]}:
                    raise CaptureError("compiler invocation has a mismatched registered producer wrapper")
                for unit in event.get("units", []):
                    if unit.get("kind") != producer["unit_kind"]:
                        raise CaptureError("captured unit kind differs from its owning compiler producer")
                    registered_producer(unit.get("kind"), unit.get("producer"), registry)
    except (CaptureError, OSError, KeyError, TypeError) as error:
        issues.append("capture worker provenance: " + str(error))
    try:
        if file_info(Path(session["manifest"]["path"]))["sha256"] != session["manifest"]["sha256"]:
            issues.append("recipe bytes changed during capture")
        if source_origin_kind(recipe.get("source",{})) in (DEBIAN_ORIGIN, ARCHIVE_ORIGIN):
            verify_source_origin(recipe, source, context=session["source"])
        elif "kind" in session["source"]:
            raise CaptureError("legacy Git recipe/source origin tag differs")
        elif session["source"].get("clean_at_start"):
            if run_text(["git", "rev-parse", "HEAD"], source) != session["source"]["revision"]:
                issues.append("source commit changed during capture")
            if run_text(["git", "status", "--porcelain", "--untracked-files=normal"], source):
                issues.append("source checkout changed during capture")
    except (CaptureError, OSError) as error:
        issues.append(f"source/recipe revalidation: {error}")
    requirements = list(recipe["coverage"]["required_units"])
    recipe_required_count = len(requirements)
    inventory_complete = False
    inventory = None
    inventory_info = None
    inventory_path = session.get("inventory_path")
    if inventory_path:
        try:
            inventory = read_json(Path(inventory_path))
            inventory_info = file_info(Path(inventory_path))
            if session.get("inventory_artifact") != inventory_info:
                raise CaptureError("full unit inventory differs from its finalized capture journal artifact")
            if inventory.get("schema") != INVENTORY_SCHEMA or inventory.get("complete") is not True:
                raise CaptureError("expected-unit inventory must use the pinned schema and declare complete:true")
            extra = inventory.get("units")
            if not isinstance(extra, list) or not extra:
                raise CaptureError("expected-unit inventory must contain units")
            validate_recipe({**recipe, "coverage": {"required_units": extra}}, registry)
            requirements.extend(extra)
            inventory_complete = True
        except (CaptureError, OSError, ValueError) as error:
            inventory_info = None
            issues.append(f"unit inventory: {error}")
    if recipe["coverage"].get("require_full_unit_inventory", False) and not inventory_complete:
        issues.append("full build-generated source-unit inventory is required and unavailable")
    required = check_requirements(requirements, events, source)
    issues.extend(f"required unit incomplete: {item['id']} ({item['source']})" for item in required if not item["complete"])
    rust_member_origins = []
    for event in events:
        if event.get("state") != "finished":
            issues.append(f"unfinished compiler invocation: {event['id']}")
        issues.extend(f"invocation {event['id']}: {error}" for error in event.get("capture_errors", []))
        try:
            rust_member_origins.extend(verified_rust_native_member_copies(event, session, directory))
        except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
            issues.append(f"Rust embedded capture readmission {event['id']}: {error}")
        compiler_artifacts = [*event.get("compiler_inputs", []),
                              *[item for item in event.get("outputs", []) if item.get("artifact_kind") == "clang-precompiled-header"]]
        for artifact in compiler_artifacts:
            try:
                if file_info(Path(artifact["path"])) != {key: artifact[key] for key in ("path", "sha256", "bytes")}:
                    issues.append(f"compiler header cache changed: {artifact['path']}")
            except OSError as error:
                issues.append(f"compiler header cache unavailable: {error}")
    for pattern in recipe["coverage"].get("required_outputs", []):
        if not any(build.glob(pattern)):
            issues.append(f"required build output missing: {pattern}")
    outputs = [output for event in events for output in event.get("outputs", [])]
    produced = {output["path"] for output in outputs}
    output_hashes = {output["sha256"]: output["path"] for output in outputs}
    rust_member_index = rust_native_member_copy_index(rust_member_origins)
    uncaptured = []
    copied_outputs = []
    for root in session["audit_roots"]:
        root_path = Path(root)
        if not root_path.is_dir():
            issues.append(f"audit root missing: {root}")
            continue
        for path in root_path.rglob("*"):
            if not path.is_file() or str(path.resolve()) in produced:
                continue
            try:
                candidate = native_object_audit_candidate(path)
            except (OSError, CaptureError) as error:
                issues.append("native output audit: " + str(error))
                continue
            if candidate:
                item = file_info(path)
                if item["sha256"] in output_hashes:
                    copied_outputs.append({**item, "captured_origin": output_hashes[item["sha256"]]})
                else:
                    rust_copy = exact_rust_native_member_copy(item, rust_member_index)
                    if rust_copy is not None:
                        copied_outputs.append(rust_copy)
                    else:
                        uncaptured.append(item)
    if uncaptured:
        issues.append(f"{len(uncaptured)} native object/archive outputs have no captured compiler invocation")
    build_steps = session.get("build_steps", [])
    if not build_steps or any(step.get("exit_code") != 0 for step in build_steps):
        issues.append("required build did not complete successfully")
    for step in build_steps:
        try:
            if step.get("log_artifact") != file_info(Path(step["log"])):
                issues.append(f"build log differs from its finalized capture journal artifact: {step['name']}")
        except OSError as error:
            issues.append(f"build log unavailable: {step['name']}: {error}")
    units = [unit for event in events for unit in event.get("units", [])
             if capture_report_schema(recipe) == MIXED_REPORT_SCHEMA or "ir" in unit]
    membership = runtime_output_membership(recipe, inventory, events, build)
    rust_context = None
    if worker is not None and registry is not None and any(event.get("kind") == "rustc" for event in events):
        try:
            rust_context = RustNativeLinkageContext(session, directory, registry, worker["artifact"])
        except (CaptureError, OSError, ValueError, KeyError, TypeError) as error:
            issues.append("Rust native report context: " + str(error))
    try:
        linkage = linkage_evidence(events, membership, rust_context)
        issues.extend("native linkage: " + issue for issue in linkage["issues"])
    except (CaptureError, OSError, ValueError, KeyError) as error:
        linkage = {"schema": "ocore-native-linkage-evidence-v1", "provider_identity_complete": False,
                   "source_provider_ownership_complete": False, "native_source_ownership_complete": False,
                   "llvm_replay_ownership_complete": False, "dependency_closure_complete": False,
                   "actual_tool_traces": [], "unowned_native_providers": [], "unmatched_llvm_replays": [],
                   "archive_member_ownership": [], "provider_ownership": [], "issues": [str(error)]}
        issues.append("native linkage reconstruction: " + str(error))
    partition = partition_units(units, required, inventory, inventory_info, events, build_steps, source,
                                recipe_required_count, membership, registry)
    issues.extend(partition["issues"])
    inventory_complete = inventory_complete and partition["complete"]
    if inventory_info:
        for item in required[:recipe_required_count]:
            item["captured_unit_ids"] = sorted(set(item["captured_unit_ids"]) & set(partition["lowering_unit_ids"]))
            item["complete"] = item["complete"] and bool(item["captured_unit_ids"])
            if not item["complete"]:
                issues.append(f"required unit incomplete: {item['id']} ({item['source']})")
    unit_owners = {}
    for event in events:
        for item in event.get("units", []):
            unit_owners.setdefault(item["id"], []).append(event)
    for unit in units:
        checked = False
        problem = None
        try:
            producer = registered_producer(unit.get("kind"), unit.get("producer"), registry)
            if is_identity_assembly_unit(unit):
                owners = unit_owners.get(unit["id"], [])
                if len(owners) != 1 or "ir" in unit:
                    raise CaptureError("configured assembly owner/representation is not unique")
                verify_registered_assembly_unit(owners[0], session, directory, unit)
                checked = True
                continue
            if unit.get("representation") not in {None, "llvm"}:
                raise CaptureError("unsupported producer representation")
            require_import_format(producer["unit_kind"], unit["ir"].get("format"), registry)
            if unit["ir"]["format"] != producer_policy(producer["unit_kind"], recipe, registry)["format"]:
                raise CaptureError("captured format differs from the registered producer capture policy")
            actual = ir_info(Path(unit["ir"]["path"]), session["tools"].get("llvm_dis"))
            if actual != unit["ir"]:
                problem = f"LLVM unit bytes or target metadata changed: {unit['id']}"
                issues.append(problem)
            else:
                checked = True
        except (CaptureError, OSError, ValueError, KeyError, TypeError, IndexError) as error:
            problem = f"producer unit unavailable: {unit['id']}: {error}"
            issues.append(problem)
        finally:
            if unit_observer is not None:
                unit_observer(unit, unit_owners.get(unit["id"], []), checked, problem)
    defined, undefined = set(), set()
    dependency_files_by_path = {}
    for event in events:
        for output in event.get("outputs", []):
            defined.update(output.get("symbols", {}).get("defined", []))
            undefined.update(output.get("symbols", {}).get("undefined", []))
        for item in event.get("link_inputs", {}).get("files", []):
            dependency_files_by_path[item["path"]] = item
    issues = sorted(set(issues))
    complete = not issues
    report = {"schema": capture_report_schema(recipe), "name": recipe["name"], "manifest": session["manifest"],
              "capture_worker": session.get("capture_worker"),
              "producer_capabilities": registry,
              "source": session["source"], "build": session["build"], "tools": session["tools"],
              "native_tools": session.get("native_tools", {}), "native_linkage": linkage,
              "build_steps": build_steps, "invocations": events, "units": units,
              "unit_inventory": {"file": inventory_info, "definition": inventory} if inventory_info else None,
              "lowering_unit_ids": partition["lowering_unit_ids"],
              "non_lowering_units": partition["non_lowering_units"],
              "unclassified_unit_ids": partition["unclassified_unit_ids"],
              "unit_roles_complete": partition["complete"],
              "runtime_output_membership": membership,
              "required_units": required, "failed_required_units": [item for item in required if not item["complete"]],
              "uncaptured_outputs": uncaptured, "issues": issues,
              "copies_of_captured_outputs": copied_outputs,
              "capture_complete": complete, "unit_inventory_complete": inventory_complete,
              "dependency_closure_complete": False, "ocore_lowering_complete": False,
              "native_execution_qualified": False, "runtime_complete": False,
              "coverage_scope": "declared-required-units-and-native-output-audit",
              "dependencies": {"declared": recipe.get("dependencies", []),
                               "observed_files": list(dependency_files_by_path.values()),
                               "unresolved_symbols": sorted(undefined - defined), "closed": False},
              "remaining_runtime_requirements": recipe.get("blockers", [])}
    if recipe.get("source",{}).get("kind") in (DEBIAN_ORIGIN, ARCHIVE_ORIGIN):
        attempt=directory / "source-origin/materialization.json"
        report["source_origin_attempt"] = file_info(attempt) if attempt.is_file() else None
    if persist:
        write_json(directory / "report.json", report)
    return report



HELD_MIXED_CONTEXT_SCHEMA = "ocore-held-mixed-capture-context-v1"
HELD_MIXED_VERIFICATION_SCHEMA = "ocore-runtime-held-mixed-capture-verification-v1"
_HELD_MIXED_ROLES = ("report", "session", "recipe", "capture_worker",
                     "producer_registry", "inventory", "member_policy", "original_order_policy")


def _mixed_json(raw: bytes, label: str) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise CaptureError(f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result
    def constant(value):
        raise CaptureError(f"{label}: nonfinite JSON value {value}")
    def finite_float(value):
        import math
        number = float(value)
        if not math.isfinite(number):
            raise CaptureError(f"{label}: overflowing nonfinite JSON number {value}")
        return number
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=constant, parse_float=finite_float)
    except (UnicodeError, ValueError) as error:
        raise CaptureError(f"{label}: invalid strict JSON: {error}") from error
    if type(value) is not dict:
        raise CaptureError(f"{label}: expected a JSON object")
    return value


def _mixed_pin(value: object, label: str) -> dict:
    # Syntax/type validation only: refused output paths must never be consumed here.
    if type(value) is not dict or set(value) != {"path", "bytes", "sha256"}:
        raise CaptureError(f"{label}: expected exact path/bytes/sha256")
    if type(value["path"]) is not str or not Path(value["path"]).is_absolute() or os.path.normpath(value["path"]) != value["path"]:
        raise CaptureError(f"{label}: expected normalized absolute path")
    if type(value["bytes"]) is not int or value["bytes"] < 0:
        raise CaptureError(f"{label}: expected exact nonnegative integer byte length")
    if type(value["sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"]):
        raise CaptureError(f"{label}: expected SHA-256")
    return {key: value[key] for key in ("path", "bytes", "sha256")}


def _mixed_native(info) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


class _MixedHeldInputs:
    """Immutable buffers/held descriptors for one reconstruction; never a global cache."""
    def __init__(self):
        self.files = {}
        self.directories = {}
        self.final_checks = []

    @staticmethod
    def physical(path: Path) -> str:
        spelling = os.path.abspath(os.fspath(path))
        if str(Path(spelling).resolve(strict=True)) != spelling:
            raise CaptureError(f"held mixed input must use its physical path: {path}")
        return spelling

    def directory(self, path: Path, expected: dict | None = None) -> dict:
        import stat
        spelling = self.physical(path)
        if spelling not in self.directories:
            descriptor = os.open(spelling, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISDIR(info.st_mode) or _mixed_native(info) != _mixed_native(os.lstat(spelling)):
                    raise CaptureError("held mixed directory identity differs")
                self.directories[spelling] = (descriptor, _mixed_native(info))
            except BaseException:
                os.close(descriptor)
                raise
        native = self.directories[spelling][1]
        identity = {"path": spelling, "device": native[0], "inode": native[1]}
        if expected is not None and not _identity_record_equal(identity, expected):
            raise CaptureError("held mixed journal differs from caller native identity")
        return identity

    def take(self, path: Path, expected: dict | None = None) -> tuple[bytes, dict]:
        import stat
        spelling = self.physical(path)
        if expected is not None:
            expected = _mixed_pin(expected, "held mixed expected file")
            if expected["path"] != spelling:
                raise CaptureError("held mixed file path differs from caller pin")
        if spelling in self.files:
            _, _, raw, pin = self.files[spelling]
            if expected is not None and not _identity_record_equal(pin, expected):
                raise CaptureError("held mixed file has conflicting role pins")
            return raw, dict(pin)
        descriptor = os.open(spelling, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or _mixed_native(info) != _mixed_native(os.lstat(spelling)):
                raise CaptureError("held mixed input is not one stable regular file")
            chunks = []
            while True:
                chunk = os.read(descriptor, 1024 * 1024)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
            pin = {"path": spelling, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            if len(raw) != info.st_size or (expected is not None and not _identity_record_equal(pin, expected)):
                raise CaptureError("held mixed bytes differ from caller raw pin")
            self.files[spelling] = (descriptor, _mixed_native(info), raw, pin)
            return raw, dict(pin)
        except BaseException:
            os.close(descriptor)
            raise

    def finish(self) -> list[str]:
        errors = []
        for check in self.final_checks:
            try:
                check()
            except Exception as error:
                errors.append(f"held mixed membership postguard: {error}")
        for spelling, (descriptor, native, _, _) in self.files.items():
            try:
                if self.physical(Path(spelling)) != spelling or _mixed_native(os.fstat(descriptor)) != native or _mixed_native(os.lstat(spelling)) != native:
                    raise CaptureError("file/native identity or contents metadata changed")
            except Exception as error:
                errors.append(f"held mixed file postguard {spelling}: {error}")
        for spelling, (descriptor, native) in self.directories.items():
            try:
                if self.physical(Path(spelling)) != spelling or _mixed_native(os.fstat(descriptor)) != native or _mixed_native(os.lstat(spelling)) != native:
                    raise CaptureError("directory/native identity changed")
            except Exception as error:
                errors.append(f"held mixed directory postguard {spelling}: {error}")
        for descriptor in [row[0] for row in self.files.values()] + [row[0] for row in self.directories.values()]:
            try:
                os.close(descriptor)
            except OSError as error:
                errors.append(f"held mixed input close failed: {error}")
        self.files.clear()
        self.directories.clear()
        return errors


def _mixed_unit_disposition(index: int, unit: dict, owners: list[dict],
                            checked: bool, problem: str | None) -> dict:
    configured = is_identity_assembly_unit(unit)
    representation = "configured-assembly" if configured else (
        "llvm" if unit.get("representation") in {None, "llvm"} and "ir" in unit else "unsupported")
    reasons = [] if problem is None else [problem]
    raw_pin = None
    input_role = None
    if checked:
        payload = unit.get("configured_assembly" if configured else "ir")
        candidate = payload.get("configured") if configured and isinstance(payload, dict) else payload
        try:
            if not isinstance(candidate, dict):
                raise CaptureError("checked mixed unit lacks its consumed raw input")
            raw_pin = _mixed_pin({key: candidate[key] for key in ("path", "bytes", "sha256")},
                                 "checked mixed unit input")
            input_role = "configured_assembly" if configured else "llvm_ir"
        except (CaptureError, KeyError, TypeError) as error:
            checked = False
            reasons.append(str(error))
    if not checked and not reasons:
        reasons.append("producer representation was not checked")
    return {"index": index, "id": unit.get("id"), "representation": representation,
            "disposition": "checked" if checked else "refused",
            "invocation_ids": [owner.get("id") for owner in owners],
            "kind": unit.get("kind"), "producer": unit.get("producer"),
            "source": unit.get("source"), "target_triple": captured_unit_target(unit),
            "input": raw_pin, "input_role": input_role,
            "input_state": "consumed_and_checked" if checked else "not_checked",
            "reasons": reasons}


def _mixed_protected_paths(*values) -> set[str]:
    result = set()
    def visit(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in {"path", "log", "invoked_path", "inventory_path"} and isinstance(child, str) and Path(child).is_absolute():
                    result.add(os.path.abspath(child))
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    for value in values:
        visit(value)
    return result


def _reconstruct_held_mixed_capture(report_path: Path, context_path: Path, *,
        expected_context_bytes: int, expected_context_sha256: str,
        expected_worker_sha256: str) -> tuple[dict, set[str], set[str]]:
    if type(expected_context_bytes) is not int or expected_context_bytes <= 0:
        raise CaptureError("held mixed expected context length must be a positive integer")
    if type(expected_context_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_context_sha256):
        raise CaptureError("held mixed external context SHA-256 is required")
    trusted_worker = worker_digest(expected_worker_sha256)
    held = _MixedHeldInputs()
    failure = None
    result = None
    protected = set()
    roots = set()
    try:
        context_raw, context_pin = held.take(context_path)
        if context_pin["bytes"] != expected_context_bytes or context_pin["sha256"] != expected_context_sha256:
            raise CaptureError("held mixed raw context differs from external selection")
        context = _mixed_json(context_raw, "held mixed context")
        if set(context) != {"schema", "journal", *_HELD_MIXED_ROLES} or context["schema"] != HELD_MIXED_CONTEXT_SCHEMA:
            raise CaptureError("held mixed exact context schema/roles differ")
        pins = {role: _mixed_pin(context[role], f"held mixed {role}") for role in _HELD_MIXED_ROLES}
        journal = context["journal"]
        if type(journal) is not dict or set(journal) != {"path", "device", "inode", "events"}:
            raise CaptureError("held mixed journal must bind directory and all event pins")
        if type(journal["path"]) is not str or not Path(journal["path"]).is_absolute():
            raise CaptureError("held mixed journal path must be absolute")
        if type(journal["device"]) is not int or journal["device"] < 0 or type(journal["inode"]) is not int or journal["inode"] <= 0 or type(journal["events"]) is not list:
            raise CaptureError("held mixed journal native identity/event types differ")
        directory = Path(journal["path"])
        identity = held.directory(directory, {key: journal[key] for key in ("path", "device", "inode")})
        event_directory = directory / "events"
        held.directory(event_directory)
        event_pins = [_mixed_pin(value, "held mixed raw event") for value in journal["events"]]
        expected_events = [pin["path"] for pin in event_pins]
        if len(set(expected_events)) != len(expected_events) or any(
                Path(path).parent != event_directory or not Path(path).name.endswith(".json")
                for path in expected_events):
            raise CaptureError("held mixed event membership is duplicated or outside journal")
        def event_membership():
            # Unlike Path.glob, scandir errors must not become an empty journal.
            with os.scandir(event_directory) as entries:
                actual = sorted(str(event_directory / entry.name) for entry in entries
                                if entry.name.endswith(".json"))
            if actual != expected_events:
                raise CaptureError("held mixed exact event membership/order differs")
        event_membership()
        held.final_checks.append(event_membership)
        events = [_mixed_json(held.take(Path(pin["path"]), pin)[0], "held mixed event")
                  for pin in event_pins]
        if pins["session"]["path"] != str(directory / "session.json"):
            raise CaptureError("held mixed session is outside selected journal")
        if os.path.abspath(os.fspath(report_path)) != pins["report"]["path"]:
            raise CaptureError("held mixed selected report path differs")
        role_raw = {role: held.take(Path(pin["path"]), pin)[0] for role, pin in pins.items()}
        report = _mixed_json(role_raw["report"], "held mixed report")
        session = _mixed_json(role_raw["session"], "held mixed session")
        recipe = _mixed_json(role_raw["recipe"], "held mixed recipe")
        _mixed_json(role_raw["producer_registry"], "held mixed registry")
        inventory = _mixed_json(role_raw["inventory"], "held mixed inventory")
        if report.get("schema") != MIXED_REPORT_SCHEMA:
            raise CaptureError("held mixed verifier requires mixed capture-report-v2")
        if not _identity_record_equal(session.get("manifest"), pins["recipe"]) or not _identity_record_equal(session.get("recipe"), recipe):
            raise CaptureError("held mixed recipe differs from held journal")
        worker = session.get("capture_worker")
        if not isinstance(worker, dict) or not _identity_record_equal(worker.get("artifact"), pins["capture_worker"]) or pins["capture_worker"]["sha256"] != trusted_worker:
            raise CaptureError("held mixed worker differs from external selection or journal")
        registry = worker.get("producer_registry")
        if not isinstance(registry, dict) or not _identity_record_equal(registry.get("artifact"), pins["producer_registry"]) or pins["producer_registry"]["sha256"] != REGISTERED_PRODUCER_REGISTRY_SHA256:
            raise CaptureError("held mixed registry differs from selected worker/journal")
        if not _identity_record_equal(session.get("inventory_artifact"), pins["inventory"]) or session.get("inventory_path") != pins["inventory"]["path"]:
            raise CaptureError("held mixed inventory differs from journal")
        if inventory.get("schema") != INVENTORY_SCHEMA or inventory.get("complete") is not True or type(inventory.get("units")) is not list or not inventory["units"]:
            raise CaptureError("held mixed required inventory must be complete and nonempty")
        rows = []
        def observe(unit, owners, checked, problem):
            rows.append(_mixed_unit_disposition(len(rows), unit, owners, checked, problem))
        rebuilt = make_report(directory, persist=False, expected_worker_sha256=trusted_worker,
                              unit_observer=observe)
        if not _identity_record_equal(report, rebuilt):
            raise CaptureError("held mixed report differs from exact typed reconstruction")
        if not _identity_record_equal(rebuilt.get("invocations"), events):
            raise CaptureError("held mixed invocations differ from raw held event membership")
        units = rebuilt.get("units")
        if type(units) is not list or len(rows) != len(units) or any(
                not _identity_record_equal(row["id"], unit.get("id"))
                for row, unit in zip(rows, units)):
            raise CaptureError("held mixed dispositions do not cover exact cohort")
        lowering = rebuilt.get("lowering_unit_ids")
        excluded = rebuilt.get("non_lowering_units")
        unclassified = rebuilt.get("unclassified_unit_ids")
        if type(lowering) is not list or any(type(value) is not str for value in lowering) or len(set(lowering)) != len(lowering):
            raise CaptureError("held mixed required membership must be unique strings")
        if type(excluded) is not list or type(unclassified) is not list:
            raise CaptureError("held mixed partition tables differ")
        if any(type(row) is not dict or type(row.get("unit_id")) is not str for row in excluded):
            raise CaptureError("held mixed excluded rows must retain genuine unit_id identities")
        excluded_ids = [row["unit_id"] for row in excluded]
        if len(set(excluded_ids)) != len(excluded_ids):
            raise CaptureError("held mixed excluded unit identities are duplicated")
        if any(type(unit_id) is not str for unit_id in unclassified) or len(set(unclassified)) != len(unclassified):
            raise CaptureError("held mixed unclassified identities differ")
        flags = {key: rebuilt.get(key) for key in
                 ("capture_complete", "unit_inventory_complete", "unit_roles_complete")}
        if any(type(value) is not bool for value in flags.values()):
            raise CaptureError("held mixed genuine report completion fields differ")
        diagnostics = {key: rebuilt.get(key) for key in
                       ("issues", "failed_required_units", "uncaptured_outputs")}
        if any(type(value) is not list for value in diagnostics.values()):
            raise CaptureError("held mixed genuine report diagnostic tables differ")
        by_unit = {}
        for row in rows:
            if type(row["id"]) is str:
                by_unit.setdefault(row["id"], []).append(row)
        required_complete = bool(lowering) and all(
            len(by_unit.get(unit_id, [])) == 1 and by_unit[unit_id][0]["disposition"] == "checked"
            for unit_id in lowering)
        complete = (flags["capture_complete"] and flags["unit_inventory_complete"]
                    and flags["unit_roles_complete"] and required_complete and not unclassified)
        shared = {role: pins[role] for role in _HELD_MIXED_ROLES if role != "report"}
        shared["journal"] = {**identity, "events": event_pins}
        result = {
            "schema": HELD_MIXED_VERIFICATION_SCHEMA,
            "scope": "held-journal-mixed-representation-reconstruction",
            "raw_inputs": {"report": pins["report"], "context": context_pin},
            "shared_inputs": shared,
            "journal_membership_order": "capture_event_filename_order_not_native_order",
            "invocation_statuses": [{"index": index, "id": event.get("id"),
                "state": event.get("state"), "exit_code": event.get("exit_code"),
                "execution": event.get("execution"), "capture_errors": event.get("capture_errors")}
                for index, event in enumerate(events)],
            "units": rows,
            "partition": {"lowering_unit_ids": lowering,
                "non_lowering_unit_ids": excluded_ids,
                "unclassified_unit_ids": unclassified},
            "diagnostics": diagnostics,
            "reconstruction_complete": True,
            "capture_complete": flags["capture_complete"],
            "inventory_complete": flags["unit_inventory_complete"],
            "inventory_roles_complete": flags["unit_roles_complete"],
            "required_representation_complete": required_complete,
            "scoped_capture_complete": complete, "input_custody_checked": False,
            "order_binding_scope": "raw_prior_policy_identity_consistency_only_not_native_order_meaning",
            "qualifications": {"source_consumption_authority": False,
                "native_module_verified": False, "native_order_meaning": False, "abi": False,
                "provider_closure": False, "link_performed": False, "runtime_complete": False,
                "native_execution_qualified": False, "all_isa_qualified": False,
                "opaque_capture_admission": False},
        }
        protected = _mixed_protected_paths(context, session, report, events)
        protected.update(held.files)
        roots.add(str(directory))
        if isinstance(session.get("source"), dict) and isinstance(session["source"].get("path"), str):
            roots.add(os.path.abspath(session["source"]["path"]))
        if isinstance(session.get("build"), str):
            roots.add(os.path.abspath(session["build"]))
    except BaseException as error:
        failure = error
    guard_errors = held.finish()
    if failure is not None:
        if guard_errors:
            raise CaptureError(f"{failure}; " + "; ".join(guard_errors)) from failure
        raise failure
    if guard_errors:
        raise CaptureError("; ".join(guard_errors))
    result["input_custody_checked"] = True
    return result, protected, roots


def verify_held_mixed_report(report_path: Path, context_path: Path, *,
        expected_context_bytes: int, expected_context_sha256: str,
        expected_worker_sha256: str) -> dict:
    """Check one held journal reconstruction; never mint native admission."""
    result, _, _ = _reconstruct_held_mixed_capture(report_path, context_path,
        expected_context_bytes=expected_context_bytes,
        expected_context_sha256=expected_context_sha256,
        expected_worker_sha256=expected_worker_sha256)
    return result


def _mixed_publish_receipt(path: Path, raw: bytes, protected: set[str],
                           protected_roots: set[str]) -> None:
    destination = os.path.abspath(os.fspath(path))
    if destination in protected or any(destination == root or Path(root) in Path(destination).parents
                                       for root in protected_roots):
        raise CaptureError("held mixed receipt must not overwrite or enter capture inputs")
    parent = Path(destination).parent
    if _MixedHeldInputs.physical(parent) != str(parent):
        raise CaptureError("held mixed receipt parent is not physical")
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    writer = reader = None
    failure = None
    close_errors = []
    try:
        before = os.fstat(directory)
        if _mixed_native(before) != _mixed_native(os.lstat(parent)):
            raise CaptureError("held mixed receipt parent identity differs")
        writer = os.open(Path(destination).name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                         os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory)
        remaining = memoryview(raw)
        while remaining:
            count = os.write(writer, remaining)
            if count <= 0:
                raise CaptureError("held mixed receipt write made no progress")
            remaining = remaining[count:]
        os.fsync(writer)
        reader = os.open(Path(destination).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=directory)
        chunks = []
        while True:
            chunk = os.read(reader, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        if b"".join(chunks) != raw or (os.fstat(reader).st_dev, os.fstat(reader).st_ino) != (os.fstat(writer).st_dev, os.fstat(writer).st_ino):
            raise CaptureError("held mixed receipt exact readback differs")
        os.fsync(directory)
        if (os.fstat(directory).st_dev, os.fstat(directory).st_ino) != (before.st_dev, before.st_ino) or (os.lstat(parent).st_dev, os.lstat(parent).st_ino) != (before.st_dev, before.st_ino):
            raise CaptureError("held mixed receipt parent changed")
        if (os.lstat(destination).st_dev, os.lstat(destination).st_ino) != (os.fstat(writer).st_dev, os.fstat(writer).st_ino):
            raise CaptureError("held mixed receipt name changed")
    except BaseException as error:
        failure = error
    for descriptor in (reader, writer, directory):
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError as error:
                close_errors.append(f"held mixed receipt close failed: {error}")
    if failure is not None:
        if close_errors:
            raise CaptureError(f"{failure}; " + "; ".join(close_errors)) from failure
        raise failure
    if close_errors:
        raise CaptureError("; ".join(close_errors))


def verify_held_mixed_report_cli(arguments: argparse.Namespace) -> int:
    result, protected, roots = _reconstruct_held_mixed_capture(
        Path(arguments.report), Path(arguments.context),
        expected_context_bytes=arguments.context_bytes,
        expected_context_sha256=arguments.context_sha256,
        expected_worker_sha256=arguments.worker_sha256)
    raw = (json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if arguments.receipt is not None:
        _mixed_publish_receipt(Path(arguments.receipt), raw, protected, roots)
    print(raw.decode("utf-8"), end="")
    return 0 if result["scoped_capture_complete"] else 2


def verify_report(report: dict, expected_worker_sha256: str | None = None) -> dict:
    """Independently reconstruct capture admission without rewriting evidence.

    Caller-provided selected IDs and required-unit backrefs are compared against
    the original recipe, inventory, journal and actual native output membership.
    Mutually consistent edits to the report cannot redefine that partition.
    """
    if report.get("schema") not in {REPORT_SCHEMA, MIXED_REPORT_SCHEMA}:
        raise CaptureError("unsupported source capture report version")
    if report.get("schema") == REPORT_SCHEMA and any(is_identity_assembly_unit(unit) for unit in report.get("units", [])):
        raise CaptureError("legacy capture v1 cannot admit configured assembly")
    roots = set()
    for unit in report.get("units", []):
        if is_identity_assembly_unit(unit):
            payload = unit.get("configured_assembly", {})
            if not isinstance(payload, dict) or payload.get("capture_complete") is not True or not isinstance(payload.get("configured"), dict):
                raise CaptureError("required identity assembly refusal retained; capture incomplete")
            path, namespace = Path(payload["configured"]["path"]), ("owned-cpp" if is_owned_cpp_assembly_unit(unit) else "assembly-capture-only")
        else:
            if "ir" not in unit:
                raise CaptureError("required producer has no verified representation; refusal retained")
            path, namespace = Path(unit["ir"]["path"]), "units"
        if not path.is_absolute() or len(path.parents) < 3 or path.parent.parent.name != namespace:
            raise CaptureError("captured producer unit is outside its original journal namespace")
        roots.add(path.parents[2].resolve())
    if len(roots) != 1:
        raise CaptureError("captured LLVM units do not resolve one original capture journal")
    directory = roots.pop()
    session = read_json(directory / "session.json")
    trusted_digest = worker_digest(expected_worker_sha256)
    verify_worker(session, directory, trusted_digest)
    registry = verified_producer_registry(session, directory)
    original_recipe = read_json(Path(session["manifest"]["path"]))
    validate_recipe(original_recipe, registry)
    if report["schema"] != capture_report_schema(original_recipe):
        raise CaptureError("capture report version differs from original selected representation policy")
    if session["recipe"] != original_recipe:
        raise CaptureError("capture session recipe differs from its hashed source artifact")
    if file_info(Path(session["manifest"]["path"])) != session["manifest"]:
        raise CaptureError("capture recipe source artifact changed")
    artifact = session.get("inventory_artifact")
    if artifact is None or file_info(Path(artifact["path"])) != artifact:
        raise CaptureError("full unit inventory differs from its finalized capture journal artifact")
    if session.get("inventory_path") != artifact["path"]:
        raise CaptureError("capture inventory path differs from its finalized journal artifact")
    verify_source_origin(original_recipe, Path(session["source"]["path"]), context=session["source"])
    for tool in [*session["tools"].values(), *session.get("native_tools", {}).values()]:
        for artifact in [tool, tool.get("executing_binary")]:
            if artifact is not None and file_info(Path(artifact["path"])) != {key: artifact[key] for key in ["path", "sha256", "bytes"]}:
                raise CaptureError("captured frontend tool artifact changed")
    rebuilt = make_report(directory, persist=False, expected_worker_sha256=trusted_digest)
    differing = sorted(key for key, value in rebuilt.items() if report.get(key) != value)
    if differing:
        raise CaptureError("capture reconstruction differs from reported evidence: " + ", ".join(differing))
    if rebuilt["capture_complete"] is not True or rebuilt["unit_inventory_complete"] is not True or rebuilt["unit_roles_complete"] is not True:
        raise CaptureError("reconstructed source/unit partition is incomplete: " + "; ".join(rebuilt["issues"]))
    if rebuilt["non_lowering_units"] and rebuilt["runtime_output_membership"]["complete"] is not True:
        raise CaptureError("non-lowering roles lack a complete declared runtime-output membership proof")
    return {"schema": ("ocore-runtime-capture-verification-v2" if report["schema"] == MIXED_REPORT_SCHEMA
                       else "ocore-runtime-capture-verification-v1"), "verified": True,
            "scope": "source-capture-unit-role-partition-and-observed-native-output-membership",
            "report_content_sha256": hashlib.sha256(json.dumps(report, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "capture_directory": str(directory), "inventory": rebuilt["unit_inventory"]["file"],
            "capture_worker_sha256": trusted_digest,
            "producer_registry_sha256": REGISTERED_PRODUCER_REGISTRY_SHA256,
            "lowering_unit_ids": rebuilt["lowering_unit_ids"],
            "non_lowering_unit_ids": [unit["unit_id"] for unit in rebuilt["non_lowering_units"]],
            "provenance_unit_count": len(rebuilt["units"]),
            "dependency_closure_complete": False, "native_execution_qualified": False, "runtime_complete": False}


def verify_partition(report_path: Path) -> dict:
    """Path API additionally binds the exact input report bytes, without writes."""
    report_path = report_path.resolve()
    result = verify_report(read_json(report_path))
    result["report"] = file_info(report_path)
    return result


def verify_report_cli(arguments: argparse.Namespace) -> int:
    report_path = Path(arguments.report).resolve()
    receipt = Path(arguments.receipt).resolve() if arguments.receipt else None
    if receipt:
        report = read_json(report_path)
        protected = {report_path, report_path.parent / "session.json"}

        def protect(value: object) -> None:
            if isinstance(value, dict):
                if "path" in value and "sha256" in value:
                    protected.add(Path(value["path"]).resolve())
                for child in value.values():
                    protect(child)
            elif isinstance(value, list):
                for child in value:
                    protect(child)

        protect(report)
        protected.update(path.resolve() for path in (report_path.parent / "events").glob("*.json"))
        protected.update(Path(step["log"]).resolve() for step in report.get("build_steps", []))
        if receipt in protected:
            raise CaptureError("verification receipt must not overwrite capture inputs or journal evidence")
        receipt.unlink(missing_ok=True)
    result = verify_partition(report_path)
    if receipt:
        write_json(receipt, result)
    print(json.dumps(result, indent=2))
    return 0


def capture(arguments: argparse.Namespace) -> int:
    recipe_path = Path(arguments.manifest).resolve()
    recipe = read_json(recipe_path)
    validate_recipe(recipe)
    source = Path(arguments.source).resolve()
    build = Path(arguments.build).resolve()
    output = Path(arguments.output).resolve()
    if source == build or source in build.parents:
        raise CaptureError("use an out-of-tree build directory to keep the pinned source checkout clean")
    if output.exists() and any(output.iterdir()):
        raise CaptureError(f"capture output must be empty: {output}")
    if build.exists() and any(build.iterdir()):
        raise CaptureError(f"build directory must be empty; cached/prebuilt units are not complete capture: {build}")
    output.mkdir(parents=True, exist_ok=True)
    build.mkdir(parents=True, exist_ok=True)
    (output / "events").mkdir()
    (output / "wrappers").mkdir()
    session = {"recipe": recipe, "manifest": file_info(recipe_path), "source": {"path": str(source)},
               "build": str(build), "tools": {}, "native_tools": {}, "issues": [], "build_steps": [], "audit_roots": [str(build)],
               "inventory_path": str(Path(arguments.unit_inventory).resolve()) if arguments.unit_inventory else None}
    try:
        rust_policy = recipe["toolchain"].get("rust_capture_policy")
        session["capture_worker"] = snapshot_worker(output, rust_policy)
        session["source"] = verify_source_origin(recipe, source, directory=output)
        source = Path(session["source"]["path"])
        if source == build or source in build.parents:
            raise CaptureError("realized source requires an out-of-tree build directory")
        toolchain = recipe["toolchain"]
        for name, command, kind in [("clang", arguments.cc, "clang"), ("cxx", arguments.cxx, "clang"),
                                    ("nm", arguments.llvm_nm, "llvm-nm")]:
            session["tools"][name] = tool_info(command, kind)
            if session["tools"][name]["llvm_version"] != toolchain["llvm_version"]:
                raise CaptureError(f"{name} version mismatch: expected LLVM {toolchain['llvm_version']}, "
                                   f"got {session['tools'][name]['llvm_version']}")
        # Resolve real tools before placing proxies on driver search paths. A
        # proxy delegates this pinned identity rather than selecting a new ld
        # from a reordered -L or ambient PATH after the build has begun.
        for name in NATIVE_TOOL_KINDS:
            executable = shutil.which(name)
            if executable is not None:
                session["native_tools"][name] = tool_info(executable, "native-tool")
        if any(item["kind"] == "rustc" for item in recipe["coverage"]["required_units"]):
            if rust_policy == RUST_EMBEDDED_POLICY:
                session["tools"]["llvm_dis"] = tool_info(arguments.llvm_dis, "llvm-dis")
                if session["tools"]["llvm_dis"]["llvm_version"] != toolchain["llvm_version"]:
                    raise CaptureError("embedded Rust bitcode decoder LLVM version mismatch")
            session["tools"]["rustc"] = tool_info(arguments.rustc, "rustc")
            info = session["tools"]["rustc"]
            for field, actual in [("rustc_release", info["release"]), ("rustc_commit", info["commit"]),
                                  ("llvm_version", info["llvm_version"])]:
                if toolchain.get(field) and toolchain[field] != actual:
                    raise CaptureError(f"Rust toolchain mismatch: expected {field}={toolchain[field]}, got {actual}")
            if toolchain.get("cargo_release"):
                session["tools"]["cargo"] = cargo_tool_info(arguments.cargo, info)
                cargo = session["tools"]["cargo"]
                if cargo["release"] != toolchain["cargo_release"]:
                    raise CaptureError(f"Cargo toolchain mismatch: expected {toolchain['cargo_release']}, got {cargo['release']}")
        write_json(output / "session.json", session)
        # Separate frozen C++ wrapper keeps original driver/linker defaults.
        values = {"source": str(source), "build": str(build), "output": str(output), "jobs": str(arguments.jobs),
                  "recipe_dir": str(recipe_path.parent),
                  "cc": str(output / "wrappers" / "cc"), "cxx": str(output / "wrappers" / "cxx"),
                  "rustc_wrapper": str(output / "wrappers" / "rustc-wrapper"),
                  "ar": str(output / "wrappers" / "ar"), "ranlib": str(output / "wrappers" / "ranlib"),
                  "llvm_ar": str(output / "wrappers" / "llvm-ar"), "llvm_ranlib": str(output / "wrappers" / "llvm-ranlib"),
                  "linker": str(output / "wrappers" / "ld"), "lld": str(output / "wrappers" / "ld.lld"),
                  "cargo": session["tools"].get("cargo", {}).get("invoked_path", arguments.cargo),
                  "rustc": session["tools"].get("rustc", {}).get("invoked_path", arguments.rustc)}
        session["audit_roots"] = [value.format_map(values) for value in recipe["coverage"].get("audit_roots", ["{build}"])]
        environment = dict(os.environ)
        source_default_epoch(environment, session["source"])
        environment.update({"CC": values["cc"], "CXX": values["cxx"], "RUSTC_WRAPPER": values["rustc_wrapper"],
                            "AR": values["ar"], "RANLIB": values["ranlib"],
                            "RUSTC": values["rustc"], "CCACHE_DISABLE": "1", "SCCACHE_DISABLE": "1",
                            "CARGO_INCREMENTAL": "0"})
        environment.update({key: value.format_map(values) for key, value in recipe.get("env", {}).items()})
        wrapper_dir = str(output / "wrappers")
        environment["PATH"] = wrapper_dir + os.pathsep + environment.get("PATH", "")
        environment["COMPILER_PATH"] = wrapper_dir + (os.pathsep + environment["COMPILER_PATH"] if environment.get("COMPILER_PATH") else "")
        write_json(output / "session.json", session)
        for index, command in enumerate(recipe["commands"]):
            argv = [value.format_map(values) for value in command["argv"]]
            cwd = Path(command.get("cwd", "{build}").format_map(values))
            step_env = {**environment, **{key: value.format_map(values) for key, value in command.get("env", {}).items()}}
            log = output / f"build-{index}.log"
            step = {"name": command.get("name", str(index)), "argv": argv, "cwd": str(cwd), "log": str(log),
                    "started_ns": time.time_ns(), "exit_code": None}
            session["build_steps"].append(step)
            write_json(output / "session.json", session)
            with log.open("wb") as stream:
                step["exit_code"] = subprocess.run(argv, cwd=cwd, env=step_env, stdout=stream, stderr=stream).returncode
            step["finished_ns"] = time.time_ns()
            step["log_artifact"] = file_info(log)
            write_json(output / "session.json", session)
            if step["exit_code"]:
                break
    except (CaptureError, OSError, ValueError, KeyError) as error:
        session["issues"].append(str(error))
        write_json(output / "session.json", session)
    if session.get("inventory_path"):
        try:
            session["inventory_artifact"] = file_info(Path(session["inventory_path"]))
        except OSError as error:
            session["issues"].append(f"cannot finalize full unit inventory: {error}")
        write_json(output / "session.json", session)
    report = make_report(output)
    print(json.dumps({"report": str(output / "report.json"), "captured_units": len(report["units"]),
                      "capture_complete": report["capture_complete"], "runtime_complete": False,
                      "issues": report["issues"]}, indent=2))
    return 0 if report["capture_complete"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    validate = subparsers.add_parser("validate", help="validate a pinned source/build recipe")
    validate.add_argument("manifest")
    subparsers.add_parser("producers", help="show trusted adapter availability, not engine or import qualification")
    run = subparsers.add_parser("capture", help="execute the declared build through journaling compiler wrappers")
    run.add_argument("manifest")
    run.add_argument("--source", required=True)
    run.add_argument("--build", required=True)
    run.add_argument("--output", required=True)
    run.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    run.add_argument("--cc", default="clang")
    run.add_argument("--cxx", default="clang++")
    run.add_argument("--rustc", default="rustc")
    run.add_argument("--cargo", default="cargo")
    run.add_argument("--llvm-nm", default="llvm-nm")
    run.add_argument("--llvm-dis", default="llvm-dis", help="pinned decoder used only by rust-embedded-bc-v1")
    run.add_argument("--unit-inventory", help="complete build-generated source-unit inventory JSON")
    report = subparsers.add_parser("report", help="recompute completeness from immutable capture events")
    report.add_argument("directory")
    verify = subparsers.add_parser("verify-report", help="independently reconstruct source/unit partition admission")
    verify.add_argument("report")
    verify.add_argument("--receipt")
    mixed_verify = subparsers.add_parser("verify-mixed-report", help="reconstruct a caller-held mixed capture journal without native admission")
    mixed_verify.add_argument("report")
    mixed_verify.add_argument("--context", required=True)
    mixed_verify.add_argument("--context-bytes", required=True, type=int)
    mixed_verify.add_argument("--context-sha256", required=True)
    mixed_verify.add_argument("--worker-sha256", required=True)
    mixed_verify.add_argument("--receipt")
    internal = subparsers.add_parser("_compiler", help=argparse.SUPPRESS)
    internal.add_argument("--session", required=True)
    internal.add_argument("--kind", required=True)
    internal.add_argument("args", nargs=argparse.REMAINDER)
    native = subparsers.add_parser("_native-tool", help=argparse.SUPPRESS)
    native.add_argument("--session", required=True)
    native.add_argument("--kind", choices=list(NATIVE_TOOL_KINDS), required=True)
    native.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    try:
        if args.action == "producers":
            print(json.dumps({"registry": producer_registry(),
                              "registry_sha256": REGISTERED_PRODUCER_REGISTRY_SHA256,
                              "capture_complete": False, "ocore_lowering_complete": False,
                              "dependency_closure_complete": False, "native_execution_qualified": False,
                              "runtime_complete": False}, indent=2))
            return 0
        if args.action == "validate":
            validate_recipe(read_json(Path(args.manifest)))
            print(f"valid {RECIPE_SCHEMA}: {args.manifest}")
            return 0
        if args.action == "capture":
            if args.jobs < 1:
                raise CaptureError("--jobs must be positive")
            return capture(args)
        if args.action == "report":
            result = make_report(Path(args.directory).resolve())
            print(json.dumps({"capture_complete": result["capture_complete"], "issues": result["issues"]}, indent=2))
            return 0 if result["capture_complete"] else 1
        if args.action == "verify-report":
            return verify_report_cli(args)
        if args.action == "verify-mixed-report":
            return verify_held_mixed_report_cli(args)
        original_args = args.args[1:] if args.args[:1] == ["--"] else args.args
        if args.action == "_native-tool":
            return native_tool(Path(args.session), args.kind, original_args)
        return compiler(Path(args.session), args.kind, original_args)
    except (CaptureError, OSError, ValueError) as error:
        if args.action in {"capture", "report", "verify-report", "producers"}:
            print(json.dumps({"capture_complete": False, "ocore_lowering_complete": False,
                              "dependency_closure_complete": False, "native_execution_qualified": False,
                              "runtime_complete": False, "issues": [str(error)]}, indent=2))
        print(f"ocore-runtime-capture: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
