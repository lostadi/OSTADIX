#!/usr/bin/env python3
"""Run the pinned native ARM64 GNU provider source-capture frontier.

The glibc build keeps all original units, hardening flags and capture failures.
GCC sources are retained, but their complete configured runtime recipe and the
glibc unit-inventory binder remain unresolved. This never qualifies a provider
closure. `plan` is offline; `run` acquires selected inputs and executes the build.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import traceback
import urllib.request

from prepare_glibc_recipe import prepare as prepare_recipe
from stage_linux_headers import verify as verify_headers


HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
LOCK = HERE / "inputs.lock.json"


def pin(path: Path) -> dict:
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(path.absolute()), "bytes": path.stat().st_size, "sha256": digest}


def write(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n")


def check_selected(path: Path, selected: dict) -> dict:
    observed = pin(path)
    if any(observed[key] != selected[key] for key in ("bytes", "sha256")):
        raise ValueError("selected artifact differs: " + str(path))
    return observed


def require_space(path: Path, minimum: int, growth: int = 0) -> None:
    if shutil.disk_usage(path).free < minimum + growth:
        raise RuntimeError("insufficient free disk for selected operation and reserve")


def recheck_frozen(identities: list[dict]) -> list[dict]:
    differences = []
    for expected in identities:
        try:
            observed = pin(Path(expected["path"]))
            if observed != expected:
                differences.append({"expected": expected, "observed": observed})
        except OSError as error:
            differences.append({"expected": expected, "error": str(error)})
    return differences


def acquire(selected: dict, output: Path, cache: Path | None, *, min_free_bytes: int = 0) -> dict:
    name = selected["file"]
    if Path(name).name != name or name in (".", ".."):
        raise ValueError("selected artifact filename is not one component")
    if not selected["uri"].startswith("https://"):
        raise ValueError("selected artifact requires HTTPS")
    destination = output / name
    require_space(output, min_free_bytes, selected["bytes"])
    # A failed copy/download stays partial and cannot be confused with a pin.
    partial = destination.with_name(destination.name + ".partial")
    if cache is not None:
        cached = cache / name
        check_selected(cached, selected)
        source = cached.open("rb")
    else:
        source = urllib.request.urlopen(selected["uri"], timeout=120)
    with source as response, partial.open("xb") as stream:
        size = 0
        while True:
            block = response.read(min(1024**2, selected["bytes"] + 1 - size))
            if not block:
                break
            require_space(output, min_free_bytes, len(block))
            stream.write(block)
            size += len(block)
            if size > selected["bytes"]:
                raise ValueError("download exceeds selected artifact size: " + name)
    check_selected(partial, selected)
    partial.rename(destination)
    return check_selected(destination, selected)


def plan() -> dict:
    return {"schema": "ostadix.gnu-provider-capture-plan/v1", "inputs": json.loads(LOCK.read_text()),
            "hosted_image": json.loads((HERE / "hosted-image.lock.json").read_text()),
            "host": "native aarch64 Linux", "frontend": "exact Debian Clang/LLVM 19.1.7 tools",
            "parser": "explicit SHA-pinned LLVM 22.1 library from Rust 1.97.1 ARM64 toolchain",
            "steps": ["Acquire every exact original glibc/GCC source artifact and Linux UAPI package.",
                      "Extract and hash the complete portable Linux header view.",
                      "Package the declared local Clang adaptation, preserving original inputs.",
                      "Independently extract and pin the complete derived source tree before olangc.",
                      "Invoke olangc-owned original configure and full make all with every failure retained.",
                      "Retain the complete capture and a nonadmitting configured make graph."],
            "unresolved": ["Complete glibc inventory binding and assembly producer admission.",
                           "Complete original GCC/libgcc/CRT source-build recipe and lowering.",
                           "Final provider linking and per-ISA functional qualification."],
            "dependency_closure_complete": False, "native_execution_qualified": False}


def execute(args) -> int:
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = {"schema": "ostadix.gnu-provider-source-run/v1", "status": "running",
              "plan": plan(), "steps": [], "acquired_inputs": [],
              "provider_closure_qualified": False, "native_execution_qualified": False,
              "gcc_capture_complete": False, "full_required_unit_inventory_bound": False}
    receipt = output / "result.json"
    frozen = {}

    def freeze(path: Path) -> dict:
        observed = pin(path)
        previous = frozen.setdefault(observed["path"], observed)
        if previous != observed:
            raise ValueError("selected file changed during preparation: " + str(path))
        return observed

    def save() -> None:
        result["frozen_files"] = list(frozen.values())
        write(receipt, result)

    def command(label, argv, *, cwd=REPOSITORY, accept_failure=False):
        stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
        row = {"name": label, "argv": list(map(str, argv)), "cwd": str(cwd), "exit_code": None}
        result["steps"].append(row)
        save()
        require_space(output, args.min_free_bytes)
        env = os.environ.copy()
        env.update(PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8", TZ="UTC")
        row["environment_overrides"] = {key: env[key] for key in ("PYTHONDONTWRITEBYTECODE", "LC_ALL", "TZ")}
        with stdout.open("xb") as out, stderr.open("xb") as err:
            process = subprocess.Popen(row["argv"], cwd=cwd, env=env, stdout=out, stderr=err,
                                       start_new_session=True)
            row["process_group"] = process.pid
            save()
            def stop() -> int:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                    try:
                        return process.wait(timeout=20)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                return process.wait()

            interruption = None
            try:
                while True:
                    try:
                        code = process.wait(timeout=2)
                        break
                    except subprocess.TimeoutExpired:
                        if shutil.disk_usage(output).free >= args.min_free_bytes:
                            continue
                        row["interrupted"] = "disk reserve reached; complete source capture remains unmet"
                        code = stop()
                        break
            except BaseException as error:
                interruption = error
                row["interrupted"] = "coordinator interrupted: " + type(error).__name__
                code = stop()
        row.update(exit_code=code, stdout=pin(stdout), stderr=pin(stderr))
        save()
        if interruption is not None:
            raise interruption
        if row.get("interrupted"):
            # A child may catch SIGTERM and exit zero, or exit in the poll race.
            # Its exit code cannot turn an interrupted build into success.
            raise RuntimeError(label + " interrupted: " + row["interrupted"])
        if code and not accept_failure:
            raise RuntimeError(label + " failed with exit code " + str(code))
        return code

    status_code = 1
    save()
    try:
        if platform.system() != "Linux" or platform.machine().lower() not in ("aarch64", "arm64"):
            raise RuntimeError("this selected provider profile requires native ARM64 Linux")
        lock = result["plan"]["inputs"]
        result["machine"] = {"uname": list(platform.uname()), "python": sys.version}
        result["helper_files"] = [freeze(path) for path in sorted(HERE.iterdir())
                                  if path.suffix in (".py", ".json", ".patch", ".yml", ".md")]
        capture_helper = REPOSITORY / "scripts/ocore_runtime_capture.py"
        result["source_selector"] = freeze(capture_helper)
        result["pipeline_helpers"] = [freeze(REPOSITORY / "scripts" / name) for name in
            ("ocore_llvm_import.py", "ocore_llvm_bitcode.py", "ocore_producer_registry.json")]
        result["bootstrap_tool_files"] = []
        for name in ("python3", "git", "dpkg-query", "dpkg-deb", "make", "sh", "ar", "as", "ld"):
            found = shutil.which(name)
            if found is None:
                raise ValueError("missing bootstrap tool: " + name)
            result["bootstrap_tool_files"].append({"name": name, **freeze(Path(found))})
        result["tools"] = {}
        for name, expected in lock["tools"].items():
            path = getattr(args, name).absolute()
            # Preserve the invocation basename (notably clang++) while resolving
            # relative paths against the caller, before subprocesses change cwd.
            setattr(args, name, path)
            identity = freeze(path)
            if identity["sha256"] != expected:
                raise ValueError("selected tool SHA-256 differs: " + name)
            result["tools"][name] = identity
        args.olangc = args.olangc.absolute()
        identity = freeze(args.olangc)
        if identity["sha256"] != args.expected_olangc_sha256:
            raise ValueError("selected olangc SHA-256 differs")
        result["tools"]["olangc"] = identity
        # olangc uses current_exe().parent()/ocorec, which follows executable
        # symlinks. Pin that exact sibling rather than a separately chosen path.
        compiler = args.olangc.resolve(strict=True).parent / "ocorec"
        identity = freeze(compiler)
        if identity["sha256"] != args.expected_ocorec_sha256:
            raise ValueError("selected sibling ocorec SHA-256 differs")
        result["tools"]["ocorec"] = identity
        command("clang-version", [args.cc, "--version"])
        command("git-revision", ["git", "rev-parse", "HEAD"])
        command("git-diff", ["git", "diff", "--binary", "HEAD"])
        command("bootstrap-packages", ["dpkg-query", "-W"])
        inputs = output / "inputs"
        inputs.mkdir()
        for selected in [*lock["original_sources"], lock["linux_headers_package"]]:
            result["acquired_inputs"].append({"selected": selected,
                "observed": acquire(selected, inputs, args.input_cache, min_free_bytes=args.min_free_bytes)})
            freeze(inputs / selected["file"])
            save()
        sysroot = output / "header-sysroot"
        command("extract-uapi", ["dpkg-deb", "--extract", inputs / lock["linux_headers_package"]["file"], sysroot])
        headers = output / "linux-headers"
        command("stage-uapi", [sys.executable, HERE / "stage_linux_headers.py", "--sysroot", sysroot,
                               "--multiarch", "aarch64-linux-gnu", "--output", headers, "--portable-manifest"])
        header_identity = verify_headers(headers)
        if header_identity["manifest_sha256"] != lock["portable_headers_manifest_sha256"]:
            raise ValueError("complete portable UAPI header view differs from selected original")
        derived = output / "derived-source"
        command("package-backport", [sys.executable, HERE / "prepare_glibc_backport_source.py",
            "--source-inputs", inputs, "--output", derived, "--source-date-epoch", str(lock["source_date_epoch"]),
            "--linux-headers", headers])
        selection = json.loads((derived / "source-input-selection.json").read_text())
        for selected in [selection["dsc"], *selection["archives"]]:
            freeze(derived / selected["file"])
        tree = output / "selected-tree"
        command("select-derived-tree", [args.extractor, "--extract", derived / selection["dsc"]["file"], tree])
        spec = importlib.util.spec_from_file_location("provider_tree_selector", capture_helper)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        observed = module.debian_source_tree(tree)
        write(output / "selected-tree-manifest.json", observed["manifest"])
        result["source_selection"] = {"sha256": observed["sha256"],
                                      "manifest": pin(output / "selected-tree-manifest.json"),
                                      "selector": pin(capture_helper), "inputs": selection}
        recipe_args = argparse.Namespace(source_inputs=derived,
            adapted_source_selection=derived / "source-input-selection.json",
            expected_tree_sha256=observed["sha256"], extractor=args.extractor,
            extractor_sha256=lock["tools"]["extractor"], linux_headers=headers,
            llvm_version=lock["llvm_frontend_version"])
        require_space(output, args.min_free_bytes)
        recipe = derived / "glibc.aarch64.recipe.json"
        write(recipe, prepare_recipe(recipe_args))
        freeze(recipe)
        save()
        # This successful independent selection is reconstructible from the exact
        # retained inputs and full manifest; avoid duplicating the owned source.
        shutil.rmtree(tree)
        capture = output / "glibc-owned"
        code = command("olangc-capture", [args.olangc, recipe, "--native-runtime",
            "--native-runtime-source", derived, "--native-runtime-cc", args.cc,
            "--native-runtime-cxx", args.cxx, "--native-runtime-llvm-nm", args.llvm_nm,
            "--native-runtime-jobs", str(args.jobs), "--native-isa", "aarch64-unknown-none",
            "--native-runtime-output", "ir", "--llvm-library", args.llvm_library,
            "--llvm-sha256", lock["tools"]["llvm_library"], "-o", capture], accept_failure=True)
        result["olangc_exit_code"] = code
        source = capture / "capture/source-origin/source"
        if source.is_dir() and (capture / "build/config.make").is_file():
            command("expanded-make-graph", [sys.executable, HERE / "export_glibc_make_graph.py",
                    "--source", source, "--build", capture / "build", "--output", output / "make-graph"],
                    accept_failure=True)
        result["status"] = "capture-completed" if code == 0 else "capture-failed"
        status_code = 0 if code == 0 else 1
    except BaseException as error:
        result.update(status="failed", error=str(error), traceback=traceback.format_exc())
    finally:
        differences = recheck_frozen(list(frozen.values()))
        result["final_identity_check"] = {"unchanged": not differences, "differences": differences}
        if differences:
            result["status"] = "failed-input-mutation"
            status_code = 1
        save()
    return status_code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    subparsers.add_parser("plan")
    run = subparsers.add_parser("run")
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--input-cache", type=Path, help="use only these already downloaded pinned inputs")
    run.add_argument("--olangc", type=Path, required=True)
    run.add_argument("--expected-olangc-sha256", required=True)
    run.add_argument("--expected-ocorec-sha256", required=True)
    run.add_argument("--cc", type=Path, default=Path("/usr/bin/clang-19"))
    run.add_argument("--cxx", type=Path, default=Path("/usr/bin/clang++-19"))
    run.add_argument("--llvm-nm", type=Path, default=Path("/usr/bin/llvm-nm-19"))
    run.add_argument("--extractor", type=Path, default=Path("/usr/bin/dpkg-source"))
    run.add_argument("--llvm-library", type=Path, required=True)
    run.add_argument("--jobs", type=int, default=2)
    run.add_argument("--min-free-bytes", type=int, default=1024**3)
    args = parser.parse_args()
    if args.action == "plan":
        print(json.dumps(plan(), indent=2))
        return 0
    if args.jobs < 1 or args.min_free_bytes < 1:
        parser.error("jobs and min-free-bytes must be positive")
    def interrupted(_signal, _frame):
        raise KeyboardInterrupt("capture runner received a termination signal")
    signal.signal(signal.SIGTERM, interrupted)
    return execute(args)


if __name__ == "__main__":
    raise SystemExit(main())
