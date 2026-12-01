#!/usr/bin/env python3
"""Check serialized O-core MIR (`ocore-mir-v1`) over tracked `.oc` units.

Units are the tracked `.oc` files outside the excluded prefixes (by default
the historical snapshots under `evidence/`). Each unit is taken as a root and
compiled together with the modules it imports. For every root that compiles,
this requires:

* repeated runs emit byte-identical MIR text and MIR documents;
* document -> reader -> document is a fixed point, and `--check` accepts it;
* the document does not depend on the selected target;
* MIR text printed from the document equals MIR text printed from source;
* on every target in the compiler's own catalog (`ocorec --list-targets`),
  with and without function/data sections, either the document and the source
  produce byte-identical, non-empty assembly, or the compiler refuses both in
  an orderly way with the same diagnostic.

An orderly refusal is exit status 1 with a `cause:` line. Any other failure of
the compiler (a crash, a signal, status 0 without output) fails the unit, even
when both routes fail alike. Roots that do not compile under this closure rule
are listed with their diagnostic and counted separately; they are not
coverage, and --require-all turns any of them into a failure. A module that a
build generates instead of tracking can be supplied with --extra-source; it
then provides its module to importing roots and is itself checked as a root.

Assembly identity is a statement about the compiler's own emitters. It is not
execution evidence.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

CATALOG_SCHEMA = "ocore-target-catalog-v1"
ARCH_DIRS = ("x86_64", "aarch64", "riscv64")
MODULE = re.compile(r"^\s*module\s+([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*)\s*;", re.M)
USE = re.compile(r"^\s*(?:pub\s+)?use\s+([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)", re.M)
PATH = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)")


def tracked_sources(root: Path, exclude: list[str]) -> list[str]:
    listed = subprocess.run(["git", "ls-files", "-z", "--", "*.oc"], cwd=root, check=True,
                            capture_output=True).stdout.split(b"\0")
    paths = sorted(entry.decode() for entry in listed if entry)
    return [path for path in paths if not any(path.startswith(prefix) for prefix in exclude)]


def canonical_targets(ocorec: str) -> list[str]:
    """The targets the compiler itself declares; never a second list here."""
    done = subprocess.run([ocorec, "--list-targets"], capture_output=True, timeout=60)
    if done.returncode != 0:
        raise RuntimeError("ocorec --list-targets failed: " + done.stderr.decode("utf-8", "replace").strip())
    catalog = json.loads(done.stdout)
    if not isinstance(catalog, dict) or catalog.get("schema") != CATALOG_SCHEMA:
        raise RuntimeError("unrecognized O-core target catalog")
    entries = catalog.get("targets")
    targets = [entry.get("target") if isinstance(entry, dict) else None
               for entry in entries] if isinstance(entries, list) else []
    if not targets or not all(isinstance(target, str) and target for target in targets) \
            or len(set(targets)) != len(targets):
        raise RuntimeError("O-core target catalog names no usable targets")
    return targets


def arch_of(path: str) -> str | None:
    parts = path.split("/")
    return next((arch for arch in ARCH_DIRS if arch in parts), None)


class Corpus:
    def __init__(self, root: Path, paths: list[str], extra: list[Path]):
        self.root = root
        # extra sources are absolute paths outside the tracked tree.
        self.extra = [str(path) for path in extra]
        self.paths = [*paths, *self.extra]
        self.text = {path: (root / path).read_text(encoding="utf-8") for path in self.paths}
        self.module: dict[str, str | None] = {}
        self.providers: dict[str, list[str]] = {}
        for path in self.paths:
            found = MODULE.search(self.text[path])
            self.module[path] = found.group(1) if found else None
            if found:
                self.providers.setdefault(found.group(1), []).append(path)

    def imports(self, path: str) -> list[str]:
        """Modules named by `use` items or by qualified paths in the body."""
        wanted: list[str] = []
        own = self.module[path]
        for pattern in (USE, PATH):
            for found in pattern.finditer(self.text[path]):
                segments = found.group(1).split("::")
                # the longest proper prefix that names a known module.
                for length in range(len(segments) - 1, 0, -1):
                    name = "::".join(segments[:length])
                    if name in self.providers:
                        if name != own and name not in wanted:
                            wanted.append(name)
                        break
        return wanted

    def choose(self, module: str, importer: str, root_path: str) -> tuple[str, bool]:
        """Pick the provider of `module`; True when the rule had to break a tie."""
        candidates = self.providers[module]
        if len(candidates) == 1:
            return candidates[0], False
        root_arch = arch_of(root_path)

        def rank(candidate: str) -> tuple:
            candidate_arch = arch_of(candidate)
            return (
                # an architecture-specific provider must match the root's.
                0 if candidate_arch == root_arch else (1 if candidate_arch is None else 2),
                0 if os.path.dirname(candidate) == os.path.dirname(importer) else 1,
                # stubs stand in for a module only when a build selects them.
                1 if "_stub" in os.path.basename(candidate) else 0,
                candidate,
            )

        ordered = sorted(candidates, key=rank)
        return ordered[0], rank(ordered[0])[:3] == rank(ordered[1])[:3]

    def closure(self, root_path: str) -> tuple[list[str], list[str]]:
        files = [root_path]
        taken = {self.module[root_path]: root_path}
        ties: list[str] = []
        index = 0
        while index < len(files):
            current = files[index]
            index += 1
            for module in self.imports(current):
                if module in taken:
                    continue
                provider, tie = self.choose(module, current, root_path)
                if tie:
                    ties.append(module)
                taken[module] = provider
                files.append(provider)
        return files, ties


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Outcome:
    """One compiler run: output bytes, an orderly refusal, or a failure."""

    def __init__(self, done: subprocess.CompletedProcess | None, output: Path, scrub: list[str]):
        text = "" if done is None else done.stderr.decode("utf-8", "replace")
        for item in scrub:
            text = text.replace(item, "<input>")
        self.message = "\n".join(
            line for line in text.splitlines() if not line.startswith("ocorec: wrote")).strip()
        self.cause = next((line for line in self.message.splitlines() if line.startswith("cause:")), None)
        self.data: bytes | None = None
        self.refused = False
        self.failure: str | None = None
        if done is None:
            self.failure = "the compiler did not finish in time"
        elif done.returncode == 0:
            if not output.exists():
                self.failure = "the compiler reported success without writing its output"
            else:
                data = output.read_bytes()
                if data:
                    self.data = data
                else:
                    self.failure = "the compiler wrote an empty output"
        elif done.returncode == 1 and self.cause is not None:
            self.refused = True
        else:
            status = f"signal {-done.returncode}" if done.returncode < 0 else f"status {done.returncode}"
            self.failure = f"the compiler ended abnormally ({status})"

    def describe(self) -> str:
        return self.failure or self.cause or "output"


def check_root(corpus: Corpus, ocorec: str, targets: list[str], root_path: str, runs: int,
               text_only: bool, work: Path) -> dict:
    files, ties = corpus.closure(root_path)
    inputs = [str(corpus.root / path) for path in files]
    result: dict = {"root": root_path, "inputs": files, "provider_ties": ties, "failures": []}
    failures: list[str] = result["failures"]
    directory = Path(tempfile.mkdtemp(prefix="unit-", dir=work))

    def emit(kind: str, name: str, source: list[str], extra: list[str] = ()) -> Outcome:
        output = directory / name
        if output.exists():
            output.unlink()
        try:
            done = subprocess.run([ocorec, *source, "--emit", kind, "-o", str(output), *extra],
                                  cwd=directory, capture_output=True, timeout=900)
        except subprocess.TimeoutExpired:
            done = None
        return Outcome(done, output, [*inputs, str(directory)])

    text = emit("mir", "source.mir", inputs)
    if text.failure:
        result["status"] = "failed"
        failures.append("MIR text emission: " + text.failure)
        return result
    if text.refused:
        result["status"] = "not-compilable"
        result["diagnostic"] = text.message
        return result
    result["mir_text_sha256"] = digest(text.data)

    kinds = ["mir"] if text_only else ["mir", "mir-file"]
    for kind in kinds:
        seen = set()
        for _ in range(runs):
            repeat = emit(kind, "repeat.out", inputs)
            if repeat.data is None:
                failures.append(f"{kind} emission did not repeat: {repeat.describe()}")
                break
            seen.add(digest(repeat.data))
        result[f"distinct_{kind.replace('-', '_')}_outputs"] = len(seen)
        if len(seen) > 1:
            failures.append(f"{kind} output differs between runs ({len(seen)} distinct of {runs})")
    if text_only:
        result["status"] = "failed" if failures else "covered"
        return result

    document = emit("mir-file", "unit.mir.json", inputs)
    if document.data is None:
        result["status"] = "failed"
        failures.append("source compiles but no MIR document was written: " + document.describe())
        return result
    result["document_sha256"] = digest(document.data)
    result["document_bytes"] = len(document.data)
    parsed = json.loads(document.data)
    result["inline_assembly_functions"] = len(parsed["inline_assembly_functions"])
    result["bodies"] = len(parsed["bodies"])
    stored = [str(directory / "unit.mir.json"), "--input-kind", "ocore-mir"]

    try:
        checked = subprocess.run([ocorec, *stored, "--check"], cwd=directory, capture_output=True,
                                 timeout=900)
    except subprocess.TimeoutExpired:
        checked = None
    if checked is None or checked.returncode != 0 or checked.stdout.strip() != b"ok":
        failures.append("--check rejected the document: "
                        + Outcome(checked, directory / "absent", [str(directory)]).describe())
    again = emit("mir-file", "again.mir.json", stored)
    if again.data != document.data:
        failures.append("document is not a fixed point of the reader"
                        + ("" if again.data is not None else ": " + again.describe()))
    reprinted = emit("mir", "document.mir", stored)
    if reprinted.data != text.data:
        failures.append("MIR text from the document differs from source"
                        + ("" if reprinted.data is not None else ": " + reprinted.describe()))

    result["targets"] = {}
    result["target_rejections"] = {}
    for target in targets:
        selected = emit("mir-file", "target.mir.json", inputs, ["--target", target])
        if selected.data != document.data:
            failures.append(f"{target}: the document depends on the selected target"
                            + ("" if selected.data is not None else ": " + selected.describe()))
        for label, flags in (("default", []), ("sections", ["--function-sections", "--data-sections"])):
            extra = ["--target", target, *flags]
            direct = emit("asm", "source.s", inputs, extra)
            routed = emit("asm", "document.s", stored, extra)
            key = f"{target}/{label}"
            for route, outcome in (("source", direct), ("document", routed)):
                if outcome.failure:
                    failures.append(f"{key}: {route} route: {outcome.failure}")
            if direct.failure or routed.failure:
                result["targets"][key] = "failed"
            elif direct.refused:
                result["targets"][key] = "rejected"
                result["target_rejections"][key] = direct.cause
                if not routed.refused or routed.message != direct.message:
                    failures.append(f"{key}: source is rejected but the document route differs: "
                                    f"{direct.describe()!r} vs {routed.describe()!r}")
            else:
                result["targets"][key] = digest(direct.data)
                if routed.data != direct.data:
                    failures.append(f"{key}: assembly from the document differs from source"
                                    + ("" if routed.data is not None else ": " + routed.describe()))
    result["status"] = "failed" if failures else "covered"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--ocorec", type=Path, required=True)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="checkout whose tracked .oc units are checked")
    parser.add_argument("--exclude", action="append", default=None,
                        help="tracked path prefix to leave out (default: evidence/)")
    parser.add_argument("--extra-source", action="append", type=Path, default=[],
                        help="untracked .oc module to add, for modules a build generates")
    parser.add_argument("--runs", type=int, default=20, help="repeated runs per determinism check")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--text-only", action="store_true",
                        help="only repeat MIR text emission (for a compiler without mir-file)")
    parser.add_argument("--require-all", action="store_true",
                        help="fail when any unit does not compile as a root")
    parser.add_argument("--report", type=Path, help="write the complete per-unit JSON report here")
    args = parser.parse_args()
    if args.runs < 2:
        parser.error("--runs must be at least 2 to compare runs")

    ocorec = str(args.ocorec.resolve())
    root = args.root.resolve()
    exclude = args.exclude if args.exclude is not None else ["evidence/"]
    extra = [path.resolve() for path in args.extra_source]
    corpus = Corpus(root, tracked_sources(root, exclude), extra)
    if not corpus.paths:
        print("no tracked .oc units found", file=sys.stderr)
        return 2
    try:
        targets = [] if args.text_only else canonical_targets(ocorec)
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as error:
        print(f"cannot enumerate the compiler's targets: {error}", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix="ocore-mir-file-") as work:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(
                lambda path: check_root(corpus, ocorec, targets, path, args.runs, args.text_only,
                                        Path(work)),
                corpus.paths))

    by_status: dict[str, list[dict]] = {}
    for result in results:
        by_status.setdefault(result["status"], []).append(result)
    covered = by_status.get("covered", [])

    def git(*command: str) -> str:
        return subprocess.run(["git", *command], cwd=root, capture_output=True, text=True).stdout

    summary = {
        "schema": "ocore-mir-file-check-v1",
        "ocorec_sha256": digest(Path(ocorec).read_bytes()),
        "source_revision": git("rev-parse", "HEAD").strip(),
        "source_tree_modified": bool(git("status", "--porcelain", "--untracked-files=no").strip()),
        "excluded_prefixes": exclude,
        "extra_sources": {str(path): digest(path.read_bytes()) for path in extra},
        "targets": targets,
        "runs_per_determinism_check": args.runs,
        "text_only": args.text_only,
        "units": len(results),
        "covered": len(covered),
        "failed": len(by_status.get("failed", [])),
        "not_compilable": len(by_status.get("not-compilable", [])),
        "covered_with_inline_assembly": sum(
            1 for result in covered if result.get("inline_assembly_functions")),
        "covered_with_provider_ties": sum(1 for result in covered if result["provider_ties"]),
        "target_results": {
            target: {
                "emitted_identically": sum(
                    1 for result in covered for key, value in result.get("targets", {}).items()
                    if key.startswith(target + "/") and value != "rejected"),
                "rejected_identically": sum(
                    1 for result in covered for key, value in result.get("targets", {}).items()
                    if key.startswith(target + "/") and value == "rejected"),
            }
            for target in targets
        },
    }
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps({**summary, "results": results}, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=1))
    for result in by_status.get("failed", []):
        for failure in result["failures"]:
            print(f"FAILED {result['root']}: {failure}", file=sys.stderr)
    for result in by_status.get("not-compilable", []):
        lines = result["diagnostic"].splitlines()
        cause = next((line for line in lines if line.startswith("cause:")),
                     lines[0] if lines else "no diagnostic")
        print(f"NOT COMPILABLE AS A ROOT {result['root']}: {cause}", file=sys.stderr)
    if summary["failed"]:
        return 1
    if summary["covered"] == 0:
        print("no unit was covered", file=sys.stderr)
        return 1
    if args.require_all and summary["not_compilable"]:
        print(f"{summary['not_compilable']} unit(s) did not compile as a root", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
