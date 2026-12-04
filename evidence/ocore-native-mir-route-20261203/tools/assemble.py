"""Assemble the evidence packet of the NativeIR to MIR route from one evidence run.

usage: assemble.py RUN_DIR EVIDENCE_DIR NEGATIVE_LOG
"""
import hashlib
import json
import shutil
import sys
import textwrap
from pathlib import Path

RUN = Path(sys.argv[1])
E = Path(sys.argv[2])
NEGATIVE = Path(sys.argv[3])
MODES = ("clean", "self-test", "corrupt-reference", "calibrate")
KEEP = {"clean": ("report.json", "summary.txt", "identities.json", "commands.jsonl", "mutant-observations.json"),
        "self-test": ("report.json", "summary.txt"),
        "corrupt-reference": ("report.json", "summary.txt"),
        "calibrate": ("summary.txt",)}


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tree(mode):
    """Every file of one run's output, as 'sha256  path' lines, and a digest of
    those lines for each top-level entry and for the whole."""
    root = RUN / mode
    lines, groups, total = [], {}, 0
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        relative = path.relative_to(root).as_posix()
        line = f"{sha256_of(path)}  {relative}"
        lines.append(line)
        total += path.stat().st_size
        groups.setdefault(relative.split("/")[0], []).append(line)
    text = "\n".join(lines) + "\n"
    return {"files": len(lines), "bytes": total,
            "manifest_sha256": hashlib.sha256(text.encode()).hexdigest(),
            "top_level": {name: {"files": len(group),
                                 "sha256_of_its_manifest_lines": hashlib.sha256(("\n".join(group) + "\n").encode()).hexdigest()}
                          for name, group in sorted(groups.items())}}, text


E.mkdir(parents=True, exist_ok=True)
acceptance = {}
for line in (RUN / "acceptance.txt").read_text().splitlines():
    parts = line.split()
    if len(parts) >= 3 and parts[1] == "started":
        acceptance.setdefault(parts[0], {})["started_utc"] = parts[2]
        acceptance[parts[0]]["load_average_at_start"] = [float(x) for x in parts[4:7]]
    elif len(parts) >= 3 and parts[1] == "exit":
        acceptance.setdefault(parts[0], {})["exit"] = int(parts[2])
        acceptance[parts[0]]["wall_seconds"] = int(parts[4])
assert [acceptance[m]["exit"] for m in MODES] == [0, 0, 31, 0], acceptance

manifests = {}
for mode in MODES:
    (E / mode).mkdir(exist_ok=True)
    for name in KEEP[mode]:
        shutil.copyfile(RUN / mode / name, E / mode / name)
    manifests[mode], text = tree(mode)
    (RUN / f"{mode}.manifest.txt").write_text(text)

clean = json.loads((RUN / "clean" / "report.json").read_text())
calibrate = json.loads((RUN / "calibrate" / "report.json").read_text())
selftest = json.loads((RUN / "self-test" / "report.json").read_text())
corrupt = json.loads((RUN / "corrupt-reference" / "report.json").read_text())
assert clean["status"] == "green" and clean["exit"] == 0 and not clean["failures"] and not clean["unmet"]
assert clean["digest"]["equal"] and clean["digest"]["interpreter_equal"] and clean["pins"]["evidence"]
assert calibrate["status"] == "green" and calibrate["mutants"]["differences"] == []
(E / "calibrate" / "calibration.json").write_text(json.dumps(
    {"what": "the mutant matrix as observed by the --calibrate run, beside the declaration in "
             "tests/fixtures/ocore_native_mir_route/mutants.json; that run never writes the declaration",
     "instances_run": calibrate["mutants"]["instances_run"], "kill_kinds": calibrate["mutants"]["kill_kinds"],
     "declared": calibrate["mutants"]["declared"], "observed": calibrate["mutants"]["observed"],
     "differences": calibrate["mutants"]["differences"],
     "excluded_sites": calibrate["mutants"]["excluded_sites"]}, indent=1) + "\n")

negative = [line for line in NEGATIVE.read_text().splitlines()
            if "route check: mode" in line or "tool pin" in line or line.startswith("failures:")]
(E / "llvm-library-negative.txt").write_text(
    "The route check in its clean mode, given a working copy of the pinned LLVM library with one byte appended.\n"
    "Made once by the author on the tree of commit 496328ce before it was committed; the lines of its summary that\n"
    "name the mode, the pins and the failures:\n\n" + "\n".join(negative) + "\n")

record = {
    "date": "2026-12-03",
    "commit": (RUN / "commit.txt").read_text().strip(),
    "tree_clean_before": (RUN / "git-status.txt").read_text() == "",
    "tree_clean_after": (RUN / "git-status-after.txt").read_text() == "",
    "programs": "ocorec and the interpreter example were built from commit 32a92d02; between that commit and "
                "the one above only the route check, its unit tests and its pins changed",
    "runs": acceptance,
    "output_trees": {"what": "every file each run wrote, by SHA-256. The trees themselves (about 2.7 GB) are kept "
                             "on the machine that made them and are not published here.",
                     **manifests},
}
assert record["tree_clean_before"] and record["tree_clean_after"]
(E / "run-record.json").write_text(json.dumps(record, indent=1) + "\n")

# ---- the README, from the reports -------------------------------------------------------------
ids = clean["identities"]
S = clean["summary"]
rows = []
for isa in ("x86_64", "aarch64", "riscv64"):
    s = S[isa]
    low = s["lowering_and_verification"]
    art = s["artifact_construction_with_attestation"]
    ex = s["execution"]
    mir, old = ex["legs"]["L_mir"], ex["legs"]["L_old"]
    rows.append((isa, low, art, ex, mir, old))
print(json.dumps(S["x86_64"]["lowering_and_verification"])[:400])
print(json.dumps(S["x86_64"]["semantic_comparison"] if "semantic_comparison" in S["x86_64"] else list(S["x86_64"]))[:600])
(E / "figures.tmp.json").write_text(json.dumps({"summary": S, "ids": ids, "mutants": {k: clean["mutants"][k] for k in ("instances_run", "kill_kinds", "differences")},
    "audit": clean["audit_census"], "coverage": clean["coverage"], "challenge": clean["challenge"],
    "wrong_target": len(clean["wrong_target"]), "family12": len(clean["family12"]),
    "family12_ok": sum(1 for f in clean["family12"] if not f.get("failures")),
    "family10": len(clean["family10"]), "family11": len(clean["family11"]), "family11_leaves": len(clean["family11_leaves"]),
    "selftest_keys": list(selftest), "corrupt_digest": corrupt["digest"], "corrupt_injected": corrupt.get("injected"),
    "modules": len(clean["modules"])}, indent=1))
print("copied; sizes:", {m: sum((E / m / n).stat().st_size for n in KEEP[m]) for m in MODES})
